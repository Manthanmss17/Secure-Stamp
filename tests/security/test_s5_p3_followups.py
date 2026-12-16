import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from tests.offline_guard import enforce_offline_env

enforce_offline_env()

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

os.environ.setdefault("SECURESTAMP_ENV", "test")
os.environ.setdefault("SESSION_TOKEN_SECRET", "s5-session-secret-0123456789abcdef012345")
os.environ.setdefault("JOB_SIGNING_KEY", "s5-job-sign-key-0123456789abcdef01234567")
os.environ.setdefault("AUDIT_SIGNING_KEY", "s5-audit-sign-0123456789abcdef012345678")
os.environ.setdefault("FINGERPRINT_HMAC_SECRET", "s5-fp-hmac-sec-0123456789abcdef012345")

import audit_log  # noqa: E402
import job_spec  # noqa: E402
import security_config  # noqa: E402
import server  # noqa: E402
from backend.app import main as backend_main  # noqa: E402
from backend.app.core import auth as core_auth  # noqa: E402
from station_agent import printer_health, secret_loader  # noqa: E402


class TestS5P3FollowUps(unittest.TestCase):
    def setUp(self):
        self.db_env_patch = patch.dict(os.environ, {"DATABASE_URL": ""}, clear=False)
        self.db_env_patch.start()
        from backend.app.core import database as _db_mod
        _db_mod.get_postgres_pool()
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.db_path = os.path.join(self.tmp.name, "vault.db")
        self.audit_path = os.path.join(self.tmp.name, "audit.jsonl")
        self.orig_db = server.VAULT_DB_PATH
        self.orig_audit = audit_log.DEFAULT_AUDIT_LOG_PATH
        self.orig_sb = server._create_supabase_client
        server.VAULT_DB_PATH = self.db_path
        audit_log.DEFAULT_AUDIT_LOG_PATH = self.audit_path
        server._create_supabase_client = lambda: None
        core_auth._ensure_rbac_sqlite_tables()
        server._db_upsert_institute_user({
            "username": "coe_s5",
            "full_name": "COE S5",
            "role": "COE",
            "department_code": "EXAM_CELL",
            "password_hash": core_auth.hash_operator_password("StrongCoePass!123"),
            "is_active": True,
            "token_version": 1,
        })
        self.coe_tok = core_auth.create_role_token("coe_s5", "COE")
        self.signing_key = os.environ["JOB_SIGNING_KEY"]
        self.pubkey_b64 = job_spec.get_job_signing_public_key_b64(self.signing_key)
        self.client = TestClient(backend_main.app, raise_server_exceptions=False)

    def tearDown(self):
        server.VAULT_DB_PATH = self.orig_db
        audit_log.DEFAULT_AUDIT_LOG_PATH = self.orig_audit
        server._create_supabase_client = self.orig_sb
        self.tmp.cleanup()
        self.db_env_patch.stop()
        from backend.app.core import database as _db_mod
        _db_mod.get_postgres_pool()

    def test_s5_1_server_timestamp_nonce_persists_across_restart_and_workers(self):
        payload = job_spec.sign_server_timestamp("nonce-persist-s5-1", signing_key=self.signing_key)
        # First verification succeeds and persists nonce into SQLite DB
        res = job_spec.verify_server_timestamp(
            payload,
            public_key_b64=self.pubkey_b64,
            expected_nonce="nonce-persist-s5-1",
            replay_db_path=self.db_path,
        )
        self.assertEqual(res["tolerance_seconds"], 120)

        # Simulate process restart / second worker by clearing any in-memory cache
        job_spec._SEEN_SERVER_TIME_NONCES.clear()
        with self.assertRaises(ValueError):
            job_spec.verify_server_timestamp(
                payload,
                public_key_b64=self.pubkey_b64,
                expected_nonce="nonce-persist-s5-1",
                replay_db_path=self.db_path,
            )

    def test_s5_2_audit_pii_inventory_complete_and_export_redacts_secrets_and_questions(self):
        # Must cover every actor/identity field actually emitted by append_audit_event call sites
        for field in (
            "actor",
            "approved_by",
            "assigned_operator",
            "operator",
            "operator_username",
            "previous_operator",
            "target_operator",
            "target_teacher",
            "target_user",
            "teacher",
        ):
            self.assertIn(field, audit_log.AUDIT_PII_FIELD_INVENTORY)

        audit_log.append_audit_event(
            "SYNTHETIC_CHECK",
            {
                "actor": "coe_s5",
                "question_text": "CANARY_SECRET_QUESTION_TEXT",
                "secret": "RAW_SECRET_SHOULD_NOT_EXPORT",
                "nested": {"password": "LEAKED_PASSWORD", "job_id": "J-SAFE-1"},
            },
            log_path=self.audit_path,
        )
        res = self.client.get(
            "/api/v1/audit-logs/export",
            headers={"Authorization": f"Bearer {self.coe_tok}"},
        )
        self.assertEqual(res.status_code, 200)
        body = res.text
        self.assertNotIn("CANARY_SECRET_QUESTION_TEXT", body)
        self.assertNotIn("RAW_SECRET_SHOULD_NOT_EXPORT", body)
        self.assertNotIn("LEAKED_PASSWORD", body)
        self.assertIn("J-SAFE-1", body)

    def test_s5_3_unset_trusted_proxy_ips_rejects_all_proxy_headers(self):
        from starlette.requests import Request as StarletteRequest
        from starlette.responses import Response as StarletteResponse

        scope = {
            "type": "http",
            "scheme": "http",
            "method": "POST",
            "path": "/api/v1/auth/login",
            "headers": [
                (b"x-forwarded-for", b"127.0.0.1"),
                (b"x-forwarded-proto", b"https"),
            ],
            "client": ("198.51.100.44", 12345),
        }
        req = StarletteRequest(scope)
        env = dict(os.environ)
        env.pop("TRUSTED_PROXY_IPS", None)
        env["SECURESTAMP_ENV"] = "test"
        with patch.dict(os.environ, env, clear=True):
            self.assertEqual(core_auth._resolve_client_ip(req), "198.51.100.44")
            self.assertFalse(core_auth._is_https_request(req))
            resp = StarletteResponse()
            core_auth._set_auth_cookies(resp, "tok", request=req)
            self.assertNotIn("; secure", "\n".join(resp.headers.getlist("set-cookie")).lower())

    def test_s5_4_station_secrets_blocker_not_bypassed_by_dev_env_in_prod_deployment(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            (Path(td) / ".env").write_text("SESSION_TOKEN_SECRET=leaked-dotenv-secret-0123456789abcdef\n", encoding="utf-8")
            with patch.dict(
                os.environ,
                {"SECURESTAMP_ENV": "development", "SECURESTAMP_DEPLOYMENT_MODE": "production"},
                clear=False,
            ), patch.object(secret_loader, "DEFAULT_STATION_DOTENV_DIRS", (td,)):
                hygiene = secret_loader.check_station_secret_hygiene(search_dirs=[td])
                self.assertEqual(hygiene["status"], "BLOCK")

                ts_payload = job_spec.sign_server_timestamp("nonce-s5-4", signing_key=self.signing_key)
                with patch.object(
                    printer_health,
                    "check_ram_availability",
                    return_value={"status": "PASS", "available_mb": 4096.0, "total_mb": 8192.0, "used_percent": 50.0, "message": "OK"},
                ), patch.object(
                    printer_health,
                    "scan_background_apps",
                    return_value={
                        "status": "PASS",
                        "auto_stoppable": [],
                        "manual_required": [],
                        "capture_overlays_detected": [],
                        "remote_session_detected": False,
                        "remote_tools_detected": [],
                        "untrusted_processes": [],
                        "unsigned_risk_processes": [],
                    },
                ), patch.object(
                    printer_health, "check_workspace_integrity", return_value={"status": "PASS", "summary": "OK"}
                ), patch.object(
                    printer_health,
                    "check_printer_hardware",
                    return_value={
                        "spooler": {"status": "PASS", "summary": "OK"},
                        "paper": {"status": "PASS", "summary": "OK", "mode": "AUTO"},
                        "toner": {"status": "PASS", "summary": "OK", "mode": "AUTO"},
                        "transport": {"kind": "USB"},
                    },
                ):
                    rep = printer_health.evaluate_station_readiness(
                        printer_name="ExamPrinter",
                        server_time_payload=ts_payload,
                        clock_public_key_b64=self.pubkey_b64,
                        clock_expected_nonce="nonce-s5-4",
                    )
                    self.assertFalse(rep["overall_ready"])
                    sec_chk = next(c for c in rep["checks"] if c["id"] == "station_secrets")
                    self.assertEqual(sec_chk["status"], "BLOCK")


if __name__ == "__main__":
    unittest.main()
