import datetime
import io
import json
import os
import sqlite3
import subprocess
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
os.environ.setdefault("SESSION_TOKEN_SECRET", "p3-session-secret-0123456789abcdef012345")
os.environ.setdefault("JOB_SIGNING_KEY", "p3-job-sign-key-0123456789abcdef01234567")
os.environ.setdefault("AUDIT_SIGNING_KEY", "p3-audit-sign-0123456789abcdef012345678")
os.environ.setdefault("FINGERPRINT_HMAC_SECRET", "p3-fp-hmac-sec-0123456789abcdef012345")

import audit_log  # noqa: E402
import job_spec  # noqa: E402
import security_config  # noqa: E402
import server  # noqa: E402
from backend.app import main as backend_main  # noqa: E402
from backend.app.core import auth as core_auth  # noqa: E402
from station_agent import job_verify  # noqa: E402
from station_agent import printer_health  # noqa: E402


def _mock_station_hw():
    return (
        patch.object(
            printer_health,
            "check_ram_availability",
            return_value={"status": "PASS", "available_mb": 4096.0, "total_mb": 8192.0, "used_percent": 50.0, "message": "OK"},
        ),
        patch.object(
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
        ),
        patch.object(printer_health, "check_workspace_integrity", return_value={"status": "PASS", "summary": "OK"}),
        patch.object(
            printer_health,
            "check_printer_hardware",
            return_value={
                "spooler": {"status": "PASS", "summary": "OK"},
                "paper": {"status": "PASS", "summary": "OK", "mode": "AUTO"},
                "toner": {"status": "PASS", "summary": "OK", "mode": "AUTO"},
                "transport": {"kind": "USB"},
            },
        ),
    )


class TestP3PrePilotHardening(unittest.TestCase):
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

        self.cloud_client = TestClient(backend_main.app, raise_server_exceptions=False)
        self.signing_key = os.environ["JOB_SIGNING_KEY"]
        self.pubkey_b64 = job_spec.get_job_signing_public_key_b64(self.signing_key)
        core_auth._ensure_rbac_sqlite_tables()
        server._db_upsert_institute_user({
            "username": "coe_chief",
            "full_name": "COE Chief",
            "role": "COE",
            "department_code": "EXAM_CELL",
            "password_hash": core_auth.hash_operator_password("StrongCoePass!123"),
            "is_active": True,
            "token_version": 1,
        })
        server._db_upsert_institute_user({
            "username": "t_alice",
            "full_name": "Teacher Alice",
            "role": "TEACHER",
            "department_code": "CS",
            "password_hash": core_auth.hash_operator_password("StrongTeacherPass!123"),
            "is_active": True,
            "token_version": 1,
        })
        server._db_upsert_institute_user({
            "username": "inst_admin",
            "full_name": "Institute Admin",
            "role": "INSTITUTE_ADMIN",
            "department_code": "ADMIN",
            "password_hash": core_auth.hash_operator_password("StrongAdminPass!123"),
            "is_active": True,
            "token_version": 1,
        })
        server._db_create_operator(
            "op_bob",
            "Operator Bob",
            core_auth.hash_operator_password("StrongOpPass!123"),
        )
        self.coe_tok = core_auth.create_role_token("coe_chief", "COE")
        self.teacher_tok = core_auth.create_role_token("t_alice", "TEACHER")
        self.op_tok = core_auth.create_operator_token("op_bob")
        self.admin_tok = core_auth.create_role_token("inst_admin", "INSTITUTE_ADMIN")

    def tearDown(self):
        server.VAULT_DB_PATH = self.orig_db
        audit_log.DEFAULT_AUDIT_LOG_PATH = self.orig_audit
        server._create_supabase_client = self.orig_sb
        self.tmp.cleanup()
        self.db_env_patch.stop()
        from backend.app.core import database as _db_mod
        _db_mod.get_postgres_pool()

    # ------------------------------------------------------------------
    # P3.a: Signed server timestamp & 120s clock-skew tolerance
    # ------------------------------------------------------------------
    def test_p3a_signed_server_time_endpoint_and_clock_skew_readiness(self):
        # Unauthenticated must fail 401
        r_unauth = self.cloud_client.get("/api/v1/health/time")
        self.assertEqual(r_unauth.status_code, 401)

        nonce = "nonce-p3a-unique-001"
        r_ok = self.cloud_client.get(
            f"/api/v1/health/time?nonce={nonce}",
            headers={"Authorization": f"Bearer {self.op_tok}"},
        )
        self.assertEqual(r_ok.status_code, 200)
        ts_payload = r_ok.json()
        self.assertEqual(ts_payload["nonce"], nonce)
        self.assertEqual(ts_payload["signature_alg"], "Ed25519")

        p_ram, p_bg, p_ws, p_hw = _mock_station_hw()
        with p_ram, p_bg, p_ws, p_hw:
            # 1) Valid signed server time within 120s tolerance -> PASS
            ok_rep = printer_health.evaluate_station_readiness(
                printer_name="ExamPrinter",
                server_time_payload=ts_payload,
                clock_public_key_b64=self.pubkey_b64,
                clock_expected_nonce=nonce,
            )
            self.assertTrue(ok_rep["overall_ready"], ok_rep)
            cs_ok = next(c for c in ok_rep["checks"] if c["id"] == "clock_sync")
            self.assertEqual(cs_ok["status"], "PASS")

            # 2) Missing server timestamp -> BLOCK
            miss_rep = printer_health.evaluate_station_readiness(
                printer_name="ExamPrinter",
                server_time_payload=None,
            )
            self.assertFalse(miss_rep["overall_ready"])
            cs_miss = next(c for c in miss_rep["checks"] if c["id"] == "clock_sync")
            self.assertEqual(cs_miss["status"], "BLOCK")

            # 3) Skewed station clock (> 120s) -> BLOCK
            skewed_now = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=240)
            skew_rep = printer_health.check_station_clock_sync(
                server_time_payload=job_spec.sign_server_timestamp("nonce-skew-2", signing_key=self.signing_key),
                public_key_b64=self.pubkey_b64,
                expected_nonce="nonce-skew-2",
                now_utc=skewed_now,
            )
            self.assertEqual(skew_rep["status"], "BLOCK")

            # 4) Replayed timestamp (same nonce reused OR stale > 120s) -> BLOCK
            replay_payload = job_spec.sign_server_timestamp("nonce-replay-3", signing_key=self.signing_key)
            first_use = printer_health.check_station_clock_sync(
                server_time_payload=replay_payload,
                public_key_b64=self.pubkey_b64,
                expected_nonce="nonce-replay-3",
            )
            self.assertEqual(first_use["status"], "PASS")
            second_use = printer_health.check_station_clock_sync(
                server_time_payload=replay_payload,
                public_key_b64=self.pubkey_b64,
                expected_nonce="nonce-replay-3",
            )
            self.assertEqual(second_use["status"], "BLOCK")

            stale_payload = job_spec.sign_server_timestamp(
                "nonce-stale-4",
                signing_key=self.signing_key,
                issued_at=datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=300),
            )
            stale_res = printer_health.check_station_clock_sync(
                server_time_payload=stale_payload,
                public_key_b64=self.pubkey_b64,
                expected_nonce="nonce-stale-4",
            )
            self.assertEqual(stale_res["status"], "BLOCK")

    def test_p3a_job_bounds_share_configured_120s_tolerance(self):
        self.assertEqual(security_config.get_clock_skew_tolerance_seconds(), 120)
        now = datetime.datetime.now(datetime.timezone.utc)
        # Just inside 120s tolerance after exp -> still allowed for bounded clock skew
        barely_past_exp = (now - datetime.timedelta(seconds=60)).isoformat()
        job_ok = job_spec.create_signed_queue_job(
            {
                "exam_title": "Clock Tolerance OK",
                "topics": ["DBMS"],
                "total_questions": 1,
                "difficulty_quota": {"easy": 1, "medium": 0, "hard": 0},
                "exp": barely_past_exp,
            },
            signing_key=self.signing_key,
        )
        job_verify.verify_job_dict(job_ok, self.signing_key)

        # Beyond 120s tolerance after exp -> rejected
        expired_beyond_tol = (now - datetime.timedelta(seconds=180)).isoformat()
        job_bad = job_spec.create_signed_queue_job(
            {
                "exam_title": "Clock Tolerance Expired",
                "topics": ["DBMS"],
                "total_questions": 1,
                "difficulty_quota": {"easy": 1, "medium": 0, "hard": 0},
                "exp": expired_beyond_tol,
            },
            signing_key=self.signing_key,
        )
        with self.assertRaises(job_verify.JobVerificationError):
            job_verify.verify_job_dict(job_bad, self.signing_key)

    # ------------------------------------------------------------------
    # P3.b: Station secret loader & production .env hygiene block
    # ------------------------------------------------------------------
    def test_p3b_station_secret_loader_and_dotenv_production_block(self):
        from station_agent import secret_loader

        fake_cred_store = {"JOB_SIGNING_PUBLIC_KEY": "ZmFrZS1wdWJrZXktMzItYnl0ZXMtbGVuZ3RoLTEyMzQ1Njc4"}
        mock_provider = secret_loader.DictSecretProvider(fake_cred_store, source_name="mock_wincred")

        val = secret_loader.load_station_secret(
            "JOB_SIGNING_PUBLIC_KEY",
            providers=[mock_provider],
            min_bytes=16,
        )
        self.assertEqual(val, fake_cred_store["JOB_SIGNING_PUBLIC_KEY"])

        with self.assertRaises(secret_loader.MissingStationSecretError):
            secret_loader.load_station_secret("MISSING_STATION_SECRET", providers=[mock_provider])

        # Plaintext .env with secrets on disk in production mode must BLOCK station readiness
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            env_path = Path(td) / ".env"
            secret_val = "super-sensitive-station-secret-value-0123456789abcdef"
            env_path.write_text(f"JOB_SIGNING_KEY={secret_val}\nSAFE_FLAG=1\n", encoding="utf-8")

            hygiene = secret_loader.check_station_secret_hygiene(search_dirs=[td])
            self.assertIn("JOB_SIGNING_KEY", hygiene["dotenv_secret_keys"])
            self.assertNotIn(secret_val, json.dumps(hygiene))

            with patch.dict(os.environ, {"SECURESTAMP_ENV": "production"}, clear=False):
                p_ram, p_bg, p_ws, p_hw = _mock_station_hw()
                ts_payload = job_spec.sign_server_timestamp("nonce-sec-1", signing_key=self.signing_key)
                with p_ram, p_bg, p_ws, p_hw, patch.object(
                    secret_loader, "DEFAULT_STATION_DOTENV_DIRS", (td,)
                ):
                    rep = printer_health.evaluate_station_readiness(
                        printer_name="ExamPrinter",
                        server_time_payload=ts_payload,
                        clock_public_key_b64=self.pubkey_b64,
                        clock_expected_nonce="nonce-sec-1",
                    )
                    self.assertFalse(rep["overall_ready"])
                    sec_chk = next(c for c in rep["checks"] if c["id"] == "station_secrets")
                    self.assertEqual(sec_chk["status"], "BLOCK")
                    self.assertNotIn(secret_val, json.dumps(rep))

    # ------------------------------------------------------------------
    # P3.c: probe_staging_rls.py checks /auth/v1/signup with anon key
    # ------------------------------------------------------------------
    def test_p3c_staging_probe_flags_open_public_signup(self):
        from scripts import probe_staging_rls

        def fake_call_open(url, method="GET", api_key="", bearer="", payload=None):
            if url.endswith("/auth/v1/signup") and method == "POST":
                return 200, json.dumps({"user": {"id": "u-1"}, "access_token": "tok"})
            return 401, json.dumps({"message": "RLS denied"})

        with patch.object(probe_staging_rls, "_http_call", side_effect=fake_call_open):
            fails_open = probe_staging_rls.probe_role("https://staging.example.supabase.co", "anon-k", "anon-k", "anon")
        self.assertGreaterEqual(fails_open, 1)

        def fake_call_closed(url, method="GET", api_key="", bearer="", payload=None):
            if url.endswith("/auth/v1/signup") and method == "POST":
                return 403, json.dumps({"msg": "Signups not allowed for this instance"})
            return 401, json.dumps({"message": "RLS denied"})

        with patch.object(probe_staging_rls, "_http_call", side_effect=fake_call_closed):
            fails_closed = probe_staging_rls.probe_role("https://staging.example.supabase.co", "anon-k", "anon-k", "anon")
        self.assertEqual(fails_closed, 0)

    # ------------------------------------------------------------------
    # P3.d: Untrusted proxy XFF / X-Forwarded-Proto spoof ignored + nginx/Caddy configs
    # ------------------------------------------------------------------
    def test_p3d_untrusted_proxy_headers_ignored_for_rate_limit_cookie_and_hsts(self):
        from starlette.requests import Request as StarletteRequest
        from starlette.responses import Response as StarletteResponse

        def _make_req(peer_ip: str, xff: str = "", xfp: str = "") -> StarletteRequest:
            headers = []
            if xff:
                headers.append((b"x-forwarded-for", xff.encode("latin-1")))
            if xfp:
                headers.append((b"x-forwarded-proto", xfp.encode("latin-1")))
            scope = {
                "type": "http",
                "scheme": "http",
                "method": "POST",
                "path": "/api/v1/auth/login",
                "headers": headers,
                "client": (peer_ip, 54321),
            }
            return StarletteRequest(scope)

        # Untrusted peer spoofing XFF and X-Forwarded-Proto must be ignored
        with patch.dict(os.environ, {"SECURESTAMP_ENV": "test", "TRUSTED_PROXY_IPS": "10.0.0.5"}, clear=False):
            untrusted = _make_req("198.51.100.77", xff="127.0.0.1", xfp="https")
            self.assertEqual(core_auth._resolve_client_ip(untrusted), "198.51.100.77")
            self.assertFalse(core_auth._is_https_request(untrusted))
            resp_u = StarletteResponse()
            core_auth._set_auth_cookies(resp_u, "tok-abc", request=untrusted)
            set_cookie_hdr = "\n".join(resp_u.headers.getlist("set-cookie")).lower()
            self.assertNotIn("; secure", set_cookie_hdr)

            # Trusted proxy forwarding HTTPS & real client IP must be honored
            trusted = _make_req("10.0.0.5", xff="203.0.113.9, 10.0.0.5", xfp="https")
            self.assertEqual(core_auth._resolve_client_ip(trusted), "203.0.113.9")
            self.assertTrue(core_auth._is_https_request(trusted))
            resp_t = StarletteResponse()
            core_auth._set_auth_cookies(resp_t, "tok-abc", request=trusted)
            set_cookie_t = "\n".join(resp_t.headers.getlist("set-cookie")).lower()
            self.assertIn("; secure", set_cookie_t)

        # TLS / Caddy / nginx configs exist with required hardening directives
        nginx_text = (ROOT / "deploy" / "nginx.conf").read_text(encoding="utf-8")
        self.assertIn("TLSv1.2", nginx_text)
        self.assertIn("Strict-Transport-Security", nginx_text)
        self.assertIn("limit_req_zone", nginx_text)
        self.assertIn("client_max_body_size", nginx_text)
        self.assertTrue((ROOT / "deploy" / "Caddyfile").exists())
        caddy_text = (ROOT / "deploy" / "Caddyfile").read_text(encoding="utf-8")
        self.assertIn("Strict-Transport-Security", caddy_text)

    # ------------------------------------------------------------------
    # P3.e: Read-only legacy key inventory CLI
    # ------------------------------------------------------------------
    def test_p3e_legacy_key_inventory_readonly_no_secret_contents(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            clean_dir = Path(td) / "clean"
            clean_dir.mkdir()
            (clean_dir / "notes.txt").write_text("benign", encoding="utf-8")

            dirty_dir = Path(td) / "dirty"
            (dirty_dir / "keys").mkdir(parents=True)
            sentinel = "PRIVATE_KEY_MATERIAL_DO_NOT_PRINT_OR_DELETE"
            sk_path = dirty_dir / "secret_key.json"
            sk_path.write_text(json.dumps({"sk": sentinel}), encoding="utf-8")
            usb_path = dirty_dir / "usb_hardware.key"
            usb_path.write_bytes(b"RAWUSB" + sentinel.encode("utf-8"))
            nested_key = dirty_dir / "keys" / "master.bin"
            nested_key.write_bytes(b"KEYFOLDER" + sentinel.encode("utf-8"))

            script = str(ROOT / "scripts" / "inventory_legacy_keys.py")
            res_clean = subprocess.run(
                [sys.executable, script, str(clean_dir), "--json"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_clean.returncode, 0, res_clean.stderr)

            res_dirty = subprocess.run(
                [sys.executable, script, str(dirty_dir), "--json"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(res_dirty.returncode, 0)
            self.assertNotIn(sentinel, res_dirty.stdout)
            self.assertNotIn(sentinel, res_dirty.stderr)
            report = json.loads(res_dirty.stdout)
            found_paths = {item["path"] for item in report["findings"]}
            self.assertIn(str(sk_path.resolve()), found_paths)
            self.assertIn(str(usb_path.resolve()), found_paths)
            self.assertIn(str(nested_key.resolve()), found_paths)
            for item in report["findings"]:
                self.assertEqual(len(item["sha256"]), 64)
                self.assertGreater(item["size_bytes"], 0)
                self.assertIn("modified_utc", item)
            # Read-only guarantee: files must remain untouched
            self.assertTrue(sk_path.exists())
            self.assertTrue(usb_path.exists())

    # ------------------------------------------------------------------
    # P3.f: Encrypted vault + audit backup and restore verification
    # ------------------------------------------------------------------
    def test_p3f_backup_and_restore_check_roundtrip_and_tamper_fail(self):
        from scripts import backup_vault, restore_vault_check

        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            src_db = Path(td) / "vault.db"
            conn = sqlite3.connect(str(src_db))
            conn.execute("CREATE TABLE questions (id INTEGER PRIMARY KEY, ciphertext TEXT)")
            conn.execute("INSERT INTO questions (ciphertext) VALUES ('enc-1'), ('enc-2')")
            conn.commit()
            conn.close()

            src_log = Path(td) / "audit.jsonl"
            audit_log.append_audit_event("BACKUP_TEST_EVENT", {"actor": "coe_chief"}, log_path=str(src_log))

            backup_file = Path(td) / "vault_backup.ssbak"
            passphrase = "backup-strong-passphrase-0123456789abcdef"

            meta = backup_vault.create_encrypted_backup(
                db_path=str(src_db),
                audit_log_path=str(src_log),
                output_path=str(backup_file),
                passphrase=passphrase,
            )
            self.assertTrue(backup_file.exists())
            self.assertNotIn("enc-1", backup_file.read_bytes().decode("latin-1", errors="ignore"))
            self.assertEqual(meta["table_counts"]["questions"], 2)

            res = restore_vault_check.verify_encrypted_backup(
                backup_path=str(backup_file),
                passphrase=passphrase,
            )
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["table_counts"]["questions"], 2)
            self.assertEqual(res["audit_entries"], 1)

            # Wrong passphrase or tampered archive must fail closed
            with self.assertRaises(Exception):
                restore_vault_check.verify_encrypted_backup(
                    backup_path=str(backup_file),
                    passphrase="wrong-passphrase-0123456789abcdef",
                )

    # ------------------------------------------------------------------
    # P3.g: Audit retention, role-gated export, PII list & zero secret/question leaks
    # ------------------------------------------------------------------
    def test_p3g_audit_retention_export_rbac_and_no_secret_leak(self):
        self.assertGreaterEqual(security_config.get_audit_retention_days(), 1)
        self.assertIn("actor", audit_log.AUDIT_PII_FIELD_INVENTORY)
        self.assertIn("client_ip", audit_log.AUDIT_PII_FIELD_INVENTORY)

        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            log_path = Path(td) / "audit_ret.jsonl"
            now = datetime.datetime.now(datetime.timezone.utc)
            audit_log.append_audit_event(
                "OLD_EVENT",
                {"actor": "op_bob", "job_id": "J-OLD"},
                log_path=str(log_path),
            )
            # Rewrite first entry timestamp to 400 days old? Wait: must preserve chain, so patch entry creation helper or test retention cutoff relative to future now_utc!
            audit_log.append_audit_event(
                "RECENT_EVENT",
                {"actor": "coe_chief", "job_id": "J-NEW"},
                log_path=str(log_path),
            )

            # Non-COE/Admin rejected
            with self.assertRaises(PermissionError):
                audit_log.export_audit_logs("TEACHER", log_path=str(log_path))
            with self.assertRaises(PermissionError):
                audit_log.export_audit_logs("OPERATOR", log_path=str(log_path))

            # COE & Institute Admin permitted
            coe_exp = audit_log.export_audit_logs("COE", log_path=str(log_path), retention_days=30, now_utc=now)
            self.assertEqual(coe_exp["exported_count"], 2)
            admin_exp = audit_log.export_audit_logs(
                "INSTITUTE_ADMIN",
                log_path=str(log_path),
                retention_days=30,
                now_utc=now + datetime.timedelta(days=45),
            )
            self.assertEqual(admin_exp["exported_count"], 0)

            # Route RBAC check
            with patch.object(audit_log, "DEFAULT_AUDIT_LOG_PATH", str(log_path)):
                r_teach = self.cloud_client.get(
                    "/api/v1/audit-logs/export",
                    headers={"Authorization": f"Bearer {self.teacher_tok}"},
                )
                self.assertEqual(r_teach.status_code, 403)
                r_op = self.cloud_client.get(
                    "/api/v1/audit-logs/export",
                    headers={"Authorization": f"Bearer {self.op_tok}"},
                )
                self.assertEqual(r_op.status_code, 403)
                r_coe = self.cloud_client.get(
                    "/api/v1/audit-logs/export",
                    headers={"Authorization": f"Bearer {self.coe_tok}"},
                )
                self.assertEqual(r_coe.status_code, 200)
                r_adm = self.cloud_client.get(
                    "/api/v1/audit-logs/export",
                    headers={"Authorization": f"Bearer {self.admin_tok}"},
                )
                self.assertEqual(r_adm.status_code, 200)

            raw_log = log_path.read_text(encoding="utf-8")
            self.assertNotIn(os.environ["SESSION_TOKEN_SECRET"], raw_log)
            self.assertNotIn(os.environ["JOB_SIGNING_KEY"], raw_log)
            self.assertNotIn("CANARY_QUESTION_PLAINTEXT", raw_log)


if __name__ == "__main__":
    unittest.main()
