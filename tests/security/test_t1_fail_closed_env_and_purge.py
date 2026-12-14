"""
T1 Regression Tests (Prompt v5):
1. Fail-closed environment defaults: unset, empty, mixed-case, and misspelled
   SECURESTAMP_ENV / SECURESTAMP_DEPLOYMENT_MODE must default to production-safe
   behavior; only explicit development/dev/test relaxes dev/test flags.
2. Bulk forensic purge replacement: rejects header-only X-Confirm-Purge-All,
   requires COE password re-entry + single-use challenge token, writes audit
   event BEFORE deletion (fail-closed if audit fails), and blocks web session
   purge without challenge+password.
"""

import json
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tests.offline_guard import TEST_SECRETS, enforce_offline_env, isolated_storage_context  # noqa: E402

enforce_offline_env()

import audit_log  # noqa: E402
import security_config  # noqa: E402
import server  # noqa: E402
from backend.app import main as backend_main  # noqa: E402
from encryption_engine import crypto_core  # noqa: E402
from fingerprinting import fingerprint_registry, text_watermark  # noqa: E402


UNSAFE_ENV_INPUTS = [
    None,
    "",
    "   ",
    "PRODUCTION",
    "Production",
    "producton",
    "prod",
    "staging",
    "develop",
    "local",
]


class TestT1FailClosedEnvAndPurge(unittest.TestCase):
    def _env_with(self, env_val, **extra):
        env = dict(TEST_SECRETS)
        if env_val is None:
            env.pop("SECURESTAMP_ENV", None)
        else:
            env["SECURESTAMP_ENV"] = env_val
        env.pop("SECURESTAMP_DEPLOYMENT_MODE", None)
        env.update(extra)
        return env

    def test_unset_empty_typo_env_defaults_to_production_safe(self):
        for val in UNSAFE_ENV_INPUTS:
            with self.subTest(securstamp_env=val):
                env = self._env_with(
                    val,
                    ALLOW_UNAUDITED_KYBER_PY="1",
                    ENABLE_EXPERIMENTAL_TEXT_WATERMARK="0",
                    ALLOW_TEST_PAPER_PREVIEW="1",
                )
                env.pop("CORS_ALLOWED_ORIGINS", None)
                env.pop("REQUIRE_STATION_IDENTITY", None)
                with patch.dict(os.environ, env, clear=True):
                    self.assertTrue(security_config.is_production_mode())
                    self.assertFalse(security_config.is_non_production_env())
                    self.assertEqual(security_config.get_cors_allowed_origins(), [])
                    self.assertTrue(security_config.is_cloud_deployment_mode())
                    self.assertFalse(server._is_test_paper_preview_enabled())
                    self.assertFalse(text_watermark.is_experimental_text_watermark_enabled(explicit_flag=True))
                    with patch.object(crypto_core, "_HAS_LIBOQS", False):
                        with self.assertRaises(RuntimeError):
                            crypto_core.require_audited_mlkem_backend()

    def test_explicit_development_and_test_allow_dev_flags(self):
        for val in ("development", "Development", "dev", "TEST"):
            with self.subTest(securstamp_env=val):
                env = self._env_with(
                    val,
                    ALLOW_UNAUDITED_KYBER_PY="1",
                    ENABLE_EXPERIMENTAL_TEXT_WATERMARK="0",
                    ALLOW_TEST_PAPER_PREVIEW="1",
                )
                env.pop("CORS_ALLOWED_ORIGINS", None)
                with patch.dict(os.environ, env, clear=True):
                    self.assertFalse(security_config.is_production_mode())
                    self.assertTrue(security_config.is_non_production_env())
                    self.assertTrue(server._is_test_paper_preview_enabled())
                    self.assertTrue(text_watermark.is_experimental_text_watermark_enabled(explicit_flag=True))
                    self.assertIn("http://localhost:5173", security_config.get_cors_allowed_origins())
                    with patch.object(crypto_core, "_HAS_LIBOQS", False):
                        self.assertEqual(crypto_core.require_audited_mlkem_backend(), "kyber_py")

    def test_unset_and_typo_deployment_mode_fail_closed_when_env_unset(self):
        for dep in (None, "", "  ", "cloudd", "staton", "unknown"):
            with self.subTest(dep_mode=dep):
                env = self._env_with(None)
                if dep is not None:
                    env["SECURESTAMP_DEPLOYMENT_MODE"] = dep
                with patch.dict(os.environ, env, clear=True):
                    self.assertTrue(security_config.is_cloud_deployment_mode())

    def test_unset_env_enforces_secure_cookie_hsts_station_identity_and_csrf_origin(self):
        with isolated_storage_context():
            server._ensure_rbac_sqlite_tables()
            coe_pw = server.hash_operator_password("StrongCoePass!2026")
            op_pw = server.hash_operator_password("StrongOpPass!2026")
            server._db_upsert_institute_user({
                "username": "coe_t1",
                "full_name": "COE T1",
                "role": "COE",
                "department_code": "EXAM",
                "password_hash": coe_pw,
                "is_active": True,
                "token_version": 1,
            })
            server._db_upsert_institute_user({
                "username": "op_t1",
                "full_name": "Op T1",
                "role": "PRINT_OPERATOR",
                "department_code": "PRINT",
                "password_hash": op_pw,
                "is_active": True,
                "token_version": 1,
            })
            server._db_create_operator("op_t1", "Op T1", op_pw)

            client = TestClient(backend_main.app)
            for val in (None, "", "producton", "Staging"):
                with self.subTest(securstamp_env=val):
                    env = self._env_with(val, SECURESTAMP_DEPLOYMENT_MODE="station")
                    env.pop("REQUIRE_STATION_IDENTITY", None)
                    with patch.dict(os.environ, env, clear=True):
                        r_login = client.post(
                            "/api/v1/auth/login",
                            json={"username": "coe_t1", "password": "StrongCoePass!2026"},
                        )
                        self.assertEqual(r_login.status_code, 200)
                        set_cookies = " ".join(r_login.headers.get_list("set-cookie"))
                        self.assertIn("Secure", set_cookies)
                        self.assertIn("HttpOnly", set_cookies)
                        self.assertIn("strict", set_cookies.lower())
                        self.assertIn("strict-transport-security", {k.lower() for k in r_login.headers.keys()})

                        # Foreign localhost dev origin must be rejected when env unset/typoed
                        coe_tok = server.create_role_token("coe_t1", "COE", "COE T1", token_version=1)
                        r_csrf = client.post(
                            "/api/v1/forensics/purge-challenge",
                            json={"password": "StrongCoePass!2026", "verification_status": ""},
                            headers={"Authorization": f"Bearer {coe_tok}", "Origin": "http://localhost:5173"},
                        )
                        self.assertEqual(r_csrf.status_code, 403)

                        # Station identity must be required when SECURESTAMP_ENV is unset/typoed
                        op_tok = server.create_operator_token("op_t1", "Op T1", token_version=1)
                        r_op = client.get("/api/v1/operator/jobs", headers={"Authorization": f"Bearer {op_tok}"})
                        self.assertEqual(r_op.status_code, 403)

    def test_bulk_forensic_purge_requires_password_and_one_time_token_and_audits_first(self):
        with isolated_storage_context() as tmpdir:
            server._ensure_rbac_sqlite_tables()
            coe_pw = server.hash_operator_password("StrongCoePurge!2026")
            teacher_pw = server.hash_operator_password("StrongTeach!2026")
            server._db_upsert_institute_user({
                "username": "coe_purge",
                "full_name": "COE Purge",
                "role": "COE",
                "department_code": "EXAM",
                "password_hash": coe_pw,
                "is_active": True,
                "token_version": 1,
            })
            server._db_upsert_institute_user({
                "username": "teach_purge",
                "full_name": "Teach Purge",
                "role": "TEACHER",
                "department_code": "CSE",
                "password_hash": teacher_pw,
                "is_active": True,
                "token_version": 1,
            })

            fingerprint_registry.save_forensic_investigation(
                {
                    "investigation_id": "INV-AABBCCDD1122",
                    "uploaded_file_reference": "ref-test.pdf",
                    "original_filename": "test.pdf",
                    "file_type": "pdf",
                    "page_count": 1,
                    "matched_batch_id": "BATCH-1",
                    "verification_status": "VERIFIED",
                    "confidence_score": 0.91,
                    "investigator_id": "coe_purge",
                    "report_payload": {"status": "VERIFIED"},
                    "created_at": "2026-12-14T00:00:00Z",
                },
                [],
                db_path=server.VAULT_DB_PATH,
            )

            client = TestClient(backend_main.app)
            coe_tok = server.create_role_token("coe_purge", "COE", "COE Purge", token_version=1)
            teach_tok = server.create_role_token("teach_purge", "TEACHER", "Teach Purge", token_version=1)
            coe_hdr = {"Authorization": f"Bearer {coe_tok}"}

            # 1. Header-only X-Confirm-Purge-All must be rejected; DB untouched
            r_legacy = client.request(
                "DELETE",
                "/api/v1/forensics",
                headers={**coe_hdr, "X-Confirm-Purge-All": "CONFIRM_PURGE_ALL"},
            )
            self.assertIn(r_legacy.status_code, (400, 403, 422))
            self.assertIsNotNone(fingerprint_registry.get_forensic_investigation("INV-AABBCCDD1122", db_path=server.VAULT_DB_PATH))

            # 2. Challenge rejects non-COE and wrong password
            r_ch_teach = client.post(
                "/api/v1/forensics/purge-challenge",
                json={"password": "StrongCoePurge!2026"},
                headers={"Authorization": f"Bearer {teach_tok}"},
            )
            self.assertEqual(r_ch_teach.status_code, 403)
            r_ch_badpw = client.post(
                "/api/v1/forensics/purge-challenge",
                json={"password": "WrongPassword!"},
                headers=coe_hdr,
            )
            self.assertEqual(r_ch_badpw.status_code, 403)

            # 3. Issue valid one-time confirmation token
            r_ch_ok = client.post(
                "/api/v1/forensics/purge-challenge",
                json={"password": "StrongCoePurge!2026", "verification_status": ""},
                headers=coe_hdr,
            )
            self.assertEqual(r_ch_ok.status_code, 200)
            tok = r_ch_ok.json().get("confirmation_token")
            self.assertTrue(tok and len(tok) >= 32)

            # 4. Web session without token/password rejected
            r_web_no_auth = client.request(
                "DELETE",
                "/api/v1/forensics",
                headers={**coe_hdr, "X-Client-Target": "web", "X-Confirm-Purge-All": "CONFIRM_PURGE_ALL"},
            )
            self.assertIn(r_web_no_auth.status_code, (400, 403, 422))

            # 5. Wrong password on DELETE rejected and does NOT consume the record
            r_del_badpw = client.request(
                "DELETE",
                "/api/v1/forensics",
                json={"password": "WrongPassword!", "confirmation_token": tok},
                headers=coe_hdr,
            )
            self.assertEqual(r_del_badpw.status_code, 403)

            # 6. Audit write happens BEFORE deletion (fail-closed if audit fails)
            call_order = []
            orig_clear = fingerprint_registry.clear_forensic_investigations
            orig_audit = audit_log.append_audit_event

            def _wrapped_audit(event_type, payload, **kw):
                call_order.append(("audit", event_type))
                return orig_audit(event_type, payload, **kw)

            def _wrapped_clear(*args, **kwargs):
                call_order.append(("clear", None))
                return orig_clear(*args, **kwargs)

            with patch.object(audit_log, "append_audit_event", side_effect=RuntimeError("disk full")):
                r_fail_closed = client.request(
                    "DELETE",
                    "/api/v1/forensics",
                    json={"password": "StrongCoePurge!2026", "confirmation_token": tok},
                    headers=coe_hdr,
                )
                self.assertEqual(r_fail_closed.status_code, 500)
                self.assertIsNotNone(
                    fingerprint_registry.get_forensic_investigation("INV-AABBCCDD1122", db_path=server.VAULT_DB_PATH)
                )

            # Issue a fresh token after consumed-on-attempt failure above, then verify audit-before-delete order
            r_ch_2 = client.post(
                "/api/v1/forensics/purge-challenge",
                json={"password": "StrongCoePurge!2026", "verification_status": ""},
                headers=coe_hdr,
            )
            self.assertEqual(r_ch_2.status_code, 200)
            tok2 = r_ch_2.json()["confirmation_token"]

            with patch.object(audit_log, "append_audit_event", side_effect=_wrapped_audit), patch.object(
                fingerprint_registry, "clear_forensic_investigations", side_effect=_wrapped_clear
            ):
                r_ok = client.request(
                    "DELETE",
                    "/api/v1/forensics",
                    json={"password": "StrongCoePurge!2026", "confirmation_token": tok2},
                    headers={**coe_hdr, "X-Client-Target": "web"},
                )
                self.assertEqual(r_ok.status_code, 200)
                self.assertEqual(r_ok.json().get("deleted"), 1)

            self.assertGreaterEqual(len(call_order), 2)
            self.assertEqual(call_order[0], ("audit", "FORENSIC_HISTORY_PURGE_AUTHORIZED"))
            self.assertEqual(call_order[1], ("clear", None))

            # 7. Single-use token replay fails closed
            r_replay = client.request(
                "DELETE",
                "/api/v1/forensics",
                json={"password": "StrongCoePurge!2026", "confirmation_token": tok2},
                headers=coe_hdr,
            )
            self.assertEqual(r_replay.status_code, 403)


if __name__ == "__main__":
    unittest.main()
