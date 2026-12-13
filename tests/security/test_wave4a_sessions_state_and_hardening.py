"""
Wave 4a Security & Operational Hardening Tests:
- R-02: HttpOnly + SameSite=Strict cookie sessions, CSRF protection, refresh rotation & logout token_version revocation
- Section 5 / 10: Desktop-only station identity enforcement (X-Client-Target=web block, X-Station-Token verification, bound security-violation strikes)
- S-M1 / S12: Persistent SQLite strikes, print progress & consumed previews across restarts; prod preview lock
- S-M2: Refusal of SUPABASE_ANON_KEY fallback in server._create_supabase_client
- Section 5: GLM_OCR_ENDPOINT SSRF allowlist, HTTP security headers, /health/live + /health/ready, route-auth CI walk
"""

import json
import os
import subprocess
import sys
import unittest
from unittest.mock import patch

from tests.offline_guard import TEST_SECRETS, enforce_offline_env, isolated_storage_context

enforce_offline_env()

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

import glm_ocr  # noqa: E402
import server  # noqa: E402
from encryption_engine import crypto_core  # noqa: E402
from scripts import verify_route_auth  # noqa: E402


class TestWave4aSessionsStateAndHardening(unittest.TestCase):
    def test_route_auth_ci_gate_passes(self):
        self.assertEqual(verify_route_auth.check_all_routes(), 0)

    def test_cookie_sessions_csrf_refresh_and_logout_revocation(self):
        with isolated_storage_context():
            server._ensure_rbac_sqlite_tables()
            server._db_upsert_institute_user({
                "username": "coe_cookie",
                "full_name": "COE Cookie",
                "role": "COE",
                "department_code": "EXAM_CELL",
                "password_hash": server.hash_operator_password("StrongCoePass!2026"),
                "is_active": True,
                "token_version": 1,
            })
            client = TestClient(server.app)
            r_login = client.post(
                "/api/v1/auth/login",
                json={"username": "coe_cookie", "password": "StrongCoePass!2026", "expected_role": "COE"},
            )
            self.assertEqual(r_login.status_code, 200)
            self.assertIn(server.SESSION_COOKIE_NAME, r_login.cookies)
            self.assertIn(server.CSRF_COOKIE_NAME, r_login.cookies)
            set_cookies = " | ".join(r_login.headers.get_list("set-cookie")).lower()
            self.assertIn("httponly", set_cookies)
            self.assertIn("samesite=strict", set_cookies)

            # Security headers check (nosniff, X-Frame-Options, Referrer-Policy, Cache-Control)
            self.assertEqual(r_login.headers.get("X-Content-Type-Options"), "nosniff")
            self.assertEqual(r_login.headers.get("X-Frame-Options"), "DENY")
            self.assertEqual(r_login.headers.get("Referrer-Policy"), "no-referrer")
            self.assertIn("no-store", r_login.headers.get("Cache-Control", ""))

            # GET /api/v1/auth/me succeeds with HttpOnly cookie only (no Authorization header)
            r_me = client.get("/api/v1/auth/me")
            self.assertEqual(r_me.status_code, 200)
            self.assertEqual(r_me.json()["username"], "coe_cookie")

            # Mutating POST via cookie WITHOUT X-CSRF-Token must fail 403
            r_no_csrf = client.post("/api/v1/auth/refresh")
            self.assertEqual(r_no_csrf.status_code, 403)

            # Mutating POST WITH matching X-CSRF-Token succeeds and rotates token
            csrf_val = client.cookies.get(server.CSRF_COOKIE_NAME)
            r_ref = client.post("/api/v1/auth/refresh", headers={"X-CSRF-Token": csrf_val})
            self.assertEqual(r_ref.status_code, 200)
            rotated_tok = r_ref.json()["access_token"]

            # Logout clears cookies AND bumps token_version so old Bearer token is revoked
            new_csrf = client.cookies.get(server.CSRF_COOKIE_NAME)
            r_out = client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": new_csrf})
            self.assertEqual(r_out.status_code, 200)
            r_stale = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {rotated_tok}"})
            self.assertEqual(r_stale.status_code, 401)

    def test_station_identity_and_persistent_strikes_progress_previews(self):
        with isolated_storage_context():
            server._ensure_rbac_sqlite_tables()
            server._db_upsert_institute_user({
                "username": "coe_st",
                "full_name": "COE Station",
                "role": "COE",
                "department_code": "EXAM_CELL",
                "password_hash": server.hash_operator_password("StrongCoePass!2026"),
                "is_active": True,
                "token_version": 1,
            })
            server._db_create_operator(
                "op_st",
                "Station Op",
                server.hash_operator_password("StrongOpPass!2026"),
            )
            pk, sk_buf = crypto_core.mlkem_keygen()
            crypto_core.scrub_bytearray(sk_buf)
            import base64
            pk_b64 = base64.b64encode(pk).decode("ascii")

            client = TestClient(server.app)
            op_tok = server.create_operator_token("op_st", "Station Op", token_version=1)

            # Enroll station -> returns signed X-Station-Token
            r_enroll = client.post(
                "/api/v1/stations/enroll",
                headers={"Authorization": f"Bearer {op_tok}"},
                json={"station_id": "DESK-01", "mlkem_public_key_b64": pk_b64},
            )
            self.assertEqual(r_enroll.status_code, 200)
            st_token = r_enroll.json().get("station_token")
            self.assertTrue(st_token)

            # Plain web client header blocked cleanly even with valid operator JWT
            r_web = client.get(
                "/api/v1/operator/printers",
                headers={"Authorization": f"Bearer {op_tok}", "X-Client-Target": "web"},
            )
            self.assertEqual(r_web.status_code, 403)

            # REQUIRE_STATION_IDENTITY=1 blocks missing X-Station-Token and allows enrolled one
            with patch.dict(os.environ, {"REQUIRE_STATION_IDENTITY": "1"}):
                r_no_st = client.get(
                    "/api/v1/operator/printers",
                    headers={"Authorization": f"Bearer {op_tok}"},
                )
                self.assertEqual(r_no_st.status_code, 403)

                r_ok_st = client.get(
                    "/api/v1/operator/printers",
                    headers={"Authorization": f"Bearer {op_tok}", "X-Station-Token": st_token},
                )
                self.assertEqual(r_ok_st.status_code, 200)

                # Persistent strikes across simulated server restart (clear RAM cache!)
                for _ in range(3):
                    r_v = client.post(
                        "/api/v1/operator/security-violation",
                        headers={"Authorization": f"Bearer {op_tok}", "X-Station-Token": st_token},
                        json={"violation_type": "TAB_SWITCH", "job_id": "JOB-1"},
                    )
                    self.assertEqual(r_v.status_code, 200)
                server._OPERATOR_VIOLATION_CACHE.clear()
                r_v4 = client.post(
                    "/api/v1/operator/security-violation",
                    headers={"Authorization": f"Bearer {op_tok}", "X-Station-Token": st_token},
                    json={"violation_type": "TAB_SWITCH", "job_id": "JOB-1"},
                )
                self.assertEqual(r_v4.status_code, 200)
                self.assertTrue(r_v4.json()["account_disabled"])

            # Persistent print progress survives RAM cache wipe
            server._update_live_progress("JOB-PROG-1", status="PRINTING_IN_PROGRESS", copies_completed=2, copies_requested=5)
            server._LIVE_PRINT_PROGRESS.clear()
            loaded_prog = server._load_persisted_live_progress("JOB-PROG-1")
            self.assertEqual(loaded_prog.get("copies_completed"), 2)

            # S12: Production disables preview even when ALLOW_TEST_PAPER_PREVIEW=1
            with patch.dict(os.environ, {"ALLOW_TEST_PAPER_PREVIEW": "1", "SECURESTAMP_ENV": "production"}):
                self.assertFalse(server._is_test_paper_preview_enabled())

    def test_ssrf_allowlist_health_probes_and_no_anon_supabase(self):
        # GLM OCR SSRF allowlist
        self.assertEqual(glm_ocr.validate_glm_endpoint_url("http://127.0.0.1:11434"), "http://127.0.0.1:11434")
        with self.assertRaises(ValueError):
            glm_ocr.validate_glm_endpoint_url("http://169.254.169.254/latest/meta-data/")
        with self.assertRaises(ValueError):
            glm_ocr.validate_glm_endpoint_url("https://evil.attacker.example/v1")

        # S-M2: _create_supabase_client refuses anon-only configuration
        with patch.dict(
            os.environ,
            {
                "SUPABASE_URL": "https://example.supabase.co",
                "SUPABASE_SERVICE_KEY": "",
                "SUPABASE_KEY": "",
                "SUPABASE_ANON_KEY": "anon-key-only",
            },
        ):
            with self.assertRaises(RuntimeError):
                server._create_supabase_client()

        with isolated_storage_context():
            client = TestClient(server.app)
            self.assertEqual(client.get("/api/v1/health/live").status_code, 200)
            self.assertEqual(client.get("/api/v1/health/ready").status_code, 200)


if __name__ == "__main__":
    unittest.main(verbosity=2)
