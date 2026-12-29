"""
Offline regression tests for single-active-session enforcement & tracking:
- Prevents simultaneous login on a second device with HTTP 409 Conflict (for Admin, COE, Teacher, Operator).
- Logs CONCURRENT_LOGIN_BLOCKED audit event on blocked attempts.
- Tracks active session metadata in `active_sessions` and exposes it (without JTI/tokens)
  at GET /api/v1/institute-admin/sessions.
- Releases session lock on Logout, Change Password, Force Logout, Deactivate, Reset Password, and Expiry.
- Updates tracked JTI atomically on token refresh (/api/v1/auth/refresh).
"""

import datetime
import sqlite3
import unittest

from tests.offline_guard import enforce_offline_env, isolated_storage_context

enforce_offline_env()

from fastapi.testclient import TestClient  # noqa: E402

import server  # noqa: E402
from backend.app.core import runtime as rt  # noqa: E402


class TestSingleActiveSession(unittest.TestCase):
    def setUp(self):
        self._iso_ctx = isolated_storage_context()
        self._iso_ctx.__enter__()
        server._ensure_rbac_sqlite_tables()
        for uname, role, pw in (
            ("admin_sess", "INSTITUTE_ADMIN", "StrongAdminPass!2026#1"),
            ("coe_sess", "COE", "StrongCoePass!2026#2"),
            ("op_sess", "PRINT_OPERATOR", "StrongOpPass!2026#3"),
        ):
            server._db_upsert_institute_user({
                "username": uname,
                "full_name": uname,
                "role": role,
                "department_code": "INSTITUTE" if role == "INSTITUTE_ADMIN" else "EXAM_CELL",
                "password_hash": server.hash_operator_password(pw),
                "is_active": True,
                "token_version": 1,
                "must_change_password": False,
            })
        server._db_create_operator("op_sess", "op_sess", server.hash_operator_password("StrongOpPass!2026#3"))
        self.client = TestClient(server.app)

    def tearDown(self):
        self._iso_ctx.__exit__(None, None, None)

    def test_blocks_concurrent_admin_login_and_releases_on_logout(self):
        # PC #1 logs in as admin_sess -> 200 OK
        r1 = self.client.post(
            "/api/v1/auth/login",
            json={"username": "admin_sess", "password": "StrongAdminPass!2026#1", "expected_role": "INSTITUTE_ADMIN"},
        )
        self.assertEqual(r1.status_code, 200, r1.text)
        tok1 = r1.json()["access_token"]

        # PC #2 tries to log in as same admin_sess -> 409 Conflict!
        r2 = self.client.post(
            "/api/v1/auth/login",
            json={"username": "admin_sess", "password": "StrongAdminPass!2026#1", "expected_role": "INSTITUTE_ADMIN"},
        )
        self.assertEqual(r2.status_code, 409, r2.text)
        self.assertIn("already logged in", r2.json()["detail"].lower())

        # Active sessions list shows admin_sess without exposing JTI/tokens
        r_list = self.client.get("/api/v1/institute-admin/sessions", headers={"Authorization": f"Bearer {tok1}"})
        self.assertEqual(r_list.status_code, 200, r_list.text)
        sessions = r_list.json()["sessions"]
        self.assertEqual(len(sessions), 1)
        self.assertEqual(sessions[0]["username"], "admin_sess")
        self.assertNotIn("jti", sessions[0])
        self.assertNotIn("family_id", sessions[0])

        # PC #1 logs out -> lock cleared -> PC #2 can now log in!
        r_out = self.client.post("/api/v1/auth/logout", headers={"Authorization": f"Bearer {tok1}"})
        self.assertEqual(r_out.status_code, 200, r_out.text)

        r3 = self.client.post(
            "/api/v1/auth/login",
            json={"username": "admin_sess", "password": "StrongAdminPass!2026#1", "expected_role": "INSTITUTE_ADMIN"},
        )
        self.assertEqual(r3.status_code, 200, r3.text)

    def test_force_logout_releases_session_and_operator_login_blocked_too(self):
        r_admin = self.client.post(
            "/api/v1/auth/login",
            json={"username": "admin_sess", "password": "StrongAdminPass!2026#1", "expected_role": "INSTITUTE_ADMIN"},
        )
        admin_tok = r_admin.json()["access_token"]

        # COE logs in -> second COE login blocked
        r_coe1 = self.client.post("/api/v1/auth/login", json={"username": "coe_sess", "password": "StrongCoePass!2026#2"})
        self.assertEqual(r_coe1.status_code, 200)
        coe_tok = r_coe1.json()["access_token"]
        self.assertEqual(
            self.client.post("/api/v1/auth/login", json={"username": "coe_sess", "password": "StrongCoePass!2026#2"}).status_code,
            409,
        )

        # Admin force-logouts COE -> old token dead (401), new login allowed (200)
        r_fl = self.client.post(
            "/api/v1/institute-admin/users/coe_sess/force-logout",
            headers={"Authorization": f"Bearer {admin_tok}"},
        )
        self.assertEqual(r_fl.status_code, 200, r_fl.text)
        self.assertEqual(self.client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {coe_tok}"}).status_code, 401)
        self.assertEqual(
            self.client.post("/api/v1/auth/login", json={"username": "coe_sess", "password": "StrongCoePass!2026#2"}).status_code,
            200,
        )

        # Operator login tracks session & blocks second PC
        r_op1 = self.client.post("/api/v1/operator/login", json={"username": "op_sess", "password": "StrongOpPass!2026#3"})
        self.assertEqual(r_op1.status_code, 200)
        self.assertEqual(
            self.client.post("/api/v1/operator/login", json={"username": "op_sess", "password": "StrongOpPass!2026#3"}).status_code,
            409,
        )

    def test_expired_session_allows_relogin_and_refresh_updates_jti(self):
        r1 = self.client.post("/api/v1/auth/login", json={"username": "coe_sess", "password": "StrongCoePass!2026#2"})
        tok1 = r1.json()["access_token"]

        # Refresh rotates token and keeps active session working
        r_ref = self.client.post("/api/v1/auth/refresh", headers={"Authorization": f"Bearer {tok1}"})
        self.assertEqual(r_ref.status_code, 200, r_ref.text)
        tok2 = r_ref.json()["access_token"]
        self.assertEqual(self.client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {tok1}"}).status_code, 401)
        self.assertEqual(self.client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {tok2}"}).status_code, 200)
        # Still blocks concurrent login
        self.assertEqual(
            self.client.post("/api/v1/auth/login", json={"username": "coe_sess", "password": "StrongCoePass!2026#2"}).status_code,
            409,
        )

        # Simulate session expiry in DB -> next login succeeds cleanly
        past_iso = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=5)).isoformat()
        conn = sqlite3.connect(rt.VAULT_DB_PATH)
        conn.execute("UPDATE active_sessions SET expires_at = ? WHERE username = 'coe_sess'", (past_iso,))
        conn.commit()
        conn.close()
        self.assertEqual(
            self.client.post("/api/v1/auth/login", json={"username": "coe_sess", "password": "StrongCoePass!2026#2"}).status_code,
            200,
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
