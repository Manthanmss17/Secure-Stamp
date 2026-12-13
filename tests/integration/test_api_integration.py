"""Integration tests for FastAPI canonical /api/v1 routes and SQLite WAL persistence."""

import unittest

from tests.offline_guard import enforce_offline_env, isolated_storage_context

enforce_offline_env()

from fastapi.testclient import TestClient  # noqa: E402
from backend.app import main as backend_main  # noqa: E402


class TestApiIntegration(unittest.TestCase):
    def test_health_and_auth_session_lifecycle(self):
        with isolated_storage_context():
            srv = backend_main._legacy_server
            srv._ensure_rbac_sqlite_tables()
            srv._db_upsert_institute_user({
                "username": "coe_integ",
                "full_name": "COE Integration",
                "role": "COE",
                "department_code": "EXAM_CELL",
                "password_hash": srv.hash_operator_password("StrongCoePass!2026"),
                "is_active": True,
                "token_version": 1,
            })
            client = TestClient(backend_main.app)
            self.assertEqual(client.get("/api/v1/health/live").status_code, 200)
            r_login = client.post(
                "/api/v1/auth/login",
                json={"username": "coe_integ", "password": "StrongCoePass!2026", "expected_role": "COE"},
            )
            self.assertEqual(r_login.status_code, 200)
            self.assertEqual(client.get("/api/v1/auth/me").json()["username"], "coe_integ")


if __name__ == "__main__":
    unittest.main()
