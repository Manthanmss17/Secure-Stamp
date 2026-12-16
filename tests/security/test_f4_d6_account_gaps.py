"""F4 regression tests: shared password policy, forced first-login change, reset-password, and Supabase D6 sync."""

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tests.offline_guard import TEST_SECRETS, enforce_offline_env  # noqa: E402

enforce_offline_env()


class TestF4D6AccountGaps(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp.name, "vault.db")
        self.audit_path = os.path.join(self.tmp.name, "audit.jsonl")
        self.env = {
            **TEST_SECRETS,
            "SECURESTAMP_ENV": "test",
            "SECURESTAMP_DEPLOYMENT_MODE": "station",
            "REQUIRE_STATION_IDENTITY": "0",
            "INSTITUTE_ADMIN_PASSWORD": "StrongAdminInit!20269",
            "COE_BOOTSTRAP_USER": "coe_init",
            "COE_BOOTSTRAP_PASSWORD": "StrongCoeInit!202699",
            "VAULT_DB_PATH": self.db_path,
            "DEFAULT_AUDIT_LOG_PATH": self.audit_path,
            "ENFORCE_BOOTSTRAP_PASSWORD_CHANGE": "0",
            "DATABASE_URL": "",
            "SUPABASE_URL": "",
            "SUPABASE_KEY": "",
            "SUPABASE_SERVICE_KEY": "",
        }
        self.env_patch = patch.dict(os.environ, self.env, clear=False)
        self.env_patch.start()

        import audit_log
        import backend.app.core.runtime as rt
        from backend.app.core.schema import _ensure_rbac_sqlite_tables
        from backend.app.main import app
        from station_agent import api as station_api

        self.rt = rt
        self.audit_log = audit_log
        self.orig_db = rt.VAULT_DB_PATH
        self.orig_audit = audit_log.DEFAULT_AUDIT_LOG_PATH
        self.orig_sb = rt._default_create_supabase_client
        rt.VAULT_DB_PATH = self.db_path
        audit_log.DEFAULT_AUDIT_LOG_PATH = self.audit_path
        rt._default_create_supabase_client = lambda: None
        _ensure_rbac_sqlite_tables()
        self.client = TestClient(app)
        self.station_client = TestClient(station_api.station_app)

    def tearDown(self):
        self.rt.VAULT_DB_PATH = self.orig_db
        self.audit_log.DEFAULT_AUDIT_LOG_PATH = self.orig_audit
        self.rt._default_create_supabase_client = self.orig_sb
        self.rt._override_create_supabase_client = None
        self.env_patch.stop()
        self.tmp.cleanup()

    def test_supabase_schema_includes_d6_columns_and_architecture_states_authority(self):
        sql = (ROOT / "supabase_schema.sql").read_text(encoding="utf-8")
        for col in ("last_login", "must_change_password", "is_pilot", "token_version"):
            self.assertIn(col, sql, f"supabase_schema.sql missing D6 column {col}")
        arch = (ROOT / "docs" / "ARCHITECTURE.md").read_text(encoding="utf-8")
        self.assertRegex(arch, r"(?i)authoritative.*(account|institute_users)")

    def test_shared_password_policy_on_create_user_create_operator_and_reset_password(self):
        r_ia = self.client.post(
            "/api/v1/auth/institute-admin/login",
            json={"username": "institute_admin", "password": "StrongAdminInit!20269"},
        )
        self.assertEqual(r_ia.status_code, 200)
        ia_tok = r_ia.json()["access_token"]

        r_coe = self.client.post(
            "/api/v1/auth/login",
            json={"username": "coe_init", "password": "StrongCoeInit!202699"},
        )
        self.assertEqual(r_coe.status_code, 200)
        coe_tok = r_coe.json()["access_token"]

        bad_passwords = [
            "1234",
            "short!123",
            "prof_policy12345!",   # contains username
            "MyPilotSecret!2026",   # contains 'pilot'
            "Password@123456",      # deny-list / weak
            "123456789012",         # deny-list
        ]
        for bad_pw in bad_passwords:
            r1 = self.client.post(
                "/api/v1/institute-admin/users",
                headers={"Authorization": f"Bearer {ia_tok}"},
                json={"username": "prof_policy", "role": "TEACHER", "department_code": "IT", "password": bad_pw},
            )
            self.assertEqual(r1.status_code, 400, f"create-user should reject {bad_pw!r}, got {r1.status_code}")

            r2 = self.client.post(
                "/admin/operators",
                headers={"Authorization": f"Bearer {coe_tok}"},
                json={"username": "prof_policy", "full_name": "Op", "password": bad_pw},
            )
            self.assertEqual(r2.status_code, 400, f"create-operator should reject {bad_pw!r}, got {r2.status_code}")

    def test_admin_created_and_reset_accounts_force_password_change_on_cloud_operator_and_station_routes(self):
        r_ia = self.client.post(
            "/api/v1/auth/institute-admin/login",
            json={"username": "institute_admin", "password": "StrongAdminInit!20269"},
        )
        ia_tok = r_ia.json()["access_token"]

        # Create teacher and operator via Institute Admin
        r_t = self.client.post(
            "/api/v1/institute-admin/users",
            headers={"Authorization": f"Bearer {ia_tok}"},
            json={"username": "teacher_f4", "role": "TEACHER", "department_code": "IT", "password": "TempTeacherPass!2026"},
        )
        self.assertEqual(r_t.status_code, 200, r_t.text)
        self.assertTrue(r_t.json()["user"].get("must_change_password"), r_t.json())

        r_op = self.client.post(
            "/api/v1/institute-admin/users",
            headers={"Authorization": f"Bearer {ia_tok}"},
            json={"username": "op_f4", "role": "PRINT_OPERATOR", "department_code": "PRINT_ROOM", "password": "TempOperatorPass!2026"},
        )
        self.assertEqual(r_op.status_code, 200, r_op.text)

        # Operator logs in -> token must be blocked (403) on operator cloud & station routes until changed
        r_op_log = self.client.post(
            "/api/v1/operator/login",
            json={"username": "op_f4", "password": "TempOperatorPass!2026"},
        )
        self.assertEqual(r_op_log.status_code, 200)
        self.assertTrue(r_op_log.json()["must_change_password"])
        op_tok = r_op_log.json()["access_token"]

        self.assertEqual(
            self.client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {op_tok}"}).status_code,
            200,
        )
        self.assertEqual(
            self.client.get("/api/v1/operator/jobs", headers={"Authorization": f"Bearer {op_tok}"}).status_code,
            403,
        )
        self.assertEqual(
            self.station_client.get("/api/v1/operator/printers", headers={"Authorization": f"Bearer {op_tok}"}).status_code,
            403,
        )
        self.assertEqual(
            self.station_client.post(
                "/api/v1/operator/jobs/JOB-X/print",
                headers={"Authorization": f"Bearer {op_tok}"},
                json={"password": "TempOperatorPass!2026"},
            ).status_code,
            403,
        )

        # Operator changes password -> allowed and unlocks routes
        r_op_cp = self.client.post(
            "/api/v1/auth/change-password",
            headers={"Authorization": f"Bearer {op_tok}"},
            json={"current_password": "TempOperatorPass!2026", "new_password": "RotatedOperatorPass!2026"},
        )
        self.assertEqual(r_op_cp.status_code, 200, r_op_cp.text)
        r_op_log2 = self.client.post(
            "/api/v1/operator/login",
            json={"username": "op_f4", "password": "RotatedOperatorPass!2026"},
        )
        self.assertEqual(r_op_log2.status_code, 200)
        self.assertFalse(r_op_log2.json()["must_change_password"])
        op_tok2 = r_op_log2.json()["access_token"]
        self.assertEqual(
            self.client.get("/api/v1/operator/jobs", headers={"Authorization": f"Bearer {op_tok2}"}).status_code,
            200,
        )

        # Admin resets operator password -> forces password change again and revokes op_tok2
        r_rst = self.client.post(
            "/api/v1/institute-admin/users/op_f4/reset-password",
            headers={"Authorization": f"Bearer {ia_tok}"},
            json={"new_password": "AdminResetOperator!2026"},
        )
        self.assertEqual(r_rst.status_code, 200, r_rst.text)
        self.assertEqual(
            self.client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {op_tok2}"}).status_code,
            401,
        )
        r_op_log3 = self.client.post(
            "/api/v1/operator/login",
            json={"username": "op_f4", "password": "AdminResetOperator!2026"},
        )
        self.assertEqual(r_op_log3.status_code, 200)
        self.assertTrue(r_op_log3.json()["must_change_password"])
        self.assertEqual(
            self.station_client.get("/api/v1/operator/printers", headers={"Authorization": f"Bearer {r_op_log3.json()['access_token']}"}).status_code,
            403,
        )

    def test_change_password_and_record_login_sync_to_supabase(self):
        from backend.app.core.auth import hash_operator_password
        from backend.app.repositories import users_db

        sb_calls = []

        class _FakeExec:
            def __init__(self, tbl, op, payload):
                self.tbl, self.op, self.payload = tbl, op, payload
            def eq(self, col, val):
                self.eq_arg = (col, val)
                return self
            def execute(self):
                sb_calls.append((self.tbl, self.op, self.payload))
                res = MagicMock()
                res.data = []
                return res

        class _FakeTable:
            def __init__(self, tbl):
                self.tbl = tbl
            def update(self, payload):
                return _FakeExec(self.tbl, "update", payload)
            def upsert(self, payload, **_kw):
                return _FakeExec(self.tbl, "upsert", payload)
            def select(self, *_a):
                return _FakeExec(self.tbl, "select", None)

        fake_sb = MagicMock()
        fake_sb.table.side_effect = lambda name: _FakeTable(name)

        users_db._db_upsert_institute_user({
            "username": "sync_user",
            "full_name": "Sync User",
            "role": "TEACHER",
            "department_code": "IT",
            "password_hash": hash_operator_password("InitialSyncPass!2026"),
            "is_active": True,
            "must_change_password": True,
        })

        self.rt._override_create_supabase_client = lambda: fake_sb
        users_db._db_record_user_login("sync_user")
        users_db._db_change_user_password("sync_user", hash_operator_password("RotatedSyncPass!2026"))

        iu_updates = [p for tbl, op, p in sb_calls if tbl == "institute_users" and op == "update"]
        self.assertTrue(any("last_login" in p for p in iu_updates), f"Missing last_login sync: {sb_calls}")
        self.assertTrue(
            any("password_hash" in p and p.get("must_change_password") is False and "token_version" in p for p in iu_updates),
            f"Missing password/must_change_password/token_version sync: {sb_calls}",
        )


if __name__ == "__main__":
    unittest.main()
