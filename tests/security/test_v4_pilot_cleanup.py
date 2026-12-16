"""Security & safety tests for V4 pilot cleanup & supported PILOT-* deletion path (TDD first)."""

import io
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

os.environ.setdefault("SECURESTAMP_ENV", "test")
os.environ.setdefault("SESSION_TOKEN_SECRET", "v4_test_session_secret_32_bytes_minimum_value!!")

import server
from backend.app import main as backend_main
from backend.app.core import runtime as rt


class TestV4PilotCleanup(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="ss_v4_")
        self.root = Path(self._tmp.name)
        self.db_path = self.root / "throwaway_vault.db"
        self.old_db = rt.VAULT_DB_PATH
        rt.VAULT_DB_PATH = str(self.db_path)
        server.VAULT_DB_PATH = str(self.db_path)
        server._ensure_rbac_sqlite_tables()

        pw = server.hash_operator_password("StrongTestPass!9988")
        server._db_upsert_institute_user(
            {
                "username": "pilot-ia",
                "full_name": "Pilot Admin",
                "role": "INSTITUTE_ADMIN",
                "department_code": "ADMIN",
                "password_hash": pw,
                "is_active": True,
                "token_version": 1,
                "is_pilot": True,
            }
        )
        server._db_upsert_institute_user(
            {
                "username": "pilot-operator-1",
                "full_name": "Pilot Operator",
                "role": "PRINT_OPERATOR",
                "department_code": "PRINT_ROOM",
                "password_hash": pw,
                "is_active": True,
                "token_version": 1,
                "is_pilot": True,
            }
        )
        server._db_create_operator("pilot-operator-1", "Pilot Operator", pw)
        server._db_upsert_institute_user(
            {
                "username": "faculty_alice",
                "full_name": "Faculty Alice",
                "role": "TEACHER",
                "department_code": "CS",
                "password_hash": pw,
                "is_active": True,
                "token_version": 1,
                "is_pilot": False,
            }
        )
        self.ia_tok = server.create_role_token("pilot-ia", "INSTITUTE_ADMIN", token_version=1)
        self.op_tok = server.create_operator_token("pilot-operator-1", "Pilot Operator", token_version=1)
        self.client = TestClient(backend_main.app, raise_server_exceptions=False)

    def tearDown(self):
        rt.VAULT_DB_PATH = self.old_db
        server.VAULT_DB_PATH = self.old_db
        self._tmp.cleanup()

    def test_delete_user_endpoint_allows_pilot_only_for_institute_admin(self):
        # Non-admin cannot delete even a pilot account
        r_forbid = self.client.delete(
            "/api/v1/institute-admin/users/pilot-operator-1",
            headers={"Authorization": f"Bearer {self.op_tok}"},
        )
        self.assertEqual(r_forbid.status_code, 403)

        # Institute Admin cannot delete a non-pilot account via this route
        r_non_pilot = self.client.delete(
            "/api/v1/institute-admin/users/faculty_alice",
            headers={"Authorization": f"Bearer {self.ia_tok}"},
        )
        self.assertEqual(r_non_pilot.status_code, 403)

        # Missing pilot account -> 404
        r_missing = self.client.delete(
            "/api/v1/institute-admin/users/pilot-nonexistent",
            headers={"Authorization": f"Bearer {self.ia_tok}"},
        )
        self.assertEqual(r_missing.status_code, 404)

        # Valid deletion of pilot-operator-1 deletes from both institute_users and print_operators
        r_ok = self.client.delete(
            "/api/v1/institute-admin/users/pilot-operator-1",
            headers={"Authorization": f"Bearer {self.ia_tok}"},
        )
        self.assertEqual(r_ok.status_code, 200, r_ok.text)
        self.assertIsNone(server._db_get_institute_user("pilot-operator-1"))
        self.assertIsNone(rt.db_get_operator("pilot-operator-1"))
        self.assertIsNotNone(server._db_get_institute_user("faculty_alice"))

    def test_pilot_cleanup_script_refuses_non_pilot_db_wrong_confirmation_and_protected_paths(self):
        from scripts.pilot_cleanup import run_pilot_cleanup

        pilot_env = self.root / ".env.pilot"
        pilot_env.write_text("POSTGRES_PASSWORD=throwaway\n", encoding="utf-8")
        pilot_rt = self.root / "pilot_runtime"
        pilot_rt.mkdir()
        (pilot_rt / "scratch.txt").write_text("dummy\n", encoding="utf-8")

        # 1. Wrong typed confirmation aborts without deleting pilot accounts or env
        with patch("builtins.input", return_value="no thanks"):
            rc_abort = run_pilot_cleanup(
                env_file=pilot_env,
                runtime_dir=pilot_rt,
                db_path=self.db_path,
                compose_project="",
                allow_non_pilot_db=True,
                skip_docker=True,
            )
        self.assertNotEqual(rc_abort, 0)
        self.assertTrue(pilot_env.exists())
        self.assertIsNotNone(server._db_get_institute_user("pilot-operator-1"))

        # 2. Refuses real repo .env / ./keys / ./vault.db paths
        repo_root = Path(__file__).resolve().parents[2]
        with patch("builtins.input", return_value="CLEANUP PILOT"):
            rc_real_env = run_pilot_cleanup(
                env_file=repo_root / ".env",
                runtime_dir=None,
                db_path=self.db_path,
                compose_project="",
                allow_non_pilot_db=True,
                skip_docker=True,
            )
        self.assertNotEqual(rc_real_env, 0)

        with patch("builtins.input", return_value="CLEANUP PILOT"):
            rc_real_db = run_pilot_cleanup(
                env_file=pilot_env,
                runtime_dir=None,
                db_path=repo_root / "vault.db",
                compose_project="",
                allow_non_pilot_db=True,
                skip_docker=True,
            )
        self.assertNotEqual(rc_real_db, 0)

        # 3. Refuses DB containing non-pilot account (`faculty_alice`) unless --allow-non-pilot-db is passed
        with patch("builtins.input", return_value="CLEANUP PILOT"):
            rc_refuse_mixed = run_pilot_cleanup(
                env_file=pilot_env,
                runtime_dir=pilot_rt,
                db_path=self.db_path,
                compose_project="",
                allow_non_pilot_db=False,
                skip_docker=True,
            )
        self.assertEqual(rc_refuse_mixed, 3)
        self.assertTrue(pilot_env.exists())
        self.assertIsNotNone(server._db_get_institute_user("pilot-operator-1"))

        # 4. Succeeds when allow_non_pilot_db=True: removes PILOT-* accounts only, removes pilot env & runtime dir
        with patch("builtins.input", return_value="CLEANUP PILOT"):
            rc_clean = run_pilot_cleanup(
                env_file=pilot_env,
                runtime_dir=pilot_rt,
                db_path=self.db_path,
                compose_project="",
                allow_non_pilot_db=True,
                skip_docker=True,
            )
        self.assertEqual(rc_clean, 0)
        self.assertFalse(pilot_env.exists())
        self.assertFalse(pilot_rt.exists())
        self.assertIsNone(server._db_get_institute_user("pilot-operator-1"))
        self.assertIsNone(server._db_get_institute_user("pilot-ia"))
        self.assertIsNotNone(server._db_get_institute_user("faculty_alice"))


if __name__ == "__main__":
    unittest.main()
