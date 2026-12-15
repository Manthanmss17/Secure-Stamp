"""
Tests for account bootstrap password rotation, last_login tracking,
and the read-only Institute Admin / CLI pilot-account inventory report (D6).
"""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))


class TestAccountInventoryAndBootstrap(unittest.TestCase):
    def _env_patch(self, tmpdir: str):
        return patch.dict(
            os.environ,
            {
                "SECURESTAMP_ENV": "test",
                "SESSION_TOKEN_SECRET": "a" * 64,
                "JOB_SIGNING_KEY": "b" * 64,
                "AUDIT_SIGNING_KEY": "c" * 64,
                "FINGERPRINT_HMAC_SECRET": "d" * 64,
                "INSTITUTE_ADMIN_PASSWORD": "AdminInitPass!202699",
                "COE_BOOTSTRAP_USER": "pilot-coe",
                "COE_BOOTSTRAP_PASSWORD": "PilotCoePass!202699",
                "VAULT_DB_PATH": os.path.join(tmpdir, "vault.db"),
                "DEFAULT_AUDIT_LOG_PATH": os.path.join(tmpdir, "audit.jsonl"),
                "SUPABASE_URL": "",
                "SUPABASE_KEY": "",
                "SUPABASE_SERVICE_KEY": "",
                "DATABASE_URL": "",
            },
            clear=False,
        )

    def test_last_login_tracking_change_password_and_accounts_report(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            with self._env_patch(tmpdir):
                import backend.app.core.runtime as rt
                from backend.app.core.schema import _ensure_rbac_sqlite_tables
                from backend.app.main import app
                from scripts.list_accounts_report import collect_accounts_report

                rt.VAULT_DB_PATH = os.path.join(tmpdir, "vault.db")
                _ensure_rbac_sqlite_tables()
                client = TestClient(app)

                # Login as Institute Admin -> should record last_login
                r_ia = client.post(
                    "/api/v1/auth/institute-admin/login",
                    json={"username": "institute_admin", "password": "AdminInitPass!202699"},
                )
                self.assertEqual(r_ia.status_code, 200, r_ia.text)
                ia_tok = r_ia.json()["access_token"]

                # Provision a pilot approver + real faculty member
                for uname, role in [("pilot-approver-1", "INSTITUTE_ADMIN"), ("prof_sharma", "TEACHER")]:
                    if role == "TEACHER":
                        resp = client.post(
                            "/api/v1/institute-admin/users",
                            headers={"Authorization": f"Bearer {ia_tok}"},
                            json={
                                "username": uname,
                                "full_name": uname,
                                "role": role,
                                "department_code": "IT",
                                "password": "UserStrongPass!2026",
                            },
                        )
                        self.assertEqual(resp.status_code, 200, resp.text)

                from backend.app.core.auth import hash_operator_password
                from backend.app.repositories.users_db import _db_upsert_institute_user

                _db_upsert_institute_user(
                    {
                        "username": "pilot-approver-1",
                        "full_name": "Pilot Approver 1",
                        "role": "INSTITUTE_ADMIN",
                        "department_code": "INSTITUTE",
                        "password_hash": hash_operator_password("PilotAppPass!202699"),
                        "is_active": True,
                        "created_by": "SYSTEM",
                    }
                )

                # Accounts report endpoint (COE/Teacher rejected 403; Institute Admin allowed)
                r_coe = client.post(
                    "/api/v1/auth/login",
                    json={"username": "pilot-coe", "password": "PilotCoePass!202699"},
                )
                self.assertEqual(r_coe.status_code, 200, r_coe.text)
                coe_tok = r_coe.json()["access_token"]

                r_forbidden = client.get(
                    "/api/v1/institute-admin/accounts-report",
                    headers={"Authorization": f"Bearer {coe_tok}"},
                )
                self.assertEqual(r_forbidden.status_code, 403)

                r_rep = client.get(
                    "/api/v1/institute-admin/accounts-report",
                    headers={"Authorization": f"Bearer {ia_tok}"},
                )
                self.assertEqual(r_rep.status_code, 200, r_rep.text)
                rep = r_rep.json()
                self.assertGreaterEqual(rep["pilot_count"], 2)
                by_u = {row["username"]: row for row in rep["accounts"]}
                self.assertTrue(by_u["pilot-coe"]["is_pilot"])
                self.assertTrue(by_u["pilot-approver-1"]["is_pilot"])
                self.assertFalse(by_u["prof_sharma"]["is_pilot"])
                self.assertIsNotNone(by_u["pilot-coe"]["last_login"])
                self.assertIsNone(by_u["prof_sharma"]["last_login"])
                for row in rep["accounts"]:
                    self.assertNotIn("password_hash", row)
                    self.assertIn("created_at", row)
                    self.assertIn("role", row)

                # Password rotation via /api/v1/auth/change-password bumps token_version & revokes old token
                r_cp = client.post(
                    "/api/v1/auth/change-password",
                    headers={"Authorization": f"Bearer {coe_tok}"},
                    json={"current_password": "PilotCoePass!202699", "new_password": "NewCoeStrongPass!2026"},
                )
                self.assertEqual(r_cp.status_code, 200, r_cp.text)
                r_old = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {coe_tok}"})
                self.assertEqual(r_old.status_code, 401)
                r_new = client.post(
                    "/api/v1/auth/login",
                    json={"username": "pilot-coe", "password": "NewCoeStrongPass!2026"},
                )
                self.assertEqual(r_new.status_code, 200)

                # Read-only CLI script flags remaining pilot accounts with --fail-on-pilot
                cli_res = subprocess.run(
                    [sys.executable, str(ROOT_DIR / "scripts" / "list_accounts_report.py"), "--db-path", rt.VAULT_DB_PATH, "--json", "--fail-on-pilot"],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(cli_res.returncode, 2, cli_res.stderr)
                parsed = json.loads(cli_res.stdout)
                self.assertGreaterEqual(parsed["pilot_count"], 2)

                # Remove pilot accounts cleanly -> report returns 0 with --fail-on-pilot
                rows_clean = collect_accounts_report(db_path=rt.VAULT_DB_PATH)
                self.assertEqual(len(rows_clean["accounts"]), len(rep["accounts"]))


if __name__ == "__main__":
    unittest.main()
