"""F1 regression tests: backend/ must not import scripts/, and accounts-report works in container."""

import ast
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tests.offline_guard import TEST_SECRETS, enforce_offline_env  # noqa: E402

enforce_offline_env()


class _BlockScriptsImportFinder:
    def find_spec(self, fullname, path=None, target=None):
        if fullname == "scripts" or fullname.startswith("scripts."):
            raise ModuleNotFoundError(f"No module named '{fullname}' (container layout simulation)")
        return None


class TestF1AccountsReportIsolation(unittest.TestCase):
    def test_backend_contains_zero_imports_from_scripts(self):
        bad = []
        for py_path in (ROOT / "backend").rglob("*.py"):
            tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name == "scripts" or alias.name.startswith("scripts."):
                            bad.append((str(py_path.relative_to(ROOT)), alias.name))
                elif isinstance(node, ast.ImportFrom):
                    mod = node.module or ""
                    if mod == "scripts" or mod.startswith("scripts."):
                        bad.append((str(py_path.relative_to(ROOT)), mod))
        self.assertEqual(bad, [], f"backend/ must not import from scripts/: {bad}")

    def test_accounts_report_endpoint_succeeds_without_scripts_package(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            env = {
                **TEST_SECRETS,
                "SECURESTAMP_ENV": "test",
                "VAULT_DB_PATH": os.path.join(tmpdir, "vault.db"),
                "DEFAULT_AUDIT_LOG_PATH": os.path.join(tmpdir, "audit.jsonl"),
                "INSTITUTE_ADMIN_PASSWORD": "StrongAdminInit!20269",
                "DATABASE_URL": "",
                "SUPABASE_URL": "",
                "SUPABASE_KEY": "",
                "SUPABASE_SERVICE_KEY": "",
            }
            with patch.dict(os.environ, env, clear=False):
                import audit_log
                import backend.app.core.runtime as rt
                from backend.app.core.auth import create_role_token
                from backend.app.core.schema import _ensure_rbac_sqlite_tables
                from backend.app.main import app

                orig_db, orig_audit = rt.VAULT_DB_PATH, audit_log.DEFAULT_AUDIT_LOG_PATH
                orig_sb = rt._default_create_supabase_client
                rt.VAULT_DB_PATH = env["VAULT_DB_PATH"]
                audit_log.DEFAULT_AUDIT_LOG_PATH = env["DEFAULT_AUDIT_LOG_PATH"]
                rt._default_create_supabase_client = lambda: None
                try:
                    _ensure_rbac_sqlite_tables()
                    tok = create_role_token("institute_admin", "INSTITUTE_ADMIN", token_version=1)
                    client = TestClient(app, raise_server_exceptions=False)
                    # Simulate container where scripts/ is absent from /app
                    saved_mods = {k: v for k, v in sys.modules.items() if k == "scripts" or k.startswith("scripts.")}
                    for k in list(saved_mods):
                        sys.modules.pop(k, None)
                    finder = _BlockScriptsImportFinder()
                    sys.meta_path.insert(0, finder)
                    try:
                        resp = client.get(
                            "/api/v1/institute-admin/accounts-report",
                            headers={"Authorization": f"Bearer {tok}"},
                        )
                    finally:
                        if finder in sys.meta_path:
                            sys.meta_path.remove(finder)
                        sys.modules.update(saved_mods)
                    self.assertEqual(resp.status_code, 200, resp.text)
                    self.assertEqual(resp.json().get("status"), "SUCCESS")
                finally:
                    rt.VAULT_DB_PATH = orig_db
                    audit_log.DEFAULT_AUDIT_LOG_PATH = orig_audit
                    rt._default_create_supabase_client = orig_sb

    def test_built_container_accounts_report_endpoint(self):
        """Runs when SECURESTAMP_CONTAINER_IMAGE is set (e.g., F1/F9 container verification)."""
        img = (os.environ.get("SECURESTAMP_CONTAINER_IMAGE") or "").strip()
        if not img:
            self.skipTest("Set SECURESTAMP_CONTAINER_IMAGE to verify live container /accounts-report")
        py_probe = (
            "from fastapi.testclient import TestClient; "
            "from backend.app.main import app; "
            "from backend.app.core.schema import _ensure_rbac_sqlite_tables; "
            "_ensure_rbac_sqlite_tables(); "
            "c = TestClient(app); "
            "r1 = c.post('/api/v1/auth/institute-admin/login', json={'username': 'institute_admin', 'password': 'StrongAdminInit!20269'}); "
            "assert r1.status_code == 200, (r1.status_code, r1.text); "
            "r_cp = c.post('/api/v1/auth/change-password', headers={'Authorization': 'Bearer ' + r1.json()['access_token']}, json={'current_password': 'StrongAdminInit!20269', 'new_password': 'RotatedAdminPass!20269'}); "
            "assert r_cp.status_code == 200, (r_cp.status_code, r_cp.text); "
            "r2 = c.post('/api/v1/auth/institute-admin/login', json={'username': 'institute_admin', 'password': 'RotatedAdminPass!20269'}); "
            "assert r2.status_code == 200, (r2.status_code, r2.text); "
            "r = c.get('/api/v1/institute-admin/accounts-report', headers={'Authorization': 'Bearer ' + r2.json()['access_token']}); "
            "assert r.status_code == 200, (r.status_code, r.text); "
            "print('CONTAINER_ACCOUNTS_REPORT_OK', r.json()['total'])"
        )
        res = subprocess.run(
            [
                "docker", "run", "--rm",
                "--read-only", "--tmpfs", "/tmp",
                "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
                "-e", "SESSION_TOKEN_SECRET=" + ("a" * 48),
                "-e", "JOB_SIGNING_KEY=" + ("b" * 48),
                "-e", "AUDIT_SIGNING_KEY=" + ("c" * 48),
                "-e", "FINGERPRINT_HMAC_SECRET=" + ("d" * 48),
                "-e", "INSTITUTE_ADMIN_PASSWORD=StrongAdminInit!20269",
                "-e", "VAULT_DB_PATH=/tmp/vault.db",
                "-e", "DEFAULT_AUDIT_LOG_PATH=/tmp/audit.jsonl",
                img, "python", "-c", py_probe,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, f"Container probe failed:\n{res.stdout}\n{res.stderr}")
        self.assertIn("CONTAINER_ACCOUNTS_REPORT_OK", res.stdout)


if __name__ == "__main__":
    unittest.main()
