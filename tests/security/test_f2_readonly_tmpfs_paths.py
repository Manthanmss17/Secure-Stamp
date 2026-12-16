"""F2 regression tests: runtime parent-dir creation & plain read-only --tmpfs /tmp container boot."""

import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.request
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tests.offline_guard import TEST_SECRETS, enforce_offline_env  # noqa: E402

enforce_offline_env()


class TestF2ReadonlyTmpfsPaths(unittest.TestCase):
    def test_connect_sqlite_creates_missing_parent_directory(self):
        from backend.app.core.database import connect_sqlite

        with tempfile.TemporaryDirectory() as td:
            nested_db = os.path.join(td, "missing_a", "missing_b", "vault.db")
            self.assertFalse(os.path.exists(os.path.dirname(nested_db)))
            with patch.dict(os.environ, {"DATABASE_URL": ""}, clear=False):
                conn = connect_sqlite(nested_db)
                try:
                    conn.execute("CREATE TABLE IF NOT EXISTS t (id INTEGER PRIMARY KEY)")
                    conn.commit()
                finally:
                    conn.close()
            self.assertTrue(os.path.isfile(nested_db))

    def test_audit_and_station_state_create_missing_parent_directories(self):
        import audit_log
        from station_agent import state as st

        with tempfile.TemporaryDirectory() as td:
            nested_audit = os.path.join(td, "audit_sub", "audit.jsonl")
            nested_state = os.path.join(td, "state_sub", "station_journal.db")
            with patch.dict(os.environ, {**TEST_SECRETS, "DATABASE_URL": "", "SUPABASE_URL": "", "SUPABASE_KEY": ""}, clear=False):
                audit_log.append_audit_event("F2_PATH_TEST", {"actor": "tester"}, log_path=nested_audit)
                self.assertTrue(os.path.isfile(nested_audit))
                st.mark_consumed("ST-1", "JOB-1", {"ok": True}, state_file=nested_state)
                self.assertTrue(os.path.isfile(nested_state))

    def test_dockerfile_defaults_work_under_tmpfs_tmp_without_overrides(self):
        df = (ROOT / "deploy" / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn('VAULT_DB_PATH="/tmp/', df)
        self.assertIn('DEFAULT_AUDIT_LOG_PATH="/tmp/', df)
        # Either /tmp/vault.db directly or runtime creates /tmp/securestamp; defaults must match compose/tmpfs cleanly
        self.assertIn('VAULT_DB_PATH="/tmp/vault.db"', df)
        self.assertIn('DEFAULT_AUDIT_LOG_PATH="/tmp/audit_log.jsonl"', df)

    def test_plain_docker_run_readonly_tmpfs_boots_healthy_and_writes_reads(self):
        img = (os.environ.get("SECURESTAMP_CONTAINER_IMAGE") or "").strip()
        if not img:
            self.skipTest("Set SECURESTAMP_CONTAINER_IMAGE to verify plain docker run --read-only --tmpfs /tmp")
        cname = f"ss_f2_probe_{os.getpid()}"
        cmd = [
            "docker", "run", "-d", "--name", cname,
            "-p", "127.0.0.1:18089:8000",
            "--read-only", "--tmpfs", "/tmp",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
            "-e", "SESSION_TOKEN_SECRET=" + ("a" * 48),
            "-e", "JOB_SIGNING_KEY=" + ("b" * 48),
            "-e", "AUDIT_SIGNING_KEY=" + ("c" * 48),
            "-e", "FINGERPRINT_HMAC_SECRET=" + ("d" * 48),
            "-e", "INSTITUTE_ADMIN_PASSWORD=StrongAdminInit!20269",
            "-e", "ENFORCE_BOOTSTRAP_PASSWORD_CHANGE=0",
            img,
        ]
        res = subprocess.run(cmd, capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, f"docker run failed:\n{res.stdout}\n{res.stderr}")
        try:
            ready_ok = False
            last_err = ""
            for _ in range(30):
                try:
                    with urllib.request.urlopen("http://127.0.0.1:18089/api/v1/health/ready", timeout=2) as resp:
                        if resp.status == 200:
                            ready_ok = True
                            break
                except Exception as exc:
                    last_err = str(exc)
                time.sleep(0.5)
            if not ready_ok:
                logs = subprocess.run(["docker", "logs", cname], capture_output=True, text=True)
                self.fail(f"Container failed /health/ready ({last_err}). Logs:\n{logs.stdout}\n{logs.stderr}")

            # Login, write a department record, and read it back
            login_req = urllib.request.Request(
                "http://127.0.0.1:18089/api/v1/auth/institute-admin/login",
                data=json.dumps({"username": "institute_admin", "password": "StrongAdminInit!20269"}).encode(),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(login_req, timeout=5) as resp:
                tok = json.loads(resp.read().decode())["access_token"]

            wr_req = urllib.request.Request(
                "http://127.0.0.1:18089/api/v1/institute-admin/departments",
                data=json.dumps({"dept_code": "F2TEST", "dept_name": "F2 ReadWrite Verify"}).encode(),
                headers={"Content-Type": "application/json", "Authorization": f"Bearer {tok}"},
                method="POST",
            )
            with urllib.request.urlopen(wr_req, timeout=5) as resp:
                self.assertEqual(resp.status, 200)

            rd_req = urllib.request.Request(
                "http://127.0.0.1:18089/api/v1/institute-admin/departments",
                headers={"Authorization": f"Bearer {tok}"},
                method="GET",
            )
            with urllib.request.urlopen(rd_req, timeout=5) as resp:
                depts = json.loads(resp.read().decode())["departments"]
                self.assertTrue(any(d["dept_code"] == "F2TEST" for d in depts), depts)
        finally:
            subprocess.run(["docker", "rm", "-f", cname], capture_output=True, check=False)


if __name__ == "__main__":
    unittest.main()
