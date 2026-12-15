import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class TestS4ContainerReadiness(unittest.TestCase):
    def test_dockerfile_uses_hashed_lockfile_non_root_and_excludes_station_agent(self):
        df = (ROOT / "deploy" / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("--require-hashes", df)
        self.assertIn("requirements.lock.txt", df)
        self.assertIn("df999915204eb1eba311d89e83d1edd3a514d5a07374745d6a9e5b2dd0d59c08", df)
        self.assertIn("9a92e781800a3a3ea83a2ccfb4f81211cacd38f34b98b40df59f2023494102d6", df)
        self.assertIn("OQS_INSTALL_PATH", df)
        self.assertNotIn('SECURESTAMP_ENV="production"', df)
        self.assertRegex(df, r"(?m)^USER\s+10001:10001\s*$")
        self.assertIn("HEALTHCHECK", df)
        self.assertNotIn("station_agent", df)
        self.assertNotIn("SUPABASE_SERVICE_KEY", df)

    def test_runtime_and_audit_paths_honor_env_overrides_for_readonly_rootfs(self):
        env = dict(os.environ)
        env["VAULT_DB_PATH"] = "/tmp/securestamp/vault.db"
        env["DEFAULT_AUDIT_LOG_PATH"] = "/tmp/securestamp/audit_log.jsonl"
        out = subprocess.check_output(
            [
                sys.executable,
                "-c",
                "from backend.app.core import runtime; import audit_log; print(runtime.VAULT_DB_PATH); print(audit_log.DEFAULT_AUDIT_LOG_PATH)",
            ],
            cwd=str(ROOT),
            env=env,
            text=True,
        ).splitlines()
        self.assertEqual(out[-2].strip(), "/tmp/securestamp/vault.db")
        self.assertEqual(out[-1].strip(), "/tmp/securestamp/audit_log.jsonl")

    def test_dockerignore_blocks_secrets_keys_and_local_vault(self):
        di = (ROOT / ".dockerignore").read_text(encoding="utf-8")
        for forbidden in (".env", "keys/", "vault.db", "*.key", "*.pem"):
            self.assertIn(forbidden, di)

    def test_compose_enforces_readonly_cap_drop_no_new_privs_and_internal_network(self):
        dc = (ROOT / "deploy" / "docker-compose.yml").read_text(encoding="utf-8")
        self.assertIn("read_only: true", dc)
        self.assertIn("no-new-privileges:true", dc)
        self.assertIn("- ALL", dc)
        self.assertIn("internal: true", dc)


if __name__ == "__main__":
    unittest.main()
