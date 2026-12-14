import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class TestS4ContainerReadiness(unittest.TestCase):
    def test_dockerfile_uses_hashed_lockfile_non_root_and_excludes_station_agent(self):
        df = (ROOT / "deploy" / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("--require-hashes", df)
        self.assertIn("requirements.lock.txt", df)
        self.assertRegex(df, r"(?m)^USER\s+10001:10001\s*$")
        self.assertIn("HEALTHCHECK", df)
        self.assertNotIn("station_agent", df)
        self.assertNotIn("SUPABASE_SERVICE_KEY", df)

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
