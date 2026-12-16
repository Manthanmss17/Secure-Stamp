"""V1 TDD tests for scripts/pilot_preflight.py and scripts/generate_pilot_env.py."""

import io
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


class TestV1PilotScripts(unittest.TestCase):
    def test_generate_pilot_env_creates_untracked_secrets_refuses_overwrite_and_prints_no_secrets(self):
        from scripts import generate_pilot_env

        with tempfile.TemporaryDirectory(prefix="ss_v1_env_") as td:
            out_env = Path(td) / "pilot_env" / ".env.pilot"
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = generate_pilot_env.main(["--out", str(out_env)])
            self.assertEqual(rc, 0)
            self.assertTrue(out_env.exists())
            content = out_env.read_text(encoding="utf-8")
            stdout_text = buf.getvalue()

            parsed = {}
            for line in content.splitlines():
                if "=" in line and not line.strip().startswith("#"):
                    k, v = line.split("=", 1)
                    parsed[k.strip()] = v.strip()

            for req_key in (
                "SESSION_TOKEN_SECRET",
                "JOB_SIGNING_KEY",
                "AUDIT_SIGNING_KEY",
                "FINGERPRINT_HMAC_SECRET",
                "POSTGRES_PASSWORD",
                "DATABASE_URL",
            ):
                self.assertIn(req_key, parsed)
                self.assertGreaterEqual(len(parsed[req_key]), 32, req_key)
                # Secrets must NEVER be printed to stdout
                self.assertNotIn(parsed[req_key], stdout_text)

            # Account login passwords must NEVER be stored in pilot env files
            self.assertNotIn("INSTITUTE_ADMIN_PASSWORD", parsed)
            self.assertNotIn("ADMIN_PASSWORD", parsed)

            # Second run targeting same file must refuse to overwrite
            rc2 = generate_pilot_env.main(["--out", str(out_env)])
            self.assertNotEqual(rc2, 0)

            # Refuses targeting repo root .env directly
            rc_real = generate_pilot_env.main(["--out", str(ROOT / ".env")])
            self.assertNotEqual(rc_real, 0)

    def test_pilot_preflight_runs_readonly_and_reports_pass_fail_items(self):
        from scripts import pilot_preflight

        with tempfile.TemporaryDirectory(prefix="ss_v1_pf_") as td:
            res = pilot_preflight.run_preflight(pilot_dir=Path(td))
            self.assertIn("checks", res)
            names = {c["id"] for c in res["checks"]}
            for required_id in (
                "docker",
                "disk",
                "memory",
                "python",
                "node",
                "liboqs",
                "desktop_toolchain",
                "ntp",
                "bitlocker",
                "printers",
                "pilot_dir_clean",
            ):
                self.assertIn(required_id, names)
            for c in res["checks"]:
                self.assertIn(c["status"], ("PASS", "FAIL", "WARN"))
                if c["status"] == "FAIL":
                    self.assertTrue(c.get("fix"), f"FAIL check {c['id']} missing fix command")

            # Must flag a plaintext .env containing secret keys inside the pilot folder
            bad_env = Path(td) / ".env"
            bad_env.write_text("SESSION_TOKEN_SECRET=dummy\n", encoding="utf-8")
            res_dirty = pilot_preflight.run_preflight(pilot_dir=Path(td))
            pcheck = next(c for c in res_dirty["checks"] if c["id"] == "pilot_dir_clean")
            self.assertEqual(pcheck["status"], "FAIL")


if __name__ == "__main__":
    unittest.main()
