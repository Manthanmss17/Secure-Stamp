"""
P2.8 Regression Tests (TDD-first):
- Start-Pilot.cmd & Stop-Pilot.cmd double-click launchers invoke scripts/pilot_launcher.py cleanly.
- prepare_pilot_runtime NEVER writes INSTITUTE_ADMIN_PASSWORD or any user password into .env.pilot, compose override, or disk files.
- build_compose_process_env passes INSTITUTE_ADMIN_USER=pilot-ia + bootstrap password strictly in child process env,
  and scrubs INSTITUTE_ADMIN_PASSWORD='' during post-bootstrap sanitize.
"""

import os
import tempfile
import unittest
from pathlib import Path

from tests.offline_guard import enforce_offline_env

enforce_offline_env()

REPO_ROOT = Path(__file__).resolve().parents[2]


class TestP28LauncherSafety(unittest.TestCase):
    def test_cmd_wrappers_exist_and_delegate_safely(self):
        start_cmd = REPO_ROOT / "Start-Pilot.cmd"
        stop_cmd = REPO_ROOT / "Stop-Pilot.cmd"
        self.assertTrue(start_cmd.is_file(), "Missing Start-Pilot.cmd in repo root")
        self.assertTrue(stop_cmd.is_file(), "Missing Stop-Pilot.cmd in repo root")
        start_txt = start_cmd.read_text(encoding="utf-8")
        stop_txt = stop_cmd.read_text(encoding="utf-8")
        self.assertIn("pilot_launcher.py", start_txt)
        self.assertIn("start", start_txt)
        self.assertIn("pilot_launcher.py", stop_txt)
        self.assertIn("stop", stop_txt)

    def test_launcher_never_writes_bootstrap_password_to_disk_and_scrubs_compose_env(self):
        from scripts import pilot_launcher

        secret_canary = "Xk9#BlueMtn!2026#Canary"
        self.assertTrue(pilot_launcher.validate_bootstrap_password(secret_canary)["valid"])
        self.assertFalse(pilot_launcher.validate_bootstrap_password("PilotSecret!2026")["valid"])
        self.assertFalse(pilot_launcher.validate_bootstrap_password("short!1")["valid"])

        with tempfile.TemporaryDirectory() as td:
            rt_dir = Path(td) / "pilot_runtime"
            paths = pilot_launcher.prepare_pilot_runtime(runtime_dir=rt_dir)
            self.assertTrue(paths["env_file"].is_file())
            self.assertTrue(paths["compose_override"].is_file())
            self.assertTrue(paths["cert_file"].is_file())
            self.assertTrue(paths["key_file"].is_file())

            # Bootstrap password MUST NOT appear in any generated file on disk
            for f in rt_dir.rglob("*"):
                if f.is_file():
                    content = f.read_text(encoding="utf-8", errors="ignore")
                    self.assertNotIn("INSTITUTE_ADMIN_PASSWORD", content, f"{f.name} contains INSTITUTE_ADMIN_PASSWORD")
                    self.assertNotIn(secret_canary, content)

            # Compose process env during bootstrap contains secret; post-bootstrap env clears it
            boot_env = pilot_launcher.build_compose_process_env(
                base_env={},
                bootstrap_user="pilot-ia",
                bootstrap_password=secret_canary,
            )
            self.assertEqual(boot_env["INSTITUTE_ADMIN_USER"], "pilot-ia")
            self.assertEqual(boot_env["INSTITUTE_ADMIN_PASSWORD"], secret_canary)
            self.assertEqual(boot_env["SECURESTAMP_PILOT_MODE"], "1")

            clean_env = pilot_launcher.build_compose_process_env(
                base_env=boot_env,
                bootstrap_user="pilot-ia",
                bootstrap_password="",
            )
            self.assertEqual(clean_env["INSTITUTE_ADMIN_PASSWORD"], "")
            self.assertEqual(clean_env["INSTITUTE_ADMIN_USER"], "pilot-ia")


if __name__ == "__main__":
    unittest.main()
