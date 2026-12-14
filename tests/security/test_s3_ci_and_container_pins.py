import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class TestS3CiAndContainerPins(unittest.TestCase):
    def test_ci_workflow_pins_all_actions_by_sha_and_runs_pr_gates(self):
        ci_text = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        uses_lines = [ln.strip() for ln in ci_text.splitlines() if "uses:" in ln]
        self.assertGreaterEqual(len(uses_lines), 5)
        for ln in uses_lines:
            self.assertRegex(
                ln,
                r"uses:\s+[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}\s+#\s*v?\d",
                f"GitHub Action is not pinned to a 40-char commit SHA with tag comment: {ln}",
            )
        self.assertIn("pull_request:", ci_text)
        self.assertIn("pip-audit", ci_text)
        self.assertIn("npm audit --audit-level=high", ci_text)
        self.assertIn("HIGH,CRITICAL", ci_text)
        self.assertIn("exit-code: \"1\"", ci_text)
        self.assertIn("gitleaks", ci_text)

    def test_dockerfile_and_compose_pin_base_images_by_sha256_digest(self):
        df_text = (ROOT / "deploy" / "Dockerfile").read_text(encoding="utf-8")
        self.assertRegex(df_text, r"python:3\.12-slim@sha256:[0-9a-f]{64}")

        dc_text = (ROOT / "deploy" / "docker-compose.yml").read_text(encoding="utf-8")
        img_lines = [ln.strip() for ln in dc_text.splitlines() if ln.strip().startswith("image:")]
        self.assertGreaterEqual(len(img_lines), 3)
        for ln in img_lines:
            self.assertRegex(
                ln,
                r"^image:\s+\S+@sha256:[0-9a-f]{64}$",
                f"Compose image is not pinned by sha256 digest: {ln}",
            )


if __name__ == "__main__":
    unittest.main()
