"""F6 regression tests: web build excludes PrintOperatorPortal chunk & station hardware API calls."""

import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FRONTEND_DIR = ROOT / "frontend"


def _dist_files_and_text() -> tuple[list[str], str]:
    dist_dir = FRONTEND_DIR / "dist"
    files = [str(p.relative_to(dist_dir)) for p in dist_dir.rglob("*") if p.is_file()]
    combined = "\n".join(
        p.read_text(encoding="utf-8", errors="ignore")
        for p in dist_dir.rglob("*.js")
        if p.is_file()
    )
    return files, combined


class TestF6WebBuildExcludesOperator(unittest.TestCase):
    HW_API_STRINGS = (
        "/api/v1/operator/printers",
        "/api/v1/operator/readiness",
        "/api/v1/operator/free-ram",
        "/api/v1/operator/printers/flush-dram",
        "/reprint-jammed`",
        "/preflight`",
    )

    def test_web_build_excludes_operator_chunks_and_hardware_api_calls_while_desktop_includes_them(self):
        npm_cmd = "npm.cmd" if os.name == "nt" else "npm"

        # 1. Web build
        env_web = {**os.environ, "VITE_TARGET": "web", "VITE_API_URL": "https://api.example.test"}
        res_web = subprocess.run(
            [npm_cmd, "run", "build"],
            cwd=str(FRONTEND_DIR),
            env=env_web,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res_web.returncode, 0, f"web build failed:\n{res_web.stdout}\n{res_web.stderr}")
        web_files, web_js = _dist_files_and_text()
        self.assertFalse(
            any("PrintOperatorPortal" in f or "LivePrintConsole" in f for f in web_files),
            f"Operator chunk leaked into web build: {web_files}",
        )
        for hw in self.HW_API_STRINGS:
            self.assertNotIn(hw, web_js, f"Station hardware API call {hw!r} leaked into web build")

        # 2. Desktop build
        env_desk = {**os.environ, "VITE_TARGET": "desktop", "VITE_API_URL": "http://127.0.0.1:8000"}
        res_desk = subprocess.run(
            [npm_cmd, "run", "build"],
            cwd=str(FRONTEND_DIR),
            env=env_desk,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res_desk.returncode, 0, f"desktop build failed:\n{res_desk.stdout}\n{res_desk.stderr}")
        desk_files, desk_js = _dist_files_and_text()
        self.assertTrue(
            any("PrintOperatorPortal" in f for f in desk_files),
            f"PrintOperatorPortal chunk missing from desktop build: {desk_files}",
        )
        self.assertTrue(
            any("LivePrintConsole" in f for f in desk_files),
            f"LivePrintConsole chunk missing from desktop build: {desk_files}",
        )
        for hw in self.HW_API_STRINGS:
            self.assertIn(hw, desk_js, f"Station hardware API call {hw!r} missing from desktop build")


if __name__ == "__main__":
    unittest.main()
