import ast
import os
import sys
import typing
import unittest
from pathlib import Path
from unittest.mock import patch

from tests.offline_guard import enforce_offline_env

enforce_offline_env()

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from station_agent import paper_builder, printer_health  # noqa: E402


class TestS2ScannerRemediations(unittest.TestCase):
    def test_no_md5_used_in_backend_station_or_crypto(self):
        offenders = []
        for folder in ("backend", "station_agent", "encryption_engine", "fingerprinting", "forensics"):
            for py_file in (ROOT / folder).rglob("*.py"):
                src = py_file.read_text(encoding="utf-8")
                tree = ast.parse(src, filename=str(py_file))
                for node in ast.walk(tree):
                    if isinstance(node, ast.Attribute) and node.attr == "md5":
                        offenders.append(f"{py_file.relative_to(ROOT)}:{node.lineno}")
        self.assertEqual(offenders, [], f"Weak hashlib.md5 calls found: {offenders}")

    def test_sumatra_fallback_rejects_flag_or_control_char_printer_names(self):
        with patch.dict(sys.modules, {"win32print": None, "win32ui": None}), \
             patch.dict(os.environ, {"SUMATRA_PATH": "C:\\SumatraPDF\\SumatraPDF.exe"}, clear=False), \
             patch("os.path.isfile", return_value=True):
            for bad_name in ("-silent", "--help", "Printer\nevil", "Printer\x00x", "-exit-when-done"):
                with self.assertRaises(ValueError):
                    paper_builder.print_pdf_ram_silently(
                        bytearray(b"%PDF-1.4\n%%EOF"),
                        printer_name=bad_name,
                        copies=1,
                    )

    def test_printer_health_type_hints_resolve_datetime_cleanly(self):
        hints = typing.get_type_hints(printer_health.check_station_clock_sync)
        self.assertIn("now_utc", hints)

    def test_glm_ocr_avoids_urllib_urlopen(self):
        src = (ROOT / "glm_ocr.py").read_text(encoding="utf-8")
        self.assertNotIn("urllib.request.urlopen", src)


if __name__ == "__main__":
    unittest.main()
