import ast
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

from tests.offline_guard import enforce_offline_env

enforce_offline_env()

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from station_agent import printer_health  # noqa: E402


CRITICAL_SECURITY_FILES = [
    "backend/app/core/auth.py",
    "backend/app/api/v1/auth.py",
    "encryption_engine/crypto_core.py",
    "job_spec.py",
    "audit_log.py",
    "security_config.py",
    "station_agent/api.py",
    "station_agent/job_verify.py",
    "station_agent/station_keystore.py",
    "station_agent/wal_journal.py",
    "station_agent/print_worker.py",
    "station_agent/audit_emitter.py",
]

BACKEND_API_GLOB = list((ROOT / "backend" / "app" / "api").rglob("*.py"))


def _find_silent_except_pass(rel_path: Path):
    src = rel_path.read_text(encoding="utf-8")
    tree = ast.parse(src, filename=str(rel_path))
    hits = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ExceptHandler):
            if len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
                hits.append(node.lineno)
    return hits


def _find_runtime_prints(rel_path: Path):
    src = rel_path.read_text(encoding="utf-8")
    tree = ast.parse(src, filename=str(rel_path))
    hits = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "print":
            hits.append(node.lineno)
    return hits


class TestT3S13AndU9(unittest.TestCase):
    def test_s13_zero_silent_except_pass_in_critical_security_and_api_modules(self):
        checked = [ROOT / p for p in CRITICAL_SECURITY_FILES] + BACKEND_API_GLOB
        violations = {}
        for path in checked:
            hits = _find_silent_except_pass(path)
            if hits:
                violations[str(path.relative_to(ROOT))] = hits
        self.assertEqual(
            violations,
            {},
            f"S13 violation: found bare 'except ...: pass' in critical/API files: {violations}",
        )

    def test_s13_zero_print_warnings_in_backend_and_print_audit_modules(self):
        targets = (
            list((ROOT / "backend").rglob("*.py"))
            + [
                ROOT / "audit_log.py",
                ROOT / "job_spec.py",
                ROOT / "security_config.py",
                ROOT / "encryption_engine" / "crypto_core.py",
                ROOT / "station_agent" / "print_worker.py",
                ROOT / "station_agent" / "api.py",
                ROOT / "station_agent" / "audit_emitter.py",
                ROOT / "station_agent" / "job_verify.py",
                ROOT / "station_agent" / "station_keystore.py",
                ROOT / "fingerprinting" / "fingerprint_registry.py",
            ]
        )
        violations = {}
        for path in targets:
            hits = _find_runtime_prints(path)
            if hits:
                violations[str(path.relative_to(ROOT))] = hits
        self.assertEqual(
            violations,
            {},
            f"S13 violation: found print() calls in backend/audit/print runtime modules: {violations}",
        )

    def test_u9_masquerading_system_binary_blocks_readiness(self):
        fake_spoolsv = r"C:\Users\operator\AppData\Local\Temp\spoolsv.exe"
        mock_procs = [
            {
                "pid": 8844,
                "ppid": 4,
                "name": "spoolsv.exe",
                "exe_path": fake_spoolsv,
                "memory_mb": 42.0,
            },
        ]
        with patch.object(printer_health, "_enumerate_processes", return_value=mock_procs), \
             patch.object(printer_health, "_is_remote_desktop_session", return_value=False), \
             patch.object(printer_health, "probe_authenticode_signed", return_value=False), \
             patch.object(printer_health, "_query_memory_status", return_value=(4096.0, 8192.0, 50.0)), \
             patch.object(printer_health, "check_workspace_integrity", return_value={"status": "PASS", "summary": "OK"}), \
             patch.object(
                 printer_health,
                 "check_printer_hardware",
                 return_value={
                     "spooler": {"status": "PASS", "summary": "OK"},
                     "paper": {"status": "PASS", "summary": "OK", "mode": "AUTO"},
                     "toner": {"status": "PASS", "summary": "OK", "mode": "AUTO"},
                     "transport": {"kind": "USB"},
                 },
             ):
            bg = printer_health.scan_background_apps()
            self.assertEqual(bg["status"], "BLOCK")
            self.assertTrue(bg.get("untrusted_processes"))
            self.assertEqual(bg["untrusted_processes"][0]["name"], "spoolsv.exe")

            readiness = printer_health.evaluate_station_readiness(printer_name="ExamPrinter")
            self.assertFalse(readiness["overall_ready"])
            bg_check = next(c for c in readiness["checks"] if c["id"] == "background_apps")
            self.assertEqual(bg_check["status"], "BLOCK")

    def test_u9_unsigned_temp_risk_binary_is_flagged_or_blocked(self):
        temp_tool = r"C:\Users\operator\Downloads\grabber_tool.exe"
        mock_procs = [
            {
                "pid": 9912,
                "ppid": 1200,
                "name": "grabber_tool.exe",
                "exe_path": temp_tool,
                "memory_mb": 160.0,
            },
        ]
        with patch.object(printer_health, "_enumerate_processes", return_value=mock_procs), \
             patch.object(printer_health, "_is_remote_desktop_session", return_value=False), \
             patch.object(printer_health, "probe_authenticode_signed", return_value=False), \
             patch.object(printer_health, "_query_memory_status", return_value=(4096.0, 8192.0, 50.0)), \
             patch.object(printer_health, "check_workspace_integrity", return_value={"status": "PASS", "summary": "OK"}), \
             patch.object(
                 printer_health,
                 "check_printer_hardware",
                 return_value={
                     "spooler": {"status": "PASS", "summary": "OK"},
                     "paper": {"status": "PASS", "summary": "OK", "mode": "AUTO"},
                     "toner": {"status": "PASS", "summary": "OK", "mode": "AUTO"},
                     "transport": {"kind": "USB"},
                 },
             ):
            readiness = printer_health.evaluate_station_readiness(printer_name="ExamPrinter")
            self.assertFalse(readiness["overall_ready"])
            bg_check = next(c for c in readiness["checks"] if c["id"] == "background_apps")
            self.assertEqual(bg_check["status"], "BLOCK")


if __name__ == "__main__":
    unittest.main()
