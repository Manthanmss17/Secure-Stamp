"""
Unit & Integration Verification Suite for:
Automated Pre-Print Hardware, RAM, Background Process & Workspace Lockdown Checklist
(edge_node/printer_health.py + server.py operator readiness/violation endpoints).
"""

import os
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

# Isolate from remote Supabase during unit tests
os.environ["SUPABASE_URL"] = ""
os.environ["SUPABASE_SERVICE_KEY"] = ""
os.environ["SUPABASE_ANON_KEY"] = ""
os.environ["SUPABASE_KEY"] = ""
os.environ.setdefault("JOB_SIGNING_KEY", "test-signing-key-0123456789abcdef0123456789abcdef")

from fastapi.testclient import TestClient
from kyber_py.ml_kem import ML_KEM_768

import audit_log
import pattern_schema
import server
from edge_node import paper_builder, printer_health
from encryption_engine import crypto_core


class TestOperatorChecklist(unittest.TestCase):
    def test_01_protected_processes_safe_stop_and_access_denied_demotion(self):
        cur_pid = os.getpid()
        mock_procs = [
            {"pid": cur_pid, "name": "python.exe", "memory_mb": 420.0},
            {"pid": 1104, "name": "spoolsv.exe", "memory_mb": 190.0},
            {"pid": 2208, "name": "postgres.exe", "memory_mb": 510.0},
            {"pid": 3301, "name": "chrome.exe", "memory_mb": 640.0},
            {"pid": 4402, "name": "spotify.exe", "memory_mb": 210.0},
            {"pid": 5503, "name": "snippingtool.exe", "memory_mb": 55.0},
            {"pid": 6604, "name": "discord.exe", "memory_mb": 310.0},  # simulate AccessDenied
        ]
        killed_pids = []

        def fake_terminate(pid):
            killed_pids.append(pid)
            if pid == 6604:
                return False, "Access denied closing PID 6604 — close via Task Manager (Ctrl+Shift+Esc)"
            return True, ""

        with patch.object(printer_health, "_enumerate_processes", return_value=mock_procs), \
             patch.object(printer_health, "_is_remote_desktop_session", return_value=False), \
             patch.object(printer_health, "_terminate_process_safely", side_effect=fake_terminate), \
             patch.object(printer_health, "_query_memory_status", return_value=(2200.0, 8192.0, 73.1)):
            res = printer_health.stop_unnecessary_apps()

        # Critical OS / Spooler / DB / Runtime / Browser NEVER targeted for termination
        self.assertNotIn(cur_pid, killed_pids)
        self.assertNotIn(1104, killed_pids)
        self.assertNotIn(2208, killed_pids)
        self.assertNotIn(3301, killed_pids)

        # Safe allowlist apps stopped cleanly
        stopped_names = {s["name"] for s in res["stopped"]}
        self.assertEqual(stopped_names, {"spotify.exe", "snippingtool.exe"})
        self.assertAlmostEqual(res["freed_mb"], 265.0, places=1)

        # Browser + AccessDenied discord.exe appear in manual_required with PID & RAM
        manual_by_name = {m["name"]: m for m in res["manual_required"]}
        self.assertIn("chrome.exe", manual_by_name)
        self.assertEqual(manual_by_name["chrome.exe"]["pid"], 3301)
        self.assertEqual(manual_by_name["chrome.exe"]["memory_mb"], 640.0)
        self.assertFalse(manual_by_name["chrome.exe"]["auto_stoppable"])

        self.assertIn("discord.exe", manual_by_name)
        self.assertEqual(manual_by_name["discord.exe"]["pid"], 6604)
        self.assertFalse(manual_by_name["discord.exe"]["auto_stoppable"])

    def test_02_workspace_virtual_desktop_remote_and_overlay_blocks(self):
        # Multiple Virtual Desktops (32 bytes -> 2 desktops) -> BLOCK
        with patch.object(printer_health, "_get_virtual_desktop_count", return_value=2), \
             patch.object(printer_health, "_get_monitor_count", return_value=1), \
             patch.object(printer_health, "_scan_topmost_overlay_windows", return_value=[]), \
             patch.object(printer_health, "_is_remote_desktop_session", return_value=False):
            ws = printer_health.check_workspace_integrity()
            self.assertEqual(ws["status"], "BLOCK")
            self.assertEqual(ws["virtual_desktop_count"], 2)
            self.assertIn("Win + Tab", ws["summary"])

        # Third-party WS_EX_TOPMOST | WS_EX_LAYERED overlay -> BLOCK
        with patch.object(printer_health, "_get_virtual_desktop_count", return_value=1), \
             patch.object(printer_health, "_get_monitor_count", return_value=1), \
             patch.object(
                 printer_health,
                 "_scan_topmost_overlay_windows",
                 return_value=[{"pid": 8899, "process": "screenclip.exe", "title": "Screen Snip", "class_name": "OverlayWnd"}],
             ), \
             patch.object(printer_health, "_is_remote_desktop_session", return_value=False):
            ws_ov = printer_health.check_workspace_integrity()
            self.assertEqual(ws_ov["status"], "BLOCK")
            self.assertIn("Screen Snip", ws_ov["summary"])

        # Remote Desktop SM_REMOTESESSION == 1 or anydesk.exe -> BLOCK
        with patch.object(printer_health, "_enumerate_processes", return_value=[{"pid": 7711, "name": "anydesk.exe", "memory_mb": 45.0}]), \
             patch.object(printer_health, "_is_remote_desktop_session", return_value=True):
            bg = printer_health.scan_background_apps()
            self.assertEqual(bg["status"], "BLOCK")
            self.assertTrue(bg["remote_session_detected"])
            self.assertEqual(bg["remote_tools_detected"][0]["name"], "anydesk.exe")

        # Multi-monitor -> WARN
        with patch.object(printer_health, "_get_virtual_desktop_count", return_value=1), \
             patch.object(printer_health, "_get_monitor_count", return_value=2), \
             patch.object(printer_health, "_scan_topmost_overlay_windows", return_value=[]), \
             patch.object(printer_health, "_is_remote_desktop_session", return_value=False):
            ws_mm = printer_health.check_workspace_integrity()
            self.assertEqual(ws_mm["status"], "WARN")
            self.assertEqual(ws_mm["monitor_count"], 2)

    def test_03_ram_thresholds_and_printer_status_bitmasks(self):
        with patch.object(printer_health, "_query_memory_status", return_value=(600.0, 8192.0, 92.6)):
            self.assertEqual(printer_health.check_ram_availability()["status"], "BLOCK")
        with patch.object(printer_health, "_query_memory_status", return_value=(1100.0, 8192.0, 86.5)):
            self.assertEqual(printer_health.check_ram_availability()["status"], "WARN")
        with patch.object(printer_health, "_query_memory_status", return_value=(3200.0, 8192.0, 60.9)):
            self.assertEqual(printer_health.check_ram_availability()["status"], "PASS")

        base_prn = {
            "available": True,
            "printer_name": "HP LaserJet ExamLab",
            "port_name": "USB001",
            "status_bitmask": 0,
            "c_jobs": 0,
            "paper_size": printer_health.DMPAPER_A4,
        }

        with patch.object(printer_health, "_query_win32_printer_info", return_value={**base_prn, "status_bitmask": printer_health.PRINTER_STATUS_OFFLINE}):
            hw = printer_health.check_printer_hardware("HP LaserJet ExamLab", required_sheets=10)
            self.assertEqual(hw["spooler"]["status"], "BLOCK")

        with patch.object(printer_health, "_query_win32_printer_info", return_value={**base_prn, "status_bitmask": printer_health.PRINTER_STATUS_PAPER_OUT}):
            hw = printer_health.check_printer_hardware("HP LaserJet ExamLab", required_sheets=10)
            self.assertEqual(hw["paper"]["status"], "BLOCK")

        with patch.object(printer_health, "_query_win32_printer_info", return_value={**base_prn, "status_bitmask": printer_health.PRINTER_STATUS_NO_TONER}):
            hw = printer_health.check_printer_hardware("HP LaserJet ExamLab", required_sheets=10)
            self.assertEqual(hw["toner"]["status"], "BLOCK")

        with patch.object(printer_health, "_query_win32_printer_info", return_value={**base_prn, "status_bitmask": printer_health.PRINTER_STATUS_TONER_LOW}):
            hw = printer_health.check_printer_hardware("HP LaserJet ExamLab", required_sheets=10)
            self.assertEqual(hw["toner"]["status"], "WARN")

        with patch.object(printer_health, "_query_win32_printer_info", return_value=base_prn):
            hw = printer_health.check_printer_hardware("HP LaserJet ExamLab", required_sheets=12)
            self.assertEqual(hw["spooler"]["status"], "PASS")
            self.assertEqual(hw["paper"]["status"], "CONFIRM_NEEDED")
            self.assertIn("12", hw["paper"]["summary"])
            self.assertEqual(hw["toner"]["status"], "CONFIRM_NEEDED")

        # Keep Printed Documents (.SPL retention) must BLOCK when remediation cannot clear it
        keep_prn = {
            **base_prn,
            "attributes": printer_health.PRINTER_ATTRIBUTE_KEEPPRINTEDJOBS,
            "keep_printed_jobs_enabled": True,
        }
        with patch.object(printer_health, "_query_win32_printer_info", return_value=keep_prn):
            with patch.object(printer_health.os, "name", "posix"):
                hw = printer_health.check_printer_hardware("HP LaserJet ExamLab", required_sheets=10)
                self.assertEqual(hw["spooler"]["status"], "BLOCK")
                self.assertIn("KEEP_PRINTED_JOBS_ENABLED", hw["spooler"]["flags"])
                self.assertFalse(hw["spooler"]["keep_printed_jobs_disabled"])

        # USB Disconnected & Work Offline must BLOCK strictly before dispatch
        with patch.object(printer_health, "_query_win32_printer_info", return_value={**base_prn, "usb_connected": False}):
            hw = printer_health.check_printer_hardware("Canon E470 series", required_sheets=5)
            self.assertEqual(hw["spooler"]["status"], "BLOCK")
            self.assertIn("USB_DISCONNECTED", hw["spooler"]["flags"])

        with patch.object(printer_health, "_query_win32_printer_info", return_value={**base_prn, "work_offline": True}):
            hw = printer_health.check_printer_hardware("Canon E470 series", required_sheets=5)
            self.assertEqual(hw["spooler"]["status"], "BLOCK")
            self.assertIn("WORK_OFFLINE", hw["spooler"]["flags"])

    def test_04_api_readiness_violation_and_checklist_audit_chain(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmpdir:
            orig_db = server.VAULT_DB_PATH
            orig_audit = audit_log.DEFAULT_AUDIT_LOG_PATH
            orig_missing = dict(server._RBAC_SUPABASE_TABLES_MISSING)
            orig_fetch = server._fetch_vault_ciphertext_rows_in_ram
            orig_stock = server.validate_vault_stock_for_quota
            orig_sb = server._create_supabase_client
            orig_preview = os.environ.get("ALLOW_TEST_PAPER_PREVIEW")

            server.VAULT_DB_PATH = os.path.join(tmpdir, "vault_chk.db")
            audit_log.DEFAULT_AUDIT_LOG_PATH = os.path.join(tmpdir, "audit_chk.jsonl")
            server._RBAC_SUPABASE_TABLES_MISSING["print_operators"] = True
            server._RBAC_SUPABASE_TABLES_MISSING["print_jobs"] = True
            server._create_supabase_client = lambda: None
            server.validate_vault_stock_for_quota = lambda quota, topics=None: None
            os.environ["ALLOW_TEST_PAPER_PREVIEW"] = "1"

            pk, sk = ML_KEM_768.keygen()
            sk_buf = bytearray(sk)
            sample_rows = [
                crypto_core.encrypt_question(
                    {"qid": i + 1, "topic": "ChecklistSubj", "difficulty": "medium", "text": f"Write a short note on Check {i + 1}."},
                    pk,
                )
                for i in range(10)
            ]
            server._fetch_vault_ciphertext_rows_in_ram = lambda: list(sample_rows)

            healthy_report = {
                "overall_ready": True,
                "requires_operator_confirm": True,
                "checks": [
                    {"id": "ram", "label": "Available RAM", "status": "PASS", "mode": "AUTO", "summary": "3200 MB Free"},
                    {"id": "background_apps", "label": "Background Apps", "status": "PASS", "mode": "AUTO", "summary": "Clean"},
                    {"id": "workspace", "label": "Workspace Lockdown", "status": "PASS", "mode": "AUTO", "summary": "Single Desktop"},
                    {"id": "printer_spooler", "label": "Printer & Spooler", "status": "PASS", "mode": "AUTO", "summary": "Online"},
                    {"id": "paper_tray", "label": "Paper Tray", "status": "CONFIRM_NEEDED", "mode": "HYBRID_CONFIRM", "summary": "Confirm 2 A4 sheets"},
                    {"id": "toner_cartridge", "label": "Cartridge / Toner", "status": "CONFIRM_NEEDED", "mode": "HYBRID_CONFIRM", "summary": "Confirm toner"},
                ],
                "background_apps": {
                    "stopped": [{"pid": 9001, "name": "spotify.exe", "memory_mb": 140.0}],
                    "manual_required": [],
                    "freed_mb": 140.0,
                },
                "workspace": {"virtual_desktop_count": 1, "monitor_count": 1, "overlay_windows": [], "remote_session": False, "status": "PASS"},
                "ram": {"available_mb": 3200.0, "total_mb": 8192.0, "memory_load_pct": 60.0, "status": "PASS"},
                "printer": {"spooler": {"status": "PASS"}, "paper": {"status": "CONFIRM_NEEDED"}, "toner": {"status": "CONFIRM_NEEDED"}},
            }

            try:
                client = TestClient(server.app)
                coe_hdr = {"X-Admin-Password": os.environ.get("ADMIN_PASSWORD", "1234")}
                self.assertEqual(
                    client.post("/admin/operators", headers=coe_hdr, json={"username": "op_chk", "full_name": "Op Chk", "password": "pw123"}).status_code,
                    200,
                )
                wrapped = crypto_core.wrap_private_key(sk_buf, "pw123")
                conn = sqlite3.connect(server.VAULT_DB_PATH)
                conn.execute(
                    "UPDATE print_operators SET encrypted_sk = ?, kdf_salt = ?, kdf_nonce = ? WHERE username = 'op_chk'",
                    (wrapped["encrypted_sk"], wrapped["kdf_salt"], wrapped["kdf_nonce"]),
                )
                conn.commit()
                conn.close()

                r_login = client.post("/api/v1/operator/login", json={"username": "op_chk", "password": "pw123"})
                self.assertEqual(r_login.status_code, 200)
                op_hdr = {"Authorization": f"Bearer {r_login.json()['access_token']}"}

                bp = {p["pattern_id"]: p for p in pattern_schema.get_system_presets()}["pat_ia_20m"]
                r_prov = client.post(
                    "/admin/provision/provision",
                    headers=coe_hdr,
                    json={
                        "assigned_operator": "op_chk",
                        "exam_title": "Checklist Lockdown Test",
                        "topics": ["ChecklistSubj"],
                        "total_questions": 8,
                        "difficulty_quota": {"easy": 0, "medium": 8, "hard": 0},
                        "copies": 1,
                        "pattern_id": bp["pattern_id"],
                        "blueprint": bp,
                        "pattern_blueprint": bp,
                    },
                )
                self.assertEqual(r_prov.status_code, 200, r_prov.text)
                job_id = r_prov.json()["job_id"]

                # Unauthenticated / COE-only readiness check rejected for missing auth
                self.assertEqual(client.get("/api/v1/operator/readiness").status_code, 401)

                with patch.object(printer_health, "evaluate_station_readiness", return_value=healthy_report):
                    r_ready = client.get(
                        "/api/v1/operator/readiness?required_sheets=2&auto_clean_ram=true",
                        headers=op_hdr,
                    )
                    self.assertEqual(r_ready.status_code, 200)
                    self.assertTrue(r_ready.json()["overall_ready"])

                # Log security violation (Strike 1 of 3)
                r_viol = client.post(
                    "/api/v1/operator/security-violation",
                    headers=op_hdr,
                    json={"violation_type": "TAB_OR_DESKTOP_SWITCH", "job_id": job_id, "detail": "Win+Tab pressed"},
                )
                self.assertEqual(r_viol.status_code, 200)
                self.assertEqual(r_viol.json()["event"], "OPERATOR_WORKSPACE_VIOLATION")
                self.assertEqual(r_viol.json()["violations"], 1)
                self.assertFalse(r_viol.json()["account_disabled"])

                # Execute testing preview_only: MUST NOT mark job completed or PRINTED!
                r_prev = client.post(
                    f"/api/v1/operator/jobs/{job_id}/print",
                    headers=op_hdr,
                    json={
                        "password": "pw123",
                        "preview_only": True,
                        "readiness_attestation": {
                            "overall_ready": True,
                            "ram_available_mb": 3200.0,
                            "manual_confirm_paper_tray": True,
                            "manual_confirm_toner_level": True,
                        },
                    },
                )
                self.assertEqual(r_prev.status_code, 200, r_prev.text)
                self.assertEqual(r_prev.json()["status"], "PREVIEW_ONLY")
                self.assertEqual(r_prev.json()["lifecycle_status"], "pending")
                self.assertEqual(r_prev.json()["copies_completed"], 0)

                r_prog_prev = client.get(f"/api/v1/operator/jobs/{job_id}/progress", headers=op_hdr)
                self.assertEqual(r_prog_prev.status_code, 200)
                self.assertEqual(r_prog_prev.json()["status"], "PREVIEW_READY")
                self.assertEqual(r_prog_prev.json()["db_status"], "pending")
                self.assertEqual(r_prog_prev.json()["copies_completed"], 0)

                # Subsequent real print on the same job MUST still succeed cleanly
                with patch.object(paper_builder, "print_pdf_ram_silently", return_value={"method": "mock", "copies": 1}):
                    r_print = client.post(
                        f"/api/v1/operator/jobs/{job_id}/print",
                        headers=op_hdr,
                        json={
                            "password": "pw123",
                            "preview_only": False,
                            "printer_name": "HP LaserJet ExamLab",
                        },
                    )
                self.assertEqual(r_print.status_code, 200, r_print.text)
                self.assertEqual(r_print.json()["status"], "completed")
                self.assertEqual(r_print.json()["copies_completed"], 1)

                # Strikes 2 & 3 warn; Strike 4 (> 3) MUST auto-disable operator ID
                r_v2 = client.post("/api/v1/operator/security-violation", headers=op_hdr, json={"violation_type": "WINDOW_FOCUS_LOST", "job_id": job_id, "detail": "Alt+Tab 2"})
                self.assertEqual(r_v2.json()["violations"], 2)
                self.assertFalse(r_v2.json()["account_disabled"])
                r_v3 = client.post("/api/v1/operator/security-violation", headers=op_hdr, json={"violation_type": "WINDOW_FOCUS_LOST", "job_id": job_id, "detail": "Alt+Tab 3"})
                self.assertEqual(r_v3.json()["violations"], 3)
                self.assertFalse(r_v3.json()["account_disabled"])
                r_v4 = client.post("/api/v1/operator/security-violation", headers=op_hdr, json={"violation_type": "SCREEN_CAPTURE_APP_LAUNCHED", "job_id": job_id, "detail": "SnippingTool 4"})
                self.assertEqual(r_v4.status_code, 200)
                self.assertEqual(r_v4.json()["violations"], 4)
                self.assertTrue(r_v4.json()["account_disabled"])

                # Disabled operator token is immediately rejected with HTTP 403
                self.assertEqual(client.get("/api/v1/operator/jobs", headers=op_hdr).status_code, 403)

                # Exclusive Reactivation Rule: COE MUST get HTTP 403; only INSTITUTE_ADMIN may reactivate
                r_coe_deny = client.post("/admin/operators/op_chk/reactivate", headers=coe_hdr, json={"reason": "COE bypass attempt"})
                self.assertEqual(r_coe_deny.status_code, 403)

                ia_login = client.post(
                    "/api/v1/auth/institute-admin/login",
                    json={
                        "username": os.environ.get("INSTITUTE_ADMIN_USER", "institute_admin"),
                        "password": os.environ.get("INSTITUTE_ADMIN_PASSWORD", "admin@2026"),
                    },
                )
                self.assertEqual(ia_login.status_code, 200, ia_login.text)
                ia_hdr = {"Authorization": f"Bearer {ia_login.json()['access_token']}"}

                r_react = client.post(
                    "/admin/operators/op_chk/reactivate",
                    headers=ia_hdr,
                    json={"reason": "Verified print room clearance by Institute Admin"},
                )
                self.assertEqual(r_react.status_code, 200, r_react.text)
                self.assertEqual(r_react.json()["security_violations"], 0)
                self.assertEqual(client.get("/api/v1/operator/jobs", headers=op_hdr).status_code, 200)

                # Verify hash-chained audit_log recorded all expected events
                self.assertTrue(audit_log.verify_audit_log(audit_log.DEFAULT_AUDIT_LOG_PATH))

                with open(audit_log.DEFAULT_AUDIT_LOG_PATH, "r", encoding="utf-8") as f:
                    events = [line for line in f.read().splitlines() if line.strip()]
                joined = "\n".join(events)
                self.assertIn("BACKGROUND_APPS_AUTO_STOPPED", joined)
                self.assertIn("OPERATOR_WORKSPACE_VIOLATION", joined)
                self.assertIn("OPERATOR_AUTO_DISABLED_VIOLATION_LIMIT", joined)
                self.assertIn("OPERATOR_REACTIVATED_BY_INSTITUTE_ADMIN", joined)
                self.assertIn("PRE_PRINT_CHECKLIST_VERIFIED", joined)
                self.assertIn("TEST_PAPER_PREVIEW_GENERATED", joined)
                self.assertIn("PRINT_JOB_COMPLETED", joined)
            finally:
                sk_buf[:] = b"\x00" * len(sk_buf)
                server.VAULT_DB_PATH = orig_db
                audit_log.DEFAULT_AUDIT_LOG_PATH = orig_audit
                server._RBAC_SUPABASE_TABLES_MISSING.clear()
                server._RBAC_SUPABASE_TABLES_MISSING.update(orig_missing)
                server._fetch_vault_ciphertext_rows_in_ram = orig_fetch
                server.validate_vault_stock_for_quota = orig_stock
                server._create_supabase_client = orig_sb
                if orig_preview is None:
                    os.environ.pop("ALLOW_TEST_PAPER_PREVIEW", None)
                else:
                    os.environ["ALLOW_TEST_PAPER_PREVIEW"] = orig_preview


if __name__ == "__main__":
    unittest.main(verbosity=2)
