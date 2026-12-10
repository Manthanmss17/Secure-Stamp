"""
Comprehensive Verification Suite for Project SecureStamp Print Operator Station Upgrade:
- COE-only paper size lock + DEVMODE enforcement (dmPaperSize, dmScale=100, dmColor, dmDuplex)
- Power-cut recovery: HMAC-signed selected_qids_lock, deterministic 7/10 copy resume,
  same batch_id reuse, attempt_number increment, tampered lock rejection (HTTP 403)
- Concurrent print serialization via _GDI_PRINT_MUTEX, PDF/DIB 0x00 RAM scrubbing
- Live telemetry (/progress), /abort + spooler purge, /reprint-jammed, and /printers/flush-dram.
"""

import os
import sqlite3
import tempfile
import threading
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

# Isolate tests from remote Supabase
os.environ["SUPABASE_URL"] = ""
os.environ["SUPABASE_SERVICE_KEY"] = ""
os.environ["SUPABASE_ANON_KEY"] = ""
os.environ["SUPABASE_KEY"] = ""
os.environ.setdefault("JOB_SIGNING_KEY", "test-signing-key-0123456789abcdef0123456789abcdef")

import fitz
from fastapi.testclient import TestClient
from kyber_py.ml_kem import ML_KEM_768

import audit_log
import pattern_schema
import server
from edge_node import paper_builder, printer_health, selection
from encryption_engine import crypto_core


class TestPrintResilience(unittest.TestCase):
    def test_01_coe_paper_size_lock_and_devmode_enforcement(self):
        # Verify DMPAPER mapping & PaperSize DEVMODE application
        self.assertEqual(pattern_schema.paper_size_to_devmode("Official Autonomous Paper (A4 Standard)"), 9)
        self.assertEqual(pattern_schema.paper_size_to_devmode("Letter"), 1)
        self.assertEqual(pattern_schema.paper_size_to_devmode("Legal"), 5)

        fake_dm = SimpleNamespace(PaperSize=0, Scale=50, Color=0, Duplex=0, Fields=0)

        class FakeWin32Print:
            @staticmethod
            def OpenPrinter(_name):
                return 999

            @staticmethod
            def GetPrinter(_h, _lvl):
                return {"pDevMode": fake_dm}

            @staticmethod
            def ClosePrinter(_h):
                return None

        with patch.dict("sys.modules", {"win32print": FakeWin32Print}):
            dm = paper_builder._configure_printer_devmode(
                "Canon Exam Printer",
                paper_size="Legal",
                color_mode="color",
                duplex_mode="long",
            )
            self.assertEqual(dm.PaperSize, 5)
            self.assertEqual(dm.Scale, 100)
            self.assertEqual(dm.Color, 2)
            self.assertEqual(dm.Duplex, 2)

        # End-to-end API test: COE sets A4, operator attempts paper_size='Legal' override -> ignored, strictly A4
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmpdir:
            orig_db = server.VAULT_DB_PATH
            orig_missing = dict(server._RBAC_SUPABASE_TABLES_MISSING)
            orig_fetch = server._fetch_vault_ciphertext_rows_in_ram
            orig_stock = server.validate_vault_stock_for_quota
            orig_sb = server._create_supabase_client

            server.VAULT_DB_PATH = os.path.join(tmpdir, "vault_res1.db")
            server._ensure_rbac_sqlite_tables()
            server._RBAC_SUPABASE_TABLES_MISSING["print_operators"] = True
            server._RBAC_SUPABASE_TABLES_MISSING["print_jobs"] = True
            server._create_supabase_client = lambda: None
            server.validate_vault_stock_for_quota = lambda quota, topics=None: None

            pk, sk = ML_KEM_768.keygen()
            sk_buf = bytearray(sk)
            rows = [
                crypto_core.encrypt_question(
                    {"qid": i + 1, "topic": "ResilSubj", "difficulty": "medium", "text": f"Write a short note on Lock {i + 1}."},
                    pk,
                )
                for i in range(10)
            ]
            server._fetch_vault_ciphertext_rows_in_ram = lambda: list(rows)
            recorded_calls = []

            def spy_stream(
                pdf_buffer,
                copies=1,
                printer_name=None,
                paper_size="A4",
                color_mode="mono",
                duplex_mode="simplex",
                on_page_done=None,
                on_copy_done=None,
                abort_event=None,
                send_flush_page_after=False,
                start_copy_num=1,
                total_copies=None,
            ):
                doc = fitz.open(stream=bytes(pdf_buffer), filetype="pdf")
                w_pt, h_pt = doc[0].rect.width, doc[0].rect.height
                doc.close()
                recorded_calls.append({
                    "paper_size": paper_size,
                    "color_mode": color_mode,
                    "duplex_mode": duplex_mode,
                    "w_pt": round(w_pt, 1),
                    "h_pt": round(h_pt, 1),
                    "copies": copies,
                    "buf": pdf_buffer,
                    "buf_len": len(pdf_buffer),
                })
                for c in range(start_copy_num, start_copy_num + copies):
                    if on_page_done:
                        on_page_done(c, 1, 1)
                    if on_copy_done:
                        on_copy_done(c)
                return {"method": "mock_gdi", "copies": copies, "paper_size": paper_size, "aborted": False}

            try:
                client = TestClient(server.app)
                coe_hdr = {"X-Admin-Password": os.environ.get("ADMIN_PASSWORD", "1234")}
                client.post("/admin/operators", headers=coe_hdr, json={"username": "op_dev", "full_name": "Op Dev", "password": "pw123"})
                wrapped = crypto_core.wrap_private_key(sk_buf, "pw123")
                conn = sqlite3.connect(server.VAULT_DB_PATH)
                conn.execute(
                    "UPDATE print_operators SET encrypted_sk = ?, kdf_salt = ?, kdf_nonce = ? WHERE username = 'op_dev'",
                    (wrapped["encrypted_sk"], wrapped["kdf_salt"], wrapped["kdf_nonce"]),
                )
                conn.commit()
                conn.close()
                tok = client.post("/api/v1/operator/login", json={"username": "op_dev", "password": "pw123"}).json()["access_token"]
                op_hdr = {"Authorization": f"Bearer {tok}"}

                bp = {p["pattern_id"]: p for p in pattern_schema.get_system_presets()}["pat_ia_20m"]
                bp["exam_metadata"]["paper_layout_standard"] = "A4"
                bp["exam_metadata"]["duplex_mode"] = "long"
                r_prov = client.post(
                    "/admin/provision/provision",
                    headers=coe_hdr,
                    json={
                        "assigned_operator": "op_dev",
                        "exam_title": "COE Locked A4 Test",
                        "topics": ["ResilSubj"],
                        "total_questions": 8,
                        "difficulty_quota": {"easy": 0, "medium": 8, "hard": 0},
                        "copies": 2,
                        "blueprint": bp,
                        "pattern_blueprint": bp,
                    },
                )
                jid = r_prov.json()["job_id"]

                with patch.object(paper_builder, "print_pdf_ram_silently", side_effect=spy_stream), \
                     patch.object(printer_health, "purge_printer_spooler", return_value={"purged": True, "cancelled_jobs": 0}):
                    r_pr = client.post(
                        f"/api/v1/operator/jobs/{jid}/print",
                        headers=op_hdr,
                        json={
                            "password": "pw123",
                            "printer_name": "HP LaserJet Pro",
                            "paper_size": "Legal",
                            "print_settings": {"paper_size": "Letter", "color_mode": "color", "duplex_mode": "short"},
                        },
                    )
                    self.assertEqual(r_pr.status_code, 200, r_pr.text)
                    self.assertEqual(r_pr.json()["paper_size"], "A4")
                    self.assertEqual(r_pr.json()["duplex_mode"], "long")

                self.assertEqual(len(recorded_calls), 1)
                self.assertEqual(recorded_calls[0]["paper_size"], "A4")
                self.assertEqual(recorded_calls[0]["color_mode"], "color")
                self.assertEqual(recorded_calls[0]["duplex_mode"], "long")
                self.assertAlmostEqual(recorded_calls[0]["w_pt"], 595.3, delta=2.0)  # A4 width ~595pt, never Letter 612pt
                self.assertEqual(recorded_calls[0]["buf"], bytearray(recorded_calls[0]["buf_len"]), "PDF buffer not scrubbed 0x00!")
            finally:
                sk_buf[:] = b"\x00" * len(sk_buf)
                server.VAULT_DB_PATH = orig_db
                server._RBAC_SUPABASE_TABLES_MISSING.update(orig_missing)
                server._fetch_vault_ciphertext_rows_in_ram = orig_fetch
                server.validate_vault_stock_for_quota = orig_stock
                server._create_supabase_client = orig_sb

    def test_02_power_cut_deterministic_resume_tamper_reprint_abort_and_flush(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmpdir:
            orig_db = server.VAULT_DB_PATH
            orig_audit = audit_log.DEFAULT_AUDIT_LOG_PATH
            orig_missing = dict(server._RBAC_SUPABASE_TABLES_MISSING)
            orig_fetch = server._fetch_vault_ciphertext_rows_in_ram
            orig_stock = server.validate_vault_stock_for_quota
            orig_sb = server._create_supabase_client

            server.VAULT_DB_PATH = os.path.join(tmpdir, "vault_res2.db")
            server._ensure_rbac_sqlite_tables()
            audit_log.DEFAULT_AUDIT_LOG_PATH = os.path.join(tmpdir, "audit_res2.jsonl")
            server._RBAC_SUPABASE_TABLES_MISSING["print_operators"] = True
            server._RBAC_SUPABASE_TABLES_MISSING["print_jobs"] = True
            server._create_supabase_client = lambda: None
            server.validate_vault_stock_for_quota = lambda quota, topics=None: None

            pk, sk = ML_KEM_768.keygen()
            sk_buf = bytearray(sk)
            rows = [
                crypto_core.encrypt_question(
                    {"qid": 200 + i, "topic": "PowerCutSubj", "difficulty": "medium", "text": f"Write a short note on RecoveryItem {i + 1}."},
                    pk,
                )
                for i in range(15)
            ]
            server._fetch_vault_ciphertext_rows_in_ram = lambda: list(rows)

            stream_runs = []

            def crash_after_3_copies(
                pdf_buffer,
                copies=1,
                printer_name=None,
                paper_size="A4",
                color_mode="mono",
                duplex_mode="simplex",
                on_page_done=None,
                on_copy_done=None,
                abort_event=None,
                send_flush_page_after=False,
                start_copy_num=1,
                total_copies=None,
            ):
                doc = fitz.open(stream=bytes(pdf_buffer), filetype="pdf")
                text_dump = "\n".join(p.get_text("text") for p in doc)
                doc.close()
                stream_runs.append({
                    "start_copy_num": start_copy_num,
                    "copies": copies,
                    "text": text_dump,
                    "buf": pdf_buffer,
                    "buf_len": len(pdf_buffer),
                })
                if len(stream_runs) == 1:
                    for c in (1, 2, 3):
                        if on_copy_done:
                            on_copy_done(c)
                    raise RuntimeError("Simulated AC power loss after copy 3 of 10!")

                for c in range(start_copy_num, start_copy_num + copies):
                    if on_page_done:
                        on_page_done(c, 1, 1)
                    if on_copy_done:
                        on_copy_done(c)
                return {"method": "mock_gdi", "copies": copies, "paper_size": paper_size, "aborted": False}

            try:
                client = TestClient(server.app)
                coe_hdr = {"X-Admin-Password": os.environ.get("ADMIN_PASSWORD", "1234")}
                client.post("/admin/operators", headers=coe_hdr, json={"username": "op_pwr", "full_name": "Op Pwr", "password": "pw123"})
                wrapped = crypto_core.wrap_private_key(sk_buf, "pw123")
                conn = sqlite3.connect(server.VAULT_DB_PATH)
                conn.execute(
                    "UPDATE print_operators SET encrypted_sk = ?, kdf_salt = ?, kdf_nonce = ? WHERE username = 'op_pwr'",
                    (wrapped["encrypted_sk"], wrapped["kdf_salt"], wrapped["kdf_nonce"]),
                )
                conn.commit()
                conn.close()
                tok = client.post("/api/v1/operator/login", json={"username": "op_pwr", "password": "pw123"}).json()["access_token"]
                op_hdr = {"Authorization": f"Bearer {tok}"}

                bp = {p["pattern_id"]: p for p in pattern_schema.get_system_presets()}["pat_ia_20m"]
                r_prov = client.post(
                    "/admin/provision/provision",
                    headers=coe_hdr,
                    json={
                        "assigned_operator": "op_pwr",
                        "exam_title": "PowerCut 10-Copy Test",
                        "topics": ["PowerCutSubj"],
                        "total_questions": 8,
                        "difficulty_quota": {"easy": 0, "medium": 8, "hard": 0},
                        "copies": 10,
                        "blueprint": bp,
                        "pattern_blueprint": bp,
                    },
                )
                jid = r_prov.json()["job_id"]

                with patch.object(paper_builder, "print_pdf_ram_silently", side_effect=crash_after_3_copies), \
                     patch.object(printer_health, "purge_printer_spooler", return_value={"purged": True, "cancelled_jobs": 0}):
                    # Run 1 crashes at copy 3 -> returns 503 while leaving PRINTING_IN_PROGRESS + locked QIDs + batch_id
                    r_crash = client.post(
                        f"/api/v1/operator/jobs/{jid}/print",
                        headers=op_hdr,
                        json={"password": "pw123", "printer_name": "Canon PowerPrinter"},
                    )
                    self.assertEqual(r_crash.status_code, 503)

                    r_prog = client.get(f"/api/v1/operator/jobs/{jid}/progress", headers=op_hdr)
                    self.assertEqual(r_prog.status_code, 200)
                    self.assertEqual(r_prog.json()["copies_completed"], 3)
                    self.assertEqual(r_prog.json()["copies_remaining"], 7)
                    self.assertTrue(r_prog.json()["has_locked_qids"])
                    locked_bid = r_prog.json()["batch_id"]
                    self.assertTrue(locked_bid)

                    # Tampered selected_qids_lock MUST be rejected (HTTP 403)
                    conn = sqlite3.connect(server.VAULT_DB_PATH)
                    raw_lock = conn.execute("SELECT selected_qids_lock FROM print_jobs WHERE job_id = ?", (jid,)).fetchone()[0]
                    tampered_lock = raw_lock.replace("20", "99", 1) if raw_lock else "{}"
                    conn.execute(
                        "UPDATE print_jobs SET selected_qids_lock = ? WHERE job_id = ?",
                        (tampered_lock, jid),
                    )
                    conn.commit()
                    r_tamper = client.post(
                        f"/api/v1/operator/jobs/{jid}/resume",
                        headers=op_hdr,
                        json={"password": "pw123", "copies_already_printed": 3, "printer_name": "Canon PowerPrinter"},
                    )
                    self.assertEqual(r_tamper.status_code, 403)

                    # Restore authentic lock and resume remaining 7 copies
                    conn.execute("UPDATE print_jobs SET selected_qids_lock = ? WHERE job_id = ?", (raw_lock, jid))
                    conn.commit()
                    conn.close()

                    r_res = client.post(
                        f"/api/v1/operator/jobs/{jid}/resume",
                        headers=op_hdr,
                        json={"password": "pw123", "copies_already_printed": 3, "printer_name": "Canon PowerPrinter"},
                    )
                    self.assertEqual(r_res.status_code, 200, r_res.text)
                    res_j = r_res.json()
                    self.assertEqual(res_j["remaining_copies_printed"], 7)
                    self.assertEqual(res_j["batch_id"], locked_bid)
                    self.assertEqual(res_j["attempt_number"], 2)

                    # Verify Run 2 printed copies 4..10 (7 copies) with identical question texts as Run 1
                    self.assertEqual(stream_runs[1]["start_copy_num"], 4)
                    self.assertEqual(stream_runs[1]["copies"], 7)
                    self.assertEqual(stream_runs[0]["text"], stream_runs[1]["text"])
                    self.assertEqual(stream_runs[1]["buf"], bytearray(stream_runs[1]["buf_len"]))

                    # Jammed copy replacement strictly capped <= total_copies (10) + out-of-bounds rejection (> 3 or invalid copies_intact)
                    self.assertEqual(
                        client.post(f"/api/v1/operator/jobs/{jid}/reprint-jammed", headers=op_hdr, json={"password": "pw123", "count": 5}).status_code,
                        400,
                    )
                    self.assertEqual(
                        client.post(f"/api/v1/operator/jobs/{jid}/reprint-jammed", headers=op_hdr, json={"password": "pw123", "count": 1, "copies_intact": 10}).status_code,
                        400,
                    )
                    r_jam = client.post(
                        f"/api/v1/operator/jobs/{jid}/reprint-jammed",
                        headers=op_hdr,
                        json={"password": "pw123", "count": 1, "copies_intact": 9, "printer_name": "Canon PowerPrinter"},
                    )
                    self.assertEqual(r_jam.status_code, 200, r_jam.text)
                    self.assertEqual(r_jam.json()["batch_id"], locked_bid)
                    self.assertEqual(r_jam.json()["attempt_number"], 3)
                    self.assertEqual(r_jam.json()["copies_completed"], 10)
                    self.assertEqual(r_jam.json()["total_copies"], 10)

                    # Emergency abort & DRAM flush routes
                    r_abort = client.post(f"/api/v1/operator/jobs/{jid}/abort", headers=op_hdr)
                    self.assertEqual(r_abort.status_code, 200)
                    self.assertEqual(r_abort.json()["status"], "ABORTED")

                    with patch.object(paper_builder, "send_printer_dram_flush_page", return_value={"flushed": True, "printer": "Canon PowerPrinter", "pages": 1}):
                        r_fl = client.post("/api/v1/operator/printers/flush-dram", headers=op_hdr, json={"printer_name": "Canon PowerPrinter"})
                        self.assertEqual(r_fl.status_code, 200)
                        self.assertTrue(r_fl.json()["flushed"])

                # Audit hash chain integrity verified across all recovery/abort/reprint/flush events
                self.assertTrue(audit_log.verify_audit_log(audit_log.DEFAULT_AUDIT_LOG_PATH))
                with open(audit_log.DEFAULT_AUDIT_LOG_PATH, "r", encoding="utf-8") as fh:
                    log_txt = fh.read()
                self.assertIn("PRINT_JOB_RESUMED", log_txt)
                self.assertIn("JAMMED_COPY_REPRINT", log_txt)
                self.assertIn("PRINT_JOB_ABORTED", log_txt)
                self.assertIn("PRINTER_DRAM_FLUSHED", log_txt)
                self.assertIn("PRINT_JOB_COMPLETED", log_txt)
            finally:
                sk_buf[:] = b"\x00" * len(sk_buf)
                server.VAULT_DB_PATH = orig_db
                audit_log.DEFAULT_AUDIT_LOG_PATH = orig_audit
                server._RBAC_SUPABASE_TABLES_MISSING.update(orig_missing)
                server._fetch_vault_ciphertext_rows_in_ram = orig_fetch
                server.validate_vault_stock_for_quota = orig_stock
                server._create_supabase_client = orig_sb

    def test_03_single_job_mutex_serialization(self):
        # Verify concurrent _GDI_PRINT_MUTEX callers never overlap inside critical section
        active = {"cnt": 0, "max_overlap": 0}
        guard = threading.Lock()

        def worker():
            with paper_builder._GDI_PRINT_MUTEX:
                with guard:
                    active["cnt"] += 1
                    active["max_overlap"] = max(active["max_overlap"], active["cnt"])
                time.sleep(0.05)
                with guard:
                    active["cnt"] -= 1

        t1 = threading.Thread(target=worker)
        t2 = threading.Thread(target=worker)
        t1.start()
        t2.start()
        t1.join()
        t2.join()
        self.assertEqual(active["max_overlap"], 1, "Concurrent GDI jobs overlapped despite _GDI_PRINT_MUTEX!")

    def test_04_ram_watchdog_hysteresis_helper(self):
        with patch.object(printer_health, "RAM_WATCHDOG_PAUSE_MB", 768), \
             patch.object(printer_health, "RAM_WATCHDOG_RESUME_MB", 1024):
            with patch.object(printer_health, "_query_memory_status", return_value=(612.0, 8192.0, 92.5)):
                low = printer_health.evaluate_mid_print_ram()
                self.assertEqual(low["available_mb"], 612.0)
                self.assertTrue(low["needs_pause"])
                self.assertFalse(low["can_resume"])

            # Hysteresis zone (768 <= 900 < 1024): does NOT pause if healthy, does NOT resume if paused
            with patch.object(printer_health, "_query_memory_status", return_value=(900.0, 8192.0, 89.0)):
                mid = printer_health.evaluate_mid_print_ram()
                self.assertFalse(mid["needs_pause"])
                self.assertFalse(mid["can_resume"])

            with patch.object(printer_health, "_query_memory_status", return_value=(1150.0, 8192.0, 86.0)):
                ok = printer_health.evaluate_mid_print_ram()
                self.assertFalse(ok["needs_pause"])
                self.assertTrue(ok["can_resume"])

    def test_05_ram_watchdog_pause_hysteresis_and_auto_resume(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmpdir:
            orig_db = server.VAULT_DB_PATH
            orig_audit = audit_log.DEFAULT_AUDIT_LOG_PATH
            orig_missing = dict(server._RBAC_SUPABASE_TABLES_MISSING)
            orig_fetch = server._fetch_vault_ciphertext_rows_in_ram
            orig_stock = server.validate_vault_stock_for_quota
            orig_sb = server._create_supabase_client

            server.VAULT_DB_PATH = os.path.join(tmpdir, "vault_wd_resume.db")
            audit_log.DEFAULT_AUDIT_LOG_PATH = os.path.join(tmpdir, "audit_wd_resume.log")
            server._ensure_rbac_sqlite_tables()
            server._RBAC_SUPABASE_TABLES_MISSING["print_operators"] = True
            server._RBAC_SUPABASE_TABLES_MISSING["print_jobs"] = True
            server._create_supabase_client = lambda: None
            server.validate_vault_stock_for_quota = lambda quota, topics=None: None

            pk, sk = ML_KEM_768.keygen()
            sk_buf = bytearray(sk)
            rows = [
                crypto_core.encrypt_question(
                    {"qid": i + 1, "topic": "WdSubj", "difficulty": "medium", "text": f"Write a short note on Watchdog {i + 1}."},
                    pk,
                )
                for i in range(10)
            ]
            server._fetch_vault_ciphertext_rows_in_ram = lambda: list(rows)

            mem_seq = iter([
                (2048.0, 8192.0, 75.0),  # _run_gdi_stream_worker initial check
                (612.0, 8192.0, 92.5),   # before Copy 2 -> triggers pause
                (900.0, 8192.0, 89.0),   # poll #1 -> hysteresis zone (stays paused!)
                (1150.0, 8192.0, 86.0),  # poll #2 -> >= 1024 -> resumes!
                (1200.0, 8192.0, 85.0),  # before Copy 3 -> healthy
                (1200.0, 8192.0, 85.0),  # extra read if /progress called
            ])
            last_mem = {"val": (1200.0, 8192.0, 85.0)}

            def next_mem():
                try:
                    last_mem["val"] = next(mem_seq)
                except StopIteration:
                    pass
                return last_mem["val"]

            stop_calls = {"n": 0}
            progress_snapshots = []

            def fake_stop():
                stop_calls["n"] += 1
                return {
                    "stopped": [{"pid": 9001, "name": "spotify.exe", "memory_mb": 210.0}],
                    "manual_required": [{"pid": 9002, "name": "chrome.exe", "memory_mb": 650.0, "reason": "Browser"}],
                    "freed_mb": 210.0,
                }

            captured_bufs = []

            def fake_stream(
                pdf_buffer,
                copies=1,
                printer_name=None,
                paper_size="A4",
                color_mode="mono",
                duplex_mode="simplex",
                on_page_done=None,
                on_copy_done=None,
                abort_event=None,
                send_flush_page_after=True,
                start_copy_num=1,
                total_copies=None,
                on_watchdog_event=None,
            ):
                captured_bufs.append((pdf_buffer, len(pdf_buffer)))
                wd_pauses = 0
                completed = 0
                for idx in range(copies):
                    if idx >= 1:
                        wd = paper_builder.run_between_copy_ram_watchdog(
                            after_copy=start_copy_num - 1 + completed,
                            abort_event=abort_event,
                            on_watchdog_event=on_watchdog_event,
                            pause_count=wd_pauses,
                        )
                        wd_pauses = wd["pause_count"]
                        if wd["outcome"] in ("aborted", "timeout"):
                            return {"copies": completed, "aborted": wd["outcome"] == "aborted", "ram_timed_out": wd["outcome"] == "timeout"}
                    completed += 1
                    if on_copy_done:
                        on_copy_done(start_copy_num - 1 + completed)
                return {"copies": completed, "aborted": False, "ram_timed_out": False, "watchdog_pause_count": wd_pauses}

            def capture_wd(evt, state):
                progress_snapshots.append((evt, dict(state)))

            try:
                client = TestClient(server.app)
                coe_hdr = {"X-Admin-Password": os.environ.get("ADMIN_PASSWORD", "1234")}
                client.post("/admin/operators", headers=coe_hdr, json={"username": "op_wd1", "full_name": "WD1", "password": "pw123"})
                wrapped = crypto_core.wrap_private_key(sk_buf, "pw123")
                conn = sqlite3.connect(server.VAULT_DB_PATH)
                conn.execute(
                    "UPDATE print_operators SET encrypted_sk = ?, kdf_salt = ?, kdf_nonce = ? WHERE username = 'op_wd1'",
                    (wrapped["encrypted_sk"], wrapped["kdf_salt"], wrapped["kdf_nonce"]),
                )
                conn.commit()
                conn.close()
                op_hdr = {"Authorization": f"Bearer {client.post('/api/v1/operator/login', json={'username': 'op_wd1', 'password': 'pw123'}).json()['access_token']}"}
                bp = pattern_schema.PaperPatternBlueprint.model_validate(
                    {p["pattern_id"]: p for p in pattern_schema.get_system_presets()}["pat_ia_20m"]
                ).model_dump()
                bp["sections"] = bp["sections"][:1]
                bp["sections"][0]["sub_questions"] = bp["sections"][0]["sub_questions"][:2]
                r_job = client.post(
                    "/admin/print-jobs",
                    headers=coe_hdr,
                    json={
                        "subject": "WdSubj",
                        "pattern_id": bp["pattern_id"],
                        "blueprint_json": bp,
                        "copies": 3,
                        "operator_id": "op_wd1",
                        "total_questions": 2,
                        "difficulty_quota": {"easy": 0, "medium": 2, "hard": 0},
                        "topics": ["WdSubj"],
                    },
                )
                jid = r_job.json()["job_id"]

                orig_on_wd = paper_builder.run_between_copy_ram_watchdog

                def spy_wd(**kw):
                    orig_cb = kw.get("on_watchdog_event")

                    def wrapped_cb(evt, st):
                        capture_wd(evt, st)
                        if orig_cb:
                            orig_cb(evt, st)

                    kw["on_watchdog_event"] = wrapped_cb
                    return orig_on_wd(**kw)

                with patch.object(printer_health, "RAM_WATCHDOG_PAUSE_MB", 768), \
                     patch.object(printer_health, "RAM_WATCHDOG_RESUME_MB", 1024), \
                     patch.object(printer_health, "RAM_WATCHDOG_POLL_SEC", 0.02), \
                     patch.object(printer_health, "RAM_WATCHDOG_TIMEOUT_SEC", 2.0), \
                     patch.object(printer_health, "_query_memory_status", side_effect=next_mem), \
                     patch.object(printer_health, "stop_unnecessary_apps", side_effect=fake_stop), \
                     patch.object(paper_builder, "run_between_copy_ram_watchdog", side_effect=spy_wd), \
                     patch.object(paper_builder, "print_pdf_ram_silently", side_effect=fake_stream):
                    res = client.post(
                        f"/api/v1/operator/jobs/{jid}/print",
                        headers=op_hdr,
                        json={"password": "pw123", "printer_name": "Canon WD Printer"},
                    )
                    self.assertEqual(res.status_code, 200, res.text)
                    self.assertEqual(res.json()["status"], "completed")
                    self.assertEqual(res.json()["copies_completed"], 3)

                    r_prog = client.get(f"/api/v1/operator/jobs/{jid}/progress", headers=op_hdr)
                    self.assertEqual(r_prog.status_code, 200)
                    prog_j = r_prog.json()
                    self.assertIn("ram_watchdog", prog_j)
                    self.assertFalse(prog_j["ram_watchdog"]["paused"])
                    self.assertEqual(prog_j["ram_watchdog"]["pause_count"], 1)
                    self.assertEqual(len(prog_j["ram_watchdog"]["manual_required"]), 1)

                self.assertEqual(stop_calls["n"], 1, "stop_unnecessary_apps must run once per pause entry")
                events_seen = [e for e, _ in progress_snapshots]
                self.assertEqual(events_seen[0], "paused")
                self.assertIn("poll", events_seen)  # stayed paused during 900 MB hysteresis
                self.assertEqual(events_seen[-1], "resumed")
                # Buffer zeroed after print
                self.assertEqual(captured_bufs[0][0], bytearray(captured_bufs[0][1]))

                with open(audit_log.DEFAULT_AUDIT_LOG_PATH, "r", encoding="utf-8") as fh:
                    log_txt = fh.read()
                self.assertIn("PRINT_PAUSED_LOW_RAM", log_txt)
                self.assertIn("PRINT_RESUMED_RAM_RECOVERED", log_txt)
                self.assertTrue(audit_log.verify_audit_log(audit_log.DEFAULT_AUDIT_LOG_PATH))
            finally:
                sk_buf[:] = b"\x00" * len(sk_buf)
                server.VAULT_DB_PATH = orig_db
                audit_log.DEFAULT_AUDIT_LOG_PATH = orig_audit
                server._RBAC_SUPABASE_TABLES_MISSING.clear()
                server._RBAC_SUPABASE_TABLES_MISSING.update(orig_missing)
                server._fetch_vault_ciphertext_rows_in_ram = orig_fetch
                server.validate_vault_stock_for_quota = orig_stock
                server._create_supabase_client = orig_sb

    def test_06_ram_watchdog_abort_and_timeout_teardown(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmpdir:
            orig_db = server.VAULT_DB_PATH
            orig_audit = audit_log.DEFAULT_AUDIT_LOG_PATH
            orig_missing = dict(server._RBAC_SUPABASE_TABLES_MISSING)
            orig_fetch = server._fetch_vault_ciphertext_rows_in_ram
            orig_stock = server.validate_vault_stock_for_quota
            orig_sb = server._create_supabase_client

            server.VAULT_DB_PATH = os.path.join(tmpdir, "vault_wd_timeout.db")
            audit_log.DEFAULT_AUDIT_LOG_PATH = os.path.join(tmpdir, "audit_wd_timeout.log")
            server._ensure_rbac_sqlite_tables()
            server._RBAC_SUPABASE_TABLES_MISSING["print_operators"] = True
            server._RBAC_SUPABASE_TABLES_MISSING["print_jobs"] = True
            server._create_supabase_client = lambda: None
            server.validate_vault_stock_for_quota = lambda quota, topics=None: None

            pk, sk = ML_KEM_768.keygen()
            sk_buf = bytearray(sk)
            rows = [
                crypto_core.encrypt_question(
                    {"qid": i + 1, "topic": "WdTimeoutSubj", "difficulty": "medium", "text": f"Write a short note on Timeout {i + 1}."},
                    pk,
                )
                for i in range(10)
            ]
            server._fetch_vault_ciphertext_rows_in_ram = lambda: list(rows)

            # 1. Test immediate abort responsiveness during watchdog pause
            abort_ev = threading.Event()
            seen_events = []

            def trigger_abort_soon():
                time.sleep(0.05)
                abort_ev.set()

            with patch.object(printer_health, "RAM_WATCHDOG_PAUSE_MB", 768), \
                 patch.object(printer_health, "RAM_WATCHDOG_RESUME_MB", 1024), \
                 patch.object(printer_health, "RAM_WATCHDOG_POLL_SEC", 2.0), \
                 patch.object(printer_health, "RAM_WATCHDOG_TIMEOUT_SEC", 30.0), \
                 patch.object(printer_health, "_query_memory_status", return_value=(550.0, 8192.0, 93.0)), \
                 patch.object(printer_health, "stop_unnecessary_apps", return_value={"stopped": [], "manual_required": []}):
                t_abort = threading.Thread(target=trigger_abort_soon, daemon=True)
                t_abort.start()
                t0 = time.monotonic()
                wd_ab = paper_builder.run_between_copy_ram_watchdog(
                    after_copy=1,
                    abort_event=abort_ev,
                    on_watchdog_event=lambda e, _s: seen_events.append(e),
                )
                dt = time.monotonic() - t0
                t_abort.join(timeout=1.0)
                self.assertEqual(wd_ab["outcome"], "aborted")
                self.assertLess(dt, 0.8, "Abort must wake watchdog immediately without waiting full 2s poll")
                self.assertEqual(seen_events, ["paused", "aborted"])

            # 2. Test safe timeout teardown leaves job PRINTING_IN_PROGRESS with copies_confirmed=1 for /resume
            captured_bufs = []

            def timeout_spy_stream(
                pdf_buffer,
                copies=1,
                printer_name=None,
                paper_size="A4",
                color_mode="mono",
                duplex_mode="simplex",
                on_page_done=None,
                on_copy_done=None,
                abort_event=None,
                send_flush_page_after=True,
                start_copy_num=1,
                total_copies=None,
                on_watchdog_event=None,
            ):
                captured_bufs.append((pdf_buffer, len(pdf_buffer)))
                completed = 0
                wd_pauses = 0
                for idx in range(copies):
                    if idx >= 1:
                        wd = paper_builder.run_between_copy_ram_watchdog(
                            after_copy=start_copy_num - 1 + completed,
                            abort_event=abort_event,
                            on_watchdog_event=on_watchdog_event,
                            pause_count=wd_pauses,
                        )
                        wd_pauses = wd["pause_count"]
                        if wd["outcome"] == "timeout":
                            return {"copies": completed, "aborted": False, "ram_timed_out": True}
                    completed += 1
                    if on_copy_done:
                        on_copy_done(start_copy_num - 1 + completed)
                return {"copies": completed, "aborted": False, "ram_timed_out": False}

            try:
                client = TestClient(server.app)
                coe_hdr = {"X-Admin-Password": os.environ.get("ADMIN_PASSWORD", "1234")}
                client.post("/admin/operators", headers=coe_hdr, json={"username": "op_wd2", "full_name": "WD2", "password": "pw123"})
                wrapped = crypto_core.wrap_private_key(sk_buf, "pw123")
                conn = sqlite3.connect(server.VAULT_DB_PATH)
                conn.execute(
                    "UPDATE print_operators SET encrypted_sk = ?, kdf_salt = ?, kdf_nonce = ? WHERE username = 'op_wd2'",
                    (wrapped["encrypted_sk"], wrapped["kdf_salt"], wrapped["kdf_nonce"]),
                )
                conn.commit()
                conn.close()
                op_hdr = {"Authorization": f"Bearer {client.post('/api/v1/operator/login', json={'username': 'op_wd2', 'password': 'pw123'}).json()['access_token']}"}
                bp = pattern_schema.PaperPatternBlueprint.model_validate(
                    {p["pattern_id"]: p for p in pattern_schema.get_system_presets()}["pat_ia_20m"]
                ).model_dump()
                bp["sections"] = bp["sections"][:1]
                bp["sections"][0]["sub_questions"] = bp["sections"][0]["sub_questions"][:2]
                jid = client.post(
                    "/admin/print-jobs",
                    headers=coe_hdr,
                    json={
                        "subject": "WdTimeoutSubj",
                        "pattern_id": bp["pattern_id"],
                        "blueprint_json": bp,
                        "copies": 2,
                        "operator_id": "op_wd2",
                        "total_questions": 2,
                        "difficulty_quota": {"easy": 0, "medium": 2, "hard": 0},
                        "topics": ["WdTimeoutSubj"],
                    },
                ).json()["job_id"]

                with patch.object(printer_health, "RAM_WATCHDOG_PAUSE_MB", 768), \
                     patch.object(printer_health, "RAM_WATCHDOG_RESUME_MB", 1024), \
                     patch.object(printer_health, "RAM_WATCHDOG_POLL_SEC", 0.02), \
                     patch.object(printer_health, "RAM_WATCHDOG_TIMEOUT_SEC", 0.06), \
                     patch.object(printer_health, "_query_memory_status", return_value=(520.0, 8192.0, 93.6)), \
                     patch.object(printer_health, "stop_unnecessary_apps", return_value={"stopped": [], "manual_required": []}), \
                     patch.object(paper_builder, "print_pdf_ram_silently", side_effect=timeout_spy_stream):
                    r_to = client.post(
                        f"/api/v1/operator/jobs/{jid}/print",
                        headers=op_hdr,
                        json={"password": "pw123", "printer_name": "Canon TimeoutPrinter"},
                    )
                    self.assertEqual(r_to.status_code, 200, r_to.text)
                    self.assertEqual(r_to.json()["status"], "PRINTING_IN_PROGRESS")
                    self.assertTrue(r_to.json()["ram_timed_out"])
                    self.assertEqual(r_to.json()["copies_completed"], 1)

                # PDF buffer zeroed & DB saved exact copies_confirmed=1 in PRINTING_IN_PROGRESS
                self.assertEqual(captured_bufs[0][0], bytearray(captured_bufs[0][1]))
                job_row = server._db_get_print_job(jid)
                self.assertEqual(job_row["status"], "PRINTING_IN_PROGRESS")
                self.assertEqual(job_row["copies_confirmed"], 1)

                # Deterministic /resume completes Copy 2 after operator frees RAM
                with patch.object(printer_health, "_query_memory_status", return_value=(2048.0, 8192.0, 75.0)), \
                     patch.object(paper_builder, "print_pdf_ram_silently", side_effect=timeout_spy_stream):
                    r_res = client.post(
                        f"/api/v1/operator/jobs/{jid}/resume",
                        headers=op_hdr,
                        json={"password": "pw123", "copies_already_printed": 1, "printer_name": "Canon TimeoutPrinter"},
                    )
                    self.assertEqual(r_res.status_code, 200, r_res.text)
                    self.assertEqual(r_res.json()["status"], "completed")
                    self.assertEqual(r_res.json()["copies_completed"], 2)

                with open(audit_log.DEFAULT_AUDIT_LOG_PATH, "r", encoding="utf-8") as fh:
                    log_txt = fh.read()
                self.assertIn("PRINT_PAUSED_RAM_TIMEOUT", log_txt)
                self.assertIn("PRINT_JOB_RESUMED", log_txt)
                self.assertTrue(audit_log.verify_audit_log(audit_log.DEFAULT_AUDIT_LOG_PATH))
            finally:
                sk_buf[:] = b"\x00" * len(sk_buf)
                server.VAULT_DB_PATH = orig_db
                audit_log.DEFAULT_AUDIT_LOG_PATH = orig_audit
                server._RBAC_SUPABASE_TABLES_MISSING.clear()
                server._RBAC_SUPABASE_TABLES_MISSING.update(orig_missing)
                server._fetch_vault_ciphertext_rows_in_ram = orig_fetch
                server.validate_vault_stock_for_quota = orig_stock
                server._create_supabase_client = orig_sb


if __name__ == "__main__":
    unittest.main(verbosity=2)
