"""
Wave 4c Chaos, Fuzzing & Concurrency Load Tests (Section 6 & 11):
- Deterministic fuzzing of pattern_schema, image decoder, job_spec HMAC/Ed25519, and forensic ID route
- Chaos tests: audit head corruption, job tampering, mid-print WAL crash recovery, Emergency Freeze (423), dropped cloud audit queuing/flush
- 100-user concurrent API load + 20-writer SQLite WAL stress test measuring p95 latency and asserting zero 'database is locked' or 5xx errors
"""

import base64
import json
import os
import random
import statistics
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor, as_completed
from types import SimpleNamespace
from unittest.mock import patch

from pydantic import ValidationError

from tests.offline_guard import TEST_SECRETS, enforce_offline_env, isolated_storage_context

enforce_offline_env()

from fastapi.testclient import TestClient  # noqa: E402

import audit_log  # noqa: E402
import job_spec  # noqa: E402
import pattern_schema  # noqa: E402
import server  # noqa: E402
from fingerprinting import fingerprint_registry  # noqa: E402
from station_agent import audit_emitter, job_verify, wal_journal  # noqa: E402


class TestWave4cChaosFuzzAndLoad(unittest.TestCase):
    def setUp(self) -> None:
        self.signing_key = TEST_SECRETS["JOB_SIGNING_KEY"]

    def _sample_blueprint(self) -> dict:
        bp = json.loads(json.dumps(pattern_schema.get_system_presets()[0]))
        bp["name"] = "Wave4c Stress Blueprint"
        bp["is_system_preset"] = False
        return pattern_schema.normalize_blueprint_payload(bp, subject="Computer Networks")

    def _create_signed_job(self, job_id: str, bp: dict, assigned_op: str = "op_load") -> dict:
        job = job_spec.create_signed_queue_job(
            {
                "job_id": job_id,
                "exam_title": f"Load Exam {job_id}",
                "topics": ["Computer Networks"],
                "total_questions": 2,
                "difficulty_quota": {"easy": 1, "medium": 1, "hard": 0},
                "copies": 2,
                "assigned_operator": assigned_op,
                "blueprint": bp,
            },
            signing_key=self.signing_key,
            user_id="coe_load",
        )
        return job

    def test_fuzz_blueprint_image_job_and_forensic_routes(self):
        rng = random.Random(20261213)
        bp_base = self._sample_blueprint()

        # 1. Fuzz PaperPatternBlueprint & extract_base64_image_bytes
        adversarial_strings = [
            "not_empty_invalid",
            "..",
            "../..",
            "%2e%2e",
            "%2e%2e%2f",
            "/etc/passwd",
            "C:\\Windows\\System32\\cmd.exe",
            "\x00\x01\xff",
            "A" * 5000,
            "data:image/png;base64,not_valid_base64!!!",
            "data:image/svg+xml;base64," + base64.b64encode(b"<svg onload=alert(1)/>").decode(),
        ]
        for idx, s in enumerate(adversarial_strings):
            with self.subTest(fuzz_img=idx):
                with self.assertRaises(ValueError):
                    pattern_schema.extract_base64_image_bytes(s)

        for idx in range(50):
            mutated = json.loads(json.dumps(bp_base))
            mode = idx % 3
            if mode == 0:
                mutated["unexpected_extra_field"] = f"fuzz_{idx}"
            elif mode == 1:
                mutated["exam_metadata"]["max_marks"] = rng.choice([0, -1, -999])
            else:
                mutated["name"] = "".join(chr(rng.randint(32, 126)) for _ in range(300))
            with self.assertRaises((ValidationError, ValueError)):
                pattern_schema.PaperPatternBlueprint.model_validate(mutated)

        # 2. Fuzz job_spec.verify_job_hmac
        valid_job = self._create_signed_job("JOB-FUZZ-01", bp_base)
        for _ in range(50):
            corrupt = json.loads(json.dumps(valid_job))
            field = rng.choice(["job_id", "exam_title", "paper_size", "signature", "pattern_hash", "copies"])
            if field == "copies":
                corrupt[field] = rng.randint(10, 9999)
            else:
                corrupt[field] = "".join(chr(rng.randint(33, 122)) for _ in range(16))
            self.assertFalse(job_spec.verify_job_hmac(corrupt, self.signing_key))

        # 3. Fuzz forensic DELETE route IDs under authenticated COE session
        with isolated_storage_context():
            server._ensure_rbac_sqlite_tables()
            server._db_upsert_institute_user({
                "username": "coe_fuzz",
                "full_name": "COE Fuzz",
                "role": "COE",
                "department_code": "EXAM_CELL",
                "password_hash": server.hash_operator_password("StrongCoePass!2026"),
                "is_active": True,
                "token_version": 1,
            })
            coe_tok = server.create_role_token("coe_fuzz", "COE", token_version=1)
            client = TestClient(server.app)
            for bad_id in ["..", "%2e%2e", "INV-123", "INV-ZZZZZZZZZZZZ", "abc%00def", "A" * 200]:
                resp = client.delete(
                    f"/api/v1/forensics/{bad_id}",
                    headers={"Authorization": f"Bearer {coe_tok}"},
                )
                self.assertIn(resp.status_code, (400, 404, 422), f"Unexpected {resp.status_code} for id={bad_id!r}")

    def test_chaos_audit_corruption_wal_crash_freeze_and_network_drop(self):
        with isolated_storage_context() as tmpdir:
            server._ensure_rbac_sqlite_tables()
            bp = self._sample_blueprint()

            # 1. Corrupt audit chain head -> fail-closed
            log_path = os.path.join(tmpdir, "chaos_audit.jsonl")
            audit_log.append_audit_event("SYS_BOOT", {"ok": True, "actor": "admin"}, log_path=log_path)
            head_path = f"{log_path}.head.json"
            self.assertTrue(os.path.exists(head_path))
            with open(head_path, "w", encoding="utf-8") as fh:
                json.dump({"last_hash": "0" * 64, "count": 999}, fh)
            with self.assertRaises(ValueError):
                audit_log.verify_audit_log(log_path, fail_on_missing=True)

            # 2. Corrupt serialized job file -> JobVerificationError
            job = self._create_signed_job("JOB-CHAOS-1", bp)
            bad_job_path = os.path.join(tmpdir, "print_job.json")
            with open(bad_job_path, "w", encoding="utf-8") as fh:
                fh.write("{corrupt-json")
            with self.assertRaises(job_verify.JobVerificationError):
                job_verify.load_and_verify_job(bad_job_path)

            # 3. WAL crash recovery -> blocks until operator re-verifies
            wal_path = os.path.join(tmpdir, "chaos_wal.jsonl")
            w1 = wal_journal.WALJournal(wal_path=wal_path)
            w1.begin_operation("OP-CRASH", job_id="JOB-CHAOS-1", batch_id="B-CHAOS", copies_requested=5, station_id="STA-C")
            w1.checkpoint_copy("OP-CRASH", 2)
            w2 = wal_journal.WALJournal(wal_path=wal_path)
            with self.assertRaises(wal_journal.CrashRecoveryReverificationRequired):
                w2.assert_clean_or_reverified(operator_reverified=False)
            w2.mark_operator_reverified("OP-CRASH", "op_chaos")
            w2.assert_clean_or_reverified(operator_reverified=False)

            # 4. Dropped cloud network on edge audit -> queued offline, flushed when restored
            q_file = os.path.join(tmpdir, "edge_queue.jsonl")
            e_log = os.path.join(tmpdir, "edge_local.jsonl")

            class _DownClient:
                def table(self, _name):
                    raise ConnectionError("network unreachable")

            class _UpClient:
                def __init__(self):
                    self.inserted = []

                def table(self, _name):
                    parent = self

                    class _T:
                        def insert(self, payload):
                            parent.inserted.append(payload)
                            return SimpleNamespace(execute=lambda: SimpleNamespace(data=[payload]))

                    return _T()

            with patch.object(audit_log, "_get_supabase_client", return_value=_DownClient()):
                audit_emitter.emit_event("PRINT_START", "JOB-CHAOS-1", "STA-C", {"copy": 1}, queue_file=q_file, local_audit_path=e_log)
            self.assertTrue(os.path.exists(q_file))

            up = _UpClient()
            with patch.object(audit_log, "_get_supabase_client", return_value=up):
                flushed = audit_emitter.flush_offline_queue(queue_file=q_file)
            self.assertEqual(flushed, 1)
            self.assertEqual(len(up.inserted), 1)
            self.assertFalse(os.path.exists(q_file))

            # 5. Emergency Print Freeze blocks print, resume, and reprint routes with HTTP 423
            server._db_create_operator("op_freeze", "Op Freeze", server.hash_operator_password("StrongOpPass!2026"))
            op_tok = server.create_role_token("op_freeze", "PRINT_OPERATOR", token_version=1)
            server._db_insert_print_job(job)
            server._db_set_system_control("EMERGENCY_PRINT_FREEZE", "true", "institute_admin")

            from station_agent import api as station_api
            st_client = TestClient(station_api.station_app)
            hdr = {"Authorization": f"Bearer {op_tok}"}
            r_print = st_client.post("/api/v1/operator/jobs/JOB-CHAOS-1/print", json={"password": "StrongOpPass!2026"}, headers=hdr)
            r_resume = st_client.post("/api/v1/operator/jobs/JOB-CHAOS-1/resume", json={"password": "StrongOpPass!2026", "batch_id": "B-1"}, headers=hdr)
            r_reprint = st_client.post("/api/v1/operator/jobs/JOB-CHAOS-1/reprint-jammed", json={"password": "StrongOpPass!2026", "batch_id": "B-1", "copy_numbers": [1]}, headers=hdr)
            self.assertEqual(r_print.status_code, 423)
            self.assertEqual(r_resume.status_code, 423)
            self.assertEqual(r_reprint.status_code, 423)

    def test_load_100_concurrent_users_and_20_sqlite_wal_writers(self):
        with isolated_storage_context() as tmpdir:
            server._ensure_rbac_sqlite_tables()
            fingerprint_registry.ensure_fingerprint_sqlite_tables(server.VAULT_DB_PATH)
            bp = self._sample_blueprint()

            server._db_upsert_institute_user({
                "username": "coe_load",
                "full_name": "COE Load",
                "role": "COE",
                "department_code": "EXAM_CELL",
                "password_hash": server.hash_operator_password("StrongCoePass!2026"),
                "is_active": True,
                "token_version": 1,
            })
            coe_tok = server.create_role_token("coe_load", "COE", token_version=1)

            # Seed 20 distinct print jobs for concurrent writer lock stress test
            for i in range(20):
                job = self._create_signed_job(f"JOB-LOAD-{i:02d}", bp)
                server._db_insert_print_job(job)

            # Phase A: 100 concurrent API clients reading authenticated + health routes
            client = TestClient(server.app)
            api_latencies_ms = []
            api_statuses = []
            api_errors = []
            lock = threading.Lock()

            def _hit_api(idx: int):
                endpoint = ("/api/v1/auth/me", "/api/v1/vault-stats", "/api/v1/health/live")[idx % 3]
                t0 = time.perf_counter()
                try:
                    resp = client.get(endpoint, headers={"Authorization": f"Bearer {coe_tok}"})
                    dt = (time.perf_counter() - t0) * 1000.0
                    with lock:
                        api_latencies_ms.append(dt)
                        api_statuses.append(resp.status_code)
                except Exception as exc:
                    with lock:
                        api_errors.append(repr(exc))

            with ThreadPoolExecutor(max_workers=100) as pool:
                futs = [pool.submit(_hit_api, i) for i in range(100)]
                for f in as_completed(futs):
                    f.result()

            self.assertEqual(api_errors, [], f"API load exceptions: {api_errors}")
            self.assertTrue(all(st == 200 for st in api_statuses), f"Non-200 statuses: {set(api_statuses)}")
            api_p95 = sorted(api_latencies_ms)[int(0.95 * len(api_latencies_ms)) - 1]
            self.assertLess(api_p95, 5000.0, f"API p95 unexpectedly high: {api_p95:.2f}ms")

            # Phase B: 20 concurrent SQLite WAL writers (lock + question fingerprint + audit append)
            import uuid as _uuid

            wal_audit_path = os.path.join(tmpdir, "load_audit.jsonl")
            write_latencies_ms = []
            write_errors = []

            def _concurrent_writer(idx: int):
                jid = f"JOB-LOAD-{idx:02d}"
                bid = str(_uuid.uuid4())
                doc_fp_id = str(_uuid.uuid4())
                t0 = time.perf_counter()
                try:
                    server._db_lock_job_for_printing(jid, {"qids": ["Q1", "Q2"], "idx": idx}, bid, idempotency_key=f"IDEM-{idx}")
                    fingerprint_registry.get_or_create_question_fingerprints_for_batch(
                        batch_id=bid,
                        document_fingerprint_id=doc_fp_id,
                        job_id=jid,
                        exam_id="EXAM-LOAD",
                        printer_id="PRN-LOAD",
                        question_specs=[{"question_id": "Q1", "question_sequence": 1}, {"question_id": "Q2", "question_sequence": 2}],
                        db_path=server.VAULT_DB_PATH,
                    )
                    audit_log.append_audit_event("LOAD_LOCK", {"job_id": jid, "actor": "coe_load"}, log_path=wal_audit_path)
                    dt = (time.perf_counter() - t0) * 1000.0
                    with lock:
                        write_latencies_ms.append(dt)
                except Exception as exc:
                    with lock:
                        write_errors.append(f"worker {idx}: {type(exc).__name__}: {exc}")

            with ThreadPoolExecutor(max_workers=20) as pool:
                futs = [pool.submit(_concurrent_writer, i) for i in range(20)]
                for f in as_completed(futs):
                    f.result()

            self.assertEqual(write_errors, [], f"Concurrent SQLite writer failures (lock check): {write_errors}")
            write_p95 = sorted(write_latencies_ms)[int(0.95 * len(write_latencies_ms)) - 1]
            self.assertTrue(audit_log.verify_audit_log(wal_audit_path, fail_on_missing=True))
            with open(wal_audit_path, "r", encoding="utf-8") as fh:
                self.assertEqual(sum(1 for ln in fh if ln.strip()), 20)
            print(
                f"\n[Wave4c Load Metrics] 100 API threads p95={api_p95:.2f}ms (mean={statistics.mean(api_latencies_ms):.2f}ms); "
                f"20 concurrent SQLite WAL writers p95={write_p95:.2f}ms, 0 lock/5xx errors."
            )


if __name__ == "__main__":
    unittest.main()
