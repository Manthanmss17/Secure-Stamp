"""
Wave 3a Security & Integrity Tests:
- J-01..J-03: Ed25519 job signatures, pattern_hash / paper_size / lock digest binding, expiry/not_before, clean topics
- A-01 / A-02: Keyed HMAC audit entries, head-anchor tail truncation detection, paginated seed replay guard, cloud chain verification, thread-safe locked appends
- U5: Atomic server-side print job single-use transition (HTTP 409 on double-lock)
- U10: Edge audit emitter standardized on public.audit_logs + offline queue flush
"""

import datetime
import json
import os
import tempfile
import threading
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from tests.offline_guard import TEST_SECRETS, enforce_offline_env, isolated_storage_context

enforce_offline_env()

import audit_log  # noqa: E402
import job_spec  # noqa: E402
import pattern_schema  # noqa: E402
import server  # noqa: E402
from fastapi import HTTPException  # noqa: E402
from station_agent import audit_emitter, job_verify  # noqa: E402


class TestWave3aJobAndAuditIntegrity(unittest.TestCase):
    def setUp(self) -> None:
        self.signing_key = TEST_SECRETS["JOB_SIGNING_KEY"]

    def _sample_blueprint(self) -> dict:
        bp = json.loads(json.dumps(pattern_schema.get_system_presets()[0]))
        bp["name"] = "Wave3a Blueprint"
        bp["is_system_preset"] = False
        bp["exam_metadata"]["paper_layout_standard"] = "Legal"
        return pattern_schema.normalize_blueprint_payload(bp, subject="Operating Systems")

    def test_j01_j02_j03_ed25519_signing_expiry_and_pattern_hash(self):
        with self.assertRaises(ValueError):
            job_spec.create_signed_queue_job(
                {"exam_title": "Short Key", "total_questions": 2, "difficulty_quota": {"easy": 2, "medium": 0, "hard": 0}},
                signing_key="too-short",
            )

        bp = self._sample_blueprint()
        job = job_spec.create_signed_queue_job(
            {
                "exam_title": "OS Midsem",
                "topics": [{"topic": "Operating Systems"}],
                "total_questions": 2,
                "difficulty_quota": {"easy": 1, "medium": 1, "hard": 0},
                "copies": 5,
                "assigned_operator": "op_alpha",
                "blueprint": bp,
            },
            signing_key=self.signing_key,
            user_id="coe_chief_1",
        )
        self.assertEqual(job["signature_alg"], "Ed25519")
        self.assertEqual(job["topics"], ["Operating Systems"])
        self.assertEqual(job["paper_size"], "Legal")
        self.assertEqual(job["provisioned_by"], "coe_chief_1")
        self.assertTrue(job_spec.verify_job_hmac(job, self.signing_key))
        verified = job_verify.verify_job_dict(dict(job), self.signing_key)
        self.assertEqual(verified["paper_size"], "Legal")

        # Tampering pattern_blueprint silently must fail pattern_hash check
        tampered_bp = dict(job)
        bad_bp = json.loads(json.dumps(bp))
        bad_bp["sections"][0]["allocated_marks"] = 99
        tampered_bp["pattern_blueprint"] = bad_bp
        tampered_bp["blueprint"] = bad_bp
        self.assertFalse(job_spec.verify_job_hmac(tampered_bp, self.signing_key))
        with self.assertRaises(job_verify.JobVerificationError):
            job_verify.verify_job_dict(tampered_bp, self.signing_key)

        # Tampering paper_size must fail signature
        tampered_size = dict(job)
        tampered_size["paper_size"] = "Letter"
        self.assertFalse(job_spec.verify_job_hmac(tampered_size, self.signing_key))

        # Tampering selected_qids_lock vs digest must fail
        locked = dict(job)
        lock_obj = {"qids": ["Q1", "Q2"], "batch_id": "B-1", "hmac": "abcd"}
        locked["selected_qids_lock"] = lock_obj
        locked["selected_qids_lock_digest"] = job_spec.compute_selected_qids_lock_digest(lock_obj)
        locked["signature"] = job_spec.compute_job_hmac(locked, self.signing_key)
        self.assertTrue(job_spec.verify_job_hmac(locked, self.signing_key))
        locked_tampered = json.loads(json.dumps(locked))
        locked_tampered["selected_qids_lock"]["qids"] = ["Q9", "Q10"]
        self.assertFalse(job_spec.verify_job_hmac(locked_tampered, self.signing_key))

        # Expired job must fail verify_job_dict
        past = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=2)).isoformat()
        expired_job = job_spec.create_signed_queue_job(
            {
                "exam_title": "Expired Exam",
                "topics": ["DBMS"],
                "total_questions": 1,
                "difficulty_quota": {"easy": 1, "medium": 0, "hard": 0},
                "exp": past,
            },
            signing_key=self.signing_key,
        )
        with self.assertRaises(job_verify.JobVerificationError):
            job_verify.verify_job_dict(expired_job, self.signing_key)

        # Future not_before must fail verify_job_dict
        future = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=2)).isoformat()
        future_job = job_spec.create_signed_queue_job(
            {
                "exam_title": "Future Exam",
                "topics": ["DBMS"],
                "total_questions": 1,
                "difficulty_quota": {"easy": 1, "medium": 0, "hard": 0},
                "not_before": future,
            },
            signing_key=self.signing_key,
        )
        with self.assertRaises(job_verify.JobVerificationError):
            job_verify.verify_job_dict(future_job, self.signing_key)

    def test_a01_a02_keyed_audit_chain_head_anchor_and_concurrency(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmpdir:
            log_path = os.path.join(tmpdir, "audit.jsonl")
            # Missing log fails closed
            with self.assertRaises(ValueError):
                audit_log.verify_audit_log(log_path, fail_on_missing=True)

            # Concurrent appends produce a strictly valid chain
            errors = []

            def worker(idx: int):
                try:
                    audit_log.append_audit_event("CONCURRENT_EVENT", {"worker": idx}, log_path=log_path)
                except Exception as exc:
                    errors.append(exc)

            threads = [threading.Thread(target=worker, args=(i,)) for i in range(10)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            self.assertEqual(errors, [])
            self.assertTrue(audit_log.verify_audit_log(log_path, fail_on_missing=True))

            # Tail truncation without updating head anchor must be detected!
            with open(log_path, "r", encoding="utf-8") as fh:
                lines = fh.readlines()
            self.assertEqual(len(lines), 10)
            with open(log_path, "w", encoding="utf-8") as fh:
                fh.writelines(lines[:-1])
            with self.assertRaises(ValueError):
                audit_log.verify_audit_log(log_path, fail_on_missing=True)

            # Corrupting last line HMAC while keeping valid prev/entry hashes fails
            with open(log_path, "w", encoding="utf-8") as fh:
                fh.writelines(lines)
            last_obj = json.loads(lines[-1])
            last_obj["entry_hmac"] = "0" * 64
            lines[-1] = json.dumps(last_obj) + "\n"
            with open(log_path, "w", encoding="utf-8") as fh:
                fh.writelines(lines)
            with self.assertRaises(ValueError):
                audit_log.verify_audit_log(log_path, fail_on_missing=True)

    def test_a01_cloud_verification_and_seed_pagination(self):
        # Mock Supabase returning 1,250 rows across 2 pages for has_seed_commitment
        rows_all = [{"details": {"seed_commitment": f"seed-{i}"}} for i in range(1250)]

        class _FakeQuery:
            def __init__(self, dataset):
                self.dataset = dataset
                self._start = 0
                self._end = len(dataset) - 1

            def select(self, *_args, **_kwargs):
                return self

            def order(self, *_args, **_kwargs):
                return self

            def range(self, start, end):
                self._start = start
                self._end = end
                return self

            def limit(self, lim):
                self._end = min(len(self.dataset) - 1, lim - 1)
                return self

            def insert(self, _payload):
                return self

            def execute(self):
                return SimpleNamespace(data=self.dataset[self._start : self._end + 1])

        orig_get_sb = audit_log._get_supabase_client
        try:
            with patch.object(audit_log, "_get_pg_pool", return_value=None):
                audit_log._get_supabase_client = lambda: SimpleNamespace(table=lambda _name: _FakeQuery(rows_all))
                self.assertTrue(audit_log.has_seed_commitment("seed-1249", log_path="__nonexistent__.jsonl"))
                self.assertFalse(audit_log.has_seed_commitment("seed-missing", log_path="__nonexistent__.jsonl"))

                # Cloud tamper detection
                with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmpdir:
                    p = os.path.join(tmpdir, "cloud.jsonl")
                    e1 = audit_log.append_audit_event("E1", {"a": 1}, log_path=p)
                    e2 = audit_log.append_audit_event("E2", {"a": 2}, log_path=p)
                    cloud_rows = [
                        {
                            "id": 1,
                            "seq": e1["seq"],
                            "event_type": e1["event"],
                            "details": {**e1["details"], "_seq": e1["seq"], "_entry_hmac": e1["entry_hmac"], "_audit_timestamp": e1["timestamp"]},
                            "entry_hash": e1["entry_hash"],
                            "prev_hash": e1["prev_hash"],
                            "entry_hmac": e1["entry_hmac"],
                            "created_at": e1["timestamp"],
                        },
                        {
                            "id": 2,
                            "seq": e2["seq"],
                            "event_type": e2["event"],
                            "details": {"a": 999, "_seq": e2["seq"], "_entry_hmac": e2["entry_hmac"], "_audit_timestamp": e2["timestamp"]},
                            "entry_hash": e2["entry_hash"],
                            "prev_hash": e2["prev_hash"],
                            "entry_hmac": e2["entry_hmac"],
                            "created_at": e2["timestamp"],
                        },
                    ]
                    audit_log._get_supabase_client = lambda: SimpleNamespace(table=lambda _name: _FakeQuery(cloud_rows))
                    res = audit_log.verify_cloud_audit_logs()
                    self.assertTrue(res["checked"])
                    self.assertFalse(res["valid"])
                    self.assertEqual(res["broken_index"], 2)
        finally:
            audit_log._get_supabase_client = orig_get_sb

    def test_u5_atomic_job_lock_rejects_double_print_and_u10_emitter(self):
        with isolated_storage_context() as tmpdir:
            server._ensure_rbac_sqlite_tables()
            signed_job = job_spec.create_signed_queue_job(
                {
                    "job_id": "JOB-W3A-RACE-01",
                    "exam_title": "Atomicity Test",
                    "topics": ["DBMS"],
                    "total_questions": 2,
                    "difficulty_quota": {"easy": 1, "medium": 1, "hard": 0},
                    "copies": 3,
                    "assigned_operator": "op_race",
                },
                signing_key=self.signing_key,
                user_id="coe_admin",
            )
            server._db_insert_print_job(signed_job)

            lock_payload = {"qids": ["1", "2"], "batch_id": "B-RACE-1", "hmac": "deadbeef"}
            server._db_lock_job_for_printing(
                "JOB-W3A-RACE-01",
                lock_payload,
                "B-RACE-1",
                idempotency_key="idem-race-1",
            )

            # Second attempt must fail atomically with HTTP 409
            with self.assertRaises(HTTPException) as ctx:
                server._db_lock_job_for_printing("JOB-W3A-RACE-01", lock_payload, "B-RACE-2")
            self.assertEqual(ctx.exception.status_code, 409)

            # Deserialized locked job remains Ed25519 signature-valid
            loaded = server._db_get_print_job("JOB-W3A-RACE-01")
            self.assertIsNotNone(loaded)
            self.assertEqual(loaded["status"], "PRINTING_IN_PROGRESS")
            self.assertTrue(loaded["signature_valid"])
            self.assertEqual(loaded["locked_batch_id"], "B-RACE-1")

            # U10: station_agent.audit_emitter targets public.audit_logs and flushes offline queue
            inserted_tables = []

            class _TableInsert:
                def __init__(self, tbl_name, fail=False):
                    self.tbl_name = tbl_name
                    self.fail = fail

                def insert(self, payload):
                    inserted_tables.append((self.tbl_name, payload))
                    return self

                def execute(self):
                    if self.fail:
                        raise RuntimeError("cloud unavailable")
                    return SimpleNamespace(data=[{}])

            queue_file = os.path.join(tmpdir, "edge_queue.jsonl")
            local_log = os.path.join(tmpdir, "edge_local.jsonl")
            orig_get_sb = audit_log._get_supabase_client
            try:
                audit_log._get_supabase_client = lambda: SimpleNamespace(table=lambda name: _TableInsert(name, fail=True))
                ok_offline = audit_emitter.emit_event(
                    "PRINT_COMPLETE",
                    "JOB-W3A-RACE-01",
                    "ST-1",
                    {"copies": 3},
                    queue_file=queue_file,
                    local_audit_path=local_log,
                )
                self.assertFalse(ok_offline)
                self.assertTrue(os.path.exists(queue_file))
                self.assertTrue(audit_log.verify_audit_log(local_log, fail_on_missing=True))

                inserted_tables.clear()
                audit_log._get_supabase_client = lambda: SimpleNamespace(table=lambda name: _TableInsert(name, fail=False))
                flushed = audit_emitter.flush_offline_queue(queue_file=queue_file)
                self.assertEqual(flushed, 1)
                self.assertFalse(os.path.exists(queue_file))
                self.assertEqual(inserted_tables[0][0], "audit_logs")
            finally:
                audit_log._get_supabase_client = orig_get_sb


if __name__ == "__main__":
    unittest.main(verbosity=2)
