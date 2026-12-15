"""
Tests for PostgreSQL compatibility adapter, multi-worker advisory audit chain,
strict SQL dialect translation, and live Postgres concurrency invariants (D4).
"""

import os
import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))


class TestPostgresSqlTranslation(unittest.TestCase):
    def test_translate_placeholders_preserves_string_literals(self):
        from backend.app.core.database import translate_sqlite_sql_for_postgres

        sql = "SELECT * FROM questions WHERE qtext = 'What? Really?' AND id = ? AND status = ?"
        pg_sql = translate_sqlite_sql_for_postgres(sql)
        self.assertEqual(
            pg_sql,
            "SELECT * FROM questions WHERE qtext = 'What? Really?' AND id = %s AND status = %s",
        )

    def test_translate_pragma_table_info_and_sqlite_master(self):
        from backend.app.core.database import translate_sqlite_sql_for_postgres

        pragma_sql = translate_sqlite_sql_for_postgres("PRAGMA table_info(print_jobs)")
        self.assertIn("information_schema.columns", pragma_sql.lower())
        self.assertIn("print_jobs", pragma_sql)

        master_sql = translate_sqlite_sql_for_postgres(
            "SELECT name FROM sqlite_master WHERE type='table'"
        )
        self.assertIn("information_schema.tables", master_sql.lower())

    def test_translate_begin_immediate_and_insert_or_ignore(self):
        from backend.app.core.database import translate_sqlite_sql_for_postgres

        self.assertEqual(translate_sqlite_sql_for_postgres("BEGIN IMMEDIATE").strip().upper(), "BEGIN")
        ins = translate_sqlite_sql_for_postgres(
            "INSERT OR IGNORE INTO departments (dept_code, dept_name) VALUES (?, ?)"
        )
        self.assertIn("INSERT INTO departments", ins)
        self.assertIn("ON CONFLICT DO NOTHING", ins)
        self.assertNotIn("OR IGNORE", ins.upper())

    def test_translate_insert_or_replace_to_on_conflict_do_update(self):
        from backend.app.core.database import translate_sqlite_sql_for_postgres

        ins = translate_sqlite_sql_for_postgres(
            """
            INSERT OR REPLACE INTO system_controls (
                control_key, control_value, updated_by, updated_at
            ) VALUES (?, ?, ?, ?)
            """
        )
        self.assertIn("ON CONFLICT (control_key) DO UPDATE SET", ins)
        self.assertIn("control_value = EXCLUDED.control_value", ins)
        self.assertNotIn("OR REPLACE", ins.upper())

    def test_translate_autoincrement_and_blob_ddl(self):
        from backend.app.core.database import translate_sqlite_sql_for_postgres

        ddl = translate_sqlite_sql_for_postgres(
            "CREATE TABLE IF NOT EXISTS t (id INTEGER PRIMARY KEY AUTOINCREMENT, payload BLOB)"
        )
        self.assertIn("SERIAL PRIMARY KEY", ddl.upper())
        self.assertIn("BYTEA", ddl.upper())
        self.assertNotIn("AUTOINCREMENT", ddl.upper())

    def test_db_error_tuples_exported_and_compat_row_matches_sqlite_row(self):
        from backend.app.core.database import DB_INTEGRITY_ERRORS, DB_OPERATIONAL_ERRORS, CompatRow

        self.assertTrue(len(DB_INTEGRITY_ERRORS) >= 1)
        self.assertTrue(len(DB_OPERATIONAL_ERRORS) >= 1)

        row = CompatRow(["username", "role"], ("alice", "COE"))
        self.assertEqual(row[0], "alice")
        self.assertEqual(row["role"], "COE")
        self.assertEqual(dict(row), {"username": "alice", "role": "COE"})
        u, r = row
        self.assertEqual((u, r), ("alice", "COE"))


@unittest.skipUnless(
    (os.environ.get("DATABASE_URL") or "").strip().startswith(("postgres://", "postgresql://")),
    "Live PostgreSQL DATABASE_URL not configured in this unit run",
)
class TestLivePostgresConcurrency(unittest.TestCase):
    def test_schema_init_is_idempotent(self):
        from backend.app.core.schema import _ensure_rbac_sqlite_tables
        from fingerprinting.fingerprint_registry import ensure_fingerprint_sqlite_tables
        from ingestion import init_vault_db

        _ensure_rbac_sqlite_tables()
        _ensure_rbac_sqlite_tables()
        init_vault_db()
        ensure_fingerprint_sqlite_tables()

    def test_parallel_job_lock_single_winner_on_postgres(self):
        import secrets
        from backend.app.core.database import connect_sqlite
        from backend.app.core.schema import _ensure_rbac_sqlite_tables
        from backend.app.repositories.jobs_blueprints_db import (
            _db_insert_print_job,
            _db_lock_job_for_printing,
        )

        os.environ.setdefault("JOB_SIGNING_KEY", secrets.token_hex(32))
        _ensure_rbac_sqlite_tables()
        job_id = "JOB-PG-RACE-01"
        conn = connect_sqlite("")
        try:
            conn.execute("DELETE FROM print_jobs WHERE job_id = ?", (job_id,))
            conn.commit()
        finally:
            conn.close()

        _db_insert_print_job(
            {
                "job_id": job_id,
                "exam_title": "PG Race Exam",
                "topics": ["OS"],
                "total_questions": 2,
                "difficulty_quota": {"easy": 1, "medium": 1, "hard": 0},
                "copies": 1,
                "paper_size": "A4",
                "assigned_operator": "op1",
                "status": "pending",
                "signature": "sig",
                "created_at": "2026-12-15T00:00:00+00:00",
            }
        )

        def _try_lock(idx: int):
            try:
                _db_lock_job_for_printing(
                    job_id,
                    {"qids": ["1", "2"]},
                    f"BATCH-PG-{idx}",
                    idempotency_key=f"idem-pg-{idx}",
                )
                return ("OK", idx)
            except Exception as exc:
                return ("ERR", str(exc))

        with ThreadPoolExecutor(max_workers=12) as pool:
            results = list(pool.map(_try_lock, range(20)))

        winners = [r for r in results if r[0] == "OK"]
        self.assertEqual(len(winners), 1, f"Expected exactly 1 lock winner, got {results}")

    def test_server_time_nonce_replay_blocked_on_postgres(self):
        import time
        import uuid
        from backend.app.core.schema import _ensure_rbac_sqlite_tables
        from job_spec import _consume_server_time_nonce_persistent

        _ensure_rbac_sqlite_tables()
        nonce = f"pg-nonce-{uuid.uuid4().hex}"
        now_u = int(time.time())
        _consume_server_time_nonce_persistent(nonce, issued_unix=now_u, now_unix=now_u, ttl_seconds=120)
        with self.assertRaises(ValueError):
            _consume_server_time_nonce_persistent(nonce, issued_unix=now_u, now_unix=now_u, ttl_seconds=120)

    def test_concurrent_audit_append_no_chain_fork_on_postgres(self):
        import audit_log as al
        from backend.app.core.schema import _ensure_rbac_sqlite_tables

        _ensure_rbac_sqlite_tables()

        def _write(i: int):
            return al.append_audit_event("PG_CONCURRENT_TEST", {"worker": i})

        with ThreadPoolExecutor(max_workers=10) as pool:
            entries = list(pool.map(_write, range(20)))

        seqs = sorted(int(e["seq"]) for e in entries)
        self.assertEqual(len(set(seqs)), 20, f"Duplicate sequence numbers detected: {seqs}")
        check = al.verify_cloud_audit_logs(limit=5000)
        self.assertTrue(check["valid"], f"Postgres audit chain broken: {check}")

    def test_two_person_station_enrollment_on_postgres(self):
        import base64
        import hashlib
        from backend.app.core.database import connect_sqlite
        from backend.app.core.schema import _ensure_rbac_sqlite_tables
        from backend.app.repositories.users_db import (
            _db_approve_station,
            _db_enroll_station_pubkey,
            _db_get_station_by_id,
            _db_revoke_station,
        )
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        from encryption_engine import crypto_core as cc

        _ensure_rbac_sqlite_tables()
        sid = "pg-station-enroll-01"
        conn = connect_sqlite("")
        try:
            conn.execute("DELETE FROM print_stations WHERE station_id = ?", (sid,))
            conn.commit()
        finally:
            conn.close()

        pk_bytes, _sk = cc.mlkem_keygen()
        pk_b64 = base64.b64encode(pk_bytes).decode("ascii")
        auth_pub = Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        auth_b64 = base64.b64encode(auth_pub).decode("ascii")
        enrolled = _db_enroll_station_pubkey(
            station_id=sid,
            operator_username="pg_op_1",
            mlkem_public_key_b64=pk_b64,
            station_auth_pubkey_b64=auth_b64,
            enrolled_by="pilot-coe-1",
        )
        self.assertEqual(enrolled["status"], "PENDING_APPROVAL")
        from fastapi import HTTPException

        with self.assertRaises(HTTPException) as ctx:
            _db_approve_station(sid, "pilot-coe-1", expected_fingerprint_sha256=enrolled["fingerprint_sha256"])
        self.assertEqual(ctx.exception.status_code, 403)

        approved = _db_approve_station(
            sid,
            "pilot-approver-1",
            expected_fingerprint_sha256=hashlib.sha256(pk_bytes).hexdigest(),
        )
        self.assertEqual(approved["status"], "ACTIVE")
        st = _db_get_station_by_id(sid)
        self.assertIsNotNone(st)
        self.assertEqual(st["approved_by"], "pilot-approver-1")

        revoked = _db_revoke_station(sid, "pilot-coe-1")
        self.assertEqual(revoked["status"], "REVOKED")


if __name__ == "__main__":
    unittest.main()
