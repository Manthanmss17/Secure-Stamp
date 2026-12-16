"""F3 regression tests: SQLite + PostgreSQL >1,000-row audit chain, tamper detection, and /audit-logs/verify."""

import datetime
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tests.offline_guard import TEST_SECRETS, enforce_offline_env  # noqa: E402

enforce_offline_env()

import audit_log  # noqa: E402


def _seed_pg_chain(pg_dsn: str, count: int) -> None:
    """Seed `count` validly chained & HMAC-signed audit rows into PostgreSQL."""
    import psycopg  # type: ignore

    key = audit_log._get_audit_hmac_key()
    with psycopg.connect(pg_dsn) as conn:
        audit_log._ensure_pg_audit_tables(conn)
        conn.execute("TRUNCATE TABLE audit_logs RESTART IDENTITY")
        conn.execute("DELETE FROM system_controls WHERE control_key = 'AUDIT_CHAIN_HEAD'")
        prev_hash = audit_log.GENESIS_HASH
        rows = []
        last_ts = ""
        for seq in range(1, count + 1):
            ts = datetime.datetime.now(datetime.timezone.utc).isoformat()
            last_ts = ts
            details = {"n": seq, "actor": "f3_seed"}
            core = {"seq": seq, "timestamp": ts, "event": "F3_SEED_EVENT", "details": details}
            e_hash = audit_log._compute_entry_hash(prev_hash, core)
            entry = {**core, "prev_hash": prev_hash, "entry_hash": e_hash}
            e_hmac = audit_log._compute_entry_hmac(entry, key)
            rows.append((
                seq,
                "F3_SEED_EVENT",
                None,
                "f3_seed",
                json.dumps(details, sort_keys=True, ensure_ascii=False),
                e_hash,
                prev_hash,
                e_hmac,
                ts,
            ))
            prev_hash = e_hash
        with conn.cursor() as cur:
            cur.executemany(
                """
                INSERT INTO audit_logs (
                    seq, event_type, job_id, actor, details, entry_hash, prev_hash, entry_hmac, created_at
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                rows,
            )
        anchor = {
            "last_seq": count,
            "last_entry_hash": prev_hash,
            "head_hmac": audit_log._compute_head_hmac(count, prev_hash, key),
            "updated_at": last_ts,
        }
        conn.execute(
            """
            INSERT INTO system_controls (control_key, control_value, updated_by, updated_at)
            VALUES ('AUDIT_CHAIN_HEAD', %s, 'AUDIT_LOG', %s)
            ON CONFLICT (control_key) DO UPDATE SET control_value = EXCLUDED.control_value, updated_at = EXCLUDED.updated_at
            """,
            (json.dumps(anchor, sort_keys=True), last_ts),
        )
        conn.commit()


class TestF3SqliteAuditChain(unittest.TestCase):
    def test_sqlite_1500_rows_verify_and_detect_delete_truncate_reorder_edit(self):
        with tempfile.TemporaryDirectory() as td:
            log_p = os.path.join(td, "audit_1500.jsonl")
            key = TEST_SECRETS["AUDIT_SIGNING_KEY"].encode("utf-8")
            with patch.dict(os.environ, {**TEST_SECRETS, "DATABASE_URL": "", "SUPABASE_URL": "", "SUPABASE_KEY": ""}, clear=False):
                # Write 1,505 validly chained entries
                prev_hash = audit_log.GENESIS_HASH
                lines = []
                last_ts = ""
                for seq in range(1, 1506):
                    ts = datetime.datetime.now(datetime.timezone.utc).isoformat()
                    last_ts = ts
                    core = {"seq": seq, "timestamp": ts, "event": "F3_SQ", "details": {"n": seq}}
                    eh = audit_log._compute_entry_hash(prev_hash, core)
                    ent = {**core, "prev_hash": prev_hash, "entry_hash": eh}
                    ent["entry_hmac"] = audit_log._compute_entry_hmac(ent, key)
                    lines.append(json.dumps(ent, sort_keys=True))
                    prev_hash = eh
                Path(log_p).write_text("\n".join(lines) + "\n", encoding="utf-8")
                anchor = {
                    "last_seq": 1505,
                    "last_entry_hash": prev_hash,
                    "head_hmac": audit_log._compute_head_hmac(1505, prev_hash, key),
                    "updated_at": last_ts,
                }
                Path(log_p + ".head.json").write_text(json.dumps(anchor), encoding="utf-8")

                self.assertTrue(audit_log.verify_audit_log(log_p, fail_on_missing=True))
                tail_h = audit_log.get_last_entry_hash(log_p)
                self.assertIsInstance(tail_h, str)
                self.assertEqual(tail_h, prev_hash)

                # Delete middle row
                del_lines = lines[:700] + lines[701:]
                Path(log_p).write_text("\n".join(del_lines) + "\n", encoding="utf-8")
                with self.assertRaises(ValueError):
                    audit_log.verify_audit_log(log_p, fail_on_missing=True)

                # Truncate tail
                Path(log_p).write_text("\n".join(lines[:-1]) + "\n", encoding="utf-8")
                with self.assertRaises(ValueError):
                    audit_log.verify_audit_log(log_p, fail_on_missing=True)

                # Reorder two rows
                reord = list(lines)
                reord[10], reord[11] = reord[11], reord[10]
                Path(log_p).write_text("\n".join(reord) + "\n", encoding="utf-8")
                with self.assertRaises(ValueError):
                    audit_log.verify_audit_log(log_p, fail_on_missing=True)

                # Edit one row
                edited = list(lines)
                obj = json.loads(edited[500])
                obj["details"]["n"] = 999999
                edited[500] = json.dumps(obj, sort_keys=True)
                Path(log_p).write_text("\n".join(edited) + "\n", encoding="utf-8")
                with self.assertRaises(ValueError):
                    audit_log.verify_audit_log(log_p, fail_on_missing=True)

    def test_sqlite_verify_endpoint_fails_when_local_file_empty(self):
        with tempfile.TemporaryDirectory() as td:
            db_p = os.path.join(td, "vault.db")
            log_p = os.path.join(td, "empty_audit.jsonl")
            Path(log_p).write_text("", encoding="utf-8")
            with patch.dict(
                os.environ,
                {
                    **TEST_SECRETS,
                    "SECURESTAMP_ENV": "test",
                    "DATABASE_URL": "",
                    "VAULT_DB_PATH": db_p,
                    "DEFAULT_AUDIT_LOG_PATH": log_p,
                    "INSTITUTE_ADMIN_PASSWORD": "StrongAdminInit!20269",
                    "SUPABASE_URL": "",
                    "SUPABASE_KEY": "",
                },
                clear=False,
            ):
                import backend.app.core.runtime as rt
                from backend.app.core.auth import create_role_token
                from backend.app.core.schema import _ensure_rbac_sqlite_tables
                from backend.app.main import app

                orig_db, orig_audit = rt.VAULT_DB_PATH, audit_log.DEFAULT_AUDIT_LOG_PATH
                orig_sb = rt._default_create_supabase_client
                rt.VAULT_DB_PATH = db_p
                audit_log.DEFAULT_AUDIT_LOG_PATH = log_p
                rt._default_create_supabase_client = lambda: None
                try:
                    _ensure_rbac_sqlite_tables()
                    tok = create_role_token("institute_admin", "INSTITUTE_ADMIN", token_version=1)
                    r = TestClient(app).get(
                        "/api/v1/institute-admin/audit-logs/verify",
                        headers={"Authorization": f"Bearer {tok}"},
                    )
                    self.assertEqual(r.status_code, 200)
                    self.assertFalse(r.json()["valid"])
                finally:
                    rt.VAULT_DB_PATH = orig_db
                    audit_log.DEFAULT_AUDIT_LOG_PATH = orig_audit
                    rt._default_create_supabase_client = orig_sb


@unittest.skipUnless(
    (os.environ.get("DATABASE_URL") or "").strip().startswith(("postgres://", "postgresql://")),
    "Live PostgreSQL DATABASE_URL not configured",
)
class TestF3LivePostgresAuditChain(unittest.TestCase):
    def setUp(self):
        self.pg_dsn = os.environ["DATABASE_URL"].strip()

    def test_postgres_1500_rows_verify_ok_and_last_entry_hash_is_str(self):
        with tempfile.TemporaryDirectory() as td:
            empty_local = os.path.join(td, "missing_local.jsonl")
            with patch.dict(os.environ, {**TEST_SECRETS, "DATABASE_URL": self.pg_dsn, "DEFAULT_AUDIT_LOG_PATH": empty_local}, clear=False):
                orig_audit = audit_log.DEFAULT_AUDIT_LOG_PATH
                audit_log.DEFAULT_AUDIT_LOG_PATH = empty_local
                try:
                    _seed_pg_chain(self.pg_dsn, 1505)
                    res = audit_log.verify_cloud_audit_logs()
                    self.assertTrue(res.get("valid"), res)
                    self.assertEqual(res.get("total_entries"), 1505)

                    last_h = audit_log.get_last_entry_hash()
                    self.assertIsInstance(last_h, str)
                    self.assertEqual(len(last_h), 64)
                    self.assertNotIsInstance(last_h, bool)
                finally:
                    audit_log.DEFAULT_AUDIT_LOG_PATH = orig_audit

    def test_postgres_detects_delete_truncate_reorder_and_edit(self):
        import psycopg  # type: ignore

        with patch.dict(os.environ, {**TEST_SECRETS, "DATABASE_URL": self.pg_dsn}, clear=False):
            # 1. Delete middle row
            _seed_pg_chain(self.pg_dsn, 50)
            with psycopg.connect(self.pg_dsn) as conn:
                conn.execute("DELETE FROM audit_logs WHERE seq = 25")
                conn.commit()
            res_del = audit_log.verify_cloud_audit_logs()
            self.assertFalse(res_del["valid"], res_del)

            # 2. Truncate tail row (leaving AUDIT_CHAIN_HEAD pointing to 50)
            _seed_pg_chain(self.pg_dsn, 50)
            with psycopg.connect(self.pg_dsn) as conn:
                conn.execute("DELETE FROM audit_logs WHERE seq = 50")
                conn.commit()
            res_trunc = audit_log.verify_cloud_audit_logs()
            self.assertFalse(res_trunc["valid"], res_trunc)

            # 3. Reorder (swap seq values between two rows)
            _seed_pg_chain(self.pg_dsn, 50)
            with psycopg.connect(self.pg_dsn) as conn:
                conn.execute("UPDATE audit_logs SET seq = 9999 WHERE seq = 10")
                conn.execute("UPDATE audit_logs SET seq = 10 WHERE seq = 11")
                conn.execute("UPDATE audit_logs SET seq = 11 WHERE seq = 9999")
                conn.commit()
            res_reord = audit_log.verify_cloud_audit_logs()
            self.assertFalse(res_reord["valid"], res_reord)

            # 4. Edit one row's details
            _seed_pg_chain(self.pg_dsn, 50)
            with psycopg.connect(self.pg_dsn) as conn:
                conn.execute("UPDATE audit_logs SET details = '{\"tampered\":true}' WHERE seq = 20")
                conn.commit()
            res_edit = audit_log.verify_cloud_audit_logs()
            self.assertFalse(res_edit["valid"], res_edit)

    def test_postgres_two_subprocesses_concurrent_append_no_fork(self):
        import psycopg  # type: ignore

        with psycopg.connect(self.pg_dsn) as conn:
            audit_log._ensure_pg_audit_tables(conn)
            conn.execute("TRUNCATE TABLE audit_logs RESTART IDENTITY")
            conn.execute("DELETE FROM system_controls WHERE control_key = 'AUDIT_CHAIN_HEAD'")
            conn.commit()

        with tempfile.TemporaryDirectory() as td:
            worker_code = (
                "import os, sys; sys.path.insert(0, %r); "
                "import audit_log; "
                "audit_log.DEFAULT_AUDIT_LOG_PATH = os.path.join(%r, 'worker_' + str(os.getpid()) + '.jsonl'); "
                "[audit_log.append_audit_event('PG_W', {'w': sys.argv[1], 'i': i}) for i in range(25)]"
            ) % (str(ROOT), td)
            env = {**os.environ, **TEST_SECRETS, "DATABASE_URL": self.pg_dsn}
            p1 = subprocess.Popen([sys.executable, "-c", worker_code, "w1"], env=env)
            p2 = subprocess.Popen([sys.executable, "-c", worker_code, "w2"], env=env)
            self.assertEqual(p1.wait(timeout=30), 0)
            self.assertEqual(p2.wait(timeout=30), 0)

            with patch.dict(os.environ, {**TEST_SECRETS, "DATABASE_URL": self.pg_dsn}, clear=False):
                res = audit_log.verify_cloud_audit_logs()
                self.assertTrue(res["valid"], res)
                self.assertEqual(res["total_entries"], 50)

    def test_postgres_verify_endpoint_works_with_empty_local_file(self):
        with tempfile.TemporaryDirectory() as td:
            empty_log = os.path.join(td, "empty_audit.jsonl")
            Path(empty_log).write_text("", encoding="utf-8")
            with patch.dict(
                os.environ,
                {
                    **TEST_SECRETS,
                    "SECURESTAMP_ENV": "test",
                    "DATABASE_URL": self.pg_dsn,
                    "DEFAULT_AUDIT_LOG_PATH": empty_log,
                    "INSTITUTE_ADMIN_PASSWORD": "StrongAdminInit!20269",
                    "SUPABASE_URL": "",
                    "SUPABASE_KEY": "",
                },
                clear=False,
            ):
                from backend.app.core.auth import create_role_token
                from backend.app.core.schema import _ensure_rbac_sqlite_tables
                from backend.app.main import app

                orig_audit = audit_log.DEFAULT_AUDIT_LOG_PATH
                audit_log.DEFAULT_AUDIT_LOG_PATH = empty_log
                try:
                    _ensure_rbac_sqlite_tables()
                    _seed_pg_chain(self.pg_dsn, 1200)
                    tok = create_role_token("institute_admin", "INSTITUTE_ADMIN", token_version=1)
                    r = TestClient(app).get(
                        "/api/v1/institute-admin/audit-logs/verify",
                        headers={"Authorization": f"Bearer {tok}"},
                    )
                    self.assertEqual(r.status_code, 200, r.text)
                    body = r.json()
                    self.assertTrue(body["valid"], body)
                    self.assertEqual(body["total_entries"], 1200)
                finally:
                    audit_log.DEFAULT_AUDIT_LOG_PATH = orig_audit


if __name__ == "__main__":
    unittest.main()
