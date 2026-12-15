"""
Encrypted vault & audit-ledger backup utility (P3.f).
Supports SQLite online `.backup()` snapshots and optional Postgres `pg_dump`.
Encrypts bundle with PBKDF2-HMAC-SHA256 (600,000 iterations) + AES-256-GCM.
"""

import argparse
import base64
import datetime
import hashlib
import io
import json
import os
import secrets
import sqlite3
import subprocess
import tarfile
import tempfile
from pathlib import Path
from typing import Any, Dict, Optional

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

PBKDF2_ITERATIONS = 600_000


def _derive_backup_key(passphrase: str, salt: bytes, iterations: int = PBKDF2_ITERATIONS) -> bytes:
    clean = (passphrase or "").strip()
    if len(clean.encode("utf-8")) < 16:
        raise ValueError("Backup passphrase must be at least 16 bytes.")
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=iterations,
    )
    return kdf.derive(clean.encode("utf-8"))


def _sqlite_table_counts(db_path: str) -> Dict[str, int]:
    conn = sqlite3.connect(db_path)
    try:
        tables = [
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
            ).fetchall()
        ]
        counts: Dict[str, int] = {}
        for tbl in tables:
            quoted = '"' + tbl.replace('"', '""') + '"'
            counts[tbl] = int(conn.execute(f"SELECT COUNT(*) FROM {quoted}").fetchone()[0])
        return counts
    finally:
        conn.close()


def _postgres_table_counts_and_audit(pg_dsn: str) -> tuple[Dict[str, int], int, Optional[Dict[str, Any]]]:
    import psycopg  # type: ignore

    counts: Dict[str, int] = {}
    pg_audit_entries = 0
    pg_audit_head: Optional[Dict[str, Any]] = None
    with psycopg.connect(pg_dsn) as conn:
        tbls = [
            row[0]
            for row in conn.execute(
                "SELECT table_name FROM information_schema.tables "
                "WHERE table_schema = current_schema() AND table_type = 'BASE TABLE' ORDER BY table_name"
            ).fetchall()
        ]
        for tbl in tbls:
            quoted = '"' + str(tbl).replace('"', '""') + '"'
            counts[str(tbl)] = int(conn.execute(f"SELECT COUNT(*) FROM {quoted}").fetchone()[0])
        if "audit_logs" in counts:
            pg_audit_entries = int(counts["audit_logs"])
        if "system_controls" in counts:
            row = conn.execute(
                "SELECT control_value FROM system_controls WHERE control_key = 'AUDIT_CHAIN_HEAD' LIMIT 1"
            ).fetchone()
            if row and row[0]:
                pg_audit_head = json.loads(row[0])
    return counts, pg_audit_entries, pg_audit_head


def create_encrypted_backup(
    *,
    output_path: str,
    passphrase: str,
    db_path: Optional[str] = None,
    pg_dsn: Optional[str] = None,
    audit_log_path: Optional[str] = None,
) -> Dict[str, Any]:
    if not db_path and not pg_dsn:
        raise ValueError("Provide either db_path (SQLite) or pg_dsn (PostgreSQL).")

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
        tmp_dir = Path(td)
        archive_buf = io.BytesIO()
        table_counts: Dict[str, int] = {}
        audit_entries = 0
        audit_head: Dict[str, Any] | None = None
        db_engine = "postgres" if pg_dsn else "sqlite"

        with tarfile.open(fileobj=archive_buf, mode="w:gz") as tf:
            if pg_dsn:
                dump_path = tmp_dir / "postgres_vault.dump"
                subprocess.run(
                    ["pg_dump", "--format=custom", "--file", str(dump_path), pg_dsn],
                    check=True,
                )
                table_counts, pg_audit_cnt, pg_head = _postgres_table_counts_and_audit(pg_dsn)
                if pg_audit_cnt > 0 and audit_entries == 0:
                    audit_entries = pg_audit_cnt
                if pg_head is not None and audit_head is None:
                    audit_head = pg_head
                tf.add(dump_path, arcname="postgres_vault.dump")
            else:
                src = sqlite3.connect(str(db_path))
                snap = tmp_dir / "vault_snapshot.db"
                dst = sqlite3.connect(str(snap))
                try:
                    src.backup(dst)
                finally:
                    dst.close()
                    src.close()
                table_counts = _sqlite_table_counts(str(snap))
                tf.add(snap, arcname="vault_snapshot.db")

            if audit_log_path and os.path.exists(audit_log_path):
                log_p = Path(audit_log_path)
                lines = [ln for ln in log_p.read_text(encoding="utf-8").splitlines() if ln.strip()]
                audit_entries = len(lines)
                tf.add(log_p, arcname="audit.jsonl")
                head_p = Path(f"{audit_log_path}.head.json")
                if head_p.is_file():
                    audit_head = json.loads(head_p.read_text(encoding="utf-8"))
                    tf.add(head_p, arcname="audit.jsonl.head.json")

        payload = archive_buf.getvalue()
        salt = secrets.token_bytes(16)
        nonce = secrets.token_bytes(12)
        key = _derive_backup_key(passphrase, salt, PBKDF2_ITERATIONS)

        header = {
            "format": "ss_vault_backup_v1",
            "created_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "kdf": "pbkdf2_sha256",
            "iterations": PBKDF2_ITERATIONS,
            "salt_b64": base64.b64encode(salt).decode("ascii"),
            "nonce_b64": base64.b64encode(nonce).decode("ascii"),
            "db_engine": db_engine,
            "table_counts": table_counts,
            "audit_entries": audit_entries,
            "audit_head": audit_head,
            "archive_sha256": hashlib.sha256(payload).hexdigest(),
        }
        aad = json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ct = AESGCM(key).encrypt(nonce, payload, aad)

        envelope = {
            "header": header,
            "ciphertext_b64": base64.b64encode(ct).decode("ascii"),
        }
        out_p = Path(output_path)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(envelope, indent=2), encoding="utf-8")
        return header


def main() -> int:
    ap = argparse.ArgumentParser(description="Create encrypted SecureStamp vault & audit backup")
    ap.add_argument("--db-path", default="", help="SQLite DB path")
    ap.add_argument("--pg-dsn", default="", help="PostgreSQL DSN (uses pg_dump)")
    ap.add_argument("--audit-log", default="", help="Path to local audit JSONL")
    ap.add_argument("--out", required=True, help="Output encrypted backup file (.ssbak)")
    ap.add_argument("--passphrase-env", default="BACKUP_PASSPHRASE", help="Env var holding backup passphrase")
    args = ap.parse_args()

    passphrase = (os.environ.get(args.passphrase_env) or "").strip()
    meta = create_encrypted_backup(
        output_path=args.out,
        passphrase=passphrase,
        db_path=args.db_path or None,
        pg_dsn=args.pg_dsn or None,
        audit_log_path=args.audit_log or None,
    )
    print(json.dumps({"status": "OK", "db_engine": meta["db_engine"], "table_counts": meta["table_counts"], "audit_entries": meta["audit_entries"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
