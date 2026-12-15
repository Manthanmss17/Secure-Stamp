"""
Encrypted backup scratch-restore & integrity verification tool (P3.f).
Decrypts into a temporary directory, checks SHA-256 + manifest table row counts,
and verifies the restored HMAC-chained audit log + head anchor.
"""

import argparse
import base64
import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
from typing import Any, Dict, Optional

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import audit_log as _audit_log  # noqa: E402
from scripts.backup_vault import _derive_backup_key, _postgres_table_counts_and_audit, _sqlite_table_counts  # noqa: E402


def verify_encrypted_backup(
    *,
    backup_path: str,
    passphrase: str,
    pg_restore_dsn: Optional[str] = None,
) -> Dict[str, Any]:
    raw = json.loads(Path(backup_path).read_text(encoding="utf-8"))
    header = raw.get("header")
    ct_b64 = raw.get("ciphertext_b64")
    if not isinstance(header, dict) or not ct_b64:
        raise ValueError("Invalid encrypted backup envelope.")
    if header.get("format") != "ss_vault_backup_v1":
        raise ValueError(f"Unsupported backup format: {header.get('format')!r}")

    salt = base64.b64decode(header["salt_b64"], validate=True)
    nonce = base64.b64decode(header["nonce_b64"], validate=True)
    iterations = int(header["iterations"])
    key = _derive_backup_key(passphrase, salt, iterations)
    aad = json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ct = base64.b64decode(ct_b64, validate=True)
    archive_bytes = AESGCM(key).decrypt(nonce, ct, aad)

    if hashlib.sha256(archive_bytes).hexdigest() != header.get("archive_sha256"):
        raise ValueError("Backup archive SHA-256 mismatch after decryption.")

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
        tmp_dir = Path(td)
        with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:gz") as tf:
            tf.extractall(tmp_dir, filter="data")

        restored_counts: Dict[str, int] = {}
        restored_pg_head: Optional[Dict[str, Any]] = None
        if header.get("db_engine") == "postgres":
            dump_p = tmp_dir / "postgres_vault.dump"
            if not dump_p.is_file():
                raise ValueError("Missing postgres_vault.dump inside encrypted backup.")
            if pg_restore_dsn:
                subprocess.run(
                    ["pg_restore", "--clean", "--if-exists", "--no-owner", "--dbname", pg_restore_dsn, str(dump_p)],
                    check=True,
                )
                restored_counts, restored_pg_audit_cnt, restored_pg_head = _postgres_table_counts_and_audit(pg_restore_dsn)
                if header.get("table_counts") and restored_counts != (header.get("table_counts") or {}):
                    raise ValueError(
                        f"Restored PostgreSQL table count mismatch: expected {header.get('table_counts')}, got {restored_counts}"
                    )
                if header.get("audit_head") and restored_pg_head != header.get("audit_head"):
                    raise ValueError(
                        f"Restored PostgreSQL AUDIT_CHAIN_HEAD mismatch: expected {header.get('audit_head')}, got {restored_pg_head}"
                    )
                if "audit_logs" in restored_counts and int(header.get("audit_entries") or 0) > 0:
                    if restored_pg_audit_cnt != int(header["audit_entries"]):
                        raise ValueError(
                            f"Restored PostgreSQL audit_logs count mismatch: expected {header['audit_entries']}, got {restored_pg_audit_cnt}"
                        )
        else:
            snap_p = tmp_dir / "vault_snapshot.db"
            if not snap_p.is_file():
                raise ValueError("Missing vault_snapshot.db inside encrypted backup.")
            restored_counts = _sqlite_table_counts(str(snap_p))
            if restored_counts != (header.get("table_counts") or {}):
                raise ValueError(
                    f"Restored SQLite table count mismatch: expected {header.get('table_counts')}, got {restored_counts}"
                )

        audit_entries = 0
        restored_log = tmp_dir / "audit.jsonl"
        if restored_log.is_file():
            _audit_log.verify_audit_log(str(restored_log), fail_on_missing=True)
            audit_entries = sum(1 for ln in restored_log.read_text(encoding="utf-8").splitlines() if ln.strip())
            if audit_entries != int(header.get("audit_entries") or 0):
                raise ValueError(
                    f"Restored audit entry count mismatch: expected {header.get('audit_entries')}, got {audit_entries}"
                )
        elif int(header.get("audit_entries") or 0) > 0:
            if header.get("db_engine") == "postgres" and pg_restore_dsn:
                audit_entries = int(restored_counts.get("audit_logs", 0))
            else:
                raise ValueError("Audit log missing from backup despite audit_entries > 0.")

        return {
            "ok": True,
            "db_engine": header.get("db_engine"),
            "table_counts": restored_counts,
            "audit_entries": audit_entries,
            "audit_head": restored_pg_head if restored_pg_head is not None else header.get("audit_head"),
        }


def main() -> int:
    ap = argparse.ArgumentParser(description="Scratch-restore and verify an encrypted SecureStamp backup")
    ap.add_argument("--backup", required=True, help="Path to encrypted backup file (.ssbak)")
    ap.add_argument("--pg-restore-dsn", default="", help="Optional scratch Postgres DSN for pg_restore")
    ap.add_argument("--passphrase-env", default="BACKUP_PASSPHRASE", help="Env var holding backup passphrase")
    args = ap.parse_args()

    passphrase = (os.environ.get(args.passphrase_env) or "").strip()
    res = verify_encrypted_backup(
        backup_path=args.backup,
        passphrase=passphrase,
        pg_restore_dsn=args.pg_restore_dsn or None,
    )
    print(json.dumps(res))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
