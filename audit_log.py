"""
Module: audit_log.py
Project: SecureStamp - Zero-Trust Ephemeral Post-Quantum Exam Ecosystem
Role: Tamper-evident, hash-chained local audit logger.
      Writes JSONL records where every record cryptographically binds the
      SHA-256 hash of the previous record, ensuring tamper-evidence.
"""

import os
import sys
import json
import hashlib
import datetime
from typing import Any, Dict, Optional

# Enforce UTF-8 stdout encoding
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

DEFAULT_AUDIT_LOG_PATH = "./local_audit_log.jsonl"
GENESIS_HASH = "0000000000000000000000000000000000000000000000000000000000000000"


def get_last_entry_hash(log_path: str = DEFAULT_AUDIT_LOG_PATH) -> str:
    """
    Reads the last line of the audit log file and returns its entry_hash.
    If the file does not exist or is empty, returns GENESIS_HASH.
    """
    if not os.path.exists(log_path) or os.path.getsize(log_path) == 0:
        return GENESIS_HASH

    try:
        with open(log_path, "r", encoding="utf-8") as f:
            lines = [l.strip() for l in f.readlines() if l.strip()]
            if not lines:
                return GENESIS_HASH
            last_record = json.loads(lines[-1])
            return last_record.get("entry_hash", GENESIS_HASH)
    except Exception:
        return GENESIS_HASH


def append_audit_event(
    event_type: str,
    details: Dict[str, Any],
    log_path: str = DEFAULT_AUDIT_LOG_PATH
) -> Dict[str, Any]:
    """
    Appends a new hash-chained audit event to the JSONL log.

    Security Rule: details must NEVER contain secret key bytes or private credentials.
    """
    prev_hash = get_last_entry_hash(log_path)
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()

    record_content = {
        "prev_hash": prev_hash,
        "timestamp": now_iso,
        "event": event_type,
        "details": details
    }

    # Canonical JSON string for hashing
    canonical_str = json.dumps(record_content, sort_keys=True)
    entry_hash = hashlib.sha256(canonical_str.encode("utf-8")).hexdigest()

    full_record = dict(record_content)
    full_record["entry_hash"] = entry_hash

    # Atomic append
    with open(log_path, "a", encoding="utf-8") as f:
        f.write(json.dumps(full_record) + "\n")

    return full_record


def verify_audit_log(log_path: str = DEFAULT_AUDIT_LOG_PATH) -> bool:
    """
    Verifies cryptographic integrity of the entire audit log chain.
    Returns True if 100% valid, raises ValueError if tampered.
    """
    if not os.path.exists(log_path):
        return True

    expected_prev = GENESIS_HASH
    with open(log_path, "r", encoding="utf-8") as f:
        for line_num, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            rec = json.loads(line)
            actual_prev = rec.get("prev_hash")
            if actual_prev != expected_prev:
                raise ValueError(
                    f"Audit log broken at line {line_num}: prev_hash mismatch! "
                    f"Expected {expected_prev}, got {actual_prev}"
                )

            entry_hash = rec.get("entry_hash")
            content = {
                "prev_hash": rec["prev_hash"],
                "timestamp": rec["timestamp"],
                "event": rec["event"],
                "details": rec["details"]
            }
            computed_hash = hashlib.sha256(json.dumps(content, sort_keys=True).encode("utf-8")).hexdigest()
            if computed_hash != entry_hash:
                raise ValueError(
                    f"Audit log broken at line {line_num}: entry_hash mismatch! "
                    f"Computed {computed_hash}, got {entry_hash}"
                )

            expected_prev = entry_hash

    return True
