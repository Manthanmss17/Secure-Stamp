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
LAST_AUDIT_SYNC_ERROR: Optional[str] = None


def _get_supabase_client():
    """Returns a configured Supabase client when SUPABASE_URL and key are present, else None."""
    try:
        from dotenv import load_dotenv
        load_dotenv()
    except Exception:
        pass
    url = (os.environ.get("SUPABASE_URL") or "").strip()
    key = (
        os.environ.get("SUPABASE_SERVICE_KEY")
        or os.environ.get("SUPABASE_KEY")
        or os.environ.get("SUPABASE_ANON_KEY")
        or ""
    ).strip()
    if not url or not key:
        return None
    try:
        from supabase import create_client
        return create_client(url, key)
    except Exception as e:
        print(f"[SUPABASE SYNC ERROR] audit_logs client init: {e}")
        return None


def get_audit_sync_status() -> Dict[str, Any]:
    return {
        "storage_backend": "supabase" if (_get_supabase_client() is not None and LAST_AUDIT_SYNC_ERROR is None) else "local_sqlite",
        "sync_error": LAST_AUDIT_SYNC_ERROR,
    }


def get_last_entry_hash(log_path: Optional[str] = None) -> str:
    """
    Reads the last line of the audit log file and returns its entry_hash.
    If the file does not exist or is empty, returns GENESIS_HASH.
    """
    log_path = log_path or DEFAULT_AUDIT_LOG_PATH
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
    log_path: Optional[str] = None
) -> Dict[str, Any]:
    """
    Appends a new hash-chained audit event to Supabase public.audit_logs (when configured)
    and mirrors locally to the JSONL audit log file.

    Security Rule: details must NEVER contain secret key bytes or private credentials.
    """
    global LAST_AUDIT_SYNC_ERROR
    explicit_custom_path = log_path is not None or DEFAULT_AUDIT_LOG_PATH != "./local_audit_log.jsonl"
    log_path = log_path or DEFAULT_AUDIT_LOG_PATH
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

    # Atomic local append (cache/backup)
    with open(log_path, "a", encoding="utf-8") as f:
        f.write(json.dumps(full_record) + "\n")

    # Cloud-first audit log sync (skipped only when isolated tests pass temp log paths)
    if not explicit_custom_path:
        sb = _get_supabase_client()
        if sb is not None:
            try:
                job_id_val = details.get("job_id") if isinstance(details, dict) else None
                actor_val = (
                    details.get("operator")
                    or details.get("actor")
                    or details.get("user_id")
                    or details.get("rearmed_by")
                ) if isinstance(details, dict) else None
                sb.table("audit_logs").insert({
                    "event_type": event_type,
                    "job_id": str(job_id_val) if job_id_val else None,
                    "actor": str(actor_val) if actor_val else None,
                    "details": details if isinstance(details, dict) else {"value": details},
                    "entry_hash": entry_hash,
                    "prev_hash": prev_hash,
                    "created_at": now_iso,
                }).execute()
                LAST_AUDIT_SYNC_ERROR = None
            except Exception as e:
                LAST_AUDIT_SYNC_ERROR = str(e)
                print(f"[SUPABASE SYNC ERROR] audit_logs: {e}")

    return full_record


def verify_audit_log(log_path: Optional[str] = None) -> bool:
    """
    Verifies cryptographic integrity of the entire audit log chain.
    Returns True if 100% valid, raises ValueError if tampered.
    """
    log_path = log_path or DEFAULT_AUDIT_LOG_PATH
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


def has_seed_commitment(
    seed_commitment: str,
    log_path: Optional[str] = None,
) -> bool:
    """
    Seed Replay Guard helper: checks whether a given SHA-256 seed commitment
    has already been recorded in Supabase audit_logs or the local hash-chained audit log.
    """
    explicit_custom_path = log_path is not None or DEFAULT_AUDIT_LOG_PATH != "./local_audit_log.jsonl"
    log_path = log_path or DEFAULT_AUDIT_LOG_PATH
    target = (seed_commitment or "").strip().lower()
    if not target:
        return False

    if not explicit_custom_path:
        sb = _get_supabase_client()
        if sb is not None:
            try:
                res = sb.table("audit_logs").select("details").order("id", desc=True).limit(500).execute()
                for row in (res.data or []):
                    details = row.get("details") or {}
                    if str(details.get("seed_commitment") or "").strip().lower() == target:
                        return True
                    bucket_commits = details.get("bucket_commitments") or {}
                    if isinstance(bucket_commits, dict):
                        for c_val in bucket_commits.values():
                            if str(c_val or "").strip().lower() == target:
                                return True
            except Exception as e:
                print(f"[SUPABASE SYNC ERROR] audit_logs replay check: {e}")

    if not os.path.exists(log_path):
        return False

    try:
        with open(log_path, "r", encoding="utf-8") as f:
            for line in f:
                s = line.strip()
                if not s:
                    continue
                try:
                    rec = json.loads(s)
                except Exception:
                    continue
                details = rec.get("details") or {}
                if str(details.get("seed_commitment") or "").strip().lower() == target:
                    return True
                bucket_commits = details.get("bucket_commitments") or {}
                if isinstance(bucket_commits, dict):
                    for c_val in bucket_commits.values():
                        if str(c_val or "").strip().lower() == target:
                            return True
    except Exception:
        return False
    return False


def fetch_cloud_audit_logs(
    limit: int = 50,
    log_path: Optional[str] = None,
) -> tuple[list[Dict[str, Any]], str, Optional[str]]:
    """
    Reads tamper-evident audit logs from Supabase public.audit_logs first,
    falling back to local JSONL file if Supabase is unconfigured or errors.
    Returns (entries_list, storage_backend, sync_error).
    """
    global LAST_AUDIT_SYNC_ERROR
    eff_limit = max(1, min(int(limit or 50), 500))
    sb = _get_supabase_client()
    if sb is not None:
        try:
            res = (
                sb.table("audit_logs")
                .select("id,event_type,job_id,actor,details,entry_hash,prev_hash,created_at")
                .order("id", desc=True)
                .limit(eff_limit)
                .execute()
            )
            rows = list(reversed(res.data or []))
            entries = [
                {
                    "id": r.get("id"),
                    "event": r.get("event_type", "EVENT"),
                    "job_id": r.get("job_id"),
                    "actor": r.get("actor"),
                    "details": r.get("details") or {},
                    "entry_hash": r.get("entry_hash", ""),
                    "prev_hash": r.get("prev_hash", ""),
                    "timestamp": r.get("created_at", ""),
                }
                for r in rows
            ]
            LAST_AUDIT_SYNC_ERROR = None
            return entries, "supabase", None
        except Exception as e:
            LAST_AUDIT_SYNC_ERROR = str(e)
            print(f"[SUPABASE SYNC ERROR] audit_logs: {e}")

    eff_path = log_path or DEFAULT_AUDIT_LOG_PATH
    local_entries: list[Dict[str, Any]] = []
    if os.path.exists(eff_path):
        try:
            with open(eff_path, "r", encoding="utf-8") as f:
                lines = [l.strip() for l in f if l.strip()]
            for line in lines[-eff_limit:]:
                try:
                    local_entries.append(json.loads(line))
                except Exception:
                    continue
        except Exception:
            pass
    return local_entries, "local_sqlite", LAST_AUDIT_SYNC_ERROR
