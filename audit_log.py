"""
Module: audit_log.py
Project: SecureStamp - Zero-Trust Ephemeral Post-Quantum Exam Ecosystem
Role: Keyed HMAC-SHA256 hash-chained local JSONL + head-anchored audit ledger
      with cross-platform file locking, fsync, Supabase cloud mirroring/verification,
      and fail-closed missing/corrupt/truncated log detection (A-01, A-02).
"""

import datetime
import hashlib
import hmac
import json
import logging
import os
import threading
from contextlib import contextmanager
from typing import Any, Dict, List, Optional, Tuple

import security_config as _sec_cfg

try:
    import fcntl as _fcntl
except ImportError:
    _fcntl = None

try:
    import msvcrt as _msvcrt
except ImportError:
    _msvcrt = None

logger = logging.getLogger("securestamp.audit_log")

DEFAULT_AUDIT_LOG_PATH = (os.environ.get("DEFAULT_AUDIT_LOG_PATH") or "").strip() or "./local_audit_log.jsonl"
GENESIS_HASH = "0" * 64
_APPEND_THREAD_LOCK = threading.RLock()


def _head_anchor_path(log_path: str) -> str:
    return f"{log_path}.head.json"


def _compute_entry_hash(prev_hash: str, entry_without_hashes: Dict[str, Any]) -> str:
    payload_str = json.dumps(entry_without_hashes, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    hasher = hashlib.sha256()
    hasher.update(prev_hash.encode("utf-8"))
    hasher.update(payload_str.encode("utf-8"))
    return hasher.hexdigest()


def _get_audit_hmac_key() -> bytes:
    secret = _sec_cfg.get_audit_signing_key()
    return secret.encode("utf-8")


def _compute_entry_hmac(entry: Dict[str, Any], key: bytes) -> str:
    canonical = json.dumps(
        {
            "seq": int(entry.get("seq") or 0),
            "timestamp": str(entry.get("timestamp") or ""),
            "event": str(entry.get("event") or ""),
            "details": entry.get("details") if isinstance(entry.get("details"), dict) else {},
            "prev_hash": str(entry.get("prev_hash") or ""),
            "entry_hash": str(entry.get("entry_hash") or ""),
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hmac.new(key, canonical, hashlib.sha256).hexdigest()


def _compute_head_hmac(last_seq: int, last_entry_hash: str, key: bytes) -> str:
    msg = json.dumps(
        {"last_seq": int(last_seq), "last_entry_hash": str(last_entry_hash)},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


@contextmanager
def _audit_file_lock(log_path: str):
    parent = os.path.dirname(os.path.abspath(log_path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    lock_path = f"{log_path}.lock"
    with _APPEND_THREAD_LOCK:
        lf = open(lock_path, "a+", encoding="utf-8")
        try:
            if _fcntl is not None:
                _fcntl.flock(lf.fileno(), _fcntl.LOCK_EX)
            elif _msvcrt is not None:
                try:
                    lf.seek(0)
                    lf.write(" ")
                    lf.flush()
                    lf.seek(0)
                    _msvcrt.locking(lf.fileno(), _msvcrt.LK_LOCK, 1)
                except OSError as lock_exc:
                    logger.warning("Windows audit lock note: %s", lock_exc)
            yield
        finally:
            try:
                if _fcntl is not None:
                    _fcntl.flock(lf.fileno(), _fcntl.LOCK_UN)
                elif _msvcrt is not None:
                    try:
                        lf.seek(0)
                        _msvcrt.locking(lf.fileno(), _msvcrt.LK_UNLCK, 1)
                    except OSError as unlock_exc:
                        logger.debug("Windows audit lock release note: %s", unlock_exc)
            finally:
                lf.close()


def _read_existing_entries(log_path: str) -> List[Dict[str, Any]]:
    if not os.path.exists(log_path):
        return []
    entries: List[Dict[str, Any]] = []
    with open(log_path, "r", encoding="utf-8") as fh:
        for idx, raw_line in enumerate(fh, start=1):
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                entries.append(json.loads(stripped))
            except json.JSONDecodeError as exc:
                raise ValueError(f"Corrupted audit log JSON at line {idx}: {exc}") from exc
    return entries


def get_last_entry_hash(log_path: Optional[str] = None) -> str:
    """
    Fail-closed read of the last entry hash (never silently resets to GENESIS_HASH
    on unreadable or corrupted JSONL).
    """
    target_path = log_path or DEFAULT_AUDIT_LOG_PATH
    pool = _get_pg_pool()
    if pool is not None and log_path is None:
        pg_res = verify_cloud_audit_logs()
        if not pg_res.get("valid"):
            raise ValueError(str(pg_res.get("detail") or "PostgreSQL audit log verification failed."))
        return str(pg_res.get("last_entry_hash") or GENESIS_HASH)

    if not os.path.exists(target_path):
        return GENESIS_HASH
    entries = _read_existing_entries(target_path)
    if not entries:
        return GENESIS_HASH
    last = entries[-1]
    if not isinstance(last, dict) or not last.get("entry_hash"):
        raise ValueError("Corrupted audit log tail entry missing 'entry_hash'.")
    return str(last["entry_hash"])


def _get_supabase_client() -> Optional[Any]:
    url = os.environ.get("SUPABASE_URL", "").strip()
    key = (
        os.environ.get("SUPABASE_SERVICE_KEY", "").strip()
        or os.environ.get("SUPABASE_KEY", "").strip()
    )
    if not url or not key:
        return None
    if url.startswith("mock") or key.startswith("mock"):
        return None
    try:
        from supabase import create_client
        return create_client(url, key)
    except Exception:
        return None


def _sync_audit_entry_to_supabase(entry: Dict[str, Any]) -> None:
    sb = _get_supabase_client()
    if sb is None:
        return
    try:
        details = entry.get("details") if isinstance(entry.get("details"), dict) else {}
        job_id = details.get("job_id")
        actor = details.get("user_id") or details.get("actor") or details.get("operator") or "SYSTEM"
        payload = {
            "event_type": entry.get("event", "UNKNOWN"),
            "job_id": str(job_id) if job_id else None,
            "actor": str(actor),
            "details": {
                **details,
                "_seq": int(entry.get("seq") or 0),
                "_entry_hmac": entry.get("entry_hmac"),
                "_audit_timestamp": entry.get("timestamp"),
            },
            "entry_hash": entry.get("entry_hash", ""),
            "prev_hash": entry.get("prev_hash", GENESIS_HASH),
            "entry_hmac": entry.get("entry_hmac", ""),
            "seq": int(entry.get("seq") or 0),
            "created_at": entry.get("timestamp"),
        }
        try:
            sb.table("audit_logs").insert(payload).execute()
        except Exception as col_err:
            err_s = str(col_err)
            if "entry_hmac" in err_s or "seq" in err_s or "PGRST204" in err_s or "42703" in err_s:
                core = {k: v for k, v in payload.items() if k not in ("entry_hmac", "seq")}
                sb.table("audit_logs").insert(core).execute()
            else:
                raise
    except Exception as exc:
        logger.warning("Failed syncing audit event to Supabase public.audit_logs: %s", exc)


def _get_pg_pool() -> Optional[Any]:
    try:
        from backend.app.core.database import get_postgres_pool
        return get_postgres_pool()
    except Exception:
        return None


def _ensure_pg_audit_tables(pg_conn: Any) -> None:
    pg_conn.execute(
        """
        CREATE TABLE IF NOT EXISTS audit_logs (
            id BIGSERIAL PRIMARY KEY,
            seq INTEGER NOT NULL,
            event_type TEXT NOT NULL,
            job_id TEXT,
            actor TEXT NOT NULL,
            details TEXT NOT NULL,
            entry_hash TEXT NOT NULL,
            prev_hash TEXT NOT NULL,
            entry_hmac TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    )
    pg_conn.execute(
        """
        CREATE TABLE IF NOT EXISTS system_controls (
            control_key TEXT PRIMARY KEY,
            control_value TEXT NOT NULL,
            updated_by TEXT DEFAULT 'SYSTEM',
            updated_at TEXT NOT NULL
        )
        """
    )


def _pg_append_audit_event(
    pool: Any,
    event_type: str,
    details: Dict[str, Any],
    key: bytes,
    target_path: str,
) -> Dict[str, Any]:
    job_id = details.get("job_id")
    actor = details.get("user_id") or details.get("actor") or details.get("operator") or "SYSTEM"
    with pool.connection() as pg_conn:
        with pg_conn.transaction():
            pg_conn.execute("SELECT pg_advisory_xact_lock(73910421)")
            _ensure_pg_audit_tables(pg_conn)
            tail = pg_conn.execute(
                "SELECT seq, entry_hash FROM audit_logs ORDER BY seq DESC, id DESC LIMIT 1"
            ).fetchone()
            prev_hash = str(tail[1]) if tail else GENESIS_HASH
            next_seq = (int(tail[0]) + 1) if tail else 1
            timestamp = datetime.datetime.now(datetime.timezone.utc).isoformat()
            entry_core = {
                "seq": next_seq,
                "timestamp": timestamp,
                "event": event_type,
                "details": details,
            }
            entry_hash = _compute_entry_hash(prev_hash, entry_core)
            entry = {
                **entry_core,
                "prev_hash": prev_hash,
                "entry_hash": entry_hash,
            }
            entry["entry_hmac"] = _compute_entry_hmac(entry, key)
            pg_conn.execute(
                """
                INSERT INTO audit_logs (
                    seq, event_type, job_id, actor, details, entry_hash, prev_hash, entry_hmac, created_at
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    next_seq,
                    event_type,
                    str(job_id) if job_id else None,
                    str(actor),
                    json.dumps(details, sort_keys=True, ensure_ascii=False),
                    entry_hash,
                    prev_hash,
                    entry["entry_hmac"],
                    timestamp,
                ),
            )
            anchor = {
                "last_seq": next_seq,
                "last_entry_hash": entry_hash,
                "head_hmac": _compute_head_hmac(next_seq, entry_hash, key),
                "updated_at": timestamp,
            }
            pg_conn.execute(
                """
                INSERT INTO system_controls (control_key, control_value, updated_by, updated_at)
                VALUES (%s, %s, %s, %s)
                ON CONFLICT (control_key) DO UPDATE SET
                    control_value = EXCLUDED.control_value,
                    updated_by = EXCLUDED.updated_by,
                    updated_at = EXCLUDED.updated_at
                """,
                ("AUDIT_CHAIN_HEAD", json.dumps(anchor, sort_keys=True), "AUDIT_LOG", timestamp),
            )
            try:
                with _audit_file_lock(target_path):
                    existing = _read_existing_entries(target_path)
                    if not existing or int(existing[-1].get("seq") or 0) == next_seq - 1:
                        with open(target_path, "a", encoding="utf-8") as fh:
                            fh.write(json.dumps(entry, sort_keys=True, ensure_ascii=False) + "\n")
                            fh.flush()
                        anchor_path = _head_anchor_path(target_path)
                        tmp_anchor = f"{anchor_path}.tmp"
                        with open(tmp_anchor, "w", encoding="utf-8") as afh:
                            json.dump(anchor, afh, sort_keys=True, indent=2)
                            afh.flush()
                        os.replace(tmp_anchor, anchor_path)
            except Exception as local_exc:
                logger.debug("Local JSONL mirror skip under PostgreSQL mode: %s", local_exc)
    return entry


def append_audit_event(
    event_type: str,
    details: Dict[str, Any],
    log_path: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Append a keyed HMAC-signed, hash-chained audit entry atomically (locked + fsync'd),
    update the signed chain-head anchor, and mirror to PostgreSQL / Supabase ``public.audit_logs``.
    """
    target_path = log_path or DEFAULT_AUDIT_LOG_PATH
    if not isinstance(details, dict):
        details = {"raw": str(details)}

    key = _get_audit_hmac_key()
    pool = _get_pg_pool()
    if pool is not None and log_path is None:
        entry = _pg_append_audit_event(pool, event_type, details, key, target_path)
        _sync_audit_entry_to_supabase(entry)
        return entry
    with _audit_file_lock(target_path):
        existing = _read_existing_entries(target_path)
        prev_hash = str(existing[-1]["entry_hash"]) if existing else GENESIS_HASH
        next_seq = len(existing) + 1
        timestamp = datetime.datetime.now(datetime.timezone.utc).isoformat()

        entry_core = {
            "seq": next_seq,
            "timestamp": timestamp,
            "event": event_type,
            "details": details,
        }
        entry_hash = _compute_entry_hash(prev_hash, entry_core)
        entry = {
            **entry_core,
            "prev_hash": prev_hash,
            "entry_hash": entry_hash,
        }
        entry["entry_hmac"] = _compute_entry_hmac(entry, key)

        with open(target_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, sort_keys=True, ensure_ascii=False) + "\n")
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError as fsync_exc:
                logger.debug("Audit log fsync note: %s", fsync_exc)

        anchor = {
            "last_seq": next_seq,
            "last_entry_hash": entry_hash,
            "head_hmac": _compute_head_hmac(next_seq, entry_hash, key),
            "updated_at": timestamp,
        }
        anchor_path = _head_anchor_path(target_path)
        tmp_anchor = f"{anchor_path}.tmp"
        with open(tmp_anchor, "w", encoding="utf-8") as afh:
            json.dump(anchor, afh, sort_keys=True, indent=2)
            afh.flush()
            try:
                os.fsync(afh.fileno())
            except OSError as fsync_exc:
                logger.debug("Audit head anchor fsync note: %s", fsync_exc)
        os.replace(tmp_anchor, anchor_path)

    _sync_audit_entry_to_supabase(entry)
    _sync_head_anchor_to_supabase(anchor)
    return entry


def _sync_head_anchor_to_supabase(anchor: Dict[str, Any]) -> None:
    sb = _get_supabase_client()
    if sb is None:
        return
    try:
        sb.table("system_controls").upsert(
            {
                "control_key": "AUDIT_CHAIN_HEAD",
                "control_value": json.dumps(anchor, sort_keys=True),
                "updated_by": "AUDIT_LOG",
                "updated_at": anchor.get("updated_at"),
            },
            on_conflict="control_key",
        ).execute()
    except Exception as exc:
        logger.warning("Failed syncing signed AUDIT_CHAIN_HEAD anchor to Supabase: %s", exc)


def has_seed_commitment(
    seed_commitment: str,
    log_path: Optional[str] = None,
) -> bool:
    """
    Seed-Replay Guard across local log and paginated Supabase ``public.audit_logs``
    (no 500-row cap).
    """
    target_path = log_path or DEFAULT_AUDIT_LOG_PATH
    target = str(seed_commitment or "").strip().lower()
    if not target:
        return False

    if os.path.exists(target_path):
        try:
            with open(target_path, "r", encoding="utf-8") as fh:
                for raw_line in fh:
                    line = raw_line.strip()
                    if not line or target not in line.lower():
                        continue
                    try:
                        rec = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    details = rec.get("details") or {}
                    if str(details.get("seed_commitment") or "").strip().lower() == target:
                        return True
        except Exception as exc:
            raise RuntimeError(f"Failed inspecting local audit log for seed replay guard: {exc}") from exc

    pool = _get_pg_pool()
    if pool is not None:
        try:
            with pool.connection() as pg_conn:
                _ensure_pg_audit_tables(pg_conn)
                rows = pg_conn.execute(
                    "SELECT details FROM audit_logs ORDER BY seq DESC LIMIT 5000"
                ).fetchall()
                for (det_raw,) in rows:
                    det = json.loads(det_raw) if isinstance(det_raw, str) else det_raw
                    if isinstance(det, dict) and str(det.get("seed_commitment") or "").strip().lower() == target:
                        return True
        except Exception as exc:
            logger.warning("PostgreSQL seed_commitment check note: %s", exc)

    sb = _get_supabase_client()
    if sb is not None:
        try:
            page_size = 1000
            offset = 0
            while True:
                res = (
                    sb.table("audit_logs")
                    .select("details")
                    .order("id", desc=True)
                    .range(offset, offset + page_size - 1)
                    .execute()
                )
                rows = res.data or []
                for row in rows:
                    det = row.get("details")
                    if isinstance(det, dict) and str(det.get("seed_commitment") or "").strip().lower() == target:
                        return True
                if len(rows) < page_size:
                    break
                offset += page_size
        except Exception as exc:
            logger.warning("Supabase seed_commitment check note: %s", exc)

    return False


def verify_audit_log(
    log_path: Optional[str] = None,
    *,
    fail_on_missing: bool = True,
) -> bool:
    """
    Fail-closed verification of local JSONL hash chain, keyed HMAC tags, and
    signed head-anchor (detects modification, deletion, reordering, and truncation).
    """
    target_path = log_path or DEFAULT_AUDIT_LOG_PATH
    pool = _get_pg_pool()
    if pool is not None and (log_path is None or os.path.abspath(target_path) == os.path.abspath(DEFAULT_AUDIT_LOG_PATH)):
        pg_res = verify_cloud_audit_logs()
        if not pg_res.get("valid"):
            raise ValueError(str(pg_res.get("detail") or "PostgreSQL audit log verification failed."))
        return True

    if not os.path.exists(target_path):
        if fail_on_missing:
            raise ValueError(f"Audit log file missing at '{target_path}' (fail-closed).")
        return False

    entries = _read_existing_entries(target_path)
    if not entries:
        raise ValueError(f"Audit log file at '{target_path}' is empty (fail-closed).")

    key = _get_audit_hmac_key()
    expected_prev = GENESIS_HASH
    for idx, entry in enumerate(entries, start=1):
        if entry.get("prev_hash") != expected_prev:
            raise ValueError(
                f"Audit log broken at line {idx}: prev_hash mismatch! "
                f"Expected {expected_prev}, got {entry.get('prev_hash')}"
            )
        core: Dict[str, Any] = {
            "timestamp": entry.get("timestamp"),
            "event": entry.get("event"),
            "details": entry.get("details"),
        }
        if "seq" in entry:
            core["seq"] = entry["seq"]
        recomputed = _compute_entry_hash(expected_prev, core)
        if not hmac.compare_digest(recomputed, str(entry.get("entry_hash") or "")):
            raise ValueError(
                f"Audit log tampered at line {idx}: entry_hash mismatch! "
                f"Expected {recomputed}, got {entry.get('entry_hash')}"
            )
        if not entry.get("entry_hmac"):
            raise ValueError(f"Audit log entry at line {idx} is missing keyed 'entry_hmac'.")
        expected_hmac = _compute_entry_hmac(entry, key)
        if not hmac.compare_digest(expected_hmac, str(entry.get("entry_hmac") or "")):
            raise ValueError(f"Audit log tampered at line {idx}: entry_hmac signature mismatch!")
        expected_prev = str(entry["entry_hash"])

    anchor_path = _head_anchor_path(target_path)
    if not os.path.exists(anchor_path):
        raise ValueError(
            f"Missing signed audit head anchor at '{anchor_path}' (fail-closed truncation protection)."
        )
    try:
        with open(anchor_path, "r", encoding="utf-8") as afh:
            anchor = json.load(afh)
        exp_anchor_hmac = _compute_head_hmac(int(anchor["last_seq"]), str(anchor["last_entry_hash"]), key)
        if not hmac.compare_digest(exp_anchor_hmac, str(anchor.get("head_hmac") or "")):
            raise ValueError("Audit log head anchor HMAC mismatch!")
        if int(anchor["last_seq"]) != len(entries) or not hmac.compare_digest(str(anchor["last_entry_hash"]), expected_prev):
            raise ValueError(
                f"Audit log tail truncation/fork detected: anchor expects seq={anchor['last_seq']}, log has {len(entries)} entries."
            )
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError(f"Corrupted audit head anchor: {exc}") from exc

    sb = _get_supabase_client()
    if sb is not None:
        try:
            res = sb.table("system_controls").select("control_value").eq("control_key", "AUDIT_CHAIN_HEAD").limit(1).execute()
            if res.data:
                cloud_anchor = json.loads(res.data[0]["control_value"])
                cloud_hmac = _compute_head_hmac(int(cloud_anchor["last_seq"]), str(cloud_anchor["last_entry_hash"]), key)
                if not hmac.compare_digest(cloud_hmac, str(cloud_anchor.get("head_hmac") or "")):
                    raise ValueError("External cloud AUDIT_CHAIN_HEAD HMAC mismatch!")
                if int(cloud_anchor["last_seq"]) > len(entries):
                    raise ValueError(
                        f"Local audit log truncated relative to external cloud head (cloud seq={cloud_anchor['last_seq']}, local={len(entries)})."
                    )
        except ValueError:
            raise
        except Exception as exc:
            logger.warning("Cloud head anchor cross-check note: %s", exc)

    return True


def verify_cloud_audit_logs(limit: int = 1000) -> Dict[str, Any]:
    """
    Verify hash-chain links and keyed entry HMACs across PostgreSQL or Supabase ``public.audit_logs``.
    Paginates the full PostgreSQL chain and validates ``AUDIT_CHAIN_HEAD`` against true DB count/max(seq).
    """
    pool = _get_pg_pool()
    if pool is not None:
        key = _get_audit_hmac_key()
        page_size = max(250, min(5000, int(limit or 1000)))
        with pool.connection() as pg_conn:
            _ensure_pg_audit_tables(pg_conn)
            stats_row = pg_conn.execute(
                "SELECT COUNT(*), COALESCE(MAX(seq), 0) FROM audit_logs"
            ).fetchone()
            total_count = int(stats_row[0] or 0) if stats_row else 0
            max_seq = int(stats_row[1] or 0) if stats_row else 0
            head_row = pg_conn.execute(
                "SELECT control_value FROM system_controls WHERE control_key = 'AUDIT_CHAIN_HEAD' LIMIT 1"
            ).fetchone()

            if total_count == 0:
                if head_row and head_row[0]:
                    try:
                        anchor = json.loads(head_row[0])
                        if int(anchor.get("last_seq") or 0) > 0:
                            return {
                                "checked": True,
                                "valid": False,
                                "total_entries": 0,
                                "broken_index": 1,
                                "detail": "Postgres AUDIT_CHAIN_HEAD truncation detected: audit_logs empty.",
                            }
                    except Exception as exc:
                        return {"checked": True, "valid": False, "total_entries": 0, "broken_index": 1, "detail": f"Postgres AUDIT_CHAIN_HEAD invalid: {exc}"}
                return {
                    "checked": True,
                    "valid": True,
                    "total_entries": 0,
                    "broken_index": None,
                    "last_entry_hash": GENESIS_HASH,
                    "detail": "Postgres audit_logs empty",
                }

            if total_count != max_seq:
                return {
                    "checked": True,
                    "valid": False,
                    "total_entries": total_count,
                    "broken_index": min(total_count + 1, max_seq or 1),
                    "detail": f"Postgres audit chain gap/duplicate detected: count={total_count}, max_seq={max_seq}.",
                }

            expected_prev = GENESIS_HASH
            idx = 0
            last_seq_cursor = -1
            last_id_cursor = -1
            while True:
                batch = pg_conn.execute(
                    """
                    SELECT id, seq, event_type, details, entry_hash, prev_hash, entry_hmac, created_at
                    FROM audit_logs
                    WHERE (seq, id) > (%s, %s)
                    ORDER BY seq ASC, id ASC
                    LIMIT %s
                    """,
                    (last_seq_cursor, last_id_cursor, page_size),
                ).fetchall()
                if not batch:
                    break
                for r in batch:
                    idx += 1
                    row_id, seq_val, ev_type, det_raw, e_hash, p_hash, e_hmac, ts_val = r
                    last_seq_cursor = int(seq_val)
                    last_id_cursor = int(row_id)
                    if int(seq_val) != idx or not hmac.compare_digest(str(p_hash or ""), expected_prev):
                        return {
                            "checked": True,
                            "valid": False,
                            "total_entries": total_count,
                            "broken_index": idx,
                            "detail": f"Postgres audit chain broken at seq {idx}: prev_hash/seq mismatch.",
                        }
                    det = json.loads(det_raw) if isinstance(det_raw, str) else (det_raw or {})
                    core = {"seq": int(seq_val), "timestamp": str(ts_val), "event": str(ev_type), "details": det}
                    if not hmac.compare_digest(_compute_entry_hash(expected_prev, core), str(e_hash or "")):
                        return {
                            "checked": True,
                            "valid": False,
                            "total_entries": total_count,
                            "broken_index": idx,
                            "detail": f"Postgres audit tampered at seq {idx}: entry_hash mismatch.",
                        }
                    exp_hmac = _compute_entry_hmac({**core, "prev_hash": expected_prev, "entry_hash": str(e_hash)}, key)
                    if not hmac.compare_digest(exp_hmac, str(e_hmac or "")):
                        return {
                            "checked": True,
                            "valid": False,
                            "total_entries": total_count,
                            "broken_index": idx,
                            "detail": f"Postgres audit tampered at seq {idx}: entry_hmac mismatch.",
                        }
                    expected_prev = str(e_hash)

        if idx != total_count:
            return {
                "checked": True,
                "valid": False,
                "total_entries": total_count,
                "broken_index": idx + 1,
                "detail": f"Postgres audit chain verified {idx} of {total_count} rows.",
            }
        if head_row and head_row[0]:
            try:
                anchor = json.loads(head_row[0])
                exp_head_hmac = _compute_head_hmac(int(anchor["last_seq"]), str(anchor["last_entry_hash"]), key)
                if not hmac.compare_digest(exp_head_hmac, str(anchor.get("head_hmac") or "")):
                    return {"checked": True, "valid": False, "total_entries": total_count, "broken_index": total_count, "detail": "Postgres AUDIT_CHAIN_HEAD HMAC mismatch."}
                if int(anchor["last_seq"]) != max_seq or int(anchor["last_seq"]) != total_count or not hmac.compare_digest(str(anchor["last_entry_hash"]), expected_prev):
                    return {"checked": True, "valid": False, "total_entries": total_count, "broken_index": total_count, "detail": "Postgres AUDIT_CHAIN_HEAD truncation/fork detected."}
            except Exception as exc:
                return {"checked": True, "valid": False, "total_entries": total_count, "broken_index": total_count, "detail": f"Postgres AUDIT_CHAIN_HEAD invalid: {exc}"}
        return {
            "checked": True,
            "valid": True,
            "total_entries": total_count,
            "broken_index": None,
            "last_entry_hash": expected_prev,
            "detail": f"Postgres audit_logs verified ({total_count} entries)",
        }

    sb = _get_supabase_client()
    if sb is None:
        return {"checked": False, "valid": True, "total_entries": 0, "broken_index": None, "detail": "Offline/no Supabase configured"}

    res = sb.table("audit_logs").select("*").order("id", desc=False).limit(limit).execute()
    rows = res.data or []
    if not rows:
        return {"checked": True, "valid": True, "total_entries": 0, "broken_index": None, "detail": "Cloud audit_logs empty"}

    key = _get_audit_hmac_key()
    expected_prev = str(rows[0].get("prev_hash") or GENESIS_HASH)
    for idx, row in enumerate(rows, start=1):
        prev_h = str(row.get("prev_hash") or "")
        if idx > 1 and not hmac.compare_digest(prev_h, expected_prev):
            return {
                "checked": True,
                "valid": False,
                "total_entries": len(rows),
                "broken_index": idx,
                "detail": f"Cloud audit chain broken at row {idx}: prev_hash mismatch.",
            }
        details_raw = row.get("details") if isinstance(row.get("details"), dict) else {}
        clean_details = {k: v for k, v in details_raw.items() if not str(k).startswith("_")}
        seq_val = row.get("seq") if row.get("seq") is not None else details_raw.get("_seq")
        ts_val = details_raw.get("_audit_timestamp") or row.get("created_at") or ""
        entry_hmac = str(row.get("entry_hmac") or details_raw.get("_entry_hmac") or "")
        entry_hash = str(row.get("entry_hash") or "")
        if seq_val is not None and entry_hmac:
            core = {
                "seq": int(seq_val),
                "timestamp": str(ts_val),
                "event": str(row.get("event_type") or ""),
                "details": clean_details,
            }
            recomp_hash = _compute_entry_hash(prev_h, core)
            if not hmac.compare_digest(recomp_hash, entry_hash):
                return {
                    "checked": True,
                    "valid": False,
                    "total_entries": len(rows),
                    "broken_index": idx,
                    "detail": f"Cloud audit entry tampered at row {idx}: entry_hash mismatch.",
                }
            exp_hmac = _compute_entry_hmac({**core, "prev_hash": prev_h, "entry_hash": entry_hash}, key)
            if not hmac.compare_digest(exp_hmac, entry_hmac):
                return {
                    "checked": True,
                    "valid": False,
                    "total_entries": len(rows),
                    "broken_index": idx,
                    "detail": f"Cloud audit entry tampered at row {idx}: entry_hmac mismatch.",
                }
        expected_prev = entry_hash
    return {
        "checked": True,
        "valid": True,
        "total_entries": len(rows),
        "broken_index": None,
        "detail": f"Cloud audit_logs verified ({len(rows)} entries)",
    }


def fetch_cloud_audit_logs(limit: int = 100) -> Tuple[List[Dict[str, Any]], str, Optional[str]]:
    """
    Fetches audit logs from PostgreSQL / Supabase ``public.audit_logs`` first, with local JSONL fallback.
    """
    pool = _get_pg_pool()
    if pool is not None:
        try:
            with pool.connection() as pg_conn:
                _ensure_pg_audit_tables(pg_conn)
                rows = pg_conn.execute(
                    "SELECT id, seq, event_type, job_id, actor, details, entry_hash, prev_hash, entry_hmac, created_at FROM audit_logs ORDER BY seq DESC, id DESC LIMIT %s",
                    (int(limit),),
                ).fetchall()
            normalized = []
            for r in rows:
                det_raw = r[5]
                det = json.loads(det_raw) if isinstance(det_raw, str) else (det_raw if isinstance(det_raw, dict) else {})
                normalized.append({
                    "id": r[0],
                    "seq": r[1],
                    "event": r[2] or "EVENT",
                    "job_id": r[3],
                    "actor": r[4],
                    "details": det,
                    "entry_hash": r[6] or "",
                    "prev_hash": r[7] or "",
                    "entry_hmac": r[8] or "",
                    "timestamp": r[9] or "",
                })
            return normalized, "postgresql", None
        except Exception as exc:
            logger.warning("Failed reading PostgreSQL audit_logs: %s", exc)

    sb = _get_supabase_client()
    if sb is not None:
        try:
            res = sb.table("audit_logs").select("*").order("id", desc=True).limit(limit).execute()
            rows = res.data or []
            normalized = []
            for r in rows:
                normalized.append({
                    "id": r.get("id"),
                    "event": r.get("event_type") or "EVENT",
                    "job_id": r.get("job_id"),
                    "actor": r.get("actor"),
                    "details": r.get("details") if isinstance(r.get("details"), dict) else {},
                    "entry_hash": r.get("entry_hash", ""),
                    "prev_hash": r.get("prev_hash", ""),
                    "entry_hmac": r.get("entry_hmac", ""),
                    "timestamp": r.get("created_at", ""),
                })
            return normalized, "supabase", None
        except Exception as exc:
            sync_err = str(exc)
    else:
        sync_err = "SUPABASE_URL / SUPABASE_SERVICE_KEY not configured"

    local_entries: List[Dict[str, Any]] = []
    if os.path.exists(DEFAULT_AUDIT_LOG_PATH):
        try:
            with open(DEFAULT_AUDIT_LOG_PATH, "r", encoding="utf-8") as fh:
                lines = [ln.strip() for ln in fh if ln.strip()]
            for ln in reversed(lines[-limit:]):
                try:
                    local_entries.append(json.loads(ln))
                except json.JSONDecodeError as dec_exc:
                    logger.warning("Malformed audit log line skipped while reading logs: %s", dec_exc)
        except Exception as exc:
            logger.warning("Failed reading local audit log %s: %s", DEFAULT_AUDIT_LOG_PATH, exc)
    return local_entries, "local_sqlite", sync_err


# Explicit PII inventory for operational audit retention/privacy governance (P3.g / S5.2)
# Matches all actor/operator/user/teacher identifier fields written across append_audit_event() callsites.
AUDIT_PII_FIELD_INVENTORY = (
    "actor",
    "approved_by",
    "assigned_operator",
    "client_ip",
    "created_by",
    "full_name",
    "operator",
    "operator_username",
    "previous_operator",
    "revoked_by",
    "target_operator",
    "target_teacher",
    "target_user",
    "teacher",
    "username",
)

_FORBIDDEN_AUDIT_EXPORT_KEYS = frozenset({
    "question_text",
    "question",
    "content",
    "plaintext",
    "secret",
    "password",
    "password_hash",
    "private_key",
    "sk",
    "sk_b64",
    "aes_key",
    "dek",
    "wrapped_dek",
    "token",
    "access_token",
    "refresh_token",
    "signing_key",
    "session_token_secret",
    "job_signing_key",
    "audit_signing_key",
    "fingerprint_hmac_secret",
    "supabase_service_key",
})


def sanitize_audit_export_value(value: Any) -> Any:
    """Recursively strip/redact any question text or secret-like fields from exported audit payloads."""
    if isinstance(value, dict):
        cleaned: Dict[str, Any] = {}
        for k, v in value.items():
            key_norm = str(k).strip().lower()
            if key_norm in _FORBIDDEN_AUDIT_EXPORT_KEYS:
                cleaned[k] = "[REDACTED]"
            else:
                cleaned[k] = sanitize_audit_export_value(v)
        return cleaned
    if isinstance(value, list):
        return [sanitize_audit_export_value(item) for item in value]
    return value


_AUDIT_EXPORT_ALLOWED_ROLES = frozenset({"COE", "INSTITUTE_ADMIN"})


def export_audit_logs(
    actor_role: str,
    *,
    log_path: Optional[str] = None,
    retention_days: Optional[int] = None,
    fmt: str = "jsonl",
    now_utc: Optional[datetime.datetime] = None,
) -> Dict[str, Any]:
    """
    Role-gated, retention-filtered audit export limited strictly to COE or INSTITUTE_ADMIN (P3.g).
    Raises PermissionError for all other roles.
    """
    eff_log_path = log_path or DEFAULT_AUDIT_LOG_PATH
    norm_role = str(actor_role or "").strip().upper()
    if norm_role not in _AUDIT_EXPORT_ALLOWED_ROLES:
        raise PermissionError(f"Audit log export denied for role '{actor_role}' (COE or INSTITUTE_ADMIN required).")

    eff_days = _sec_cfg.get_audit_retention_days() if retention_days is None else int(retention_days)
    if eff_days < 1:
        raise ValueError("retention_days must be >= 1.")

    now_dt = now_utc or datetime.datetime.now(datetime.timezone.utc)
    if now_dt.tzinfo is None:
        now_dt = now_dt.replace(tzinfo=datetime.timezone.utc)
    cutoff_dt = now_dt - datetime.timedelta(days=eff_days)

    entries: List[Dict[str, Any]] = []
    if os.path.exists(eff_log_path):
        with open(eff_log_path, "r", encoding="utf-8") as fh:
            for raw in fh:
                ln = raw.strip()
                if not ln:
                    continue
                try:
                    rec = json.loads(ln)
                except json.JSONDecodeError:
                    continue
                ts_str = str(rec.get("timestamp") or "").strip()
                if ts_str:
                    try:
                        ts_dt = datetime.datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
                        if ts_dt.tzinfo is None:
                            ts_dt = ts_dt.replace(tzinfo=datetime.timezone.utc)
                        if ts_dt < cutoff_dt:
                            continue
                    except ValueError as ts_exc:
                        logger.warning("Skipping timestamp cutoff check for malformed audit timestamp %r: %s", ts_str, ts_exc)
                entries.append(sanitize_audit_export_value(rec))

    fmt_clean = (fmt or "jsonl").strip().lower()
    if fmt_clean == "jsonl":
        content = "\n".join(json.dumps(e, ensure_ascii=False) for e in entries)
    else:
        content = json.dumps(entries, indent=2, ensure_ascii=False)

    return {
        "exported_count": len(entries),
        "retention_days": eff_days,
        "retained_from_utc": cutoff_dt.isoformat(),
        "pii_fields": list(AUDIT_PII_FIELD_INVENTORY),
        "format": fmt_clean,
        "entries": entries,
        "content": content,
    }
