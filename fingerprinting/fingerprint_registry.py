"""
fingerprinting/fingerprint_registry.py
Database registration and retrieval for document_fingerprints, print_batches,
print_batch_attempts, forensic_investigations, and forensic_evidence.
Uses Supabase (primary) with local SQLite vault.db fallback/mirror.
Never overwrites or deletes historical batch/fingerprint/forensic records.
"""

import os
import re
import json
import uuid
import shutil
import sqlite3
import datetime
from contextlib import nullcontext
from typing import Any, Dict, List, Optional, Tuple

try:
    from backend.app.core.database import (
        DB_OPERATIONAL_ERRORS as _DB_OPERATIONAL_ERRORS,
        connect_sqlite as _db_connect_sqlite,
        database_exists_or_postgres as _db_exists_or_pg,
        get_postgres_pool as _db_get_pg_pool,
    )
except ImportError:
    _DB_OPERATIONAL_ERRORS = (sqlite3.OperationalError,)

    def _db_connect_sqlite(db_path: str, *, isolation_level: Optional[str] = "", row_factory: Any = None):
        clean_path = (db_path or "").strip() or "./vault.db"
        if clean_path != ":memory:" and not clean_path.startswith("file:"):
            parent = os.path.dirname(os.path.abspath(clean_path))
            if parent:
                os.makedirs(parent, exist_ok=True)
        conn = sqlite3.connect(clean_path, timeout=15.0, isolation_level=isolation_level)
        if row_factory is not None:
            conn.row_factory = row_factory
        return conn

    def _db_exists_or_pg(db_path: str) -> bool:
        return bool(db_path) and os.path.exists(db_path)

    def _db_get_pg_pool():
        return None

from .fingerprint_generator import (
    PAYLOAD_VERSION,
    QUESTION_FP_VERSION,
    WATERMARK_VERSION,
    compute_fingerprint_hash,
    compute_payload_hmac,
    compute_question_fingerprint_hash,
    compute_question_payload_hmac,
    create_canonical_payload,
    create_question_fingerprint_payload,
)

DEFAULT_DB_PATH = "./vault.db"
LOCAL_FORENSIC_STORAGE_DIR = "./forensic_storage"
INVESTIGATION_ID_RE = re.compile(r"^INV-[A-F0-9]{12}$")


def validate_investigation_id(investigation_id: str) -> str:
    """Strictly validates forensic investigation ID format (`INV-` + 12 uppercase hex chars)."""
    clean_id = str(investigation_id or "").strip()
    if not INVESTIGATION_ID_RE.fullmatch(clean_id):
        raise ValueError("Invalid investigation_id format; expected INV-[A-F0-9]{12}.")
    return clean_id


def _resolve_safe_storage_dir(
    investigation_id: str,
    storage_root: Optional[str] = None,
) -> str:
    """Resolves a direct, non-symlink child directory inside forensic storage."""
    clean_id = validate_investigation_id(investigation_id)
    root_real = os.path.realpath(storage_root or LOCAL_FORENSIC_STORAGE_DIR)
    candidate = os.path.join(root_real, clean_id)
    if os.path.islink(candidate):
        raise ValueError("Refusing to traverse symlinked forensic storage directory.")
    cand_real = os.path.realpath(candidate)
    if (
        os.path.commonpath([root_real, cand_real]) != root_real
        or cand_real == root_real
        or os.path.dirname(cand_real) != root_real
    ):
        raise ValueError("Resolved forensic storage path escapes storage root.")
    return cand_real


import logging
import threading

_logger = logging.getLogger("fingerprinting.registry")
_REGISTRY_THREAD_LOCK = threading.RLock()


def _get_sb(db_path: Optional[str] = None):
    if db_path and os.path.abspath(db_path) != os.path.abspath(DEFAULT_DB_PATH):
        return None
    url = (os.environ.get("SUPABASE_URL") or "").strip()
    if not url or url.startswith("mock"):
        return None
    key = (
        os.environ.get("SUPABASE_SERVICE_KEY")
        or os.environ.get("SUPABASE_KEY")
        or ""
    ).strip()
    if not key:
        _logger.error(
            "SUPABASE_URL is set without SUPABASE_SERVICE_KEY / SUPABASE_KEY (anon key is forbidden in backend registry)."
        )
        raise RuntimeError(
            "FATAL (F-06): SUPABASE_URL configured without SUPABASE_SERVICE_KEY; refusing silent local SQLite split."
        )
    try:
        from supabase import create_client
        return create_client(url, key)
    except Exception as exc:
        _logger.error("Failed initializing Supabase client in fingerprint_registry: %s", exc)
        raise RuntimeError(f"Failed initializing Supabase client in fingerprint_registry: {exc}") from exc


def ensure_fingerprint_sqlite_tables(db_path: str = DEFAULT_DB_PATH) -> None:
    _ensure_fingerprint_sqlite_tables_unlocked(db_path)


def _ensure_fingerprint_sqlite_tables_unlocked(db_path: str = DEFAULT_DB_PATH) -> None:
    conn = _db_connect_sqlite(db_path)
    if _db_get_pg_pool() is not None:
        conn.execute("SELECT pg_advisory_xact_lock(73910413)")
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS document_fingerprints (
                fingerprint_id TEXT PRIMARY KEY,
                batch_id TEXT NOT NULL UNIQUE,
                job_id TEXT NOT NULL,
                fingerprint_hash TEXT NOT NULL,
                payload_version INTEGER NOT NULL DEFAULT 1,
                watermark_version INTEGER NOT NULL DEFAULT 1,
                canonical_payload TEXT NOT NULL,
                pdf_sha256 TEXT DEFAULT '',
                created_at TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'active'
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS print_batches (
                batch_id TEXT PRIMARY KEY,
                job_id TEXT NOT NULL,
                fingerprint_id TEXT NOT NULL,
                printer_id TEXT DEFAULT '',
                operator_id TEXT DEFAULT '',
                copies_requested INTEGER NOT NULL DEFAULT 1,
                copies_confirmed INTEGER,
                attempt_count INTEGER NOT NULL DEFAULT 1,
                submitted_at TEXT NOT NULL,
                completed_at TEXT,
                batch_status TEXT NOT NULL DEFAULT 'pending'
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS print_batch_attempts (
                attempt_id TEXT PRIMARY KEY,
                batch_id TEXT NOT NULL,
                job_id TEXT NOT NULL,
                fingerprint_id TEXT NOT NULL,
                attempt_number INTEGER NOT NULL DEFAULT 1,
                printer_id TEXT DEFAULT '',
                operator_id TEXT DEFAULT '',
                attempt_status TEXT NOT NULL DEFAULT 'started',
                error_detail TEXT DEFAULT '',
                attempted_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS forensic_investigations (
                investigation_id TEXT PRIMARY KEY,
                uploaded_file_reference TEXT NOT NULL,
                original_filename TEXT NOT NULL,
                file_type TEXT NOT NULL,
                page_count INTEGER NOT NULL DEFAULT 1,
                matched_fingerprint_id TEXT,
                matched_batch_id TEXT,
                verification_status TEXT NOT NULL,
                confidence_score REAL NOT NULL DEFAULT 0.0,
                investigator_id TEXT NOT NULL,
                report_payload TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS forensic_evidence (
                evidence_id TEXT PRIMARY KEY,
                investigation_id TEXT NOT NULL,
                layer_type TEXT NOT NULL,
                extraction_status TEXT NOT NULL,
                recovered_payload_hash TEXT DEFAULT '',
                evidence_metadata TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS question_fingerprints (
                question_fingerprint_id TEXT PRIMARY KEY,
                document_fingerprint_id TEXT NOT NULL,
                batch_id TEXT NOT NULL,
                job_id TEXT NOT NULL,
                exam_id TEXT NOT NULL DEFAULT '',
                question_id TEXT NOT NULL,
                question_label TEXT NOT NULL DEFAULT '',
                question_sequence INTEGER NOT NULL DEFAULT 1,
                printer_id TEXT DEFAULT '',
                fingerprint_version INTEGER NOT NULL DEFAULT 4,
                fingerprint_hash TEXT NOT NULL,
                canonical_payload TEXT NOT NULL,
                created_at TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'active'
            )
            """
        )
        conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_qfp_unique_batch_seq ON question_fingerprints (batch_id, question_sequence)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_qfp_doc ON question_fingerprints (document_fingerprint_id)"
        )
        existing_inv_cols = {r[1] for r in conn.execute("PRAGMA table_info(forensic_investigations)").fetchall()}
        if "matched_question_id" not in existing_inv_cols:
            conn.execute("ALTER TABLE forensic_investigations ADD COLUMN matched_question_id TEXT")
        if "matched_question_fingerprint_id" not in existing_inv_cols:
            conn.execute("ALTER TABLE forensic_investigations ADD COLUMN matched_question_fingerprint_id TEXT")
        conn.commit()
    finally:
        conn.close()


def _serialize_fp_row(row: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(row)
    cp = out.get("canonical_payload")
    if isinstance(cp, str):
        try:
            out["canonical_payload"] = json.loads(cp)
        except Exception:
            pass
    return out


def register_new_batch_fingerprint(
    job_id: str,
    copies_requested: int = 1,
    printer_id: str = "",
    operator_id: str = "",
    pdf_sha256: str = "",
    db_path: str = DEFAULT_DB_PATH,
) -> Dict[str, Any]:
    """
    Creates and registers a brand-new batch + fingerprint + first print attempt.
    Does not overwrite existing records.
    """
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    payload = create_canonical_payload(job_id=job_id, timestamp=now_iso)
    fp_hash = compute_fingerprint_hash(payload)
    hmac_hex = compute_payload_hmac(payload)

    fp_row = {
        "fingerprint_id": payload["fingerprint_id"],
        "batch_id": payload["batch_id"],
        "job_id": job_id,
        "fingerprint_hash": fp_hash,
        "payload_version": PAYLOAD_VERSION,
        "watermark_version": WATERMARK_VERSION,
        "canonical_payload": payload,
        "pdf_sha256": pdf_sha256 or "",
        "created_at": now_iso,
        "status": "active",
    }
    batch_row = {
        "batch_id": payload["batch_id"],
        "job_id": job_id,
        "fingerprint_id": payload["fingerprint_id"],
        "printer_id": printer_id or "",
        "operator_id": operator_id or "",
        "copies_requested": max(1, int(copies_requested)),
        "copies_confirmed": None,
        "attempt_count": 1,
        "submitted_at": now_iso,
        "completed_at": None,
        "batch_status": "printing",
    }
    attempt_row = {
        "attempt_id": f"ATT-{uuid.uuid4().hex[:12].upper()}",
        "batch_id": payload["batch_id"],
        "job_id": job_id,
        "fingerprint_id": payload["fingerprint_id"],
        "attempt_number": 1,
        "printer_id": printer_id or "",
        "operator_id": operator_id or "",
        "attempt_status": "started",
        "error_detail": "",
        "attempted_at": now_iso,
    }

    ensure_fingerprint_sqlite_tables(db_path)
    conn = _db_connect_sqlite(db_path)
    try:
        conn.execute(
            """
            INSERT INTO document_fingerprints (
                fingerprint_id, batch_id, job_id, fingerprint_hash, payload_version,
                watermark_version, canonical_payload, pdf_sha256, created_at, status
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                fp_row["fingerprint_id"],
                fp_row["batch_id"],
                fp_row["job_id"],
                fp_row["fingerprint_hash"],
                fp_row["payload_version"],
                fp_row["watermark_version"],
                json.dumps(fp_row["canonical_payload"], sort_keys=True),
                fp_row["pdf_sha256"],
                fp_row["created_at"],
                fp_row["status"],
            ),
        )
        conn.execute(
            """
            INSERT INTO print_batches (
                batch_id, job_id, fingerprint_id, printer_id, operator_id,
                copies_requested, copies_confirmed, attempt_count, submitted_at, completed_at, batch_status
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                batch_row["batch_id"],
                batch_row["job_id"],
                batch_row["fingerprint_id"],
                batch_row["printer_id"],
                batch_row["operator_id"],
                batch_row["copies_requested"],
                batch_row["copies_confirmed"],
                batch_row["attempt_count"],
                batch_row["submitted_at"],
                batch_row["completed_at"],
                batch_row["batch_status"],
            ),
        )
        conn.execute(
            """
            INSERT INTO print_batch_attempts (
                attempt_id, batch_id, job_id, fingerprint_id, attempt_number,
                printer_id, operator_id, attempt_status, error_detail, attempted_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                attempt_row["attempt_id"],
                attempt_row["batch_id"],
                attempt_row["job_id"],
                attempt_row["fingerprint_id"],
                attempt_row["attempt_number"],
                attempt_row["printer_id"],
                attempt_row["operator_id"],
                attempt_row["attempt_status"],
                attempt_row["error_detail"],
                attempt_row["attempted_at"],
            ),
        )
        conn.commit()
    finally:
        conn.close()

    sb = _get_sb(db_path)
    if sb is not None:
        try:
            sb.table("document_fingerprints").insert(fp_row).execute()
            sb.table("print_batches").insert(batch_row).execute()
            sb.table("print_batch_attempts").insert(attempt_row).execute()
        except Exception as e:
            _logger.warning("Supabase register_new_batch_fingerprint warning: %s", e)

    return {
        "fingerprint": fp_row,
        "batch": batch_row,
        "attempt": attempt_row,
        "hmac": hmac_hex,
        "is_retry": False,
    }


def get_batch_by_id(batch_id: str, db_path: str = DEFAULT_DB_PATH) -> Optional[Dict[str, Any]]:
    sb = _get_sb(db_path)
    if sb is not None:
        try:
            res = sb.table("print_batches").select("*").eq("batch_id", batch_id).limit(1).execute()
            if res.data:
                return dict(res.data[0])
        except Exception:
            pass
    ensure_fingerprint_sqlite_tables(db_path)
    conn = _db_connect_sqlite(db_path)
    conn.row_factory = sqlite3.Row
    try:
        r = conn.execute("SELECT * FROM print_batches WHERE batch_id = ? LIMIT 1", (batch_id,)).fetchone()
        return dict(r) if r else None
    finally:
        conn.close()


def get_active_or_failed_batch_for_job(job_id: str, db_path: str = DEFAULT_DB_PATH) -> Optional[Dict[str, Any]]:
    """Finds an uncompleted ('pending', 'printing', or 'failed') batch for retry reuse."""
    ensure_fingerprint_sqlite_tables(db_path)
    conn = _db_connect_sqlite(db_path)
    conn.row_factory = sqlite3.Row
    try:
        r = conn.execute(
            """
            SELECT * FROM print_batches
            WHERE job_id = ? AND batch_status IN ('pending', 'printing', 'failed')
            ORDER BY submitted_at DESC LIMIT 1
            """,
            (job_id,),
        ).fetchone()
        if r:
            return dict(r)
    finally:
        conn.close()

    sb = _get_sb(db_path)
    if sb is not None:
        try:
            res = (
                sb.table("print_batches")
                .select("*")
                .eq("job_id", job_id)
                .in_("batch_status", ["pending", "printing", "failed"])
                .order("submitted_at", desc=True)
                .limit(1)
                .execute()
            )
            if res.data:
                return dict(res.data[0])
        except Exception:
            pass
    return None


def get_fingerprint_by_id(fingerprint_id: str, db_path: str = DEFAULT_DB_PATH) -> Optional[Dict[str, Any]]:
    ensure_fingerprint_sqlite_tables(db_path)
    conn = _db_connect_sqlite(db_path)
    conn.row_factory = sqlite3.Row
    try:
        r = conn.execute(
            "SELECT * FROM document_fingerprints WHERE fingerprint_id = ? LIMIT 1",
            (fingerprint_id,),
        ).fetchone()
        if r:
            return _serialize_fp_row(dict(r))
    finally:
        conn.close()

    sb = _get_sb(db_path)
    if sb is not None:
        try:
            res = sb.table("document_fingerprints").select("*").eq("fingerprint_id", fingerprint_id).limit(1).execute()
            if res.data:
                return _serialize_fp_row(dict(res.data[0]))
        except Exception:
            pass
    return None


def get_fingerprint_by_prefix(prefix_hex: str, db_path: str = DEFAULT_DB_PATH) -> Optional[Dict[str, Any]]:
    """Finds a registered fingerprint matching an >=64-bit (16+ hex) hyphenless UUID prefix without row caps (F-10/F-11)."""
    clean = str(prefix_hex or "").replace("-", "").strip().lower()
    if len(clean) < 16 or not all(c in "0123456789abcdef" for c in clean):
        return None
    ensure_fingerprint_sqlite_tables(db_path)
    conn = _db_connect_sqlite(db_path)
    conn.row_factory = sqlite3.Row
    try:
        r = conn.execute(
            "SELECT * FROM document_fingerprints WHERE lower(replace(fingerprint_id, '-', '')) LIKE ? LIMIT 1",
            (f"{clean}%",),
        ).fetchone()
        if r:
            return _serialize_fp_row(dict(r))
    finally:
        conn.close()

    sb = _get_sb(db_path)
    if sb is not None:
        page_size = 1000
        offset = 0
        while True:
            res = (
                sb.table("document_fingerprints")
                .select("*")
                .order("created_at", desc=True)
                .range(offset, offset + page_size - 1)
                .execute()
            )
            rows = res.data or []
            for raw in rows:
                item = _serialize_fp_row(dict(raw))
                fid_hex = str(item.get("fingerprint_id") or "").replace("-", "").strip().lower()
                if fid_hex.startswith(clean):
                    return item
            if len(rows) < page_size:
                break
            offset += page_size
    return None


def list_active_fingerprints(
    db_path: str = DEFAULT_DB_PATH,
    include_inactive: bool = False,
    limit: int = 100,
) -> List[Dict[str, Any]]:
    """Lists registered document_fingerprints ordered newest-first (SQLite + Supabase)."""
    ensure_fingerprint_sqlite_tables(db_path)
    seen: set = set()
    results: List[Dict[str, Any]] = []

    conn = _db_connect_sqlite(db_path)
    conn.row_factory = sqlite3.Row
    try:
        sql = "SELECT * FROM document_fingerprints"
        if not include_inactive:
            sql += " WHERE status = 'active'"
        sql += " ORDER BY created_at DESC LIMIT ?"
        for r in conn.execute(sql, (max(1, min(limit, 500)),)).fetchall():
            item = _serialize_fp_row(dict(r))
            fid = item.get("fingerprint_id")
            if fid and fid not in seen:
                seen.add(fid)
                results.append(item)
    finally:
        conn.close()

    sb = _get_sb(db_path)
    if sb is not None and len(results) < limit:
        try:
            q = sb.table("document_fingerprints").select("*")
            if not include_inactive:
                q = q.eq("status", "active")
            res = q.order("created_at", desc=True).limit(limit).execute()
            for r in (res.data or []):
                item = _serialize_fp_row(dict(r))
                fid = item.get("fingerprint_id")
                if fid and fid not in seen:
                    seen.add(fid)
                    results.append(item)
        except Exception:
            pass
    return results


def get_or_create_batch_for_print(
    job_id: str,
    copies_requested: int = 1,
    printer_id: str = "",
    operator_id: str = "",
    retry_batch_id: Optional[str] = None,
    force_new_batch: bool = False,
    db_path: str = DEFAULT_DB_PATH,
) -> Dict[str, Any]:
    """
    Implements the batch fingerprint generation rule atomically under thread lock (F-07):
    - Retrying or resuming an existing uncompleted batch reuses its original fingerprint
      and records a new printing attempt separately.
    - A new intentional submission creates a new unique batch + fingerprint.
    """
    with _REGISTRY_THREAD_LOCK:
        return _get_or_create_batch_for_print_locked(
            job_id=job_id,
            copies_requested=copies_requested,
            printer_id=printer_id,
            operator_id=operator_id,
            retry_batch_id=retry_batch_id,
            force_new_batch=force_new_batch,
            db_path=db_path,
        )


def _get_or_create_batch_for_print_locked(
    job_id: str,
    copies_requested: int = 1,
    printer_id: str = "",
    operator_id: str = "",
    retry_batch_id: Optional[str] = None,
    force_new_batch: bool = False,
    db_path: str = DEFAULT_DB_PATH,
) -> Dict[str, Any]:
    existing_batch = None
    if not force_new_batch:
        if retry_batch_id:
            cand = get_batch_by_id(retry_batch_id, db_path=db_path)
            if cand and cand.get("job_id") == job_id and cand.get("batch_status") != "completed":
                existing_batch = cand
        if existing_batch is None:
            existing_batch = get_active_or_failed_batch_for_job(job_id, db_path=db_path)

    if existing_batch is not None:
        fp_row = get_fingerprint_by_id(existing_batch["fingerprint_id"], db_path=db_path)
        if fp_row:
            now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
            next_attempt = int(existing_batch.get("attempt_count") or 1) + 1
            attempt_row = {
                "attempt_id": f"ATT-{uuid.uuid4().hex[:12].upper()}",
                "batch_id": existing_batch["batch_id"],
                "job_id": job_id,
                "fingerprint_id": fp_row["fingerprint_id"],
                "attempt_number": next_attempt,
                "printer_id": printer_id or existing_batch.get("printer_id") or "",
                "operator_id": operator_id or existing_batch.get("operator_id") or "",
                "attempt_status": "started",
                "error_detail": "",
                "attempted_at": now_iso,
            }
            ensure_fingerprint_sqlite_tables(db_path)
            conn = _db_connect_sqlite(db_path)
            try:
                conn.execute(
                    """
                    UPDATE print_batches
                    SET attempt_count = ?, batch_status = 'printing',
                        printer_id = COALESCE(NULLIF(?, ''), printer_id)
                    WHERE batch_id = ?
                    """,
                    (next_attempt, printer_id or "", existing_batch["batch_id"]),
                )
                conn.execute(
                    """
                    INSERT INTO print_batch_attempts (
                        attempt_id, batch_id, job_id, fingerprint_id, attempt_number,
                        printer_id, operator_id, attempt_status, error_detail, attempted_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        attempt_row["attempt_id"],
                        attempt_row["batch_id"],
                        attempt_row["job_id"],
                        attempt_row["fingerprint_id"],
                        attempt_row["attempt_number"],
                        attempt_row["printer_id"],
                        attempt_row["operator_id"],
                        attempt_row["attempt_status"],
                        attempt_row["error_detail"],
                        attempt_row["attempted_at"],
                    ),
                )
                conn.commit()
            finally:
                conn.close()

            sb = _get_sb(db_path)
            if sb is not None:
                try:
                    sb.table("print_batches").update(
                        {"attempt_count": next_attempt, "batch_status": "printing"}
                    ).eq("batch_id", existing_batch["batch_id"]).execute()
                    sb.table("print_batch_attempts").insert(attempt_row).execute()
                except Exception:
                    pass

            existing_batch["attempt_count"] = next_attempt
            existing_batch["batch_status"] = "printing"
            return {
                "fingerprint": fp_row,
                "batch": existing_batch,
                "attempt": attempt_row,
                "hmac": compute_payload_hmac(fp_row["canonical_payload"]),
                "is_retry": True,
            }

    return register_new_batch_fingerprint(
        job_id=job_id,
        copies_requested=copies_requested,
        printer_id=printer_id,
        operator_id=operator_id,
        db_path=db_path,
    )


def update_fingerprint_pdf_hash(
    fingerprint_id: str,
    pdf_sha256: str,
    db_path: str = DEFAULT_DB_PATH,
) -> None:
    """Records the post-watermark finalized PDF SHA-256 on the registered fingerprint."""
    ensure_fingerprint_sqlite_tables(db_path)
    conn = _db_connect_sqlite(db_path)
    try:
        conn.execute(
            "UPDATE document_fingerprints SET pdf_sha256 = ? WHERE fingerprint_id = ?",
            (pdf_sha256, fingerprint_id),
        )
        conn.commit()
    finally:
        conn.close()

    sb = _get_sb(db_path)
    if sb is not None:
        try:
            sb.table("document_fingerprints").update({"pdf_sha256": pdf_sha256}).eq("fingerprint_id", fingerprint_id).execute()
        except Exception:
            pass


def set_fingerprint_status(
    fingerprint_id: str,
    status: str,
    db_path: str = DEFAULT_DB_PATH,
) -> None:
    """Updates status ('active' | 'revoked' | 'invalid') without deleting historical rows."""
    clean_status = str(status).strip().lower()
    if clean_status not in ("active", "revoked", "invalid"):
        raise ValueError("status must be 'active', 'revoked', or 'invalid'.")
    ensure_fingerprint_sqlite_tables(db_path)
    conn = _db_connect_sqlite(db_path)
    try:
        conn.execute(
            "UPDATE document_fingerprints SET status = ? WHERE fingerprint_id = ?",
            (clean_status, fingerprint_id),
        )
        conn.commit()
    finally:
        conn.close()

    sb = _get_sb(db_path)
    if sb is not None:
        try:
            sb.table("document_fingerprints").update({"status": clean_status}).eq("fingerprint_id", fingerprint_id).execute()
        except Exception:
            pass


def mark_batch_attempt_result(
    batch_id: str,
    attempt_id: str,
    success: bool,
    copies_confirmed: Optional[int] = None,
    error_detail: str = "",
    db_path: str = DEFAULT_DB_PATH,
) -> None:
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    batch_status = "completed" if success else "failed"
    attempt_status = "completed" if success else "failed"

    ensure_fingerprint_sqlite_tables(db_path)
    conn = _db_connect_sqlite(db_path)
    try:
        if success:
            conn.execute(
                """
                UPDATE print_batches
                SET batch_status = 'completed', copies_confirmed = ?, completed_at = ?
                WHERE batch_id = ?
                """,
                (copies_confirmed, now_iso, batch_id),
            )
        else:
            conn.execute(
                "UPDATE print_batches SET batch_status = 'failed' WHERE batch_id = ?",
                (batch_id,),
            )
        conn.execute(
            """
            UPDATE print_batch_attempts
            SET attempt_status = ?, error_detail = ?
            WHERE attempt_id = ?
            """,
            (attempt_status, error_detail[:500], attempt_id),
        )
        conn.commit()
    finally:
        conn.close()

    sb = _get_sb(db_path)
    if sb is not None:
        try:
            upd = {"batch_status": batch_status}
            if success:
                upd["copies_confirmed"] = copies_confirmed
                upd["completed_at"] = now_iso
            sb.table("print_batches").update(upd).eq("batch_id", batch_id).execute()
            sb.table("print_batch_attempts").update(
                {"attempt_status": attempt_status, "error_detail": error_detail[:500]}
            ).eq("attempt_id", attempt_id).execute()
        except Exception:
            pass


def get_batch_with_job_details(
    fingerprint_id: Optional[str] = None,
    batch_id: Optional[str] = None,
    db_path: str = DEFAULT_DB_PATH,
) -> Optional[Dict[str, Any]]:
    """Retrieves joined fingerprint + batch + print_jobs metadata for attribution."""
    fp = None
    batch = None
    if fingerprint_id:
        fp = get_fingerprint_by_id(fingerprint_id, db_path=db_path)
        if fp:
            batch = get_batch_by_id(fp["batch_id"], db_path=db_path)
    elif batch_id:
        batch = get_batch_by_id(batch_id, db_path=db_path)
        if batch:
            fp = get_fingerprint_by_id(batch["fingerprint_id"], db_path=db_path)

    if not fp and not batch:
        return None

    job_id = (fp or batch)["job_id"]
    job_info: Optional[Dict[str, Any]] = None
    sb = _get_sb(db_path)
    if sb is not None:
        try:
            res = sb.table("print_jobs").select("*").eq("job_id", job_id).limit(1).execute()
            if res.data:
                job_info = dict(res.data[0])
        except Exception:
            pass
    if job_info is None and _db_exists_or_pg(db_path):
        conn = _db_connect_sqlite(db_path)
        conn.row_factory = sqlite3.Row
        try:
            try:
                r = conn.execute("SELECT * FROM print_jobs WHERE job_id = ? LIMIT 1", (job_id,)).fetchone()
            except _DB_OPERATIONAL_ERRORS:
                r = None
            if r:
                job_info = dict(r)
                for k in ("topics", "difficulty_quota"):
                    if isinstance(job_info.get(k), str):
                        try:
                            job_info[k] = json.loads(job_info[k])
                        except Exception:
                            pass
        finally:
            conn.close()

    attempts: List[Dict[str, Any]] = []
    if batch:
        ensure_fingerprint_sqlite_tables(db_path)
        conn = _db_connect_sqlite(db_path)
        conn.row_factory = sqlite3.Row
        try:
            rows = conn.execute(
                "SELECT * FROM print_batch_attempts WHERE batch_id = ? ORDER BY attempt_number ASC",
                (batch["batch_id"],),
            ).fetchall()
            attempts = [dict(x) for x in rows]
        finally:
            conn.close()

    return {
        "fingerprint": fp,
        "batch": batch,
        "job": job_info,
        "attempts": attempts,
    }


def list_batches_and_fingerprints(limit: int = 100, db_path: str = DEFAULT_DB_PATH) -> List[Dict[str, Any]]:
    ensure_fingerprint_sqlite_tables(db_path)
    conn = _db_connect_sqlite(db_path)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(
            """
            SELECT b.*, f.pdf_sha256, f.status AS fingerprint_status, f.fingerprint_hash,
                   j.exam_title, j.topics
            FROM print_batches b
            LEFT JOIN document_fingerprints f ON b.fingerprint_id = f.fingerprint_id
            LEFT JOIN print_jobs j ON b.job_id = j.job_id
            ORDER BY b.submitted_at DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            if isinstance(d.get("topics"), str):
                try:
                    d["topics"] = json.loads(d["topics"])
                except Exception:
                    pass
            out.append(d)
        return out
    finally:
        conn.close()


def save_forensic_investigation(
    investigation_record: Dict[str, Any],
    evidence_records: List[Dict[str, Any]],
    db_path: str = DEFAULT_DB_PATH,
) -> None:
    """Persists investigation and layer evidence rows atomically without overwriting past investigations."""
    ensure_fingerprint_sqlite_tables(db_path)
    conn = _db_connect_sqlite(db_path)
    try:
        conn.execute(
            """
            INSERT INTO forensic_investigations (
                investigation_id, uploaded_file_reference, original_filename, file_type,
                page_count, matched_fingerprint_id, matched_batch_id,
                matched_question_id, matched_question_fingerprint_id,
                verification_status, confidence_score, investigator_id, report_payload, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                investigation_record["investigation_id"],
                investigation_record["uploaded_file_reference"],
                investigation_record["original_filename"],
                investigation_record["file_type"],
                int(investigation_record["page_count"]),
                investigation_record.get("matched_fingerprint_id"),
                investigation_record.get("matched_batch_id"),
                investigation_record.get("matched_question_id"),
                investigation_record.get("matched_question_fingerprint_id"),
                investigation_record["verification_status"],
                float(investigation_record["confidence_score"]),
                investigation_record["investigator_id"],
                json.dumps(investigation_record["report_payload"], sort_keys=True),
                investigation_record["created_at"],
            ),
        )
        for ev in evidence_records:
            conn.execute(
                """
                INSERT INTO forensic_evidence (
                    evidence_id, investigation_id, layer_type, extraction_status,
                    recovered_payload_hash, evidence_metadata, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ev["evidence_id"],
                    ev["investigation_id"],
                    ev["layer_type"],
                    ev["extraction_status"],
                    ev.get("recovered_payload_hash") or "",
                    json.dumps(ev["evidence_metadata"], sort_keys=True),
                    ev["created_at"],
                ),
            )
        conn.commit()
    finally:
        conn.close()

    sb = _get_sb(db_path)
    if sb is not None:
        try:
            try:
                sb.table("forensic_investigations").insert(investigation_record).execute()
            except Exception:
                legacy_rec = {
                    k: v
                    for k, v in investigation_record.items()
                    if k not in ("matched_question_id", "matched_question_fingerprint_id")
                }
                sb.table("forensic_investigations").insert(legacy_rec).execute()
            if evidence_records:
                sb.table("forensic_evidence").insert(evidence_records).execute()
        except Exception as e:
            _logger.warning("Supabase save_forensic_investigation warning: %s", e)


def get_forensic_investigation(
    investigation_id: str,
    db_path: str = DEFAULT_DB_PATH,
) -> Optional[Dict[str, Any]]:
    clean_id = validate_investigation_id(investigation_id)
    ensure_fingerprint_sqlite_tables(db_path)
    conn = _db_connect_sqlite(db_path)
    conn.row_factory = sqlite3.Row
    try:
        r = conn.execute(
            "SELECT * FROM forensic_investigations WHERE investigation_id = ? LIMIT 1",
            (clean_id,),
        ).fetchone()
        if not r:
            return None
        inv = dict(r)
        if isinstance(inv.get("report_payload"), str):
            try:
                inv["report_payload"] = json.loads(inv["report_payload"])
            except Exception:
                pass
        ev_rows = conn.execute(
            "SELECT * FROM forensic_evidence WHERE investigation_id = ? ORDER BY created_at ASC",
            (clean_id,),
        ).fetchall()
        ev_list = []
        for er in ev_rows:
            ed = dict(er)
            if isinstance(ed.get("evidence_metadata"), str):
                try:
                    ed["evidence_metadata"] = json.loads(ed["evidence_metadata"])
                except Exception:
                    pass
            ev_list.append(ed)
        inv["evidence"] = ev_list
        return inv
    finally:
        conn.close()


def list_forensic_investigations(
    limit: int = 50,
    verification_status: Optional[str] = None,
    batch_id: Optional[str] = None,
    fingerprint_id: Optional[str] = None,
    exam_title: Optional[str] = None,
    subject: Optional[str] = None,
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    db_path: str = DEFAULT_DB_PATH,
) -> List[Dict[str, Any]]:
    ensure_fingerprint_sqlite_tables(db_path)
    conn = _db_connect_sqlite(db_path)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(
            "SELECT * FROM forensic_investigations ORDER BY created_at DESC LIMIT ?",
            (max(1, min(limit, 500)),),
        ).fetchall()
        results: List[Dict[str, Any]] = []
        for r in rows:
            inv = dict(r)
            rp = inv.get("report_payload")
            if isinstance(rp, str):
                try:
                    rp = json.loads(rp)
                    inv["report_payload"] = rp
                except Exception:
                    rp = {}
            rp = rp or {}

            if verification_status and inv.get("verification_status") != verification_status:
                continue
            if batch_id and (inv.get("matched_batch_id") or "") != batch_id.strip():
                continue
            if fingerprint_id and (inv.get("matched_fingerprint_id") or "") != fingerprint_id.strip():
                continue
            if date_from and str(inv.get("created_at") or "") < date_from:
                continue
            if date_to and str(inv.get("created_at") or "")[:10] > date_to[:10]:
                continue

            batch_details = rp.get("original_batch") or {}
            if exam_title:
                et = str(batch_details.get("exam_title") or "").lower()
                if exam_title.strip().lower() not in et:
                    continue
            if subject:
                topics = list(batch_details.get("topics") or [])
                if batch_details.get("subject"):
                    topics.append(batch_details.get("subject"))
                subj_str = " ".join(str(t) for t in topics).lower()
                if subject.strip().lower() not in subj_str:
                    continue

            results.append(inv)
        return results
    finally:
        conn.close()


def _cleanup_investigation_storage(
    investigation_id: str,
    storage_root: Optional[str] = None,
) -> None:
    """Removes local/Supabase stored upload artifact when an investigator explicitly deletes a history item."""
    clean_id = validate_investigation_id(investigation_id)
    local_dir = _resolve_safe_storage_dir(clean_id, storage_root=storage_root)
    if os.path.islink(local_dir):
        raise ValueError("Refusing to remove symlinked forensic storage directory.")
    if os.path.isdir(local_dir):
        shutil.rmtree(local_dir)
    sb = _get_sb()
    if sb is not None:
        try:
            bucket = sb.storage.from_("forensic-uploads")
            items = bucket.list(clean_id) or []
            paths = [f"{clean_id}/{it['name']}" for it in items if isinstance(it, dict) and it.get("name")]
            if paths:
                bucket.remove(paths)
        except Exception:
            pass


def delete_forensic_investigation(
    investigation_id: str,
    db_path: str = DEFAULT_DB_PATH,
    storage_root: Optional[str] = None,
) -> bool:
    """Deletes a single forensic investigation record, its evidence rows, and stored upload artifact."""
    clean_id = validate_investigation_id(investigation_id)
    ensure_fingerprint_sqlite_tables(db_path)
    conn = _db_connect_sqlite(db_path)
    try:
        conn.execute("DELETE FROM forensic_evidence WHERE investigation_id = ?", (clean_id,))
        cur = conn.execute("DELETE FROM forensic_investigations WHERE investigation_id = ?", (clean_id,))
        conn.commit()
        deleted = cur.rowcount > 0
    finally:
        conn.close()

    sb = _get_sb(db_path)
    if sb is not None:
        try:
            sb.table("forensic_evidence").delete().eq("investigation_id", clean_id).execute()
            sb.table("forensic_investigations").delete().eq("investigation_id", clean_id).execute()
        except Exception:
            pass

    _cleanup_investigation_storage(clean_id, storage_root=storage_root)
    return deleted


def clear_forensic_investigations(
    verification_status: Optional[str] = None,
    db_path: str = DEFAULT_DB_PATH,
) -> int:
    """Deletes forensic investigation history rows (all or matching verification_status)."""
    clean_status = (verification_status or "").strip() or None
    ensure_fingerprint_sqlite_tables(db_path)
    conn = _db_connect_sqlite(db_path)
    try:
        if clean_status:
            ids = [
                r[0]
                for r in conn.execute(
                    "SELECT investigation_id FROM forensic_investigations WHERE verification_status = ?",
                    (clean_status,),
                ).fetchall()
            ]
        else:
            ids = [
                r[0]
                for r in conn.execute("SELECT investigation_id FROM forensic_investigations").fetchall()
            ]
        for inv_id in ids:
            conn.execute("DELETE FROM forensic_evidence WHERE investigation_id = ?", (inv_id,))
        if clean_status:
            conn.execute("DELETE FROM forensic_investigations WHERE verification_status = ?", (clean_status,))
        else:
            conn.execute("DELETE FROM forensic_investigations")
        conn.commit()
    finally:
        conn.close()

    sb = _get_sb(db_path)
    if sb is not None:
        try:
            for inv_id in ids:
                sb.table("forensic_evidence").delete().eq("investigation_id", inv_id).execute()
                sb.table("forensic_investigations").delete().eq("investigation_id", inv_id).execute()
        except Exception:
            pass

    for inv_id in ids:
        _cleanup_investigation_storage(inv_id)
    return len(ids)


def _serialize_qfp_row(row: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(row)
    cp = out.get("canonical_payload")
    if isinstance(cp, str):
        try:
            out["canonical_payload"] = json.loads(cp)
        except Exception:
            pass
    return out


def list_question_fingerprints_for_batch(
    batch_id: str,
    db_path: str = DEFAULT_DB_PATH,
) -> List[Dict[str, Any]]:
    """Returns question-level fingerprint records for a batch ordered by question_sequence."""
    ensure_fingerprint_sqlite_tables(db_path)
    seen: set = set()
    out: List[Dict[str, Any]] = []
    conn = _db_connect_sqlite(db_path)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(
            "SELECT * FROM question_fingerprints WHERE batch_id = ? ORDER BY question_sequence ASC",
            (batch_id,),
        ).fetchall()
        for r in rows:
            item = _serialize_qfp_row(dict(r))
            qfp = item.get("question_fingerprint_id")
            if qfp and qfp not in seen:
                seen.add(qfp)
                out.append(item)
    finally:
        conn.close()

    if out:
        return out

    sb = _get_sb(db_path)
    if sb is not None:
        try:
            res = (
                sb.table("question_fingerprints")
                .select("*")
                .eq("batch_id", batch_id)
                .order("question_sequence")
                .execute()
            )
            for r in (res.data or []):
                item = _serialize_qfp_row(dict(r))
                qfp = item.get("question_fingerprint_id")
                if qfp and qfp not in seen:
                    seen.add(qfp)
                    out.append(item)
        except Exception:
            pass
    return out


def get_or_create_question_fingerprints_for_batch(
    batch_id: str,
    document_fingerprint_id: str,
    job_id: str,
    exam_id: str,
    printer_id: str,
    question_specs: List[Dict[str, Any]],
    secret: Optional[bytes] = None,
    db_path: str = DEFAULT_DB_PATH,
) -> List[Dict[str, Any]]:
    """
    Atomically reuses existing question-level fingerprints when retrying a batch, or creates
    one unique canonical payload + HMAC record per identifiable question/subquestion under
    SQLite BEGIN IMMEDIATE + UNIQUE(batch_id, question_sequence) (F-07).
    """
    with _REGISTRY_THREAD_LOCK:
        now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        created_rows: List[Dict[str, Any]] = []
        sb_rows: List[Dict[str, Any]] = []

        ensure_fingerprint_sqlite_tables(db_path)
        conn = _db_connect_sqlite(db_path, isolation_level=None)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("BEGIN IMMEDIATE")
            cur_rows = conn.execute(
                "SELECT * FROM question_fingerprints WHERE batch_id = ? ORDER BY question_sequence ASC",
                (batch_id,),
            ).fetchall()
            if cur_rows and len(cur_rows) == len(question_specs):
                existing = [_serialize_qfp_row(dict(r)) for r in cur_rows]
                conn.execute("COMMIT")
                for item in existing:
                    item["hmac"] = compute_question_payload_hmac(item["canonical_payload"], secret=secret)
                return existing

            for seq_idx, spec in enumerate(question_specs, start=1):
                qid = str(spec.get("question_id") or spec.get("qid") or f"Q-{seq_idx}").strip()
                qlabel = str(spec.get("question_label") or f"Q{seq_idx}").strip()
                payload = create_question_fingerprint_payload(
                    exam_id=exam_id,
                    job_id=job_id,
                    batch_id=batch_id,
                    document_fingerprint_id=document_fingerprint_id,
                    question_id=qid,
                    question_label=qlabel,
                    printer_id=printer_id or "",
                    timestamp=now_iso,
                    version=QUESTION_FP_VERSION,
                )
                fp_hash = compute_question_fingerprint_hash(payload)
                q_hmac = compute_question_payload_hmac(payload, secret=secret)
                row = {
                    "question_fingerprint_id": payload["question_fingerprint_id"],
                    "document_fingerprint_id": str(document_fingerprint_id),
                    "batch_id": str(batch_id),
                    "job_id": str(job_id),
                    "exam_id": str(exam_id or ""),
                    "question_id": qid,
                    "question_label": qlabel,
                    "question_sequence": int(seq_idx),
                    "printer_id": str(printer_id or ""),
                    "fingerprint_version": QUESTION_FP_VERSION,
                    "fingerprint_hash": fp_hash,
                    "canonical_payload": payload,
                    "created_at": now_iso,
                    "status": "active",
                }
                conn.execute(
                    """
                    INSERT OR IGNORE INTO question_fingerprints (
                        question_fingerprint_id, document_fingerprint_id, batch_id, job_id,
                        exam_id, question_id, question_label, question_sequence, printer_id,
                        fingerprint_version, fingerprint_hash, canonical_payload, created_at, status
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        row["question_fingerprint_id"],
                        row["document_fingerprint_id"],
                        row["batch_id"],
                        row["job_id"],
                        row["exam_id"],
                        row["question_id"],
                        row["question_label"],
                        row["question_sequence"],
                        row["printer_id"],
                        row["fingerprint_version"],
                        row["fingerprint_hash"],
                        json.dumps(payload, sort_keys=True),
                        row["created_at"],
                        row["status"],
                    ),
                )
                sb_rows.append(dict(row))
                row["hmac"] = q_hmac
                created_rows.append(row)
            conn.execute("COMMIT")
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            raise
        finally:
            conn.close()

        sb = _get_sb(db_path)
        if sb is not None and sb_rows:
            try:
                sb.table("question_fingerprints").upsert(
                    sb_rows, on_conflict="question_fingerprint_id"
                ).execute()
            except Exception as e:
                _logger.error("Supabase question_fingerprints upsert failed: %s", e)
                if os.environ.get("STRICT_CLOUD_REGISTRY", "").strip() == "1":
                    raise

        return created_rows


def list_active_question_fingerprints(
    db_path: str = DEFAULT_DB_PATH,
    include_inactive: bool = False,
    limit: int = 500,
) -> List[Dict[str, Any]]:
    """Lists registered question-level fingerprints newest-first (SQLite + Supabase)."""
    ensure_fingerprint_sqlite_tables(db_path)
    seen: set = set()
    results: List[Dict[str, Any]] = []
    conn = _db_connect_sqlite(db_path)
    conn.row_factory = sqlite3.Row
    try:
        sql = "SELECT * FROM question_fingerprints"
        if not include_inactive:
            sql += " WHERE status = 'active'"
        sql += " ORDER BY created_at DESC, question_sequence ASC LIMIT ?"
        for r in conn.execute(sql, (max(1, min(limit, 2000)),)).fetchall():
            item = _serialize_qfp_row(dict(r))
            qfp = item.get("question_fingerprint_id")
            if qfp and qfp not in seen:
                seen.add(qfp)
                results.append(item)
    finally:
        conn.close()

    sb = _get_sb(db_path)
    if sb is not None and len(results) < limit:
        try:
            q = sb.table("question_fingerprints").select("*")
            if not include_inactive:
                q = q.eq("status", "active")
            res = q.order("created_at", desc=True).limit(limit).execute()
            for r in (res.data or []):
                item = _serialize_qfp_row(dict(r))
                qfp = item.get("question_fingerprint_id")
                if qfp and qfp not in seen:
                    seen.add(qfp)
                    results.append(item)
        except Exception:
            pass
    return results


def get_question_fingerprint_by_id(
    question_fingerprint_id: str,
    db_path: str = DEFAULT_DB_PATH,
) -> Optional[Dict[str, Any]]:
    ensure_fingerprint_sqlite_tables(db_path)
    conn = _db_connect_sqlite(db_path)
    conn.row_factory = sqlite3.Row
    try:
        r = conn.execute(
            "SELECT * FROM question_fingerprints WHERE question_fingerprint_id = ? LIMIT 1",
            (question_fingerprint_id,),
        ).fetchone()
        if r:
            return _serialize_qfp_row(dict(r))
    finally:
        conn.close()

    sb = _get_sb(db_path)
    if sb is not None:
        try:
            res = (
                sb.table("question_fingerprints")
                .select("*")
                .eq("question_fingerprint_id", question_fingerprint_id)
                .limit(1)
                .execute()
            )
            if res.data:
                return _serialize_qfp_row(dict(res.data[0]))
        except Exception:
            pass
    return None


def get_question_fingerprint_by_prefix(
    prefix_hex: str,
    db_path: str = DEFAULT_DB_PATH,
) -> Optional[Dict[str, Any]]:
    """Finds a registered question fingerprint matching an >=56-bit (14+ hex) prefix without row caps (F-10/F-11)."""
    clean = str(prefix_hex or "").replace("-", "").strip().lower()
    if len(clean) < 14 or not all(c in "0123456789abcdef" for c in clean):
        return None
    ensure_fingerprint_sqlite_tables(db_path)
    conn = _db_connect_sqlite(db_path)
    conn.row_factory = sqlite3.Row
    try:
        r = conn.execute(
            "SELECT * FROM question_fingerprints WHERE lower(replace(question_fingerprint_id, '-', '')) LIKE ? LIMIT 1",
            (f"{clean}%",),
        ).fetchone()
        if r:
            return _serialize_qfp_row(dict(r))
    finally:
        conn.close()

    sb = _get_sb(db_path)
    if sb is not None:
        page_size = 1000
        offset = 0
        while True:
            res = (
                sb.table("question_fingerprints")
                .select("*")
                .order("created_at", desc=True)
                .range(offset, offset + page_size - 1)
                .execute()
            )
            rows = res.data or []
            for raw in rows:
                item = _serialize_qfp_row(dict(raw))
                qfp_hex = str(item.get("question_fingerprint_id") or "").replace("-", "").strip().lower()
                if qfp_hex.startswith(clean):
                    return item
            if len(rows) < page_size:
                break
            offset += page_size
    return None


def set_question_fingerprint_status(
    question_fingerprint_id: str,
    status: str,
    db_path: str = DEFAULT_DB_PATH,
) -> None:
    """Updates status ('active' | 'revoked' | 'invalid') of a question-level fingerprint."""
    clean_status = str(status).strip().lower()
    if clean_status not in ("active", "revoked", "invalid"):
        raise ValueError("status must be 'active', 'revoked', or 'invalid'.")
    ensure_fingerprint_sqlite_tables(db_path)
    conn = _db_connect_sqlite(db_path)
    try:
        conn.execute(
            "UPDATE question_fingerprints SET status = ? WHERE question_fingerprint_id = ?",
            (clean_status, question_fingerprint_id),
        )
        conn.commit()
    finally:
        conn.close()

    sb = _get_sb(db_path)
    if sb is not None:
        try:
            sb.table("question_fingerprints").update({"status": clean_status}).eq(
                "question_fingerprint_id", question_fingerprint_id
            ).execute()
        except Exception:
            pass


def get_question_attribution_details(
    question_fingerprint_id: str,
    db_path: str = DEFAULT_DB_PATH,
) -> Optional[Dict[str, Any]]:
    """Retrieves full joined question_fingerprint + document_fingerprint + print_batch + job record."""
    qfp = get_question_fingerprint_by_id(question_fingerprint_id, db_path=db_path)
    if not qfp:
        return None
    bundle = get_batch_with_job_details(batch_id=qfp["batch_id"], db_path=db_path) or {}
    return {
        "question_fingerprint": qfp,
        "fingerprint": bundle.get("fingerprint"),
        "batch": bundle.get("batch"),
        "job": bundle.get("job"),
        "attempts": bundle.get("attempts") or [],
    }
