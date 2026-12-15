"""Cloud vault quota inventory, RAM ciphertext selection helpers, test preview helpers, and audit readers."""

import asyncio
import base64
import datetime
import gc
import hashlib
import hmac
import io
import json
import logging
import math
import os
import random
import re
import secrets
import shutil
import sqlite3
import tempfile
import threading
import time
import uuid
from contextlib import asynccontextmanager
from typing import Any, Dict, List, Optional, Tuple

import jwt
from fastapi import APIRouter, BackgroundTasks, Body, Depends, File, Form, Header, HTTPException, Request, Response, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse

import audit_log as _audit_log_mod
import ingestion as ing
import job_spec as _job_spec_mod
import pattern_schema as _pattern_schema
import security_config as _sec_cfg
from backend.app.core import runtime as rt
from backend.app.core.database import check_database_readiness, connect_sqlite, database_exists_or_postgres
from backend.app.workers.job_queue import get_background_task_status

logger = rt.logger
VAULT_DB_PATH = rt.VAULT_DB_PATH
MAX_OPERATOR_VIOLATIONS_ALLOWED = 3
SESSION_COOKIE_NAME = "ss_session"
CSRF_COOKIE_NAME = "ss_csrf_token"
DIFFICULTY_TIERS = ("easy", "medium", "hard")
_ARGON2_MEMORY_COST = 65536
_ARGON2_TIME_COST = 3
_ARGON2_PARALLELISM = 1
_ARGON2_HASH_LEN = 32
_LOGIN_RATE_LIMIT_MAX_ATTEMPTS = 5
_LOGIN_RATE_LIMIT_MAX_BACKOFF_SECS = 300
_MAX_FORENSIC_UPLOAD_BYTES = 25 * 1024 * 1024
_INVESTIGATION_ID_RE = re.compile(r"^INV-[A-F0-9]{12}$")
_SAFE_JOB_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,120}$")

from backend.app.core.auth import _canonical_role, _enforce_role_guard, _parse_iso_dt, require_coe
from backend.app.core.schema import _ensure_rbac_sqlite_tables
from backend.app.repositories.users_db import _fetch_all_supabase_questions
from backend.app.repositories.academic_db import _db_get_print_job, _db_list_catalog_subjects

def _decode_b64_safe(val: Any) -> bytes:
    """Decodes a base64 string into raw bytes, falling back to UTF-8 encoding if needed."""
    if isinstance(val, (bytes, bytearray)):
        return bytes(val)
    s = str(val or "")
    try:
        return base64.b64decode(s)
    except Exception:
        return s.encode("utf-8")


def normalize_difficulty_tier(raw_diff: Any) -> str:
    """
    Maps raw classifier/vault difficulty strings onto canonical lowercase
    'easy', 'medium', 'hard' tiers (mapping 'moderate' -> 'medium').
    """
    val = str(raw_diff or "").strip().lower()
    if val in ("easy", "ez", "low"):
        return "easy"
    if val in ("hard", "difficult", "high"):
        return "hard"
    if val in ("medium", "moderate", "med", "mod", "intermediate", ""):
        return "medium"
    return "medium"


def percentages_to_quota(
    total_questions: int,
    easy_pct: float,
    moderate_pct: float,
    hard_pct: float
) -> Dict[str, int]:
    """
    Converts difficulty percentages into integer question counts summing to total_questions
    using largest-remainder (Hamilton) rounding with canonical keys ('easy', 'medium', 'hard').
    """
    if isinstance(total_questions, bool) or not isinstance(total_questions, int) or total_questions <= 0:
        raise ValueError("total_questions must be a positive integer.")

    pcts = {"easy": float(easy_pct), "medium": float(moderate_pct), "hard": float(hard_pct)}
    for tier, pct in pcts.items():
        if pct < 0 or pct > 100:
            raise ValueError(f"{tier} percentage must be between 0 and 100 (got {pct}).")

    pct_sum = sum(pcts.values())
    if abs(pct_sum - 100.0) > 1e-6:
        raise ValueError(f"Difficulty percentages must sum to 100 (got {pct_sum:.2f}).")

    exact = {tier: (total_questions * pcts[tier]) / 100.0 for tier in DIFFICULTY_TIERS}
    quota = {tier: int(math.floor(exact[tier])) for tier in DIFFICULTY_TIERS}
    remainder = total_questions - sum(quota.values())

    if remainder > 0:
        # Sort by fractional part descending; break ties deterministically medium -> easy -> hard
        tie_priority = {"medium": 0, "easy": 1, "hard": 2}
        ranked = sorted(
            DIFFICULTY_TIERS,
            key=lambda t: (-(exact[t] - quota[t]), tie_priority[t])
        )
        for tier in ranked[:remainder]:
            quota[tier] += 1

    return quota


def resolve_difficulty_quota(
    total_questions: Optional[int] = None,
    difficulty_quota: Optional[Dict[str, Any]] = None,
    easy_pct: Optional[float] = None,
    moderate_pct: Optional[float] = None,
    hard_pct: Optional[float] = None,
    sections: Optional[List[Dict[str, Any]]] = None
) -> Tuple[Dict[str, int], int]:
    """
    Resolves a canonical {"easy": int, "medium": int, "hard": int} quota and total_questions
    from percentages, an explicit quota dict, or section definitions.
    """
    has_pct = any(p is not None for p in (easy_pct, moderate_pct, hard_pct))
    if has_pct:
        if any(p is None for p in (easy_pct, moderate_pct, hard_pct)):
            raise ValueError("All three percentages (easy_pct, moderate_pct/medium_pct, hard_pct) must be provided together.")
        if total_questions is None:
            if sections:
                total_questions = sum(
                    max(0, int(s.get("count", int(s.get("easy", 0)) + int(s.get("medium", s.get("moderate", 0))) + int(s.get("hard", 0)))))
                    for s in sections
                )
        if total_questions is None or int(total_questions) <= 0:
            raise ValueError("total_questions must be a positive integer when specifying difficulty percentages.")
        quota = percentages_to_quota(int(total_questions), float(easy_pct), float(moderate_pct), float(hard_pct))
        return quota, int(total_questions)

    if difficulty_quota is not None:
        if not isinstance(difficulty_quota, dict):
            raise ValueError("difficulty_quota must be a dictionary.")
        lowered_q = {str(k).strip().lower(): v for k, v in difficulty_quota.items()}
        parsed = {}
        for tier, aliases in (
            ("easy", ("easy", "ez", "low")),
            ("medium", ("medium", "moderate", "med", "mod", "intermediate")),
            ("hard", ("hard", "difficult", "high")),
        ):
            val = None
            for k in aliases:
                if k in lowered_q and lowered_q[k] is not None:
                    val = lowered_q[k]
                    break
            if val is None:
                val = 0
            if isinstance(val, bool) or not isinstance(val, int) or val < 0:
                raise ValueError(f"Quota for '{tier}' must be a non-negative integer (got {val!r}).")
            parsed[tier] = val

        quota_sum = sum(parsed.values())
        if total_questions is not None:
            if isinstance(total_questions, bool) or not isinstance(total_questions, int) or total_questions <= 0:
                raise ValueError("total_questions must be a positive integer.")
            if quota_sum != total_questions:
                raise ValueError(
                    f"difficulty_quota counts ({parsed}) sum to {quota_sum}, expected {total_questions}."
                )
        elif quota_sum <= 0:
            raise ValueError("difficulty_quota must request at least 1 question.")
        return parsed, quota_sum

    # Derive from sections when no explicit quota or percentage is passed
    derived = {"easy": 0, "medium": 0, "hard": 0}
    for s in (sections or []):
        if any(k in s for k in ("easy", "medium", "moderate", "hard")):
            derived["easy"] += max(0, int(s.get("easy", 0)))
            derived["medium"] += max(0, int(s.get("medium", s.get("moderate", 0))))
            derived["hard"] += max(0, int(s.get("hard", 0)))
        else:
            cnt = max(0, int(s.get("count", 0)))
            tier = normalize_difficulty_tier(s.get("difficulty"))
            derived[tier] += cnt
    return derived, sum(derived.values())


def get_vault_topic_difficulty_inventory() -> Tuple[Dict[str, Dict[str, int]], str]:
    """
    Returns (inventory_by_topic, source) where each topic maps to
    {"easy": int, "medium": int, "hard": int, "total": int}.
    Queries Supabase cloud vault when configured and populated; otherwise uses local vault.db.
    """
    inventory: Dict[str, Dict[str, int]] = {}

    def _bump(topic_val: Any, diff_val: Any):
        t = str(topic_val or "General").strip() or "General"
        tier = normalize_difficulty_tier(diff_val)
        if t not in inventory:
            inventory[t] = {"easy": 0, "medium": 0, "hard": 0, "total": 0}
        inventory[t][tier] += 1
        inventory[t]["total"] += 1

    sb = rt.create_supabase_client()
    if sb is not None:
        try:
            sb_rows = _fetch_all_supabase_questions(sb, "qid, topic, difficulty")
            if sb_rows:
                for r in sb_rows:
                    _bump(r.get("topic"), r.get("difficulty"))
                return inventory, "supabase"
        except Exception as e:
            logger.warning("Supabase inventory query failed: %s", e)

    if database_exists_or_postgres(rt.VAULT_DB_PATH):
        try:
            conn = connect_sqlite(rt.VAULT_DB_PATH)
            cur = conn.cursor()
            cur.execute("SELECT topic, subject, difficulty FROM encrypted_questions")
            for top, subj, diff in cur.fetchall():
                label = (top or "").strip() or (subj or "").strip() or "General"
                _bump(label, diff)
            conn.close()
            if inventory:
                return inventory, "sqlite"
        except Exception as e:
            logger.warning("SQLite vault inventory query failed: %s", e)

    return inventory, "empty"


def aggregate_inventory_for_topics(
    inventory: Dict[str, Dict[str, int]],
    selected_topics: Optional[List[str]]
) -> Dict[str, int]:
    """Aggregates available easy/medium/hard counts across the requested topics."""
    totals = {"easy": 0, "medium": 0, "hard": 0}
    norm_selected = [" ".join(str(t).strip().lower().split()) for t in (selected_topics or []) if str(t).strip()]
    match_all = (not norm_selected) or ("general" in norm_selected) or ("all" in norm_selected)

    for topic_name, counts in inventory.items():
        t_norm = " ".join(topic_name.strip().lower().split())
        if match_all or any(s == t_norm or s in t_norm or t_norm in s for s in norm_selected):
            for tier in DIFFICULTY_TIERS:
                totals[tier] += counts.get(tier, 0)
    return totals


def validate_vault_stock_for_quota(
    quota: Dict[str, int],
    selected_topics: Optional[List[str]]
) -> Dict[str, int]:
    """
    Verifies the vault contains at least quota[tier] questions per difficulty tier
    for selected_topics. Raises HTTPException(400) with a tier breakdown if insufficient.
    """
    inventory, _ = get_vault_topic_difficulty_inventory()
    available = aggregate_inventory_for_topics(inventory, selected_topics)
    shortfalls = {
        tier: quota[tier] - available[tier]
        for tier in DIFFICULTY_TIERS
        if quota.get(tier, 0) > available.get(tier, 0)
    }
    if shortfalls:
        topic_label = ", ".join(selected_topics) if selected_topics else "All Topics"
        parts = [
            f"{tier}: requested {quota[tier]}, available {available[tier]} (short {shortfalls[tier]})"
            for tier in DIFFICULTY_TIERS
            if tier in shortfalls
        ]
        raise HTTPException(
            status_code=400,
            detail=(
                f"Insufficient vault stock for [{topic_label}]: " + "; ".join(parts) +
                f". Requested={quota}, Available={available}, Shortfall={shortfalls}"
            )
        )
    return available


def get_physical_entropy() -> str:
    """
    Simulates physical entropy (camera/microphone thermal noise, CPU clock micro-jitter, os.urandom)
    and computes SHA-256 hash as non-deterministic random seed.
    """
    high_res_time = str(time.perf_counter_ns()).encode('utf-8')
    sys_rand = os.urandom(64)
    pid_bytes = str(os.getpid()).encode('utf-8')
    
    # Combined physical noise vector
    raw_noise = high_res_time + sys_rand + pid_bytes
    entropy_hash = hashlib.sha256(raw_noise).hexdigest()
    return entropy_hash


def _decrypt_vault_row_for_operator(
    row: Dict[str, Any],
    operator_username: str,
    sk_buf: bytearray,
    station_id: Optional[str] = None,
) -> str:
    """Decrypt D1(B) multi-recipient envelope or single-recipient ciphertext row."""
    from encryption_engine import crypto_core as _cc

    envelopes = row.get("envelopes")
    if isinstance(envelopes, dict) and envelopes:
        env_by_lower = {str(k).strip().lower(): str(k) for k in envelopes.keys()}
        candidates = []
        if station_id:
            candidates.append(str(station_id).strip().lower())
        if operator_username:
            candidates.append(str(operator_username).strip().lower())
        for sid in candidates:
            orig_key = env_by_lower.get(sid)
            if orig_key is not None:
                return _cc.decrypt_question_for_station(row, orig_key, sk_buf)
        raise HTTPException(
            status_code=403,
            detail=f"Station/operator is not authorized for QID {row.get('qid')} envelope.",
        )
    return _cc.decrypt_question(row, sk_buf)


def _fetch_vault_ciphertext_rows_in_ram() -> List[Dict[str, Any]]:
    """
    Loads encrypted ciphertext question rows into memory from Supabase (primary)
    or local rt.VAULT_DB_PATH SQLite fallback when offline.
    """
    sb = rt.create_supabase_client()
    if sb is not None:
        try:
            try:
                rows = _fetch_all_supabase_questions(sb, columns="qid, topic, difficulty, kem_ct, nonce, aes_ct, algo, aad_version, envelopes, question_type")
            except Exception:
                rows = _fetch_all_supabase_questions(sb, columns="qid, topic, difficulty, kem_ct, nonce, aes_ct")
            if rows:
                return rows
        except Exception as e:
            logger.warning("Supabase vault fetch error: %s", e)

    if database_exists_or_postgres(rt.VAULT_DB_PATH):
        conn = connect_sqlite(rt.VAULT_DB_PATH)
        conn.row_factory = sqlite3.Row
        try:
            q_cols = {r[1] for r in conn.execute("PRAGMA table_info(questions)").fetchall()}
            select_cols = ["qid", "topic", "difficulty", "kem_ct", "nonce", "aes_ct"]
            for opt_col in ("algo", "aad_version", "envelopes_json", "question_type"):
                if opt_col in q_cols:
                    select_cols.append(opt_col)
            cur = conn.execute(f"SELECT {', '.join(select_cols)} FROM questions")
            env_map_by_qid: Dict[str, Dict[str, Any]] = {}
            tbl_names = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            if "question_envelopes" in tbl_names:
                for er in conn.execute("SELECT * FROM question_envelopes").fetchall():
                    qid_k = str(er["qid"])
                    env_map_by_qid.setdefault(qid_k, {})[str(er["station_id"]).lower()] = {
                        "key_id": er["key_id"],
                        "kem_ct": er["kem_ct"],
                        "wrapped_dek_nonce": er["wrapped_dek_nonce"],
                        "wrapped_dek_ct": er["wrapped_dek_ct"],
                    }

            out: List[Dict[str, Any]] = []
            for r in cur.fetchall():
                def _to_b64(val: Any) -> str:
                    if isinstance(val, (bytes, bytearray, memoryview)):
                        return base64.b64encode(bytes(val)).decode("utf-8")
                    return str(val or "")
                item: Dict[str, Any] = {
                    "qid": r["qid"],
                    "topic": r["topic"],
                    "difficulty": r["difficulty"],
                    "kem_ct": _to_b64(r["kem_ct"]),
                    "nonce": _to_b64(r["nonce"]),
                    "aes_ct": _to_b64(r["aes_ct"]),
                }
                if "algo" in select_cols and r["algo"]:
                    item["algo"] = r["algo"]
                if "aad_version" in select_cols and r["aad_version"] is not None:
                    item["aad_version"] = int(r["aad_version"])
                if "question_type" in select_cols and r["question_type"]:
                    item["question_type"] = r["question_type"]
                if "envelopes_json" in select_cols and r["envelopes_json"]:
                    try:
                        item["envelopes"] = json.loads(r["envelopes_json"])
                    except Exception:
                        pass
                if not item.get("envelopes") and str(r["qid"]) in env_map_by_qid:
                    item["envelopes"] = env_map_by_qid[str(r["qid"])]
                out.append(item)
            return out
        except Exception:
            return []
        finally:
            conn.close()
    return []


def _estimate_job_page_metrics(job: Dict[str, Any]) -> Dict[str, Any]:
    """
    Lightweight structural page/sheet estimation from blueprint_json slots, border style,
    and copy count without decrypting any questions. Uses exact preflight PyMuPDF count if available.
    """
    from backend.app.services import entropy_selection as _sel

    jid = str(job.get("job_id") or "").strip()
    bp = job.get("pattern_blueprint") or job.get("blueprint") or {}
    slots = _sel.build_blueprint_slot_specs(bp) if isinstance(bp, dict) else []
    slot_count = len(slots) if slots else max(1, int(job.get("total_questions") or 0))
    if slot_count <= 0:
        quota = job.get("difficulty_quota") or {}
        slot_count = max(1, sum(max(0, int(v or 0)) for v in quota.values()))
    bp_sections = (bp.get("sections") if isinstance(bp, dict) else None) or []
    block_count = max(1, len(bp_sections))
    border_style = str(((bp.get("layout_options") or {}) if isinstance(bp, dict) else {}).get("border_style") or "TABLE_GRID").upper()

    if jid and jid in rt._EXACT_JOB_PAGES_CACHE:
        est_pages = rt._EXACT_JOB_PAGES_CACHE[jid]
    else:
        effective_rows = slot_count + (0.4 * max(0, block_count - 1)) + (0.6 if border_style == "TABLE_GRID" else 0.0)
        est_pages = 1 if effective_rows <= 12.5 else (1 + int(math.ceil((effective_rows - 12.5) / 13.0)))
    copies = max(1, int(job.get("copies") or 1))
    bp_meta = (bp.get("exam_metadata") if isinstance(bp, dict) else None) or {}
    coe_duplex = _pattern_schema.normalize_duplex_mode(bp_meta.get("duplex_mode") or job.get("duplex_mode") or "simplex")
    sheets_per_copy = est_pages if coe_duplex == "simplex" else int(math.ceil(est_pages / 2.0))
    return {
        "estimated_pages_per_copy": est_pages,
        "estimated_total_sheets": sheets_per_copy * copies,
        "coe_duplex_mode": coe_duplex,
    }


async def _read_upload_with_limit(file: UploadFile, max_bytes: int = _MAX_FORENSIC_UPLOAD_BYTES) -> bytes:
    """Streams UploadFile in bounded chunks and rejects oversized payloads before full buffering (F-05)."""
    buf = bytearray()
    chunk_size = 1024 * 1024
    while True:
        chunk = await file.read(chunk_size)
        if not chunk:
            break
        if len(buf) + len(chunk) > max_bytes:
            raise HTTPException(
                status_code=413,
                detail=f"Uploaded file exceeds maximum allowed size ({max_bytes // (1024 * 1024)} MB).",
            )
        buf.extend(chunk)
    if not buf:
        raise HTTPException(status_code=400, detail="Uploaded file is empty.")
    return bytes(buf)


def _is_test_paper_preview_enabled() -> bool:
    """Returns True only in explicit non-production environments when ALLOW_TEST_PAPER_PREVIEW=1 is set (S12, T1)."""
    if _sec_cfg.is_production_mode():
        return False
    return os.environ.get("ALLOW_TEST_PAPER_PREVIEW", "0").strip() == "1"


def _record_preview_staged(job_id: str) -> None:
    try:
        _ensure_rbac_sqlite_tables()
        conn = connect_sqlite(rt.VAULT_DB_PATH)
        try:
            conn.execute(
                "INSERT OR REPLACE INTO consumed_test_previews (job_id, consumed_mtime, server_created, updated_at) VALUES (?, 0.0, 1, ?)",
                (job_id, datetime.datetime.now(datetime.timezone.utc).isoformat()),
            )
            conn.commit()
        finally:
            conn.close()
    except Exception as db_exc:
        logger.warning("Preview staging state write warning (%s): %s", job_id, db_exc)


def _get_persisted_preview_state(job_id: str) -> Tuple[Optional[float], bool]:
    try:
        _ensure_rbac_sqlite_tables()
        conn = connect_sqlite(rt.VAULT_DB_PATH)
        try:
            row = conn.execute(
                "SELECT consumed_mtime, server_created FROM consumed_test_previews WHERE job_id = ?",
                (job_id,),
            ).fetchone()
            if row is not None:
                c_mt = float(row[0]) if row[0] and float(row[0]) > 0.0 else None
                return c_mt, bool(row[1])
        finally:
            conn.close()
    except Exception as db_exc:
        logger.warning("Preview staging state read warning (%s): %s", job_id, db_exc)
    return None, False


def _mark_preview_consumed(job_id: str, mtime: float) -> None:
    try:
        _ensure_rbac_sqlite_tables()
        conn = connect_sqlite(rt.VAULT_DB_PATH)
        try:
            conn.execute(
                "INSERT OR REPLACE INTO consumed_test_previews (job_id, consumed_mtime, server_created, updated_at) VALUES (?, ?, 0, ?)",
                (job_id, float(mtime), datetime.datetime.now(datetime.timezone.utc).isoformat()),
            )
            conn.commit()
        finally:
            conn.close()
    except Exception as db_exc:
        logger.warning("Preview consumed state write warning (%s): %s", job_id, db_exc)


def _get_out_dir() -> str:
    return os.path.realpath(os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))), "out"))


def _resolve_safe_out_pdf_path(job_id: str) -> str:
    clean_id = (job_id or "").strip()
    if not _SAFE_JOB_ID_RE.fullmatch(clean_id):
        raise HTTPException(status_code=400, detail="Invalid job_id format.")
    out_dir = _get_out_dir()
    pdf_path = os.path.realpath(os.path.join(out_dir, f"{clean_id}.pdf"))
    if not pdf_path.startswith(out_dir + os.sep):
        raise HTTPException(status_code=400, detail="Invalid paper path.")
    return pdf_path


def _serve_test_paper_pdf(
    job_id: str,
    background_tasks: BackgroundTasks,
    one_time: bool = True,
) -> FileResponse:
    """Streams out/<job_id>.pdf once for testing inspection when ALLOW_TEST_PAPER_PREVIEW=1."""
    if not _is_test_paper_preview_enabled():
        raise HTTPException(
            status_code=403,
            detail="Testing paper preview is disabled. Set ALLOW_TEST_PAPER_PREVIEW=1 to enable.",
        )

    import audit_log as _al
    from backend.app.core.middleware import secure_wipe_and_delete as _wipe_fn

    clean_id = (job_id or "").strip()
    pdf_path = _resolve_safe_out_pdf_path(clean_id)

    with rt._TEST_PREVIEW_LOCK:
        if not os.path.isfile(pdf_path):
            raise HTTPException(
                status_code=404,
                detail=f"Compiled PDF for job '{clean_id}' not found in out/. Print the job first.",
            )
        mtime = os.path.getmtime(pdf_path)
        db_consumed_mtime, db_server_created = _get_persisted_preview_state(clean_id)
        prev_consumed_mtime = rt._TEST_PREVIEW_CONSUMED.get(clean_id)
        if db_consumed_mtime is not None:
            prev_consumed_mtime = max(prev_consumed_mtime or 0.0, db_consumed_mtime)
        if one_time and prev_consumed_mtime is not None and mtime <= prev_consumed_mtime:
            raise HTTPException(
                status_code=410,
                detail=f"One-time testing preview already consumed for job '{clean_id}'.",
            )
        if one_time:
            rt._TEST_PREVIEW_CONSUMED[clean_id] = mtime
            should_wipe_file = (clean_id in rt._SERVER_CREATED_PREVIEW_FILES) or db_server_created
            rt._SERVER_CREATED_PREVIEW_FILES.discard(clean_id)
            _mark_preview_consumed(clean_id, mtime)
        else:
            should_wipe_file = False

    try:
        _al.append_audit_event(
            "TEST_PAPER_PREVIEW_VIEWED",
            {"job_id": clean_id, "one_time": bool(one_time)},
        )
    except Exception as audit_exc:
        logger.warning("Audit append failed for TEST_PAPER_PREVIEW_VIEWED (%s): %s", clean_id, audit_exc)

    if should_wipe_file:
        background_tasks.add_task(_wipe_fn, pdf_path)

    return FileResponse(
        pdf_path,
        media_type="application/pdf",
        headers={
            "Content-Disposition": "inline",
            "Cache-Control": "no-store, no-cache, must-revalidate",
            "Pragma": "no-cache",
        },
    )


def _authorize_test_paper_preview(
    job_id: str,
    request: Request,
    authorization: Optional[str] = Header(None, alias="Authorization"),
    x_operator_token: Optional[str] = Header(None, alias="X-Operator-Token"),
) -> None:
    """Allows authenticated COE user or the assigned Print Operator (strictly non-prod & ALLOW_TEST_PAPER_PREVIEW=1). Blocks INSTITUTE_ADMIN (403)."""
    if not _is_test_paper_preview_enabled():
        raise HTTPException(
            status_code=403,
            detail="Testing paper preview is disabled. Set ALLOW_TEST_PAPER_PREVIEW=1 to enable.",
        )
    actor = _enforce_role_guard(
        ("COE", "PRINT_OPERATOR"),
        authorization,
        x_operator_token,
        request=request,
        allow_operator_header=True,
        missing_auth_detail="Authentication required (COE or assigned Print Operator token).",
    )
    if _canonical_role(actor.get("role")) == "COE":
        return
    job = _db_get_print_job((job_id or "").strip())
    if not job or job.get("assigned_operator", "").strip().lower() != actor["username"].strip().lower():
        raise HTTPException(status_code=403, detail="Forbidden: Print job is not assigned to this operator.")


def _blind_vault_counts_summary() -> Dict[str, Any]:
    """Counts encrypted vault rows grouped by subject/branch WITHOUT decrypting any question text."""
    by_subject: Dict[str, Dict[str, int]] = {}
    total_questions = 0
    seen_qids: set = set()

    if database_exists_or_postgres(rt.VAULT_DB_PATH):
        conn = connect_sqlite(rt.VAULT_DB_PATH)
        try:
            tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            if "encrypted_questions" in tables:
                cols = {r[1] for r in conn.execute("PRAGMA table_info(encrypted_questions)").fetchall()}
                dept_expr = "COALESCE(department, '')" if "department" in cols else "''"
                for qid, subj, diff, dept in conn.execute(
                    f"SELECT question_id, subject, difficulty, {dept_expr} FROM encrypted_questions"
                ).fetchall():
                    seen_qids.add(str(qid))
                    s_name = str(subj or "General").strip() or "General"
                    d_norm = normalize_difficulty_tier(diff)
                    bucket = by_subject.setdefault(s_name, {"subject": s_name, "department": str(dept or ""), "total": 0, "easy": 0, "medium": 0, "hard": 0})
                    bucket["total"] += 1
                    bucket[d_norm] = bucket.get(d_norm, 0) + 1
                    total_questions += 1
            if "questions" in tables:
                for qid, topic, diff in conn.execute("SELECT qid, topic, difficulty FROM questions").fetchall():
                    if str(qid) in seen_qids:
                        continue
                    seen_qids.add(str(qid))
                    s_name = str(topic or "General").strip() or "General"
                    d_norm = normalize_difficulty_tier(diff)
                    bucket = by_subject.setdefault(s_name, {"subject": s_name, "department": "", "total": 0, "easy": 0, "medium": 0, "hard": 0})
                    bucket["total"] += 1
                    bucket[d_norm] = bucket.get(d_norm, 0) + 1
                    total_questions += 1
        except Exception as vc_err:
            logger.warning("Watchtower SQLite blind count error: %s", vc_err)
        finally:
            conn.close()

    sb = rt.create_supabase_client()
    if sb is not None:
        try:
            sb_rows = _fetch_all_supabase_questions(sb, columns="qid, topic, difficulty")
            for r in sb_rows:
                qid_s = str(r.get("qid") or "")
                if qid_s in seen_qids:
                    continue
                seen_qids.add(qid_s)
                s_name = str(r.get("topic") or "General").strip() or "General"
                d_norm = normalize_difficulty_tier(r.get("difficulty"))
                bucket = by_subject.setdefault(s_name, {"subject": s_name, "department": "", "total": 0, "easy": 0, "medium": 0, "hard": 0})
                bucket["total"] += 1
                bucket[d_norm] = bucket.get(d_norm, 0) + 1
                total_questions += 1
        except Exception as sb_vc_err:
            logger.warning("Watchtower Supabase blind count error: %s", sb_vc_err)

    return {
        "total_questions": total_questions,
        "subjects": sorted(by_subject.values(), key=lambda x: x["subject"].lower()),
    }


def _read_all_audit_entries_for_admin(limit: int = 500) -> List[Dict[str, Any]]:
    import audit_log as _al

    entries, _backend, _err = _al.fetch_cloud_audit_logs(limit=limit)
    out: List[Dict[str, Any]] = []
    for e in entries:
        details = e.get("details") if isinstance(e.get("details"), dict) else {}
        event_name = str(e.get("event") or e.get("event_type") or "EVENT")
        actor = str(
            e.get("actor")
            or details.get("actor")
            or details.get("operator")
            or details.get("reactivated_by")
            or details.get("author_id")
            or "SYSTEM"
        )
        job_id = str(e.get("job_id") or details.get("job_id") or "")
        role_hint = str(details.get("role") or "")
        if not role_hint:
            if "INSTITUTE" in event_name or "FREEZE" in event_name or "USER_" in event_name or "DEPARTMENT_" in event_name:
                role_hint = "INSTITUTE_ADMIN"
            elif "OPERATOR" in event_name or "PRINT_" in event_name or "PRE_PRINT" in event_name:
                role_hint = "PRINT_OPERATOR"
            elif "VAULT" in event_name:
                role_hint = "TEACHER"
            else:
                role_hint = "COE"
        out.append({
            "id": e.get("id") or e.get("entry_hash"),
            "timestamp": str(e.get("timestamp") or e.get("created_at") or ""),
            "event_type": event_name,
            "actor": actor,
            "role": role_hint,
            "job_id": job_id,
            "details": details,
            "entry_hash": str(e.get("entry_hash") or ""),
            "prev_hash": str(e.get("prev_hash") or ""),
        })
    return list(reversed(out))


def _filter_audit_entries(
    entries: List[Dict[str, Any]],
    role: Optional[str] = None,
    actor: Optional[str] = None,
    event_type: Optional[str] = None,
    job_id: Optional[str] = None,
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    q: Optional[str] = None,
) -> List[Dict[str, Any]]:
    r_f = (role or "").strip().upper()
    a_f = (actor or "").strip().lower()
    e_f = (event_type or "").strip().upper()
    j_f = (job_id or "").strip().lower()
    q_f = (q or "").strip().lower()
    dt_from = _parse_iso_dt(date_from)
    dt_to = _parse_iso_dt(date_to)

    filtered: List[Dict[str, Any]] = []
    for item in entries:
        if r_f and _canonical_role(item.get("role")) != _canonical_role(r_f):
            continue
        if a_f and a_f not in str(item.get("actor") or "").lower():
            continue
        if e_f and e_f not in str(item.get("event_type") or "").upper():
            continue
        if j_f and j_f not in str(item.get("job_id") or "").lower():
            continue
        if dt_from or dt_to:
            ts_dt = _parse_iso_dt(item.get("timestamp"))
            if ts_dt is None:
                continue
            if dt_from and ts_dt < dt_from:
                continue
            if dt_to and ts_dt > dt_to:
                continue
        if q_f:
            blob = json.dumps(item, default=str).lower()
            if q_f not in blob:
                continue
        filtered.append(item)
    return filtered


rt._default_validate_vault_stock_for_quota = validate_vault_stock_for_quota
rt._default_fetch_vault_ciphertext_rows_in_ram = _fetch_vault_ciphertext_rows_in_ram
