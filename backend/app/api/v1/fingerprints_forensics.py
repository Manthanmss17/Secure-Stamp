"""COE forensic tracing, fingerprint registration, embedding & authenticated purge router."""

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
from backend.app.core.database import check_database_readiness, connect_sqlite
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

from backend.app.core.auth import (
    _canonical_role,
    _check_login_rate_limit,
    _clear_auth_cookies,
    _clear_login_failures,
    _enforce_role_guard,
    _ensure_not_operator_token,
    _extract_operator_token,
    _record_consumed_refresh_jti,
    _record_login_failure,
    _set_auth_cookies,
    create_operator_token,
    create_role_token,
    create_station_identity_token,
    decode_role_token,
    hash_operator_password,
    needs_password_rehash,
    require_authenticated_actor,
    require_coe,
    require_coe_or_teacher,
    require_institute_admin,
    require_operator,
    require_operator_auth_only,
    require_station_approver,
    verify_admin_localhost,
    verify_operator_password,
)
from backend.app.core.schema import _ensure_rbac_sqlite_tables
from backend.app.repositories.users_db import (
    _assert_no_conflicting_role,
    _db_approve_station,
    _db_create_operator,
    _db_deactivate_operator,
    _db_enroll_station_pubkey,
    _db_get_institute_user,
    _db_get_station_by_id,
    _db_increment_operator_violation,
    _db_list_institute_users,
    _db_list_operators,
    _db_list_stations,
    _db_reactivate_operator,
    _db_rehash_user_password,
    _db_revoke_station,
    _db_upsert_institute_user,
    _fetch_all_supabase_questions,
    _get_cloud_sync_status,
    _issue_station_challenge,
)
from backend.app.repositories.academic_db import (
    _assert_no_emergency_print_freeze,
    _db_bulk_replace_subject_assignments,
    _db_create_catalog_subject,
    _db_create_subject_assignment,
    _db_delete_catalog_subject,
    _db_delete_custom_preset,
    _db_delete_department,
    _db_delete_subject_assignment,
    _db_get_pattern_by_id,
    _db_get_print_job,
    _db_get_subject_blueprint,
    _db_get_system_control,
    _db_insert_print_job,
    _db_list_all_print_jobs,
    _db_list_catalog_subjects,
    _db_list_departments,
    _db_list_operator_jobs,
    _db_list_presets,
    _db_list_subject_assignments,
    _db_lock_job_for_printing,
    _db_mark_print_job_completed,
    _db_set_system_control,
    _db_update_copies_confirmed,
    _db_update_print_job_assignment,
    _db_upsert_blueprint,
    _db_upsert_department,
    _enforce_teacher_subject_scope,
    resolve_job_blueprint,
    sync_local_state_to_supabase,
)
from backend.app.schemas.requests import *  # noqa: F401,F403
from backend.app.services.vault_selection import (
    _authorize_test_paper_preview,
    _blind_vault_counts_summary,
    _decode_b64_safe,
    _decrypt_vault_row_for_operator,
    _estimate_job_page_metrics,
    _filter_audit_entries,
    _is_test_paper_preview_enabled,
    _read_all_audit_entries_for_admin,
    _read_upload_with_limit,
    _serve_test_paper_pdf,
    aggregate_inventory_for_topics,
    get_physical_entropy,
    get_vault_topic_difficulty_inventory,
    normalize_difficulty_tier,
    percentages_to_quota,
    resolve_difficulty_quota,
)

router = APIRouter()


@router.post("/api/fingerprints/generate")
def api_generate_fingerprint(
    req: FingerprintGenerateRequest,
    _coe: Dict[str, Any] = Depends(require_coe),
):
    """COE-only route: Generates (or reuses on retry) a registered batch fingerprint for a print job."""
    from fingerprinting import fingerprint_registry as _fp_reg
    import audit_log as _al

    clean_job_id = (req.job_id or "").strip()
    if not clean_job_id:
        raise HTTPException(status_code=400, detail="job_id is required.")
    job = _db_get_print_job(clean_job_id)
    if not job:
        raise HTTPException(status_code=404, detail=f"Print job '{clean_job_id}' not found.")

    bundle = _fp_reg.get_or_create_batch_for_print(
        job_id=clean_job_id,
        copies_requested=max(1, int(req.copies_requested or job.get("copies") or 1)),
        printer_id=(req.printer_id or "").strip(),
        operator_id=(req.operator_id or job.get("assigned_operator") or "").strip(),
        retry_batch_id=req.retry_batch_id,
        force_new_batch=req.force_new_batch,
        db_path=rt.VAULT_DB_PATH,
    )
    try:
        _al.append_audit_event(
            "FINGERPRINT_REGISTERED",
            {
                "fingerprint_id": bundle["fingerprint"]["fingerprint_id"],
                "batch_id": bundle["batch"]["batch_id"],
                "job_id": clean_job_id,
                "is_retry": bundle["is_retry"],
                "attempt_number": bundle["attempt"]["attempt_number"],
            },
        )
    except Exception as audit_exc:
        logger.warning("Audit append failed for FINGERPRINT_BATCH_EMBEDDED: %s", audit_exc)

    return {
        "status": "SUCCESS",
        "fingerprint": bundle["fingerprint"],
        "batch": bundle["batch"],
        "attempt": bundle["attempt"],
        "is_retry": bundle["is_retry"],
    }


@router.get("/api/fingerprints")
def api_list_fingerprints(
    limit: int = 100,
    _coe: Dict[str, Any] = Depends(require_coe),
):
    """COE-only route: Lists registered print batches and document fingerprints."""
    from fingerprinting import fingerprint_registry as _fp_reg
    return {
        "status": "SUCCESS",
        "batches": _fp_reg.list_batches_and_fingerprints(limit=limit, db_path=rt.VAULT_DB_PATH),
    }


@router.get("/api/fingerprints/{fingerprint_id}")
def api_get_fingerprint(
    fingerprint_id: str,
    _coe: Dict[str, Any] = Depends(require_coe),
):
    """COE-only route: Retrieves registered fingerprint, batch, and job metadata."""
    from fingerprinting import fingerprint_registry as _fp_reg

    try:
        clean_id = str(uuid.UUID(fingerprint_id.strip()))
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid fingerprint_id UUID format.")

    details = _fp_reg.get_batch_with_job_details(fingerprint_id=clean_id, db_path=rt.VAULT_DB_PATH)
    if not details:
        raise HTTPException(status_code=404, detail=f"Fingerprint '{clean_id}' not found.")
    qfps = _fp_reg.list_question_fingerprints_for_batch(details["batch"]["batch_id"], db_path=rt.VAULT_DB_PATH) if details.get("batch") else []
    return {"status": "SUCCESS", **details, "question_fingerprints": qfps}


@router.post("/api/fingerprints/{fingerprint_id}/embed")
async def api_embed_fingerprint_into_pdf(
    fingerprint_id: str,
    file: UploadFile = File(...),
    _coe: Dict[str, Any] = Depends(require_coe),
):
    """COE-only route: Embeds registered QR + geometric watermark into uploaded PDF and registers final PDF SHA-256."""
    from fingerprinting import fingerprint_generator as _fp_gen
    from fingerprinting import fingerprint_registry as _fp_reg
    from fingerprinting import fingerprint_validator as _fp_val
    from fingerprinting import pdf_embedder as _fp_emb

    try:
        clean_id = str(uuid.UUID(fingerprint_id.strip()))
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid fingerprint_id UUID format.")

    fp_rec = _fp_reg.get_fingerprint_by_id(clean_id, db_path=rt.VAULT_DB_PATH)
    if not fp_rec:
        raise HTTPException(status_code=404, detail=f"Fingerprint '{clean_id}' not found.")
    if str(fp_rec.get("status") or "").lower() != "active":
        raise HTTPException(status_code=409, detail=f"Fingerprint '{clean_id}' is '{fp_rec.get('status')}' and cannot be embedded.")

    raw_bytes = await _read_upload_with_limit(file)
    if not raw_bytes.lstrip().startswith(b"%PDF"):
        raise HTTPException(status_code=400, detail="Uploaded file must be a valid PDF.")

    hmac_hex = _fp_gen.compute_payload_hmac(fp_rec["canonical_payload"])
    final_bytes = _fp_emb.embed_fingerprint_into_pdf_bytes(
        raw_bytes,
        canonical_payload=fp_rec["canonical_payload"],
        hmac_hex=hmac_hex,
    )
    val = _fp_val.validate_embedded_pdf_bytes(
        final_bytes,
        expected_fingerprint_id=clean_id,
        expected_batch_id=fp_rec["batch_id"],
    )
    if not val.get("valid"):
        raise HTTPException(status_code=500, detail=f"Embedded PDF self-validation failed: {val}")

    pdf_sha256 = hashlib.sha256(final_bytes).hexdigest()
    _fp_reg.update_fingerprint_pdf_hash(clean_id, pdf_sha256, db_path=rt.VAULT_DB_PATH)

    return Response(
        content=final_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="fingerprinted_{clean_id[:8]}.pdf"',
            "X-Fingerprint-ID": clean_id,
            "X-Batch-ID": fp_rec["batch_id"],
            "X-PDF-SHA256": pdf_sha256,
        },
    )


@router.post("/api/forensics/trace")
async def api_forensics_trace(
    file: UploadFile = File(...),
    enable_experimental_text: bool = Form(False),
    investigator_id: str = Form("COE-CHIEF"),
    persist: bool = Form(True),
    _coe: Dict[str, Any] = Depends(require_coe),
):
    """COE-only route: Uploads a leaked exam image/PDF and runs bounded worker-thread forensic backtracking."""
    from forensics.attribution_engine import run_forensic_trace
    import audit_log as _al

    raw_bytes = await _read_upload_with_limit(file)
    actor_name = str(_coe.get("username") or investigator_id or "COE-CHIEF").strip()[:80]
    try:
        report = await asyncio.wait_for(
            asyncio.to_thread(
                run_forensic_trace,
                filename=file.filename or "leaked_document.png",
                raw_bytes=raw_bytes,
                investigator_id=actor_name,
                enable_experimental_text=bool(enable_experimental_text),
                db_path=rt.VAULT_DB_PATH,
                persist=bool(persist),
            ),
            timeout=90.0,
        )
    except asyncio.TimeoutError:
        raise HTTPException(status_code=504, detail="Forensic trace timed out processing document.")
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))

    if not persist:
        try:
            from fingerprinting import fingerprint_registry as _fp_reg
            _fp_reg._cleanup_investigation_storage(report["investigation_id"])
        except Exception as cleanup_exc:
            logger.warning("Ephemeral forensic investigation cleanup failed: %s", cleanup_exc)

    try:
        _al.append_audit_event(
            "FORENSIC_TRACE_COMPLETED",
            {
                "investigation_id": report["investigation_id"],
                "verification_status": report["verification_status"],
                "confidence_score": report["confidence_score"],
                "matched_batch_id": (report.get("original_batch") or {}).get("batch_id"),
                "matched_fingerprint_id": (report.get("fingerprint_extraction") or {}).get("fingerprint_id"),
                "matched_question_ids": [
                    q.get("question_id") for q in (report.get("matched_questions") or []) if q.get("question_id")
                ],
                "layers_succeeded": (report.get("evidence_summary") or {}).get("layers_succeeded") or [],
            },
        )
    except Exception as audit_exc:
        logger.warning("Audit append failed for FORENSIC_TRACE_EXECUTED: %s", audit_exc)

    return {"status": "SUCCESS", "report": report}


@router.get("/api/forensics/history")
def api_forensics_history(
    limit: int = 50,
    verification_status: Optional[str] = None,
    batch_id: Optional[str] = None,
    fingerprint_id: Optional[str] = None,
    exam_title: Optional[str] = None,
    subject: Optional[str] = None,
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    _coe: Dict[str, Any] = Depends(require_coe),
):
    """COE-only route: Retrieves filtered forensic investigation history."""
    from fingerprinting import fingerprint_registry as _fp_reg
    items = _fp_reg.list_forensic_investigations(
        limit=limit,
        verification_status=verification_status or None,
        batch_id=batch_id or None,
        fingerprint_id=fingerprint_id or None,
        exam_title=exam_title or None,
        subject=subject or None,
        date_from=date_from or None,
        date_to=date_to or None,
        db_path=rt.VAULT_DB_PATH,
    )
    return {"status": "SUCCESS", "investigations": items, "total": len(items)}


@router.post("/api/forensics/purge-challenge")
def api_create_forensic_purge_challenge(
    req: ForensicPurgeChallengeRequest,
    _coe: Dict[str, Any] = Depends(require_coe),
):
    """COE-only route: verifies COE password re-entry and issues a single-use purge confirmation token."""
    import audit_log as _al

    _ensure_rbac_sqlite_tables()
    coe_user = str(_coe.get("username") or "").strip().lower()
    u_row = _db_get_institute_user(coe_user)
    if not u_row or not verify_operator_password(req.password or "", u_row.get("password_hash", "")):
        raise HTTPException(status_code=403, detail="Invalid COE password. Bulk forensic purge challenge denied.")

    status_filter = str(req.verification_status or "").strip()
    raw_token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    challenge_id = f"FPC-{uuid.uuid4().hex[:12].upper()}"
    now_dt = datetime.datetime.now(datetime.timezone.utc)
    now_ts = now_dt.timestamp()
    expires_ts = now_ts + 300.0

    conn = connect_sqlite(rt.VAULT_DB_PATH)
    try:
        conn.execute(
            """
            INSERT INTO forensic_purge_challenges (
                challenge_id, token_hash, username, verification_status_filter, issued_at, expires_at, consumed
            ) VALUES (?, ?, ?, ?, ?, ?, 0)
            """,
            (challenge_id, token_hash, coe_user, status_filter, now_dt.isoformat(), expires_ts),
        )
        conn.commit()
    finally:
        conn.close()

    _al.append_audit_event(
        "FORENSIC_PURGE_CHALLENGE_ISSUED",
        {
            "actor": coe_user,
            "challenge_id": challenge_id,
            "verification_status_filter": status_filter or "ALL",
        },
    )
    return {
        "status": "SUCCESS",
        "challenge_id": challenge_id,
        "confirmation_token": raw_token,
        "expires_in_seconds": 300,
    }


@router.delete("/api/forensics")
def api_clear_forensic_history(
    verification_status: Optional[str] = None,
    req: Optional[ForensicPurgeConfirmRequest] = Body(None),
    _coe: Dict[str, Any] = Depends(require_coe),
):
    """COE-only route: Deletes stored forensic investigation history after password + single-use confirmation token and pre-delete audit."""
    import audit_log as _al
    from fingerprinting import fingerprint_registry as _fp_reg

    if req is None or not (req.password or "").strip() or not (req.confirmation_token or "").strip():
        raise HTTPException(
            status_code=403,
            detail="Bulk forensic purge requires COE password re-entry and a single-use confirmation token from /api/v1/forensics/purge-challenge.",
        )

    _ensure_rbac_sqlite_tables()
    coe_user = str(_coe.get("username") or "").strip().lower()
    u_row = _db_get_institute_user(coe_user)
    if not u_row or not verify_operator_password(req.password or "", u_row.get("password_hash", "")):
        raise HTTPException(status_code=403, detail="Invalid COE password. Bulk forensic purge denied.")

    status_filter = str(
        verification_status if verification_status is not None else (req.verification_status or "")
    ).strip()
    token_hash = hashlib.sha256(req.confirmation_token.strip().encode("utf-8")).hexdigest()
    now_ts = time.time()

    conn = connect_sqlite(rt.VAULT_DB_PATH)
    try:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(
            """
            SELECT challenge_id, token_hash, username, verification_status_filter, expires_at, consumed
            FROM forensic_purge_challenges
            WHERE token_hash = ?
            """,
            (token_hash,),
        ).fetchone()
        if not row:
            conn.rollback()
            raise HTTPException(status_code=403, detail="Invalid or unknown forensic purge confirmation token.")
        ch_id, stored_hash, stored_user, stored_filter, exp_ts, consumed_flag = row
        if not hmac.compare_digest(str(stored_hash), token_hash):
            conn.rollback()
            raise HTTPException(status_code=403, detail="Invalid forensic purge confirmation token.")
        if str(stored_user).strip().lower() != coe_user:
            conn.rollback()
            raise HTTPException(status_code=403, detail="Confirmation token is bound to a different COE account.")
        if int(consumed_flag or 0) != 0:
            conn.rollback()
            raise HTTPException(status_code=403, detail="Forensic purge confirmation token has already been used.")
        if float(exp_ts or 0.0) < now_ts:
            conn.rollback()
            raise HTTPException(status_code=403, detail="Forensic purge confirmation token has expired.")
        if str(stored_filter or "").strip() != status_filter:
            conn.rollback()
            raise HTTPException(status_code=403, detail="Confirmation token verification_status scope mismatch.")
        cur = conn.execute(
            "UPDATE forensic_purge_challenges SET consumed = 1 WHERE challenge_id = ? AND consumed = 0",
            (ch_id,),
        )
        if cur.rowcount != 1:
            conn.rollback()
            raise HTTPException(status_code=403, detail="Forensic purge confirmation token already consumed.")
        conn.commit()
    except HTTPException:
        raise
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

    # Fail-closed audit write BEFORE deleting any records
    try:
        _al.append_audit_event(
            "FORENSIC_HISTORY_PURGE_AUTHORIZED",
            {
                "actor": coe_user,
                "challenge_id": ch_id,
                "verification_status_filter": status_filter or "ALL",
            },
        )
    except Exception as exc:
        logger.exception("Audit append failed prior to forensic purge; aborting fail-closed: %s", exc)
        raise HTTPException(
            status_code=500,
            detail="Audit log persistence failed; forensic purge aborted fail-closed.",
        )

    deleted_count = _fp_reg.clear_forensic_investigations(
        verification_status=status_filter or None,
        db_path=rt.VAULT_DB_PATH,
    )
    return {"status": "SUCCESS", "deleted": deleted_count, "challenge_id": ch_id}


def _validate_investigation_id_param(investigation_id: str) -> str:
    clean_id = (investigation_id or "").strip()
    if not _INVESTIGATION_ID_RE.fullmatch(clean_id):
        raise HTTPException(status_code=400, detail="Invalid investigation_id format.")
    return clean_id


@router.delete("/api/forensics/{investigation_id}")
def api_delete_forensic_investigation(
    investigation_id: str,
    _coe: Dict[str, Any] = Depends(require_coe),
):
    """COE-only route: Deletes a single forensic investigation record with audit logging."""
    import audit_log as _al
    from fingerprinting import fingerprint_registry as _fp_reg
    clean_id = _validate_investigation_id_param(investigation_id)
    deleted = _fp_reg.delete_forensic_investigation(clean_id, db_path=rt.VAULT_DB_PATH)
    try:
        _al.append_audit_event(
            "FORENSIC_INVESTIGATION_DELETED",
            {
                "actor": str(_coe.get("username") or "COE"),
                "investigation_id": clean_id,
                "deleted": bool(deleted),
            },
        )
    except Exception as audit_exc:
        logger.warning("Audit append failed for FORENSIC_INVESTIGATION_DELETED (%s): %s", clean_id, audit_exc)
    return {"status": "SUCCESS", "investigation_id": clean_id, "deleted": deleted}


@router.get("/api/forensics/{investigation_id}")
def api_get_forensic_investigation(
    investigation_id: str,
    _coe: Dict[str, Any] = Depends(require_coe),
):
    """COE-only route: Retrieves a single forensic investigation report and layer evidence."""
    from fingerprinting import fingerprint_registry as _fp_reg
    clean_id = _validate_investigation_id_param(investigation_id)
    inv = _fp_reg.get_forensic_investigation(clean_id, db_path=rt.VAULT_DB_PATH)
    if not inv:
        raise HTTPException(status_code=404, detail=f"Forensic investigation '{clean_id}' not found.")
    return {"status": "SUCCESS", "investigation": inv}


@router.get("/api/forensics/{investigation_id}/report")
def api_download_forensic_report(
    investigation_id: str,
    format: str = "html",
    _coe: Dict[str, Any] = Depends(require_coe),
):
    """COE-only route: Downloads forensic investigation report as HTML or JSON."""
    from fingerprinting import fingerprint_registry as _fp_reg
    from forensics.report_generator import render_report_html

    clean_id = _validate_investigation_id_param(investigation_id)
    inv = _fp_reg.get_forensic_investigation(clean_id, db_path=rt.VAULT_DB_PATH)
    if not inv:
        raise HTTPException(status_code=404, detail=f"Forensic investigation '{clean_id}' not found.")

    report_payload = inv.get("report_payload") or {}
    fmt = (format or "html").strip().lower()
    if fmt == "json":
        return Response(
            content=json.dumps(report_payload, indent=2, sort_keys=True).encode("utf-8"),
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="{clean_id}_forensic_report.json"'},
        )
    html_str = render_report_html(report_payload)
    return HTMLResponse(
        content=html_str,
        headers={"Content-Disposition": f'attachment; filename="{clean_id}_forensic_report.html"'},
    )

