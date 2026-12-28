"""COE paper assembly, blueprint presets, operator provisioning & print job dispatch router."""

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
    validate_account_password,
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
from backend.app.services.station_readiness import assert_operator_station_can_print_topics
from backend.app.services.vault_selection import (
    _authorize_test_paper_preview,
    _blind_vault_counts_summary,
    _decode_b64_safe,
    _decrypt_vault_row_for_operator,
    _estimate_job_page_metrics,
    _filter_audit_entries,
    _get_out_dir,
    _get_persisted_preview_state,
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


@router.post("/admin/operators")
def create_print_operator(
    req: CreateOperatorRequest,
    coe_actor: Dict[str, Any] = Depends(require_coe),
):
    """
    COE-only route: Create a Print Operator account (D1-B: server NEVER generates or wraps
    a shared master secret key; station enrolls its own public key locally).
    """
    uname = (req.username or "").strip().lower()
    if len(uname) < 2 or " " in uname:
        raise HTTPException(status_code=400, detail="Username must be at least 2 characters with no spaces.")
    validate_account_password(req.password, username=uname)

    _assert_no_conflicting_role(uname, "PRINT_OPERATOR")

    pwd_hash = hash_operator_password(req.password)
    created = _db_create_operator(
        uname, req.full_name, pwd_hash, wrapped_key_bundle=None, must_change_password=True
    )
    enrolled_station = None
    if req.mlkem_public_key_b64:
        enrolled_station = _db_enroll_station_pubkey(
            station_id=req.station_id or uname,
            operator_username=uname,
            mlkem_public_key_b64=req.mlkem_public_key_b64,
            enrolled_by=coe_actor["username"],
        )
    try:
        _db_upsert_institute_user({
            "username": uname,
            "full_name": req.full_name or uname,
            "role": "PRINT_OPERATOR",
            "department_code": "PRINT_ROOM",
            "password_hash": pwd_hash,
            "is_active": True,
            "must_change_password": True,
            "created_by": coe_actor["username"],
        })
    except Exception as audit_exc:
        logger.warning("Best-effort audit/mirror write warning in coe_admin: %s", audit_exc)
    out = {"status": "SUCCESS", "operator": created, **_get_cloud_sync_status()}
    if enrolled_station is not None:
        out["station"] = enrolled_station
    return out


@router.get("/admin/operators")
def list_print_operators(_coe: Dict[str, Any] = Depends(require_coe)):
    """COE-only route: List registered Print Operator accounts (password hashes omitted)."""
    operators = _db_list_operators()
    return {"status": "SUCCESS", "operators": operators, **_get_cloud_sync_status()}


@router.delete("/admin/operators/{username}")
def deactivate_print_operator(
    username: str,
    _coe: Dict[str, Any] = Depends(require_coe),
):
    """COE-only route: Deactivate a Print Operator login."""
    ok = _db_deactivate_operator(username)
    if not ok:
        raise HTTPException(status_code=404, detail=f"Operator '{username}' not found.")
    return {"status": "SUCCESS", "username": username.strip().lower(), "active": False, **_get_cloud_sync_status()}


@router.post("/admin/operators/{username}/reactivate")
@router.post("/api/v1/institute-admin/operators/{username}/reactivate")
def reactivate_print_operator(
    username: str,
    req: Optional[ReactivateOperatorRequest] = Body(default=None),
    admin_actor: Dict[str, Any] = Depends(require_institute_admin),
):
    """Institute Admin-ONLY route: Reactivate a locked-out Print Operator, reset strikes, and record reason."""
    import audit_log as _al

    clean_reason = str((req.reason if req else "") or "").strip()
    if len(clean_reason) < 5:
        raise HTTPException(
            status_code=400,
            detail="A reactivation audit reason (minimum 5 characters) is required.",
        )

    uname = username.strip().lower()
    existing_op = rt.db_get_operator(uname)
    if not existing_op:
        raise HTTPException(status_code=404, detail=f"Operator '{username}' not found.")
    previous_strikes = int(existing_op.get("security_violations") or 0)

    ok = _db_reactivate_operator(uname)
    if not ok:
        raise HTTPException(status_code=404, detail=f"Operator '{username}' not found.")
    try:
        _al.append_audit_event(
            "OPERATOR_REACTIVATED_BY_INSTITUTE_ADMIN",
            {
                "actor": admin_actor["username"],
                "target_operator": uname,
                "previous_strikes": previous_strikes,
                "reason": clean_reason,
                "security_violations_reset": 0,
            },
        )
    except Exception as audit_exc:
        logger.warning("Best-effort audit/mirror write warning in coe_admin: %s", audit_exc)
    return {
        "status": "SUCCESS",
        "username": uname,
        "active": True,
        "security_violations": 0,
        "previous_strikes": previous_strikes,
        "reason": clean_reason,
        **_get_cloud_sync_status(),
    }


@router.post("/admin/sync-cloud")
def manual_sync_cloud(_coe: Dict[str, Any] = Depends(require_coe)):
    """COE-only route: Manually push any local vault.db print_operators & print_jobs missing in Supabase."""
    res = sync_local_state_to_supabase(force_probe=True)
    return {"status": "SUCCESS", **res}


@router.get("/admin/audit-logs")
def get_admin_audit_logs(limit: int = 50, _coe: Dict[str, Any] = Depends(require_coe)):
    """COE-only route: Read tamper-evident audit logs from Supabase public.audit_logs first, with local fallback."""
    import audit_log
    entries, backend, sync_err = audit_log.fetch_cloud_audit_logs(limit=limit)
    return {
        "status": "SUCCESS",
        "logs": entries,
        "total": len(entries),
        "storage_backend": backend,
        "sync_error": sync_err,
    }


@router.get("/api/v1/audit-logs/export")
def export_audit_logs_endpoint(
    retention_days: Optional[int] = None,
    fmt: str = "jsonl",
    actor: Dict[str, Any] = Depends(require_station_approver),
):
    """COE or Institute Admin retention-bounded audit ledger export (P3.g)."""
    import audit_log

    try:
        res = audit_log.export_audit_logs(
            actor_role=_canonical_role(actor.get("role")),
            retention_days=retention_days,
            fmt=fmt,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    return {"status": "SUCCESS", **res}


@router.get("/admin/print-jobs")
def list_all_print_jobs(_coe: Dict[str, Any] = Depends(require_coe)):
    """COE-only route: List all queued and completed print jobs across all operators."""
    jobs = _db_list_all_print_jobs()
    return {"status": "SUCCESS", "jobs": jobs, **_get_cloud_sync_status()}


@router.post("/admin/print-jobs/{job_id}/unassign")
def unassign_print_job(
    job_id: str,
    _coe: Dict[str, Any] = Depends(require_coe),
):
    """COE-only route: Unassign a pending print job from its current Print Operator and re-sign HMAC."""
    import audit_log as _al

    job = _db_get_print_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail=f"Print job '{job_id}' not found.")
    if job.get("status") != "pending":
        raise HTTPException(status_code=409, detail=f"Cannot unassign job '{job_id}': status is '{job.get('status')}'.")

    signing_key = os.environ.get("JOB_SIGNING_KEY", "").strip()
    if not signing_key:
        raise HTTPException(status_code=500, detail="JOB_SIGNING_KEY environment variable is not configured.")

    prev_op = job.get("assigned_operator", "")
    updated_job = dict(job)
    updated_job["assigned_operator"] = ""
    new_sig = _job_spec_mod.compute_job_hmac(updated_job, signing_key)
    updated_job["signature"] = new_sig
    updated_job["signature_valid"] = True

    _db_update_print_job_assignment(job_id, "", new_sig)
    try:
        _al.append_audit_event(
            "PRINT_JOB_UNASSIGNED",
            {"job_id": job_id, "previous_operator": prev_op},
        )
    except Exception as audit_exc:
        logger.warning("Best-effort audit/mirror write warning in coe_admin: %s", audit_exc)
    return {"status": "SUCCESS", "job": updated_job}


@router.post("/admin/print-jobs/{job_id}/assign")
def assign_print_job(
    job_id: str,
    req: AssignPrintJobRequest,
    _coe: Dict[str, Any] = Depends(require_coe),
):
    """COE-only route: Assign or reassign a pending print job to an active Print Operator and re-sign HMAC."""
    import audit_log as _al

    target_op = (req.assigned_operator or "").strip().lower()
    if not target_op:
        raise HTTPException(status_code=400, detail="assigned_operator is required.")

    op_row = rt.db_get_operator(target_op)
    if op_row is not None and not op_row.get("active", True):
        raise HTTPException(status_code=400, detail=f"Print Operator '{target_op}' is deactivated.")

    job = _db_get_print_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail=f"Print job '{job_id}' not found.")
    if job.get("status") != "pending":
        raise HTTPException(status_code=409, detail=f"Cannot assign job '{job_id}': status is '{job.get('status')}'.")

    matched_station_id = assert_operator_station_can_print_topics(
        target_op,
        job.get("topics") or [],
        station_id=getattr(req, "station_id", None),
    )

    signing_key = os.environ.get("JOB_SIGNING_KEY", "").strip()
    if not signing_key:
        raise HTTPException(status_code=500, detail="JOB_SIGNING_KEY environment variable is not configured.")

    updated_job = dict(job)
    updated_job["assigned_operator"] = target_op
    new_sig = _job_spec_mod.compute_job_hmac(updated_job, signing_key)
    updated_job["signature"] = new_sig
    updated_job["signature_valid"] = True

    _db_update_print_job_assignment(job_id, target_op, new_sig)
    try:
        _al.append_audit_event(
            "PRINT_JOB_ASSIGNED",
            {"job_id": job_id, "assigned_operator": target_op},
        )
    except Exception as audit_exc:
        logger.warning("Best-effort audit/mirror write warning in coe_admin: %s", audit_exc)
    return {"status": "SUCCESS", "job": updated_job, "station_id": matched_station_id}
def get_test_paper_preview_status(_coe: Dict[str, Any] = Depends(require_coe)):
    """COE-only route: Reports whether ALLOW_TEST_PAPER_PREVIEW=1 is enabled and lists unconsumed out/*.pdf jobs."""
    enabled = _is_test_paper_preview_enabled()
    if not enabled:
        return {"enabled": False, "available_jobs": []}

    out_dir = _get_out_dir()
    available: List[Dict[str, Any]] = []
    if os.path.isdir(out_dir):
        with rt._TEST_PREVIEW_LOCK:
            for fname in os.listdir(out_dir):
                if not fname.lower().endswith(".pdf"):
                    continue
                jid = fname[:-4]
                if not _SAFE_JOB_ID_RE.fullmatch(jid):
                    continue
                fpath = os.path.join(out_dir, fname)
                if not os.path.isfile(fpath):
                    continue
                mtime = os.path.getmtime(fpath)
                db_consumed_mtime, _ = _get_persisted_preview_state(jid)
                consumed_mtime = rt._TEST_PREVIEW_CONSUMED.get(jid)
                if db_consumed_mtime is not None:
                    consumed_mtime = max(consumed_mtime or 0.0, db_consumed_mtime)
                if consumed_mtime is not None and mtime <= consumed_mtime:
                    continue
                available.append({
                    "job_id": jid,
                    "filename": fname,
                    "size_bytes": os.path.getsize(fpath),
                    "modified_at": datetime.datetime.fromtimestamp(mtime, tz=datetime.timezone.utc).isoformat(),
                    "_mtime": mtime,
                })

    available.sort(key=lambda item: item["_mtime"], reverse=True)
    for item in available:
        item.pop("_mtime", None)

    return {"enabled": True, "available_jobs": available}


@router.get("/api/v1/papers/{job_id}/pdf")
def preview_generated_paper_pdf(
    job_id: str,
    background_tasks: BackgroundTasks,
    one_time: bool = True,
    _preview_auth: None = Depends(_authorize_test_paper_preview),
):
    """Testing-only endpoint: Streams out/<job_id>.pdf once when ALLOW_TEST_PAPER_PREVIEW=1."""
    return _serve_test_paper_pdf(job_id, background_tasks, one_time=one_time)


@router.get("/api/v1/edge/latest-paper/{job_id}")
def preview_edge_latest_paper_pdf(
    job_id: str,
    background_tasks: BackgroundTasks,
    one_time: bool = True,
    _preview_auth: None = Depends(_authorize_test_paper_preview),
):
    """Testing-only alias: Streams out/<job_id>.pdf once when ALLOW_TEST_PAPER_PREVIEW=1."""
    return _serve_test_paper_pdf(job_id, background_tasks, one_time=one_time)


@router.post("/admin/print-jobs")
def create_signed_print_job(
    req: CreatePrintJobRequest,
    coe_actor: Dict[str, Any] = Depends(require_coe),
):
    """Creates a cryptographically signed print job in the `print_jobs` queue after validating vault stock."""

    print_job_payload: Optional[Dict[str, Any]] = dict(req.print_job) if req.print_job is not None else {}
    raw_blueprint = (
        req.pattern_blueprint
        if req.pattern_blueprint is not None
        else (
            req.blueprint_json
            if req.blueprint_json is not None
            else (
                req.blueprint
                if req.blueprint is not None
                else (
                    print_job_payload.get("pattern_blueprint")
                    if print_job_payload.get("pattern_blueprint") is not None
                    else print_job_payload.get("blueprint")
                )
            )
        )
    )
    req_pattern_id = str(req.pattern_id or print_job_payload.get("pattern_id") or "").strip() or None
    subj_hint = (
        req.subject
        or (req.topics[0] if req.topics else None)
        or print_job_payload.get("subject")
        or ((raw_blueprint.get("exam_metadata") or {}).get("subject") if isinstance(raw_blueprint, dict) else None)
    )
    norm_blueprint: Optional[Dict[str, Any]] = None
    if raw_blueprint is not None or req_pattern_id is not None:
        try:
            norm_blueprint = resolve_job_blueprint(
                {
                    "pattern_blueprint": raw_blueprint,
                    "pattern_id": req_pattern_id,
                    "subject": subj_hint,
                },
                subject_hint=subj_hint,
                allow_subject_fallback=False,
            )
        except Exception as bp_err:
            raise HTTPException(status_code=400, detail=f"Invalid paper pattern blueprint: {bp_err}")
        if req_pattern_id and norm_blueprint is None:
            raise HTTPException(
                status_code=404,
                detail=f"Requested pattern_id '{req_pattern_id}' could not be resolved.",
            )

    has_top_level_quota = any(
        v is not None
        for v in (req.difficulty_quota, req.easy_pct, req.medium_pct, req.moderate_pct, req.hard_pct, req.total_questions, norm_blueprint)
    )

    eff_copies_raw = req.copies if req.copies is not None else print_job_payload.get("copies", 1)
    try:
        eff_copies = int(eff_copies_raw)
    except (TypeError, ValueError):
        raise HTTPException(status_code=400, detail=f"Invalid copies value: {eff_copies_raw!r}")
    if eff_copies < 1:
        raise HTTPException(status_code=400, detail="copies must be >= 1.")

    eff_operator = str(
        req.assigned_operator
        if req.assigned_operator is not None
        else (
            req.operator_id
            if req.operator_id is not None
            else (print_job_payload.get("assigned_operator") or "")
        )
    ).strip().lower()
    if not eff_operator:
        raise HTTPException(status_code=400, detail="assigned_operator is required when creating a print job.")
    if eff_operator:
        op_row = rt.db_get_operator(eff_operator)
        if op_row is not None and not op_row.get("active", True):
            raise HTTPException(status_code=400, detail=f"Print Operator '{eff_operator}' is deactivated.")

    eff_exam_title = str(
        req.exam_title
        or ((norm_blueprint or {}).get("exam_metadata") or {}).get("exam_title")
        or print_job_payload.get("exam_title")
        or "INTERNAL ASSESSMENT - I (IA-I) EXAMINATION SH-2026"
    ).strip()
    eff_note = str(
        req.operator_note if req.operator_note is not None else (print_job_payload.get("operator_note") or "")
    ).strip()

    quota: Dict[str, int] = {"easy": 0, "medium": 0, "hard": 0}
    resolved_total = 0
    selected_topics: List[str] = []

    if req.print_job is not None or has_top_level_quota or req.topics or req.subject:
        eff_total = req.total_questions if req.total_questions is not None else print_job_payload.get("total_questions")
        eff_quota = req.difficulty_quota if req.difficulty_quota is not None else print_job_payload.get("difficulty_quota")
        eff_easy_pct = req.easy_pct if req.easy_pct is not None else print_job_payload.get("easy_pct")
        eff_mod_pct = (
            req.medium_pct if req.medium_pct is not None
            else (req.moderate_pct if req.moderate_pct is not None
                  else print_job_payload.get("medium_pct", print_job_payload.get("moderate_pct")))
        )
        eff_hard_pct = req.hard_pct if req.hard_pct is not None else print_job_payload.get("hard_pct")
        sections = print_job_payload.get("sections") or []

        if norm_blueprint is not None:
            if eff_total is None and eff_quota is None:
                eff_total = max(1, _pattern_schema.total_subquestions(norm_blueprint))
            bp_dist = norm_blueprint.get("difficulty_distribution") or {}
            if eff_easy_pct is None and eff_mod_pct is None and eff_hard_pct is None and eff_quota is None:
                eff_easy_pct = bp_dist.get("easy_pct", 30)
                eff_mod_pct = bp_dist.get("medium_pct", 50)
                eff_hard_pct = bp_dist.get("hard_pct", 20)
            if not sections:
                sections = _pattern_schema.pattern_to_job_sections(
                    norm_blueprint,
                    default_topic=(req.topics[0] if req.topics else (req.subject or print_job_payload.get("subject") or "General")),
                )

        try:
            quota, resolved_total = resolve_difficulty_quota(
                total_questions=eff_total,
                difficulty_quota=eff_quota,
                easy_pct=eff_easy_pct,
                moderate_pct=eff_mod_pct,
                hard_pct=eff_hard_pct,
                sections=sections
            )
        except ValueError as ve:
            raise HTTPException(status_code=400, detail=str(ve))

        # Determine selected topics for stock check
        if req.topics:
            selected_topics = [str(t).strip() for t in req.topics if str(t).strip()]
        elif req.subject and str(req.subject).strip():
            selected_topics = [str(req.subject).strip()]
        elif print_job_payload.get("topics"):
            selected_topics = [str(t).strip() for t in print_job_payload["topics"] if str(t).strip()]
        elif sections:
            seen_t = set()
            for s in sections:
                t = str(s.get("topic") or "").strip()
                if t and t not in seen_t:
                    seen_t.add(t)
                    selected_topics.append(t)
        elif print_job_payload.get("subject"):
            selected_topics = [str(print_job_payload["subject"]).strip()]

        # Validate vault stock before signing/queuing
        if resolved_total > 0:
            rt.validate_vault_stock_for_quota(quota, selected_topics)

        # Verify target operator's ACTIVE station holds D1(B) envelopes for all selected questions
        matched_station_id = assert_operator_station_can_print_topics(
            eff_operator,
            selected_topics or ([str(print_job_payload.get("subject"))] if print_job_payload.get("subject") else []),
            station_id=getattr(req, "station_id", None) or print_job_payload.get("station_id"),
        )

        # Build default sections matching quota if caller omitted sections
        if not sections and resolved_total > 0:
            base_topic = selected_topics[0] if selected_topics else str(print_job_payload.get("subject") or "General")
            auto_sections = []
            if quota["easy"] > 0:
                auto_sections.append({
                    "name": "Section A: Foundation",
                    "instructions": "Answer all questions",
                    "topic": base_topic,
                    "difficulty": "easy",
                    "count": quota["easy"],
                    "easy": quota["easy"],
                    "medium": 0,
                    "hard": 0,
                    "marks_per_question": 2,
                })
            if quota["medium"] > 0:
                auto_sections.append({
                    "name": "Section B: Core Analytical",
                    "instructions": "Answer all questions",
                    "topic": base_topic,
                    "difficulty": "medium",
                    "count": quota["medium"],
                    "easy": 0,
                    "medium": quota["medium"],
                    "hard": 0,
                    "marks_per_question": 5,
                })
            if quota["hard"] > 0:
                auto_sections.append({
                    "name": "Section C: Rigorous & Design",
                    "instructions": "Answer all questions",
                    "topic": base_topic,
                    "difficulty": "hard",
                    "count": quota["hard"],
                    "easy": 0,
                    "medium": 0,
                    "hard": quota["hard"],
                    "marks_per_question": 10,
                })
            print_job_payload["sections"] = auto_sections

        print_job_payload["difficulty_quota"] = quota
        print_job_payload["total_questions"] = resolved_total

    eff_ttl_seconds: Optional[int] = None
    if req.expires_in_minutes is not None:
        try:
            exp_mins = int(req.expires_in_minutes)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="expires_in_minutes must be an integer between 15 and 10080.")
        if exp_mins < 15 or exp_mins > 10080:
            raise HTTPException(status_code=400, detail="expires_in_minutes must be between 15 minutes and 10080 minutes (7 days).")
        eff_ttl_seconds = exp_mins * 60

    clean_not_before: Optional[str] = None
    if req.not_before is not None and str(req.not_before).strip():
        raw_nb = str(req.not_before).strip()
        try:
            nb_dt = datetime.datetime.fromisoformat(raw_nb.replace("Z", "+00:00"))
            if nb_dt.tzinfo is None:
                nb_dt = nb_dt.replace(tzinfo=datetime.timezone.utc)
        except ValueError:
            raise HTTPException(status_code=400, detail="not_before must be a valid ISO-8601 timestamp.")
        eff_ttl = eff_ttl_seconds or _job_spec_mod.DEFAULT_JOB_TTL_SECONDS
        exp_preview = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=eff_ttl)
        if nb_dt >= exp_preview:
            raise HTTPException(status_code=400, detail="not_before must be earlier than job expiry time.")
        clean_not_before = raw_nb

    signing_key = os.environ.get("JOB_SIGNING_KEY", "").strip()
    if not signing_key:
        raise HTTPException(
            status_code=500,
            detail="JOB_SIGNING_KEY environment variable is not configured; cannot sign print job.",
        )

    queue_topics = selected_topics or [str(print_job_payload.get("subject") or "General")]
    if resolved_total == 0:
        matched_station_id = assert_operator_station_can_print_topics(
            eff_operator,
            queue_topics,
            station_id=getattr(req, "station_id", None) or print_job_payload.get("station_id"),
        )
    queue_params: Dict[str, Any] = {
        "job_id": print_job_payload.get("job_id"),
        "exam_title": eff_exam_title,
        "topics": queue_topics,
        "total_questions": resolved_total,
        "difficulty_quota": quota,
        "copies": eff_copies,
        "operator_note": eff_note,
        "assigned_operator": eff_operator,
    }
    if eff_ttl_seconds is not None:
        queue_params["ttl_seconds"] = eff_ttl_seconds
    if clean_not_before is not None:
        queue_params["not_before"] = clean_not_before
    if norm_blueprint is not None:
        queue_params["blueprint"] = norm_blueprint
        queue_params["pattern_blueprint"] = norm_blueprint
        queue_params["pattern_id"] = norm_blueprint.get("pattern_id")
        queue_params["pattern_hash"] = _pattern_schema.canonical_pattern_hash(norm_blueprint)

    queue_job = _job_spec_mod.create_signed_queue_job(
        queue_params,
        signing_key=signing_key,
        user_id=coe_actor.get("username") or req.user_id or "COE-CHIEF",
    )
    _db_insert_print_job(queue_job)

    return {
        "status": "SUCCESS",
        "queued": True,
        "job_id": queue_job["job_id"],
        "station_id": matched_station_id,
        "job": queue_job,
        "message": f"Print job {queue_job['job_id']} signed and queued for {eff_operator}.",
    }

