"""Cloud-side operator job queue metadata, progress polling & violation telemetry router."""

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
    load_persisted_live_progress,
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


@router.post("/api/v1/operator/security-violation")
def log_operator_security_violation(
    req: OperatorSecurityViolationRequest,
    operator: Dict[str, Any] = Depends(require_operator),
):
    """
    Print Operator route: Logs workspace focus, tab, fullscreen, capture, or virtual-desktop switch violations.
    Automatically disables the Print Operator account (active=False) if violations exceed 3 (> 3 strikes),
    and immediately aborts active print streaming + purges OS spooler.
    """
    import audit_log as _al

    uname = operator["username"].strip().lower()
    jid = str(req.job_id or "").strip()
    bound_station_id = str(operator.get("station_id") or req.station_id or "").strip()
    viol_count, account_disabled = _db_increment_operator_violation(uname, station_id=bound_station_id)

    entry = _al.append_audit_event(
        "OPERATOR_WORKSPACE_VIOLATION",
        {
            "operator": uname,
            "station_id": bound_station_id,
            "job_id": jid,
            "violation_type": str(req.violation_type or "UNKNOWN").strip(),
            "detail": str(req.detail or "").strip(),
            "violation_count": viol_count,
            "max_allowed": MAX_OPERATOR_VIOLATIONS_ALLOWED,
            "account_disabled": account_disabled,
        },
    )

    if account_disabled:
        # Immediately abort active print workers and purge OS spooler on lockout
        with rt._LIVE_PRINT_LOCK:
            for active_jid, ev in list(rt._LIVE_ABORT_EVENTS.items()):
                prog = rt._LIVE_PRINT_PROGRESS.get(active_jid) or {}
                if not jid or active_jid == jid or str(prog.get("status") or "") == "PRINTING_IN_PROGRESS":
                    ev.set()
        try:
            _al.append_audit_event(
                "OPERATOR_AUTO_DISABLED_VIOLATION_LIMIT",
                {
                    "operator": uname,
                    "job_id": jid,
                    "total_violations": viol_count,
                    "reason": f"Exceeded {MAX_OPERATOR_VIOLATIONS_ALLOWED} workspace security violations.",
                },
            )
        except Exception as audit_exc:
            logger.warning("Audit append failed for OPERATOR_AUTO_DISABLED_VIOLATION_LIMIT (%s): %s", uname, audit_exc)

    return {
        "status": "ACCOUNT_DISABLED" if account_disabled else "LOGGED",
        "event": "OPERATOR_WORKSPACE_VIOLATION",
        "violations": viol_count,
        "max_allowed": MAX_OPERATOR_VIOLATIONS_ALLOWED,
        "remaining_warnings": max(0, MAX_OPERATOR_VIOLATIONS_ALLOWED - viol_count),
        "account_disabled": account_disabled,
        "entry_hash": entry.get("entry_hash"),
    }


@router.get("/api/v1/operator/jobs")
def get_operator_jobs(operator: Dict[str, Any] = Depends(require_operator)):
    """Print Operator route: Return pending and completed jobs assigned to the signed-in operator."""
    jobs = _db_list_operator_jobs(operator["username"])
    for job in jobs:
        job.update(_estimate_job_page_metrics(job))
    return {
        "status": "SUCCESS",
        "username": operator["username"],
        "jobs": jobs,
    }


@router.get("/api/v1/operator/jobs/{job_id}/progress")
def get_operator_job_progress(
    job_id: str,
    operator: Dict[str, Any] = Depends(require_operator),
):
    """Print Operator route: Real-time flat-RAM copy/page streaming telemetry for LivePrintConsole."""

    job = _db_get_print_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail=f"Print job '{job_id}' not found.")
    if job.get("assigned_operator", "").strip().lower() != operator["username"].strip().lower():
        raise HTTPException(status_code=403, detail="Forbidden: Print job is not assigned to this operator.")

    live = load_persisted_live_progress(job_id)

    db_status = str(job.get("status") or "pending")
    req_copies = max(1, int(job.get("copies") or 1))
    done_copies = int(live.get("copies_completed") if live else job.get("copies_confirmed") or (req_copies if db_status in ("completed", "PRINTED") else 0))

    effective_status = live.get("status") or ("PRINTED" if db_status in ("completed", "PRINTED") else db_status)
    prn_name = str(live.get("printer_name") or "")
    spool_jobs = int(live.get("spooler_jobs_in_os_queue") or 0)

    wd_state = live.get("ram_watchdog")
    prog_resp = {
        "job_id": job_id,
        "status": effective_status,
        "db_status": db_status,
        "printer_name": prn_name,
        "copies_requested": req_copies,
        "copies_completed": done_copies,
        "copies_remaining": max(0, req_copies - done_copies),
        "current_copy": int(live.get("current_copy") or done_copies),
        "current_page": int(live.get("current_page") or 0),
        "pages_per_copy": int(live.get("pages_per_copy") or job.get("estimated_pages_per_copy") or 1),
        "spooler_queue_locked": True,
        "spooler_jobs_in_os_queue": spool_jobs,
        "available_ram_mb": float(live.get("available_ram_mb") or 0.0),
        "peak_ram_mb": float(live.get("peak_ram_mb") or 0.0),
        "batch_id": str(live.get("batch_id") or job.get("locked_batch_id") or ""),
        "attempt_number": int(live.get("attempt_number") or 1),
        "paper_size": str(live.get("paper_size") or job.get("paper_size") or "A4"),
        "color_mode": str(live.get("color_mode") or "mono"),
        "duplex_mode": str(live.get("duplex_mode") or "simplex"),
        "has_locked_qids": bool(job.get("selected_qids_lock")),
        "error_detail": str(live.get("error_detail") or ""),
    }
    if isinstance(wd_state, dict):
        prog_resp["ram_watchdog"] = dict(wd_state)
    return prog_resp

