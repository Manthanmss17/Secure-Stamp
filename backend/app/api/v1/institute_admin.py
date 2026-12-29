"""Institute Admin governance, emergency freeze, audit verification & watchtower router."""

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
    clear_active_session,
    create_operator_token,
    create_role_token,
    create_station_identity_token,
    decode_role_token,
    hash_operator_password,
    list_active_sessions,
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
    _db_change_user_password,
    _db_create_operator,
    _db_deactivate_operator,
    _db_delete_pilot_account,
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
    _normalize_semester_label,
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


@router.get("/api/v1/institute-admin/watchtower")
def get_institute_watchtower(_admin: Dict[str, Any] = Depends(require_institute_admin)):
    """Institute Admin Watchtower: live role counts, locked operators, active jobs, blind vault stock, freeze state."""
    users = _db_list_institute_users()
    operators = _db_list_operators()
    jobs = _db_list_all_print_jobs()
    freeze_ctrl = _db_get_system_control("EMERGENCY_PRINT_FREEZE", "false")
    freeze_enabled = str(freeze_ctrl.get("control_value") or "false").strip().lower() == "true"

    role_counts: Dict[str, Dict[str, int]] = {
        "INSTITUTE_ADMIN": {"active": 0, "inactive": 0},
        "COE": {"active": 0, "inactive": 0},
        "TEACHER": {"active": 0, "inactive": 0},
        "PRINT_OPERATOR": {"active": 0, "inactive": 0},
    }
    for u in users:
        r = _canonical_role(u.get("role"))
        bucket = role_counts.setdefault(r, {"active": 0, "inactive": 0})
        if u.get("is_active", True):
            bucket["active"] += 1
        else:
            bucket["inactive"] += 1

    locked_operators = [
        {
            "username": op["username"],
            "full_name": op.get("full_name") or op["username"],
            "active": bool(op.get("active", False)),
            "security_violations": int(op.get("security_violations") or 0),
            "created_at": op.get("created_at"),
        }
        for op in operators
        if (not op.get("active", True)) or int(op.get("security_violations") or 0) >= 3
    ]

    with rt._LIVE_PRINT_LOCK:
        live_snap = {k: dict(v) for k, v in rt._LIVE_PRINT_PROGRESS.items()}

    job_counts = {"pending": 0, "printing": 0, "waiting_for_ram": 0, "completed": 0}
    for j in jobs:
        jid = j["job_id"]
        live_st = str((live_snap.get(jid) or {}).get("status") or j.get("status") or "pending").upper()
        if live_st == "WAITING_FOR_RAM":
            job_counts["waiting_for_ram"] += 1
        elif live_st in ("PRINTING_IN_PROGRESS", "PAUSED"):
            job_counts["printing"] += 1
        elif live_st in ("COMPLETED", "PRINTED"):
            job_counts["completed"] += 1
        else:
            job_counts["pending"] += 1

    audit_entries = _read_all_audit_entries_for_admin(limit=120)
    recent_violations = [
        e for e in audit_entries
        if e["event_type"] in (
            "OPERATOR_WORKSPACE_VIOLATION",
            "OPERATOR_AUTO_DISABLED_VIOLATION_LIMIT",
            "INSTITUTE_EMERGENCY_FREEZE_ENABLED",
            "INSTITUTE_EMERGENCY_FREEZE_DISABLED",
            "OPERATOR_REACTIVATED_BY_INSTITUTE_ADMIN",
        )
    ][:20]

    return {
        "status": "SUCCESS",
        "role_counts": role_counts,
        "locked_operators": locked_operators,
        "job_counts": job_counts,
        "vault_stock": _blind_vault_counts_summary(),
        "recent_violations": recent_violations,
        "emergency_print_freeze": {
            "enabled": freeze_enabled,
            "updated_by": freeze_ctrl.get("updated_by") or "SYSTEM",
            "updated_at": freeze_ctrl.get("updated_at") or "",
        },
        **_get_cloud_sync_status(refresh=False),
    }


@router.post("/api/v1/institute-admin/emergency-freeze")
def toggle_emergency_print_freeze(
    req: EmergencyFreezeRequest,
    admin_actor: Dict[str, Any] = Depends(require_institute_admin),
):
    """Toggles EMERGENCY_PRINT_FREEZE after verifying Institute Admin password and audit reason."""
    import audit_log as _al

    u_row = _db_get_institute_user(admin_actor["username"])
    if not u_row or not verify_operator_password(req.password or "", u_row.get("password_hash", "")):
        raise HTTPException(status_code=403, detail="Invalid Institute Admin password. Emergency freeze change rejected.")

    clean_reason = str(req.reason or "").strip()
    if len(clean_reason) < 3:
        raise HTTPException(status_code=400, detail="A clear reason (minimum 3 characters) is required for emergency freeze changes.")

    val_str = "true" if req.enabled else "false"
    ctrl = _db_set_system_control("EMERGENCY_PRINT_FREEZE", val_str, admin_actor["username"])

    if req.enabled:
        with rt._LIVE_PRINT_LOCK:
            for ev in rt._LIVE_ABORT_EVENTS.values():
                ev.set()

    event_name = "INSTITUTE_EMERGENCY_FREEZE_ENABLED" if req.enabled else "INSTITUTE_EMERGENCY_FREEZE_DISABLED"
    try:
        _al.append_audit_event(
            event_name,
            {
                "actor": admin_actor["username"],
                "enabled": bool(req.enabled),
                "reason": clean_reason,
            },
        )
    except Exception as audit_exc:
        logger.warning("Audit append failed in institute_admin governance action: %s", audit_exc)

    return {
        "status": "SUCCESS",
        "emergency_print_freeze": {
            "enabled": bool(req.enabled),
            "updated_by": ctrl.get("updated_by"),
            "updated_at": ctrl.get("updated_at"),
            "reason": clean_reason,
        },
    }


@router.get("/api/v1/institute-admin/users")
def list_governance_users(_admin: Dict[str, Any] = Depends(require_institute_admin)):
    users = _db_list_institute_users()
    return {"status": "SUCCESS", "users": users, "total": len(users), **_get_cloud_sync_status()}


@router.get("/api/v1/institute-admin/accounts-report")
def accounts_inventory_report(_admin: Dict[str, Any] = Depends(require_institute_admin)):
    """Read-only governance report flagging any remaining pilot or bootstrap-default accounts."""
    from backend.app.services.accounts_inventory import summarize_accounts_report

    return summarize_accounts_report(_db_list_institute_users())


@router.post("/api/v1/institute-admin/users")
def provision_governance_user(
    req: ProvisionUserRequest,
    admin_actor: Dict[str, Any] = Depends(require_institute_admin),
):
    import audit_log as _al
    from encryption_engine import crypto_core as _cc

    uname = (req.username or "").strip().lower()
    if len(uname) < 2 or " " in uname:
        raise HTTPException(status_code=400, detail="Username must be at least 2 characters with no spaces.")
    validate_account_password(req.password, username=uname)

    canon_role = _canonical_role(req.role)
    if canon_role not in ("COE", "TEACHER", "PRINT_OPERATOR"):
        raise HTTPException(status_code=400, detail="Role must be COE, TEACHER, or PRINT_OPERATOR.")

    _assert_no_conflicting_role(uname, canon_role)
    if _db_get_institute_user(uname) is not None or (canon_role == "PRINT_OPERATOR" and rt.db_get_operator(uname) is not None):
        raise HTTPException(status_code=409, detail=f"Username '{uname}' already exists.")

    pwd_hash = hash_operator_password(req.password)
    if canon_role == "PRINT_OPERATOR":
        _db_create_operator(uname, req.full_name or uname, pwd_hash, wrapped_key_bundle=None, must_change_password=True)

    created = _db_upsert_institute_user({
        "username": uname,
        "full_name": req.full_name or uname,
        "role": canon_role,
        "department_code": req.department_code or "",
        "password_hash": pwd_hash,
        "is_active": True,
        "access_valid_from": req.access_valid_from or None,
        "access_valid_until": req.access_valid_until or None,
        "token_version": 1,
        "must_change_password": True,
        "created_by": admin_actor["username"],
    })
    try:
        _al.append_audit_event(
            "USER_PROVISIONED_BY_INSTITUTE_ADMIN",
            {
                "actor": admin_actor["username"],
                "target_user": uname,
                "role": canon_role,
                "department_code": req.department_code or "",
                "access_valid_from": req.access_valid_from,
                "access_valid_until": req.access_valid_until,
            },
        )
    except Exception as audit_exc:
        logger.warning("Audit append failed in institute_admin governance action: %s", audit_exc)
    return {"status": "SUCCESS", "user": created}


@router.patch("/api/v1/institute-admin/users/{username}")
def update_governance_user(
    username: str,
    req: UpdateUserRequest,
    admin_actor: Dict[str, Any] = Depends(require_institute_admin),
):
    import audit_log as _al

    uname = username.strip().lower()
    existing = _db_get_institute_user(uname)
    op_row = rt.db_get_operator(uname)
    if existing is None and op_row is None:
        raise HTTPException(status_code=404, detail=f"User '{uname}' not found.")

    if existing is None and op_row is not None:
        existing = {
            "user_id": op_row.get("id") or f"USR-{uuid.uuid4().hex[:8].upper()}",
            "username": uname,
            "full_name": op_row.get("full_name") or uname,
            "role": "PRINT_OPERATOR",
            "department_code": "PRINT_ROOM",
            "password_hash": op_row.get("password_hash") or "",
            "is_active": bool(op_row.get("active", True)),
            "access_valid_from": None,
            "access_valid_until": None,
            "token_version": 1,
            "created_by": "COE",
            "created_at": op_row.get("created_at"),
        }

    canon_role = _canonical_role(existing.get("role"))
    if req.is_active is False and uname == admin_actor["username"].strip().lower():
        raise HTTPException(status_code=400, detail="Institute Admin cannot deactivate their own active session.")

    if req.is_active is True and canon_role == "PRINT_OPERATOR" and not bool(existing.get("is_active", True)):
        raise HTTPException(
            status_code=400,
            detail="Use POST /api/v1/institute-admin/operators/{username}/reactivate with an audit reason to reactivate Print Operators.",
        )

    if req.is_active is True:
        _assert_no_conflicting_role(uname, canon_role)

    updated_payload = dict(existing)
    if req.full_name is not None:
        updated_payload["full_name"] = req.full_name.strip() or uname
    if req.department_code is not None:
        updated_payload["department_code"] = req.department_code.strip()
    if req.is_active is not None:
        updated_payload["is_active"] = bool(req.is_active)
        if canon_role == "PRINT_OPERATOR" and req.is_active is False:
            _db_deactivate_operator(uname)
    if req.access_valid_from is not None:
        updated_payload["access_valid_from"] = req.access_valid_from or None
    if req.access_valid_until is not None:
        updated_payload["access_valid_until"] = req.access_valid_until or None
    if req.is_active is not None or req.access_valid_from is not None or req.access_valid_until is not None:
        updated_payload["token_version"] = int(updated_payload.get("token_version") or 1) + 1

    saved = _db_upsert_institute_user(updated_payload)
    if req.is_active is False:
        clear_active_session(uname)
    try:
        _al.append_audit_event(
            "USER_UPDATED_BY_INSTITUTE_ADMIN",
            {
                "actor": admin_actor["username"],
                "target_user": uname,
                "role": canon_role,
                "is_active": saved["is_active"],
                "access_valid_from": saved.get("access_valid_from"),
                "access_valid_until": saved.get("access_valid_until"),
            },
        )
    except Exception as audit_exc:
        logger.warning("Audit append failed in institute_admin governance action: %s", audit_exc)
    return {"status": "SUCCESS", "user": saved}


@router.delete("/api/v1/institute-admin/users/{username}")
def delete_pilot_governance_user(
    username: str,
    admin_actor: Dict[str, Any] = Depends(require_institute_admin),
):
    """Institute-Admin-only route: Delete a throwaway PILOT-* user via the supported repository path."""
    import audit_log as _al

    raw = (username or "").strip()
    if raw in (".", "..") or "/" in raw or "\\" in raw or not re.fullmatch(r"[A-Za-z0-9._-]{2,80}", raw):
        raise HTTPException(status_code=400, detail="Invalid username identifier.")
    uname = raw.lower()
    try:
        res = _db_delete_pilot_account(uname)
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    if not res.get("found"):
        raise HTTPException(status_code=404, detail=f"User '{uname}' not found.")
    try:
        _al.append_audit_event(
            "PILOT_USER_DELETED",
            {
                "actor": admin_actor["username"],
                "target_user": uname,
                "role": res.get("role", ""),
                "pilot_reasons": res.get("pilot_reasons", []),
            },
        )
    except Exception as audit_exc:
        logger.warning("Audit append failed in delete_pilot_governance_user: %s", audit_exc)
    return {"status": "SUCCESS", **res}


@router.get("/api/v1/institute-admin/sessions")
def list_governance_active_sessions(_admin: Dict[str, Any] = Depends(require_institute_admin)):
    """Institute Admin route: View all currently active user sessions (IP, device, login time; never tokens)."""
    sessions = list_active_sessions()
    return {"status": "SUCCESS", "sessions": sessions, "count": len(sessions)}


@router.post("/api/v1/institute-admin/users/{username}/force-logout")
def force_logout_governance_user(
    username: str,
    admin_actor: Dict[str, Any] = Depends(require_institute_admin),
):
    import audit_log as _al

    uname = username.strip().lower()
    existing = _db_get_institute_user(uname)
    if existing is None:
        op_row = rt.db_get_operator(uname)
        if op_row is None:
            raise HTTPException(status_code=404, detail=f"User '{uname}' not found.")
        existing = {
            "user_id": op_row.get("id") or f"USR-{uuid.uuid4().hex[:8].upper()}",
            "username": uname,
            "full_name": op_row.get("full_name") or uname,
            "role": "PRINT_OPERATOR",
            "department_code": "PRINT_ROOM",
            "password_hash": op_row.get("password_hash") or "",
            "is_active": bool(op_row.get("active", True)),
            "token_version": 1,
            "created_by": "COE",
            "created_at": op_row.get("created_at"),
        }
    new_ver = int(existing.get("token_version") or 1) + 1
    existing["token_version"] = new_ver
    saved = _db_upsert_institute_user(existing)
    clear_active_session(uname)
    try:
        _al.append_audit_event(
            "USER_FORCE_LOGGED_OUT",
            {"actor": admin_actor["username"], "target_user": uname, "new_token_version": new_ver},
        )
    except Exception as audit_exc:
        logger.warning("Audit append failed in institute_admin governance action: %s", audit_exc)
    return {"status": "SUCCESS", "username": uname, "token_version": new_ver, "user": saved}


@router.post("/api/v1/institute-admin/users/{username}/reset-password")
def reset_governance_user_password(
    username: str,
    req: ResetUserPasswordRequest,
    admin_actor: Dict[str, Any] = Depends(require_institute_admin),
):
    """Admin-initiated password reset: enforces shared policy, revokes active tokens, and forces first-login change."""
    import audit_log as _al

    uname = username.strip().lower()
    existing = _db_get_institute_user(uname)
    op_row = rt.db_get_operator(uname)
    if existing is None and op_row is None:
        raise HTTPException(status_code=404, detail=f"User '{uname}' not found.")

    validate_account_password(req.new_password, username=uname)
    new_hash = hash_operator_password(req.new_password)
    new_ver = _db_change_user_password(uname, new_hash, must_change_password=True)
    clear_active_session(uname)
    try:
        _al.append_audit_event(
            "USER_PASSWORD_RESET_BY_INSTITUTE_ADMIN",
            {"actor": admin_actor["username"], "target_user": uname, "token_version": new_ver},
        )
    except Exception as audit_exc:
        logger.warning("Audit append failed on admin password reset (%s): %s", uname, audit_exc)
    return {"status": "SUCCESS", "username": uname, "token_version": new_ver, "must_change_password": True}


@router.get("/api/v1/institute-admin/departments")
def list_governance_departments(_admin: Dict[str, Any] = Depends(require_institute_admin)):
    depts = _db_list_departments()
    return {"status": "SUCCESS", "departments": depts}


@router.post("/api/v1/institute-admin/departments")
def upsert_governance_department(
    req: DepartmentCreateRequest,
    admin_actor: Dict[str, Any] = Depends(require_institute_admin),
):
    import audit_log as _al

    if not req.dept_code.strip() or not req.dept_name.strip():
        raise HTTPException(status_code=400, detail="dept_code and dept_name are required.")
    dept = _db_upsert_department(req.dept_code, req.dept_name, is_active=req.is_active)
    try:
        _al.append_audit_event(
            "DEPARTMENT_UPDATED",
            {"actor": admin_actor["username"], "dept_code": dept["dept_code"], "dept_name": dept["dept_name"]},
        )
    except Exception as audit_exc:
        logger.warning("Audit append failed in institute_admin governance action: %s", audit_exc)
    return {"status": "SUCCESS", "department": dept}


@router.delete("/api/v1/institute-admin/departments/{dept_code}")
def delete_governance_department(
    dept_code: str,
    admin_actor: Dict[str, Any] = Depends(require_institute_admin),
):
    import audit_log as _al

    code = dept_code.strip().upper()
    ok = _db_delete_department(code)
    if not ok:
        raise HTTPException(status_code=404, detail=f"Department '{code}' not found.")
    try:
        _al.append_audit_event("DEPARTMENT_DELETED", {"actor": admin_actor["username"], "dept_code": code})
    except Exception as audit_exc:
        logger.warning("Audit append failed in institute_admin governance action: %s", audit_exc)
    return {"status": "SUCCESS", "dept_code": code, "deleted": True}


@router.get("/api/v1/institute-admin/subject-assignments")
def list_teacher_subject_assignments(
    username: Optional[str] = None,
    _admin: Dict[str, Any] = Depends(require_institute_admin),
):
    items = _db_list_subject_assignments(username=username)
    return {"status": "SUCCESS", "assignments": items}


@router.post("/api/v1/institute-admin/subject-assignments")
def create_teacher_subject_assignment(
    req: SubjectAssignmentCreateRequest,
    admin_actor: Dict[str, Any] = Depends(require_institute_admin),
):
    import audit_log as _al

    if not req.username.strip() or not req.dept_code.strip() or not req.subject_name.strip():
        raise HTTPException(status_code=400, detail="username, dept_code, and subject_name are required.")
    row = _db_create_subject_assignment(
        username=req.username,
        dept_code=req.dept_code,
        subject_name=req.subject_name,
        semester=req.semester,
        assigned_by=admin_actor["username"],
    )
    try:
        _al.append_audit_event(
            "TEACHER_SUBJECT_ASSIGNED",
            {
                "actor": admin_actor["username"],
                "teacher": row["username"],
                "dept_code": row["dept_code"],
                "subject_name": row["subject_name"],
                "semester": row["semester"],
            },
        )
    except Exception as audit_exc:
        logger.warning("Audit append failed in institute_admin governance action: %s", audit_exc)
    return {"status": "SUCCESS", "assignment": row}


@router.delete("/api/v1/institute-admin/subject-assignments/{assignment_id}")
def delete_teacher_subject_assignment(
    assignment_id: str,
    admin_actor: Dict[str, Any] = Depends(require_institute_admin),
):
    import audit_log as _al

    ok = _db_delete_subject_assignment(assignment_id)
    if not ok:
        raise HTTPException(status_code=404, detail=f"Assignment '{assignment_id}' not found.")
    try:
        _al.append_audit_event("TEACHER_SUBJECT_UNASSIGNED", {"actor": admin_actor["username"], "assignment_id": assignment_id})
    except Exception as audit_exc:
        logger.warning("Audit append failed in institute_admin governance action: %s", audit_exc)
    return {"status": "SUCCESS", "assignment_id": assignment_id, "deleted": True}


@router.get("/api/v1/institute-admin/catalog-subjects")
def list_catalog_subjects(
    dept_codes: Optional[str] = None,
    semesters: Optional[str] = None,
    admin_actor: Dict[str, Any] = Depends(require_institute_admin),
):
    dept_list = [d.strip() for d in str(dept_codes or "").split(",") if d.strip()] if dept_codes else None
    sem_list = [s.strip() for s in str(semesters or "").split(",") if s.strip()] if semesters else None
    items = _db_list_catalog_subjects(dept_codes=dept_list, semesters=sem_list)
    return {"subjects": items, "count": len(items)}


@router.post("/api/v1/institute-admin/catalog-subjects")
def create_catalog_subject(
    req: CatalogSubjectCreateRequest,
    admin_actor: Dict[str, Any] = Depends(require_institute_admin),
):
    import audit_log as _al

    created = _db_create_catalog_subject(
        dept_code=req.dept_code,
        year_label=req.year_label,
        semester=req.semester,
        subject_code=req.subject_code,
        subject_name=req.subject_name,
    )
    try:
        _al.append_audit_event(
            "CATALOG_SUBJECT_ADDED",
            {
                "actor": admin_actor["username"],
                "subject_id": created["id"],
                "dept_code": created["dept_code"],
                "semester": created["semester"],
                "subject_name": created["subject_name"],
            },
        )
    except Exception as audit_exc:
        logger.warning("Audit append failed in institute_admin governance action: %s", audit_exc)
    return {"status": "SUCCESS", "subject": created}


@router.delete("/api/v1/institute-admin/catalog-subjects/{subject_id}")
def delete_catalog_subject(
    subject_id: str,
    admin_actor: Dict[str, Any] = Depends(require_institute_admin),
):
    import audit_log as _al

    ok = _db_delete_catalog_subject(subject_id)
    if not ok:
        raise HTTPException(status_code=404, detail=f"Catalog subject '{subject_id}' not found.")
    try:
        _al.append_audit_event(
            "CATALOG_SUBJECT_DELETED",
            {"actor": admin_actor["username"], "subject_id": subject_id},
        )
    except Exception as audit_exc:
        logger.warning("Audit append failed in institute_admin governance action: %s", audit_exc)
    return {"status": "SUCCESS", "id": subject_id, "deleted": True}


@router.post("/api/v1/institute-admin/subject-assignments/bulk")
def bulk_save_teacher_subject_assignments(
    req: BulkSubjectAssignmentsRequest,
    admin_actor: Dict[str, Any] = Depends(require_institute_admin),
):
    import audit_log as _al

    res = _db_bulk_replace_subject_assignments(
        username=req.username,
        assignments=[a.model_dump() for a in req.assignments],
        replace_for_selected_scopes=req.replace_for_selected_scopes,
        selected_scopes=[s.model_dump() for s in req.selected_scopes],
        assigned_by=admin_actor["username"],
    )
    try:
        _al.append_audit_event(
            "TEACHER_SUBJECT_SCOPE_UPDATED",
            {
                "actor": admin_actor["username"],
                "target_teacher": res["username"],
                "created_count": res["created_count"],
                "removed_count": res["removed_count"],
                "total_active_assignments": res["total_active_assignments"],
                "selected_scopes": [f"{s.dept_code}:{_normalize_semester_label(s.semester)}" for s in req.selected_scopes],
            },
        )
    except Exception as audit_exc:
        logger.warning("Audit append failed in institute_admin governance action: %s", audit_exc)
    return {"status": "SUCCESS", **res}


@router.get("/api/v1/institute-admin/audit-logs")
def get_institute_audit_logs(
    role: Optional[str] = None,
    actor: Optional[str] = None,
    event_type: Optional[str] = None,
    job_id: Optional[str] = None,
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    q: Optional[str] = None,
    page: int = 1,
    page_size: int = 25,
    _admin: Dict[str, Any] = Depends(require_institute_admin),
):
    entries = _read_all_audit_entries_for_admin(limit=500)
    filtered = _filter_audit_entries(entries, role=role, actor=actor, event_type=event_type, job_id=job_id, date_from=date_from, date_to=date_to, q=q)
    eff_page = max(1, int(page or 1))
    eff_size = max(1, min(200, int(page_size or 25)))
    start = (eff_page - 1) * eff_size
    return {
        "status": "SUCCESS",
        "logs": filtered[start:start + eff_size],
        "total": len(filtered),
        "page": eff_page,
        "page_size": eff_size,
        **_get_cloud_sync_status(),
    }


@router.get("/api/v1/institute-admin/audit-logs/verify")
def verify_institute_audit_chain(_admin: Dict[str, Any] = Depends(require_institute_admin)):
    """Executes fail-closed audit chain & HMAC verification (PostgreSQL authoritative when active, else local JSONL)."""
    import audit_log as _al

    if _al._get_pg_pool() is not None:
        cloud_res = _al.verify_cloud_audit_logs()
        pg_total = int(cloud_res.get("total_entries") or 0)
        if not cloud_res.get("valid"):
            return {
                "valid": False,
                "total_entries": pg_total,
                "broken_index": cloud_res.get("broken_index") or 1,
                "detail": str(cloud_res.get("detail") or "PostgreSQL audit chain verification failed."),
                "cloud_verification": cloud_res,
            }
        return {
            "valid": True,
            "total_entries": pg_total,
            "broken_index": None,
            "detail": f"Chain Verified ({pg_total} Entries, 0 Tampered)",
            "cloud_verification": cloud_res,
        }

    log_path = _al.DEFAULT_AUDIT_LOG_PATH
    total_entries = 0
    if os.path.exists(log_path):
        with open(log_path, "r", encoding="utf-8") as fh:
            total_entries = sum(1 for ln in fh if ln.strip())

    try:
        _al.verify_audit_log(log_path, fail_on_missing=True)
        cloud_res = _al.verify_cloud_audit_logs()
        if cloud_res.get("checked") and not cloud_res.get("valid"):
            return {
                "valid": False,
                "total_entries": total_entries,
                "broken_index": cloud_res.get("broken_index") or 1,
                "detail": str(cloud_res.get("detail") or "Cloud audit chain verification failed."),
                "cloud_verification": cloud_res,
            }
        return {
            "valid": True,
            "total_entries": total_entries,
            "broken_index": None,
            "detail": f"Chain Verified ({total_entries} Entries, 0 Tampered)",
            "cloud_verification": cloud_res,
        }
    except ValueError as err:
        m = re.search(r"at line (\d+)", str(err))
        broken_idx = int(m.group(1)) if m else 1
        return {
            "valid": False,
            "total_entries": total_entries,
            "broken_index": broken_idx,
            "detail": str(err),
        }


@router.get("/api/v1/institute-admin/audit-logs/export")
def export_institute_audit_logs_csv(
    role: Optional[str] = None,
    actor: Optional[str] = None,
    event_type: Optional[str] = None,
    job_id: Optional[str] = None,
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    q: Optional[str] = None,
    _admin: Dict[str, Any] = Depends(require_institute_admin),
):
    import csv as _csv
    import audit_log as _al

    entries = _read_all_audit_entries_for_admin(limit=500)
    filtered = _filter_audit_entries(entries, role=role, actor=actor, event_type=event_type, job_id=job_id, date_from=date_from, date_to=date_to, q=q)
    buf = io.StringIO()
    writer = _csv.writer(buf)
    writer.writerow(["timestamp", "event_type", "role", "actor", "job_id", "entry_hash", "prev_hash", "details"])
    for item in filtered:
        safe_details = _al.sanitize_audit_export_value(item.get("details") or {})
        writer.writerow([
            item.get("timestamp", ""),
            item.get("event_type", ""),
            item.get("role", ""),
            item.get("actor", ""),
            item.get("job_id", ""),
            item.get("entry_hash", ""),
            item.get("prev_hash", ""),
            json.dumps(safe_details, sort_keys=True),
        ])
    return Response(
        content=buf.getvalue().encode("utf-8"),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="securestamp_audit_compliance.csv"'},
    )


@router.get("/api/v1/institute-admin/stations-forensics")
def get_institute_stations_and_forensics(_admin: Dict[str, Any] = Depends(require_institute_admin)):
    """Read-only Print Station job telemetry and Forensic Backtracking summary (zero question text)."""
    from fingerprinting import fingerprint_registry as _fp_reg

    jobs = _db_list_all_print_jobs()
    with rt._LIVE_PRINT_LOCK:
        live_snap = {k: dict(v) for k, v in rt._LIVE_PRINT_PROGRESS.items()}

    station_jobs: List[Dict[str, Any]] = []
    for j in jobs:
        jid = j["job_id"]
        live = live_snap.get(jid) or {}
        station_jobs.append({
            "job_id": jid,
            "exam_title": j.get("exam_title") or "",
            "assigned_operator": j.get("assigned_operator") or "",
            "status": str(live.get("status") or j.get("status") or "pending"),
            "copies_completed": int(live.get("copies_completed") if live else j.get("copies_confirmed") or 0),
            "copies_requested": int(j.get("copies") or 1),
            "printer_name": str(live.get("printer_name") or ""),
            "batch_id": str(live.get("batch_id") or j.get("locked_batch_id") or ""),
            "attempt_number": int(live.get("attempt_number") or 1),
            "ram_watchdog": live.get("ram_watchdog"),
            "created_at": j.get("created_at"),
            "completed_at": j.get("completed_at"),
        })

    investigations_raw = _fp_reg.list_forensic_investigations(limit=50, db_path=rt.VAULT_DB_PATH)
    investigations = [
        {
            "investigation_id": inv.get("investigation_id"),
            "original_filename": inv.get("original_filename"),
            "file_type": inv.get("file_type"),
            "verification_status": inv.get("verification_status"),
            "confidence_score": float(inv.get("confidence_score") or 0.0),
            "matched_batch_id": inv.get("matched_batch_id"),
            "matched_fingerprint_id": inv.get("matched_fingerprint_id"),
            "investigator_id": inv.get("investigator_id"),
            "created_at": inv.get("created_at"),
        }
        for inv in investigations_raw
    ]
    return {
        "status": "SUCCESS",
        "station_jobs": station_jobs,
        "investigations": investigations,
    }


@router.get("/api/v1/setup-checklist")
def get_setup_checklist(actor: Dict[str, Any] = Depends(require_station_approver)):
    """
    Live 9-step exam/pilot setup checklist and Pilot Mode detector for Institute Admin & COE.
    Returns counts and status flags ONLY — never exposes passwords, keys, or question plaintext.
    """
    import audit_log as _al
    from backend.app.services.accounts_inventory import collect_accounts_report

    _ensure_rbac_sqlite_tables()
    inv = collect_accounts_report(db_path=rt.VAULT_DB_PATH)
    accounts = inv.get("accounts") or []
    active_roles = {str(a.get("role") or "").upper() for a in accounts if a.get("is_active")}
    approver_count = sum(
        1 for a in accounts
        if a.get("is_active") and str(a.get("role") or "").upper() in ("COE", "INSTITUTE_ADMIN")
    )
    pilot_accounts = [a["username"] for a in accounts if a.get("is_pilot")]
    accounts_done = (
        "COE" in active_roles
        and "TEACHER" in active_roles
        and "PRINT_OPERATOR" in active_roles
        and approver_count >= 2
    )

    depts = _db_list_departments()
    subjects = _db_list_catalog_subjects()
    assignments = _db_list_subject_assignments()
    curriculum_done = len(depts) > 0 and len(subjects) > 0 and len(assignments) > 0

    stations = _db_list_stations(active_only=False)
    pending_or_active_stations = [
        s for s in stations if str(s.get("status") or "").upper() in ("PENDING_APPROVAL", "ACTIVE")
    ]
    active_stations = [s for s in stations if str(s.get("status") or "").upper() == "ACTIVE"]

    vault_q_count = 0
    try:
        v_summary = _blind_vault_counts_summary()
        vault_q_count = int(v_summary.get("total_questions") or v_summary.get("total") or 0)
    except Exception:
        vault_q_count = 0
    if vault_q_count == 0:
        conn = connect_sqlite(rt.VAULT_DB_PATH)
        try:
            for tbl in ("encrypted_questions", "questions"):
                try:
                    row = conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()
                    if row and int(row[0] or 0) > 0:
                        vault_q_count = int(row[0] or 0)
                        break
                except Exception:
                    continue
        finally:
            conn.close()

    presets = _db_list_presets()
    custom_or_saved_bp = [p for p in presets if not p.get("is_system_preset")]
    blueprint_done = len(custom_or_saved_bp) > 0

    jobs = _db_list_all_print_jobs()
    completed_jobs = [j for j in jobs if str(j.get("status") or "").lower() in ("completed", "done")]

    audit_entries_count = 0
    audit_valid = False
    if _al._get_pg_pool() is not None:
        cloud_res = _al.verify_cloud_audit_logs()
        audit_entries_count = int(cloud_res.get("total_entries") or 0)
        audit_valid = bool(cloud_res.get("valid")) and audit_entries_count >= 1
    else:
        log_path = _al.DEFAULT_AUDIT_LOG_PATH
        if os.path.exists(log_path):
            with open(log_path, "r", encoding="utf-8") as fh:
                audit_entries_count = sum(1 for ln in fh if ln.strip())
            if audit_entries_count >= 1:
                try:
                    _al.verify_audit_log(log_path, fail_on_missing=True)
                    audit_valid = True
                except Exception:
                    audit_valid = False

    steps = [
        {
            "id": "accounts",
            "order": 1,
            "title": "Create Role Accounts",
            "done": accounts_done,
            "detail": f"Active approvers: {approver_count}, total accounts: {len(accounts)}",
            "what_this_does": "Provisions distinct COE, Approver, Teacher, and Print Operator accounts with Separation of Duties.",
            "what_you_see": "Every created user appears in People & Access Control with forced first-login password rotation.",
            "try_to_break": "Try creating a 6-character password or reusing a username across two roles — server rejects both (400 / 409).",
            "suggested_tab": {"INSTITUTE_ADMIN": "people", "COE": "operators"}.get(_canonical_role(actor.get("role")), "people"),
        },
        {
            "id": "curriculum",
            "order": 2,
            "title": "Set Up Department & Assign Teacher",
            "done": curriculum_done,
            "detail": f"{len(depts)} depts · {len(subjects)} subjects · {len(assignments)} teacher assignments",
            "what_this_does": "Scoping binds teachers exclusively to their assigned subjects so cross-subject uploads fail closed.",
            "what_you_see": "Teacher's upload selector pre-fills only their authorized department and subject.",
            "try_to_break": "Sign in as a teacher without a subject assignment or upload under an unassigned subject -> 403.",
            "suggested_tab": "departments",
        },
        {
            "id": "station_proposed",
            "order": 3,
            "title": "Generate & Propose Station Public Key",
            "done": len(pending_or_active_stations) > 0,
            "detail": f"{len(pending_or_active_stations)} proposed/active station(s)",
            "what_this_does": "Operator generates ML-KEM-768 + Ed25519 keys on the Print Station PC; COE proposes ONLY the public bundle.",
            "what_you_see": "Station enters PENDING_APPROVAL with a 64-hex SHA-256 fingerprint and 24h expiry window.",
            "try_to_break": "Paste any JSON containing secret_key or wrapped_sk — both UI and server reject it (400).",
            "suggested_tab": "stations",
        },
        {
            "id": "station_approved",
            "order": 4,
            "title": "Second-Person Approve Print Station",
            "done": len(active_stations) > 0,
            "detail": f"{len(active_stations)} ACTIVE station(s)",
            "what_this_does": "A different COE or Institute Admin verifies the 64-hex fingerprint out-of-band and confirms with password re-entry.",
            "what_you_see": "Station transitions to ACTIVE so newly vaulted questions wrap DEKs for that station.",
            "try_to_break": "Try approving with the proposer account or changing 1 hex char of the fingerprint -> 403 / 400.",
            "suggested_tab": "stations",
        },
        {
            "id": "questions_vaulted",
            "order": 5,
            "title": "Upload & Blind-Vault Questions",
            "done": vault_q_count > 0,
            "detail": f"{vault_q_count} encrypted ciphertext question(s) in vault",
            "what_this_does": "Teacher segments papers, resolves duplicates, and encrypts questions under AES-256-GCM + ML-KEM-768.",
            "what_you_see": "Teacher Step 3 confirmation banner; Institute Admin & COE never see question plaintext.",
            "try_to_break": "Try vaulting unresolved duplicates -> 409 Duplicate Gate Blocked.",
            "suggested_tab": "vault",
        },
        {
            "id": "blueprint_saved",
            "order": 6,
            "title": "Save Examination Blueprint",
            "done": blueprint_done,
            "detail": f"{len(custom_or_saved_bp)} saved custom/subject blueprint(s)",
            "what_this_does": "Locks marks distribution, sections, and difficulty percentages into a canonical pattern hash.",
            "what_you_see": "Saved blueprint appears as an assignable exam pattern in Edge Print Node.",
            "try_to_break": "Modify difficulty percentages away from 100% — builder prevents dispatch.",
            "suggested_tab": "blueprint",
        },
        {
            "id": "job_created",
            "order": 7,
            "title": "Create & Sign Print Job",
            "done": len(jobs) > 0,
            "detail": f"{len(jobs)} print job(s) created",
            "what_this_does": "COE signs an immutable Ed25519 job payload with expiry window assigned to an active Print Operator.",
            "what_you_see": "Job appears in Queued Print Jobs with HMAC/Ed25519 verified badge and expiry timestamp.",
            "try_to_break": "Submit invalid expiry (<15 min) or request more questions than vault stock -> rejected cleanly.",
            "suggested_tab": "edge",
        },
        {
            "id": "job_printed",
            "order": 8,
            "title": "Unlock Station & Complete Print Job",
            "done": len(completed_jobs) > 0,
            "detail": f"{len(completed_jobs)}/{len(jobs)} job(s) completed",
            "what_this_does": "Operator passes workstation/printer readiness checks, unwraps job in RAM, and streams directly to hardware printer.",
            "what_you_see": "Job reaches completed/DONE and any second print attempt returns 409 Conflict.",
            "try_to_break": "Attempt a second print on the completed job or turn on Emergency Freeze -> blocked.",
            "suggested_tab": "queue",
        },
        {
            "id": "audit_verified",
            "order": 9,
            "title": "Verify Hash-Chained Audit Log",
            "done": audit_valid,
            "detail": f"{audit_entries_count} audit entry/entries ({'VALID' if audit_valid else 'UNVERIFIED'})",
            "what_this_does": "Verifies SHA-256 hash chaining, sequence continuity, and HMAC head anchor across all actions.",
            "what_you_see": "Green verified chain status with zero tampered or missing sequence entries.",
            "try_to_break": "Run Audit Verify before and after cleanup; any external edit to an audit row breaks verification.",
            "suggested_tab": "audit",
        },
    ]

    completed_count = sum(1 for s in steps if s["done"])
    return {
        "status": "SUCCESS",
        "pilot_mode": {
            "active": len(pilot_accounts) > 0,
            "pilot_count": len(pilot_accounts),
            "total_accounts": len(accounts),
        },
        "progress": {
            "completed": completed_count,
            "total": len(steps),
            "percent": round((completed_count / len(steps)) * 100),
        },
        "steps": steps,
    }

