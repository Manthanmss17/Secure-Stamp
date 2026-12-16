"""Authentication, session cookie lifecycle, refresh rotation, and login router."""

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
    _check_pwchange_ip_rate_limit,
    _clear_auth_cookies,
    _clear_login_failures,
    _enforce_role_guard,
    _ensure_not_operator_token,
    _extract_auth_token_with_source,
    _extract_operator_token,
    _record_consumed_refresh_jti,
    _record_login_failure,
    _record_pwchange_ip_failure,
    _revoke_refresh_family_on_reuse,
    _set_auth_cookies,
    _validate_user_access_window,
    _verify_csrf_origin_and_token,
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
    _db_change_user_password,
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
    _db_record_user_login,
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


@router.get("/api/v1/auth/me")
def get_authenticated_me(actor: Dict[str, Any] = Depends(require_authenticated_actor)):
    """Returns server-verified session identity and role."""
    return {
        "status": "SUCCESS",
        "username": actor["username"],
        "full_name": actor.get("full_name", actor["username"]),
        "role": actor["role"],
        "department_code": actor.get("department_code", ""),
        "must_change_password": bool(actor.get("must_change_password", False)),
    }


@router.post("/api/v1/auth/institute-admin/login")
@router.post("/api/v1/auth/login")
def governance_portal_login(req: InstituteAuthLoginRequest, request: Request, response: Response):
    """Authenticates INSTITUTE_ADMIN or provisioned COE/TEACHER/PRINT_OPERATOR accounts with rate-limiting, Argon2id rehash, and HttpOnly cookie session."""
    import audit_log as _al

    _ensure_rbac_sqlite_tables()
    uname = (req.username or "").strip().lower()
    if not uname or not req.password:
        raise HTTPException(status_code=400, detail="Username and password are required.")
    _check_login_rate_limit(request, uname)

    u_row = _db_get_institute_user(uname)
    if not u_row:
        # Fallback for print_operators created strictly via COE legacy path
        op = rt.db_get_operator(uname)
        op_hash = op.get("password_hash", "") if op else ""
        if op and verify_operator_password(req.password, op_hash):
            if not op.get("active", False):
                raise HTTPException(status_code=403, detail="Account is deactivated. Institute Admin reactivation required.")
            if req.expected_role and _canonical_role(req.expected_role) != "PRINT_OPERATOR":
                raise HTTPException(status_code=403, detail="Role mismatch for this portal.")
            _clear_login_failures(request, uname)
            _db_record_user_login(uname)
            if needs_password_rehash(op_hash):
                _db_rehash_user_password(uname, req.password, update_operator=True, update_institute_user=False)
            op_tok_ver = int(op.get("token_version") or 1)
            tok = create_operator_token(uname, op.get("full_name", uname), token_version=op_tok_ver)
            _set_auth_cookies(response, tok, request=request)
            return {
                "status": "SUCCESS",
                "access_token": tok,
                "token_type": "bearer",
                "role": "PRINT_OPERATOR",
                "username": uname,
                "full_name": op.get("full_name", uname),
                "department_code": "PRINT_ROOM",
                "must_change_password": bool(op.get("must_change_password", False)),
            }
        _record_login_failure(request, uname)
        raise HTTPException(status_code=401, detail="Invalid username or password.")

    stored_hash = u_row.get("password_hash", "")
    if not verify_operator_password(req.password, stored_hash):
        _record_login_failure(request, uname)
        raise HTTPException(status_code=401, detail="Invalid username or password.")

    canon_role = _canonical_role(u_row.get("role"))
    if req.expected_role and _canonical_role(req.expected_role) != canon_role:
        raise HTTPException(status_code=403, detail=f"Account role '{canon_role}' cannot sign in as '{req.expected_role}'.")

    _validate_user_access_window(u_row, token_claims=None)
    _clear_login_failures(request, uname)
    _db_record_user_login(uname)

    token_role = "operator" if canon_role == "PRINT_OPERATOR" else canon_role
    if canon_role == "PRINT_OPERATOR":
        op = rt.db_get_operator(uname)
        if op is not None and not op.get("active", False):
            raise HTTPException(status_code=403, detail="Print Operator account is locked/deactivated. Institute Admin reactivation required.")
    else:
        op = None

    if needs_password_rehash(stored_hash):
        _db_rehash_user_password(
            uname,
            req.password,
            update_operator=(op is not None),
            update_institute_user=True,
        )

    token = create_role_token(
        username=uname,
        role=token_role,
        full_name=u_row.get("full_name", uname),
        token_version=int(u_row.get("token_version") or 1),
    )
    _set_auth_cookies(response, token, request=request)
    try:
        _al.append_audit_event(
            "INSTITUTE_PORTAL_LOGIN" if canon_role == "INSTITUTE_ADMIN" else "USER_LOGIN_SUCCESS",
            {"actor": uname, "role": canon_role},
        )
    except Exception as exc:
        logger.warning("Audit append failed on login (%s): %s", uname, exc)

    return {
        "status": "SUCCESS",
        "access_token": token,
        "token_type": "bearer",
        "role": canon_role,
        "username": uname,
        "full_name": u_row.get("full_name", uname),
        "department_code": u_row.get("department_code", ""),
        "token_version": int(u_row.get("token_version") or 1),
        "must_change_password": bool(u_row.get("must_change_password", False)),
    }


@router.post("/api/v1/auth/refresh")
def refresh_authenticated_session(
    request: Request,
    response: Response,
    actor: Dict[str, Any] = Depends(require_authenticated_actor),
):
    """Rotates an active authenticated session into a fresh JWT + CSRF cookie and marks old JTI consumed."""
    uname = actor["username"].strip().lower()
    canon_role = _canonical_role(actor.get("role"))
    tok_role = "operator" if canon_role == "PRINT_OPERATOR" else canon_role
    old_claims = actor.get("_claims") or {}
    old_jti = str(old_claims.get("jti") or "")
    family_id = str(old_claims.get("family_id") or uuid.uuid4().hex)
    if old_jti:
        _record_consumed_refresh_jti(old_jti, uname, family_id)
    u_row = _db_get_institute_user(uname)
    tok_ver = int((u_row or {}).get("token_version") or 1)
    new_tok = create_role_token(
        username=uname,
        role=tok_role,
        full_name=actor.get("full_name", uname),
        token_version=tok_ver,
        family_id=family_id,
    )
    _set_auth_cookies(response, new_tok, request=request)
    return {
        "status": "SUCCESS",
        "access_token": new_tok,
        "token_type": "bearer",
        "role": canon_role,
        "username": uname,
        "full_name": actor.get("full_name", uname),
        "department_code": actor.get("department_code", ""),
        "token_version": tok_ver,
    }


@router.post("/api/v1/auth/logout")
def logout_authenticated_session(
    request: Request,
    response: Response,
    authorization: Optional[str] = Header(None, alias="Authorization"),
    x_operator_token: Optional[str] = Header(None, alias="X-Operator-Token"),
):
    """Clears HttpOnly session/CSRF cookies and revokes current tokens/family server-side."""
    tok, used_cookie = _extract_auth_token_with_source(authorization, x_operator_token, request=request)
    _verify_csrf_origin_and_token(request, used_cookie=used_cookie)
    if tok:
        try:
            claims = decode_role_token(tok)
            uname = str(claims.get("username") or "").strip().lower()
            _record_consumed_refresh_jti(str(claims.get("jti") or ""), uname, str(claims.get("family_id") or ""))
            if claims.get("family_id"):
                _revoke_refresh_family_on_reuse(uname, str(claims.get("family_id")))
            else:
                existing = _db_get_institute_user(uname)
                if existing is not None:
                    existing["token_version"] = int(existing.get("token_version") or 1) + 1
                    _db_upsert_institute_user(existing)
        except Exception as exc:
            logger.warning("Logout token revocation note: %s", exc)
    _clear_auth_cookies(response)
    return {"status": "SUCCESS", "logged_out": True}


@router.post("/api/v1/auth/change-password")
def change_authenticated_password(
    req: ChangePasswordRequest,
    request: Request,
    response: Response,
    actor: Dict[str, Any] = Depends(require_authenticated_actor),
):
    """Verify current password, enforce strong policy, rotate Argon2id hash, and revoke active sessions/refresh families."""
    import audit_log as _al

    uname = str(actor.get("username") or "").strip().lower()
    _check_login_rate_limit(request, f"pwchange:{uname}")
    _check_pwchange_ip_rate_limit(request)

    u_row = _db_get_institute_user(uname)
    op_row = rt.db_get_operator(uname) if u_row is None else None
    stored_hash = (u_row or op_row or {}).get("password_hash") or ""
    if not stored_hash or not verify_operator_password(req.current_password, stored_hash):
        _record_login_failure(request, f"pwchange:{uname}")
        _record_pwchange_ip_failure(request)
        raise HTTPException(status_code=401, detail="Invalid credentials.")
    _clear_login_failures(request, f"pwchange:{uname}")

    cleaned_new = (req.new_password or "").strip()
    if len(cleaned_new) < 12:
        raise HTTPException(status_code=400, detail="New password must be at least 12 non-whitespace characters.")
    if uname and uname in req.new_password.lower():
        raise HTTPException(status_code=400, detail="New password must not contain or equal your username.")
    if "pilot" in req.new_password.lower():
        raise HTTPException(status_code=400, detail="New password must not contain reserved 'pilot' patterns.")
    if (
        _sec_cfg.is_weak_or_placeholder(req.new_password)
        or cleaned_new.lower() in {"123456789012", "password1234", "qwerty123456"}
    ):
        raise HTTPException(status_code=400, detail="New password must not use a known default or placeholder value.")
    if req.new_password == req.current_password:
        raise HTTPException(status_code=400, detail="New password must differ from current password.")

    new_hash = hash_operator_password(req.new_password)
    new_ver = _db_change_user_password(uname, new_hash)
    claims = actor.get("_claims") or {}
    if claims.get("jti"):
        _record_consumed_refresh_jti(str(claims["jti"]), uname, str(claims.get("family_id") or ""))
    if claims.get("family_id"):
        _revoke_refresh_family_on_reuse(uname, str(claims["family_id"]), bump_token_version=False)
    _clear_auth_cookies(response)
    try:
        _al.append_audit_event("USER_PASSWORD_CHANGED", {"actor": uname, "token_version": new_ver})
    except Exception as exc:
        logger.warning("Audit log warning on password change (%s): %s", uname, exc)
    return {"status": "SUCCESS", "username": uname, "token_version": new_ver, "must_change_password": False}


@router.post("/api/v1/operator/login")
def operator_login(req: OperatorLoginRequest, request: Request, response: Response):
    """Authenticate a Print Operator with rate-limiting and transparent Argon2id rehash."""
    uname = (req.username or "").strip().lower()
    _check_login_rate_limit(request, uname)
    op = rt.db_get_operator(uname)
    if not op:
        _record_login_failure(request, uname)
        raise HTTPException(status_code=401, detail="Invalid operator username or password.")
    if not op.get("active", False):
        raise HTTPException(status_code=403, detail="Print Operator account is locked/deactivated. Institute Admin reactivation required.")
    stored_hash = op.get("password_hash", "")
    if not verify_operator_password(req.password or "", stored_hash):
        _record_login_failure(request, uname)
        raise HTTPException(status_code=401, detail="Invalid operator username or password.")
    _clear_login_failures(request, uname)
    _db_record_user_login(uname)
    u_row = _db_get_institute_user(uname)
    tok_ver = int(op.get("token_version") or 1)
    if u_row is not None:
        _validate_user_access_window(u_row, token_claims=None)
        tok_ver = max(tok_ver, int(u_row.get("token_version") or 1))
    must_change = bool(op.get("must_change_password")) or bool((u_row or {}).get("must_change_password"))
    if needs_password_rehash(stored_hash):
        _db_rehash_user_password(
            uname,
            req.password or "",
            update_operator=True,
            update_institute_user=(u_row is not None),
        )
    token = create_operator_token(op["username"], op.get("full_name", op["username"]), token_version=tok_ver)
    _set_auth_cookies(response, token, request=request)
    return {
        "status": "SUCCESS",
        "access_token": token,
        "token_type": "bearer",
        "role": "operator",
        "username": op["username"],
        "full_name": op.get("full_name", op["username"]),
        "must_change_password": must_change,
    }

