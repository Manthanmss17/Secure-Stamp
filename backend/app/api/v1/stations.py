"""Two-person print station PKI enrollment and challenge-response router."""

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
    _db_reject_station,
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
from backend.app.services.station_readiness import (
    get_active_station_summary,
    get_station_envelope_coverage,
)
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


def _verify_actor_password_reentry(
    actor: Dict[str, Any],
    password: str,
    request: Request,
    scope: str,
) -> None:
    """Require password re-entry on sensitive station lifecycle actions."""
    uname = str(actor.get("username") or "").strip().lower()
    _check_login_rate_limit(request, f"{scope}:{uname}")
    raw_pwd = str(password or "")
    if not raw_pwd.strip():
        raise HTTPException(status_code=401, detail="Password re-entry is required for this station action.")
    u_row = _db_get_institute_user(uname)
    stored_hash = str((u_row or {}).get("password_hash") or "")
    if not stored_hash or not verify_operator_password(raw_pwd, stored_hash):
        _record_login_failure(request, uname)
        raise HTTPException(status_code=401, detail="Invalid password confirmation.")
    _clear_login_failures(request, uname)


@router.post("/api/v1/admin/stations/enroll")
@router.post("/api/v1/stations/enroll")
def enroll_station_public_key(
    req: StationEnrollRequest,
    request: Request,
    actor: Dict[str, Any] = Depends(require_coe),
):
    """
    D1(B) Station Public-Key Enrollment Proposal:
    - Strictly COE-only (rejects Print Operators, Teachers, Institute Admins).
    - COE web and desktop sessions may propose public bundles; real controls remain
      COE role, distinct second-person approver, typed 64-hex SHA-256 fingerprint,
      password re-entry, 24h expiry, rate limits, and immutable audit trail.
    """
    import audit_log as _al

    if any(v is not None for v in (req.sk, req.secret_key, req.encrypted_sk, req.private_key)):
        raise HTTPException(
            status_code=400,
            detail="D1(B) violation: Server holds public keys only; never upload station private/secret keys.",
        )
    _check_login_rate_limit(request, f"station-enroll:{actor['username']}")
    target_op = (req.operator_username or actor["username"]).strip().lower()
    rec = _db_enroll_station_pubkey(
        station_id=req.station_id,
        operator_username=target_op,
        mlkem_public_key_b64=req.mlkem_public_key_b64,
        enrolled_by=actor["username"],
        station_auth_pubkey_b64=str(req.station_auth_pubkey_b64 or ""),
        status="PENDING_APPROVAL",
    )
    try:
        _al.append_audit_event(
            "STATION_ENROLLMENT_PROPOSED",
            {
                "station_id": rec["station_id"],
                "operator_username": rec["operator_username"],
                "key_id": rec["key_id"],
                "fingerprint_sha256": rec["fingerprint_sha256"],
                "expires_at": rec.get("expires_at"),
                "actor": actor["username"],
            },
        )
    except Exception as exc:
        logger.warning("Audit log warning on station enrollment proposal: %s", exc)
    return {
        "status": "PENDING_APPROVAL",
        "station": rec,
        "requires_second_person_approval": True,
    }


@router.post("/api/v1/admin/stations/{station_id}/approve")
@router.post("/api/v1/stations/{station_id}/approve")
def approve_station_public_key(
    station_id: str,
    req: StationApproveRequest,
    request: Request,
    approver: Dict[str, Any] = Depends(require_station_approver),
):
    """Second-person out-of-band key fingerprint + password confirmation activating a PENDING_APPROVAL station."""
    import audit_log as _al

    _verify_actor_password_reentry(approver, req.password, request, "station-approve")
    rec = _db_approve_station(station_id, approver["username"], req.fingerprint_sha256)
    try:
        _al.append_audit_event(
            "STATION_PUBLIC_KEY_APPROVED",
            {
                "station_id": rec["station_id"],
                "key_id": rec["key_id"],
                "fingerprint_sha256": rec.get("fingerprint_sha256", ""),
                "enrolled_by": rec.get("enrolled_by", ""),
                "approved_by": approver["username"],
            },
        )
    except Exception as exc:
        logger.warning("Audit log warning on station approval: %s", exc)
    station_token = create_station_identity_token(rec["station_id"], rec["operator_username"])
    return {"status": "SUCCESS", "station": rec, "station_token": station_token}


@router.post("/api/v1/admin/stations/{station_id}/reject")
@router.post("/api/v1/stations/{station_id}/reject")
def reject_station_public_key(
    station_id: str,
    req: StationRejectRequest,
    request: Request,
    approver: Dict[str, Any] = Depends(require_station_approver),
):
    """Reject a PENDING_APPROVAL station proposal with mandatory reason and password confirmation."""
    import audit_log as _al

    _verify_actor_password_reentry(approver, req.password, request, "station-reject")
    rej = _db_reject_station(station_id, approver["username"], req.reason)
    try:
        _al.append_audit_event(
            "STATION_ENROLLMENT_REJECTED",
            {
                "station_id": rej["station_id"],
                "key_id": rej.get("key_id", ""),
                "reason": rej.get("reject_reason", ""),
                "rejected_by": approver["username"],
            },
        )
    except Exception as exc:
        logger.warning("Audit log warning on station rejection: %s", exc)
    return {"status": "SUCCESS", "station": rej}


@router.post("/api/v1/operator/station-challenge")
def issue_operator_station_challenge(
    req: StationChallengeRequest,
    op_actor: Dict[str, Any] = Depends(require_operator_auth_only),
):
    """Issues a short-lived single-use challenge nonce for Ed25519 station proof-of-possession."""
    return _issue_station_challenge(req.station_id, op_actor["username"])


@router.get("/api/v1/admin/stations")
@router.get("/api/v1/stations")
def list_enrolled_stations(
    active_only: bool = True,
    actor: Dict[str, Any] = Depends(require_authenticated_actor),
):
    if _canonical_role(actor.get("role")) == "INSTITUTE_ADMIN":
        raise HTTPException(status_code=403, detail="Forbidden: Institute Admin cannot access print station cryptographic keys.")
    stations = _db_list_stations(active_only=active_only)
    summary = get_active_station_summary()
    return {
        "status": "SUCCESS",
        "stations": stations,
        "count": len(stations),
        "active_station_count": summary["active_station_count"],
        "backup_station_recommended": summary["backup_station_recommended"],
    }


@router.get("/api/v1/admin/stations/coverage")
@router.get("/api/v1/stations/coverage")
def get_stations_envelope_coverage(
    topics: Optional[str] = None,
    _coe: Dict[str, Any] = Depends(require_coe),
):
    """COE-only route: Reports per-station D1(B) envelope coverage and Option A re-wrap status."""
    topic_list = [t.strip() for t in (topics or "").split(",") if t.strip()] or None
    return {"status": "SUCCESS", **get_station_envelope_coverage(topic_list)}


@router.post("/api/v1/admin/stations/{station_id}/revoke")
@router.post("/api/v1/stations/{station_id}/revoke")
def revoke_station_public_key(
    station_id: str,
    req: StationRevokeRequest,
    request: Request,
    actor: Dict[str, Any] = Depends(require_station_approver),
):
    import audit_log as _al

    _verify_actor_password_reentry(actor, req.password, request, "station-revoke")
    clean_reason = str(req.reason or "").strip()
    rev = _db_revoke_station(station_id, actor["username"], reason=clean_reason)
    if rev is None:
        raise HTTPException(status_code=404, detail=f"Station '{station_id}' not found.")
    try:
        _al.append_audit_event(
            "STATION_PUBLIC_KEY_REVOKED",
            {"station_id": station_id, "actor": actor["username"], "reason": clean_reason},
        )
    except Exception as exc:
        logger.warning("Audit log warning on station revocation: %s", exc)
    summary = get_active_station_summary()
    return {
        "status": "SUCCESS",
        "station": rev,
        "rewrap_required": True,
        "active_station_count": summary["active_station_count"],
        "backup_station_recommended": summary["backup_station_recommended"],
        "message": (
            f"Station '{station_id}' revoked. Run Option A re-wrap (`scripts/rotate_and_migrate_d1b.py`) "
            "from a remaining healthy ACTIVE station to rotate old question keys out."
        ),
    }

