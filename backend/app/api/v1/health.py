"""Health, liveness, readiness, job status, entropy & security logs router."""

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


@router.get("/")
def read_root():
    return {
        "system": "Project SecureStamp - Central Vault Server",
        "status": "ONLINE",
        "architecture": "Zero-Trust / Blind Server"
    }


@router.get("/api/v1/health")
def health_check():
    """Health & live Supabase cloud synchronization status endpoint."""
    return {
        "system": "Project SecureStamp - Central Vault Server",
        "status": "ONLINE",
        "architecture": "Zero-Trust / Blind Server",
        **rt.get_cloud_sync_status(refresh=True),
    }


@router.get("/api/v1/health/live")
def health_liveness():
    """Container/orchestrator liveness probe (always fast, zero DB lock)."""
    return {"status": "alive", "service": "securestamp-api"}


@router.get("/api/v1/health/ready")
def health_readiness():
    """Readiness probe: validates required secrets and writable DB pool / SQLite WAL."""
    try:
        _sec_cfg.validate_boot_secrets()
        check_database_readiness(rt.VAULT_DB_PATH)
    except Exception as exc:
        logger.error("Readiness probe failed: %s", exc)
        raise HTTPException(status_code=503, detail="Service not ready.")
    return {"status": "ready", "database": "ok"}


@router.get("/api/v1/health/time")
def get_signed_server_time(
    nonce: Optional[str] = None,
    _actor: Dict[str, Any] = Depends(require_authenticated_actor),
):
    """Return an Ed25519-signed UTC server timestamp for station clock-skew enforcement."""
    import job_spec as _job_spec_mod

    clean_nonce = (nonce or "").strip() or None
    if clean_nonce is not None and not re.fullmatch(r"[A-Za-z0-9_.-]{4,128}", clean_nonce):
        raise HTTPException(status_code=400, detail="Invalid timestamp nonce format.")
    return _job_spec_mod.sign_server_timestamp(clean_nonce)


@router.get("/api/v1/jobs/{task_id}")
def get_background_job_status(
    task_id: str,
    actor: Dict[str, Any] = Depends(require_authenticated_actor),
):
    """Polls bounded background worker task status (owner or COE only)."""
    rec = get_background_task_status(task_id, db_path=rt.VAULT_DB_PATH)
    if not rec:
        raise HTTPException(status_code=404, detail=f"Background task '{task_id}' not found.")
    owner = str(rec.get("owner_username") or "").strip().lower()
    if owner and owner != actor["username"].strip().lower() and _canonical_role(actor.get("role")) != "COE":
        raise HTTPException(status_code=403, detail="Forbidden: Background task belongs to another user.")
    return {"status": "SUCCESS", "task": rec}


@router.get("/api/v1/entropy")
def get_entropy(_actor: Dict[str, Any] = Depends(require_authenticated_actor)):
    """Runs multi-round OS CSPRNG + CPU jitter harvester and [check Noise] health validator."""
    from backend.app.services import entropy_selection as _sel
    import audit_log as _al

    seed_buf: Optional[bytearray] = None
    try:
        seed_buf, telemetry = _sel.harvest_and_validate_entropy("API-ENTROPY-CHECK")
    except _sel.NoiseHealthError as nhe:
        try:
            _al.append_audit_event("NOISE_HEALTH_FAILED", {"route": "/api/v1/entropy", "error": str(nhe)})
        except Exception as audit_exc:
            logger.warning("Audit append failed for NOISE_HEALTH_FAILED: %s", audit_exc)
        raise HTTPException(status_code=500, detail=f"[check Noise] failure: {nhe}")
    finally:
        _sel._scrub_bytearray(seed_buf)
        del seed_buf

    logger.info(
        "Entropy Noise Health Check PASS commit=%s H=%.4f mono=%.4f",
        telemetry["seed_commitment"][:16],
        telemetry["shannon_entropy"],
        telemetry["monobit_ratio"],
    )
    return {
        "entropy_seed": telemetry["seed_commitment"],
        "seed_commitment": telemetry["seed_commitment"],
        "shannon_entropy": telemetry["shannon_entropy"],
        "monobit_ratio": telemetry["monobit_ratio"],
        "jitter_unique_deltas": telemetry["jitter_unique_deltas"],
        "noise_check": telemetry["noise_check"],
        "algorithm": "HKDF-SHA256+CPU-JITTER+OS-CSPRNG",
        "sources": ["os.urandom(32)x2", "perf_counter_ns(64)", "HKDF-SHA256"],
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat()
    }


@router.get("/api/v1/security-logs")
def get_security_logs(limit: int = 50, _rbac: Any = Depends(require_coe_or_teacher)):
    """
    Returns live tamper-evident hash-chained security and audit logs
    from Supabase public.audit_logs first, with local JSONL fallback.
    """
    import audit_log
    logs = []
    entries, backend, sync_err = audit_log.fetch_cloud_audit_logs(limit=limit)
    for entry in entries:
        try:
            event = entry.get("event", "EVENT")
            details = entry.get("details", {})
            ts = entry.get("timestamp", "")
            time_str = ""
            if ts:
                try:
                    dt = datetime.datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
                    time_str = dt.strftime("%H:%M:%S")
                except Exception:
                    time_str = str(ts)[:19]

            tag = "AUDIT"
            msg = f"{event}"
            if event == "KEY_PROVISIONED":
                tag = "PROVISION"
                serial = details.get("key_serial", "UNKNOWN")
                drive = details.get("drive_path", "")
                msg = f"Physical USB Key provisioned [Serial: {serial}] -> {drive} (HMAC-SHA256 verified ✓)"
            elif event == "JOB_VERIFIED":
                tag = "SECURITY"
                jid = details.get("job_id", "")
                ks = details.get("key_serial", "")
                msg = f"Tamper-proof HMAC verified for print blueprint {jid} (Key: {ks})"
            elif event == "KEY_ACCEPTED":
                tag = "HARDWARE"
                ks = details.get("key_serial", "")
                msg = f"Canonical ML-KEM-768 Private Key loaded from pendrive [Serial: {ks}]"
            elif event == "QUESTIONS_SELECTED":
                tag = "VAULT"
                qcount = details.get("total_questions", 0)
                qids = details.get("qids", [])
                msg = f"Non-deterministic selection: {qcount} encrypted questions fetched (QIDs: {', '.join(str(q) for q in qids)})"
            elif event == "JOB_CONSUMED":
                tag = "SHREDDER"
                jid = details.get("job_id", "")
                sha = details.get("paper_sha256", "")[:16]
                msg = f"Job marked CONSUMED on USB token: {jid} locked (Paper SHA-256: {sha}...)"
            elif event == "PRINT_OK":
                tag = "PRINT"
                pdf = details.get("pdf_path", "paper.pdf")
                layout = details.get("layout", "autonomous")
                msg = f"Official examination paper generated -> {pdf} ({layout.upper()} layout)"
            elif event == "JOB_REARMED":
                tag = "AUDIT"
                jid = details.get("job_id", "")
                rearmed_by = details.get("rearmed_by", "ADMIN")
                msg = f"Test job re-armed: {jid} reset by {rearmed_by}"
            elif event == "VAULT_INGEST":
                tag = "VAULT"
                subject = details.get("subject", "")
                count = details.get("count", 0)
                msg = f"Encrypted {count} questions for '{subject}' committed to Zero-Knowledge vault"
            elif event == "ENTROPY_GENERATED":
                tag = "SERVER"
                seed_short = details.get("seed", "")[:16]
                msg = f"Physical entropy generated from TRNG jitter: {seed_short}..."
            elif event == "TEST_PAPER_PREVIEW_VIEWED":
                tag = "AUDIT"
                jid = details.get("job_id", "")
                msg = f"Testing-only paper preview opened for {jid} (one-time={details.get('one_time', True)})"
            elif event == "FINGERPRINT_REGISTERED":
                tag = "SECURITY"
                jid = details.get("job_id", "")
                bid = str(details.get("batch_id", ""))[:8]
                msg = f"Batch fingerprint registered for {jid} (Batch: {bid}..., Attempt #{details.get('attempt_number', 1)})"
            elif event == "FORENSIC_TRACE_COMPLETED":
                tag = "AUDIT"
                iid = details.get("investigation_id", "")
                vs = details.get("verification_status", "")
                msg = f"Forensic trace {iid} completed -> {vs} (Score: {details.get('confidence_score', 0)})"
            else:
                tag = "AUDIT"
                msg = f"{event} — {json.dumps(details)}"

            logs.append({
                "id": entry.get("entry_hash", f"{event}-{ts}"),
                "time": time_str or "00:00:00",
                "tag": tag,
                "msg": msg,
                "raw_event": event,
                "entry_hash": entry.get("entry_hash", ""),
                "prev_hash": entry.get("prev_hash", "")
            })
        except Exception:
            continue

    return {
        "status": "SUCCESS",
        "logs": logs,
        "total": len(logs),
        "storage_backend": backend,
        "sync_error": sync_err,
    }

