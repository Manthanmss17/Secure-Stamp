"""Station-only FastAPI router and app (never imported by backend cloud API)."""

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
    _resolve_client_ip,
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
    _record_preview_staged,
    _resolve_safe_out_pdf_path,
    _serve_test_paper_pdf,
    aggregate_inventory_for_topics,
    get_physical_entropy,
    get_vault_topic_difficulty_inventory,
    normalize_difficulty_tier,
    percentages_to_quota,
    resolve_difficulty_quota,
)

import audit_log as _al
from contextlib import asynccontextmanager
from fastapi import FastAPI
from backend.app.core.middleware import configure_app_middleware
from station_agent.print_worker import (
    _build_pdf_job_payload,
    _invoke_silent_print_compat,
    _load_persisted_live_progress,
    _resolve_coe_paper_and_station_settings,
    _run_gdi_stream_worker,
    _select_and_prepare_questions_in_ram,
    _update_live_progress,
    _validate_and_unwrap_operator_job,
)

router = APIRouter()


def _assert_loopback_station_request(request: Request) -> None:
    """Strictly require local loopback socket and reject forwarded/remote clients."""
    if request.headers.get("X-Forwarded-For") or request.headers.get("Forwarded"):
        raise HTTPException(
            status_code=403,
            detail="Forbidden: Proxied requests are disallowed for local station key operations.",
        )
    client_ip = _resolve_client_ip(request)
    if client_ip not in ("127.0.0.1", "::1"):
        raise HTTPException(
            status_code=403,
            detail="Forbidden: Station key setup and RAM session operations require local loopback (127.0.0.1 / ::1).",
        )


@router.get("/api/v1/operator/station/local-info")
def get_station_local_info(
    request: Request,
    operator: Dict[str, Any] = Depends(require_operator_auth_only),
):
    """Return local station public identity metadata and lock/idle state (never secrets)."""
    from station_agent import station_session as _st_sess

    _assert_loopback_station_request(request)
    return _st_sess.get_local_station_info(operator["username"])


@router.post("/api/v1/operator/station/setup")
def setup_station_local_keys(
    req: StationLocalSetupRequest,
    request: Request,
    operator: Dict[str, Any] = Depends(require_operator_auth_only),
):
    """Generate wrapped ML-KEM-768 + Ed25519 station keys locally outside repo."""
    from station_agent import station_session as _st_sess
    import audit_log as _al

    _assert_loopback_station_request(request)
    auth_op = str(operator["username"] or "").strip().lower()
    req_op = str(req.operator_username or auth_op).strip().lower()
    if req_op != auth_op:
        raise HTTPException(
            status_code=403,
            detail="Forbidden: Can only generate station keys bound to the signed-in Print Operator.",
        )
    res = _st_sess.setup_local_station_keys(
        station_id=req.station_id,
        operator_username=auth_op,
        passphrase=req.passphrase,
        force=bool(req.force),
    )
    try:
        _al.append_audit_event(
            "STATION_KEYS_GENERATED_LOCAL",
            {
                "station_id": res["station_id"],
                "key_id": res["key_id"],
                "fingerprint_sha256": res["fingerprint_sha256"],
                "operator": auth_op,
            },
        )
    except Exception as audit_exc:
        logger.warning("Audit warning on STATION_KEYS_GENERATED_LOCAL: %s", audit_exc)
    return res


@router.post("/api/v1/operator/station/unlock")
def unlock_station_keystore_session(
    req: StationUnlockRequest,
    request: Request,
    operator: Dict[str, Any] = Depends(require_operator_auth_only),
):
    """Decrypt station private keys into station RAM for the active operator session."""
    from station_agent import station_session as _st_sess

    _assert_loopback_station_request(request)
    _check_login_rate_limit(request, f"station-unlock:{operator['username']}")
    res = _st_sess.unlock_station_session(
        operator_username=operator["username"],
        passphrase=req.passphrase,
        station_id=req.station_id,
    )
    _clear_login_failures(request, operator["username"])
    return res


@router.post("/api/v1/operator/station/lock")
def lock_station_keystore_session(
    request: Request,
    _operator: Dict[str, Any] = Depends(require_operator_auth_only),
):
    """Explicitly zero-wipe station secret keys from station process RAM."""
    from station_agent import station_session as _st_sess

    _assert_loopback_station_request(request)
    _st_sess.lock_station_session()
    return {"status": "LOCKED", "unlocked": False}


@router.post("/api/v1/operator/station/sign-assertion")
def sign_station_assertion_session(
    req: StationSignAssertionRequest,
    request: Request,
    operator: Dict[str, Any] = Depends(require_operator_auth_only),
):
    """Sign a cloud station-challenge nonce using the RAM-unlocked Ed25519 station identity key."""
    from station_agent import station_session as _st_sess

    _assert_loopback_station_request(request)
    return _st_sess.sign_station_challenge_from_ram(
        operator_username=operator["username"],
        station_id=req.station_id,
        nonce=req.nonce,
    )


@router.get("/api/v1/operator/printers")
def get_operator_printers(operator: Dict[str, Any] = Depends(require_operator)):
    """Print Operator route: Return available Windows printers and driver readiness."""
    from station_agent import paper_builder as _pb
    from fingerprinting import text_watermark as _fp_tw
    info = _pb.list_available_printers()
    return {
        "status": "SUCCESS",
        "username": operator["username"],
        "experimental_text_watermark_enabled": _fp_tw.is_experimental_text_watermark_enabled(),
        "test_preview_enabled": _is_test_paper_preview_enabled(),
        **info,
    }


@router.get("/api/v1/operator/readiness")
def get_operator_readiness(
    printer_name: Optional[str] = None,
    required_sheets: int = 1,
    expected_paper_size: str = "A4",
    auto_clean_ram: bool = False,
    server_time_payload_json: Optional[str] = None,
    clock_expected_nonce: Optional[str] = None,
    operator: Dict[str, Any] = Depends(require_operator),
):
    """
    Print Operator route: Automated Hardware, RAM, Background Process, Overlay,
    Clock Sync, Secret Custody & Windows Virtual Desktop readiness probe before printing.
    """
    from station_agent import printer_health as _ph
    import audit_log as _al

    parsed_server_time = None
    if server_time_payload_json and server_time_payload_json.strip():
        try:
            parsed_server_time = json.loads(server_time_payload_json)
        except json.JSONDecodeError as exc:
            raise HTTPException(status_code=400, detail="Invalid server_time_payload_json.") from exc

    report = _ph.evaluate_station_readiness(
        printer_name=printer_name,
        required_sheets=required_sheets,
        expected_paper_size=expected_paper_size,
        auto_clean_ram=auto_clean_ram,
        server_time_payload=parsed_server_time,
        clock_expected_nonce=clock_expected_nonce,
    )
    stopped = (report.get("background_apps") or {}).get("stopped") or []
    if stopped:
        try:
            _al.append_audit_event(
                "BACKGROUND_APPS_AUTO_STOPPED",
                {
                    "operator": operator["username"],
                    "freed_mb": report["background_apps"].get("freed_mb", 0.0),
                    "stopped": [{"pid": s.get("pid"), "name": s.get("name"), "memory_mb": s.get("memory_mb")} for s in stopped],
                    "available_mb_after": report.get("ram", {}).get("available_mb"),
                },
            )
        except Exception as audit_exc:
            logger.warning("Audit append failed for BACKGROUND_APPS_AUTO_STOPPED (%s): %s", operator["username"], audit_exc)
    return report


@router.post("/api/v1/operator/free-ram")
def operator_free_ram(operator: Dict[str, Any] = Depends(require_operator)):
    """Print Operator route: Safely stop allowlisted heavy/capture apps and return remaining manual processes."""
    from station_agent import printer_health as _ph
    import audit_log as _al

    stop_res = _ph.stop_unnecessary_apps()
    ws_res = _ph.check_workspace_integrity()
    try:
        _al.append_audit_event(
            "BACKGROUND_APPS_AUTO_STOPPED",
            {
                "operator": operator["username"],
                "trigger": "manual_free_ram",
                "freed_mb": stop_res.get("freed_mb", 0.0),
                "stopped": [{"pid": s.get("pid"), "name": s.get("name"), "memory_mb": s.get("memory_mb")} for s in stop_res.get("stopped", [])],
                "manual_remaining_count": len(stop_res.get("manual_required", [])),
                "available_mb_after": (stop_res.get("ram_after") or {}).get("available_mb"),
            },
        )
    except Exception as audit_exc:
        logger.warning("Audit append failed for manual free-ram (%s): %s", operator["username"], audit_exc)
    return {
        "status": "SUCCESS",
        **stop_res,
        "workspace": ws_res,
    }


@router.post("/api/v1/operator/jobs/{job_id}/preflight")
def preflight_operator_print_job(
    job_id: str,
    req: OperatorPreflightRequest,
    operator: Dict[str, Any] = Depends(require_operator),
):
    """
    Dry-Run RAM Page Count & Sheet Estimator (Zero-Visibility):
    Unwraps ML-KEM-768 SK in RAM, runs [check Noise] + selection + paper_builder
    with commit_replay=False (zero status lock, zero batch fingerprint commit, zero disk writes),
    reads exact A4 pages_per_copy from PyMuPDF, scrubs all sensitive buffers with 0x00,
    and returns page/sheet counts ONLY (never returns PDF bytes or question text).
    """
    import fitz
    from encryption_engine import crypto_core as _cc
    from station_agent import paper_builder as _pb

    eff_station_id = (getattr(req, "station_id", None) or operator.get("station_id") or "").strip() or None
    job, sk_buf = _validate_and_unwrap_operator_job(job_id, req.password, operator, station_id=eff_station_id)
    decrypted_text_buffers: List[bytearray] = []
    decrypted_questions: List[Dict[str, Any]] = []
    pdf_buffer: Optional[bytearray] = None

    try:
        _active_bp, _qids, _telemetry, decrypted_questions, pdf_job_payload = _select_and_prepare_questions_in_ram(
            job_id=job_id,
            job=job,
            sk_buf=sk_buf,
            operator_username=operator["username"],
            decrypted_text_buffers=decrypted_text_buffers,
            station_id=eff_station_id,
        )
        pdf_buffer = _pb.build_exam_pdf_in_memory(
            pdf_job_payload,
            decrypted_questions,
            reserve_fingerprint_zones=True,
        )
        doc = fitz.open(stream=bytes(pdf_buffer), filetype="pdf")
        try:
            pages_per_copy = max(1, int(len(doc)))
        finally:
            doc.close()

        rt._EXACT_JOB_PAGES_CACHE[job_id] = pages_per_copy

        copies = max(1, int(job.get("copies") or 1))
        total_pages_single_sided = int(pages_per_copy * copies)
        total_sheets_duplex = int(copies * math.ceil(pages_per_copy / 2.0))
        has_odd_page_warning = bool(pages_per_copy % 2 == 1)

        return {
            "job_id": job_id,
            "pages_per_copy": pages_per_copy,
            "copies": copies,
            "total_pages_single_sided": total_pages_single_sided,
            "total_sheets_duplex": total_sheets_duplex,
            "has_odd_page_warning": has_odd_page_warning,
            "paper_size": _pattern_schema.normalize_paper_size(
                ((_active_bp or {}).get("exam_metadata") or {}).get("paper_layout_standard") or job.get("paper_size")
            ),
        }
    finally:
        _cc.scrub_bytearray(sk_buf)
        _cc.scrub_bytearray(pdf_buffer)
        for tb in decrypted_text_buffers:
            _cc.scrub_bytearray(tb)
        decrypted_text_buffers.clear()
        decrypted_questions.clear()
        del sk_buf, pdf_buffer
        gc.collect()


@router.post("/api/v1/operator/jobs/{job_id}/print")
def execute_operator_print_job(
    job_id: str,
    req: OperatorPrintConfirmRequest,
    operator: Dict[str, Any] = Depends(require_operator),
):
    """
    Zero-Visibility In-RAM Print Execution Route:
    1. Verifies job ownership, HMAC signature, COE paper size lock, and ML-KEM SK.
    2. Selects stratified questions, signs selected_qids_lock + locks batch BEFORE copy 1 starts.
    3. Streams one page at a time at 300 DPI via GDI (synchronous or guarded async worker).
    4. Scrubs all key, plaintext, and PDF buffers with 0x00 bytes and logs audit commitments.
    """
    from encryption_engine import crypto_core as _cc
    from station_agent import selection as _sel
    from fingerprinting import fingerprint_registry as _fp_reg
    from fingerprinting import pdf_embedder as _fp_emb

    _assert_no_emergency_print_freeze()
    eff_station_id = (getattr(req, "station_id", None) or operator.get("station_id") or "").strip() or None
    job, sk_buf = _validate_and_unwrap_operator_job(
        job_id,
        req.password,
        operator,
        allow_statuses=("pending",),
        station_id=eff_station_id,
    )

    decrypted_text_buffers: List[bytearray] = []
    decrypted_questions: List[Dict[str, Any]] = []
    pdf_buffer: Optional[bytearray] = None
    selected_qids: List[str] = []
    sel_telemetry: Dict[str, Any] = {}
    batch_bundle: Optional[Dict[str, Any]] = None
    pdf_sha256: str = ""
    embed_report: Dict[str, Any] = {}
    launched_bg_worker = False

    try:
        active_bp, selected_qids, sel_telemetry, decrypted_questions, pdf_job_payload = _select_and_prepare_questions_in_ram(
            job_id=job_id,
            job=job,
            sk_buf=sk_buf,
            operator_username=operator["username"],
            decrypted_text_buffers=decrypted_text_buffers,
            station_id=eff_station_id,
        )

        coe_paper_size, chosen_printer, color_mode, duplex_mode, send_flush = _resolve_coe_paper_and_station_settings(
            req, job, active_bp
        )
        pdf_job_payload["paper_size"] = coe_paper_size

        use_preview_only = bool(req.preview_only)
        if use_preview_only and not _is_test_paper_preview_enabled():
            raise HTTPException(
                status_code=403,
                detail="Testing preview-only mode is disabled. Set ALLOW_TEST_PAPER_PREVIEW=1 to enable.",
            )
        if not use_preview_only and chosen_printer.lower() in (
            "microsoft print to pdf", "microsoft xps document writer", "foxit pdf editor printer", "adobe pdf"
        ):
            raise HTTPException(
                status_code=400,
                detail="PDF download via virtual printer ('Microsoft Print to PDF') is disabled. Use Preview or select a physical printer.",
            )

        batch_bundle = _fp_reg.get_or_create_batch_for_print(
            job_id=job_id,
            copies_requested=int(job["copies"]),
            printer_id=chosen_printer,
            operator_id=operator["username"],
            retry_batch_id=req.retry_batch_id,
            force_new_batch=req.force_new_batch,
            db_path=rt.VAULT_DB_PATH,
        )
        fp_rec = batch_bundle["fingerprint"]
        batch_rec = batch_bundle["batch"]
        attempt_rec = batch_bundle["attempt"]

        # Persist HMAC-signed QID lock + PRINTING_IN_PROGRESS BEFORE physical copy 1 starts (never for preview-only)
        if not use_preview_only:
            signing_key = os.environ.get("JOB_SIGNING_KEY", "").strip()
            qids_lock = _sel.create_selected_qids_lock(
                selected_qids,
                batch_id=batch_rec["batch_id"],
                fingerprint_id=fp_rec["fingerprint_id"],
                signing_key=signing_key,
            )
            _db_lock_job_for_printing(
                job_id,
                qids_lock,
                batch_rec["batch_id"],
                idempotency_key=req.idempotency_key,
            )

        try:
            eff_printer_id = (req.printer_name or batch_rec.get("printer_id") or "").strip()
            pdf_buffer, pdf_sha256, embed_report = _fp_emb.build_and_embed_exam_pdf_in_memory(
                pdf_job_payload,
                decrypted_questions,
                canonical_payload=fp_rec["canonical_payload"],
                hmac_hex=batch_bundle["hmac"],
                enable_text_watermark=req.enable_text_watermark,
                validate_extraction=True,
                printer_id=eff_printer_id,
                exam_id=job.get("exam_title") or job_id,
                db_path=rt.VAULT_DB_PATH,
            )
            _fp_reg.update_fingerprint_pdf_hash(
                fp_rec["fingerprint_id"],
                pdf_sha256,
                db_path=rt.VAULT_DB_PATH,
            )
            try:
                _al.append_audit_event(
                    "FINGERPRINT_REGISTERED",
                    {
                        "job_id": job_id,
                        "batch_id": batch_rec["batch_id"],
                        "fingerprint_id": fp_rec["fingerprint_id"],
                        "printer_id": eff_printer_id,
                        "operator": operator["username"],
                        "question_fingerprints_count": int(embed_report.get("question_fingerprints_count") or 0),
                        "question_ids": [
                            q.get("question_id") for q in (embed_report.get("question_fingerprints") or [])
                        ],
                    },
                )
            except Exception as audit_exc:
                logger.warning("Audit append failed for FINGERPRINT_REGISTERED (%s): %s", job_id, audit_exc)
        except Exception as fp_err:
            _fp_reg.mark_batch_attempt_result(
                batch_rec["batch_id"],
                attempt_rec["attempt_id"],
                success=False,
                error_detail=str(fp_err),
                db_path=rt.VAULT_DB_PATH,
            )
            raise HTTPException(
                status_code=500,
                detail=f"Fingerprint embedding/validation failed: {fp_err}",
            )
        finally:
            decrypted_questions.clear()

        if _is_test_paper_preview_enabled():
            try:
                preview_path = _resolve_safe_out_pdf_path(job["job_id"])
                os.makedirs(os.path.dirname(preview_path), exist_ok=True)
                with open(preview_path, "wb") as pf:
                    pf.write(pdf_buffer)
                    pf.flush()
                _record_preview_staged(job["job_id"])
                with rt._TEST_PREVIEW_LOCK:
                    rt._TEST_PREVIEW_CONSUMED.pop(job["job_id"], None)
                    rt._SERVER_CREATED_PREVIEW_FILES.add(job["job_id"])
            except Exception as prev_err:
                logger.warning("Failed staging testing paper preview for %s: %s", job["job_id"], prev_err)
    finally:
        # Immediately zero SK & question plaintexts BEFORE GDI worker streams copies
        _cc.scrub_bytearray(sk_buf)
        for tb in decrypted_text_buffers:
            _cc.scrub_bytearray(tb)
        decrypted_text_buffers.clear()
        decrypted_questions.clear()
        del sk_buf
        gc.collect()

    worker_kwargs = dict(
        job_id=job_id,
        job=job,
        pdf_buffer=pdf_buffer,
        chosen_printer=chosen_printer,
        coe_paper_size=coe_paper_size,
        color_mode=color_mode,
        duplex_mode=duplex_mode,
        send_flush_page_after=send_flush,
        start_copy_num=1,
        copies_to_print=int(job["copies"]),
        total_copies=int(job["copies"]),
        batch_bundle=batch_bundle,
        selected_qids=selected_qids,
        sel_telemetry=sel_telemetry,
        pdf_sha256=pdf_sha256,
        embed_report=embed_report,
        operator_username=operator["username"],
        readiness_attestation=req.readiness_attestation,
        use_preview_only=use_preview_only,
        is_resume=False,
    )

    if req.async_stream and not use_preview_only:
        _update_live_progress(
            job_id,
            status="PRINTING_IN_PROGRESS",
            printer_name=chosen_printer or "Default Printer",
            copies_requested=int(job["copies"]),
            copies_completed=0,
            current_copy=1,
            batch_id=batch_bundle["batch"]["batch_id"],
            attempt_number=int(batch_bundle["attempt"].get("attempt_number") or 1),
            paper_size=coe_paper_size,
            color_mode=color_mode,
            duplex_mode=duplex_mode,
        )
        worker = threading.Thread(target=_run_gdi_stream_worker, kwargs=worker_kwargs, daemon=True)
        with rt._LIVE_PRINT_LOCK:
            rt._PRINT_JOB_WORKERS[job_id] = worker
        launched_bg_worker = True
        worker.start()
        return {
            "status": "PRINTING_IN_PROGRESS",
            "job_id": job_id,
            "batch_id": batch_bundle["batch"]["batch_id"],
            "fingerprint_id": batch_bundle["fingerprint"]["fingerprint_id"],
            "attempt_number": batch_bundle["attempt"]["attempt_number"],
            "copies": int(job["copies"]),
            "paper_size": coe_paper_size,
            "color_mode": color_mode,
            "duplex_mode": duplex_mode,
        }

    try:
        stream_res = _run_gdi_stream_worker(**worker_kwargs)
    except Exception as print_err:
        if isinstance(print_err, HTTPException):
            raise
        raise HTTPException(
            status_code=503,
            detail=f"Silent printer dispatch failed (fail-closed): {print_err}",
        )

    return {
        "status": (
            "PREVIEW_ONLY"
            if use_preview_only
            else (
                "ABORTED"
                if stream_res.get("aborted")
                else ("PRINTING_IN_PROGRESS" if stream_res.get("ram_timed_out") else "completed")
            )
        ),
        "lifecycle_status": (
            str(job.get("status") or "pending")
            if use_preview_only
            else (
                "ABORTED"
                if stream_res.get("aborted")
                else ("PRINTING_IN_PROGRESS" if stream_res.get("ram_timed_out") else "PRINTED")
            )
        ),
        "ram_timed_out": bool(stream_res.get("ram_timed_out")),
        "job_id": job_id,
        "batch_id": batch_bundle["batch"]["batch_id"],
        "fingerprint_id": batch_bundle["fingerprint"]["fingerprint_id"],
        "attempt_number": batch_bundle["attempt"]["attempt_number"],
        "is_retry": batch_bundle["is_retry"],
        "copies": int(job["copies"]),
        "copies_completed": 0 if use_preview_only else stream_res.get("copies_completed", int(job["copies"])),
        "paper_size": coe_paper_size,
        "color_mode": color_mode,
        "duplex_mode": duplex_mode,
        "text_watermark_enabled": bool(embed_report.get("text_watermark_enabled")),
        "preview_only": bool(use_preview_only),
        "preview_ready": bool(_is_test_paper_preview_enabled()),
    }


@router.post("/api/v1/operator/jobs/{job_id}/abort")
def abort_operator_print_job(
    job_id: str,
    operator: Dict[str, Any] = Depends(require_operator),
):
    """Emergency Abort: stops cleanly after current page, purges OS spooler, keeps resume checkpoint."""
    from station_agent import printer_health as _ph
    import audit_log as _al

    job = _db_get_print_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail=f"Print job '{job_id}' not found.")
    if job.get("assigned_operator", "").strip().lower() != operator["username"].strip().lower():
        raise HTTPException(status_code=403, detail="Forbidden: Print job is not assigned to this operator.")

    with rt._LIVE_PRINT_LOCK:
        ev = rt._LIVE_ABORT_EVENTS.get(job_id)
        if ev is not None:
            ev.set()
        live_snap = dict(rt._LIVE_PRINT_PROGRESS.get(job_id) or {})

    prn_name = str(live_snap.get("printer_name") or "").strip()
    purge_res = _ph.purge_printer_spooler(prn_name or None)
    prog = _update_live_progress(job_id, status="ABORTED", aborted_logged=True, error_detail="Emergency abort requested by Print Operator")

    try:
        _al.append_audit_event(
            "PRINT_JOB_ABORTED",
            {
                "job_id": job_id,
                "operator": operator["username"],
                "copies_completed": prog.get("copies_completed", 0),
                "spooler_purged": purge_res.get("purged"),
                "cancelled_os_jobs": purge_res.get("cancelled_jobs", 0),
            },
        )
    except Exception as audit_exc:
        logger.warning("Audit append failed for PRINT_JOB_ABORTED (%s): %s", job_id, audit_exc)

    return {
        "status": "ABORTED",
        "job_id": job_id,
        "copies_completed": prog.get("copies_completed", 0),
        "spooler_purge": purge_res,
    }


@router.post("/api/v1/operator/jobs/{job_id}/resume")
def resume_operator_print_job(
    job_id: str,
    req: OperatorResumeRequest,
    operator: Dict[str, Any] = Depends(require_operator),
):
    """
    Power-Cut Deterministic Resume:
    Verifies HMAC-signed selected_qids_lock, decrypts ONLY the exact same locked ordered QIDs,
    reuses the exact same batch_id/fingerprint_id (attempt_number += 1), and streams ONLY
    the remaining copies (copies_requested - copies_already_printed).
    """
    from cryptography.exceptions import InvalidTag
    from encryption_engine import crypto_core as _cc
    from station_agent import selection as _sel
    from fingerprinting import fingerprint_registry as _fp_reg
    from fingerprinting import pdf_embedder as _fp_emb
    import audit_log as _al

    _assert_no_emergency_print_freeze()
    eff_station_id = (getattr(req, "station_id", None) or operator.get("station_id") or "").strip() or None
    job, sk_buf = _validate_and_unwrap_operator_job(
        job_id,
        req.password,
        operator,
        allow_statuses=("PRINTING_IN_PROGRESS", "pending"),
        station_id=eff_station_id,
    )

    total_copies = max(1, int(job.get("copies") or 1))
    already_printed = int(req.copies_already_printed)
    if already_printed < 0 or already_printed >= total_copies:
        _cc.scrub_bytearray(sk_buf)
        raise HTTPException(
            status_code=400,
            detail=f"copies_already_printed must be between 0 and {total_copies - 1} (got {already_printed}).",
        )

    qids_lock = job.get("selected_qids_lock")
    if not isinstance(qids_lock, dict) or not qids_lock.get("qids"):
        _cc.scrub_bytearray(sk_buf)
        raise HTTPException(status_code=400, detail="Job has no locked selected_qids_lock to resume deterministically.")

    signing_key = os.environ.get("JOB_SIGNING_KEY", "").strip()
    decrypted_text_buffers: List[bytearray] = []
    decrypted_questions: List[Dict[str, Any]] = []
    pdf_buffer: Optional[bytearray] = None
    batch_bundle: Optional[Dict[str, Any]] = None
    pdf_sha256: str = ""
    embed_report: Dict[str, Any] = {}
    selected_qids = [str(q) for q in qids_lock.get("qids", [])]

    try:
        all_rows = rt.fetch_vault_ciphertext_rows_in_ram()
        topics = job.get("topics") or ["General"]
        quota = job.get("difficulty_quota") or {"easy": 0, "medium": 0, "hard": 0}
        active_bp = resolve_job_blueprint(job, subject_hint=topics[0] if topics else None, allow_subject_fallback=False)
        coe_paper_size, chosen_printer, color_mode, duplex_mode, send_flush = _resolve_coe_paper_and_station_settings(
            req, job, active_bp
        )

        try:
            raw_locked = _sel.load_locked_questions_for_resume(
                qids_lock,
                all_rows,
                decrypt_fn=lambda r: _decrypt_vault_row_for_operator(r, operator["username"], sk_buf, station_id=eff_station_id),
                signing_key=signing_key,
                pattern_blueprint=active_bp,
            )
        except ValueError as hmac_err:
            raise HTTPException(status_code=403, detail=str(hmac_err))
        except _sel.VaultShortfallError as vse:
            raise HTTPException(status_code=400, detail=str(vse))
        except InvalidTag:
            raise HTTPException(status_code=400, detail="Cryptographic decryption failed (InvalidTag) during resume.")

        for idx, q_item in enumerate(raw_locked):
            pt_buf = bytearray(str(q_item.get("text") or "").encode("utf-8"))
            decrypted_text_buffers.append(pt_buf)
            diff_lower = str(q_item.get("difficulty", "medium")).strip().lower()
            bloom_fb = "L2" if diff_lower == "easy" else ("L5" if diff_lower == "hard" else "L3")
            qid_num = int(q_item.get("qid")) if str(q_item.get("qid", "")).isdigit() else (idx + 1)
            decrypted_questions.append({
                "qid": q_item.get("qid"),
                "text": pt_buf.decode("utf-8"),
                "question_type": q_item.get("question_type"),
                "difficulty": q_item.get("difficulty", "medium"),
                "topic": q_item.get("topic", "General"),
                "marks": int(q_item.get("marks") or 5),
                "bloom_level": _pattern_schema.normalize_bloom_short(bloom_fb),
                "co_mapping": f"CO{(qid_num % 4) + 1}",
            })
            q_item["text"] = ""
            q_item["question"] = ""

        pdf_job_payload = _build_pdf_job_payload(job, active_bp, topics, quota)
        pdf_job_payload["paper_size"] = coe_paper_size

        locked_bid = str(job.get("locked_batch_id") or qids_lock.get("batch_id") or "").strip() or None
        batch_bundle = _fp_reg.get_or_create_batch_for_print(
            job_id=job_id,
            copies_requested=total_copies,
            printer_id=chosen_printer,
            operator_id=operator["username"],
            retry_batch_id=locked_bid,
            force_new_batch=False,
            db_path=rt.VAULT_DB_PATH,
        )
        fp_rec = batch_bundle["fingerprint"]
        batch_rec = batch_bundle["batch"]
        attempt_rec = batch_bundle["attempt"]

        _db_update_copies_confirmed(job_id, already_printed)
        pdf_buffer, pdf_sha256, embed_report = _fp_emb.build_and_embed_exam_pdf_in_memory(
            pdf_job_payload,
            decrypted_questions,
            canonical_payload=fp_rec["canonical_payload"],
            hmac_hex=batch_bundle["hmac"],
            enable_text_watermark=req.enable_text_watermark,
            validate_extraction=True,
        )
        _fp_reg.update_fingerprint_pdf_hash(fp_rec["fingerprint_id"], pdf_sha256, db_path=rt.VAULT_DB_PATH)
    finally:
        _cc.scrub_bytearray(sk_buf)
        for tb in decrypted_text_buffers:
            _cc.scrub_bytearray(tb)
        decrypted_text_buffers.clear()
        decrypted_questions.clear()
        del sk_buf
        gc.collect()

    remaining_copies = total_copies - already_printed
    try:
        _al.append_audit_event(
            "PRINT_JOB_RESUMED",
            {
                "job_id": job_id,
                "operator": operator["username"],
                "batch_id": batch_bundle["batch"]["batch_id"],
                "attempt_number": batch_bundle["attempt"]["attempt_number"],
                "copies_already_printed": already_printed,
                "remaining_copies": remaining_copies,
                "paper_size": coe_paper_size,
            },
        )
    except Exception as audit_exc:
        logger.warning("Audit append failed for PRINT_JOB_RESUMED (%s): %s", job_id, audit_exc)

    worker_kwargs = dict(
        job_id=job_id,
        job=job,
        pdf_buffer=pdf_buffer,
        chosen_printer=chosen_printer,
        coe_paper_size=coe_paper_size,
        color_mode=color_mode,
        duplex_mode=duplex_mode,
        send_flush_page_after=send_flush,
        start_copy_num=already_printed + 1,
        copies_to_print=remaining_copies,
        total_copies=total_copies,
        batch_bundle=batch_bundle,
        selected_qids=selected_qids,
        sel_telemetry={"noise_check": "PASS", "seed_commitment": "LOCKED_RESUME"},
        pdf_sha256=pdf_sha256,
        embed_report=embed_report,
        operator_username=operator["username"],
        readiness_attestation=None,
        use_preview_only=False,
        is_resume=True,
    )

    if req.async_stream:
        worker = threading.Thread(target=_run_gdi_stream_worker, kwargs=worker_kwargs, daemon=True)
        with rt._LIVE_PRINT_LOCK:
            rt._PRINT_JOB_WORKERS[job_id] = worker
        worker.start()
        return {
            "status": "PRINTING_IN_PROGRESS",
            "job_id": job_id,
            "batch_id": batch_bundle["batch"]["batch_id"],
            "attempt_number": batch_bundle["attempt"]["attempt_number"],
            "copies_already_printed": already_printed,
            "remaining_copies": remaining_copies,
            "paper_size": coe_paper_size,
        }

    stream_res = _run_gdi_stream_worker(**worker_kwargs)
    return {
        "status": (
            "ABORTED"
            if stream_res.get("aborted")
            else ("PRINTING_IN_PROGRESS" if stream_res.get("ram_timed_out") else "completed")
        ),
        "lifecycle_status": (
            "ABORTED"
            if stream_res.get("aborted")
            else ("PRINTING_IN_PROGRESS" if stream_res.get("ram_timed_out") else "PRINTED")
        ),
        "ram_timed_out": bool(stream_res.get("ram_timed_out")),
        "job_id": job_id,
        "batch_id": batch_bundle["batch"]["batch_id"],
        "attempt_number": batch_bundle["attempt"]["attempt_number"],
        "copies_already_printed": already_printed,
        "remaining_copies_printed": remaining_copies,
        "copies_completed": stream_res.get("copies_completed", total_copies),
        "paper_size": coe_paper_size,
    }


@router.post("/api/v1/operator/jobs/{job_id}/reprint-jammed")
def reprint_jammed_copy(
    job_id: str,
    req: OperatorReprintJammedRequest,
    operator: Dict[str, Any] = Depends(require_operator),
):
    """
    Reprints 1 (or <= 3) replacement copy for a jammed/damaged physical sheet using the
    exact same locked selected_qids_lock and batch_id, logged as JAMMED_COPY_REPRINT.
    """
    from cryptography.exceptions import InvalidTag
    from encryption_engine import crypto_core as _cc
    from station_agent import paper_builder as _pb
    from station_agent import selection as _sel
    from fingerprinting import fingerprint_registry as _fp_reg
    from fingerprinting import pdf_embedder as _fp_emb
    import audit_log as _al

    _assert_no_emergency_print_freeze()
    reprint_count = int(req.count or 1)
    if reprint_count < 1 or reprint_count > 3:
        raise HTTPException(status_code=400, detail="Jammed copy reprint count must be between 1 and 3.")

    eff_station_id = (getattr(req, "station_id", None) or operator.get("station_id") or "").strip() or None
    job, sk_buf = _validate_and_unwrap_operator_job(
        job_id,
        req.password,
        operator,
        allow_statuses=("PRINTING_IN_PROGRESS", "completed", "PRINTED"),
        station_id=eff_station_id,
    )

    total_copies = max(1, int(job.get("copies") or 1))
    cur_confirmed = max(0, min(total_copies, int(job.get("copies_confirmed") or (total_copies if job.get("status") in ("completed", "PRINTED") else 0))))
    if req.copies_intact is not None:
        base_intact = int(req.copies_intact)
        if base_intact < 0 or base_intact >= total_copies:
            _cc.scrub_bytearray(sk_buf)
            raise HTTPException(
                status_code=400,
                detail=f"copies_intact must be between 0 and {total_copies - 1} (strictly capped at {total_copies} total copies).",
            )
    else:
        # Deduct spoiled/jammed copies from delivered count so intact output NEVER exceeds copies_requested
        if cur_confirmed + reprint_count > total_copies:
            base_intact = max(0, total_copies - reprint_count)
        else:
            base_intact = cur_confirmed

    if base_intact + reprint_count > total_copies:
        _cc.scrub_bytearray(sk_buf)
        raise HTTPException(
            status_code=409,
            detail=f"Copy limit exceeded: cannot print {reprint_count} copy(ies) above intact={base_intact} (COE max copies={total_copies}).",
        )

    _db_update_copies_confirmed(job_id, base_intact)

    qids_lock = job.get("selected_qids_lock")
    if not isinstance(qids_lock, dict) or not qids_lock.get("qids"):
        _cc.scrub_bytearray(sk_buf)
        raise HTTPException(status_code=400, detail="Job does not have a locked QID set for jammed-copy reprint.")

    signing_key = os.environ.get("JOB_SIGNING_KEY", "").strip()
    decrypted_text_buffers: List[bytearray] = []
    decrypted_questions: List[Dict[str, Any]] = []
    pdf_buffer: Optional[bytearray] = None

    try:
        all_rows = rt.fetch_vault_ciphertext_rows_in_ram()
        topics = job.get("topics") or ["General"]
        quota = job.get("difficulty_quota") or {"easy": 0, "medium": 0, "hard": 0}
        active_bp = resolve_job_blueprint(job, subject_hint=topics[0] if topics else None, allow_subject_fallback=False)
        coe_paper_size, chosen_printer, color_mode, duplex_mode, _fl = _resolve_coe_paper_and_station_settings(
            req, job, active_bp
        )

        try:
            raw_locked = _sel.load_locked_questions_for_resume(
                qids_lock,
                all_rows,
                decrypt_fn=lambda r: _decrypt_vault_row_for_operator(r, operator["username"], sk_buf, station_id=eff_station_id),
                signing_key=signing_key,
                pattern_blueprint=active_bp,
            )
        except ValueError as hmac_err:
            raise HTTPException(status_code=403, detail=str(hmac_err))
        except InvalidTag:
            raise HTTPException(status_code=400, detail="Cryptographic decryption failed during jammed-copy reprint.")

        for idx, q_item in enumerate(raw_locked):
            pt_buf = bytearray(str(q_item.get("text") or "").encode("utf-8"))
            decrypted_text_buffers.append(pt_buf)
            diff_lower = str(q_item.get("difficulty", "medium")).strip().lower()
            bloom_fb = "L2" if diff_lower == "easy" else ("L5" if diff_lower == "hard" else "L3")
            qid_num = int(q_item.get("qid")) if str(q_item.get("qid", "")).isdigit() else (idx + 1)
            decrypted_questions.append({
                "qid": q_item.get("qid"),
                "text": pt_buf.decode("utf-8"),
                "question_type": q_item.get("question_type"),
                "difficulty": q_item.get("difficulty", "medium"),
                "topic": q_item.get("topic", "General"),
                "marks": int(q_item.get("marks") or 5),
                "bloom_level": _pattern_schema.normalize_bloom_short(bloom_fb),
                "co_mapping": f"CO{(qid_num % 4) + 1}",
            })
            q_item["text"] = ""

        pdf_job_payload = _build_pdf_job_payload(job, active_bp, topics, quota)
        pdf_job_payload["paper_size"] = coe_paper_size

        locked_bid = str(job.get("locked_batch_id") or qids_lock.get("batch_id") or "")
        batch_rec = _fp_reg.get_batch_by_id(locked_bid, db_path=rt.VAULT_DB_PATH) if locked_bid else None
        fp_rec = _fp_reg.get_fingerprint_by_id(batch_rec["fingerprint_id"], db_path=rt.VAULT_DB_PATH) if batch_rec else None
        if not batch_rec or not fp_rec:
            raise HTTPException(status_code=404, detail="Locked fingerprint/batch metadata missing for reprint.")

        # Record separate JAMMED_COPY_REPRINT attempt in print_batch_attempts
        next_att = int(batch_rec.get("attempt_count") or 1) + 1
        att_id = f"ATT-JAM-{uuid.uuid4().hex[:8].upper()}"
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        _fp_reg.ensure_fingerprint_sqlite_tables(rt.VAULT_DB_PATH)
        conn = sqlite3.connect(rt.VAULT_DB_PATH)
        try:
            conn.execute("UPDATE print_batches SET attempt_count = ? WHERE batch_id = ?", (next_att, batch_rec["batch_id"]))
            conn.execute(
                """
                INSERT INTO print_batch_attempts (
                    attempt_id, batch_id, job_id, fingerprint_id, attempt_number,
                    printer_id, operator_id, attempt_status, error_detail, attempted_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'started', 'JAMMED_COPY_REPRINT', ?)
                """,
                (att_id, batch_rec["batch_id"], job_id, fp_rec["fingerprint_id"], next_att, chosen_printer, operator["username"], now_iso),
            )
            conn.commit()
        finally:
            conn.close()

        hmac_hex = _fp_reg.compute_payload_hmac(fp_rec["canonical_payload"])
        pdf_buffer, _sha, _rep = _fp_emb.build_and_embed_exam_pdf_in_memory(
            pdf_job_payload,
            decrypted_questions,
            canonical_payload=fp_rec["canonical_payload"],
            hmac_hex=hmac_hex,
            enable_text_watermark=req.enable_text_watermark,
            validate_extraction=True,
        )

        _invoke_silent_print_compat(
            _pb,
            pdf_buffer,
            copies_to_print=reprint_count,
            printer_name=chosen_printer,
            paper_size=coe_paper_size,
            color_mode=color_mode,
            duplex_mode=duplex_mode,
            on_page_done=lambda *_a: None,
            on_copy_done=lambda *_a: None,
            abort_event=threading.Event(),
            send_flush_page_after=True,
            start_copy_num=base_intact + 1,
            total_copies=total_copies,
        )

        final_intact = min(total_copies, base_intact + reprint_count)
        _db_update_copies_confirmed(job_id, final_intact)
        _update_live_progress(
            job_id,
            status="PRINTED" if final_intact >= total_copies else "PRINTING_IN_PROGRESS",
            copies_completed=final_intact,
            current_copy=final_intact,
        )

        conn = sqlite3.connect(rt.VAULT_DB_PATH)
        try:
            conn.execute("UPDATE print_batch_attempts SET attempt_status = 'completed' WHERE attempt_id = ?", (att_id,))
            conn.commit()
        finally:
            conn.close()

        _al.append_audit_event(
            "JAMMED_COPY_REPRINT",
            {
                "job_id": job_id,
                "operator": operator["username"],
                "batch_id": batch_rec["batch_id"],
                "attempt_id": att_id,
                "attempt_number": next_att,
                "count": reprint_count,
                "base_intact": base_intact,
                "copies_completed": final_intact,
                "total_copies_cap": total_copies,
                "paper_size": coe_paper_size,
            },
        )
        return {
            "status": "REPRINTED",
            "job_id": job_id,
            "batch_id": batch_rec["batch_id"],
            "attempt_number": next_att,
            "count": reprint_count,
            "copies_completed": final_intact,
            "total_copies": total_copies,
            "paper_size": coe_paper_size,
            "duplex_mode": duplex_mode,
        }
    finally:
        _cc.scrub_bytearray(sk_buf)
        _cc.scrub_bytearray(pdf_buffer)
        for tb in decrypted_text_buffers:
            _cc.scrub_bytearray(tb)
        decrypted_text_buffers.clear()
        decrypted_questions.clear()
        del sk_buf, pdf_buffer
        gc.collect()


@router.post("/api/v1/operator/printers/flush-dram")
def flush_printer_dram(
    req: PrinterFlushDramRequest,
    operator: Dict[str, Any] = Depends(require_operator),
):
    """Sends 1 blank white page to flush residual bitmap/band data from the printer's DRAM."""
    from station_agent import paper_builder as _pb
    import audit_log as _al

    chosen_printer = (req.printer_name or "").strip() or None
    try:
        res = _pb.send_printer_dram_flush_page(printer_name=chosen_printer)
    except Exception as err:
        raise HTTPException(status_code=503, detail=f"Printer DRAM flush failed: {err}")

    try:
        _al.append_audit_event(
            "PRINTER_DRAM_FLUSHED",
            {
                "operator": operator["username"],
                "printer": res.get("printer") or chosen_printer or "default",
                "pages": res.get("pages", 1),
            },
        )
    except Exception as audit_exc:
        logger.warning("Audit append failed for PRINTER_DRAM_FLUSHED: %s", audit_exc)
    return {"status": "FLUSHED", **res}


@router.post("/api/v1/operator/stop-apps")
def operator_stop_apps(operator: Dict[str, Any] = Depends(require_operator)):
    """Canonical station alias for stopping heavy/capture risk processes."""
    return operator_free_ram(operator=operator)


@asynccontextmanager
async def _station_lifespan(_app: FastAPI):
    _sec_cfg.validate_boot_secrets()
    from encryption_engine import crypto_core as _cc

    boot_res = _cc.mlkem_boot_self_test()
    logger.info("Station ML-KEM-768 backend verified: %s (constant_time=%s)", boot_res["backend"], boot_res["constant_time"])
    yield


station_app = FastAPI(
    title="SecureStamp Windows Print Station Agent",
    description="Local workstation GDI printing, hardware/process checks, and in-RAM decryption sidecar API.",
    version="1.0.0",
    lifespan=_station_lifespan,
)
configure_app_middleware(station_app)
station_app.include_router(router)
