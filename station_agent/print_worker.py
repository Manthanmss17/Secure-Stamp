"""In-RAM GDI exam decryption, fingerprinting, and thermal/spooler streaming worker for local Windows station."""

import asyncio
import base64
import datetime
import gc
import hashlib
import hmac
import inspect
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


def _build_pdf_job_payload(job: Dict[str, Any], active_bp: Optional[Dict[str, Any]], topics: List[str], quota: Dict[str, int]) -> Dict[str, Any]:
    """Constructs the paper_builder job payload preserving pattern_blueprint metadata."""
    bp_meta = (active_bp.get("exam_metadata") if active_bp else None) or {}
    pdf_job_payload: Dict[str, Any] = {
        "job_id": job["job_id"],
        "exam_title": bp_meta.get("exam_title") if "exam_title" in bp_meta else job["exam_title"],
        "copies": job["copies"],
        "sections": (
            active_bp.get("sections")
            if active_bp and active_bp.get("sections")
            else [
                {
                    "topic": ", ".join(topics),
                    "easy": int(quota.get("easy", 0)),
                    "medium": int(quota.get("medium", 0)),
                    "hard": int(quota.get("hard", 0)),
                }
            ]
        ),
    }
    if active_bp:
        pdf_job_payload["blueprint"] = active_bp
        pdf_job_payload["pattern_blueprint"] = active_bp
        pdf_job_payload["pattern_id"] = active_bp.get("pattern_id") or job.get("pattern_id")
        pdf_job_payload["pattern_hash"] = _pattern_schema.canonical_pattern_hash(active_bp)
        pdf_job_payload["layout_options"] = active_bp.get("layout_options") or {}
        if "institute_name" in bp_meta:
            pdf_job_payload["institute"] = bp_meta["institute_name"]
            pdf_job_payload["institute_name"] = bp_meta["institute_name"]
        if bp_meta.get("duration"):
            pdf_job_payload["duration"] = bp_meta["duration"]
        if bp_meta.get("department"):
            pdf_job_payload["branch_name"] = bp_meta["department"]
        if bp_meta.get("class_semester"):
            pdf_job_payload["semester_name"] = bp_meta["class_semester"]
        if active_bp.get("instructions") is not None:
            pdf_job_payload["instructions"] = active_bp["instructions"]
        if active_bp.get("header_photo_base64"):
            pdf_job_payload["header_photo_base64"] = active_bp["header_photo_base64"]
    return pdf_job_payload


def _resolve_station_keystore_path() -> Optional[str]:
    env_p = (os.environ.get("SECURESTAMP_STATION_KEYSTORE") or "").strip()
    if env_p and os.path.isfile(env_p):
        return env_p
    candidates = [
        os.path.join(os.path.expanduser("~"), ".securestamp", "station_keystore.json"),
    ]
    local_app = (os.environ.get("LOCALAPPDATA") or "").strip()
    if local_app:
        candidates.insert(0, os.path.join(local_app, "SecureStamp", "station_keystore.json"))
    for p in candidates:
        if os.path.isfile(p):
            return p
    return None


def _validate_and_unwrap_operator_job(
    job_id: str,
    password: str,
    operator: Dict[str, Any],
    allow_statuses: Tuple[str, ...] = ("pending",),
    station_id: Optional[str] = None,
) -> Tuple[Dict[str, Any], bytearray]:
    """Shared authorization, HMAC/quota verification, and ML-KEM SK unwrapping for operator routes."""
    from cryptography.exceptions import InvalidTag
    from encryption_engine import crypto_core as _cc
    from station_agent import job_verify as _jv

    job = _db_get_print_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail=f"Print job '{job_id}' not found.")

    if job.get("assigned_operator", "").strip().lower() != operator["username"].strip().lower():
        raise HTTPException(status_code=403, detail="Forbidden: Print job is not assigned to this operator.")

    if job.get("status") not in allow_statuses:
        raise HTTPException(status_code=409, detail=f"Print job '{job_id}' is already {job.get('status')} and locked.")

    signing_key = os.environ.get("JOB_SIGNING_KEY", "").strip()
    if not signing_key:
        raise HTTPException(status_code=500, detail="JOB_SIGNING_KEY environment variable is not configured.")

    if not _job_spec_mod.verify_job_hmac(job, signing_key):
        raise HTTPException(status_code=403, detail="Print job HMAC-SHA256 verification failed: potential DB tampering.")

    try:
        _jv.validate_job_time_bounds(job)
        _jv.validate_difficulty_quota(job)
        if int(job.get("copies", 0)) < 1:
            raise _jv.JobVerificationError("copies must be >= 1")
    except _jv.JobVerificationError as jve:
        raise HTTPException(status_code=400, detail=f"Invalid print job specification: {jve}")

    op_row = rt.db_get_operator(operator["username"])
    if not op_row or not op_row.get("active", False):
        raise HTTPException(status_code=403, detail="Print Operator account is deactivated.")

    if not password or not verify_operator_password(password, op_row.get("password_hash", "")):
        raise HTTPException(status_code=401, detail="Invalid operator password confirmation.")

    if op_row.get("encrypted_sk"):
        try:
            sk_buf = _cc.unwrap_private_key(op_row, password)
        except (InvalidTag, ValueError):
            raise HTTPException(status_code=401, detail="Invalid password: unable to unwrap ML-KEM-768 private key.")
        return job, sk_buf

    from station_agent import station_session as _st_sess
    ram_entry = _st_sess.copy_unlocked_mlkem_sk_for_operator(
        operator["username"],
        station_id=(station_id or operator.get("station_id") or None),
    )
    if ram_entry is not None:
        return job, ram_entry[1]

    ks_path = _resolve_station_keystore_path()
    if not ks_path:
        raise HTTPException(
            status_code=400,
            detail="Print station secret key is locked or not configured locally; open 'Set Up This Station' / Unlock before printing.",
        )
    try:
        from station_agent import station_keystore as _sk_store
        ks_sid, sk_buf = _sk_store.unlock_station_secret_key(ks_path, operator["username"], password)
    except (InvalidTag, ValueError, KeyError):
        raise HTTPException(status_code=401, detail="Invalid password or operator mismatch: unable to unwrap station ML-KEM-768 private key.")
    req_sid = (station_id or operator.get("station_id") or "").strip()
    if req_sid and ks_sid.strip().lower() != req_sid.lower():
        _cc.scrub_bytearray(sk_buf)
        raise HTTPException(status_code=403, detail="Forbidden: local station keystore ID does not match active station.")
    return job, sk_buf


def _select_and_prepare_questions_in_ram(
    job_id: str,
    job: Dict[str, Any],
    sk_buf: bytearray,
    operator_username: str,
    decrypted_text_buffers: List[bytearray],
    station_id: Optional[str] = None,
) -> Tuple[Optional[Dict[str, Any]], List[str], Dict[str, Any], List[Dict[str, Any]], Dict[str, Any]]:
    """
    Runs [check Noise] + strict short-note-aware selection + RAM decryption in volatile RAM.
    Tracks newly created mutable buffers in decrypted_text_buffers for caller finally: scrubbing.
    """
    from cryptography.exceptions import InvalidTag
    from encryption_engine import crypto_core as _cc
    from station_agent import selection as _sel
    import audit_log as _al

    all_rows = rt.fetch_vault_ciphertext_rows_in_ram()
    topics = job.get("topics") or ["General"]
    quota = job.get("difficulty_quota") or {"easy": 0, "medium": 0, "hard": 0}
    active_bp = resolve_job_blueprint(
        job,
        subject_hint=topics[0] if topics else None,
        allow_subject_fallback=False,
    )
    if job.get("pattern_id") and not isinstance(active_bp, dict):
        logger.warning(
            "[BLUEPRINT WARN] Print job %s has pattern_id='%s' that failed to resolve; check blueprint sync.",
            job_id, job.get("pattern_id"),
        )

    if isinstance(active_bp, dict) and active_bp.get("sections"):
        sel_sections = _pattern_schema.pattern_to_job_sections(
            active_bp,
            default_topic=topics[0] if topics else "General",
        )
    else:
        sel_sections = [{"topic": t} for t in topics]

    def _decrypt_row(row: Dict[str, Any]) -> str:
        return _decrypt_vault_row_for_operator(row, operator_username, sk_buf, station_id=station_id)

    try:
        raw_selected, selected_qids, sel_telemetry = _sel.select_and_decrypt_for_blueprint(
            all_vault_rows=all_rows,
            decrypt_fn=_decrypt_row,
            sections=sel_sections,
            difficulty_quota=quota,
            key_serial=f"OP-{operator_username}",
            job_id=job_id,
            assigned_operator=operator_username,
            emit_shortfall_audit=False,
            pattern_blueprint=active_bp,
        )
    except _sel.ShortNoteShortfallError as snse:
        raise HTTPException(status_code=422, detail=str(snse))
    except _sel.VaultShortfallError as vse:
        raise HTTPException(status_code=400, detail=str(vse))
    except _sel.NoiseHealthError as nhe:
        try:
            _al.append_audit_event(
                "NOISE_HEALTH_FAILED",
                {"route": f"/api/v1/operator/jobs/{job_id}", "job_id": job_id, "error": str(nhe)},
            )
        except Exception as audit_exc:
            logger.warning("Audit append failed for NOISE_HEALTH_FAILED (%s): %s", job_id, audit_exc)
        raise HTTPException(status_code=500, detail=f"[check Noise] failure: {nhe}")
    except InvalidTag:
        raise HTTPException(
            status_code=400,
            detail="Cryptographic decryption failed (InvalidTag): active secret key does not match vault ciphertexts.",
        )

    decrypted_questions: List[Dict[str, Any]] = []
    for idx, q_item in enumerate(raw_selected):
        pt_text = str(q_item.get("text") or "")
        pt_buf = bytearray(pt_text.encode("utf-8"))
        decrypted_text_buffers.append(pt_buf)
        diff_lower = str(q_item.get("difficulty", "medium")).strip().lower()
        marks_fallback = 2 if diff_lower == "easy" else (10 if diff_lower == "hard" else 5)
        bloom_fallback = "L2" if diff_lower == "easy" else ("L5" if diff_lower == "hard" else "L3")
        qid_num = int(q_item.get("qid")) if str(q_item.get("qid", "")).isdigit() else (idx + 1)
        co_fallback = f"CO{(qid_num % 4) + 1}"
        decrypted_questions.append({
            "qid": q_item.get("qid"),
            "text": pt_buf.decode("utf-8"),
            "question_type": q_item.get("question_type"),
            "difficulty": q_item.get("difficulty", "medium"),
            "topic": q_item.get("topic", "General"),
            "marks": int(q_item.get("marks") or marks_fallback),
            "bloom_level": _pattern_schema.normalize_bloom_short(q_item.get("bloom_level") or bloom_fallback),
            "co_mapping": str(q_item.get("co_mapping") or co_fallback).strip().upper(),
        })
        q_item["text"] = ""
        q_item["question"] = ""

    pdf_job_payload = _build_pdf_job_payload(job, active_bp, topics, quota)
    return active_bp, selected_qids, sel_telemetry, decrypted_questions, pdf_job_payload


def _get_process_rss_mb() -> float:
    try:
        import psutil
        return round(psutil.Process(os.getpid()).memory_info().rss / (1024.0 * 1024.0), 1)
    except Exception:
        return 0.0


def _update_live_progress(job_id: str, **fields: Any) -> Dict[str, Any]:
    rss_now = _get_process_rss_mb()
    with rt._LIVE_PRINT_LOCK:
        cur = rt._LIVE_PRINT_PROGRESS.setdefault(job_id, {
            "job_id": job_id,
            "status": "pending",
            "printer_name": "",
            "copies_requested": 1,
            "copies_completed": 0,
            "copies_remaining": 1,
            "current_copy": 0,
            "current_page": 0,
            "pages_per_copy": 1,
            "spooler_queue_locked": True,
            "spooler_jobs_in_os_queue": 0,
            "available_ram_mb": 0.0,
            "peak_ram_mb": rss_now,
            "batch_id": "",
            "attempt_number": 1,
            "paper_size": "A4",
            "color_mode": "mono",
            "duplex_mode": "simplex",
            "error_detail": "",
            "ram_watchdog": None,
            "aborted_logged": False,
        })
        cur.update(fields)
        req_c = max(1, int(cur.get("copies_requested") or 1))
        done_c = max(0, min(req_c, int(cur.get("copies_completed") or 0)))
        cur["copies_requested"] = req_c
        cur["copies_completed"] = done_c
        cur["copies_remaining"] = max(0, req_c - done_c)
        cur["peak_ram_mb"] = max(float(cur.get("peak_ram_mb") or 0.0), rss_now)
        snap = dict(cur)
    try:
        _ensure_rbac_sqlite_tables()
        conn = connect_sqlite(rt.VAULT_DB_PATH)
        try:
            conn.execute(
                "INSERT OR REPLACE INTO print_job_progress (job_id, state_json, updated_at) VALUES (?, ?, ?)",
                (job_id, json.dumps(snap), datetime.datetime.now(datetime.timezone.utc).isoformat()),
            )
            conn.commit()
        finally:
            conn.close()
    except Exception as prog_err:
        logger.debug("print_job_progress persistence note for %s: %s", job_id, prog_err)
    return snap


def _load_persisted_live_progress(job_id: str) -> Dict[str, Any]:
    with rt._LIVE_PRINT_LOCK:
        snap = dict(rt._LIVE_PRINT_PROGRESS.get(job_id) or {})
    if snap:
        return snap
    try:
        _ensure_rbac_sqlite_tables()
        conn = connect_sqlite(rt.VAULT_DB_PATH)
        try:
            row = conn.execute(
                "SELECT state_json FROM print_job_progress WHERE job_id = ?",
                (job_id,),
            ).fetchone()
            if row and row[0]:
                loaded = json.loads(row[0])
                if isinstance(loaded, dict):
                    return loaded
        finally:
            conn.close()
    except Exception as exc:
        logger.debug("Could not load cached pattern for job %s from local SQLite: %s", job_id, exc)
    return {}


def _resolve_coe_paper_and_station_settings(
    req: Any,
    job: Dict[str, Any],
    active_bp: Optional[Dict[str, Any]],
) -> Tuple[str, str, str, str, bool]:
    """
    Enforces strict COE-only Paper Size AND Sides/Duplex locks while applying operator Color/Flush controls.
    Any operator-supplied paper_size or duplex_mode override is strictly ignored and logged.
    """
    bp_meta = (active_bp.get("exam_metadata") if isinstance(active_bp, dict) else None) or {}
    coe_paper_size = _pattern_schema.normalize_paper_size(
        bp_meta.get("paper_layout_standard") or job.get("paper_size")
    )
    coe_duplex_mode = _pattern_schema.normalize_duplex_mode(
        bp_meta.get("duplex_mode") or job.get("duplex_mode") or "simplex"
    )
    settings = getattr(req, "print_settings", None) or {}
    if not isinstance(settings, dict):
        settings = {}

    requested_override = settings.get("paper_size") or getattr(req, "paper_size", None)
    if requested_override:
        norm_req = _pattern_schema.normalize_paper_size(requested_override)
        if norm_req != coe_paper_size:
            logger.warning(
                "[COE PAPER LOCK] Ignored operator paper_size override '%s'; enforcing COE locked '%s'.",
                norm_req, coe_paper_size,
            )

    requested_duplex = settings.get("duplex_mode") or getattr(req, "duplex_mode", None)
    if requested_duplex:
        norm_dup_req = _pattern_schema.normalize_duplex_mode(requested_duplex)
        if norm_dup_req != coe_duplex_mode:
            logger.warning(
                "[COE DUPLEX LOCK] Ignored operator duplex_mode override '%s'; enforcing COE locked '%s'.",
                norm_dup_req, coe_duplex_mode,
            )

    chosen_printer = str(settings.get("printer_name") or getattr(req, "printer_name", None) or "").strip()
    color_raw = str(settings.get("color_mode") or getattr(req, "color_mode", None) or "mono").strip().lower()
    color_mode = "color" if color_raw == "color" else "mono"

    send_flush = True  # Always enforce automatic post-batch printer DRAM overwrite
    return coe_paper_size, chosen_printer, color_mode, coe_duplex_mode, send_flush


def _invoke_silent_print_compat(
    pb_mod: Any,
    pdf_buffer: bytearray,
    copies_to_print: int,
    printer_name: str,
    paper_size: str,
    color_mode: str,
    duplex_mode: str,
    on_page_done: Any,
    on_copy_done: Any,
    abort_event: threading.Event,
    send_flush_page_after: bool,
    start_copy_num: int,
    total_copies: int,
    on_watchdog_event: Any = None,
) -> Dict[str, Any]:
    """Calls print_pdf_ram_silently cleanly whether production GDI streamer or legacy 3-arg mock spy."""
    fn = pb_mod.print_pdf_ram_silently
    sig_target = getattr(fn, "side_effect", None)
    inspect_fn = sig_target if callable(sig_target) else fn
    sig_params = inspect.signature(inspect_fn).parameters
    accepts_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig_params.values())
    if "paper_size" in sig_params:
        extra_kwargs: Dict[str, Any] = {}
        if on_watchdog_event is not None and ("on_watchdog_event" in sig_params or accepts_kw):
            extra_kwargs["on_watchdog_event"] = on_watchdog_event
        return fn(
            pdf_buffer,
            copies_to_print,
            printer_name=printer_name or None,
            paper_size=paper_size,
            color_mode=color_mode,
            duplex_mode=duplex_mode,
            on_page_done=on_page_done,
            on_copy_done=on_copy_done,
            abort_event=abort_event,
            send_flush_page_after=send_flush_page_after,
            start_copy_num=start_copy_num,
            total_copies=total_copies,
            **extra_kwargs,
        )
    res = fn(pdf_buffer, copies_to_print, printer_name=printer_name) if printer_name else fn(pdf_buffer, copies_to_print)
    for abs_c in range(start_copy_num, start_copy_num + copies_to_print):
        on_copy_done(abs_c)
    return res or {"method": "mock_gdi", "copies": copies_to_print}


def _run_gdi_stream_worker(
    *,
    job_id: str,
    job: Dict[str, Any],
    pdf_buffer: bytearray,
    chosen_printer: str,
    coe_paper_size: str,
    color_mode: str,
    duplex_mode: str,
    send_flush_page_after: bool,
    start_copy_num: int,
    copies_to_print: int,
    total_copies: int,
    batch_bundle: Dict[str, Any],
    selected_qids: List[str],
    sel_telemetry: Dict[str, Any],
    pdf_sha256: str,
    embed_report: Dict[str, Any],
    operator_username: str,
    readiness_attestation: Optional[Dict[str, Any]],
    use_preview_only: bool,
    is_resume: bool = False,
) -> Dict[str, Any]:
    """
    Executes copy-by-copy GDI streaming under _GDI_PRINT_MUTEX, updates real-time progress
    & DB copies_confirmed, handles abort/errors cleanly without leaving leftover spool jobs,
    and scrubs pdf_buffer (0x00) in finally:.
    """
    from encryption_engine import crypto_core as _cc
    from station_agent import paper_builder as _pb
    from station_agent import printer_health as _ph
    from fingerprinting import fingerprint_registry as _fp_reg
    import audit_log as _al
    import fitz

    fp_rec = batch_bundle["fingerprint"]
    batch_rec = batch_bundle["batch"]
    attempt_rec = batch_bundle["attempt"]

    abort_ev = threading.Event()
    with rt._LIVE_PRINT_LOCK:
        rt._LIVE_ABORT_EVENTS[job_id] = abort_ev

    pages_per_copy = 1
    try:
        d_probe = fitz.open(stream=bytes(pdf_buffer), filetype="pdf")
        pages_per_copy = max(1, len(d_probe))
        d_probe.close()
    except Exception as exc:
        logger.warning("Failed probing PDF page count for job %s: %s", job_id, exc)

    ram_now = _ph.check_ram_availability()
    _update_live_progress(
        job_id,
        status="PREVIEW_READY" if use_preview_only else "PRINTING_IN_PROGRESS",
        printer_name="Preview-Only" if use_preview_only else (chosen_printer or "Default Printer"),
        copies_requested=total_copies,
        copies_completed=0 if use_preview_only else max(0, start_copy_num - 1),
        current_copy=0 if use_preview_only else start_copy_num,
        current_page=pages_per_copy if use_preview_only else 0,
        pages_per_copy=pages_per_copy,
        spooler_queue_locked=True,
        spooler_jobs_in_os_queue=0,
        available_ram_mb=ram_now.get("available_mb", 0.0),
        batch_id=batch_rec["batch_id"],
        attempt_number=int(attempt_rec.get("attempt_number") or 1),
        paper_size=coe_paper_size,
        color_mode=color_mode,
        duplex_mode=duplex_mode,
        error_detail="",
        ram_watchdog=None,
        aborted_logged=False,
    )

    def _on_page(abs_c: int, page_num: int, total_p: int) -> None:
        _update_live_progress(
            job_id,
            status="PRINTING_IN_PROGRESS",
            current_copy=abs_c,
            current_page=page_num,
            pages_per_copy=total_p,
        )

    def _on_copy(abs_c: int) -> None:
        _db_update_copies_confirmed(job_id, abs_c)
        _update_live_progress(
            job_id,
            status="PRINTING_IN_PROGRESS",
            copies_completed=abs_c,
            current_copy=abs_c,
        )

    def _on_watchdog(evt: str, wd_state: Dict[str, Any]) -> None:
        avail_mb = float(wd_state.get("available_ram_mb") or 0.0)
        if evt == "paused":
            _update_live_progress(
                job_id,
                status="WAITING_FOR_RAM",
                available_ram_mb=avail_mb,
                ram_watchdog=dict(wd_state),
            )
            try:
                _al.append_audit_event(
                    "PRINT_PAUSED_LOW_RAM",
                    {
                        "job_id": job_id,
                        "batch_id": batch_rec["batch_id"],
                        "after_copy": int(wd_state.get("after_copy") or 0),
                        "available_mb": avail_mb,
                        "auto_stopped_count": len(wd_state.get("auto_stopped") or []),
                        "manual_required_count": len(wd_state.get("manual_required") or []),
                    },
                )
            except Exception as audit_err:
                logger.warning("Failed logging PRINT_PAUSED_LOW_RAM: %s", audit_err)
        elif evt == "poll":
            _update_live_progress(
                job_id,
                status="WAITING_FOR_RAM",
                available_ram_mb=avail_mb,
                ram_watchdog=dict(wd_state),
            )
        elif evt == "resumed":
            _update_live_progress(
                job_id,
                status="PRINTING_IN_PROGRESS",
                available_ram_mb=avail_mb,
                ram_watchdog=dict(wd_state),
            )
            try:
                _al.append_audit_event(
                    "PRINT_RESUMED_RAM_RECOVERED",
                    {
                        "job_id": job_id,
                        "batch_id": batch_rec["batch_id"],
                        "after_copy": int(wd_state.get("after_copy") or 0),
                        "available_mb": avail_mb,
                        "wait_elapsed_sec": float(wd_state.get("wait_elapsed_sec") or 0.0),
                    },
                )
            except Exception as audit_err:
                logger.warning("Failed logging PRINT_RESUMED_RAM_RECOVERED: %s", audit_err)
        elif evt == "timeout":
            _update_live_progress(
                job_id,
                status="PRINTING_IN_PROGRESS",
                available_ram_mb=avail_mb,
                ram_watchdog=dict(wd_state),
                error_detail=(
                    f"Low RAM watchdog timed out after {wd_state.get('wait_elapsed_sec', 0.0)}s — "
                    "free memory and click Resume Remaining Copies"
                ),
            )
            try:
                _al.append_audit_event(
                    "PRINT_PAUSED_RAM_TIMEOUT",
                    {
                        "job_id": job_id,
                        "batch_id": batch_rec["batch_id"],
                        "after_copy": int(wd_state.get("after_copy") or 0),
                        "available_mb": avail_mb,
                        "wait_elapsed_sec": float(wd_state.get("wait_elapsed_sec") or 0.0),
                        "manual_required_count": len(wd_state.get("manual_required") or []),
                    },
                )
            except Exception as audit_err:
                logger.warning("Failed logging PRINT_PAUSED_RAM_TIMEOUT: %s", audit_err)

    aborted = False
    ram_timed_out = False
    print_res: Dict[str, Any] = {}
    try:
        if not use_preview_only:
            try:
                _ph.purge_printer_spooler(chosen_printer or None)
            except Exception as purge_exc:
                logger.warning("Spooler purge note (%s): %s", chosen_printer or "default", purge_exc)
            print_res = _invoke_silent_print_compat(
                _pb,
                pdf_buffer,
                copies_to_print=copies_to_print,
                printer_name=chosen_printer,
                paper_size=coe_paper_size,
                color_mode=color_mode,
                duplex_mode=duplex_mode,
                on_page_done=_on_page,
                on_copy_done=_on_copy,
                abort_event=abort_ev,
                send_flush_page_after=send_flush_page_after,
                start_copy_num=start_copy_num,
                total_copies=total_copies,
                on_watchdog_event=_on_watchdog,
            )
            aborted = bool(print_res.get("aborted") or abort_ev.is_set())
            ram_timed_out = bool(print_res.get("ram_timed_out"))
        else:
            # Preview-Only MUST NOT mark copies delivered or complete the print job!
            _fp_reg.mark_batch_attempt_result(
                batch_rec["batch_id"],
                attempt_rec["attempt_id"],
                success=True,
                copies_confirmed=0,
                db_path=rt.VAULT_DB_PATH,
            )
            _update_live_progress(
                job_id,
                status="PREVIEW_READY",
                printer_name="Preview-Only",
                copies_completed=0,
                current_copy=0,
                current_page=pages_per_copy,
                error_detail="",
            )
            try:
                if readiness_attestation is not None:
                    _al.append_audit_event(
                        "PRE_PRINT_CHECKLIST_VERIFIED",
                        {
                            "job_id": job_id,
                            "operator": operator_username,
                            "printer_name": "Preview-Only",
                            "paper_size_locked_coe": coe_paper_size,
                            "preview_only": True,
                            "attestation": readiness_attestation,
                        },
                    )
                _al.append_audit_event(
                    "TEST_PAPER_PREVIEW_GENERATED",
                    {
                        "job_id": job_id,
                        "batch_id": batch_rec["batch_id"],
                        "fingerprint_id": fp_rec["fingerprint_id"],
                        "pdf_sha256": pdf_sha256,
                        "operator": operator_username,
                        "copies_requested": total_copies,
                        "copies_completed": 0,
                        "seed_commitment": sel_telemetry.get("seed_commitment", ""),
                        "noise_check": sel_telemetry.get("noise_check", "PASS"),
                    },
                )
            except Exception as audit_err:
                logger.warning("Failed logging TEST_PAPER_PREVIEW_GENERATED: %s", audit_err)
            return {"aborted": False, "copies_completed": 0, "preview_only": True}

        if aborted:
            try:
                _ph.purge_printer_spooler(chosen_printer or None)
            except Exception as purge_exc:
                logger.warning("Spooler purge note (%s): %s", chosen_printer or "default", purge_exc)
            with rt._LIVE_PRINT_LOCK:
                snap = dict(rt._LIVE_PRINT_PROGRESS.get(job_id) or {})
            done_so_far = int(snap.get("copies_completed") or max(0, start_copy_num - 1))
            _db_update_copies_confirmed(job_id, done_so_far)
            _fp_reg.mark_batch_attempt_result(
                batch_rec["batch_id"],
                attempt_rec["attempt_id"],
                success=False,
                copies_confirmed=done_so_far,
                error_detail="Aborted by operator",
                db_path=rt.VAULT_DB_PATH,
            )
            if not snap.get("aborted_logged"):
                _update_live_progress(job_id, aborted_logged=True)
                try:
                    _al.append_audit_event(
                        "PRINT_JOB_ABORTED",
                        {
                            "job_id": job_id,
                            "operator": operator_username,
                            "copies_completed": done_so_far,
                            "spooler_purged": True,
                        },
                    )
                except Exception as audit_exc:
                    logger.warning("Audit append failed for PRINT_JOB_ABORTED (%s): %s", job_id, audit_exc)
            _update_live_progress(job_id, status="ABORTED", error_detail="Print aborted cleanly after current page")
            return {"aborted": True, "copies_completed": done_so_far}

        if ram_timed_out:
            try:
                _ph.purge_printer_spooler(chosen_printer or None)
            except Exception as purge_exc:
                logger.warning("Spooler purge note (%s): %s", chosen_printer or "default", purge_exc)
            with rt._LIVE_PRINT_LOCK:
                snap = dict(rt._LIVE_PRINT_PROGRESS.get(job_id) or {})
            done_so_far = int(snap.get("copies_completed") or max(0, start_copy_num - 1 + int(print_res.get("copies") or 0)))
            _db_update_copies_confirmed(job_id, done_so_far)
            _fp_reg.mark_batch_attempt_result(
                batch_rec["batch_id"],
                attempt_rec["attempt_id"],
                success=False,
                copies_confirmed=done_so_far,
                error_detail="Low RAM watchdog timeout — paused safely for deterministic /resume",
                db_path=rt.VAULT_DB_PATH,
            )
            _update_live_progress(
                job_id,
                status="PRINTING_IN_PROGRESS",
                copies_completed=done_so_far,
                error_detail="Low RAM watchdog timeout — free memory and click Resume Remaining Copies",
            )
            return {"aborted": False, "ram_timed_out": True, "copies_completed": done_so_far}

        _fp_reg.mark_batch_attempt_result(
            batch_rec["batch_id"],
            attempt_rec["attempt_id"],
            success=True,
            copies_confirmed=total_copies,
            db_path=rt.VAULT_DB_PATH,
        )
        completed_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
        _db_mark_print_job_completed(job_id, completed_at, copies_confirmed=total_copies)
        _update_live_progress(
            job_id,
            status="PRINTED",
            copies_completed=total_copies,
            current_copy=total_copies,
            current_page=pages_per_copy,
            error_detail="",
        )
        try:
            if readiness_attestation is not None:
                _al.append_audit_event(
                    "PRE_PRINT_CHECKLIST_VERIFIED",
                    {
                        "job_id": job_id,
                        "operator": operator_username,
                        "printer_name": chosen_printer,
                        "paper_size_locked_coe": coe_paper_size,
                        "preview_only": bool(use_preview_only),
                        "attestation": readiness_attestation,
                    },
                )
            _al.append_audit_event(
                "PRINT_JOB_COMPLETED",
                {
                    "job_id": job_id,
                    "batch_id": batch_rec["batch_id"],
                    "fingerprint_id": fp_rec["fingerprint_id"],
                    "attempt_number": attempt_rec["attempt_number"],
                    "is_retry": batch_bundle.get("is_retry", False) or is_resume,
                    "resumed": is_resume,
                    "pdf_sha256": pdf_sha256,
                    "operator": operator_username,
                    "copies": total_copies,
                    "paper_size": coe_paper_size,
                    "color_mode": color_mode,
                    "duplex_mode": duplex_mode,
                    "question_count": len(selected_qids),
                    "selected_qids": list(selected_qids),
                    "seed_commitment": sel_telemetry.get("seed_commitment", ""),
                    "bucket_commitments": sel_telemetry.get("bucket_commitments", {}),
                    "noise_check": sel_telemetry.get("noise_check", "PASS"),
                    "shannon_entropy": sel_telemetry.get("shannon_entropy"),
                    "monobit_ratio": sel_telemetry.get("monobit_ratio"),
                    "text_watermark_enabled": bool(embed_report.get("text_watermark_enabled")),
                    "completed_at": completed_at,
                },
            )
        except Exception as audit_err:
            logger.warning("Failed logging PRINT_JOB_COMPLETED: %s", audit_err)
        return {"aborted": False, "copies_completed": total_copies}
    except Exception as print_err:
        try:
            _ph.purge_printer_spooler(chosen_printer or None)
        except Exception as purge_exc:
            logger.warning("Error-path spooler purge note (%s): %s", chosen_printer or "default", purge_exc)
        _fp_reg.mark_batch_attempt_result(
            batch_rec["batch_id"],
            attempt_rec["attempt_id"],
            success=False,
            error_detail=str(print_err),
            db_path=rt.VAULT_DB_PATH,
        )
        _update_live_progress(job_id, status="ERROR", error_detail=str(print_err))
        raise
    finally:
        _cc.scrub_bytearray(pdf_buffer)
        del pdf_buffer
        try:
            _pb._trim_process_working_set()
        except Exception:
            gc.collect()
        with rt._LIVE_PRINT_LOCK:
            rt._LIVE_ABORT_EVENTS.pop(job_id, None)
            rt._PRINT_JOB_WORKERS.pop(job_id, None)

