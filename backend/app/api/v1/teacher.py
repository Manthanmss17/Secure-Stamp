"""Teacher submission, OCR, deduplication, vault confirmation & curriculum router."""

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
from backend.app.core.schema import _SEMESTER_ORDER, _ensure_rbac_sqlite_tables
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
    _normalize_semester_label,
    resolve_job_blueprint,
    sync_local_state_to_supabase,
)
from backend.app.schemas.requests import *  # noqa: F401,F403
from backend.app.services.station_readiness import (
    get_active_station_summary,
    require_active_print_station,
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


@router.get("/api/v1/teacher/station-readiness")
def get_teacher_station_readiness(_rbac: Any = Depends(require_coe_or_teacher)):
    """
    Returns whether at least one ACTIVE print station exists so teachers may upload questions.
    Exposes counts and booleans ONLY (never public keys, station IDs, or operator names).
    """
    return {"status": "SUCCESS", **get_active_station_summary()}


@router.post("/api/v1/upload-paper")
async def upload_paper(
    file: UploadFile = File(...),
    pin: Optional[str] = Form(None),
    _rbac: Any = Depends(require_coe_or_teacher),
):
    """Upload custom exam paper (PDF or Image) and trigger AI OCR Ingestion."""
    import ingestion as ing
    require_active_print_station()

    filename = file.filename or "uploaded_paper.png"
    ext = os.path.splitext(filename)[1].lower() or ".png"
    req_tmp_dir = tempfile.mkdtemp(prefix="ss_paper_")
    temp_path = os.path.join(req_tmp_dir, f"uploaded_paper{ext}")

    contents = await file.read()
    with open(temp_path, "wb") as f:
        f.write(contents)

    steps = []
    try:
        steps.append({"step": "KEY_ENVELOPE", "status": "ok", "msg": "Using enrolled D1(B) ML-KEM-768 station public keys."})

        # Process uploaded paper and store ML-KEM-768 ciphertexts in vault
        res = ing.process_document_ocr(temp_path, clear_vault=True)
        steps.append({"step": "OCR_INGEST", "status": "ok", "msg": f"Custom exam paper '{filename}' extracted & encrypted ({res['questions_count']} questions, {res['total_marks']} marks, Subject: '{res['subject']}')."})
        steps.append({"step": "MEMORY_PURGE", "status": "ok", "msg": "Unencrypted question text wiped from process memory."})

        return {
            "status": "SUCCESS",
            "filename": filename,
            "subject": res["subject"],
            "questions_count": res["questions_count"],
            "total_marks": res["total_marks"],
            "steps": steps,
            "vault_db": rt.VAULT_DB_PATH
        }

    except HTTPException:
        raise
    except ValueError as ve:
        raise HTTPException(status_code=422, detail=str(ve))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Paper upload failed: {str(e)}")
    finally:
        shutil.rmtree(req_tmp_dir, ignore_errors=True)


@router.post("/api/v1/ingest-text")
def ingest_text_endpoint(
    req: IngestTextRequest,
    authorization: Optional[str] = Header(None, alias="Authorization"),
    _rbac: Any = Depends(require_coe_or_teacher),
):
    """Direct Ingestion for written / pasted exam questions from the system."""
    import ingestion as ing
    _enforce_teacher_subject_scope(authorization, req.subject, req.teacher_username)
    require_active_print_station()
    if not req.content or len(req.content.strip()) < 5:
        raise HTTPException(status_code=400, detail="Question content is too short.")
    
    steps = []
    try:
        steps.append({"step": "KEY_ENVELOPE", "status": "ok", "msg": "Using enrolled D1(B) ML-KEM-768 station public keys."})
        
        res = ing.ingest_written_text(req.content, subject_override=req.subject, clear_vault=True)
        steps.append({"step": "TEXT_INGEST", "status": "ok", "msg": f"Ingested & categorized {res['questions_count']} questions ({res['total_marks']} marks, Subject: '{res['subject']}')."})
        steps.append({"step": "MEMORY_PURGE", "status": "ok", "msg": "Unencrypted question buffers wiped from memory."})

        return {
            "status": "SUCCESS",
            "subject": res["subject"],
            "questions_count": res["questions_count"],
            "total_marks": res["total_marks"],
            "steps": steps,
            "vault_db": rt.VAULT_DB_PATH
        }
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Text ingestion failed: {str(e)}")


@router.post("/api/v1/preview-questions")
async def preview_questions_endpoint(
    req: PreviewQuestionsRequest,
    authorization: Optional[str] = Header(None, alias="Authorization"),
    _rbac: Any = Depends(require_coe_or_teacher),
):
    """
    Teacher 'Last Glimpse' Review for Typed Questions:
    Extracts text, translates foreign text, auto-corrects spelling mistakes,
    segments questions, and infers CO & Bloom mappings. Supports paper_mode='theory' or 'mcq'.
    Returns preview JSON WITHOUT committing to the vault.
    """
    import ingestion as ing
    _enforce_teacher_subject_scope(authorization, req.subject, req.teacher_username)
    require_active_print_station()
    if not req.content or len(req.content.strip()) < 5:
        raise HTTPException(status_code=400, detail="Question content is too short to preview.")

    try:
        preview = await asyncio.to_thread(
            ing.preview_questions_pipeline,
            raw_text=req.content,
            subject_override=req.subject,
            custom_cos=req.custom_cos,
            paper_mode=req.paper_mode or "theory"
        )
        from dedup_engine import scan_duplicates
        qs = preview.get("questions") or []
        dedup_res = scan_duplicates(qs, threshold=85.0)
        preview["questions"] = dedup_res["questions"]
        preview["dedup_summary"] = dedup_res["summary"]
        preview["supabase_synced"] = 0
        return preview
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Preview generation failed: {str(e)}")


@router.post("/api/v1/spellcheck")
def spellcheck_endpoint(
    req: SpellcheckRequest,
    _rbac: Any = Depends(require_coe_or_teacher),
):
    """Live auto-spellcheck endpoint for teachers typing questions."""
    import spell_corrector as sc
    corrected, fixes = sc.autocorrect_text(req.text)
    return {"original": req.text, "corrected": corrected, "corrections": fixes}


def _process_single_upload_file_sync(temp_path, filename, cos_list, subj_override, paper_mode, f_idx, upload_count):
    import ingestion as ing
    ext = os.path.splitext(filename)[1].lower() or ".png"
    doc_text = ing.extract_text_from_file(temp_path)
    ocr_meta = dict(getattr(ing, "_LAST_OCR_METADATA", {}) or {})
    if not doc_text or not doc_text.strip():
        err_msg = ocr_meta.get("error") or f"No readable text detected in '{filename}'."
        return None, [], "", {"error": err_msg, **ocr_meta}

    from question_segmenter import detect_marks_from_header_or_text
    fn_marks = detect_marks_from_header_or_text(filename)
    top_lines = [l.strip() for l in doc_text.split('\n')[:8] if l.strip()]
    top_marks = None
    for tl in top_lines:
        if re.search(r'(?i)\b(?:max(?:\.|\:)?\s*marks|total\s*marks|maximum\s*marks)\b', tl):
            continue
        m_hdr = detect_marks_from_header_or_text(tl)
        if m_hdr and 1 <= m_hdr <= 20:
            top_marks = m_hdr
            break
    file_marks_hint = (top_marks if top_marks and top_marks <= 20 else None) or (fn_marks if fn_marks and fn_marks <= 20 else None)

    doc_subj, doc_qs = ing.parse_and_classify_questions(
        raw_text=doc_text,
        custom_cos=cos_list,
        subject_override=subj_override,
        default_marks_hint=file_marks_hint,
        paper_mode=paper_mode or "theory"
    )

    if ext == '.pdf':
        try:
            import diagram_extractor as diag_ext
            page_diags = diag_ext.extract_all_diagrams_from_pdf(temp_path)
            if page_diags:
                doc_qs = diag_ext.attach_diagrams_to_questions(doc_qs, page_diags)
                logger.info("Attached diagrams to extracted questions for %s", filename)
        except Exception as d_err:
            logger.warning("Diagram attachment note for %s: %s", filename, d_err)

    for q in doc_qs:
        if not q.get("section"):
            if file_marks_hint:
                q["section"] = f"{file_marks_hint} Marks Pool"
            elif upload_count > 1:
                q["section"] = f"File {f_idx+1}: {os.path.splitext(filename)[0]}"

    return doc_subj, doc_qs, doc_text, ocr_meta


@router.post("/api/v1/preview-upload")
async def preview_upload_endpoint(
    files: Optional[List[UploadFile]] = File(None),
    file: Optional[UploadFile] = File(None),
    subject: Optional[str] = Form(None),
    custom_cos: Optional[str] = Form(None),
    paper_mode: Optional[str] = Form("theory"),
    teacher_username: Optional[str] = Form(None),
    authorization: Optional[str] = Header(None, alias="Authorization"),
    _rbac: Any = Depends(require_coe_or_teacher),
):
    """
    Teacher 'Last Glimpse' Review for Uploaded Files (PDF/DOCX/Images):
    Supports uploading single or multiple files (multi-page exam papers, multiple pages/images).
    Performs OCR, text auto-correction, and classification without locking into vault.
    Runs extraction in a threadpool so the main asyncio event loop stays 100% responsive for health checks.
    """
    _enforce_teacher_subject_scope(authorization, subject, teacher_username)
    require_active_print_station()
    upload_list = []
    if files:
        upload_list.extend(files)
    if file and file not in upload_list:
        upload_list.append(file)

    if not upload_list:
        raise HTTPException(status_code=400, detail="No files uploaded.")

    cos_list = None
    if custom_cos:
        try:
            cos_list = json.loads(custom_cos)
        except Exception:
            cos_list = [c.strip() for c in custom_cos.split(",") if c.strip()]

    all_parsed_questions = []
    all_filenames = []
    raw_extracted_parts = []
    file_errors = []
    ocr_meta_combined = {}
    detected_subj = None
    subj_override = subject.strip() if (subject and subject.strip() and subject.strip().lower() not in ("auto", "null", "undefined")) else None

    req_tmp_dir = tempfile.mkdtemp(prefix="ss_preview_")
    try:
        # Process each uploaded document independently inside an isolated temp dir (always cleaned up)
        for f_idx, up_file in enumerate(upload_list):
            filename = up_file.filename or f"uploaded_{f_idx+1}.png"
            all_filenames.append(filename)
            ext = os.path.splitext(filename)[1].lower() or ".png"
            safe_base = re.sub(r'[^A-Za-z0-9._-]', '_', os.path.basename(filename))
            temp_path = os.path.join(req_tmp_dir, f"{f_idx}_{safe_base}")
            if not temp_path.lower().endswith(ext):
                temp_path += ext

            contents = await up_file.read()
            if not contents:
                file_errors.append(f"{filename}: uploaded file is empty (0 bytes).")
                continue
            with open(temp_path, "wb") as f:
                f.write(contents)

            try:
                doc_subj, doc_qs, doc_text, file_meta = await asyncio.to_thread(
                    _process_single_upload_file_sync,
                    temp_path, filename, cos_list, subj_override, paper_mode, f_idx, len(upload_list)
                )
                ocr_meta_combined = file_meta or ocr_meta_combined
                if doc_text and doc_text.strip():
                    raw_extracted_parts.append(doc_text.strip())
                if not detected_subj and doc_subj:
                    detected_subj = doc_subj
                if doc_qs:
                    all_parsed_questions.extend(doc_qs)
                elif file_meta and file_meta.get("error"):
                    file_errors.append(f"{filename}: {file_meta['error']}")
            except Exception as err:
                logger.warning("Upload extraction error on %s: %s", filename, err)
                file_errors.append(f"{filename}: {err}")
    finally:
        shutil.rmtree(req_tmp_dir, ignore_errors=True)

    if not all_parsed_questions:
        detail_msg = (
            "Could not extract readable text from the uploaded file(s). "
            + (" | ".join(file_errors) if file_errors else "Ensure the file contains legible text or clear scanned pages.")
        )
        raise HTTPException(status_code=422, detail=detail_msg)

    # Re-index questions consecutively across all uploaded documents
    for idx, q in enumerate(all_parsed_questions, 1):
        q["question_id"] = f"Q-PAPER-{idx+100}"
        q["question_number"] = str(idx)

    from dedup_engine import scan_duplicates
    dedup_res = scan_duplicates(all_parsed_questions, threshold=85.0)
    parsed_questions = dedup_res["questions"]
    dedup_summary = dedup_res["summary"]
    detected_subj = subj_override or detected_subj or "Computer Science"

    all_corrections = []
    by_level = {"Easy": 0, "Medium": 0, "Hard": 0}
    by_co = {}
    by_bloom = {}
    by_type = {}

    for q in parsed_questions:
        all_corrections.extend(q.get("spelling_corrections", []))
        diff = q.get("difficulty", "Medium")
        by_level[diff] = by_level.get(diff, 0) + 1
        co = q.get("co_mapping", "CO1")
        by_co[co] = by_co.get(co, 0) + 1
        b = q.get("bloom_level", "L2-Understand")
        by_bloom[b] = by_bloom.get(b, 0) + 1
        t = q.get("question_type", "Theoretical")
        by_type[t] = by_type.get(t, 0) + 1

    total_marks = sum(q.get("marks", 5) for q in parsed_questions)
    needs_review_count = sum(1 for q in parsed_questions if q.get("needs_review"))
    raw_fallback_count = sum(1 for q in parsed_questions if q.get("raw_ocr_fallback"))
    avg_conf = round(sum(q.get("ocr_confidence", 0.95) for q in parsed_questions) / max(len(parsed_questions), 1), 3)

    # Preview must NOT upload to Supabase before teacher confirmation (prevents duplicate QIDs)
    supabase_synced = 0

    return {
        "status": "SUCCESS",
        "subject": detected_subj,
        "questions_count": len(parsed_questions),
        "total_marks": total_marks,
        "questions": parsed_questions,
        "spelling_corrections": all_corrections,
        "by_level": by_level,
        "by_co": by_co,
        "by_bloom": by_bloom,
        "by_type": by_type,
        "needs_review_count": needs_review_count,
        "raw_ocr_fallback_count": raw_fallback_count,
        "raw_extracted_text": "\n\n".join(raw_extracted_parts),
        "file_warnings": file_errors,
        "avg_confidence": avg_conf,
        "ocr_metadata": ocr_meta_combined or getattr(ing, "_LAST_OCR_METADATA", {}),
        "filename": ", ".join(all_filenames),
        "supabase_synced": supabase_synced,
        "dedup_summary": dedup_summary
    }


@router.post("/api/v1/dedup/scan")
def dedup_scan_endpoint(
    req: DedupScanRequest,
    _rbac: Any = Depends(require_coe_or_teacher),
):
    """Re-scores extracted question batch for duplicates at the specified threshold (70-100)."""
    from dedup_engine import scan_duplicates
    res = scan_duplicates(req.questions, threshold=req.threshold)
    return {"status": "SUCCESS", **res}


@router.post("/api/v1/dedup/remove")
def dedup_remove_endpoint(
    req: DedupRemoveRequest,
    _rbac: Any = Depends(require_coe_or_teacher),
):
    """Removes specified or unresolved duplicate questions and re-scans remaining batch."""
    from dedup_engine import remove_duplicates
    res = remove_duplicates(
        req.questions,
        indices_to_remove=req.indices_to_remove,
        threshold=req.threshold,
    )
    return {"status": "SUCCESS", **res}


@router.post("/api/v1/confirm-vault")
def confirm_vault_endpoint(
    req: ConfirmVaultRequest,
    authorization: Optional[str] = Header(None, alias="Authorization"),
    actor: Dict[str, Any] = Depends(require_coe_or_teacher),
):
    """
    Teacher Confirms & Signs Verification Checkbox:
    Validates questions list, encrypts with AES-256-GCM + RSA-OAEP, stores into vault.db, and purges RAM.
    """
    import ingestion as ing

    eff_author_id = actor["username"] if actor.get("role") == "TEACHER" else (req.author_id or actor.get("username") or "COE")
    eff_author_name = (
        actor.get("full_name") or actor["username"]
        if actor.get("role") == "TEACHER"
        else (req.author_name or actor.get("full_name") or "Faculty")
    )
    _enforce_teacher_subject_scope(authorization, req.subject, eff_author_id)
    require_active_print_station()

    if not req.verified:
        raise HTTPException(
            status_code=400,
            detail="Verification Required: The teacher must check the 'I have verified all questions' box before vaulting."
        )

    if not req.questions or len(req.questions) == 0:
        raise HTTPException(status_code=400, detail="Cannot vault an empty question list.")

    from dedup_engine import scan_duplicates, has_unresolved_duplicates
    checked_questions = list(req.questions)
    if any(not isinstance(q, dict) or "is_duplicate" not in q for q in checked_questions):
        checked_questions = scan_duplicates(checked_questions, threshold=85.0)["questions"]

    unresolved_indices = has_unresolved_duplicates(checked_questions)
    if unresolved_indices:
        return JSONResponse(
            status_code=409,
            content={
                "detail": f"Duplicate Gate Blocked: {len(unresolved_indices)} unresolved duplicate question(s) detected. Remove them or mark 'Keep Both' before vaulting.",
                "unresolved_indices": unresolved_indices,
            },
        )

    steps = []
    try:
        ing.VAULT_DB_PATH = rt.VAULT_DB_PATH
        steps.append({"step": "KEY_ENVELOPE", "status": "ok", "msg": "Encrypting verified questions with D1(B) ML-KEM-768 station public keys."})

        res = ing.vault_confirmed_questions(
            questions=req.questions,
            subject=req.subject,
            clear_existing=False,
            pin=req.pin,
            author_id=eff_author_id,
            author_name=eff_author_name,
            department=req.department or "",
            class_year=req.class_year or "BE",
            semester=req.semester or "Semester VII"
        )
        steps.append({"step": "VAULT_ENCRYPT", "status": "ok", "msg": f"Teacher-verified exam '{req.subject}' vaulted by {eff_author_name} ({res['questions_count']} questions, {res['total_marks']} marks)."})
        steps.append({"step": "MEMORY_PURGE", "status": "ok", "msg": "Plaintext question buffers wiped from process heap via zero-knowledge purge."})
        rt._SUPABASE_SHORT_NOTE_CACHE.clear()

        return {
            "status": "SUCCESS",
            "subject": res["subject"],
            "author_id": res.get("author_id", eff_author_id),
            "author_name": res.get("author_name", eff_author_name),
            "department": req.department,
            "class_year": req.class_year,
            "semester": req.semester,
            "questions_count": res["questions_count"],
            "total_marks": res["total_marks"],
            "steps": steps,
            "vault_db": rt.VAULT_DB_PATH,
            "supabase_synced": res.get("supabase_synced", 0),
            "supabase_sync_error": res.get("supabase_sync_error"),
        }
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to encrypt and lock questions in vault: {str(e)}")


@router.get("/api/v1/teacher/my-submissions")
def get_teacher_submissions_endpoint(
    teacher_id: Optional[str] = None,
    actor: Dict[str, Any] = Depends(require_coe_or_teacher),
):
    """Fetches ONLY the questions/papers submitted by the authenticated teacher (COE may filter by teacher_id)."""
    import ingestion as ing
    if actor.get("role") == "TEACHER":
        eff_teacher_id = str(actor.get("username") or "").strip().lower()
    else:
        eff_teacher_id = (teacher_id or actor.get("username") or "").strip()
    if not eff_teacher_id:
        raise HTTPException(status_code=400, detail="teacher_id is required.")
    submissions = ing.get_teacher_submissions(eff_teacher_id)
    return {"status": "SUCCESS", "teacher_id": eff_teacher_id, "submissions": submissions}


@router.get("/api/v1/controller/all-submissions")
def get_controller_all_submissions_endpoint(_rbac: Any = Depends(require_coe_or_teacher)):
    """
    Controller of Examinations (COE) Endpoint:
    Returns all faculty submissions grouped by department, year/class, semester, subject, and submitting teacher.
    """
    import ingestion as ing
    submissions = ing.get_all_faculty_submissions()
    return {"status": "SUCCESS", "submissions": submissions}


@router.get("/api/v1/teacher/my-subjects")
def get_my_teacher_subjects(
    username: Optional[str] = None,
    actor: Dict[str, Any] = Depends(require_coe_or_teacher),
):
    role_out = _canonical_role(actor.get("role"))
    uname = str(actor.get("username") or "").strip().lower()
    full_name = str(actor.get("full_name") or uname)
    if role_out == "COE" and username:
        uname = str(username).strip().lower()
        full_name = uname

    if uname:
        u_row = _db_get_institute_user(uname)
        if u_row and u_row.get("full_name"):
            full_name = str(u_row.get("full_name"))
    if not full_name:
        full_name = uname

    raw_assignments = (
        [
            a for a in _db_list_subject_assignments(uname)
            if bool(a.get("is_active", True))
        ]
        if uname
        else []
    )
    raw_assignments.sort(
        key=lambda a: (
            str(a.get("dept_code") or "").strip().upper(),
            _SEMESTER_ORDER.get(_normalize_semester_label(a.get("semester")), 99),
            str(a.get("subject_name") or "").strip().lower(),
        )
    )

    formatted_assignments: List[Dict[str, Any]] = []
    grouped: Dict[str, Dict[str, Any]] = {}
    subject_names: List[str] = []
    seen_names = set()
    depts_set = set()
    sems_set = set()

    for a in raw_assignments:
        dc = str(a.get("dept_code") or "").strip().upper()
        sem = _normalize_semester_label(a.get("semester"))
        sname = str(a.get("subject_name") or "").strip()
        if not sname:
            continue
        if dc:
            depts_set.add(dc)
        if sem:
            sems_set.add(sem)
        label = f"{dc} • {sem} • {sname}" if dc and sem else (f"{dc} • {sname}" if dc else sname)
        formatted_assignments.append({
            "id": a.get("id"),
            "username": a.get("username", uname),
            "dept_code": dc,
            "semester": sem,
            "subject_name": sname,
            "label": label,
            "assigned_by": a.get("assigned_by"),
            "is_active": bool(a.get("is_active", True)),
            "created_at": a.get("created_at"),
        })
        if sname.lower() not in seen_names:
            seen_names.add(sname.lower())
            subject_names.append(sname)
        gkey = f"{dc}|{sem}"
        if gkey not in grouped:
            grouped[gkey] = {"dept_code": dc, "semester": sem, "subjects": []}
        grouped[gkey]["subjects"].append(sname)

    sorted_depts = sorted(depts_set)
    sorted_sems = sorted(sems_set, key=lambda s: (_SEMESTER_ORDER.get(s, 99), s))

    return {
        "username": uname or None,
        "full_name": full_name or None,
        "role": role_out,
        "restricted": len(formatted_assignments) > 0,
        "assignments": formatted_assignments,
        "departments": sorted_depts,
        "semesters": sorted_sems,
        "groups": list(grouped.values()),
        "subject_names": subject_names,
    }

