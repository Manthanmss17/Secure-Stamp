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
from backend.app.core.database import check_database_readiness, connect_sqlite, database_exists_or_postgres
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


@router.post("/api/v1/fetch-paper", response_model=PaperPayloadResponse)
def fetch_paper(request: PaperFetchRequest, _rbac: Any = Depends(require_coe_or_teacher)):
    """
    Blind Server Endpoint:
    Queries encrypted ciphertext blocks from Supabase cloud vault or local vault.db
    without possessing decryption keys. Supports stratified difficulty quotas.
    """
    has_quota_config = any(
        v is not None
        for v in (
            request.difficulty_quota,
            request.easy_pct,
            request.medium_pct,
            request.moderate_pct,
            request.hard_pct,
            request.blueprint,
            request.pattern_blueprint,
            request.pattern_id,
        )
    )

    def _sb_rows_to_tuples(subject_filter: str, diff_filter: Optional[str] = None, strict_subject: bool = False) -> List[Tuple]:
        sb = rt.create_supabase_client()
        if sb is None:
            return []
        try:
            sb_rows = _fetch_all_supabase_questions(sb, "qid, topic, difficulty, kem_ct, aes_ct, created_at")
        except Exception as e:
            logger.warning("Supabase fetch-paper query failed: %s", e)
            return []

        subj_norm = subject_filter.strip().lower()
        match_all = subj_norm in ("general", "all", "")
        diff_norm = normalize_difficulty_tier(diff_filter) if (diff_filter and diff_filter.lower() not in ["all", "any", ""]) else None

        tuples = []
        for r in sb_rows:
            r_topic = str(r.get("topic") or "General").strip() or "General"
            r_topic_norm = r_topic.lower()
            if not match_all:
                if not (r_topic_norm == subj_norm or subj_norm in r_topic_norm or r_topic_norm in subj_norm):
                    continue
            r_diff = normalize_difficulty_tier(r.get("difficulty"))
            if diff_norm and r_diff != diff_norm:
                continue
            qid = r.get("qid")
            created_at = r.get("created_at") or "2026-10-07T16:12:53Z"
            co_tag = f"CO{((int(qid or 1)) % 4) + 1}"
            tuples.append((
                f"Q-SB-{qid}",
                5,
                created_at,
                "2030-01-01T00:00:00Z",
                _decode_b64_safe(r.get("kem_ct")),
                _decode_b64_safe(r.get("aes_ct")),
                r_diff,
                "L2-Understand",
                co_tag,
                r_topic,
            ))
        if not tuples and not strict_subject and sb_rows:
            # Fallback to all Supabase rows only in non-quota legacy mode
            return _sb_rows_to_tuples("General", diff_filter=None, strict_subject=True)
        return tuples

    active_subject = request.subject
    active_diff = request.difficulty or "All"
    active_co = request.co or "All"

    if has_quota_config:
        try:
            eff_quota_in = request.difficulty_quota
            inferred_total = request.total_questions
            eff_easy_pct = request.easy_pct
            eff_mod_pct = request.medium_pct if request.medium_pct is not None else request.moderate_pct
            eff_hard_pct = request.hard_pct
            norm_bp = resolve_job_blueprint(
                {
                    "pattern_blueprint": request.pattern_blueprint,
                    "blueprint": request.blueprint,
                    "pattern_id": request.pattern_id,
                },
                subject_hint=request.subject,
                allow_subject_fallback=False,
            )
            if isinstance(norm_bp, dict):
                if inferred_total is None and eff_quota_in is None:
                    inferred_total = max(1, _pattern_schema.total_subquestions(norm_bp))
                dist = norm_bp.get("difficulty_distribution") or {}
                if eff_easy_pct is None and eff_mod_pct is None and eff_hard_pct is None and eff_quota_in is None:
                    eff_easy_pct = dist.get("easy_pct", 30)
                    eff_mod_pct = dist.get("medium_pct", 50)
                    eff_hard_pct = dist.get("hard_pct", 20)
            if inferred_total is None and eff_quota_in is None:
                inferred_total = max(1, round(request.total_marks / 5))
            quota, _ = resolve_difficulty_quota(
                total_questions=inferred_total,
                difficulty_quota=eff_quota_in,
                easy_pct=eff_easy_pct,
                moderate_pct=eff_mod_pct,
                hard_pct=eff_hard_pct
            )
        except ValueError as ve:
            raise HTTPException(status_code=400, detail=str(ve))

        # Prefer Supabase when configured & populated; otherwise query local vault.db
        quota_rows = _sb_rows_to_tuples(request.subject, strict_subject=True)
        if not quota_rows and database_exists_or_postgres(rt.VAULT_DB_PATH):
            conn = connect_sqlite(rt.VAULT_DB_PATH)
            cursor = conn.cursor()
            subj_norm = request.subject.strip().lower()
            q_sql = """
                SELECT question_id, marks, valid_from, valid_until, enc_key_blob, ciphertext_blob,
                       COALESCE(difficulty, 'Medium'), COALESCE(bloom_level, 'L2-Understand'),
                       COALESCE(co_mapping, 'CO1'), COALESCE(topic, 'General')
                FROM encrypted_questions
                WHERE 1=1
            """
            q_params: List[Any] = []
            if subj_norm not in ("general", "all", ""):
                q_sql += " AND (LOWER(subject) = LOWER(?) OR LOWER(topic) = LOWER(?))"
                q_params.extend([request.subject, request.subject])
            if request.co and request.co.upper() not in ["ALL", "ANY", ""]:
                q_sql += " AND UPPER(co_mapping) = ?"
                q_params.append(request.co.upper())
            cursor.execute(q_sql, tuple(q_params))
            quota_rows = cursor.fetchall()
            conn.close()

        pools: Dict[str, List[Any]] = {"easy": [], "medium": [], "hard": []}
        for r in quota_rows:
            pools[normalize_difficulty_tier(r[6])].append(r)

        available = {tier: len(pools[tier]) for tier in DIFFICULTY_TIERS}
        shortfalls = {tier: quota[tier] - available[tier] for tier in DIFFICULTY_TIERS if quota[tier] > available[tier]}
        if shortfalls:
            parts = [
                f"{tier}: requested {quota[tier]}, available {available[tier]} (short {shortfalls[tier]})"
                for tier in DIFFICULTY_TIERS if tier in shortfalls
            ]
            raise HTTPException(
                status_code=400,
                detail=f"Insufficient vault stock for '{request.subject}': " + "; ".join(parts) +
                       f". Requested={quota}, Available={available}, Shortfall={shortfalls}"
            )

        from backend.app.services import entropy_selection as _sel
        import audit_log as _al

        chosen_rows = []
        bucket_commits = {}
        try:
            for tier in DIFFICULTY_TIERS:
                if quota[tier] > 0:
                    picked, b_meta = _sel._fisher_yates_select(
                        pools[tier],
                        quota[tier],
                        domain_context=f"FETCH-PAPER|{request.subject}|{tier}|COE",
                    )
                    chosen_rows.extend(picked)
                    bucket_commits[tier] = b_meta["seed_commitment"]
        except _sel.NoiseHealthError as nhe:
            try:
                _al.append_audit_event("NOISE_HEALTH_FAILED", {"route": "/api/v1/fetch-paper", "error": str(nhe)})
            except Exception as audit_exc:
                logger.warning("Audit append failed for NOISE_HEALTH_FAILED: %s", audit_exc)
            raise HTTPException(status_code=500, detail=f"[check Noise] failure: {nhe}")

        if bucket_commits:
            entropy_seed = hashlib.sha256(
                "|".join(f"{t}:{bucket_commits[t]}" for t in sorted(bucket_commits)).encode("utf-8")
            ).hexdigest()
        else:
            s_buf, s_meta = _sel.harvest_and_validate_entropy(f"FETCH-PAPER|{request.subject}|empty|COE")
            try:
                entropy_seed = s_meta["seed_commitment"]
            finally:
                _sel._scrub_bytearray(s_buf)

        fetch_audit_meta = {
            "subject": request.subject,
            "seed_commitment": entropy_seed,
            "bucket_commitments": bucket_commits,
            "noise_check": "PASS",
            "selected_qids": [str(r[0]) for r in chosen_rows],
        }
        active_subject = request.subject
        active_diff = f"Quota (E:{quota['easy']}/M:{quota['medium']}/H:{quota['hard']})"
    else:
        rows: List[Tuple] = []
        if database_exists_or_postgres(rt.VAULT_DB_PATH):
            conn = connect_sqlite(rt.VAULT_DB_PATH)
            cursor = conn.cursor()

            # Dynamic fallback: find matching subject in vault (case-insensitive)
            cursor.execute("SELECT DISTINCT subject FROM encrypted_questions")
            avail = [r[0] for r in cursor.fetchall()]
            matched = None
            for s in avail:
                if s.strip().lower() == request.subject.strip().lower():
                    matched = s
                    break
            if matched:
                active_subject = matched
            elif avail:
                active_subject = avail[0]

            query = """
                SELECT question_id, marks, valid_from, valid_until, enc_key_blob, ciphertext_blob,
                       COALESCE(difficulty, 'Medium'), COALESCE(bloom_level, 'L2-Understand'),
                       COALESCE(co_mapping, 'CO1'), COALESCE(topic, 'General')
                FROM encrypted_questions
                WHERE LOWER(subject) = LOWER(?)
            """
            params = [active_subject]

            if request.difficulty and request.difficulty.lower() not in ["all", "any", ""]:
                query += " AND LOWER(difficulty) = ?"
                params.append(request.difficulty.lower())

            if request.co and request.co.upper() not in ["ALL", "ANY", ""]:
                query += " AND UPPER(co_mapping) = ?"
                params.append(request.co.upper())

            cursor.execute(query, tuple(params))
            rows = cursor.fetchall()
            if not rows or sum(r[1] for r in rows) < request.total_marks:
                cursor.execute("""
                    SELECT question_id, marks, valid_from, valid_until, enc_key_blob, ciphertext_blob,
                           COALESCE(difficulty, 'Medium'), COALESCE(bloom_level, 'L2-Understand'),
                           COALESCE(co_mapping, 'CO1'), COALESCE(topic, 'General')
                    FROM encrypted_questions
                    WHERE LOWER(subject) = LOWER(?)
                """, (active_subject,))
                rows = cursor.fetchall()
                if rows:
                    active_diff = "Comprehensive / Multi-Level"
                    active_co = "Comprehensive / Multi-CO"

            if not rows:
                cursor.execute("""
                    SELECT question_id, marks, valid_from, valid_until, enc_key_blob, ciphertext_blob,
                           COALESCE(difficulty, 'Medium'), COALESCE(bloom_level, 'L2-Understand'),
                           COALESCE(co_mapping, 'CO1'), COALESCE(topic, 'General'), subject
                    FROM encrypted_questions
                """)
                all_vault_rows = cursor.fetchall()
                if all_vault_rows:
                    active_subject = all_vault_rows[0][10]
                    rows = [r[:10] for r in all_vault_rows]
                    active_diff = "All (Fallback)"
                    active_co = "All (Fallback)"

            conn.close()

        if not rows:
            rows = _sb_rows_to_tuples(request.subject, diff_filter=request.difficulty, strict_subject=False)
            if rows:
                active_subject = request.subject

        if not rows:
            raise HTTPException(
                status_code=404,
                detail="No encrypted questions found in Supabase or vault.db. Run AI Ingestion or upload a paper first."
            )

        from backend.app.services import entropy_selection as _sel
        import audit_log as _al

        try:
            shuffled_rows, shuffle_meta = _sel._fisher_yates_select(
                rows,
                len(rows),
                domain_context=f"FETCH-PAPER|{active_subject}|all|COE",
            )
            entropy_seed = shuffle_meta.get("seed_commitment") or hashlib.sha256(f"{active_subject}|all".encode("utf-8")).hexdigest()
        except _sel.NoiseHealthError as nhe:
            try:
                _al.append_audit_event("NOISE_HEALTH_FAILED", {"route": "/api/v1/fetch-paper", "error": str(nhe)})
            except Exception as audit_exc:
                logger.warning("Audit append failed for NOISE_HEALTH_FAILED: %s", audit_exc)
            raise HTTPException(status_code=500, detail=f"[check Noise] failure: {nhe}")

        # Fast non-deterministic subset selection matching requested marks (<1ms)
        total_avail = sum(r[1] for r in shuffled_rows)
        if request.total_marks >= total_avail:
            chosen_rows = shuffled_rows
        elif request.total_marks <= 25:
            short_rows = [r for r in shuffled_rows if r[1] <= 2]
            five_mark_rows = [r for r in shuffled_rows if r[1] == 5]
            if not five_mark_rows:
                five_mark_rows = [r for r in shuffled_rows if 2 < r[1] < 10]

            chosen_short = []
            if short_rows:
                q_2m = [r for r in short_rows if r[1] == 2]
                q_1m = [r for r in short_rows if r[1] == 1]
                if len(q_2m) >= 2 and len(q_1m) >= 1:
                    chosen_short = [q_2m[0], q_2m[1], q_1m[0]]
                elif len(short_rows) >= 3:
                    chosen_short = short_rows[:3]
                else:
                    chosen_short = list(short_rows)

            chosen_long = []
            for r in five_mark_rows[:4]:
                r_list = list(r)
                r_list[1] = 5
                chosen_long.append(tuple(r_list))

            if chosen_short or chosen_long:
                chosen_rows = chosen_short + chosen_long
            else:
                chosen_rows = shuffled_rows[:5]
        else:
            best_rows = []
            best_sum = 0
            for start_idx in range(len(shuffled_rows)):
                rotated = shuffled_rows[start_idx:] + shuffled_rows[:start_idx]
                curr = []
                curr_sum = 0
                for r in rotated:
                    if curr_sum + r[1] <= request.total_marks:
                        curr.append(r)
                        curr_sum += r[1]
                    if curr_sum == request.total_marks:
                        best_rows = curr
                        best_sum = curr_sum
                        break
                if curr_sum > best_sum:
                    best_sum = curr_sum
                    best_rows = curr
                if best_sum == request.total_marks:
                    break

            if best_rows and best_sum > 0:
                chosen_rows = best_rows
            else:
                accum = 0
                chosen_rows = []
                for r in shuffled_rows:
                    chosen_rows.append(r)
                    accum += r[1]
                    if accum >= request.total_marks:
                        break

        fetch_audit_meta = {
            "subject": active_subject,
            "seed_commitment": entropy_seed,
            "noise_check": shuffle_meta.get("noise_check", "PASS"),
            "shannon_entropy": shuffle_meta.get("shannon_entropy"),
            "monobit_ratio": shuffle_meta.get("monobit_ratio"),
            "selected_qids": [str(r[0]) for r in chosen_rows],
        }

    selected_blocks: List[EncryptedQuestionBlock] = []
    accumulated_marks = 0
    min_valid_from = None
    max_valid_until = None

    for row in chosen_rows:
        q_id, marks, v_from, v_until, enc_key_blob, ciphertext_blob, q_diff, q_bloom, q_co, q_top = row
        
        selected_blocks.append(EncryptedQuestionBlock(
            question_id=q_id,
            marks=marks,
            difficulty=q_diff,
            bloom_level=q_bloom,
            co_mapping=q_co,
            topic=q_top,
            enc_key_blob=base64.b64encode(enc_key_blob).decode('utf-8'),
            ciphertext_blob=base64.b64encode(ciphertext_blob).decode('utf-8')
        ))
        
        accumulated_marks += marks
        
        # Calculate validity window bounds
        if min_valid_from is None or v_from < min_valid_from:
            min_valid_from = v_from
        if max_valid_until is None or v_until > max_valid_until:
            max_valid_until = v_until

    now_utc = datetime.datetime.now(datetime.timezone.utc)
    session_valid_from = (now_utc - datetime.timedelta(hours=1)).isoformat()
    session_valid_until = (now_utc + datetime.timedelta(hours=24)).isoformat()

    paper_id = f"SEC-EXAM-{hashlib.sha256(entropy_seed.encode('utf-8')).hexdigest()[:8].upper()}"
    
    # Generate server verification signature over paper metadata & ciphertext hashes
    sig_content = f"{paper_id}:{active_subject}:{accumulated_marks}:{session_valid_from}:{session_valid_until}:{entropy_seed}"
    server_signature = hashlib.sha256(sig_content.encode('utf-8')).hexdigest()

    try:
        import audit_log as _al
        _al.append_audit_event("FETCH_PAPER_SELECTED", fetch_audit_meta)
    except Exception as audit_exc:
        logger.warning("Audit append failed for FETCH_PAPER_SELECTED: %s", audit_exc)

    logger.info("Serving blind encrypted payload paper_id=%s marks=%s blocks=%s subject=%s", paper_id, accumulated_marks, len(selected_blocks), active_subject)

    return PaperPayloadResponse(
        paper_id=paper_id,
        subject=active_subject,
        difficulty=active_diff,
        co=active_co,
        total_marks=accumulated_marks,
        valid_from=session_valid_from,
        valid_until=session_valid_until,
        entropy_seed=entropy_seed,
        server_signature=server_signature,
        blocks=selected_blocks
    )


@router.get("/api/v1/vault-stats")
def vault_stats(_rbac: Any = Depends(require_coe_or_teacher)):
    """Returns blind vault statistics from SQLite vault.db and Supabase 'questions' (no plaintext, no keys)."""
    from backend.app.services import entropy_selection as _sel

    rows = []
    total = 0
    subjects: List[str] = []

    if database_exists_or_postgres(rt.VAULT_DB_PATH):
        try:
            conn = connect_sqlite(rt.VAULT_DB_PATH)
            cursor = conn.cursor()

            cursor.execute("PRAGMA table_info(encrypted_questions)")
            cols = [r[1] for r in cursor.fetchall()]
            if cols:
                has_co = "co_mapping" in cols
                has_author = "author_name" in cols
                has_dept = "department" in cols
                has_year = "class_year" in cols
                has_sem = "semester" in cols
                has_qt = "question_type" in cols

                author_select = "author_id" if "author_id" in cols else "'TR-101' as author_id"
                author_name_select = "author_name" if has_author else "'Prof. S. Patil' as author_name"
                dept_select = "department" if has_dept else "'' as department"
                year_select = "class_year" if has_year else "'BE' as class_year"
                sem_select = "semester" if has_sem else "'Semester VII' as semester"
                co_select = "co_mapping" if has_co else "'CO1' as co_mapping"
                qt_select = "question_type" if has_qt else "'standard' as question_type"

                cursor.execute(f"""
                    SELECT question_id, subject, topic, difficulty, bloom_level, {co_select}, source_lang, marks, valid_from, valid_until,
                           length(enc_key_blob) as key_size, length(ciphertext_blob) as cipher_size, created_at,
                           {author_select}, {author_name_select}, {dept_select}, {year_select}, {sem_select}, {qt_select}
                    FROM encrypted_questions
                    ORDER BY created_at DESC
                """)
                rows = cursor.fetchall()

                cursor.execute("SELECT COUNT(*) FROM encrypted_questions")
                total = cursor.fetchone()[0]

                cursor.execute("SELECT DISTINCT subject FROM encrypted_questions")
                subjects = [r[0] for r in cursor.fetchall()]
            conn.close()
        except Exception as db_e:
            logger.warning("SQLite vault-stats query note: %s", db_e)

    by_level = {"Easy": {"count": 0, "marks": 0}, "Medium": {"count": 0, "marks": 0}, "Hard": {"count": 0, "marks": 0}}
    by_co = {}
    by_bloom = {}
    by_subject = {}
    by_language = {}
    short_note_count = 0
    short_note_by_subject: Dict[str, int] = {}

    records = []
    for row in rows:
        q_id, subj, topic, diff, b_lvl, co, lang, marks, v_from, v_until, key_sz, ciph_sz, created, a_id, a_name, dept, yr, sem, q_type_raw = row
        norm_tier = normalize_difficulty_tier(diff)
        diff = norm_tier.capitalize()
        b_lvl = b_lvl or "L2-Understand"
        co = co or "CO1"
        lang = lang or "English"
        is_sn_local = str(q_type_raw or "").strip().lower() == "short_note"
        if is_sn_local:
            short_note_count += 1
            sn_subj_key = str(subj or topic or "General").strip() or "General"
            short_note_by_subject[sn_subj_key] = short_note_by_subject.get(sn_subj_key, 0) + 1

        if diff in by_level:
            by_level[diff]["count"] += 1
            by_level[diff]["marks"] += marks
        else:
            by_level[diff] = {"count": 1, "marks": marks}

        if co in by_co:
            by_co[co]["count"] += 1
            by_co[co]["marks"] += marks
        else:
            by_co[co] = {"count": 1, "marks": marks}

        if b_lvl in by_bloom:
            by_bloom[b_lvl]["count"] += 1
            by_bloom[b_lvl]["marks"] += marks
        else:
            by_bloom[b_lvl] = {"count": 1, "marks": marks}

        by_subject[subj] = by_subject.get(subj, 0) + 1
        by_language[lang] = by_language.get(lang, 0) + 1

        records.append({
            "question_id": q_id,
            "subject": subj,
            "topic": topic,
            "difficulty": diff,
            "bloom_level": b_lvl,
            "co_mapping": co,
            "source_lang": lang,
            "marks": marks,
            "valid_from": v_from,
            "valid_until": v_until,
            "enc_key_blob_preview": f"[ML-KEM-768 ENVELOPE · {key_sz} bytes]",
            "ciphertext_blob_preview": f"[AES-256-GCM · {ciph_sz} bytes]",
            "created_at": created,
            "author_id": a_id or "TR-101",
            "author_name": a_name or "Prof. S. Patil",
            "department": dept or "Department of Information Technology",
            "class_year": yr or "BE",
            "semester": sem or "Semester VII"
        })

    # 2. Query Supabase Cloud Vault table 'questions' (paginated, prefers SUPABASE_SERVICE_KEY)
    supabase_total = 0
    supabase_connected = False
    supabase_subjects = set()
    supabase_records = []
    sb = rt.create_supabase_client()

    if sb is not None:
        try:
            try:
                sb_rows = _fetch_all_supabase_questions(sb, "qid, topic, difficulty, created_at, kem_ct, nonce, aes_ct, question_type")
            except Exception:
                sb_rows = _fetch_all_supabase_questions(sb, "qid, topic, difficulty, created_at, kem_ct, nonce, aes_ct")
            supabase_connected = True
            if sb_rows:
                # Zero-knowledge D1(B): server holds NO master SK and NEVER decrypts ciphertexts in /vault-stats
                supabase_total = len(sb_rows)
                for r in sb_rows:
                    top = str(r.get("topic") or "General").strip() or "General"
                    norm_tier = normalize_difficulty_tier(r.get("difficulty"))
                    diff = norm_tier.capitalize()
                    qid = r.get("qid")
                    created_at = r.get("created_at") or "2026-10-07T16:12:53Z"
                    supabase_subjects.add(top)

                    ck = (int(qid or 0), str(r.get("aes_ct") or "")[:24])
                    is_sn = str(r.get("question_type") or "").strip().lower() == "short_note" or bool(rt._SUPABASE_SHORT_NOTE_CACHE.get(ck, False))
                    if is_sn:
                        short_note_count += 1
                        short_note_by_subject[top] = short_note_by_subject.get(top, 0) + 1

                    ciph_sz = len(r.get("aes_ct") or "")
                    kem_sz = len(r.get("kem_ct") or "")

                    if diff in by_level:
                        by_level[diff]["count"] += 1
                        by_level[diff]["marks"] += 5
                    else:
                        by_level[diff] = {"count": 1, "marks": 5}

                    by_subject[top] = by_subject.get(top, 0) + 1
                    co_tag = f"CO{((qid or 1) % 4) + 1}"
                    if co_tag in by_co:
                        by_co[co_tag]["count"] += 1
                        by_co[co_tag]["marks"] += 5
                    else:
                        by_co[co_tag] = {"count": 1, "marks": 5}

                    supabase_records.append({
                        "question_id": f"Q-SB-{qid}",
                        "subject": top,
                        "topic": top,
                        "difficulty": diff,
                        "bloom_level": "L2-Understand",
                        "co_mapping": co_tag,
                        "source_lang": "English",
                        "marks": 5,
                        "valid_from": created_at,
                        "valid_until": "2030-01-01T00:00:00Z",
                        "enc_key_blob_preview": f"[ML-KEM-768 WRAPPED · {kem_sz} bytes]",
                        "ciphertext_blob_preview": f"[AES-256-GCM · {ciph_sz} bytes]",
                        "created_at": created_at,
                        "author_id": "SUPABASE-VAULT",
                        "author_name": "Supabase Cloud Vault",
                        "department": "Multi-Department Vault Pool",
                        "class_year": "BE",
                        "semester": "Semester VII",
                        "cloud_synced": True
                    })
        except Exception as sb_e:
            logger.warning("Supabase questions query note: %s", sb_e)

    all_subjects = sorted(list(set(subjects).union(supabase_subjects)))
    combined_records = records + supabase_records
    combined_total = len(combined_records)

    by_topic: Dict[str, Dict[str, int]] = {}
    difficulty_inventory: Dict[str, int] = {"easy": 0, "medium": 0, "hard": 0}
    for rec in combined_records:
        rec_topic = str(rec.get("topic") or rec.get("subject") or "General").strip() or "General"
        rec_tier = normalize_difficulty_tier(rec.get("difficulty"))
        if rec_topic not in by_topic:
            by_topic[rec_topic] = {"easy": 0, "medium": 0, "hard": 0, "total": 0}
        by_topic[rec_topic][rec_tier] += 1
        by_topic[rec_topic]["total"] += 1
        difficulty_inventory[rec_tier] += 1

    return {
        "total": combined_total,
        "local_total": total,
        "supabase_total": supabase_total,
        "supabase_connected": supabase_connected,
        "subjects": all_subjects,
        "by_level": by_level,
        "by_co": by_co,
        "by_bloom": by_bloom,
        "by_subject": by_subject,
        "by_language": by_language,
        "by_topic": by_topic,
        "by_topic_difficulty": by_topic,
        "difficulty_inventory": difficulty_inventory,
        "short_note_count": short_note_count,
        "short_note_by_subject": short_note_by_subject,
        "inventory_source": "supabase" if supabase_total > 0 else ("sqlite" if total > 0 else "empty"),
        "records": combined_records
    }


@router.post("/api/v1/save-blueprint")
def save_blueprint_endpoint(
    req: BlueprintSaveRequest,
    coe: Dict[str, Any] = Depends(require_coe),
):
    """COE-only route: Saves examination blueprint (sections, compulsory/choice rules, difficulty ratios) for a subject."""
    import ingestion as ing
    actor_name = str(coe.get("username") or "COE").strip()
    try:
        raw_bp = dict(req.blueprint) if isinstance(req.blueprint, dict) else {}
        if raw_bp.get("is_system_preset") is True:
            raise HTTPException(status_code=403, detail="Forbidden: is_system_preset cannot be set by clients.")
        raw_bp["is_system_preset"] = False
        normalized = _pattern_schema.normalize_blueprint_payload(raw_bp, subject=req.subject)
        normalized["is_system_preset"] = False
        saved_rec = _db_upsert_blueprint(normalized, subject=req.subject, created_by=actor_name)
    except HTTPException:
        raise
    except Exception as ve:
        raise HTTPException(status_code=400, detail=f"Invalid blueprint payload: {ve}")
    try:
        ing.VAULT_DB_PATH = rt.VAULT_DB_PATH
        ing.save_paper_blueprint(req.subject, saved_rec["blueprint"])
    except Exception as exc:
        logger.warning("Legacy blueprint mirror save note (%s): %s", req.subject, exc)
    return {
        "status": "SUCCESS",
        "subject": req.subject,
        "blueprint": saved_rec["blueprint"],
        "pattern_hash": saved_rec["pattern_hash"],
        **_get_cloud_sync_status(),
    }


@router.get("/api/v1/get-blueprint")
def get_blueprint_endpoint(
    subject: str = "Computer Science",
    _rbac: Any = Depends(require_coe_or_teacher),
):
    """Fetches active examination blueprint for a subject (cloud-first with local fallback)."""
    import ingestion as ing
    bp = _db_get_subject_blueprint(subject)
    if not bp:
        legacy_bp = ing.get_paper_blueprint(subject)
        if legacy_bp:
            try:
                bp = _pattern_schema.normalize_blueprint_payload(legacy_bp, subject=subject)
            except Exception:
                bp = legacy_bp
    if not bp:
        presets = _pattern_schema.get_system_presets()
        bp = dict(presets[0])
        bp["is_system_preset"] = False
        bp["exam_metadata"] = {**(bp.get("exam_metadata") or {}), "subject": subject}
    return {"status": "SUCCESS", "subject": subject, "blueprint": bp, **_get_cloud_sync_status()}


@router.get("/api/v1/patterns")
@router.get("/api/v1/blueprints/presets")
@router.get("/admin/blueprints/presets")
def list_blueprint_presets(_rbac: Any = Depends(require_coe_or_teacher)):
    """Returns built-in system presets plus custom cloud/local saved pattern presets."""
    presets = _db_list_presets()
    return {"status": "SUCCESS", "presets": presets, **_get_cloud_sync_status()}


@router.post("/api/v1/patterns")
@router.post("/api/v1/blueprints/presets")
@router.post("/admin/blueprints/presets")
def save_blueprint_preset(
    req: BlueprintPresetSaveRequest,
    _coe: Dict[str, Any] = Depends(require_coe),
):
    """COE-only route: Validates and saves a custom named Paper Pattern preset to Supabase + vault.db."""
    actor_name = str(_coe.get("username") or "COE").strip()
    try:
        raw = dict(req.blueprint)
        if raw.get("is_system_preset") is True:
            raise HTTPException(status_code=403, detail="Forbidden: is_system_preset cannot be set by clients.")
        raw["is_system_preset"] = False
        if not raw.get("pattern_id") or raw.get("pattern_id") in _pattern_schema.SYSTEM_PRESET_IDS:
            slug = re.sub(r"[^a-z0-9]+", "_", str(raw.get("name") or "custom").lower()).strip("_") or "custom"
            raw["pattern_id"] = f"pat_{slug}_{uuid.uuid4().hex[:6]}"
        normalized = _pattern_schema.normalize_blueprint_payload(raw, subject=req.subject)
        normalized["is_system_preset"] = False
        saved_rec = _db_upsert_blueprint(normalized, subject=req.subject, created_by=actor_name)
        return {"status": "SUCCESS", "preset": saved_rec, **_get_cloud_sync_status()}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Invalid blueprint preset: {e}")


@router.delete("/api/v1/patterns/{pattern_id}")
@router.delete("/api/v1/blueprints/presets/{pattern_id}")
@router.delete("/admin/blueprints/presets/{pattern_id}")
def delete_blueprint_preset(
    pattern_id: str,
    _coe: Dict[str, Any] = Depends(require_coe),
):
    """COE-only route: Deletes a custom saved preset (built-in presets are protected)."""
    try:
        deleted = _db_delete_custom_preset(pattern_id)
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    if not deleted:
        raise HTTPException(status_code=404, detail=f"Custom preset '{pattern_id}' not found.")
    return {"status": "SUCCESS", "deleted": pattern_id, **_get_cloud_sync_status()}



@router.get("/api/v1/supabase-vault/questions")
def get_supabase_vault_questions(
    topic: Optional[str] = None,
    difficulty: Optional[str] = None,
    limit: int = 50,
    offset: int = 0,
    _rbac: Any = Depends(require_coe_or_teacher),
):
    """
    Returns ciphertext question records from Supabase table 'questions'.
    Enables live cloud vault browsing and verification in the UI.
    """
    sb = rt.create_supabase_client()
    if sb is None:
        return {"status": "ERROR", "detail": "Supabase credentials not configured", "questions": [], "total": 0}

    try:
        q = sb.table("questions").select("qid, topic, difficulty, created_at, kem_ct, nonce, aes_ct")
        if topic and topic.lower() not in ["all", "any", ""]:
            q = q.ilike("topic", f"%{topic.strip()}%")
        if difficulty and difficulty.lower() not in ["all", "any", ""]:
            norm_diff = normalize_difficulty_tier(difficulty)
            q = q.ilike("difficulty", f"%{norm_diff}%")

        res = q.order("qid").range(offset, offset + limit - 1).execute()
        return {
            "status": "SUCCESS",
            "questions": res.data or [],
            "count": len(res.data or []),
            "topic": topic,
            "difficulty": difficulty
        }
    except Exception as e:
        logger.warning("Supabase questions browse error: %s", e)
        return {"status": "ERROR", "detail": str(e), "questions": [], "total": 0}


@router.get("/admin/vault-topics")
def get_vault_topics(
    _coe: Dict[str, Any] = Depends(require_coe),
):
    """
    Queries distinct topic and subject values from Supabase and local SQLite vault.db.
    Returns all recognized topics and subjects so any faculty submission topic is available in the blueprint.
    """
    topics_set = set()
    
    # 1. Try Supabase cloud vault
    sb = rt.create_supabase_client()
    if sb is not None:
        try:
            res = sb.table("questions").select("topic").execute()
            if res.data:
                for r in res.data:
                    top = r.get("topic")
                    if top and str(top).strip():
                        topics_set.add(str(top).strip())
        except Exception as e:
            logger.warning("Supabase topics query failed: %s", e)

    # 2. Local SQLite vault.db
    if database_exists_or_postgres(rt.VAULT_DB_PATH):
        try:
            conn = connect_sqlite(rt.VAULT_DB_PATH)
            cur = conn.cursor()
            cur.execute("SELECT DISTINCT topic FROM encrypted_questions WHERE topic IS NOT NULL AND TRIM(topic) != ''")
            for r in cur.fetchall():
                if r[0] and r[0].strip():
                    topics_set.add(r[0].strip())
            cur.execute("SELECT DISTINCT subject FROM encrypted_questions WHERE subject IS NOT NULL AND TRIM(subject) != ''")
            for r in cur.fetchall():
                if r[0] and r[0].strip():
                    topics_set.add(r[0].strip())
            conn.close()
        except Exception as e:
            logger.warning("Local vault topics query failed: %s", e)

    # 3. Add default curriculum subjects if empty
    default_fallbacks = [
        "Data Mining & Analytics", "Internet of Things (IoT)", "Information Retrieval",
        "Operating Systems", "Network Security", "Algorithms", "General"
    ]
    for df in default_fallbacks:
        topics_set.add(df)

    inventory, inv_source = get_vault_topic_difficulty_inventory()
    for t in inventory.keys():
        topics_set.add(t)

    sorted_topics = sorted(list(topics_set))
    topic_inventory: Dict[str, Dict[str, int]] = {}
    for t in sorted_topics:
        counts = inventory.get(t, {"easy": 0, "medium": 0, "hard": 0, "total": 0})
        topic_inventory[t] = dict(counts)

    difficulty_totals = {
        tier: sum(counts.get(tier, 0) for counts in inventory.values())
        for tier in DIFFICULTY_TIERS
    }

    return {
        "status": "SUCCESS",
        "total": sum(difficulty_totals.values()),
        "topics": sorted_topics,
        "by_topic": topic_inventory,
        "topic_inventory": topic_inventory,
        "difficulty_inventory": difficulty_totals,
        "difficulty_totals": difficulty_totals,
        "inventory_source": inv_source,
    }


