"""Academic departments, subject assignments, blueprints, system controls, and print jobs repository."""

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
from backend.app.core.database import DB_INTEGRITY_ERRORS, check_database_readiness, connect_sqlite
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

from backend.app.core.auth import _canonical_role
from backend.app.core.schema import _ensure_rbac_sqlite_tables
from backend.app.repositories.users_db import (
    _db_list_institute_users,
    _db_list_operators,
    _get_cloud_sync_status,
    _is_missing_table_error,
    _record_supabase_err,
    _record_supabase_ok,
)

from backend.app.core.schema import _DEFAULT_CURRICULUM_SUBJECTS, _SEMESTER_ALIASES, _SEMESTER_ORDER, _SEMESTER_TO_YEAR

from backend.app.repositories.curriculum_db import _db_list_catalog_subjects, _db_list_departments, _normalize_semester_label

def _attach_job_blueprint_fallback(job_dict: Dict[str, Any]) -> Dict[str, Any]:
    existing_bp = job_dict.get("pattern_blueprint") if isinstance(job_dict.get("pattern_blueprint"), dict) else job_dict.get("blueprint")
    if isinstance(existing_bp, dict) and existing_bp:
        job_dict["blueprint"] = existing_bp
        job_dict["pattern_blueprint"] = existing_bp
        if not job_dict.get("pattern_id") and existing_bp.get("pattern_id"):
            job_dict["pattern_id"] = existing_bp["pattern_id"]
        if not job_dict.get("pattern_hash"):
            try:
                job_dict["pattern_hash"] = _pattern_schema.canonical_pattern_hash(existing_bp)
            except Exception:
                pass
        return job_dict

    jid = str(job_dict.get("job_id") or "").strip()
    bp_found: Optional[Dict[str, Any]] = None
    _ensure_rbac_sqlite_tables()
    if jid:
        conn = connect_sqlite(rt.VAULT_DB_PATH)
        conn.row_factory = sqlite3.Row
        try:
            r = conn.execute("SELECT blueprint_json, pattern_id FROM print_jobs WHERE job_id = ? LIMIT 1", (jid,)).fetchone()
            if r:
                if r["blueprint_json"]:
                    bp_found = json.loads(r["blueprint_json"])
                if not job_dict.get("pattern_id") and r["pattern_id"]:
                    job_dict["pattern_id"] = r["pattern_id"]
        except Exception:
            pass
        finally:
            conn.close()

    if bp_found is None and jid:
        sb = rt.create_supabase_client()
        if sb is not None:
            try:
                res = sb.table("paper_blueprints").select("blueprint_json").eq("pattern_id", f"job_{jid}").limit(1).execute()
                if res.data:
                    raw_sb_bp = res.data[0].get("blueprint_json")
                    if isinstance(raw_sb_bp, str) and raw_sb_bp.strip():
                        raw_sb_bp = json.loads(raw_sb_bp)
                    if isinstance(raw_sb_bp, dict):
                        bp_found = raw_sb_bp
            except Exception:
                pass

    if bp_found is None and job_dict.get("pattern_id"):
        bp_found = _db_get_pattern_by_id(str(job_dict["pattern_id"]))

    if isinstance(bp_found, dict) and bp_found:
        job_dict["blueprint"] = bp_found
        job_dict["pattern_blueprint"] = bp_found
        if not job_dict.get("pattern_id") and bp_found.get("pattern_id"):
            job_dict["pattern_id"] = bp_found["pattern_id"]
        if not job_dict.get("pattern_hash"):
            try:
                job_dict["pattern_hash"] = _pattern_schema.canonical_pattern_hash(bp_found)
            except Exception:
                pass
    return job_dict


def _deserialize_print_job(row: Dict[str, Any]) -> Dict[str, Any]:
    topics = row.get("topics")
    if isinstance(topics, str):
        try:
            topics = json.loads(topics)
        except Exception:
            topics = [topics]
    quota = row.get("difficulty_quota")
    if isinstance(quota, str):
        try:
            quota = json.loads(quota)
        except Exception:
            quota = {}
    bp_raw = row.get("pattern_blueprint") if row.get("pattern_blueprint") is not None else (
        row.get("blueprint") if row.get("blueprint") is not None else row.get("blueprint_json")
    )
    if isinstance(bp_raw, str) and bp_raw.strip():
        try:
            bp_raw = json.loads(bp_raw)
        except Exception:
            bp_raw = None
    job_dict = {
        "job_id": row["job_id"],
        "exam_title": row["exam_title"],
        "topics": [str(t) for t in (topics or [])],
        "total_questions": int(row.get("total_questions") or 0),
        "difficulty_quota": _job_spec_mod.normalize_difficulty_quota(quota or {}),
        "copies": max(1, int(row.get("copies") or 1)),
        "operator_note": str(row.get("operator_note") or ""),
        "assigned_operator": str(row.get("assigned_operator") or ""),
        "status": str(row.get("status") or "pending"),
        "signature": str(row.get("signature") or ""),
        "created_at": _job_spec_mod._canonicalize_iso_timestamp(str(row.get("created_at") or "")),
        "completed_at": row.get("completed_at"),
    }
    lock_raw = row.get("selected_qids_lock")
    if isinstance(lock_raw, str) and lock_raw.strip():
        try:
            lock_raw = json.loads(lock_raw)
        except Exception:
            lock_raw = None
    if row.get("pattern_id"):
        job_dict["pattern_id"] = str(row["pattern_id"]).strip()
    if row.get("pattern_hash"):
        job_dict["pattern_hash"] = str(row["pattern_hash"]).strip()
    if row.get("provisioned_by"):
        job_dict["provisioned_by"] = str(row["provisioned_by"]).strip()
    if row.get("not_before"):
        job_dict["not_before"] = _job_spec_mod._canonicalize_iso_timestamp(str(row["not_before"]).strip())
    if row.get("exp"):
        job_dict["exp"] = _job_spec_mod._canonicalize_iso_timestamp(str(row["exp"]).strip())
    if row.get("signature_alg"):
        job_dict["signature_alg"] = str(row["signature_alg"]).strip()
    if isinstance(bp_raw, dict):
        job_dict["blueprint"] = bp_raw
        job_dict["pattern_blueprint"] = bp_raw
    if isinstance(lock_raw, dict):
        job_dict["selected_qids_lock"] = lock_raw
    if row.get("selected_qids_lock_digest"):
        job_dict["selected_qids_lock_digest"] = str(row["selected_qids_lock_digest"]).strip()
    if row.get("locked_batch_id"):
        job_dict["locked_batch_id"] = str(row["locked_batch_id"]).strip()
    if row.get("idempotency_key"):
        job_dict["idempotency_key"] = str(row["idempotency_key"]).strip()
    job_dict["copies_confirmed"] = max(0, int(row.get("copies_confirmed") or 0))
    _attach_job_blueprint_fallback(job_dict)
    bp_resolved = job_dict.get("pattern_blueprint") or job_dict.get("blueprint") or {}
    bp_meta_r = (bp_resolved.get("exam_metadata") if isinstance(bp_resolved, dict) else None) or {}
    if row.get("paper_size"):
        job_dict["paper_size"] = _pattern_schema.normalize_paper_size(row.get("paper_size"))
    else:
        job_dict["paper_size"] = _pattern_schema.normalize_paper_size(bp_meta_r.get("paper_layout_standard"))
    signing_key = os.environ.get("JOB_SIGNING_KEY", "").strip()
    job_dict["signature_valid"] = bool(signing_key and _job_spec_mod.verify_job_hmac(job_dict, signing_key))
    return job_dict


def _cache_job_locally(job_record: Dict[str, Any]) -> None:
    _ensure_rbac_sqlite_tables()
    topics = job_record.get("topics") or []
    if isinstance(topics, str):
        try:
            topics = json.loads(topics)
        except Exception:
            topics = [topics]
    quota = job_record.get("difficulty_quota") or {}
    if isinstance(quota, str):
        try:
            quota = json.loads(quota)
        except Exception:
            quota = {}
    bp_obj = job_record.get("pattern_blueprint") if isinstance(job_record.get("pattern_blueprint"), dict) else job_record.get("blueprint")
    bp_json_str = json.dumps(bp_obj) if isinstance(bp_obj, dict) else (str(bp_obj) if bp_obj else None)
    pat_id = str(job_record.get("pattern_id") or (bp_obj.get("pattern_id") if isinstance(bp_obj, dict) else "") or "").strip() or None
    pat_hash = str(job_record.get("pattern_hash") or (_pattern_schema.canonical_pattern_hash(bp_obj) if isinstance(bp_obj, dict) else "") or "").strip() or None
    lock_obj = job_record.get("selected_qids_lock")
    lock_json_str = json.dumps(lock_obj) if isinstance(lock_obj, dict) else (str(lock_obj) if lock_obj else None)
    lock_digest = str(
        job_record.get("selected_qids_lock_digest")
        or (_job_spec_mod.compute_selected_qids_lock_digest(lock_obj) if isinstance(lock_obj, dict) else "")
        or ""
    ).strip() or None
    locked_bid = str(job_record.get("locked_batch_id") or "").strip() or None
    copies_conf = int(job_record.get("copies_confirmed") or 0)
    paper_sz = str(job_record.get("paper_size") or "").strip() or None
    sig_alg = str(job_record.get("signature_alg") or "Ed25519").strip()
    prov_by = str(job_record.get("provisioned_by") or "").strip() or None
    nbf_val = str(job_record.get("not_before") or "").strip() or None
    exp_val = str(job_record.get("exp") or "").strip() or None
    idem_key = str(job_record.get("idempotency_key") or "").strip() or None
    conn = connect_sqlite(rt.VAULT_DB_PATH)
    try:
        jid = job_record["job_id"]
        prev_cc_row = conn.execute("SELECT copies_confirmed FROM print_jobs WHERE job_id = ?", (jid,)).fetchone()
        eff_copies_conf = max(copies_conf, int(prev_cc_row[0] or 0)) if prev_cc_row else copies_conf
        conn.execute(
            """
            INSERT OR REPLACE INTO print_jobs (
                job_id, exam_title, topics, total_questions, difficulty_quota,
                copies, paper_size, operator_note, assigned_operator, status, signature, signature_alg,
                provisioned_by, not_before, exp, created_at, completed_at,
                blueprint_json, pattern_id, pattern_hash, selected_qids_lock,
                selected_qids_lock_digest, locked_batch_id, copies_confirmed, idempotency_key
            ) VALUES (
                ?, ?, ?, ?, ?, ?,
                COALESCE(?, (SELECT paper_size FROM print_jobs WHERE job_id = ?), 'A4'),
                ?, ?, ?, ?, ?,
                COALESCE(?, (SELECT provisioned_by FROM print_jobs WHERE job_id = ?)),
                COALESCE(?, (SELECT not_before FROM print_jobs WHERE job_id = ?)),
                COALESCE(?, (SELECT exp FROM print_jobs WHERE job_id = ?)),
                ?, ?,
                COALESCE(?, (SELECT blueprint_json FROM print_jobs WHERE job_id = ?)),
                COALESCE(?, (SELECT pattern_id FROM print_jobs WHERE job_id = ?)),
                COALESCE(?, (SELECT pattern_hash FROM print_jobs WHERE job_id = ?)),
                COALESCE(?, (SELECT selected_qids_lock FROM print_jobs WHERE job_id = ?)),
                COALESCE(?, (SELECT selected_qids_lock_digest FROM print_jobs WHERE job_id = ?)),
                COALESCE(?, (SELECT locked_batch_id FROM print_jobs WHERE job_id = ?)),
                ?,
                COALESCE(?, (SELECT idempotency_key FROM print_jobs WHERE job_id = ?))
            )
            """,
            (
                jid,
                job_record["exam_title"],
                json.dumps(topics),
                int(job_record.get("total_questions") or 0),
                json.dumps(quota),
                max(1, int(job_record.get("copies") or 1)),
                paper_sz, jid,
                str(job_record.get("operator_note") or ""),
                str(job_record.get("assigned_operator") or ""),
                str(job_record.get("status") or "pending"),
                str(job_record.get("signature") or ""),
                sig_alg,
                prov_by, jid,
                nbf_val, jid,
                exp_val, jid,
                str(job_record.get("created_at") or ""),
                job_record.get("completed_at"),
                bp_json_str, jid,
                pat_id, jid,
                pat_hash, jid,
                lock_json_str, jid,
                lock_digest, jid,
                locked_bid, jid,
                eff_copies_conf,
                idem_key, jid,
            ),
        )
        conn.commit()
    except Exception as cache_err:
        logger.warning("_cache_job_locally failed for job %s: %s", job_record.get("job_id"), cache_err)
    finally:
        conn.close()


def _db_insert_print_job(job_record: Dict[str, Any]) -> Dict[str, Any]:
    bp_active = job_record.get("pattern_blueprint") if isinstance(job_record.get("pattern_blueprint"), dict) else job_record.get("blueprint")
    if isinstance(bp_active, dict):
        job_record["blueprint"] = bp_active
        job_record["pattern_blueprint"] = bp_active
        job_record.setdefault("pattern_id", bp_active.get("pattern_id"))
        job_record.setdefault("pattern_hash", _pattern_schema.canonical_pattern_hash(bp_active))

    sb = rt.create_supabase_client()
    if sb is not None and not rt._RBAC_SUPABASE_TABLES_MISSING.get("print_jobs", False):
        sb_payload = {
            k: v for k, v in job_record.items()
            if k not in ("blueprint", "pattern_blueprint", "signature_valid")
        }
        if isinstance(bp_active, dict):
            sb_payload["blueprint_json"] = bp_active
        try:
            sb.table("print_jobs").insert(sb_payload).execute()
            _record_supabase_ok()
            _cache_job_locally(job_record)
            return job_record
        except Exception as e:
            err_s = str(e)
            if "42703" in err_s or "PGRST204" in err_s or "column" in err_s.lower():
                ext_cols = {
                    "blueprint_json", "pattern_id", "pattern_hash", "paper_size",
                    "provisioned_by", "not_before", "exp", "signature_alg",
                    "selected_qids_lock", "selected_qids_lock_digest",
                    "locked_batch_id", "copies_confirmed", "idempotency_key",
                }
                core_payload = {k: v for k, v in sb_payload.items() if k not in ext_cols}
                try:
                    sb.table("print_jobs").insert(core_payload).execute()
                    if isinstance(bp_active, dict):
                        try:
                            bp_copy = dict(bp_active)
                            bp_copy["pattern_id"] = f"job_{job_record['job_id']}"
                            bp_copy["is_system_preset"] = False
                            _db_upsert_blueprint(
                                bp_copy,
                                subject=(job_record.get("topics") or ["General"])[0],
                                created_by="COE-CHIEF",
                            )
                        except Exception as bp_stash_err:
                            logger.warning(
                                "[BLUEPRINT WARN] Could not stash job blueprint 'job_%s' to Supabase paper_blueprints: %s",
                                job_record["job_id"], bp_stash_err,
                            )
                    _record_supabase_ok()
                    _cache_job_locally(job_record)
                    return job_record
                except Exception as inner_e:
                    _record_supabase_err("print_jobs", inner_e)
            else:
                _record_supabase_err("print_jobs", e)
    else:
        rt._CLOUD_SYNC_STATE["storage_backend"] = "local_sqlite"

    _cache_job_locally(job_record)
    return job_record


def _cache_blueprint_locally(rec: Dict[str, Any]) -> None:
    _ensure_rbac_sqlite_tables()
    bp_json = rec.get("blueprint_json")
    bp_str = json.dumps(bp_json) if isinstance(bp_json, dict) else str(bp_json or "{}")
    conn = connect_sqlite(rt.VAULT_DB_PATH)
    try:
        conn.execute(
            """
            INSERT OR REPLACE INTO paper_blueprints (
                pattern_id, subject, name, exam_type, is_system_preset,
                blueprint_json, pattern_hash, created_by, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                str(rec["pattern_id"]),
                str(rec.get("subject") or "General"),
                str(rec.get("name") or rec["pattern_id"]),
                str(rec.get("exam_type") or "CUSTOM"),
                1 if bool(rec.get("is_system_preset", False)) else 0,
                bp_str,
                str(rec.get("pattern_hash") or ""),
                str(rec.get("created_by") or "COE-CHIEF"),
                str(rec.get("updated_at") or datetime.datetime.now(datetime.timezone.utc).isoformat()),
            ),
        )
        conn.commit()
    except Exception:
        pass
    finally:
        conn.close()


def _deserialize_blueprint_row(row: Dict[str, Any]) -> Dict[str, Any]:
    bp_obj = row.get("blueprint_json")
    if isinstance(bp_obj, str):
        try:
            bp_obj = json.loads(bp_obj)
        except Exception:
            bp_obj = {}
    if not isinstance(bp_obj, dict):
        bp_obj = {}
    return {
        "pattern_id": str(row.get("pattern_id") or bp_obj.get("pattern_id") or ""),
        "subject": str(row.get("subject") or "General"),
        "name": str(row.get("name") or bp_obj.get("name") or "Custom Pattern"),
        "exam_type": str(row.get("exam_type") or bp_obj.get("exam_type") or "CUSTOM"),
        "is_system_preset": bool(row.get("is_system_preset", False)),
        "blueprint": bp_obj,
        "pattern_json": bp_obj,
        "pattern_hash": str(row.get("pattern_hash") or ""),
        "created_by": str(row.get("created_by") or "COE-CHIEF"),
        "updated_at": str(row.get("updated_at") or ""),
    }


def _db_upsert_blueprint(pattern_dict: Dict[str, Any], subject: str = "General", created_by: str = "COE-CHIEF") -> Dict[str, Any]:
    validated = _pattern_schema.PaperPatternBlueprint.model_validate(pattern_dict)
    bp_clean = validated.model_dump()
    if bp_clean.get("pattern_id") in _pattern_schema.SYSTEM_PRESET_IDS and not bp_clean.get("is_system_preset"):
        raise ValueError("Cannot overwrite a built-in system preset ID; choose a custom pattern_id or name.")
    p_hash = _pattern_schema.canonical_pattern_hash(bp_clean)
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    row_payload = {
        "pattern_id": bp_clean["pattern_id"],
        "subject": str(subject or (bp_clean.get("exam_metadata") or {}).get("subject") or "General").strip() or "General",
        "name": bp_clean["name"],
        "exam_type": bp_clean["exam_type"],
        "is_system_preset": bool(bp_clean.get("is_system_preset", False)),
        "blueprint_json": bp_clean,
        "pattern_hash": p_hash,
        "created_by": str(created_by or "COE-CHIEF"),
        "updated_at": now_iso,
    }
    sb = rt.create_supabase_client()
    if sb is not None:
        try:
            sb.table("paper_blueprints").upsert(row_payload, on_conflict="pattern_id").execute()
            _record_supabase_ok()
        except Exception as e:
            _record_supabase_err("paper_blueprints", e)
    _cache_blueprint_locally(row_payload)
    return _deserialize_blueprint_row(row_payload)


def _db_list_presets() -> List[Dict[str, Any]]:
    system_list = [
        {
            "pattern_id": p["pattern_id"],
            "subject": "General",
            "name": p["name"],
            "exam_type": p["exam_type"],
            "is_system_preset": True,
            "blueprint": p,
            "pattern_json": p,
            "pattern_hash": _pattern_schema.canonical_pattern_hash(p),
            "created_by": "SYSTEM",
            "updated_at": "",
        }
        for p in _pattern_schema.get_system_presets()
    ]
    custom_rows: List[Dict[str, Any]] = []
    sb = rt.create_supabase_client()
    got_cloud = False
    if sb is not None:
        try:
            res = sb.table("paper_blueprints").select("*").order("updated_at", desc=True).execute()
            _record_supabase_ok()
            for r in (res.data or []):
                row_d = dict(r)
                _cache_blueprint_locally(row_d)
                des = _deserialize_blueprint_row(row_d)
                if not des["pattern_id"].startswith("job_") and des["pattern_id"] not in _pattern_schema.SYSTEM_PRESET_IDS:
                    custom_rows.append(des)
            got_cloud = True
        except Exception as e:
            _record_supabase_err("paper_blueprints", e)

    if not got_cloud:
        _ensure_rbac_sqlite_tables()
        conn = connect_sqlite(rt.VAULT_DB_PATH)
        conn.row_factory = sqlite3.Row
        try:
            cur = conn.execute("SELECT * FROM paper_blueprints ORDER BY updated_at DESC")
            for r in cur.fetchall():
                des = _deserialize_blueprint_row(dict(r))
                if not des["pattern_id"].startswith("job_") and des["pattern_id"] not in _pattern_schema.SYSTEM_PRESET_IDS:
                    custom_rows.append(des)
        finally:
            conn.close()

    return system_list + custom_rows


def _db_get_subject_blueprint(subject: str) -> Optional[Dict[str, Any]]:
    subj_clean = str(subject or "General").strip() or "General"
    slug_id = f"subj_{re.sub(r'[^a-z0-9]+', '_', subj_clean.lower()).strip('_')}"
    sb = rt.create_supabase_client()
    if sb is not None:
        try:
            res = sb.table("paper_blueprints").select("*").eq("pattern_id", slug_id).limit(1).execute()
            rows = res.data or []
            if not rows:
                res2 = sb.table("paper_blueprints").select("*").eq("subject", subj_clean).order("updated_at", desc=True).limit(1).execute()
                rows = res2.data or []
            _record_supabase_ok()
            if rows:
                r = dict(rows[0])
                _cache_blueprint_locally(r)
                return _deserialize_blueprint_row(r)["blueprint"]
        except Exception as e:
            _record_supabase_err("paper_blueprints", e)

    _ensure_rbac_sqlite_tables()
    conn = connect_sqlite(rt.VAULT_DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        cur = conn.execute("SELECT * FROM paper_blueprints WHERE pattern_id = ? LIMIT 1", (slug_id,))
        r = cur.fetchone()
        if not r:
            cur = conn.execute(
                "SELECT * FROM paper_blueprints WHERE LOWER(subject) = LOWER(?) ORDER BY updated_at DESC LIMIT 1",
                (subj_clean,),
            )
            r = cur.fetchone()
        if r:
            return _deserialize_blueprint_row(dict(r))["blueprint"]
    finally:
        conn.close()
    return None


def _db_get_pattern_by_id(pattern_id: str) -> Optional[Dict[str, Any]]:
    """Looks up full blueprint JSON by pattern_id in Supabase, local vault.db, then built-in presets."""
    pid = str(pattern_id or "").strip()
    if not pid:
        return None
    sb = rt.create_supabase_client()
    if sb is not None:
        try:
            res = sb.table("paper_blueprints").select("*").eq("pattern_id", pid).limit(1).execute()
            _record_supabase_ok()
            rows = res.data or []
            if rows:
                row_d = dict(rows[0])
                _cache_blueprint_locally(row_d)
                bp_out = _deserialize_blueprint_row(row_d).get("blueprint")
                if isinstance(bp_out, dict) and bp_out.get("sections"):
                    return bp_out
        except Exception as e:
            _record_supabase_err("paper_blueprints", e)

    _ensure_rbac_sqlite_tables()
    conn = connect_sqlite(rt.VAULT_DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        r = conn.execute("SELECT * FROM paper_blueprints WHERE pattern_id = ? LIMIT 1", (pid,)).fetchone()
        if r:
            bp_out = _deserialize_blueprint_row(dict(r)).get("blueprint")
            if isinstance(bp_out, dict) and bp_out.get("sections"):
                return bp_out
    finally:
        conn.close()

    for sys_bp in _pattern_schema.get_system_presets():
        if str(sys_bp.get("pattern_id") or "") == pid:
            return dict(sys_bp)
    return None


def resolve_job_blueprint(
    payload: Optional[Dict[str, Any]],
    subject_hint: Optional[str] = None,
    allow_subject_fallback: bool = True,
) -> Optional[Dict[str, Any]]:
    """
    Canonical blueprint resolver used across provisioning, queuing, paper fetching,
    edge simulation, and operator printing:
      1. Explicit `pattern_blueprint` or `blueprint` with non-empty `sections`.
      2. Lookup by `pattern_id` in Supabase `paper_blueprints` -> `vault.db` -> built-in presets.
      3. Optional active saved blueprint (`get-blueprint` / `paper_blueprints`) for the subject.
    Logs a clear warning if a requested `pattern_id` could not be resolved.
    """
    data = payload if isinstance(payload, dict) else {}
    raw_bp = data.get("pattern_blueprint") if data.get("pattern_blueprint") is not None else data.get("blueprint")
    subj = (
        subject_hint
        or data.get("subject")
        or ((data.get("topics") or [None])[0] if isinstance(data.get("topics"), list) else None)
        or ((raw_bp.get("exam_metadata") or {}).get("subject") if isinstance(raw_bp, dict) else None)
        or "General"
    )

    if isinstance(raw_bp, dict) and raw_bp.get("sections"):
        return _pattern_schema.normalize_blueprint_payload(raw_bp, subject=str(subj))

    req_pid = str(data.get("pattern_id") or (raw_bp.get("pattern_id") if isinstance(raw_bp, dict) else "") or "").strip()
    if req_pid:
        found = _db_get_pattern_by_id(req_pid)
        if isinstance(found, dict) and found.get("sections"):
            return _pattern_schema.normalize_blueprint_payload(found, subject=str(subj))
        logger.warning(
            "[BLUEPRINT WARN] Requested pattern_id '%s' could not be resolved from paper_blueprints or built-in presets.",
            req_pid,
        )

    if allow_subject_fallback and subj:
        subj_bp = _db_get_subject_blueprint(str(subj))
        if isinstance(subj_bp, dict) and subj_bp.get("sections"):
            return _pattern_schema.normalize_blueprint_payload(subj_bp, subject=str(subj))
        try:
            import ingestion as ing
            leg_bp = ing.get_paper_blueprint(str(subj))
            if isinstance(leg_bp, dict) and leg_bp.get("sections"):
                return _pattern_schema.normalize_blueprint_payload(leg_bp, subject=str(subj))
        except Exception:
            pass

    return None


def _db_delete_custom_preset(pattern_id: str) -> bool:
    pid = str(pattern_id or "").strip()
    if pid in _pattern_schema.SYSTEM_PRESET_IDS:
        raise ValueError("Built-in system presets cannot be deleted.")
    deleted = False
    sb = rt.create_supabase_client()
    if sb is not None:
        try:
            res = sb.table("paper_blueprints").delete().eq("pattern_id", pid).execute()
            _record_supabase_ok()
            if res.data:
                deleted = True
        except Exception as e:
            _record_supabase_err("paper_blueprints", e)

    _ensure_rbac_sqlite_tables()
    conn = connect_sqlite(rt.VAULT_DB_PATH)
    try:
        cur = conn.execute("DELETE FROM paper_blueprints WHERE pattern_id = ?", (pid,))
        conn.commit()
        if cur.rowcount > 0:
            deleted = True
    finally:
        conn.close()
    return deleted


def _db_list_operator_jobs(username: str) -> List[Dict[str, Any]]:
    uname = username.strip().lower()
    sb = rt.create_supabase_client()
    if sb is not None and not rt._RBAC_SUPABASE_TABLES_MISSING.get("print_jobs", False):
        try:
            res = (
                sb.table("print_jobs")
                .select("*")
                .eq("assigned_operator", uname)
                .in_("status", ["pending", "PRINTING_IN_PROGRESS", "completed", "PRINTED"])
                .order("created_at", desc=True)
                .execute()
            )
            _record_supabase_ok()
            out = [_deserialize_print_job(dict(r)) for r in (res.data or [])]
            for j in out:
                _cache_job_locally(j)
            return out
        except Exception as e:
            _record_supabase_err("print_jobs", e)
    else:
        rt._CLOUD_SYNC_STATE["storage_backend"] = "local_sqlite"

    _ensure_rbac_sqlite_tables()
    conn = connect_sqlite(rt.VAULT_DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        cur = conn.execute(
            """
            SELECT * FROM print_jobs
            WHERE assigned_operator = ? AND status IN ('pending', 'PRINTING_IN_PROGRESS', 'completed', 'PRINTED')
            ORDER BY created_at DESC
            """,
            (uname,),
        )
        return [_deserialize_print_job(dict(r)) for r in cur.fetchall()]
    finally:
        conn.close()


def _db_get_print_job(job_id: str) -> Optional[Dict[str, Any]]:
    sb = rt.create_supabase_client()
    if sb is not None and not rt._RBAC_SUPABASE_TABLES_MISSING.get("print_jobs", False):
        try:
            res = sb.table("print_jobs").select("*").eq("job_id", job_id).limit(1).execute()
            _record_supabase_ok()
            rows = res.data or []
            if rows:
                j = _deserialize_print_job(dict(rows[0]))
                _cache_job_locally(j)
                return j
            return None
        except Exception as e:
            _record_supabase_err("print_jobs", e)
    else:
        rt._CLOUD_SYNC_STATE["storage_backend"] = "local_sqlite"

    _ensure_rbac_sqlite_tables()
    conn = connect_sqlite(rt.VAULT_DB_PATH)
    conn.row_factory = sqlite3.Row
    raw_row: Optional[Dict[str, Any]] = None
    try:
        cur = conn.execute("SELECT * FROM print_jobs WHERE job_id = ? LIMIT 1", (job_id,))
        r = cur.fetchone()
        if r:
            raw_row = dict(r)
    finally:
        conn.close()
    return _deserialize_print_job(raw_row) if raw_row else None


def _db_lock_job_for_printing(
    job_id: str,
    selected_qids_lock: Dict[str, Any],
    locked_batch_id: str,
    idempotency_key: Optional[str] = None,
) -> None:
    """
    Phase 1 of Two-Phase Print Lifecycle (U5 server-side single-use state machine):
    Atomically transitions job pending -> PRINTING_IN_PROGRESS using BEGIN IMMEDIATE,
    persists selected_qids_lock + digest + locked_batch_id, and re-signs Ed25519 job signature.
    """
    _ensure_rbac_sqlite_tables()
    pre_job = _db_get_print_job(job_id)
    if pre_job is None:
        raise HTTPException(status_code=404, detail=f"Print job '{job_id}' not found.")

    lock_str = json.dumps(selected_qids_lock)
    lock_digest = _job_spec_mod.compute_selected_qids_lock_digest(selected_qids_lock)
    clean_idem = str(idempotency_key or "").strip() or None
    signing_key = os.environ.get("JOB_SIGNING_KEY", "").strip()
    if not signing_key:
        raise HTTPException(status_code=500, detail="JOB_SIGNING_KEY environment variable is not configured.")

    job_obj = dict(pre_job)
    job_obj["selected_qids_lock"] = selected_qids_lock
    if lock_digest:
        job_obj["selected_qids_lock_digest"] = lock_digest
    job_obj["locked_batch_id"] = str(locked_batch_id)
    new_sig = _job_spec_mod.compute_job_hmac(job_obj, signing_key)

    conn = connect_sqlite(rt.VAULT_DB_PATH, isolation_level=None)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT status FROM print_jobs WHERE job_id = ?", (job_id,)).fetchone()
        if row is None:
            conn.execute("ROLLBACK")
            raise HTTPException(status_code=404, detail=f"Print job '{job_id}' not found.")
        cur_status = str(row["status"] or "pending")
        if cur_status != "pending":
            conn.execute("ROLLBACK")
            raise HTTPException(status_code=409, detail=f"Print job '{job_id}' is already {cur_status} and locked.")

        try:
            cur = conn.execute(
                """
                UPDATE print_jobs
                SET status = 'PRINTING_IN_PROGRESS',
                    selected_qids_lock = ?,
                    selected_qids_lock_digest = ?,
                    locked_batch_id = ?,
                    copies_confirmed = 0,
                    idempotency_key = COALESCE(?, idempotency_key),
                    signature = ?
                WHERE job_id = ? AND status = 'pending'
                """,
                (lock_str, lock_digest, str(locked_batch_id), clean_idem, new_sig, job_id),
            )
        except DB_INTEGRITY_ERRORS:
            conn.execute("ROLLBACK")
            raise HTTPException(status_code=409, detail=f"Duplicate idempotency_key or already locked job '{job_id}'.")
        if cur.rowcount != 1:
            conn.execute("ROLLBACK")
            raise HTTPException(status_code=409, detail=f"Print job '{job_id}' is already locked or completed.")
        conn.execute("COMMIT")
    finally:
        conn.close()

    sb = rt.create_supabase_client()
    if sb is not None and not rt._RBAC_SUPABASE_TABLES_MISSING.get("print_jobs", False):
        sb_upd: Dict[str, Any] = {
            "status": "PRINTING_IN_PROGRESS",
            "selected_qids_lock": selected_qids_lock,
            "selected_qids_lock_digest": lock_digest,
            "locked_batch_id": str(locked_batch_id),
            "copies_confirmed": 0,
            "signature": new_sig,
        }
        if clean_idem:
            sb_upd["idempotency_key"] = clean_idem
        try:
            sb.table("print_jobs").update(sb_upd).eq("job_id", job_id).execute()
            _record_supabase_ok()
        except Exception as e:
            err_s = str(e)
            if "selected_qids_lock" in err_s or "42703" in err_s or "PGRST204" in err_s:
                try:
                    sb.table("print_jobs").update(
                        {"status": "PRINTING_IN_PROGRESS", "signature": new_sig}
                    ).eq("job_id", job_id).execute()
                except Exception:
                    pass
            else:
                _record_supabase_err("print_jobs", e)


def _db_update_copies_confirmed(job_id: str, copies_confirmed: int) -> None:
    _ensure_rbac_sqlite_tables()
    conn = connect_sqlite(rt.VAULT_DB_PATH)
    try:
        conn.execute(
            "UPDATE print_jobs SET copies_confirmed = ? WHERE job_id = ?",
            (int(copies_confirmed), job_id),
        )
        conn.commit()
    finally:
        conn.close()

    sb = rt.create_supabase_client()
    if sb is not None and not rt._RBAC_SUPABASE_TABLES_MISSING.get("print_jobs", False):
        try:
            sb.table("print_jobs").update({"copies_confirmed": int(copies_confirmed)}).eq("job_id", job_id).execute()
        except Exception:
            pass


def _db_mark_print_job_completed(job_id: str, completed_at: str, copies_confirmed: Optional[int] = None) -> None:
    sb = rt.create_supabase_client()
    if sb is not None and not rt._RBAC_SUPABASE_TABLES_MISSING.get("print_jobs", False):
        try:
            upd: Dict[str, Any] = {"status": "completed", "completed_at": completed_at}
            if copies_confirmed is not None:
                upd["copies_confirmed"] = int(copies_confirmed)
            sb.table("print_jobs").update(upd).eq("job_id", job_id).execute()
            _record_supabase_ok()
        except Exception as e:
            err_s = str(e)
            if "copies_confirmed" in err_s or "42703" in err_s or "PGRST204" in err_s:
                try:
                    sb.table("print_jobs").update({"status": "completed", "completed_at": completed_at}).eq("job_id", job_id).execute()
                except Exception:
                    pass
            else:
                _record_supabase_err("print_jobs", e)

    _ensure_rbac_sqlite_tables()
    conn = connect_sqlite(rt.VAULT_DB_PATH, isolation_level=None)
    try:
        conn.execute("BEGIN IMMEDIATE")
        if copies_confirmed is not None:
            conn.execute(
                "UPDATE print_jobs SET status = 'completed', completed_at = ?, copies_confirmed = ? WHERE job_id = ? AND status IN ('PRINTING_IN_PROGRESS', 'pending')",
                (completed_at, int(copies_confirmed), job_id),
            )
        else:
            conn.execute(
                "UPDATE print_jobs SET status = 'completed', completed_at = ? WHERE job_id = ? AND status IN ('PRINTING_IN_PROGRESS', 'pending')",
                (completed_at, job_id),
            )
        conn.execute("COMMIT")
    finally:
        conn.close()


def _db_list_all_print_jobs() -> List[Dict[str, Any]]:
    """COE helper: return all print_jobs ordered newest first across all operators."""
    sb = rt.create_supabase_client()
    if sb is not None and not rt._RBAC_SUPABASE_TABLES_MISSING.get("print_jobs", False):
        try:
            res = sb.table("print_jobs").select("*").order("created_at", desc=True).execute()
            _record_supabase_ok()
            out = [_deserialize_print_job(dict(r)) for r in (res.data or [])]
            for j in out:
                _cache_job_locally(j)
            return out
        except Exception as e:
            _record_supabase_err("print_jobs", e)
    else:
        rt._CLOUD_SYNC_STATE["storage_backend"] = "local_sqlite"

    _ensure_rbac_sqlite_tables()
    conn = connect_sqlite(rt.VAULT_DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        cur = conn.execute("SELECT * FROM print_jobs ORDER BY created_at DESC")
        return [_deserialize_print_job(dict(r)) for r in cur.fetchall()]
    finally:
        conn.close()


def _db_update_print_job_assignment(job_id: str, assigned_operator: str, signature: str) -> None:
    """Updates assigned_operator and its newly signed HMAC signature on a pending print job."""
    sb = rt.create_supabase_client()
    if sb is not None and not rt._RBAC_SUPABASE_TABLES_MISSING.get("print_jobs", False):
        try:
            sb.table("print_jobs").update(
                {"assigned_operator": assigned_operator, "signature": signature}
            ).eq("job_id", job_id).execute()
            _record_supabase_ok()
        except Exception as e:
            _record_supabase_err("print_jobs", e)

    _ensure_rbac_sqlite_tables()
    conn = connect_sqlite(rt.VAULT_DB_PATH)
    try:
        conn.execute(
            "UPDATE print_jobs SET assigned_operator = ?, signature = ? WHERE job_id = ?",
            (assigned_operator, signature, job_id),
        )
        conn.commit()
    finally:
        conn.close()


def sync_local_state_to_supabase(force_probe: bool = False) -> Dict[str, Any]:
    """
    Auto-reconciliation: pushes any local vault.db print_operators (including wrapped SKs)
    and print_jobs missing from Supabase up to the cloud.
    """
    synced_operators = 0
    synced_jobs = 0
    synced_blueprints = 0
    synced_governance = 0
    synced_catalog_subjects = 0

    sb = rt.create_supabase_client()
    if sb is None:
        rt._CLOUD_SYNC_STATE["storage_backend"] = "local_sqlite"
        rt._CLOUD_SYNC_STATE["sync_error"] = "SUPABASE_URL / SUPABASE_KEY not configured"
        return {
            "synced_operators": 0,
            "synced_jobs": 0,
            **_get_cloud_sync_status(),
        }

    if force_probe:
        rt._RBAC_SUPABASE_TABLES_MISSING["print_operators"] = False
        rt._RBAC_SUPABASE_TABLES_MISSING["print_jobs"] = False

    if rt._RBAC_SUPABASE_TABLES_MISSING.get("print_operators", False) or rt._RBAC_SUPABASE_TABLES_MISSING.get("print_jobs", False):
        return {
            "synced_operators": 0,
            "synced_jobs": 0,
            **_get_cloud_sync_status(),
        }

    _ensure_rbac_sqlite_tables()
    conn = connect_sqlite(rt.VAULT_DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        local_ops = [dict(r) for r in conn.execute("SELECT * FROM print_operators").fetchall()]
        local_jobs = [dict(r) for r in conn.execute("SELECT * FROM print_jobs").fetchall()]
        local_bps = [dict(r) for r in conn.execute("SELECT * FROM paper_blueprints").fetchall()]
        local_iusers = [dict(r) for r in conn.execute("SELECT * FROM institute_users").fetchall()]
        local_depts = [dict(r) for r in conn.execute("SELECT * FROM departments").fetchall()]
        local_assigns = [dict(r) for r in conn.execute("SELECT * FROM teacher_subject_assignments").fetchall()]
        local_controls = [dict(r) for r in conn.execute("SELECT * FROM system_controls").fetchall()]
        local_dept_subjs = [dict(r) for r in conn.execute("SELECT * FROM department_subjects").fetchall()]
    finally:
        conn.close()

    try:
        sb_ops_res = sb.table("print_operators").select("username").execute()
        existing_ops = {str(r.get("username") or "").strip().lower() for r in (sb_ops_res.data or [])}

        for op in local_ops:
            uname = str(op.get("username") or "").strip().lower()
            if not uname or uname in existing_ops:
                continue
            payload = {
                "id": op["id"],
                "username": uname,
                "full_name": op.get("full_name") or uname,
                "password_hash": op["password_hash"],
                "encrypted_sk": op.get("encrypted_sk") or "",
                "kdf_salt": op.get("kdf_salt") or "",
                "kdf_nonce": op.get("kdf_nonce") or "",
                "active": bool(op.get("active", 1)),
                "created_at": op.get("created_at"),
            }
            sb.table("print_operators").upsert(payload, on_conflict="username").execute()
            synced_operators += 1

        sb_jobs_res = sb.table("print_jobs").select("job_id,status").execute()
        existing_jobs = {str(r.get("job_id") or ""): str(r.get("status") or "") for r in (sb_jobs_res.data or [])}

        for j in local_jobs:
            jid = str(j.get("job_id") or "")
            if not jid:
                continue
            topics = j.get("topics")
            if isinstance(topics, str):
                try:
                    topics = json.loads(topics)
                except Exception:
                    topics = [topics]
            quota = j.get("difficulty_quota")
            if isinstance(quota, str):
                try:
                    quota = json.loads(quota)
                except Exception:
                    quota = {}

            if jid not in existing_jobs:
                bp_raw = j.get("blueprint_json")
                if isinstance(bp_raw, str) and bp_raw.strip():
                    try:
                        bp_raw = json.loads(bp_raw)
                    except Exception:
                        bp_raw = None
                job_payload = {
                    "job_id": jid,
                    "exam_title": j["exam_title"],
                    "topics": topics or ["General"],
                    "total_questions": int(j.get("total_questions") or 0),
                    "difficulty_quota": _job_spec_mod.normalize_difficulty_quota(quota or {}),
                    "copies": max(1, int(j.get("copies") or 1)),
                    "operator_note": str(j.get("operator_note") or ""),
                    "assigned_operator": str(j.get("assigned_operator") or ""),
                    "status": str(j.get("status") or "pending"),
                    "signature": str(j.get("signature") or ""),
                    "created_at": j.get("created_at"),
                    "completed_at": j.get("completed_at"),
                }
                if isinstance(bp_raw, dict):
                    job_payload["blueprint_json"] = bp_raw
                try:
                    sb.table("print_jobs").upsert(job_payload, on_conflict="job_id").execute()
                except Exception as sync_job_err:
                    if "blueprint_json" in str(sync_job_err) or "PGRST204" in str(sync_job_err) or "42703" in str(sync_job_err):
                        job_payload.pop("blueprint_json", None)
                        sb.table("print_jobs").upsert(job_payload, on_conflict="job_id").execute()
                    else:
                        raise
                synced_jobs += 1
            elif j.get("status") == "completed" and existing_jobs.get(jid) != "completed":
                sb.table("print_jobs").update(
                    {"status": "completed", "completed_at": j.get("completed_at")}
                ).eq("job_id", jid).execute()
                synced_jobs += 1

        try:
            sb_bps_res = sb.table("paper_blueprints").select("pattern_id").execute()
            existing_bps = {str(r.get("pattern_id") or "") for r in (sb_bps_res.data or [])}
            for bp_row in local_bps:
                pid = str(bp_row.get("pattern_id") or "")
                if not pid or pid in existing_bps:
                    continue
                bp_json = bp_row.get("blueprint_json")
                if isinstance(bp_json, str):
                    try:
                        bp_json = json.loads(bp_json)
                    except Exception:
                        bp_json = {}
                sb.table("paper_blueprints").upsert({
                    "pattern_id": pid,
                    "subject": bp_row.get("subject") or "General",
                    "name": bp_row.get("name") or pid,
                    "exam_type": bp_row.get("exam_type") or "CUSTOM",
                    "is_system_preset": bool(bp_row.get("is_system_preset", False)),
                    "blueprint_json": bp_json or {},
                    "pattern_hash": bp_row.get("pattern_hash") or "",
                    "created_by": bp_row.get("created_by") or "COE-CHIEF",
                    "updated_at": bp_row.get("updated_at") or datetime.datetime.now(datetime.timezone.utc).isoformat(),
                }, on_conflict="pattern_id").execute()
                synced_blueprints += 1
        except Exception as bp_sync_err:
            logger.warning("Supabase sync paper_blueprints warning: %s", bp_sync_err)

        # Sync governance tables (institute_users, departments, teacher_subject_assignments, system_controls)
        try:
            if not rt._RBAC_SUPABASE_TABLES_MISSING.get("institute_users", False):
                sb_iu = {str(r.get("username") or "").strip().lower() for r in (sb.table("institute_users").select("username").execute().data or [])}
                for u in local_iusers:
                    un = str(u.get("username") or "").strip().lower()
                    if not un or un in sb_iu:
                        continue
                    sb.table("institute_users").upsert({
                        "user_id": u["user_id"],
                        "username": un,
                        "full_name": u.get("full_name") or un,
                        "role": u["role"],
                        "department_code": u.get("department_code") or "",
                        "password_hash": u["password_hash"],
                        "is_active": bool(u.get("is_active", 1)),
                        "access_valid_from": u.get("access_valid_from"),
                        "access_valid_until": u.get("access_valid_until"),
                        "token_version": int(u.get("token_version") or 1),
                        "created_by": u.get("created_by") or "SYSTEM",
                        "created_at": u.get("created_at"),
                    }, on_conflict="username").execute()
                    synced_governance += 1
        except Exception as iu_err:
            logger.warning("Supabase sync institute_users warning: %s", iu_err)

        try:
            if not rt._RBAC_SUPABASE_TABLES_MISSING.get("departments", False):
                sb_dp = {str(r.get("dept_code") or "").strip().upper() for r in (sb.table("departments").select("dept_code").execute().data or [])}
                for d in local_depts:
                    dc = str(d.get("dept_code") or "").strip().upper()
                    if not dc or dc in sb_dp:
                        continue
                    sb.table("departments").upsert({
                        "dept_code": dc,
                        "dept_name": d.get("dept_name") or dc,
                        "is_active": bool(d.get("is_active", 1)),
                        "created_at": d.get("created_at"),
                    }, on_conflict="dept_code").execute()
                    synced_governance += 1
        except Exception as dp_err:
            logger.warning("Supabase sync departments warning: %s", dp_err)

        try:
            if not rt._RBAC_SUPABASE_TABLES_MISSING.get("teacher_subject_assignments", False):
                sb_ta = {str(r.get("id") or "") for r in (sb.table("teacher_subject_assignments").select("id").execute().data or [])}
                for a in local_assigns:
                    aid = str(a.get("id") or "")
                    if not aid or aid in sb_ta:
                        continue
                    sb.table("teacher_subject_assignments").upsert({
                        "id": aid,
                        "username": str(a.get("username") or "").strip().lower(),
                        "dept_code": str(a.get("dept_code") or "").strip().upper(),
                        "subject_name": a.get("subject_name") or "",
                        "semester": a.get("semester") or "",
                        "assigned_by": a.get("assigned_by") or "INSTITUTE_ADMIN",
                        "is_active": bool(a.get("is_active", 1)),
                        "created_at": a.get("created_at"),
                    }, on_conflict="id").execute()
                    synced_governance += 1
        except Exception as ta_err:
            logger.warning("Supabase sync teacher_subject_assignments warning: %s", ta_err)

        try:
            if not rt._RBAC_SUPABASE_TABLES_MISSING.get("system_controls", False):
                sb_sc = {str(r.get("control_key") or "") for r in (sb.table("system_controls").select("control_key").execute().data or [])}
                for c in local_controls:
                    ck = str(c.get("control_key") or "")
                    if not ck or ck in sb_sc:
                        continue
                    sb.table("system_controls").upsert({
                        "control_key": ck,
                        "control_value": str(c.get("control_value") or "false"),
                        "updated_by": c.get("updated_by") or "SYSTEM",
                        "updated_at": c.get("updated_at"),
                    }, on_conflict="control_key").execute()
                    synced_governance += 1
        except Exception as sc_err:
            logger.warning("Supabase sync system_controls warning: %s", sc_err)

        try:
            if not rt._RBAC_SUPABASE_TABLES_MISSING.get("department_subjects", False):
                sb_ds_res = sb.table("department_subjects").select("id,dept_code,semester,subject_name").execute()
                sb_ds_ids = {str(r.get("id") or "") for r in (sb_ds_res.data or [])}
                sb_ds_keys = {
                    (
                        str(r.get("dept_code") or "").strip().upper(),
                        _normalize_semester_label(r.get("semester")),
                        str(r.get("subject_name") or "").strip().lower(),
                    )
                    for r in (sb_ds_res.data or [])
                }
                for ds in local_dept_subjs:
                    ds_id = str(ds.get("id") or "")
                    dc = str(ds.get("dept_code") or "").strip().upper()
                    sem = _normalize_semester_label(ds.get("semester"))
                    sname = str(ds.get("subject_name") or "").strip()
                    if not ds_id or ds_id in sb_ds_ids or (dc, sem, sname.lower()) in sb_ds_keys:
                        continue
                    sb.table("department_subjects").upsert({
                        "id": ds_id,
                        "dept_code": dc,
                        "year_label": str(ds.get("year_label") or _SEMESTER_TO_YEAR.get(sem, "FE")).strip().upper(),
                        "semester": sem,
                        "subject_code": ds.get("subject_code"),
                        "subject_name": sname,
                        "is_active": bool(ds.get("is_active", 1)),
                        "created_at": ds.get("created_at"),
                    }, on_conflict="id").execute()
                    synced_catalog_subjects += 1
        except Exception as ds_err:
            logger.warning("Supabase sync department_subjects warning: %s", ds_err)

        _record_supabase_ok()
    except Exception as e:
        _record_supabase_err("print_operators/print_jobs", e)

    return {
        "synced_operators": synced_operators,
        "synced_jobs": synced_jobs,
        "synced_blueprints": synced_blueprints,
        "synced_governance": synced_governance,
        "synced_catalog_subjects": synced_catalog_subjects,
        **_get_cloud_sync_status(),
    }


def load_persisted_live_progress(job_id: str) -> Dict[str, Any]:
    """Reads persisted print_job_progress JSON state cleanly from SQLite WAL."""
    with rt._LIVE_PRINT_LOCK:
        mem = rt._LIVE_PRINT_PROGRESS.get(job_id)
        if mem:
            return dict(mem)
    try:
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
    except Exception:
        pass
    return {}

