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
    _is_missing_table_error,
    _record_supabase_err,
    _record_supabase_ok,
)

from backend.app.core.schema import _DEFAULT_CURRICULUM_SUBJECTS, _SEMESTER_ALIASES, _SEMESTER_ORDER, _SEMESTER_TO_YEAR

def _db_list_departments() -> List[Dict[str, Any]]:
    _ensure_rbac_sqlite_tables()
    sb = rt.create_supabase_client()
    if sb is not None and not rt._RBAC_SUPABASE_TABLES_MISSING.get("departments", False):
        try:
            res = sb.table("departments").select("*").order("dept_code").execute()
            rows = [dict(r) for r in (res.data or [])]
            if rows:
                conn = connect_sqlite(rt.VAULT_DB_PATH)
                try:
                    for r in rows:
                        conn.execute(
                            "INSERT OR REPLACE INTO departments (dept_code, dept_name, is_active, created_at) VALUES (?, ?, ?, ?)",
                            (r["dept_code"], r["dept_name"], 1 if r.get("is_active", True) else 0, str(r.get("created_at") or "")),
                        )
                    conn.commit()
                finally:
                    conn.close()
                return rows
        except Exception as e:
            if _is_missing_table_error(e):
                rt._RBAC_SUPABASE_TABLES_MISSING["departments"] = True

    conn = connect_sqlite(rt.VAULT_DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        return [
            {**dict(r), "is_active": bool(r["is_active"])}
            for r in conn.execute("SELECT * FROM departments ORDER BY dept_code").fetchall()
        ]
    finally:
        conn.close()


def _db_upsert_department(dept_code: str, dept_name: str, is_active: bool = True) -> Dict[str, Any]:
    _ensure_rbac_sqlite_tables()
    code = dept_code.strip().upper()
    row = {
        "dept_code": code,
        "dept_name": dept_name.strip(),
        "is_active": bool(is_active),
        "created_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    }
    conn = connect_sqlite(rt.VAULT_DB_PATH)
    try:
        conn.execute(
            "INSERT OR REPLACE INTO departments (dept_code, dept_name, is_active, created_at) VALUES (?, ?, ?, ?)",
            (code, row["dept_name"], 1 if row["is_active"] else 0, row["created_at"]),
        )
        conn.commit()
    finally:
        conn.close()

    sb = rt.create_supabase_client()
    if sb is not None and not rt._RBAC_SUPABASE_TABLES_MISSING.get("departments", False):
        try:
            sb.table("departments").upsert(row, on_conflict="dept_code").execute()
        except Exception as e:
            if _is_missing_table_error(e):
                rt._RBAC_SUPABASE_TABLES_MISSING["departments"] = True
    return row


def _db_delete_department(dept_code: str) -> bool:
    _ensure_rbac_sqlite_tables()
    code = dept_code.strip().upper()
    conn = connect_sqlite(rt.VAULT_DB_PATH)
    try:
        cur = conn.execute("DELETE FROM departments WHERE dept_code = ?", (code,))
        conn.commit()
        deleted = cur.rowcount > 0
    finally:
        conn.close()

    sb = rt.create_supabase_client()
    if sb is not None and not rt._RBAC_SUPABASE_TABLES_MISSING.get("departments", False):
        try:
            sb.table("departments").delete().eq("dept_code", code).execute()
        except Exception as e:
            if _is_missing_table_error(e):
                rt._RBAC_SUPABASE_TABLES_MISSING["departments"] = True
    return deleted


def _db_list_subject_assignments(username: Optional[str] = None) -> List[Dict[str, Any]]:
    _ensure_rbac_sqlite_tables()
    from backend.app.repositories.users_db import _db_get_institute_user

    uname = username.strip().lower() if username else None
    sb = rt.create_supabase_client()
    if sb is not None and not rt._RBAC_SUPABASE_TABLES_MISSING.get("teacher_subject_assignments", False):
        try:
            q = sb.table("teacher_subject_assignments").select("*").order("created_at", desc=True)
            if uname:
                q = q.eq("username", uname)
            rows = [dict(r) for r in (q.execute().data or [])]
            return rows
        except Exception as e:
            if _is_missing_table_error(e):
                rt._RBAC_SUPABASE_TABLES_MISSING["teacher_subject_assignments"] = True

    conn = connect_sqlite(rt.VAULT_DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        if uname:
            cur = conn.execute(
                "SELECT * FROM teacher_subject_assignments WHERE lower(username) = ? ORDER BY created_at DESC",
                (uname,),
            )
        else:
            cur = conn.execute("SELECT * FROM teacher_subject_assignments ORDER BY created_at DESC")
        return [{**dict(r), "is_active": bool(r["is_active"])} for r in cur.fetchall()]
    finally:
        conn.close()


def _db_create_subject_assignment(
    username: str,
    dept_code: str,
    subject_name: str,
    semester: str = "",
    assigned_by: str = "INSTITUTE_ADMIN",
) -> Dict[str, Any]:
    _ensure_rbac_sqlite_tables()
    row = {
        "id": f"TSA-{uuid.uuid4().hex[:8].upper()}",
        "username": username.strip().lower(),
        "dept_code": dept_code.strip().upper(),
        "subject_name": subject_name.strip(),
        "semester": (semester or "").strip(),
        "assigned_by": assigned_by,
        "is_active": True,
        "created_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    }
    conn = connect_sqlite(rt.VAULT_DB_PATH)
    try:
        conn.execute(
            """
            INSERT INTO teacher_subject_assignments (
                id, username, dept_code, subject_name, semester, assigned_by, is_active, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, 1, ?)
            """,
            (row["id"], row["username"], row["dept_code"], row["subject_name"], row["semester"], row["assigned_by"], row["created_at"]),
        )
        conn.commit()
    finally:
        conn.close()

    sb = rt.create_supabase_client()
    if sb is not None and not rt._RBAC_SUPABASE_TABLES_MISSING.get("teacher_subject_assignments", False):
        try:
            sb.table("teacher_subject_assignments").insert(row).execute()
        except Exception as e:
            if _is_missing_table_error(e):
                rt._RBAC_SUPABASE_TABLES_MISSING["teacher_subject_assignments"] = True
    return row


def _db_delete_subject_assignment(assignment_id: str) -> bool:
    _ensure_rbac_sqlite_tables()
    aid = assignment_id.strip()
    conn = connect_sqlite(rt.VAULT_DB_PATH)
    try:
        cur = conn.execute("DELETE FROM teacher_subject_assignments WHERE id = ?", (aid,))
        conn.commit()
        deleted = cur.rowcount > 0
    finally:
        conn.close()

    sb = rt.create_supabase_client()
    if sb is not None and not rt._RBAC_SUPABASE_TABLES_MISSING.get("teacher_subject_assignments", False):
        try:
            sb.table("teacher_subject_assignments").delete().eq("id", aid).execute()
        except Exception as e:
            if _is_missing_table_error(e):
                rt._RBAC_SUPABASE_TABLES_MISSING["teacher_subject_assignments"] = True
    return deleted


def _normalize_semester_label(semester: Optional[str]) -> str:
    raw = str(semester or "").strip()
    if not raw:
        return ""
    m = re.match(r"^(?:sem(?:ester)?\s*[-:]?\s*)?(i{1,3}|iv|v|vi{0,3}|[1-8])$", raw, re.IGNORECASE)
    if m:
        key = m.group(1).lower()
        if key in _SEMESTER_ALIASES:
            return _SEMESTER_ALIASES[key]
    return raw


def _db_list_catalog_subjects(
    dept_codes: Optional[List[str]] = None,
    semesters: Optional[List[str]] = None,
    include_inactive: bool = False,
) -> List[Dict[str, Any]]:
    _ensure_rbac_sqlite_tables()
    dept_filter = {str(d).strip().upper() for d in (dept_codes or []) if str(d).strip()}
    sem_filter = {_normalize_semester_label(s) for s in (semesters or []) if str(s).strip()}

    rows: Optional[List[Dict[str, Any]]] = None
    sb = rt.create_supabase_client()
    if sb is not None and not rt._RBAC_SUPABASE_TABLES_MISSING.get("department_subjects", False):
        try:
            res = sb.table("department_subjects").select("*").execute()
            rows = list(res.data or [])
        except Exception as e:
            if _is_missing_table_error(e):
                rt._RBAC_SUPABASE_TABLES_MISSING["department_subjects"] = True

    if rows is None:
        conn = connect_sqlite(rt.VAULT_DB_PATH)
        conn.row_factory = sqlite3.Row
        try:
            cur = conn.execute("SELECT * FROM department_subjects")
            rows = [dict(r) for r in cur.fetchall()]
        finally:
            conn.close()

    out: List[Dict[str, Any]] = []
    for r in rows:
        item = dict(r)
        item["dept_code"] = str(item.get("dept_code") or "").strip().upper()
        item["semester"] = _normalize_semester_label(item.get("semester"))
        item["year_label"] = str(item.get("year_label") or _SEMESTER_TO_YEAR.get(item["semester"], "FE")).strip().upper()
        item["is_active"] = bool(item.get("is_active", True))
        if not include_inactive and not item["is_active"]:
            continue
        if dept_filter and item["dept_code"] not in dept_filter:
            continue
        if sem_filter and item["semester"] not in sem_filter:
            continue
        out.append(item)

    out.sort(key=lambda x: (x["dept_code"], _SEMESTER_ORDER.get(x["semester"], 99), str(x.get("subject_name") or "").lower()))
    return out


def _db_create_catalog_subject(
    dept_code: str,
    year_label: Optional[str],
    semester: str,
    subject_code: Optional[str],
    subject_name: str,
) -> Dict[str, Any]:
    _ensure_rbac_sqlite_tables()
    dc = dept_code.strip().upper()
    sem = _normalize_semester_label(semester)
    yl = (year_label or _SEMESTER_TO_YEAR.get(sem, "FE")).strip().upper()
    if dc == "FE" and sem in ("Sem I", "Sem II"):
        yl = "FE"
    sname = subject_name.strip()
    scode = (subject_code or "").strip().upper() or None
    if not dc or not sem or not sname:
        raise HTTPException(status_code=400, detail="dept_code, semester, and subject_name are required.")

    existing = _db_list_catalog_subjects(dept_codes=[dc], semesters=[sem], include_inactive=True)
    for ex in existing:
        if str(ex.get("subject_name") or "").strip().lower() == sname.lower():
            raise HTTPException(
                status_code=409,
                detail=f"Subject '{sname}' already exists in {dc} ({sem}).",
            )

    sid = f"SUBJ-{dc[:4]}-{uuid.uuid4().hex[:6].upper()}"
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    row = {
        "id": sid,
        "dept_code": dc,
        "year_label": yl,
        "semester": sem,
        "subject_code": scode,
        "subject_name": sname,
        "is_active": True,
        "created_at": now_iso,
    }
    conn = connect_sqlite(rt.VAULT_DB_PATH)
    try:
        conn.execute(
            """
            INSERT INTO department_subjects (
                id, dept_code, year_label, semester, subject_code, subject_name, is_active, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, 1, ?)
            """,
            (sid, dc, yl, sem, scode, sname, now_iso),
        )
        conn.commit()
    except DB_INTEGRITY_ERRORS:
        raise HTTPException(status_code=409, detail=f"Subject '{sname}' already exists in {dc} ({sem}).")
    finally:
        conn.close()

    sb = rt.create_supabase_client()
    if sb is not None and not rt._RBAC_SUPABASE_TABLES_MISSING.get("department_subjects", False):
        try:
            sb.table("department_subjects").insert(row).execute()
        except Exception as e:
            if _is_missing_table_error(e):
                rt._RBAC_SUPABASE_TABLES_MISSING["department_subjects"] = True
            elif "duplicate" in str(e).lower() or "23505" in str(e):
                raise HTTPException(status_code=409, detail=f"Subject '{sname}' already exists in {dc} ({sem}).")
    return row


def _db_delete_catalog_subject(subject_id: str) -> bool:
    _ensure_rbac_sqlite_tables()
    sid = subject_id.strip()
    conn = connect_sqlite(rt.VAULT_DB_PATH)
    try:
        cur = conn.execute("DELETE FROM department_subjects WHERE id = ?", (sid,))
        conn.commit()
        deleted = cur.rowcount > 0
    finally:
        conn.close()

    sb = rt.create_supabase_client()
    if sb is not None and not rt._RBAC_SUPABASE_TABLES_MISSING.get("department_subjects", False):
        try:
            sb.table("department_subjects").delete().eq("id", sid).execute()
        except Exception as e:
            if _is_missing_table_error(e):
                rt._RBAC_SUPABASE_TABLES_MISSING["department_subjects"] = True
    return deleted


def _db_bulk_replace_subject_assignments(
    username: str,
    assignments: List[Dict[str, Any]],
    replace_for_selected_scopes: bool,
    selected_scopes: List[Dict[str, Any]],
    assigned_by: str,
) -> Dict[str, Any]:
    _ensure_rbac_sqlite_tables()
    from backend.app.repositories.users_db import _db_get_institute_user

    uname = username.strip().lower()
    user = _db_get_institute_user(uname)
    if not user or user.get("role") != "TEACHER" or not bool(user.get("is_active", True)):
        raise HTTPException(
            status_code=404,
            detail=f"Active TEACHER account '{uname}' not found.",
        )

    scope_set = set()
    for sc in selected_scopes or []:
        dc = str(sc.get("dept_code") or "").strip().upper()
        sem = _normalize_semester_label(sc.get("semester"))
        if dc and sem:
            scope_set.add((dc, sem))

    existing_rows = _db_list_subject_assignments(uname)
    removed_count = 0
    if replace_for_selected_scopes and scope_set:
        for row in existing_rows:
            row_key = (
                str(row.get("dept_code") or "").strip().upper(),
                _normalize_semester_label(row.get("semester")),
            )
            if row_key in scope_set:
                if _db_delete_subject_assignment(str(row["id"])):
                    removed_count += 1

    remaining_rows = _db_list_subject_assignments(uname)
    seen_tuples = {
        (
            str(r.get("dept_code") or "").strip().upper(),
            _normalize_semester_label(r.get("semester")),
            str(r.get("subject_name") or "").strip().lower(),
        )
        for r in remaining_rows
        if bool(r.get("is_active", True))
    }

    created_items: List[Dict[str, Any]] = []
    for item in assignments or []:
        dc = str(item.get("dept_code") or "").strip().upper()
        sem = _normalize_semester_label(item.get("semester"))
        sname = str(item.get("subject_name") or "").strip()
        if not dc or not sem or not sname:
            continue
        tup = (dc, sem, sname.lower())
        if tup in seen_tuples:
            continue
        seen_tuples.add(tup)
        created = _db_create_subject_assignment(
            username=uname,
            dept_code=dc,
            subject_name=sname,
            semester=sem,
            assigned_by=assigned_by,
        )
        created_items.append(created)

    final_assignments = _db_list_subject_assignments(uname)
    return {
        "username": uname,
        "created_count": len(created_items),
        "removed_count": removed_count,
        "total_active_assignments": len([a for a in final_assignments if bool(a.get("is_active", True))]),
        "assignments": final_assignments,
    }


def _db_get_system_control(control_key: str, default: str = "false") -> Dict[str, Any]:
    _ensure_rbac_sqlite_tables()
    key = control_key.strip().upper()
    sb = rt.create_supabase_client()
    if sb is not None and not rt._RBAC_SUPABASE_TABLES_MISSING.get("system_controls", False):
        try:
            res = sb.table("system_controls").select("*").eq("control_key", key).limit(1).execute()
            rows = res.data or []
            if rows:
                r = dict(rows[0])
                conn = connect_sqlite(rt.VAULT_DB_PATH)
                try:
                    conn.execute(
                        "INSERT OR REPLACE INTO system_controls (control_key, control_value, updated_by, updated_at) VALUES (?, ?, ?, ?)",
                        (key, str(r["control_value"]), str(r.get("updated_by") or "SYSTEM"), str(r.get("updated_at") or "")),
                    )
                    conn.commit()
                finally:
                    conn.close()
                return r
        except Exception as e:
            if _is_missing_table_error(e):
                rt._RBAC_SUPABASE_TABLES_MISSING["system_controls"] = True

    conn = connect_sqlite(rt.VAULT_DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        r = conn.execute("SELECT * FROM system_controls WHERE control_key = ?", (key,)).fetchone()
        if r:
            return dict(r)
        return {"control_key": key, "control_value": default, "updated_by": "SYSTEM", "updated_at": ""}
    finally:
        conn.close()


def _db_set_system_control(control_key: str, control_value: str, updated_by: str) -> Dict[str, Any]:
    _ensure_rbac_sqlite_tables()
    key = control_key.strip().upper()
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    row = {"control_key": key, "control_value": str(control_value), "updated_by": updated_by, "updated_at": now_iso}
    conn = connect_sqlite(rt.VAULT_DB_PATH)
    try:
        conn.execute(
            "INSERT OR REPLACE INTO system_controls (control_key, control_value, updated_by, updated_at) VALUES (?, ?, ?, ?)",
            (key, row["control_value"], updated_by, now_iso),
        )
        conn.commit()
    finally:
        conn.close()

    sb = rt.create_supabase_client()
    if sb is not None and not rt._RBAC_SUPABASE_TABLES_MISSING.get("system_controls", False):
        try:
            sb.table("system_controls").upsert(row, on_conflict="control_key").execute()
        except Exception as e:
            if _is_missing_table_error(e):
                rt._RBAC_SUPABASE_TABLES_MISSING["system_controls"] = True
    return row


def _assert_no_emergency_print_freeze() -> None:
    ctrl = _db_get_system_control("EMERGENCY_PRINT_FREEZE", "false")
    if str(ctrl.get("control_value") or "false").strip().lower() == "true":
        raise HTTPException(
            status_code=423,
            detail="Emergency Institute Print Freeze is active. Printing is suspended by the Institute Admin.",
        )


def _enforce_teacher_subject_scope(
    authorization: Optional[str],
    subject: Optional[str],
    teacher_identifier: Optional[str] = None,
) -> None:
    """
    Blocks a TEACHER from uploading/confirming to an unassigned subject (HTTP 403)
    if they have active teacher_subject_assignments configured.
    """
    subj_clean = str(subject or "").strip()
    if not subj_clean:
        return
    from backend.app.core.auth import _extract_operator_token, decode_role_token

    uname: Optional[str] = None
    tok = _extract_operator_token(authorization, None)
    if tok:
        try:
            claims = decode_role_token(tok)
            if claims.get("role") == "TEACHER":
                uname = str(claims.get("username") or "").strip().lower()
        except HTTPException:
            pass
    if not uname and teacher_identifier:
        cand = str(teacher_identifier).strip().lower()
        if cand:
            uname = cand
    if not uname:
        return
    assignments = [a for a in _db_list_subject_assignments(uname) if bool(a.get("is_active", True))]
    if not assignments:
        return
    allowed = {str(a.get("subject_name") or "").strip().lower() for a in assignments}
    if subj_clean.lower() not in allowed:
        raise HTTPException(
            status_code=403,
            detail=f"Forbidden: Teacher '{uname}' is not assigned to subject '{subj_clean}'.",
        )
