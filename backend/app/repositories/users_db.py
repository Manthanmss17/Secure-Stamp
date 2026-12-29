"""User, Print Operator, and Print Station repository (Supabase + SQLite WAL fallback)."""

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

from backend.app.core.auth import _canonical_role, hash_operator_password
from backend.app.core.schema import _ensure_rbac_sqlite_tables

def _create_supabase_client():
    """
    Initializes Supabase client strictly using SUPABASE_SERVICE_KEY (or explicit
    SUPABASE_KEY service credential). Never falls back silently to SUPABASE_ANON_KEY (S-M2).
    """
    supabase_url = (os.environ.get("SUPABASE_URL") or "").strip()
    if not supabase_url or supabase_url.startswith("mock"):
        return None
    supabase_key = (
        os.environ.get("SUPABASE_SERVICE_KEY")
        or os.environ.get("SUPABASE_KEY")
        or ""
    ).strip()
    if not supabase_key:
        logger.error("SUPABASE_URL configured without SUPABASE_SERVICE_KEY / SUPABASE_KEY (anon key refused).")
        raise RuntimeError(
            "FATAL (S-M2): SUPABASE_URL is set without SUPABASE_SERVICE_KEY; refusing anon key fallback."
        )
    logger.debug("Initializing Supabase client (role=service_role).")
    from supabase import create_client
    return create_client(supabase_url, supabase_key)


def _fetch_all_supabase_questions(sb, columns: str = "qid, topic, difficulty") -> List[Dict[str, Any]]:
    """Fetches all rows from Supabase 'questions' table using 1000-row range pagination."""
    rows: List[Dict[str, Any]] = []
    batch_size = 1000
    offset = 0
    while True:
        res = sb.table("questions").select(columns).order("qid").range(offset, offset + batch_size - 1).execute()
        batch = res.data or []
        rows.extend(batch)
        if len(batch) < batch_size:
            break
        offset += batch_size
    return rows


def _is_missing_table_error(exc: Exception) -> bool:
    msg = str(exc).lower()
    return "pgrst205" in msg or "could not find the table" in msg or "does not exist" in msg


def _record_supabase_ok() -> None:
    rt._CLOUD_SYNC_STATE["storage_backend"] = "supabase"
    rt._CLOUD_SYNC_STATE["sync_error"] = None


def _record_supabase_err(table_name: str, exc: Exception) -> None:
    err_str = str(exc)
    logger.error("Supabase sync error (%s): %s", table_name, err_str)
    rt._CLOUD_SYNC_STATE["storage_backend"] = "local_sqlite"
    rt._CLOUD_SYNC_STATE["sync_error"] = f"{table_name}: {err_str}"


def _get_cloud_sync_status(refresh: bool = False) -> Dict[str, Any]:
    if refresh:
        sb = _create_supabase_client()
        if sb is None:
            rt._CLOUD_SYNC_STATE["storage_backend"] = "local_sqlite"
            rt._CLOUD_SYNC_STATE["sync_error"] = "SUPABASE_URL / SUPABASE_KEY not configured in .env"
        elif rt._RBAC_SUPABASE_TABLES_MISSING.get("print_operators", False) or rt._RBAC_SUPABASE_TABLES_MISSING.get("print_jobs", False):
            rt._CLOUD_SYNC_STATE["storage_backend"] = "local_sqlite"
        else:
            try:
                sb.table("print_operators").select("id").limit(1).execute()
                sb.table("print_jobs").select("job_id").limit(1).execute()
                _record_supabase_ok()
            except Exception as e:
                _record_supabase_err("print_operators/print_jobs", e)
    return {
        "storage_backend": rt._CLOUD_SYNC_STATE["storage_backend"],
        "sync_error": rt._CLOUD_SYNC_STATE["sync_error"],
    }


_PILOT_WORD_RE = re.compile(r"pilot", re.IGNORECASE)


def detect_pilot_reasons(
    username: str,
    full_name: str = "",
    department_code: str = "",
    created_by: str = "",
    db_is_pilot: Any = False,
) -> List[str]:
    """Return all deterministic reasons why an account is classified as pilot/test."""
    reasons: List[str] = []
    if bool(db_is_pilot):
        reasons.append("db_is_pilot")
    if _PILOT_WORD_RE.search(str(username or "")):
        reasons.append("username_pilot")
    if _PILOT_WORD_RE.search(str(full_name or "")):
        reasons.append("full_name_pilot")
    if _PILOT_WORD_RE.search(str(department_code or "")):
        reasons.append("department_pilot")
    if _PILOT_WORD_RE.search(str(created_by or "")):
        reasons.append("created_by_pilot")
    return reasons


def _cache_operator_locally(row: Dict[str, Any]) -> None:
    _ensure_rbac_sqlite_tables()
    conn = connect_sqlite(rt.VAULT_DB_PATH)
    uname = str(row["username"]).strip().lower()
    try:
        prev_row = conn.execute(
            """
            SELECT COALESCE(security_violations, 0), id,
                   COALESCE(token_version, 1), COALESCE(must_change_password, 0),
                   COALESCE(is_pilot, 0), last_login
            FROM print_operators WHERE username = ?
            """,
            (uname,),
        ).fetchone()
        prev_viols = int(prev_row[0] or 0) if prev_row else 0
        existing_op_id = str(prev_row[1] or "") if prev_row and prev_row[1] else ""
        prev_tok_ver = int(prev_row[2] or 1) if prev_row else 1
        prev_must_change = int(prev_row[3] or 0) if prev_row else 0
        prev_is_pilot = int(prev_row[4] or 0) if prev_row else 0
        prev_last_login = prev_row[5] if prev_row else None
        viols = int(row["security_violations"]) if row.get("security_violations") is not None else prev_viols
        tok_ver = int(row["token_version"]) if row.get("token_version") is not None else prev_tok_ver
        must_change = int(bool(row["must_change_password"])) if "must_change_password" in row else prev_must_change
        pilot_mode_env = os.environ.get("SECURESTAMP_PILOT_MODE", "").strip().lower() in ("1", "true", "yes")
        computed_pilot = 1 if (
            prev_is_pilot
            or pilot_mode_env
            or detect_pilot_reasons(
                uname,
                full_name=str(row.get("full_name") or ""),
                db_is_pilot=bool(row.get("is_pilot", False)),
            )
        ) else 0
        last_login = row.get("last_login") if row.get("last_login") is not None else prev_last_login
        kdf_meta_raw = row.get("kdf_meta")
        if isinstance(kdf_meta_raw, dict):
            kdf_meta_str = json.dumps(kdf_meta_raw)
        elif kdf_meta_raw:
            kdf_meta_str = str(kdf_meta_raw)
        elif any(k in row for k in ("kdf", "kdf_params", "version", "key_id")):
            kdf_meta_str = json.dumps({
                k: row.get(k) for k in ("kdf", "kdf_params", "version", "key_id", "username") if row.get(k) is not None
            })
        else:
            kdf_meta_str = ""
        conn.execute(
            """
            INSERT OR REPLACE INTO print_operators (
                id, username, full_name, password_hash, encrypted_sk, kdf_salt, kdf_nonce, kdf_meta,
                active, security_violations, token_version, must_change_password, is_pilot, last_login, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                str(row.get("id") or existing_op_id or f"OP-{uuid.uuid4().hex[:8].upper()}"),
                uname,
                str(row.get("full_name") or row["username"]),
                str(row.get("password_hash") or ""),
                str(row.get("encrypted_sk") or ""),
                str(row.get("kdf_salt") or ""),
                str(row.get("kdf_nonce") or ""),
                kdf_meta_str,
                1 if bool(row.get("active", True)) else 0,
                viols,
                tok_ver,
                must_change,
                computed_pilot,
                last_login,
                str(row.get("created_at") or datetime.datetime.now(datetime.timezone.utc).isoformat()),
            ),
        )
        conn.commit()
    except Exception:
        pass
    finally:
        conn.close()


def _db_get_operator(username: str) -> Optional[Dict[str, Any]]:
    uname = username.strip().lower()
    sb = _create_supabase_client()
    if sb is not None and not rt._RBAC_SUPABASE_TABLES_MISSING.get("print_operators", False):
        try:
            res = sb.table("print_operators").select("*").eq("username", uname).limit(1).execute()
            _record_supabase_ok()
            rows = res.data or []
            if rows:
                row = dict(rows[0])
                row["active"] = bool(row.get("active", True))
                _cache_operator_locally(row)
                return row
            return None
        except Exception as e:
            _record_supabase_err("print_operators", e)
    else:
        rt._CLOUD_SYNC_STATE["storage_backend"] = "local_sqlite"
        if sb is None:
            rt._CLOUD_SYNC_STATE["sync_error"] = "SUPABASE_URL / SUPABASE_KEY not configured"

    _ensure_rbac_sqlite_tables()
    conn = connect_sqlite(rt.VAULT_DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        cur = conn.execute(
            """
            SELECT id, username, full_name, password_hash, encrypted_sk, kdf_salt, kdf_nonce,
                   COALESCE(kdf_meta, '') AS kdf_meta, active,
                   COALESCE(security_violations, 0) AS security_violations,
                   COALESCE(token_version, 1) AS token_version,
                   COALESCE(must_change_password, 0) AS must_change_password,
                   COALESCE(is_pilot, 0) AS is_pilot,
                   last_login, created_at
            FROM print_operators WHERE username = ?
            """,
            (uname,),
        )
        r = cur.fetchone()
        if not r:
            return None
        out_op = {
            "id": r["id"],
            "username": r["username"],
            "full_name": r["full_name"],
            "password_hash": r["password_hash"],
            "encrypted_sk": r["encrypted_sk"],
            "kdf_salt": r["kdf_salt"],
            "kdf_nonce": r["kdf_nonce"],
            "kdf_meta": r["kdf_meta"],
            "active": bool(r["active"]),
            "security_violations": int(r["security_violations"] or 0),
            "token_version": int(r["token_version"] or 1),
            "must_change_password": bool(r["must_change_password"]),
            "is_pilot": bool(r["is_pilot"]),
            "last_login": r["last_login"],
            "created_at": r["created_at"],
        }
        if r["kdf_meta"]:
            try:
                parsed_meta = json.loads(r["kdf_meta"]) if isinstance(r["kdf_meta"], str) else dict(r["kdf_meta"])
                if isinstance(parsed_meta, dict):
                    out_op.update(parsed_meta)
            except Exception:
                pass
        return out_op
    finally:
        conn.close()


def _db_create_operator(
    username: str,
    full_name: str,
    password_hash: str,
    wrapped_key_bundle: Optional[Dict[str, str]] = None,
    *,
    must_change_password: bool = False,
) -> Dict[str, Any]:
    uname = username.strip().lower()
    if _db_get_operator(uname) is not None:
        raise HTTPException(status_code=409, detail=f"Operator username '{uname}' already exists.")

    bundle = wrapped_key_bundle or {}
    encrypted_sk = str(bundle.get("encrypted_sk") or "")
    kdf_salt = str(bundle.get("kdf_salt") or "")
    kdf_nonce = str(bundle.get("kdf_nonce") or "")
    kdf_meta_obj = {k: bundle.get(k) for k in ("kdf", "kdf_params", "version", "key_id", "username") if bundle.get(k) is not None}
    kdf_meta_str = json.dumps(kdf_meta_obj) if kdf_meta_obj else ""

    op_id = f"OP-{uuid.uuid4().hex[:8].upper()}"
    created_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
    pilot_mode_env = os.environ.get("SECURESTAMP_PILOT_MODE", "").strip().lower() in ("1", "true", "yes")
    op_is_pilot = bool(
        pilot_mode_env
        or detect_pilot_reasons(uname, full_name=(full_name or uname).strip())
    )
    record = {
        "id": op_id,
        "username": uname,
        "full_name": (full_name or uname).strip(),
        "password_hash": password_hash,
        "encrypted_sk": encrypted_sk,
        "kdf_salt": kdf_salt,
        "kdf_nonce": kdf_nonce,
        "kdf_meta": kdf_meta_obj or None,
        "active": True,
        "token_version": 1,
        "must_change_password": bool(must_change_password),
        "is_pilot": op_is_pilot,
        "created_at": created_at,
    }
    _SECRET_FIELDS = {"password_hash", "encrypted_sk", "kdf_salt", "kdf_nonce", "kdf_meta"}

    sb = _create_supabase_client()
    if sb is not None and not rt._RBAC_SUPABASE_TABLES_MISSING.get("print_operators", False):
        try:
            sb.table("print_operators").insert(record).execute()
            _record_supabase_ok()
            _cache_operator_locally(record)
            return {k: v for k, v in record.items() if k not in _SECRET_FIELDS}
        except Exception as e:
            if "23505" in str(e) or "duplicate key" in str(e).lower():
                raise HTTPException(status_code=409, detail=f"Operator username '{uname}' already exists.")
            _record_supabase_err("print_operators", e)
    else:
        rt._CLOUD_SYNC_STATE["storage_backend"] = "local_sqlite"

    _ensure_rbac_sqlite_tables()
    conn = connect_sqlite(rt.VAULT_DB_PATH)
    try:
        conn.execute(
            """
            INSERT INTO print_operators (
                id, username, full_name, password_hash, encrypted_sk, kdf_salt, kdf_nonce, kdf_meta,
                active, token_version, must_change_password, is_pilot, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
            """,
            (
                op_id,
                uname,
                record["full_name"],
                password_hash,
                encrypted_sk,
                kdf_salt,
                kdf_nonce,
                kdf_meta_str,
                1,
                1 if must_change_password else 0,
                1 if op_is_pilot else 0,
                created_at,
            ),
        )
        conn.commit()
    except DB_INTEGRITY_ERRORS:
        raise HTTPException(status_code=409, detail=f"Operator username '{uname}' already exists.")
    finally:
        conn.close()
    return {k: v for k, v in record.items() if k not in _SECRET_FIELDS}


def _db_list_operators() -> List[Dict[str, Any]]:
    local_viols: Dict[str, int] = {}
    _ensure_rbac_sqlite_tables()
    conn_v = connect_sqlite(rt.VAULT_DB_PATH)
    try:
        for u_row in conn_v.execute("SELECT username, COALESCE(security_violations, 0) FROM print_operators").fetchall():
            local_viols[str(u_row[0]).strip().lower()] = int(u_row[1] or 0)
    except Exception:
        pass
    finally:
        conn_v.close()

    sb = _create_supabase_client()
    if sb is not None and not rt._RBAC_SUPABASE_TABLES_MISSING.get("print_operators", False):
        try:
            try:
                res = sb.table("print_operators").select("id,username,full_name,active,security_violations,created_at").order("created_at", desc=True).execute()
            except Exception as col_err:
                if "42703" in str(col_err) or "PGRST204" in str(col_err):
                    res = sb.table("print_operators").select("id,username,full_name,active,created_at").order("created_at", desc=True).execute()
                else:
                    raise
            _record_supabase_ok()
            rows = res.data or []
            return [
                {
                    **dict(r),
                    "active": bool(r.get("active", True)),
                    "security_violations": int(r.get("security_violations") if r.get("security_violations") is not None else local_viols.get(str(r.get("username", "")).strip().lower(), 0)),
                }
                for r in rows
            ]
        except Exception as e:
            _record_supabase_err("print_operators", e)
    else:
        rt._CLOUD_SYNC_STATE["storage_backend"] = "local_sqlite"

    _ensure_rbac_sqlite_tables()
    conn = connect_sqlite(rt.VAULT_DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        cur = conn.execute(
            """
            SELECT id, username, full_name, active,
                   COALESCE(security_violations, 0) AS security_violations,
                   COALESCE(token_version, 1) AS token_version,
                   COALESCE(must_change_password, 0) AS must_change_password,
                   COALESCE(is_pilot, 0) AS is_pilot,
                   last_login, created_at
            FROM print_operators ORDER BY created_at DESC
            """
        )
        return [
            {
                "id": r["id"],
                "username": r["username"],
                "full_name": r["full_name"],
                "active": bool(r["active"]),
                "security_violations": int(r["security_violations"] or 0),
                "token_version": int(r["token_version"] or 1),
                "must_change_password": bool(r["must_change_password"]),
                "is_pilot": bool(r["is_pilot"]),
                "last_login": r["last_login"],
                "created_at": r["created_at"],
            }
            for r in cur.fetchall()
        ]
    finally:
        conn.close()


def _db_increment_operator_violation(username: str, station_id: str = "") -> Tuple[int, bool]:
    """
    Atomically increments an operator's security violation counter and persists it
    in SQLite operator_violation_state + print_operators so restarts never reset strikes (S-M1).
    Strictly disables the Operator ID (active=False) once violations exceed 3 (> 3, i.e., 4th strike).
    """
    uname = username.strip().lower()
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    clean_sid = str(station_id or "").strip()
    with rt._OPERATOR_VIOLATION_LOCK:
        _ensure_rbac_sqlite_tables()
        conn = connect_sqlite(rt.VAULT_DB_PATH, isolation_level=None)
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT COALESCE(security_violations, 0) FROM print_operators WHERE username = ?",
                (uname,),
            ).fetchone()
            st_row = conn.execute(
                "SELECT violation_count FROM operator_violation_state WHERE username = ?",
                (uname,),
            ).fetchone()
            db_count = int(row[0] or 0) if row else 0
            st_count = int(st_row[0] or 0) if st_row else 0
            cur_count = max(db_count, st_count, rt._OPERATOR_VIOLATION_CACHE.get(uname, 0))
            new_count = cur_count + 1
            should_disable = new_count > MAX_OPERATOR_VIOLATIONS_ALLOWED
            rt._OPERATOR_VIOLATION_CACHE[uname] = new_count
            conn.execute(
                """
                INSERT OR REPLACE INTO operator_violation_state (
                    username, violation_count, disabled, last_station_id, updated_at
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (uname, new_count, 1 if should_disable else 0, clean_sid, now_iso),
            )
            if row is not None:
                if should_disable:
                    conn.execute(
                        "UPDATE print_operators SET security_violations = ?, active = 0 WHERE username = ?",
                        (new_count, uname),
                    )
                else:
                    conn.execute(
                        "UPDATE print_operators SET security_violations = ? WHERE username = ?",
                        (new_count, uname),
                    )
            conn.execute("COMMIT")
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            raise
        finally:
            conn.close()

        sb = _create_supabase_client()
        if sb is not None and not rt._RBAC_SUPABASE_TABLES_MISSING.get("print_operators", False):
            try:
                upd_payload: Dict[str, Any] = {"security_violations": new_count}
                if should_disable:
                    upd_payload["active"] = False
                sb.table("print_operators").update(upd_payload).eq("username", uname).execute()
            except Exception as e:
                if ("42703" in str(e) or "PGRST204" in str(e)) and should_disable:
                    try:
                        sb.table("print_operators").update({"active": False}).eq("username", uname).execute()
                    except Exception as e2:
                        _record_supabase_err("print_operators", e2)
                elif "42703" not in str(e) and "PGRST204" not in str(e):
                    _record_supabase_err("print_operators", e)

        if should_disable:
            _db_deactivate_operator(uname)
        return new_count, should_disable


def _db_reactivate_operator(username: str) -> bool:
    uname = username.strip().lower()
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    with rt._OPERATOR_VIOLATION_LOCK:
        rt._OPERATOR_VIOLATION_CACHE[uname] = 0
        try:
            _ensure_rbac_sqlite_tables()
            c_st = connect_sqlite(rt.VAULT_DB_PATH)
            try:
                c_st.execute(
                    "INSERT OR REPLACE INTO operator_violation_state (username, violation_count, disabled, last_station_id, updated_at) VALUES (?, 0, 0, '', ?)",
                    (uname, now_iso),
                )
                c_st.commit()
            finally:
                c_st.close()
        except Exception as st_err:
            logger.warning("Failed resetting persistent operator_violation_state for %s: %s", uname, st_err)
        updated_sb = False
        sb = _create_supabase_client()
        if sb is not None and not rt._RBAC_SUPABASE_TABLES_MISSING.get("print_operators", False):
            try:
                res = sb.table("print_operators").update({"active": True, "security_violations": 0}).eq("username", uname).execute()
                _record_supabase_ok()
                if res.data:
                    updated_sb = True
            except Exception as e:
                if "42703" in str(e) or "PGRST204" in str(e):
                    try:
                        res2 = sb.table("print_operators").update({"active": True}).eq("username", uname).execute()
                        if res2.data:
                            updated_sb = True
                    except Exception as e2:
                        _record_supabase_err("print_operators", e2)
                else:
                    _record_supabase_err("print_operators", e)

        _ensure_rbac_sqlite_tables()
        conn = connect_sqlite(rt.VAULT_DB_PATH)
        try:
            cur = conn.execute(
                "UPDATE print_operators SET active = 1, security_violations = 0 WHERE username = ?",
                (uname,),
            )
            conn.execute("UPDATE institute_users SET is_active = 1 WHERE username = ?", (uname,))
            conn.commit()
            row_updated = updated_sb or (cur.rowcount > 0)
        finally:
            conn.close()
        if sb is not None and not rt._RBAC_SUPABASE_TABLES_MISSING.get("institute_users", False):
            try:
                sb.table("institute_users").update({"is_active": True}).eq("username", uname).execute()
            except Exception:
                pass
        return row_updated


def _db_deactivate_operator(username: str) -> bool:
    uname = username.strip().lower()
    updated_sb = False
    sb = _create_supabase_client()
    if sb is not None and not rt._RBAC_SUPABASE_TABLES_MISSING.get("print_operators", False):
        try:
            res = sb.table("print_operators").update({"active": False}).eq("username", uname).execute()
            _record_supabase_ok()
            if res.data:
                updated_sb = True
        except Exception as e:
            _record_supabase_err("print_operators", e)
    if sb is not None and not rt._RBAC_SUPABASE_TABLES_MISSING.get("institute_users", False):
        try:
            sb.table("institute_users").update({"is_active": False}).eq("username", uname).execute()
        except Exception:
            pass

    _ensure_rbac_sqlite_tables()
    conn = connect_sqlite(rt.VAULT_DB_PATH)
    try:
        cur = conn.execute("UPDATE print_operators SET active = 0 WHERE username = ?", (uname,))
        conn.execute("UPDATE institute_users SET is_active = 0 WHERE username = ?", (uname,))
        conn.commit()
        return updated_sb or (cur.rowcount > 0)
    finally:
        conn.close()


def _db_delete_pilot_account(username: str) -> Dict[str, Any]:
    """Delete a PILOT-* account from institute_users, print_operators, and optional Supabase mirror.

    Strictly rejects deleting non-pilot accounts to prevent accidental production deletion.
    """
    uname = (username or "").strip().lower()
    if not uname:
        return {"deleted": False, "found": False, "username": ""}

    existing = _db_get_institute_user(uname)
    op_row = _db_get_operator(uname)
    if existing is None and op_row is None:
        return {"deleted": False, "found": False, "username": uname}

    reasons = detect_pilot_reasons(
        uname,
        full_name=str((existing or op_row or {}).get("full_name") or ""),
        department_code=str((existing or {}).get("department_code") or ""),
        created_by=str((existing or {}).get("created_by") or ""),
        db_is_pilot=bool((existing or {}).get("is_pilot") or (op_row or {}).get("is_pilot")),
    )
    if not reasons:
        raise PermissionError(f"Refusing to delete non-pilot account '{uname}'.")

    _ensure_rbac_sqlite_tables()
    conn = connect_sqlite(rt.VAULT_DB_PATH)
    deleted_rows = 0
    try:
        cur_u = conn.execute("DELETE FROM institute_users WHERE username = ?", (uname,))
        cur_op = conn.execute("DELETE FROM print_operators WHERE username = ?", (uname,))
        conn.commit()
        deleted_rows = (cur_u.rowcount or 0) + (cur_op.rowcount or 0)
    finally:
        conn.close()

    sb = _create_supabase_client()
    if sb is not None:
        if not rt._RBAC_SUPABASE_TABLES_MISSING.get("institute_users", False):
            try:
                sb.table("institute_users").delete().eq("username", uname).execute()
            except Exception as exc:
                _record_supabase_err("institute_users", exc)
        if not rt._RBAC_SUPABASE_TABLES_MISSING.get("print_operators", False):
            try:
                sb.table("print_operators").delete().eq("username", uname).execute()
            except Exception as exc:
                _record_supabase_err("print_operators", exc)

    return {
        "deleted": True,
        "found": True,
        "username": uname,
        "role": _canonical_role((existing or {}).get("role") or ("PRINT_OPERATOR" if op_row else "")),
        "pilot_reasons": reasons,
        "local_rows_removed": deleted_rows,
    }


def _cache_institute_user_locally(row: Dict[str, Any]) -> None:
    _ensure_rbac_sqlite_tables()
    conn = connect_sqlite(rt.VAULT_DB_PATH)
    uname = str(row["username"]).strip().lower()
    try:
        prev = conn.execute(
            "SELECT last_login, COALESCE(must_change_password, 0), COALESCE(is_pilot, 0) FROM institute_users WHERE username = ?",
            (uname,),
        ).fetchone()
        prev_last_login = prev[0] if prev else None
        prev_must_change = int(prev[1] or 0) if prev else 0
        prev_is_pilot = int(prev[2] or 0) if prev else 0
        pilot_mode_env = os.environ.get("SECURESTAMP_PILOT_MODE", "").strip().lower() in ("1", "true", "yes")
        computed_pilot = 1 if (
            prev_is_pilot
            or pilot_mode_env
            or detect_pilot_reasons(
                uname,
                full_name=str(row.get("full_name") or ""),
                department_code=str(row.get("department_code") or ""),
                created_by=str(row.get("created_by") or ""),
                db_is_pilot=bool(row.get("is_pilot", False)),
            )
        ) else 0
        must_change = int(bool(row["must_change_password"])) if "must_change_password" in row else prev_must_change
        last_login = row.get("last_login") if row.get("last_login") is not None else prev_last_login
        conn.execute(
            """
            INSERT OR REPLACE INTO institute_users (
                user_id, username, full_name, role, department_code, password_hash,
                is_active, access_valid_from, access_valid_until, token_version, created_by, created_at,
                last_login, must_change_password, is_pilot
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                str(row.get("user_id") or f"USR-{uuid.uuid4().hex[:8].upper()}"),
                uname,
                str(row.get("full_name") or row["username"]),
                _canonical_role(row.get("role")),
                str(row.get("department_code") or ""),
                str(row.get("password_hash") or ""),
                1 if bool(row.get("is_active", True)) else 0,
                row.get("access_valid_from"),
                row.get("access_valid_until"),
                int(row.get("token_version") or 1),
                str(row.get("created_by") or "SYSTEM"),
                str(row.get("created_at") or datetime.datetime.now(datetime.timezone.utc).isoformat()),
                last_login,
                must_change,
                computed_pilot,
            ),
        )
        conn.commit()
    except Exception:
        pass
    finally:
        conn.close()


def _db_get_institute_user(username: str) -> Optional[Dict[str, Any]]:
    uname = (username or "").strip().lower()
    if not uname:
        return None
    sb = _create_supabase_client()
    if sb is not None and not rt._RBAC_SUPABASE_TABLES_MISSING.get("institute_users", False):
        try:
            res = sb.table("institute_users").select("*").eq("username", uname).limit(1).execute()
            rows = res.data or []
            if rows:
                row = dict(rows[0])
                row["is_active"] = bool(row.get("is_active", True))
                row["token_version"] = int(row.get("token_version") or 1)
                _cache_institute_user_locally(row)
                return row
        except Exception as e:
            if _is_missing_table_error(e):
                rt._RBAC_SUPABASE_TABLES_MISSING["institute_users"] = True
            else:
                logger.warning("Supabase sync institute_users warning: %s", e)

    _ensure_rbac_sqlite_tables()
    conn = connect_sqlite(rt.VAULT_DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        r = conn.execute("SELECT * FROM institute_users WHERE username = ?", (uname,)).fetchone()
        if not r:
            return None
        d = dict(r)
        d["is_active"] = bool(d.get("is_active", 1))
        d["token_version"] = int(d.get("token_version") or 1)
        return d
    finally:
        conn.close()


def _db_list_institute_users() -> List[Dict[str, Any]]:
    _ensure_rbac_sqlite_tables()
    by_uname: Dict[str, Dict[str, Any]] = {}

    def _absorb(row: Dict[str, Any]) -> None:
        u = str(row.get("username") or "").strip().lower()
        if not u:
            return
        full_name = str(row.get("full_name") or u)
        dept_code = str(row.get("department_code") or "")
        created_by = str(row.get("created_by") or "SYSTEM")
        reasons = detect_pilot_reasons(
            u,
            full_name=full_name,
            department_code=dept_code,
            created_by=created_by,
            db_is_pilot=bool(row.get("is_pilot", False)),
        )
        by_uname[u] = {
            "user_id": row.get("user_id") or row.get("id") or "",
            "username": u,
            "full_name": full_name,
            "role": _canonical_role(row.get("role")),
            "department_code": dept_code,
            "is_active": bool(row.get("is_active", True)),
            "access_valid_from": row.get("access_valid_from"),
            "access_valid_until": row.get("access_valid_until"),
            "token_version": int(row.get("token_version") or 1),
            "created_by": created_by,
            "created_at": str(row.get("created_at") or ""),
            "last_login": row.get("last_login"),
            "must_change_password": bool(row.get("must_change_password", False)),
            "is_pilot": bool(reasons),
            "pilot_reasons": reasons,
            "security_violations": int(row.get("security_violations") or 0),
        }

    # Load from SQLite first, then overlay Supabase if available
    conn = connect_sqlite(rt.VAULT_DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        for r in conn.execute("SELECT * FROM institute_users ORDER BY created_at DESC").fetchall():
            d = dict(r)
            d["is_active"] = bool(d.get("is_active", 1))
            _absorb(d)
    finally:
        conn.close()

    sb = _create_supabase_client()
    if sb is not None and not rt._RBAC_SUPABASE_TABLES_MISSING.get("institute_users", False):
        try:
            res = sb.table("institute_users").select(
                "user_id,username,full_name,role,department_code,is_active,access_valid_from,access_valid_until,token_version,created_by,created_at,last_login,must_change_password,is_pilot"
            ).order("created_at", desc=True).execute()
            for r in (res.data or []):
                _absorb(dict(r))
        except Exception as e:
            if _is_missing_table_error(e):
                rt._RBAC_SUPABASE_TABLES_MISSING["institute_users"] = True

    # Merge print_operators so locked-out/strike telemetry & legacy operators appear cleanly
    for op in _db_list_operators():
        u = str(op.get("username") or "").strip().lower()
        if not u:
            continue
        if u in by_uname:
            by_uname[u]["security_violations"] = int(op.get("security_violations") or 0)
            by_uname[u]["is_active"] = bool(op.get("active", True)) and bool(by_uname[u].get("is_active", True))
            if not by_uname[u].get("last_login") and op.get("last_login"):
                by_uname[u]["last_login"] = op.get("last_login")
            if bool(op.get("must_change_password", False)):
                by_uname[u]["must_change_password"] = True
            if bool(op.get("is_pilot", False)) and "db_is_pilot" not in by_uname[u]["pilot_reasons"]:
                by_uname[u]["pilot_reasons"] = list(by_uname[u]["pilot_reasons"]) + ["db_is_pilot"]
                by_uname[u]["is_pilot"] = True
        else:
            _absorb({
                "user_id": op.get("id"),
                "username": u,
                "full_name": op.get("full_name"),
                "role": "PRINT_OPERATOR",
                "department_code": "PRINT_ROOM",
                "is_active": bool(op.get("active", True)),
                "token_version": int(op.get("token_version") or 1),
                "created_by": "COE",
                "created_at": op.get("created_at"),
                "last_login": op.get("last_login"),
                "must_change_password": bool(op.get("must_change_password", False)),
                "is_pilot": bool(op.get("is_pilot", False)),
                "security_violations": int(op.get("security_violations") or 0),
            })

    # Attach non-secret station_status enum for PRINT_OPERATOR accounts (never keys/fingerprints)
    _priority = {"ACTIVE": 4, "PENDING_APPROVAL": 3, "EXPIRED": 2, "REJECTED": 1, "REVOKED": 1}
    op_station_status: Dict[str, str] = {}
    try:
        conn_st = connect_sqlite(rt.VAULT_DB_PATH)
        conn_st.row_factory = sqlite3.Row
        try:
            for sr in conn_st.execute("SELECT operator_username, status FROM print_stations").fetchall():
                op_u = str(sr["operator_username"] or "").strip().lower()
                st_s = str(sr["status"] or "").strip().upper()
                if not op_u or not st_s:
                    continue
                if _priority.get(st_s, 0) >= _priority.get(op_station_status.get(op_u, ""), 0):
                    op_station_status[op_u] = st_s
        finally:
            conn_st.close()
    except Exception:
        pass
    if sb is not None:
        try:
            sr_res = sb.table("print_stations").select("operator_username,status").execute()
            for sr in (sr_res.data or []):
                op_u = str(sr.get("operator_username") or "").strip().lower()
                st_s = str(sr.get("status") or "").strip().upper()
                if not op_u or not st_s:
                    continue
                if _priority.get(st_s, 0) >= _priority.get(op_station_status.get(op_u, ""), 0):
                    op_station_status[op_u] = st_s
        except Exception:
            pass

    for u_key, u_rec in by_uname.items():
        if u_rec.get("role") == "PRINT_OPERATOR":
            u_rec["station_status"] = op_station_status.get(u_key, "NONE")

    return list(by_uname.values())


def _db_record_user_login(username: str) -> str:
    """Persist UTC ISO timestamp of verified user/operator login across authoritative DB and Supabase mirror."""
    _ensure_rbac_sqlite_tables()
    uname = (username or "").strip().lower()
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    if not uname:
        return now_iso
    conn = connect_sqlite(rt.VAULT_DB_PATH)
    try:
        conn.execute("UPDATE institute_users SET last_login = ? WHERE username = ?", (now_iso, uname))
        conn.execute("UPDATE print_operators SET last_login = ? WHERE username = ?", (now_iso, uname))
        conn.commit()
    finally:
        conn.close()
    sb = rt.create_supabase_client()
    if sb is not None:
        if not rt._RBAC_SUPABASE_TABLES_MISSING.get("institute_users", False):
            try:
                sb.table("institute_users").update({"last_login": now_iso}).eq("username", uname).execute()
            except Exception as exc:
                logger.warning("Supabase last_login sync warning (institute_users): %s", exc)
        if not rt._RBAC_SUPABASE_TABLES_MISSING.get("print_operators", False):
            try:
                sb.table("print_operators").update({"last_login": now_iso}).eq("username", uname).execute()
            except Exception as exc:
                logger.warning("Supabase last_login sync warning (print_operators): %s", exc)
    return now_iso


def _db_change_user_password(
    username: str,
    new_password_hash: str,
    *,
    must_change_password: bool = False,
) -> int:
    """Rotate password hash, set must_change_password flag, bump token_version, and sync Supabase mirror."""
    _ensure_rbac_sqlite_tables()
    uname = (username or "").strip().lower()
    mcp_int = 1 if must_change_password else 0
    conn = connect_sqlite(rt.VAULT_DB_PATH)
    try:
        conn.execute(
            "UPDATE institute_users SET password_hash = ?, must_change_password = ?, token_version = COALESCE(token_version, 1) + 1 WHERE username = ?",
            (new_password_hash, mcp_int, uname),
        )
        conn.execute(
            "UPDATE print_operators SET password_hash = ?, must_change_password = ?, token_version = COALESCE(token_version, 1) + 1 WHERE username = ?",
            (new_password_hash, mcp_int, uname),
        )
        iu_row = conn.execute("SELECT token_version FROM institute_users WHERE username = ?", (uname,)).fetchone()
        op_row = conn.execute("SELECT token_version FROM print_operators WHERE username = ?", (uname,)).fetchone()
        conn.commit()
        ver_iu = int(iu_row[0] or 1) if iu_row else 0
        ver_op = int(op_row[0] or 1) if op_row else 0
        new_ver = max(ver_iu, ver_op, 1)
    finally:
        conn.close()

    sb = rt.create_supabase_client()
    if sb is not None:
        sync_payload = {
            "password_hash": new_password_hash,
            "must_change_password": bool(must_change_password),
            "token_version": new_ver,
        }
        if not rt._RBAC_SUPABASE_TABLES_MISSING.get("institute_users", False):
            try:
                sb.table("institute_users").update(sync_payload).eq("username", uname).execute()
            except Exception as exc:
                logger.warning("Supabase password sync warning (institute_users): %s", exc)
        if not rt._RBAC_SUPABASE_TABLES_MISSING.get("print_operators", False):
            try:
                sb.table("print_operators").update(sync_payload).eq("username", uname).execute()
            except Exception as exc:
                logger.warning("Supabase password sync warning (print_operators): %s", exc)
    return new_ver


def _db_rehash_user_password(
    username: str,
    raw_password: str,
    *,
    update_operator: bool = False,
    update_institute_user: bool = False,
) -> Optional[str]:
    """Transparently upgrade legacy PBKDF2 password hashes to Argon2id on successful login."""
    uname = (username or "").strip().lower()
    if not uname or not raw_password:
        return None
    new_hash = hash_operator_password(raw_password)
    conn = connect_sqlite(rt.VAULT_DB_PATH)
    try:
        if update_operator:
            conn.execute("UPDATE print_operators SET password_hash = ? WHERE username = ?", (new_hash, uname))
        if update_institute_user:
            conn.execute("UPDATE institute_users SET password_hash = ? WHERE username = ?", (new_hash, uname))
        conn.commit()
    finally:
        conn.close()

    sb = _create_supabase_client()
    if sb is not None:
        if update_operator and not rt._RBAC_SUPABASE_TABLES_MISSING.get("print_operators", False):
            try:
                sb.table("print_operators").update({"password_hash": new_hash}).eq("username", uname).execute()
            except Exception as e:
                logger.warning("Rehash sync warning (print_operators): %s", e)
        if update_institute_user and not rt._RBAC_SUPABASE_TABLES_MISSING.get("institute_users", False):
            try:
                sb.table("institute_users").update({"password_hash": new_hash}).eq("username", uname).execute()
            except Exception as e:
                logger.warning("Rehash sync warning (institute_users): %s", e)
    return new_hash


def _db_upsert_institute_user(record: Dict[str, Any]) -> Dict[str, Any]:
    _ensure_rbac_sqlite_tables()
    uname = str(record["username"]).strip().lower()
    pilot_mode_env = os.environ.get("SECURESTAMP_PILOT_MODE", "").strip().lower() in ("1", "true", "yes")
    is_pilot_val = bool(
        pilot_mode_env
        or detect_pilot_reasons(
            uname,
            full_name=str(record.get("full_name") or uname),
            department_code=str(record.get("department_code") or ""),
            created_by=str(record.get("created_by") or "INSTITUTE_ADMIN"),
            db_is_pilot=bool(record.get("is_pilot", False)),
        )
    )
    row = {
        "user_id": str(record.get("user_id") or f"USR-{uuid.uuid4().hex[:8].upper()}"),
        "username": uname,
        "full_name": str(record.get("full_name") or uname).strip(),
        "role": _canonical_role(record["role"]),
        "department_code": str(record.get("department_code") or "").strip(),
        "password_hash": str(record.get("password_hash") or ""),
        "is_active": bool(record.get("is_active", True)),
        "access_valid_from": record.get("access_valid_from") or None,
        "access_valid_until": record.get("access_valid_until") or None,
        "token_version": int(record.get("token_version") or 1),
        "must_change_password": bool(record.get("must_change_password", False)),
        "is_pilot": is_pilot_val,
        "created_by": str(record.get("created_by") or "INSTITUTE_ADMIN"),
        "created_at": str(record.get("created_at") or datetime.datetime.now(datetime.timezone.utc).isoformat()),
    }
    cache_row = dict(row)
    if "must_change_password" not in record:
        cache_row.pop("must_change_password", None)
    _cache_institute_user_locally(cache_row)

    sb = _create_supabase_client()
    if sb is not None and not rt._RBAC_SUPABASE_TABLES_MISSING.get("institute_users", False):
        try:
            sb.table("institute_users").upsert(row, on_conflict="username").execute()
        except Exception as e:
            if _is_missing_table_error(e):
                rt._RBAC_SUPABASE_TABLES_MISSING["institute_users"] = True
            else:
                logger.warning("Supabase sync institute_users upsert warning: %s", e)

    out = dict(row)
    out.pop("password_hash", None)
    return out


def _assert_no_conflicting_role(username: str, target_role: str) -> None:
    """Separation of Duties: reject HTTP 409 if an active account exists under a different role."""
    uname = (username or "").strip().lower()
    norm_target = _canonical_role(target_role)
    existing_usr = _db_get_institute_user(uname)
    if existing_usr and bool(existing_usr.get("is_active", True)):
        existing_role = _canonical_role(existing_usr.get("role"))
        if existing_role and existing_role != norm_target:
            raise HTTPException(
                status_code=409,
                detail=f"Separation of Duties violation: username '{uname}' already holds an active '{existing_role}' role.",
            )
    existing_op = _db_get_operator(uname)
    if existing_op and bool(existing_op.get("active", True)) and norm_target != "PRINT_OPERATOR":
        raise HTTPException(
            status_code=409,
            detail=f"Separation of Duties violation: username '{uname}' already holds an active 'PRINT_OPERATOR' role.",
        )


def _station_pending_ttl_hours() -> float:
    raw = str(os.environ.get("STATION_PENDING_TTL_HOURS", "24") or "24").strip()
    try:
        val = float(raw)
        if val <= 0:
            return 24.0
        return val
    except ValueError:
        return 24.0


def _compute_station_expiry_iso(enrolled_at_iso: str) -> str:
    try:
        base_dt = datetime.datetime.fromisoformat(str(enrolled_at_iso).replace("Z", "+00:00"))
        if base_dt.tzinfo is None:
            base_dt = base_dt.replace(tzinfo=datetime.timezone.utc)
    except Exception:
        base_dt = datetime.datetime.now(datetime.timezone.utc)
    return (base_dt + datetime.timedelta(hours=_station_pending_ttl_hours())).isoformat()


def _is_station_pending_expired(st_row: Dict[str, Any]) -> bool:
    status_val = str(st_row.get("status") or "").upper()
    if status_val == "EXPIRED":
        return True
    if status_val != "PENDING_APPROVAL":
        return False
    enrolled_at = str(st_row.get("enrolled_at") or "").strip()
    exp_iso = _compute_station_expiry_iso(enrolled_at) if enrolled_at else str(st_row.get("expires_at") or "").strip()
    if not exp_iso:
        return False
    try:
        exp_dt = datetime.datetime.fromisoformat(exp_iso.replace("Z", "+00:00"))
        if exp_dt.tzinfo is None:
            exp_dt = exp_dt.replace(tzinfo=datetime.timezone.utc)
        return datetime.datetime.now(datetime.timezone.utc) >= exp_dt
    except Exception:
        return False


def _enrich_station_record(rec: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(rec)
    status_val = str(out.get("status") or "").upper()
    if status_val == "PENDING_APPROVAL" and out.get("enrolled_at"):
        out["expires_at"] = _compute_station_expiry_iso(str(out["enrolled_at"]))
    expired = _is_station_pending_expired(out)
    out["is_expired"] = expired
    return out


def _db_enroll_station_pubkey(
    station_id: str,
    operator_username: str,
    mlkem_public_key_b64: str,
    enrolled_by: str,
    *,
    station_auth_pubkey_b64: str = "",
    status: str = "PENDING_APPROVAL",
) -> Dict[str, Any]:
    """D1(B): Register ONLY a print station's public ML-KEM-768 + Ed25519 identity key (never secret key)."""
    from encryption_engine import crypto_core as _cc

    _ensure_rbac_sqlite_tables()
    sid = (station_id or "").strip().lower()
    uname = (operator_username or sid).strip().lower()
    if not sid or " " in sid:
        raise HTTPException(status_code=400, detail="station_id must be non-empty without spaces.")
    try:
        pk_bytes = _cc._b64decode_strict(mlkem_public_key_b64, _cc.MLKEM768_PK_LEN, "mlkem_public_key_b64")
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))

    clean_auth_pub = (station_auth_pubkey_b64 or "").strip()
    if clean_auth_pub:
        try:
            _cc._b64decode_strict(clean_auth_pub, 32, "station_auth_pubkey_b64")
        except ValueError as ve:
            raise HTTPException(status_code=400, detail=str(ve))

    key_id = _cc.compute_station_key_id(pk_bytes)
    fp_sha256 = hashlib.sha256(pk_bytes).hexdigest()
    eff_status = str(status or "PENDING_APPROVAL").strip().upper()
    if eff_status not in ("PENDING_APPROVAL", "ACTIVE"):
        raise HTTPException(status_code=400, detail="Invalid initial station status.")
    now_dt = datetime.datetime.now(datetime.timezone.utc)
    now_iso = now_dt.isoformat()
    exp_iso = _compute_station_expiry_iso(now_iso) if eff_status == "PENDING_APPROVAL" else None
    rec = {
        "station_id": sid,
        "operator_username": uname,
        "key_id": key_id,
        "mlkem_public_key_b64": base64.b64encode(pk_bytes).decode("ascii"),
        "station_auth_pubkey_b64": clean_auth_pub,
        "fingerprint_sha256": fp_sha256,
        "algo": _cc.ALGO_IDENTIFIER,
        "status": eff_status,
        "enrolled_by": str(enrolled_by or "COE"),
        "approved_by": str(enrolled_by or "COE") if eff_status == "ACTIVE" else "",
        "enrolled_at": now_iso,
        "expires_at": exp_iso,
        "approved_at": now_iso if eff_status == "ACTIVE" else None,
        "rejected_by": "",
        "rejected_at": None,
        "reject_reason": "",
        "revoked_by": "",
        "revoke_reason": "",
        "revoked_at": None,
    }
    from backend.app.core.database import DB_INTEGRITY_ERRORS
    conn = connect_sqlite(rt.VAULT_DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        # Block re-enrolling or overwriting any already-ACTIVE station ID or public key
        if eff_status == "PENDING_APPROVAL":
            existing_id_row = conn.execute(
                "SELECT station_id, status, key_id FROM print_stations WHERE station_id = ?",
                (sid,),
            ).fetchone()
            if existing_id_row and str(existing_id_row["status"] or "").upper() == "ACTIVE":
                raise HTTPException(
                    status_code=409,
                    detail=(
                        f"Station '{sid}' is already ACTIVE and approved. "
                        "Duplicate enrollment is blocked — revoke the station first if you need to replace its keys."
                    ),
                )
            existing_pk_row = conn.execute(
                "SELECT station_id, status FROM print_stations WHERE (fingerprint_sha256 = ? OR mlkem_public_key_b64 = ?) AND UPPER(status) = 'ACTIVE'",
                (fp_sha256, rec["mlkem_public_key_b64"]),
            ).fetchone()
            if existing_pk_row:
                other_sid = str(existing_pk_row["station_id"] or "")
                raise HTTPException(
                    status_code=409,
                    detail=(
                        f"This public key bundle is already enrolled and ACTIVE as station '{other_sid}'. "
                        "Duplicate enrollment is blocked."
                    ),
                )

        conn.execute(
            """
            INSERT INTO print_stations (
                station_id, operator_username, key_id, mlkem_public_key_b64,
                station_auth_pubkey_b64, fingerprint_sha256, algo, status,
                enrolled_by, approved_by, enrolled_at, expires_at, approved_at,
                rejected_by, rejected_at, reject_reason, revoked_by, revoke_reason, revoked_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', NULL, '', '', '', NULL)
            ON CONFLICT(station_id) DO UPDATE SET
                operator_username = excluded.operator_username,
                key_id = excluded.key_id,
                mlkem_public_key_b64 = excluded.mlkem_public_key_b64,
                station_auth_pubkey_b64 = excluded.station_auth_pubkey_b64,
                fingerprint_sha256 = excluded.fingerprint_sha256,
                algo = excluded.algo,
                status = excluded.status,
                enrolled_by = excluded.enrolled_by,
                approved_by = excluded.approved_by,
                enrolled_at = excluded.enrolled_at,
                expires_at = excluded.expires_at,
                approved_at = excluded.approved_at,
                rejected_by = '',
                rejected_at = NULL,
                reject_reason = '',
                revoked_by = '',
                revoke_reason = '',
                revoked_at = NULL
            """,
            (
                rec["station_id"], rec["operator_username"], rec["key_id"], rec["mlkem_public_key_b64"],
                rec["station_auth_pubkey_b64"], rec["fingerprint_sha256"], rec["algo"], rec["status"],
                rec["enrolled_by"], rec["approved_by"], rec["enrolled_at"], rec["expires_at"], rec["approved_at"],
            ),
        )
        conn.commit()
    except DB_INTEGRITY_ERRORS:
        raise HTTPException(
            status_code=409,
            detail="This ML-KEM public key is already registered to another station ID.",
        )
    finally:
        conn.close()

    sb = _create_supabase_client()
    if sb is not None:
        try:
            sb_rec = {k: v for k, v in rec.items() if k in ("station_id", "operator_username", "key_id", "mlkem_public_key_b64", "algo", "status", "enrolled_by", "enrolled_at", "revoked_at")}
            sb.table("print_stations").upsert(sb_rec, on_conflict="station_id").execute()
        except Exception as e:
            logger.debug("print_stations Supabase sync note: %s", e)
    return _enrich_station_record(rec)


def _db_approve_station(station_id: str, approver_username: str, expected_fingerprint_sha256: str) -> Dict[str, Any]:
    _ensure_rbac_sqlite_tables()
    sid = (station_id or "").strip().lower()
    approver = (approver_username or "").strip().lower()
    exp_fp = (expected_fingerprint_sha256 or "").strip().lower()
    if not sid or not exp_fp:
        raise HTTPException(status_code=400, detail="station_id and fingerprint_sha256 confirmation are required.")
    st_row = _db_get_station_by_id(sid)
    if st_row is None:
        raise HTTPException(status_code=404, detail=f"Station '{sid}' not found.")
    st_status = str(st_row.get("status") or "").upper()
    if st_status == "EXPIRED" or _is_station_pending_expired(st_row):
        conn = connect_sqlite(rt.VAULT_DB_PATH)
        try:
            conn.execute("UPDATE print_stations SET status = 'EXPIRED' WHERE station_id = ?", (sid,))
            conn.commit()
        finally:
            conn.close()
        try:
            import audit_log as _al
            _al.append_audit_event(
                "STATION_ENROLLMENT_EXPIRED",
                {"station_id": sid, "enrolled_by": st_row.get("enrolled_by", ""), "actor": approver},
            )
        except Exception:
            pass
        raise HTTPException(
            status_code=410,
            detail=f"Station enrollment proposal '{sid}' has expired; ask the station operator to re-generate/re-propose.",
        )
    if st_status in ("REJECTED", "REVOKED"):
        raise HTTPException(status_code=409, detail=f"Station '{sid}' is {st_status} and cannot be approved without a new enrollment proposal.")
    proposer = str(st_row.get("enrolled_by") or "").strip().lower()
    if approver == proposer:
        raise HTTPException(
            status_code=403,
            detail="Two-person approval required: proposer cannot self-approve station enrollment.",
        )
    actual_fp = str(st_row.get("fingerprint_sha256") or "").strip().lower()
    if not actual_fp or not hmac.compare_digest(actual_fp, exp_fp):
        raise HTTPException(status_code=400, detail="Out-of-band SHA-256 key fingerprint confirmation mismatch.")
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    conn = connect_sqlite(rt.VAULT_DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute(
            "UPDATE print_stations SET status = 'ACTIVE', approved_by = ?, approved_at = ?, revoked_at = NULL WHERE station_id = ?",
            (approver, now_iso, sid),
        )
        conn.commit()
        row = conn.execute("SELECT * FROM print_stations WHERE station_id = ?", (sid,)).fetchone()
        out = dict(row) if row else {**st_row, "status": "ACTIVE", "approved_by": approver, "approved_at": now_iso}
    finally:
        conn.close()
    sb = _create_supabase_client()
    if sb is not None:
        try:
            sb.table("print_stations").update({"status": "ACTIVE"}).eq("station_id", sid).execute()
        except Exception as e:
            logger.debug("print_stations approve Supabase note: %s", e)
    return _enrich_station_record(out)


def _db_reject_station(station_id: str, actor: str, reason: str) -> Dict[str, Any]:
    _ensure_rbac_sqlite_tables()
    sid = (station_id or "").strip().lower()
    clean_actor = (actor or "").strip().lower()
    clean_reason = (reason or "").strip()
    if len(clean_reason) < 5:
        raise HTTPException(status_code=400, detail="Rejection reason must be at least 5 characters.")
    st_row = _db_get_station_by_id(sid)
    if st_row is None:
        raise HTTPException(status_code=404, detail=f"Station '{sid}' not found.")
    if str(st_row.get("status") or "").upper() != "PENDING_APPROVAL":
        raise HTTPException(status_code=409, detail=f"Only PENDING_APPROVAL stations can be rejected (current: {st_row.get('status')}).")
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    conn = connect_sqlite(rt.VAULT_DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute(
            "UPDATE print_stations SET status = 'REJECTED', rejected_by = ?, rejected_at = ?, reject_reason = ? WHERE station_id = ?",
            (clean_actor, now_iso, clean_reason, sid),
        )
        conn.commit()
        row = conn.execute("SELECT * FROM print_stations WHERE station_id = ?", (sid,)).fetchone()
        out = dict(row) if row else {**st_row, "status": "REJECTED", "rejected_by": clean_actor, "rejected_at": now_iso, "reject_reason": clean_reason}
    finally:
        conn.close()
    sb = _create_supabase_client()
    if sb is not None:
        try:
            sb.table("print_stations").update({"status": "REJECTED"}).eq("station_id", sid).execute()
        except Exception as e:
            logger.debug("print_stations reject Supabase note: %s", e)
    return _enrich_station_record(out)


def _issue_station_challenge(station_id: str, operator_username: str, ttl_seconds: int = 120) -> Dict[str, Any]:
    _ensure_rbac_sqlite_tables()
    sid = (station_id or "").strip().lower()
    op_u = (operator_username or "").strip().lower()
    st_row = _db_get_station_by_id(sid)
    if not st_row or str(st_row.get("status") or "").upper() != "ACTIVE":
        raise HTTPException(status_code=403, detail="Station is not ACTIVE/enrolled.")
    if st_row.get("operator_username") and st_row["operator_username"].strip().lower() != op_u:
        raise HTTPException(status_code=403, detail="Station is assigned to a different Print Operator.")
    nonce = secrets.token_hex(24)
    exp_ts = time.time() + ttl_seconds
    conn = connect_sqlite(rt.VAULT_DB_PATH)
    try:
        conn.execute(
            "INSERT INTO station_challenges (nonce, station_id, operator_username, expires_at, consumed) VALUES (?, ?, ?, ?, 0)",
            (nonce, sid, op_u, exp_ts),
        )
        conn.commit()
    finally:
        conn.close()
    return {"station_id": sid, "nonce": nonce, "expires_at": exp_ts}


def _verify_station_assertion(assertion_raw: str, operator_username: str) -> str:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from encryption_engine import crypto_core as _cc

    try:
        payload = json.loads(assertion_raw)
    except Exception:
        raise HTTPException(status_code=403, detail="Malformed X-Station-Assertion JSON.")
    sid = str(payload.get("station_id") or "").strip().lower()
    nonce = str(payload.get("nonce") or "").strip()
    sig_hex = str(payload.get("sig_hex") or "").strip()
    op_u = (operator_username or "").strip().lower()
    if not sid or not nonce or not sig_hex:
        raise HTTPException(status_code=403, detail="Incomplete X-Station-Assertion fields.")
    st_row = _db_get_station_by_id(sid)
    if not st_row or str(st_row.get("status") or "").upper() != "ACTIVE":
        raise HTTPException(status_code=403, detail="Print station is revoked or not ACTIVE.")
    if st_row.get("operator_username") and st_row["operator_username"].strip().lower() != op_u:
        raise HTTPException(status_code=403, detail="Forbidden: Station does not match authenticated operator.")
    auth_pub_b64 = str(st_row.get("station_auth_pubkey_b64") or "").strip()
    if not auth_pub_b64:
        raise HTTPException(status_code=403, detail="Station has no Ed25519 device identity public key enrolled.")

    conn = connect_sqlite(rt.VAULT_DB_PATH, isolation_level=None)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("BEGIN IMMEDIATE")
        ch = conn.execute(
            "SELECT * FROM station_challenges WHERE nonce = ? AND station_id = ? AND operator_username = ?",
            (nonce, sid, op_u),
        ).fetchone()
        if ch is None or int(ch["consumed"] or 0) != 0 or float(ch["expires_at"]) < time.time():
            conn.execute("ROLLBACK")
            raise HTTPException(status_code=403, detail="Station challenge missing, expired, or already replayed.")
        conn.execute("UPDATE station_challenges SET consumed = 1 WHERE nonce = ?", (nonce,))
        conn.execute("COMMIT")
    except HTTPException:
        raise
    except Exception:
        try:
            conn.execute("ROLLBACK")
        except Exception:
            pass
        raise
    finally:
        conn.close()

    try:
        pub_raw = _cc._b64decode_strict(auth_pub_b64, 32, "station_auth_pubkey_b64")
        pub = Ed25519PublicKey.from_public_bytes(pub_raw)
        pub.verify(bytes.fromhex(sig_hex), f"{sid}|{nonce}|{op_u}".encode("utf-8"))
    except (InvalidSignature, ValueError):
        raise HTTPException(status_code=403, detail="Invalid Ed25519 signature in X-Station-Assertion.")
    return sid


def _db_list_stations(active_only: bool = True) -> List[Dict[str, Any]]:
    _ensure_rbac_sqlite_tables()
    by_id: Dict[str, Dict[str, Any]] = {}
    sb = _create_supabase_client()
    if sb is not None:
        try:
            q = sb.table("print_stations").select("*")
            if active_only:
                q = q.eq("status", "ACTIVE")
            for row in (q.execute().data or []):
                sid = str(row.get("station_id") or "").strip().lower()
                if sid:
                    by_id[sid] = dict(row)
        except Exception as e:
            logger.debug("print_stations Supabase query note: %s", e)

    conn = connect_sqlite(rt.VAULT_DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        sql = "SELECT * FROM print_stations" + (" WHERE status = 'ACTIVE'" if active_only else "")
        for r in conn.execute(sql).fetchall():
            d = dict(r)
            sid = str(d.get("station_id") or "").strip().lower()
            if sid and sid not in by_id:
                by_id[sid] = d
    finally:
        conn.close()
    return [_enrich_station_record(s) for s in sorted(by_id.values(), key=lambda x: str(x.get("station_id") or ""))]


def _db_get_station_by_id(station_id: str) -> Optional[Dict[str, Any]]:
    sid = str(station_id or "").strip().lower()
    if not sid:
        return None
    for s in _db_list_stations(active_only=False):
        if str(s.get("station_id") or "").strip().lower() == sid:
            return s
    return None


def _db_revoke_station(station_id: str, actor: str, reason: str = "") -> Optional[Dict[str, Any]]:
    _ensure_rbac_sqlite_tables()
    sid = (station_id or "").strip().lower()
    clean_actor = (actor or "").strip().lower()
    clean_reason = (reason or "").strip()
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    conn = connect_sqlite(rt.VAULT_DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        cur = conn.execute(
            "UPDATE print_stations SET status = 'REVOKED', revoked_at = ?, revoked_by = ?, revoke_reason = ? WHERE station_id = ?",
            (now_iso, clean_actor, clean_reason, sid),
        )
        conn.commit()
        if cur.rowcount == 0:
            return None
        row = conn.execute("SELECT * FROM print_stations WHERE station_id = ?", (sid,)).fetchone()
        out = dict(row) if row else {"station_id": sid, "status": "REVOKED", "revoked_at": now_iso, "revoked_by": clean_actor, "revoke_reason": clean_reason}
    finally:
        conn.close()

    sb = _create_supabase_client()
    if sb is not None:
        try:
            sb.table("print_stations").update({"status": "REVOKED", "revoked_at": now_iso}).eq("station_id", sid).execute()
        except Exception as e:
            logger.debug("print_stations revoke Supabase note: %s", e)
    return _enrich_station_record(out)


# Register default hooks in shared runtime
rt._default_create_supabase_client = _create_supabase_client
rt._default_db_get_operator = _db_get_operator
rt._default_get_cloud_sync_status = _get_cloud_sync_status
