"""Authentication, Argon2id hashing, JWT lifecycle, CSRF/Origin checks, and RBAC dependencies."""

import asyncio
import base64
import datetime
import gc
import hashlib
import hmac
import io
import ipaddress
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
from backend.app.core.database import DB_OPERATIONAL_ERRORS, check_database_readiness, connect_sqlite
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

from backend.app.core.schema import _ensure_rbac_sqlite_tables


def _get_session_token_secret() -> str:
    return _sec_cfg.get_session_token_secret()


_PASSWORD_DENYLIST = frozenset({
    "123456789012",
    "password1234",
    "password@123",
    "password@1234",
    "password@123456",
    "qwerty123456",
    "admin1234567",
    "welcome12345",
    "letmein12345",
    "securestamp1",
})
_PASSWORD_BANNED_BASES = frozenset({"password", "qwerty", "admin", "letmein", "welcome", "changeme", "securestamp"})


def validate_account_password(
    password: str,
    *,
    username: str = "",
    current_password: Optional[str] = None,
) -> str:
    """Shared strong password policy enforced across user creation, admin reset, and password change."""
    raw = str(password or "")
    cleaned = raw.strip()
    if len(cleaned) < 12:
        raise HTTPException(status_code=400, detail="Password must be at least 12 non-whitespace characters.")
    uname = (username or "").strip().lower()
    if uname and uname in raw.lower():
        raise HTTPException(status_code=400, detail="Password must not contain or equal your username.")
    if "pilot" in raw.lower():
        raise HTTPException(status_code=400, detail="Password must not contain reserved 'pilot' patterns.")
    low = cleaned.lower()
    base = re.sub(r"[^a-z]", "", low)
    if _sec_cfg.is_weak_or_placeholder(raw) or low in _PASSWORD_DENYLIST or base in _PASSWORD_BANNED_BASES:
        raise HTTPException(status_code=400, detail="Password must not use a known default, deny-listed, or placeholder value.")
    if current_password is not None and raw == current_password:
        raise HTTPException(status_code=400, detail="New password must differ from current password.")
    return raw


def hash_operator_password(password: str) -> str:
    """Create salted Argon2id password hash with encoded parameters."""
    from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

    salt = secrets.token_bytes(16)
    kdf = Argon2id(
        salt=salt,
        length=_ARGON2_HASH_LEN,
        iterations=_ARGON2_TIME_COST,
        lanes=_ARGON2_PARALLELISM,
        memory_cost=_ARGON2_MEMORY_COST,
    )
    dk = kdf.derive(password.encode("utf-8"))
    salt_b64 = base64.b64encode(salt).decode("ascii")
    dk_b64 = base64.b64encode(dk).decode("ascii")
    return (
        f"argon2id$m={_ARGON2_MEMORY_COST},t={_ARGON2_TIME_COST},p={_ARGON2_PARALLELISM}"
        f"${salt_b64}${dk_b64}"
    )


def verify_operator_password(password: str, stored_hash: str) -> bool:
    """Verify Argon2id (or legacy PBKDF2-SHA256 for transparent rehash) password hash."""
    if not stored_hash or not password:
        return False
    parts = stored_hash.split("$")
    if len(parts) == 4 and parts[0] == "argon2id":
        from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
        from cryptography.exceptions import InvalidKey

        try:
            params = {}
            for item in parts[1].split(","):
                k, v = item.split("=", 1)
                params[k.strip()] = int(v.strip())
            mem = params["m"]
            iters = params["t"]
            lanes = params["p"]
            salt = base64.b64decode(parts[2], validate=True)
            expected_dk = base64.b64decode(parts[3], validate=True)
        except Exception:
            return False
        if mem < 1024 or iters < 1 or lanes < 1 or len(expected_dk) < 16:
            return False
        try:
            kdf = Argon2id(
                salt=salt,
                length=len(expected_dk),
                iterations=iters,
                lanes=lanes,
                memory_cost=mem,
            )
            kdf.verify(password.encode("utf-8"), expected_dk)
            return True
        except InvalidKey:
            return False
        except Exception:
            return False

    # Legacy PBKDF2-SHA256 verification (rehashed to Argon2id on login)
    if len(parts) == 3 and parts[0] == "pbkdf2_sha256":
        try:
            salt = bytes.fromhex(parts[1])
            expected_hex = parts[2]
        except ValueError:
            return False
        dk_hex = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 120000).hex()
        return hmac.compare_digest(dk_hex, expected_hex)
    if len(parts) == 4 and parts[0] == "pbkdf2_sha256":
        try:
            iters = int(parts[1])
            salt = bytes.fromhex(parts[2])
            expected_hex = parts[3]
        except ValueError:
            return False
        if iters < 10000:
            return False
        dk_hex = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iters).hex()
        return hmac.compare_digest(dk_hex, expected_hex)
    return False


def needs_password_rehash(stored_hash: str) -> bool:
    """Return True if stored_hash uses legacy PBKDF2 or weaker Argon2id parameters."""
    if not stored_hash:
        return True
    parts = stored_hash.split("$")
    if len(parts) != 4 or parts[0] != "argon2id":
        return True
    try:
        params = {}
        for item in parts[1].split(","):
            k, v = item.split("=", 1)
            params[k.strip()] = int(v.strip())
        return (
            params.get("m", 0) < _ARGON2_MEMORY_COST
            or params.get("t", 0) < _ARGON2_TIME_COST
            or params.get("p", 0) < _ARGON2_PARALLELISM
        )
    except Exception:
        return True


def create_role_token(
    username: str,
    role: str,
    full_name: str = "",
    token_version: int = 1,
    ttl_seconds: int = 43200,
    family_id: Optional[str] = None,
) -> str:
    """Issue pinned-HS256 JWT session token carrying canonical role, token_version, family_id, and jti."""
    now = int(time.time())
    eff_ver = int(token_version) if token_version is not None else 1
    payload = {
        "sub": username,
        "username": username,
        "full_name": full_name or username,
        "role": role,
        "token_version": eff_ver,
        "family_id": str(family_id or uuid.uuid4().hex),
        "jti": uuid.uuid4().hex,
        "iat": now,
        "exp": now + int(ttl_seconds),
    }
    return jwt.encode(payload, _get_session_token_secret(), algorithm="HS256")


def decode_role_token(token: str, expected_roles: Optional[Tuple[str, ...]] = None) -> Dict[str, Any]:
    """Verify and decode a pinned-HS256 JWT session token."""
    if not token or not isinstance(token, str):
        raise HTTPException(status_code=401, detail="Invalid session token format.")
    try:
        payload = jwt.decode(
            token,
            _get_session_token_secret(),
            algorithms=["HS256"],
            options={"require": ["exp", "iat", "jti", "sub", "role", "username"]},
        )
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Session token expired.")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid session signature or format.")
    except RuntimeError as exc:
        raise HTTPException(status_code=500, detail=str(exc))
    if not payload.get("role") or not payload.get("username"):
        raise HTTPException(status_code=401, detail="Invalid session role claim.")
    if expected_roles is not None and payload.get("role") not in expected_roles:
        raise HTTPException(
            status_code=403,
            detail=f"Forbidden: Role '{payload.get('role')}' is not authorized for this resource.",
        )
    return payload


def create_operator_token(
    username: str,
    full_name: str = "",
    ttl_seconds: int = 43200,
    token_version: int = 1,
) -> str:
    """Issue HMAC-SHA256 signed session token with role='operator'."""
    return create_role_token(
        username=username,
        role="operator",
        full_name=full_name,
        token_version=token_version,
        ttl_seconds=ttl_seconds,
    )


def decode_operator_token(token: str) -> Dict[str, Any]:
    """Verify and decode a signed operator session token (rejects non-operator roles with HTTP 403)."""
    return decode_role_token(token, expected_roles=("operator",))


def _trusted_proxy_networks() -> Tuple[Any, ...]:
    trusted_raw = os.environ.get("TRUSTED_PROXY_IPS", "")
    nets = []
    for item in trusted_raw.split(","):
        clean = item.strip()
        if not clean:
            continue
        try:
            nets.append(ipaddress.ip_network(clean, strict=False))
        except ValueError:
            logger.warning("Ignoring invalid TRUSTED_PROXY_IPS entry: %r", clean)
    return tuple(nets)


def _is_ip_in_trusted_proxies(ip_str: str, networks: Optional[Tuple[Any, ...]] = None) -> bool:
    clean = str(ip_str or "").strip()
    if not clean:
        return False
    nets = _trusted_proxy_networks() if networks is None else networks
    if not nets:
        return False
    try:
        addr = ipaddress.ip_address(clean)
    except ValueError:
        return False
    return any(addr in net for net in nets)


def _is_trusted_proxy_peer(request: Optional[Request]) -> bool:
    if request is None or request.client is None:
        return False
    peer_ip = str(request.client.host or "").strip()
    return _is_ip_in_trusted_proxies(peer_ip)


def _is_https_request(request: Optional[Request]) -> bool:
    """Only trust X-Forwarded-Proto when direct TCP peer is an explicit TRUSTED_PROXY_IPS member."""
    if request is None:
        return False
    if str(getattr(request.url, "scheme", "") or "").strip().lower() == "https":
        return True
    if _is_trusted_proxy_peer(request):
        fwd_proto = (request.headers.get("X-Forwarded-Proto") or "").strip().lower()
        return fwd_proto == "https"
    return False


def _set_auth_cookies(response: Response, access_token: str, request: Optional[Request] = None) -> str:
    """Attach HttpOnly+SameSite=Strict session cookie and double-submit CSRF cookie (R-02)."""
    is_prod = _sec_cfg.is_production_mode()
    use_secure = is_prod or _is_https_request(request)
    csrf_tok = secrets.token_hex(32)
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=access_token,
        max_age=43200,
        httponly=True,
        secure=use_secure,
        samesite="strict",
        path="/",
    )
    response.set_cookie(
        key=CSRF_COOKIE_NAME,
        value=csrf_tok,
        max_age=43200,
        httponly=False,
        secure=use_secure,
        samesite="strict",
        path="/",
    )
    return csrf_tok


def _clear_auth_cookies(response: Response) -> None:
    response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
    response.delete_cookie(key=CSRF_COOKIE_NAME, path="/")


def create_station_identity_token(
    station_id: str,
    operator_username: str,
    ttl_seconds: int = 86400 * 30,
) -> str:
    """Issue signed station-device JWT bound to print_stations record (Sections 5 & 10)."""
    now = int(time.time())
    payload = {
        "sub": str(station_id).strip(),
        "station_id": str(station_id).strip(),
        "operator_username": str(operator_username).strip().lower(),
        "aud": "securestamp_station",
        "jti": uuid.uuid4().hex,
        "iat": now,
        "exp": now + int(ttl_seconds),
    }
    return jwt.encode(payload, _get_session_token_secret(), algorithm="HS256")


def decode_station_identity_token(token: str) -> Dict[str, Any]:
    if not token or not isinstance(token, str):
        raise HTTPException(status_code=403, detail="Invalid or missing station identity token.")
    try:
        payload = jwt.decode(
            token.strip(),
            _get_session_token_secret(),
            algorithms=["HS256"],
            audience="securestamp_station",
            options={"require": ["exp", "iat", "jti", "sub", "station_id", "operator_username", "aud"]},
        )
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=403, detail="Station identity token expired; re-enroll station.")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=403, detail="Invalid station identity signature.")
    return payload


def _extract_auth_token_with_source(
    authorization: Optional[str],
    x_operator_token: Optional[str],
    request: Optional[Request] = None,
) -> Tuple[Optional[str], bool]:
    if x_operator_token and x_operator_token.strip():
        return x_operator_token.strip(), False
    if authorization and authorization.strip().lower().startswith("bearer "):
        return authorization.strip()[7:].strip(), False
    if request is not None:
        ck_tok = (getattr(request, "cookies", None) or {}).get(SESSION_COOKIE_NAME)
        if ck_tok and ck_tok.strip():
            return ck_tok.strip(), True
    return None, False


def _extract_operator_token(
    authorization: Optional[str],
    x_operator_token: Optional[str],
    request: Optional[Request] = None,
) -> Optional[str]:
    tok, _used_ck = _extract_auth_token_with_source(authorization, x_operator_token, request=request)
    return tok


def _resolve_client_ip(request: Optional[Request]) -> str:
    """Resolve client IP without trusting X-Forwarded-For unless peer matches TRUSTED_PROXY_IPS (IP or CIDR)."""
    if request is None or request.client is None:
        return ""
    peer_ip = str(request.client.host or "").strip()
    trusted_nets = _trusted_proxy_networks()
    if _is_ip_in_trusted_proxies(peer_ip, trusted_nets):
        fwd = str(request.headers.get("X-Forwarded-For") or "").strip()
        if fwd:
            hops = [h.strip() for h in fwd.split(",") if h.strip()]
            for hop in reversed(hops):
                if not _is_ip_in_trusted_proxies(hop, trusted_nets):
                    return hop
            return hops[0]
    return peer_ip


def _check_login_rate_limit(request: Optional[Request], username: str) -> None:
    """Enforce persistent exponential backoff after failed login attempts."""
    _ensure_rbac_sqlite_tables()
    client_ip = _resolve_client_ip(request) or "unknown"
    uname = (username or "").strip().lower() or "_blank"
    now_ts = time.time()
    keys = [f"user:{uname}", f"ip_user:{client_ip}|{uname}"]
    conn = connect_sqlite(rt.VAULT_DB_PATH)
    try:
        max_wait = 0
        for key in keys:
            row = conn.execute(
                "SELECT fail_count, locked_until FROM auth_login_attempts WHERE attempt_key = ?",
                (key,),
            ).fetchone()
            if row is not None:
                locked_until = float(row[1] or 0.0)
                if locked_until > now_ts:
                    max_wait = max(max_wait, int(math.ceil(locked_until - now_ts)))
        if max_wait > 0:
            raise HTTPException(
                status_code=429,
                detail=f"Too many failed login attempts. Retry after {max_wait} seconds.",
                headers={"Retry-After": str(max_wait)},
            )
    finally:
        conn.close()


def _record_login_failure(request: Optional[Request], username: str) -> None:
    """Record a failed login attempt and apply exponential backoff once threshold is reached."""
    _ensure_rbac_sqlite_tables()
    client_ip = _resolve_client_ip(request) or "unknown"
    uname = (username or "").strip().lower() or "_blank"
    now_ts = time.time()
    keys = [f"user:{uname}", f"ip_user:{client_ip}|{uname}"]
    conn = connect_sqlite(rt.VAULT_DB_PATH)
    try:
        for key in keys:
            row = conn.execute(
                "SELECT fail_count FROM auth_login_attempts WHERE attempt_key = ?",
                (key,),
            ).fetchone()
            fails = int(row[0] or 0) + 1 if row else 1
            locked_until = 0.0
            if fails >= _LOGIN_RATE_LIMIT_MAX_ATTEMPTS:
                backoff = min(_LOGIN_RATE_LIMIT_MAX_BACKOFF_SECS, 5 * (2 ** (fails - _LOGIN_RATE_LIMIT_MAX_ATTEMPTS)))
                locked_until = now_ts + float(backoff)
            conn.execute(
                """
                INSERT INTO auth_login_attempts (attempt_key, fail_count, locked_until, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(attempt_key) DO UPDATE SET
                    fail_count = excluded.fail_count,
                    locked_until = excluded.locked_until,
                    updated_at = excluded.updated_at
                """,
                (key, fails, locked_until, now_ts),
            )
        conn.commit()
    finally:
        conn.close()


def _check_pwchange_ip_rate_limit(request: Optional[Request]) -> None:
    """Enforce per-IP rate limit across password-change attempts regardless of username."""
    _ensure_rbac_sqlite_tables()
    client_ip = _resolve_client_ip(request) or "unknown"
    ip_key = f"ip_pwchange:{client_ip}"
    now_ts = time.time()
    conn = connect_sqlite(rt.VAULT_DB_PATH)
    try:
        row = conn.execute(
            "SELECT fail_count, locked_until FROM auth_login_attempts WHERE attempt_key = ?",
            (ip_key,),
        ).fetchone()
        if row is not None and float(row[1] or 0.0) > now_ts:
            wait_s = int(math.ceil(float(row[1]) - now_ts))
            raise HTTPException(
                status_code=429,
                detail=f"Too many failed attempts from this IP. Retry after {wait_s} seconds.",
                headers={"Retry-After": str(wait_s)},
            )
    finally:
        conn.close()


def _record_pwchange_ip_failure(request: Optional[Request], max_ip_attempts: int = 10) -> None:
    """Record a failed password-change attempt keyed strictly by resolved client IP."""
    _ensure_rbac_sqlite_tables()
    client_ip = _resolve_client_ip(request) or "unknown"
    ip_key = f"ip_pwchange:{client_ip}"
    now_ts = time.time()
    conn = connect_sqlite(rt.VAULT_DB_PATH)
    try:
        row = conn.execute(
            "SELECT fail_count FROM auth_login_attempts WHERE attempt_key = ?",
            (ip_key,),
        ).fetchone()
        fails = int(row[0] or 0) + 1 if row else 1
        locked_until = 0.0
        if fails >= max_ip_attempts:
            backoff = min(_LOGIN_RATE_LIMIT_MAX_BACKOFF_SECS, 5 * (2 ** (fails - max_ip_attempts)))
            locked_until = now_ts + float(backoff)
        conn.execute(
            """
            INSERT INTO auth_login_attempts (attempt_key, fail_count, locked_until, updated_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(attempt_key) DO UPDATE SET
                fail_count = excluded.fail_count,
                locked_until = excluded.locked_until,
                updated_at = excluded.updated_at
            """,
            (ip_key, fails, locked_until, now_ts),
        )
        conn.commit()
    finally:
        conn.close()


def _clear_login_failures(request: Optional[Request], username: str) -> None:
    """Clear login failure counters after a verified authentication."""
    _ensure_rbac_sqlite_tables()
    client_ip = _resolve_client_ip(request) or "unknown"
    uname = (username or "").strip().lower() or "_blank"
    keys = (f"user:{uname}", f"ip_user:{client_ip}|{uname}")
    conn = connect_sqlite(rt.VAULT_DB_PATH)
    try:
        conn.execute(
            "DELETE FROM auth_login_attempts WHERE attempt_key IN (?, ?)",
            keys,
        )
        conn.commit()
    finally:
        conn.close()


def _verify_csrf_origin_and_token(request: Request, *, used_cookie: bool) -> None:
    """Enforce Origin/Referer allowlist + double-submit X-CSRF-Token on state-changing cookie requests (B2.3)."""
    if (getattr(request, "method", None) or "GET").upper() not in ("POST", "PUT", "PATCH", "DELETE"):
        return
    origin = (request.headers.get("Origin") or "").strip().rstrip("/")
    referer = (request.headers.get("Referer") or "").strip()
    if origin or (used_cookie and referer):
        from urllib.parse import urlparse
        allowed = {o.rstrip("/") for o in _sec_cfg.get_cors_allowed_origins()}
        req_host = (request.url.scheme + "://" + request.url.netloc).rstrip("/") if request.url.netloc else ""
        if req_host:
            allowed.add(req_host)
        if _sec_cfg.is_non_production_env():
            allowed.update({"http://testserver", "https://testserver", "http://127.0.0.1:5173", "http://localhost:5173"})
        cand = origin
        if not cand and referer:
            pr = urlparse(referer)
            if pr.scheme and pr.netloc:
                cand = f"{pr.scheme}://{pr.netloc}"
        if cand and cand not in allowed:
            raise HTTPException(status_code=403, detail=f"CSRF Origin/Referer rejected: {cand}")

    if used_cookie:
        csrf_hdr = (request.headers.get("X-CSRF-Token") or "").strip()
        csrf_ck = (request.cookies.get(CSRF_COOKIE_NAME) or "").strip()
        if not csrf_hdr or not csrf_ck or not hmac.compare_digest(csrf_hdr, csrf_ck):
            raise HTTPException(status_code=403, detail="CSRF token missing or invalid.")


def _parse_utc_iso(ts_str: str) -> Optional[datetime.datetime]:
    raw = str(ts_str or "").strip()
    if not raw:
        return None
    try:
        dt = datetime.datetime.fromisoformat(raw.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return dt.astimezone(datetime.timezone.utc)
    except ValueError:
        return None


def get_active_session(username: str) -> Optional[Dict[str, Any]]:
    """Return active non-expired session metadata for `username` (pruning expired rows)."""
    uname = (username or "").strip().lower()
    if not uname:
        return None
    _ensure_rbac_sqlite_tables()
    now_dt = datetime.datetime.now(datetime.timezone.utc)
    conn = connect_sqlite(rt.VAULT_DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        row = conn.execute(
            "SELECT * FROM active_sessions WHERE username = ?",
            (uname,),
        ).fetchone()
        if row is None:
            return None
        exp_dt = _parse_utc_iso(str(row["expires_at"] or ""))
        if exp_dt is not None and exp_dt <= now_dt:
            conn.execute("DELETE FROM active_sessions WHERE username = ?", (uname,))
            conn.commit()
            return None
        return dict(row)
    except DB_OPERATIONAL_ERRORS:
        return None
    finally:
        conn.close()


def assert_no_concurrent_session(
    username: str,
    request: Optional[Request],
    role: str = "",
) -> None:
    """Fail closed with HTTP 409 if `username` already holds an active non-expired session on another device."""
    existing = get_active_session(username)
    if existing is None:
        return
    uname = (username or "").strip().lower()
    attempted_ip = _resolve_client_ip(request) or "unknown"
    since_str = str(existing.get("logged_in_at") or "")[:19].replace("T", " ")
    active_ip = str(existing.get("client_ip") or "unknown")
    try:
        _audit_log_mod.append_audit_event(
            "CONCURRENT_LOGIN_BLOCKED",
            {
                "username": uname,
                "role": _canonical_role(role or existing.get("role") or ""),
                "attempted_ip": attempted_ip,
                "active_since": existing.get("logged_in_at"),
                "active_ip": active_ip,
            },
        )
    except Exception as exc:
        logger.warning("Audit append failed for CONCURRENT_LOGIN_BLOCKED (%s): %s", uname, exc)
    raise HTTPException(
        status_code=409,
        detail=(
            f"Account '@{uname}' is already logged in on another device "
            f"(active since {since_str} UTC from {active_ip}). "
            "Log out from the other device first, or ask the Institute Admin to use Force Logout."
        ),
    )


def register_active_session(
    username: str,
    token: str,
    *,
    role: str = "",
    request: Optional[Request] = None,
) -> None:
    """Record the single active session for `username` from a newly minted JWT."""
    uname = (username or "").strip().lower()
    if not uname or not token:
        return
    claims = decode_role_token(token)
    jti = str(claims.get("jti") or "")
    family_id = str(claims.get("family_id") or "")
    exp_ts = float(claims.get("exp") or (time.time() + 43200))
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    exp_iso = datetime.datetime.fromtimestamp(exp_ts, tz=datetime.timezone.utc).isoformat()
    client_ip = _resolve_client_ip(request) or "unknown"
    user_agent = str((request.headers.get("User-Agent") if request is not None else "") or "")[:180]
    canon_role = _canonical_role(role or claims.get("role") or "")
    _ensure_rbac_sqlite_tables()
    conn = connect_sqlite(rt.VAULT_DB_PATH)
    try:
        conn.execute(
            """
            INSERT INTO active_sessions (
                username, jti, family_id, role, client_ip, user_agent, logged_in_at, last_seen_at, expires_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(username) DO UPDATE SET
                jti = excluded.jti,
                family_id = excluded.family_id,
                role = excluded.role,
                client_ip = excluded.client_ip,
                user_agent = excluded.user_agent,
                logged_in_at = excluded.logged_in_at,
                last_seen_at = excluded.last_seen_at,
                expires_at = excluded.expires_at
            """,
            (uname, jti, family_id, canon_role, client_ip, user_agent, now_iso, now_iso, exp_iso),
        )
        conn.commit()
    finally:
        conn.close()


def rotate_active_session(username: str, new_token: str) -> None:
    """Update the active session's JTI/expiry during token refresh."""
    uname = (username or "").strip().lower()
    if not uname or not new_token:
        return
    claims = decode_role_token(new_token)
    jti = str(claims.get("jti") or "")
    family_id = str(claims.get("family_id") or "")
    exp_ts = float(claims.get("exp") or (time.time() + 43200))
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    exp_iso = datetime.datetime.fromtimestamp(exp_ts, tz=datetime.timezone.utc).isoformat()
    conn = connect_sqlite(rt.VAULT_DB_PATH)
    try:
        conn.execute(
            "UPDATE active_sessions SET jti = ?, family_id = ?, last_seen_at = ?, expires_at = ? WHERE username = ?",
            (jti, family_id, now_iso, exp_iso, uname),
        )
        conn.commit()
    except DB_OPERATIONAL_ERRORS:
        pass
    finally:
        conn.close()


def clear_active_session(username: str) -> None:
    """Release the active session lock for `username` (logout, force-logout, password change/reset, deactivate)."""
    uname = (username or "").strip().lower()
    if not uname:
        return
    _ensure_rbac_sqlite_tables()
    conn = connect_sqlite(rt.VAULT_DB_PATH)
    try:
        conn.execute("DELETE FROM active_sessions WHERE username = ?", (uname,))
        conn.commit()
    except DB_OPERATIONAL_ERRORS:
        pass
    finally:
        conn.close()


def list_active_sessions() -> List[Dict[str, Any]]:
    """List all currently active non-expired sessions (never exposes JTI/tokens)."""
    _ensure_rbac_sqlite_tables()
    now_dt = datetime.datetime.now(datetime.timezone.utc)
    conn = connect_sqlite(rt.VAULT_DB_PATH)
    conn.row_factory = sqlite3.Row
    active: List[Dict[str, Any]] = []
    expired_users: List[str] = []
    try:
        for r in conn.execute("SELECT username, role, client_ip, user_agent, logged_in_at, last_seen_at, expires_at FROM active_sessions ORDER BY last_seen_at DESC").fetchall():
            exp_dt = _parse_utc_iso(str(r["expires_at"] or ""))
            if exp_dt is not None and exp_dt <= now_dt:
                expired_users.append(str(r["username"]))
                continue
            active.append({
                "username": str(r["username"]),
                "role": str(r["role"] or ""),
                "client_ip": str(r["client_ip"] or "unknown"),
                "user_agent": str(r["user_agent"] or ""),
                "logged_in_at": str(r["logged_in_at"] or ""),
                "last_seen_at": str(r["last_seen_at"] or ""),
                "expires_at": str(r["expires_at"] or ""),
            })
        if expired_users:
            for eu in expired_users:
                conn.execute("DELETE FROM active_sessions WHERE username = ?", (eu,))
            conn.commit()
        return active
    except DB_OPERATIONAL_ERRORS:
        return []
    finally:
        conn.close()


def _verify_active_session_jti(username: str, jti: str) -> None:
    """Enforce that if an active session row is tracked for `username`, this JWT's JTI matches it."""
    uname = (username or "").strip().lower()
    if not uname:
        return
    sess = get_active_session(uname)
    if sess is None:
        return
    if jti and str(sess.get("jti") or "") and not hmac.compare_digest(str(sess["jti"]), str(jti)):
        raise HTTPException(
            status_code=401,
            detail="Your session is no longer active because another session replaced or ended it. Please log in again.",
        )
    # Throttled last_seen_at heartbeat update (at most once per 60s)
    last_dt = _parse_utc_iso(str(sess.get("last_seen_at") or ""))
    now_dt = datetime.datetime.now(datetime.timezone.utc)
    if last_dt is None or (now_dt - last_dt).total_seconds() >= 60:
        conn = connect_sqlite(rt.VAULT_DB_PATH)
        try:
            conn.execute(
                "UPDATE active_sessions SET last_seen_at = ? WHERE username = ? AND jti = ?",
                (now_dt.isoformat(), uname, str(sess.get("jti") or "")),
            )
            conn.commit()
        except DB_OPERATIONAL_ERRORS:
            pass
        finally:
            conn.close()


def _is_jti_revoked_or_consumed(jti: str, family_id: Optional[str] = None) -> bool:
    clean_jti = (jti or "").strip()
    if not clean_jti:
        return False
    conn = connect_sqlite(rt.VAULT_DB_PATH)
    try:
        r1 = conn.execute(
            "SELECT 1 FROM revoked_session_jtis WHERE jti = ?",
            (clean_jti,),
        ).fetchone()
        if r1 is not None:
            return True
        if family_id:
            r2 = conn.execute(
                "SELECT 1 FROM revoked_refresh_families WHERE family_id = ?",
                (str(family_id).strip(),),
            ).fetchone()
            if r2 is not None:
                return True
        return False
    except DB_OPERATIONAL_ERRORS:
        return False
    finally:
        conn.close()


def _record_consumed_refresh_jti(jti: str, username: str, family_id: str) -> None:
    clean_jti = (jti or "").strip()
    if not clean_jti:
        return
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    conn = connect_sqlite(rt.VAULT_DB_PATH)
    try:
        conn.execute(
            "INSERT OR IGNORE INTO revoked_session_jtis (jti, username, family_id, revoked_at) VALUES (?, ?, ?, ?)",
            (clean_jti, str(username or "").strip().lower(), str(family_id or ""), now_iso),
        )
        conn.commit()
    finally:
        conn.close()


def _revoke_refresh_family_on_reuse(username: str, family_id: str, *, bump_token_version: bool = True) -> None:
    uname = (username or "").strip().lower()
    fid = (family_id or "").strip()
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    conn = connect_sqlite(rt.VAULT_DB_PATH)
    try:
        if fid:
            conn.execute(
                "INSERT OR IGNORE INTO revoked_refresh_families (family_id, username, revoked_at) VALUES (?, ?, ?)",
                (fid, uname, now_iso),
            )
        if bump_token_version:
            conn.execute(
                "UPDATE institute_users SET token_version = COALESCE(token_version, 1) + 1 WHERE username = ?",
                (uname,),
            )
        conn.commit()
    finally:
        conn.close()
    from backend.app.repositories.users_db import _db_get_institute_user

    u_row = _db_get_institute_user(uname)
    if u_row is not None:
        sb = rt.create_supabase_client()
        if sb is not None and not rt._RBAC_SUPABASE_TABLES_MISSING.get("institute_users", False):
            try:
                sb.table("institute_users").update({"token_version": int(u_row.get("token_version") or 1)}).eq("username", uname).execute()
            except Exception as exc:
                logger.warning("Failed syncing revoked token_version to Supabase: %s", exc)


_MUST_CHANGE_PASSWORD_ALLOWED_PATHS = frozenset({
    "/api/v1/auth/change-password",
    "/api/v1/auth/logout",
    "/api/v1/auth/me",
})


def _assert_password_change_satisfied(
    *,
    must_change_password: bool,
    request: Optional[Request],
) -> None:
    if not must_change_password:
        return
    req_path = (getattr(getattr(request, "url", None), "path", None) or "").rstrip("/") if request is not None else ""
    if req_path not in _MUST_CHANGE_PASSWORD_ALLOWED_PATHS:
        raise HTTPException(
            status_code=403,
            detail="Password change required before accessing this resource.",
        )


def _enforce_role_guard(
    allowed_roles: Tuple[str, ...],
    authorization: Optional[str],
    x_operator_token: Optional[str] = None,
    *,
    request: Optional[Request] = None,
    allow_operator_header: bool = False,
    reject_operator_msg: str = "Forbidden: Print Operators are strictly blocked from accessing COE/Teacher routes or exam content.",
    reject_institute_admin_msg: str = "Forbidden: Institute Admin cannot access vault content, previews, or print execution routes.",
    reject_role_msg: Optional[str] = None,
    missing_auth_detail: str = "Authentication required.",
) -> Dict[str, Any]:
    """Unified fail-closed role, cookie+CSRF+Origin, JTI revocation, and active-user guard."""
    from backend.app.repositories.users_db import _db_get_institute_user
    auth_val = authorization if isinstance(authorization, str) else None
    x_op_val = x_operator_token if isinstance(x_operator_token, str) else None
    if not allow_operator_header and x_op_val and x_op_val.strip():
        raise HTTPException(status_code=403, detail=reject_operator_msg)
    tok, used_cookie = _extract_auth_token_with_source(auth_val, x_op_val if allow_operator_header else None, request=request)
    if not tok:
        raise HTTPException(status_code=401, detail=missing_auth_detail)
    if request is not None:
        _verify_csrf_origin_and_token(request, used_cookie=used_cookie)

    claims = decode_role_token(tok)
    jti_val = str(claims.get("jti") or "")
    fam_val = str(claims.get("family_id") or "")
    if _is_jti_revoked_or_consumed(jti_val, fam_val):
        if request is not None and request.url.path.endswith("/auth/refresh"):
            _revoke_refresh_family_on_reuse(str(claims.get("username") or ""), fam_val)
        raise HTTPException(status_code=401, detail="Session token has been rotated or revoked. Please log in again.")
    raw_role = str(claims.get("role") or "")
    canon_role = _canonical_role("PRINT_OPERATOR" if raw_role == "operator" else raw_role)
    allowed_canon = {_canonical_role("PRINT_OPERATOR" if r == "operator" else r) for r in allowed_roles}

    if canon_role == "INSTITUTE_ADMIN" and "INSTITUTE_ADMIN" not in allowed_canon:
        raise HTTPException(status_code=403, detail=reject_institute_admin_msg)
    if canon_role == "PRINT_OPERATOR" and "PRINT_OPERATOR" not in allowed_canon:
        raise HTTPException(status_code=403, detail=reject_operator_msg)
    if canon_role not in allowed_canon:
        raise HTTPException(
            status_code=403,
            detail=reject_role_msg or f"Forbidden: Role '{canon_role}' is not authorized for this resource.",
        )

    uname = str(claims.get("username") or "").strip().lower()
    _verify_active_session_jti(uname, jti_val)
    if canon_role == "PRINT_OPERATOR":
        op = rt.db_get_operator(uname)
        if not op or not op.get("active", False):
            raise HTTPException(status_code=403, detail="Print Operator account is deactivated or missing.")
        u_row = _db_get_institute_user(uname)
        if u_row is not None:
            _validate_user_access_window(u_row, token_claims=claims)
        elif "token_version" in claims:
            expected_op_ver = int(op.get("token_version") or 1)
            raw_claim_ver = claims.get("token_version")
            claim_ver = int(raw_claim_ver) if raw_claim_ver is not None else -1
            if claim_ver != expected_op_ver:
                raise HTTPException(status_code=401, detail="Session token version is invalid.")
        must_change = bool(op.get("must_change_password")) or bool((u_row or {}).get("must_change_password"))
        _assert_password_change_satisfied(must_change_password=must_change, request=request)
        return {
            "username": op["username"],
            "full_name": op.get("full_name", op["username"]),
            "role": "operator" if raw_role == "operator" and "PRINT_OPERATOR" in allowed_canon and len(allowed_canon) == 1 else "PRINT_OPERATOR",
            "department_code": "PRINT_ROOM",
            "must_change_password": must_change,
            "_claims": claims,
        }

    u_row = _db_get_institute_user(uname)
    if u_row is None:
        raise HTTPException(status_code=401, detail="Account no longer exists.")
    _validate_user_access_window(u_row, token_claims=claims)
    db_canon_role = _canonical_role(u_row.get("role") or canon_role)
    if db_canon_role not in allowed_canon:
        raise HTTPException(
            status_code=403,
            detail=reject_role_msg or f"Forbidden: Account role '{db_canon_role}' is not authorized.",
        )
    must_change = bool(u_row.get("must_change_password"))
    _assert_password_change_satisfied(must_change_password=must_change, request=request)
    return {
        "user_id": u_row.get("user_id"),
        "username": u_row["username"],
        "full_name": u_row.get("full_name", u_row["username"]),
        "role": db_canon_role,
        "department_code": u_row.get("department_code", ""),
        "must_change_password": must_change,
        "_claims": claims,
    }


def _ensure_not_operator_token(authorization: Optional[str], x_operator_token: Optional[str]) -> None:
    if x_operator_token and x_operator_token.strip():
        raise HTTPException(
            status_code=403,
            detail="Forbidden: Print Operators are strictly blocked from accessing COE/Teacher routes or exam content.",
        )
    tok, _used_ck = _extract_auth_token_with_source(authorization, x_operator_token)
    if tok is None:
        return
    claims = decode_role_token(tok)
    role = str(claims.get("role") or "")
    if role in ("operator", "PRINT_OPERATOR"):
        raise HTTPException(
            status_code=403,
            detail="Forbidden: Print Operators are strictly blocked from accessing COE/Teacher routes or exam content.",
        )
    if role == "INSTITUTE_ADMIN":
        raise HTTPException(
            status_code=403,
            detail="Forbidden: Institute Admin is cryptographically blind and cannot access COE/Teacher vault content, ingestion, or paper previews.",
        )
    if role in ("COE", "TEACHER"):
        from backend.app.repositories.users_db import _db_get_institute_user

        u_row = _db_get_institute_user(claims["username"])
        if u_row is None:
            raise HTTPException(status_code=401, detail="User account no longer exists.")
        _validate_user_access_window(u_row, token_claims=claims)


def _canonical_role(raw_role: Optional[str]) -> str:
    r = str(raw_role or "").strip().upper()
    if r in ("OPERATOR", "PRINT_OPERATOR"):
        return "PRINT_OPERATOR"
    if r in ("ADMIN", "COE"):
        return "COE"
    if r == "TEACHER":
        return "TEACHER"
    if r in ("INSTITUTE_ADMIN", "INSTITUTE-ADMIN"):
        return "INSTITUTE_ADMIN"
    return r


def _parse_iso_dt(raw: Any) -> Optional[datetime.datetime]:
    if not raw or not str(raw).strip():
        return None
    s = str(raw).strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return dt
    except Exception:
        return None


def _validate_user_access_window(user_row: Dict[str, Any], token_claims: Optional[Dict[str, Any]] = None) -> None:
    """Enforces active status, access_valid_from/access_valid_until window, and token_version (Force Logout)."""
    if not bool(user_row.get("is_active", True)):
        raise HTTPException(status_code=403, detail="Account has been deactivated by Institute Admin.")
    now_dt = datetime.datetime.now(datetime.timezone.utc)
    v_from = _parse_iso_dt(user_row.get("access_valid_from"))
    v_until = _parse_iso_dt(user_row.get("access_valid_until"))
    if v_from is not None and now_dt < v_from:
        raise HTTPException(status_code=403, detail=f"Account access window has not started yet (opens {v_from.isoformat()}).")
    if v_until is not None and now_dt > v_until:
        raise HTTPException(status_code=403, detail=f"Account access window has expired ({v_until.isoformat()}).")
    if token_claims is not None and "token_version" in token_claims:
        expected_ver = int(user_row.get("token_version") or 1)
        raw_claim_ver = token_claims.get("token_version")
        claim_ver = int(raw_claim_ver) if raw_claim_ver is not None else -1
        if claim_ver != expected_ver:
            raise HTTPException(status_code=401, detail="Session invalidated by Force Logout. Please log in again.")


def require_coe(
    request: Request,
    authorization: Optional[str] = Header(None, alias="Authorization"),
    x_operator_token: Optional[str] = Header(None, alias="X-Operator-Token"),
) -> Dict[str, Any]:
    """Strict COE Admin dependency: per-user COE JWT required; blocks operators and INSTITUTE_ADMIN (403)."""
    actor = _enforce_role_guard(
        ("COE",),
        authorization,
        x_operator_token,
        request=request,
        allow_operator_header=False,
        missing_auth_detail="Authentication required: COE Bearer session token missing.",
    )
    if os.environ.get("COE_LOCALHOST_ONLY", "").strip() == "1":
        client_ip = _resolve_client_ip(request)
        if client_ip not in ("127.0.0.1", "::1"):
            raise HTTPException(status_code=403, detail="Forbidden: COE workstation access restricted to localhost.")
    return actor


def require_coe_or_teacher(
    request: Request,
    authorization: Optional[str] = Header(None, alias="Authorization"),
    x_operator_token: Optional[str] = Header(None, alias="X-Operator-Token"),
) -> Dict[str, Any]:
    """Shared COE/Teacher dependency: requires valid TEACHER or COE session token; rejects others."""
    return _enforce_role_guard(
        ("TEACHER", "COE"),
        authorization,
        x_operator_token,
        request=request,
        allow_operator_header=False,
        missing_auth_detail="Authentication required (TEACHER or COE session token).",
    )


def require_authenticated_actor(
    request: Request,
    authorization: Optional[str] = Header(None, alias="Authorization"),
    x_operator_token: Optional[str] = Header(None, alias="X-Operator-Token"),
) -> Dict[str, Any]:
    """Validates any authenticated SecureStamp role against DB state and token_version."""
    return _enforce_role_guard(
        ("TEACHER", "COE", "PRINT_OPERATOR", "INSTITUTE_ADMIN"),
        authorization,
        x_operator_token,
        request=request,
        allow_operator_header=True,
        missing_auth_detail="Authentication required.",
    )


def require_operator_auth_only(
    request: Request,
    authorization: Optional[str] = Header(None, alias="Authorization"),
    x_operator_token: Optional[str] = Header(None, alias="X-Operator-Token"),
) -> Dict[str, Any]:
    """Authenticates PRINT_OPERATOR strictly for issuing a station-identity challenge nonce (blocks web client)."""
    actor = _enforce_role_guard(
        ("PRINT_OPERATOR",),
        authorization,
        x_operator_token,
        request=request,
        allow_operator_header=True,
        reject_role_msg="Forbidden: Role is not authorized as a Print Operator.",
        missing_auth_detail="Print Operator authentication required.",
    )
    if (request.headers.get("X-Client-Target") or "").strip().lower() == "web":
        raise HTTPException(
            status_code=403,
            detail="Forbidden: Print Operator operations are desktop-only and blocked on web clients.",
        )

    if _sec_cfg.is_cloud_deployment_mode():
        req_path = (request.url.path or "").lower()
        hw_suffixes = ("/printers", "/readiness", "/stop-apps", "/free-ram", "/flush-dram", "/print", "/resume", "/reprint-jammed", "/abort")
        if any(req_path.endswith(sfx) for sfx in hw_suffixes):
            raise HTTPException(
                status_code=403,
                detail="Forbidden: Station hardware and GDI printing endpoints are disabled in cloud deployment mode.",
            )
    return actor


def require_operator(
    request: Request,
    authorization: Optional[str] = Header(None, alias="Authorization"),
    x_operator_token: Optional[str] = Header(None, alias="X-Operator-Token"),
    x_station_token: Optional[str] = Header(None, alias="X-Station-Token"),
    x_station_assertion: Optional[str] = Header(None, alias="X-Station-Assertion"),
) -> Dict[str, Any]:
    """
    Print Operator dependency: validates session token + CSRF + active DB status,
    blocks web clients & cloud deployment mode, and verifies registered station identity
    via signed Ed25519 challenge-response (X-Station-Assertion) or station token.
    """
    actor = _enforce_role_guard(
        ("PRINT_OPERATOR",),
        authorization,
        x_operator_token,
        request=request,
        allow_operator_header=True,
        reject_role_msg="Forbidden: Role is not authorized as a Print Operator.",
        missing_auth_detail="Print Operator authentication required.",
    )
    if (request.headers.get("X-Client-Target") or "").strip().lower() == "web":
        raise HTTPException(
            status_code=403,
            detail="Forbidden: Print Operator operations are desktop-only and blocked on web clients.",
        )

    if _sec_cfg.is_cloud_deployment_mode():
        req_path = (request.url.path or "").lower()
        hw_suffixes = ("/printers", "/readiness", "/stop-apps", "/free-ram", "/flush-dram", "/print", "/resume", "/reprint-jammed", "/abort")
        if any(req_path.endswith(sfx) for sfx in hw_suffixes):
            raise HTTPException(
                status_code=403,
                detail="Forbidden: Station hardware and GDI printing endpoints are disabled in cloud deployment mode.",
            )

    require_station = _sec_cfg.is_production_mode() or (os.environ.get("REQUIRE_STATION_IDENTITY", "").strip() == "1")
    st_assert = (x_station_assertion or request.headers.get("X-Station-Assertion") or "").strip()
    st_tok = (x_station_token or request.headers.get("X-Station-Token") or "").strip()

    if st_assert:
        from backend.app.repositories.users_db import _verify_station_assertion
        actor["station_id"] = _verify_station_assertion(st_assert, actor["username"])
        return actor

    if st_tok or require_station:
        if not st_tok:
            raise HTTPException(
                status_code=403,
                detail="Forbidden: Signed print station challenge assertion (X-Station-Assertion) is required.",
            )
        st_claims = decode_station_identity_token(st_tok)
        st_id = str(st_claims.get("station_id") or "").strip()
        st_op = str(st_claims.get("operator_username") or "").strip().lower()
        if st_op and st_op != actor["username"].strip().lower():
            raise HTTPException(status_code=403, detail="Forbidden: Station token does not match authenticated operator.")
        from backend.app.repositories.users_db import _db_get_station_by_id
        st_row = _db_get_station_by_id(st_id)
        if not st_row or str(st_row.get("status") or "").upper() != "ACTIVE":
            raise HTTPException(status_code=403, detail="Forbidden: Print station is revoked or not ACTIVE.")
        if st_row.get("station_auth_pubkey_b64") and require_station:
            raise HTTPException(
                status_code=403,
                detail="Forbidden: Station has Ed25519 device key; signed X-Station-Assertion is mandatory instead of static token.",
            )
        actor["station_id"] = st_id
    return actor


def require_institute_admin(
    request: Request,
    authorization: Optional[str] = Header(None, alias="Authorization"),
    x_operator_token: Optional[str] = Header(None, alias="X-Operator-Token"),
) -> Dict[str, Any]:
    """Strict Institute Admin governance dependency: rejects non-INSTITUTE_ADMIN callers cleanly."""
    msg = "Only the Institute Admin is authorized to reactivate locked-out or deactivated Print Operators."
    return _enforce_role_guard(
        ("INSTITUTE_ADMIN",),
        authorization,
        x_operator_token,
        request=request,
        allow_operator_header=False,
        reject_operator_msg=msg,
        reject_role_msg=msg,
        missing_auth_detail="Institute Admin authentication required.",
    )


def verify_admin_localhost(
    request: Request,
    authorization: Optional[str] = Header(None, alias="Authorization"),
    x_operator_token: Optional[str] = Header(None, alias="X-Operator-Token"),
) -> Dict[str, Any]:
    """Strict localhost + per-user COE JWT gate (never trusts 'testclient' or shared X-Admin-Password)."""
    client_ip = _resolve_client_ip(request)
    if client_ip not in ("127.0.0.1", "::1"):
        raise HTTPException(
            status_code=403,
            detail="Forbidden: Localhost workstation access (127.0.0.1 / ::1) required.",
        )
    return _enforce_role_guard(
        ("COE",),
        authorization,
        x_operator_token,
        request=request,
        allow_operator_header=False,
        missing_auth_detail="Unauthorized: Valid Controller of Examinations (COE) session token required.",
    )


def require_station_approver(
    request: Request,
    authorization: Optional[str] = Header(None, alias="Authorization"),
    x_operator_token: Optional[str] = Header(None, alias="X-Operator-Token"),
) -> Dict[str, Any]:
    return _enforce_role_guard(
        ("COE", "INSTITUTE_ADMIN"),
        authorization,
        x_operator_token,
        request=request,
        allow_operator_header=False,
        reject_role_msg="Forbidden: Second-person station approval requires COE or Institute Admin.",
        missing_auth_detail="Authentication required for station approval.",
    )

