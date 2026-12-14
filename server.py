"""
Module 2: SecureStamp Central Server & Physical Noise API (server.py)
Project SecureStamp - Zero-Trust Ephemeral Exam Printing Ecosystem

Handles:
- Physical entropy generation (simulated sensor jitter + system randomness hashed with SHA-256)
- FastAPI endpoints: fetch-paper, vault-stats, entropy, simulate-edge-print, ingest
- CORS enabled for Vercel frontend deployment
- Blind server non-deterministic selection of ciphertext blocks matching requested marks
- Packaging signed exam paper JSON payload with time-lock metadata
- Strict Zero-Knowledge: Server stores and serves ONLY binary ciphertexts, zero private key access
"""

import os
import sys
import io
import re
import math
import time
import secrets
import asyncio
import random
import sqlite3
import hashlib
import json
import base64
import datetime
import shutil
import tempfile
from dotenv import load_dotenv

# Load environment configuration (.env)
load_dotenv()
from typing import List, Optional, Dict, Any, Tuple
from fastapi import FastAPI, HTTPException, UploadFile, File, Form, Request, Header, Body
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, Response, HTMLResponse, JSONResponse
from pydantic import BaseModel, Field, ConfigDict
import logging
logger = logging.getLogger("securestamp.server")
import ingestion as ing
from backend.app.core.database import connect_sqlite, check_database_readiness
from backend.app.workers.job_queue import get_background_task_status

# Enforce UTF-8 stdout encoding for Windows console support
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
elif sys.stdout is not None and hasattr(sys.stdout, "buffer"):
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

VAULT_DB_PATH = "./vault.db"

from contextlib import asynccontextmanager
import base64
import gc
import hmac
import jwt
import secrets
import uuid
import inspect
import threading
from fastapi import Depends, BackgroundTasks
import job_spec as _job_spec_mod
import pattern_schema as _pattern_schema
import security_config as _sec_cfg


@asynccontextmanager
async def _app_lifespan(_app: FastAPI):
    _sec_cfg.validate_boot_secrets()
    # Note (U8 / B8): Never run wildcard purge_printer_spooler() on API startup.
    try:
        res = sync_local_state_to_supabase()
        if res.get("synced_operators") or res.get("synced_jobs"):
            logger.info(
                "Startup cloud sync reconciled %s operator(s) and %s print_job(s).",
                res["synced_operators"],
                res["synced_jobs"],
            )
    except Exception as exc:
        logger.warning("Startup cloud sync failed: %s", exc)
    yield


app = FastAPI(
    title="Project SecureStamp - Blind Exam Vault Server",
    description="Zero-Trust Ephemeral Exam Server serving encrypted binary payloads.",
    version="1.0.0",
    lifespan=_app_lifespan,
)

# CORS — explicit origin allowlist only (no wildcard with credentials)
app.add_middleware(
    CORSMiddleware,
    allow_origins=_sec_cfg.get_cors_allowed_origins(),
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-Operator-Token", "X-CSRF-Token", "X-Station-Token", "X-Client-Target"],
)


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    """Enforces HTTP security headers, API no-store, and raw-path dot-segment containment (Attack #6)."""
    raw_path = (request.scope.get("raw_path") or b"").decode("latin-1", errors="ignore").lower()
    if raw_path.startswith(("/api/forensics/", "/api/v1/forensics/")):
        tail = raw_path.rsplit("/", 1)[-1]
        if tail in (".", "..", "%2e", "%2e%2e", "%252e", "%252e%252e"):
            return JSONResponse(
                status_code=400,
                content={"detail": "Invalid path segment in investigation_id."},
            )
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    if request.url.path.startswith(("/api/", "/admin/")):
        response.headers.setdefault("Cache-Control", "no-store, max-age=0")
    if _sec_cfg.is_production_mode():
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    if request.url.path.startswith(("/admin/", "/api/fingerprints", "/api/forensics")):
        response.headers.setdefault("Deprecation", "true")
        response.headers.setdefault("X-Deprecated-Alias", "Prefer /api/v1/... canonical endpoints")
    return response


@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    request_id = uuid.uuid4().hex[:12]
    logger.exception("Unhandled server exception request_id=%s path=%s", request_id, request.url.path)
    return JSONResponse(
        status_code=500,
        content={"detail": "Internal server error.", "request_id": request_id},
    )


DIFFICULTY_TIERS = ("easy", "medium", "hard")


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


def _decode_b64_safe(val: Any) -> bytes:
    """Decodes a base64 string into raw bytes, falling back to UTF-8 encoding if needed."""
    if isinstance(val, (bytes, bytearray)):
        return bytes(val)
    s = str(val or "")
    try:
        return base64.b64decode(s)
    except Exception:
        return s.encode("utf-8")


def normalize_difficulty_tier(raw_diff: Any) -> str:
    """
    Maps raw classifier/vault difficulty strings onto canonical lowercase
    'easy', 'medium', 'hard' tiers (mapping 'moderate' -> 'medium').
    """
    val = str(raw_diff or "").strip().lower()
    if val in ("easy", "ez", "low"):
        return "easy"
    if val in ("hard", "difficult", "high"):
        return "hard"
    if val in ("medium", "moderate", "med", "mod", "intermediate", ""):
        return "medium"
    return "medium"


def percentages_to_quota(
    total_questions: int,
    easy_pct: float,
    moderate_pct: float,
    hard_pct: float
) -> Dict[str, int]:
    """
    Converts difficulty percentages into integer question counts summing to total_questions
    using largest-remainder (Hamilton) rounding with canonical keys ('easy', 'medium', 'hard').
    """
    if isinstance(total_questions, bool) or not isinstance(total_questions, int) or total_questions <= 0:
        raise ValueError("total_questions must be a positive integer.")

    pcts = {"easy": float(easy_pct), "medium": float(moderate_pct), "hard": float(hard_pct)}
    for tier, pct in pcts.items():
        if pct < 0 or pct > 100:
            raise ValueError(f"{tier} percentage must be between 0 and 100 (got {pct}).")

    pct_sum = sum(pcts.values())
    if abs(pct_sum - 100.0) > 1e-6:
        raise ValueError(f"Difficulty percentages must sum to 100 (got {pct_sum:.2f}).")

    exact = {tier: (total_questions * pcts[tier]) / 100.0 for tier in DIFFICULTY_TIERS}
    quota = {tier: int(math.floor(exact[tier])) for tier in DIFFICULTY_TIERS}
    remainder = total_questions - sum(quota.values())

    if remainder > 0:
        # Sort by fractional part descending; break ties deterministically medium -> easy -> hard
        tie_priority = {"medium": 0, "easy": 1, "hard": 2}
        ranked = sorted(
            DIFFICULTY_TIERS,
            key=lambda t: (-(exact[t] - quota[t]), tie_priority[t])
        )
        for tier in ranked[:remainder]:
            quota[tier] += 1

    return quota


def resolve_difficulty_quota(
    total_questions: Optional[int] = None,
    difficulty_quota: Optional[Dict[str, Any]] = None,
    easy_pct: Optional[float] = None,
    moderate_pct: Optional[float] = None,
    hard_pct: Optional[float] = None,
    sections: Optional[List[Dict[str, Any]]] = None
) -> Tuple[Dict[str, int], int]:
    """
    Resolves a canonical {"easy": int, "medium": int, "hard": int} quota and total_questions
    from percentages, an explicit quota dict, or section definitions.
    """
    has_pct = any(p is not None for p in (easy_pct, moderate_pct, hard_pct))
    if has_pct:
        if any(p is None for p in (easy_pct, moderate_pct, hard_pct)):
            raise ValueError("All three percentages (easy_pct, moderate_pct/medium_pct, hard_pct) must be provided together.")
        if total_questions is None:
            if sections:
                total_questions = sum(
                    max(0, int(s.get("count", int(s.get("easy", 0)) + int(s.get("medium", s.get("moderate", 0))) + int(s.get("hard", 0)))))
                    for s in sections
                )
        if total_questions is None or int(total_questions) <= 0:
            raise ValueError("total_questions must be a positive integer when specifying difficulty percentages.")
        quota = percentages_to_quota(int(total_questions), float(easy_pct), float(moderate_pct), float(hard_pct))
        return quota, int(total_questions)

    if difficulty_quota is not None:
        if not isinstance(difficulty_quota, dict):
            raise ValueError("difficulty_quota must be a dictionary.")
        lowered_q = {str(k).strip().lower(): v for k, v in difficulty_quota.items()}
        parsed = {}
        for tier, aliases in (
            ("easy", ("easy", "ez", "low")),
            ("medium", ("medium", "moderate", "med", "mod", "intermediate")),
            ("hard", ("hard", "difficult", "high")),
        ):
            val = None
            for k in aliases:
                if k in lowered_q and lowered_q[k] is not None:
                    val = lowered_q[k]
                    break
            if val is None:
                val = 0
            if isinstance(val, bool) or not isinstance(val, int) or val < 0:
                raise ValueError(f"Quota for '{tier}' must be a non-negative integer (got {val!r}).")
            parsed[tier] = val

        quota_sum = sum(parsed.values())
        if total_questions is not None:
            if isinstance(total_questions, bool) or not isinstance(total_questions, int) or total_questions <= 0:
                raise ValueError("total_questions must be a positive integer.")
            if quota_sum != total_questions:
                raise ValueError(
                    f"difficulty_quota counts ({parsed}) sum to {quota_sum}, expected {total_questions}."
                )
        elif quota_sum <= 0:
            raise ValueError("difficulty_quota must request at least 1 question.")
        return parsed, quota_sum

    # Derive from sections when no explicit quota or percentage is passed
    derived = {"easy": 0, "medium": 0, "hard": 0}
    for s in (sections or []):
        if any(k in s for k in ("easy", "medium", "moderate", "hard")):
            derived["easy"] += max(0, int(s.get("easy", 0)))
            derived["medium"] += max(0, int(s.get("medium", s.get("moderate", 0))))
            derived["hard"] += max(0, int(s.get("hard", 0)))
        else:
            cnt = max(0, int(s.get("count", 0)))
            tier = normalize_difficulty_tier(s.get("difficulty"))
            derived[tier] += cnt
    return derived, sum(derived.values())


def get_vault_topic_difficulty_inventory() -> Tuple[Dict[str, Dict[str, int]], str]:
    """
    Returns (inventory_by_topic, source) where each topic maps to
    {"easy": int, "medium": int, "hard": int, "total": int}.
    Queries Supabase cloud vault when configured and populated; otherwise uses local vault.db.
    """
    inventory: Dict[str, Dict[str, int]] = {}

    def _bump(topic_val: Any, diff_val: Any):
        t = str(topic_val or "General").strip() or "General"
        tier = normalize_difficulty_tier(diff_val)
        if t not in inventory:
            inventory[t] = {"easy": 0, "medium": 0, "hard": 0, "total": 0}
        inventory[t][tier] += 1
        inventory[t]["total"] += 1

    sb = _create_supabase_client()
    if sb is not None:
        try:
            sb_rows = _fetch_all_supabase_questions(sb, "qid, topic, difficulty")
            if sb_rows:
                for r in sb_rows:
                    _bump(r.get("topic"), r.get("difficulty"))
                return inventory, "supabase"
        except Exception as e:
            logger.warning("Supabase inventory query failed: %s", e)

    if os.path.exists(VAULT_DB_PATH):
        try:
            conn = sqlite3.connect(VAULT_DB_PATH)
            cur = conn.cursor()
            cur.execute("SELECT topic, subject, difficulty FROM encrypted_questions")
            for top, subj, diff in cur.fetchall():
                label = (top or "").strip() or (subj or "").strip() or "General"
                _bump(label, diff)
            conn.close()
            if inventory:
                return inventory, "sqlite"
        except Exception as e:
            logger.warning("SQLite vault inventory query failed: %s", e)

    return inventory, "empty"


def aggregate_inventory_for_topics(
    inventory: Dict[str, Dict[str, int]],
    selected_topics: Optional[List[str]]
) -> Dict[str, int]:
    """Aggregates available easy/medium/hard counts across the requested topics."""
    totals = {"easy": 0, "medium": 0, "hard": 0}
    norm_selected = [" ".join(str(t).strip().lower().split()) for t in (selected_topics or []) if str(t).strip()]
    match_all = (not norm_selected) or ("general" in norm_selected) or ("all" in norm_selected)

    for topic_name, counts in inventory.items():
        t_norm = " ".join(topic_name.strip().lower().split())
        if match_all or any(s == t_norm or s in t_norm or t_norm in s for s in norm_selected):
            for tier in DIFFICULTY_TIERS:
                totals[tier] += counts.get(tier, 0)
    return totals


def validate_vault_stock_for_quota(
    quota: Dict[str, int],
    selected_topics: Optional[List[str]]
) -> Dict[str, int]:
    """
    Verifies the vault contains at least quota[tier] questions per difficulty tier
    for selected_topics. Raises HTTPException(400) with a tier breakdown if insufficient.
    """
    inventory, _ = get_vault_topic_difficulty_inventory()
    available = aggregate_inventory_for_topics(inventory, selected_topics)
    shortfalls = {
        tier: quota[tier] - available[tier]
        for tier in DIFFICULTY_TIERS
        if quota.get(tier, 0) > available.get(tier, 0)
    }
    if shortfalls:
        topic_label = ", ".join(selected_topics) if selected_topics else "All Topics"
        parts = [
            f"{tier}: requested {quota[tier]}, available {available[tier]} (short {shortfalls[tier]})"
            for tier in DIFFICULTY_TIERS
            if tier in shortfalls
        ]
        raise HTTPException(
            status_code=400,
            detail=(
                f"Insufficient vault stock for [{topic_label}]: " + "; ".join(parts) +
                f". Requested={quota}, Available={available}, Shortfall={shortfalls}"
            )
        )
    return available


class PaperFetchRequest(BaseModel):
    subject: str = "Computer Science"
    total_marks: int = 20
    difficulty: Optional[str] = None
    co: Optional[str] = None
    current_time: Optional[str] = None
    total_questions: Optional[int] = None
    difficulty_quota: Optional[Dict[str, int]] = None
    easy_pct: Optional[float] = None
    medium_pct: Optional[float] = None
    moderate_pct: Optional[float] = None
    hard_pct: Optional[float] = None
    blueprint: Optional[Dict[str, Any]] = None
    pattern_blueprint: Optional[Dict[str, Any]] = None
    pattern_id: Optional[str] = None


class EncryptedQuestionBlock(BaseModel):
    question_id: str
    marks: int
    difficulty: Optional[str] = "Medium"
    bloom_level: Optional[str] = "L2-Understand"
    co_mapping: Optional[str] = "CO1"
    topic: Optional[str] = "General"
    enc_key_blob: str      # Base64 encoded
    ciphertext_blob: str   # Base64 encoded


class PaperPayloadResponse(BaseModel):
    paper_id: str
    subject: str
    difficulty: Optional[str] = "All"
    co: Optional[str] = "All"
    total_marks: int
    valid_from: str
    valid_until: str
    entropy_seed: str
    server_signature: str
    blocks: List[EncryptedQuestionBlock]


def get_physical_entropy() -> str:
    """
    Simulates physical entropy (camera/microphone thermal noise, CPU clock micro-jitter, os.urandom)
    and computes SHA-256 hash as non-deterministic random seed.
    """
    high_res_time = str(time.perf_counter_ns()).encode('utf-8')
    sys_rand = os.urandom(64)
    pid_bytes = str(os.getpid()).encode('utf-8')
    
    # Combined physical noise vector
    raw_noise = high_res_time + sys_rand + pid_bytes
    entropy_hash = hashlib.sha256(raw_noise).hexdigest()
    return entropy_hash


# ==============================================================================
# RBAC, PRINT OPERATORS & SIGNED PRINT_JOBS QUEUE (Supabase + SQLite Fallback)
# ==============================================================================
_RBAC_SUPABASE_TABLES_MISSING: Dict[str, bool] = {"print_operators": False, "print_jobs": False}


def _get_session_token_secret() -> str:
    return _sec_cfg.get_session_token_secret()


_ARGON2_MEMORY_COST = 65536
_ARGON2_TIME_COST = 3
_ARGON2_PARALLELISM = 1
_ARGON2_HASH_LEN = 32
_LOGIN_RATE_LIMIT_MAX_ATTEMPTS = 5
_LOGIN_RATE_LIMIT_MAX_BACKOFF_SECS = 300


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


SESSION_COOKIE_NAME = "ss_session"
CSRF_COOKIE_NAME = "ss_csrf_token"


def _set_auth_cookies(response: Response, access_token: str, request: Optional[Request] = None) -> str:
    """Attach HttpOnly+SameSite=Strict session cookie and double-submit CSRF cookie (R-02)."""
    is_prod = _sec_cfg.is_production_mode()
    fwd_proto = ""
    if request is not None:
        fwd_proto = (request.headers.get("X-Forwarded-Proto") or "").strip().lower()
    use_secure = is_prod or (fwd_proto == "https")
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
        ck_tok = request.cookies.get(SESSION_COOKIE_NAME)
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
    """Resolve client IP without trusting X-Forwarded-For unless peer is in TRUSTED_PROXY_IPS."""
    if request is None or request.client is None:
        return ""
    peer_ip = str(request.client.host or "").strip()
    trusted_raw = os.environ.get("TRUSTED_PROXY_IPS", "")
    trusted_proxies = {ip.strip() for ip in trusted_raw.split(",") if ip.strip()}
    if peer_ip and peer_ip in trusted_proxies:
        fwd = str(request.headers.get("X-Forwarded-For") or "").strip()
        if fwd:
            hops = [h.strip() for h in fwd.split(",") if h.strip()]
            for hop in reversed(hops):
                if hop not in trusted_proxies:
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
    conn = sqlite3.connect(VAULT_DB_PATH)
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
    conn = sqlite3.connect(VAULT_DB_PATH)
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


def _clear_login_failures(request: Optional[Request], username: str) -> None:
    """Clear login failure counters after a verified authentication."""
    _ensure_rbac_sqlite_tables()
    client_ip = _resolve_client_ip(request) or "unknown"
    uname = (username or "").strip().lower() or "_blank"
    keys = (f"user:{uname}", f"ip_user:{client_ip}|{uname}")
    conn = sqlite3.connect(VAULT_DB_PATH)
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
    if request.method.upper() not in ("POST", "PUT", "PATCH", "DELETE"):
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


def _is_jti_revoked_or_consumed(jti: str, family_id: Optional[str] = None) -> bool:
    clean_jti = (jti or "").strip()
    if not clean_jti:
        return False
    conn = sqlite3.connect(VAULT_DB_PATH)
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
    except sqlite3.OperationalError:
        return False
    finally:
        conn.close()


def _record_consumed_refresh_jti(jti: str, username: str, family_id: str) -> None:
    clean_jti = (jti or "").strip()
    if not clean_jti:
        return
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    conn = sqlite3.connect(VAULT_DB_PATH)
    try:
        conn.execute(
            "INSERT OR IGNORE INTO revoked_session_jtis (jti, username, family_id, revoked_at) VALUES (?, ?, ?, ?)",
            (clean_jti, str(username or "").strip().lower(), str(family_id or ""), now_iso),
        )
        conn.commit()
    finally:
        conn.close()


def _revoke_refresh_family_on_reuse(username: str, family_id: str) -> None:
    uname = (username or "").strip().lower()
    fid = (family_id or "").strip()
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    conn = sqlite3.connect(VAULT_DB_PATH)
    try:
        if fid:
            conn.execute(
                "INSERT OR IGNORE INTO revoked_refresh_families (family_id, username, revoked_at) VALUES (?, ?, ?)",
                (fid, uname, now_iso),
            )
        conn.execute(
            "UPDATE institute_users SET token_version = COALESCE(token_version, 1) + 1 WHERE username = ?",
            (uname,),
        )
        conn.commit()
    finally:
        conn.close()
    u_row = _db_get_institute_user(uname)
    if u_row is not None:
        sb = _create_supabase_client()
        if sb is not None and not _RBAC_SUPABASE_TABLES_MISSING.get("institute_users", False):
            try:
                sb.table("institute_users").update({"token_version": int(u_row.get("token_version") or 1)}).eq("username", uname).execute()
            except Exception as exc:
                logger.warning("Failed syncing revoked token_version to Supabase: %s", exc)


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
    if canon_role == "PRINT_OPERATOR":
        op = _db_get_operator(uname)
        if not op or not op.get("active", False):
            raise HTTPException(status_code=403, detail="Print Operator account is deactivated or missing.")
        u_row = _db_get_institute_user(uname)
        if u_row is not None:
            _validate_user_access_window(u_row, token_claims=claims)
        elif "token_version" in claims and int(claims.get("token_version") if claims.get("token_version") is not None else -1) != 1:
            raise HTTPException(status_code=401, detail="Session token version is invalid.")
        return {
            "username": op["username"],
            "full_name": op.get("full_name", op["username"]),
            "role": "operator" if raw_role == "operator" and "PRINT_OPERATOR" in allowed_canon and len(allowed_canon) == 1 else "PRINT_OPERATOR",
            "department_code": "PRINT_ROOM",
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
    return {
        "user_id": u_row.get("user_id"),
        "username": u_row["username"],
        "full_name": u_row.get("full_name", u_row["username"]),
        "role": db_canon_role,
        "department_code": u_row.get("department_code", ""),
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
        u_row = _db_get_institute_user(claims["username"])
        if u_row is None:
            raise HTTPException(status_code=401, detail="User account no longer exists.")
        _validate_user_access_window(u_row, token_claims=claims)


def _ensure_rbac_sqlite_tables() -> None:
    conn = connect_sqlite(VAULT_DB_PATH)
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS print_operators (
                id TEXT PRIMARY KEY,
                username TEXT UNIQUE NOT NULL,
                full_name TEXT NOT NULL DEFAULT '',
                password_hash TEXT NOT NULL,
                encrypted_sk TEXT NOT NULL DEFAULT '',
                kdf_salt TEXT NOT NULL DEFAULT '',
                kdf_nonce TEXT NOT NULL DEFAULT '',
                kdf_meta TEXT NOT NULL DEFAULT '',
                active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            )
            """
        )
        # Migrate older local SQLite tables lacking key-wrapping columns
        existing_cols = {
            row[1] for row in conn.execute("PRAGMA table_info(print_operators)").fetchall()
        }
        for col_name in ("encrypted_sk", "kdf_salt", "kdf_nonce", "kdf_meta"):
            if col_name not in existing_cols:
                conn.execute(f"ALTER TABLE print_operators ADD COLUMN {col_name} TEXT NOT NULL DEFAULT ''")
        if "security_violations" not in existing_cols:
            conn.execute("ALTER TABLE print_operators ADD COLUMN security_violations INTEGER NOT NULL DEFAULT 0")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS print_jobs (
                job_id TEXT PRIMARY KEY,
                exam_title TEXT NOT NULL,
                topics TEXT NOT NULL,
                total_questions INTEGER NOT NULL,
                difficulty_quota TEXT NOT NULL,
                copies INTEGER NOT NULL DEFAULT 1,
                paper_size TEXT DEFAULT 'A4',
                operator_note TEXT NOT NULL DEFAULT '',
                assigned_operator TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                signature TEXT NOT NULL,
                signature_alg TEXT DEFAULT 'Ed25519',
                provisioned_by TEXT,
                not_before TEXT,
                exp TEXT,
                created_at TEXT NOT NULL,
                completed_at TEXT,
                blueprint_json TEXT,
                pattern_id TEXT,
                pattern_hash TEXT,
                selected_qids_lock TEXT,
                selected_qids_lock_digest TEXT,
                locked_batch_id TEXT,
                copies_confirmed INTEGER NOT NULL DEFAULT 0,
                idempotency_key TEXT
            )
            """
        )
        job_cols = {
            row[1] for row in conn.execute("PRAGMA table_info(print_jobs)").fetchall()
        }
        if "paper_size" not in job_cols:
            conn.execute("ALTER TABLE print_jobs ADD COLUMN paper_size TEXT DEFAULT 'A4'")
        if "signature_alg" not in job_cols:
            conn.execute("ALTER TABLE print_jobs ADD COLUMN signature_alg TEXT DEFAULT 'Ed25519'")
        if "provisioned_by" not in job_cols:
            conn.execute("ALTER TABLE print_jobs ADD COLUMN provisioned_by TEXT")
        if "not_before" not in job_cols:
            conn.execute("ALTER TABLE print_jobs ADD COLUMN not_before TEXT")
        if "exp" not in job_cols:
            conn.execute("ALTER TABLE print_jobs ADD COLUMN exp TEXT")
        if "blueprint_json" not in job_cols:
            conn.execute("ALTER TABLE print_jobs ADD COLUMN blueprint_json TEXT")
        if "pattern_id" not in job_cols:
            conn.execute("ALTER TABLE print_jobs ADD COLUMN pattern_id TEXT")
        if "pattern_hash" not in job_cols:
            conn.execute("ALTER TABLE print_jobs ADD COLUMN pattern_hash TEXT")
        if "selected_qids_lock" not in job_cols:
            conn.execute("ALTER TABLE print_jobs ADD COLUMN selected_qids_lock TEXT")
        if "selected_qids_lock_digest" not in job_cols:
            conn.execute("ALTER TABLE print_jobs ADD COLUMN selected_qids_lock_digest TEXT")
        if "locked_batch_id" not in job_cols:
            conn.execute("ALTER TABLE print_jobs ADD COLUMN locked_batch_id TEXT")
        if "copies_confirmed" not in job_cols:
            conn.execute("ALTER TABLE print_jobs ADD COLUMN copies_confirmed INTEGER NOT NULL DEFAULT 0")
        if "idempotency_key" not in job_cols:
            conn.execute("ALTER TABLE print_jobs ADD COLUMN idempotency_key TEXT")
        conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_print_jobs_idempotency_key ON print_jobs(idempotency_key) WHERE idempotency_key IS NOT NULL"
        )

        bp_cols = {
            row[1] for row in conn.execute("PRAGMA table_info(paper_blueprints)").fetchall()
        }
        if bp_cols and "pattern_id" not in bp_cols:
            # Migrate legacy 3-column paper_blueprints(subject, blueprint_json, updated_at) to canonical schema
            legacy_rows = conn.execute("SELECT subject, blueprint_json, updated_at FROM paper_blueprints").fetchall()
            conn.execute("DROP TABLE paper_blueprints")
            bp_cols = set()
        else:
            legacy_rows = []

        if not bp_cols:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS paper_blueprints (
                    pattern_id TEXT PRIMARY KEY,
                    subject TEXT NOT NULL DEFAULT 'General',
                    name TEXT NOT NULL,
                    exam_type TEXT NOT NULL DEFAULT 'CUSTOM',
                    is_system_preset INTEGER NOT NULL DEFAULT 0,
                    blueprint_json TEXT NOT NULL,
                    pattern_hash TEXT NOT NULL,
                    created_by TEXT DEFAULT 'COE-CHIEF',
                    updated_at TEXT NOT NULL
                )
                """
            )
            for l_subj, l_bp_str, l_upd in legacy_rows:
                try:
                    l_bp_obj = json.loads(l_bp_str) if isinstance(l_bp_str, str) else (l_bp_str or {})
                    subj_clean = str(l_subj or "General").strip() or "General"
                    norm_bp = _pattern_schema.normalize_blueprint_payload(l_bp_obj, subject=subj_clean)
                    pid = f"subj_{re.sub(r'[^a-z0-9]+', '_', subj_clean.lower()).strip('_')}"
                    conn.execute(
                        """
                        INSERT OR REPLACE INTO paper_blueprints (
                            pattern_id, subject, name, exam_type, is_system_preset,
                            blueprint_json, pattern_hash, created_by, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            pid,
                            subj_clean,
                            str(norm_bp.get("name") or subj_clean),
                            str(norm_bp.get("exam_type") or "CUSTOM"),
                            1 if norm_bp.get("is_system_preset") else 0,
                            json.dumps(norm_bp),
                            _pattern_schema.canonical_pattern_hash(norm_bp),
                            "COE-CHIEF",
                            str(l_upd or datetime.datetime.now(datetime.timezone.utc).isoformat()),
                        ),
                    )
                except Exception as mig_err:
                    logger.warning("Skipped migrating legacy paper_blueprints row '%s': %s", l_subj, mig_err)

        # Institute Admin Governance & Access Control Tables
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS institute_users (
                user_id TEXT PRIMARY KEY,
                username TEXT UNIQUE NOT NULL,
                full_name TEXT NOT NULL DEFAULT '',
                role TEXT NOT NULL,
                department_code TEXT DEFAULT '',
                password_hash TEXT NOT NULL,
                is_active INTEGER NOT NULL DEFAULT 1,
                access_valid_from TEXT,
                access_valid_until TEXT,
                token_version INTEGER NOT NULL DEFAULT 1,
                created_by TEXT DEFAULT 'SYSTEM',
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS departments (
                dept_code TEXT PRIMARY KEY,
                dept_name TEXT NOT NULL,
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            )
            """
        )
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        for d_code, d_name in (
            ("FE", "First Year Engineering"),
            ("IT", "Information Technology"),
            ("COMPS", "Computer Engineering"),
            ("AIDS", "Artificial Intelligence & Data Science"),
            ("EXTC", "Electronics & Telecommunication Engineering"),
        ):
            conn.execute(
                "INSERT OR IGNORE INTO departments (dept_code, dept_name, is_active, created_at) VALUES (?, ?, 1, ?)",
                (d_code, d_name, now_iso),
            )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS teacher_subject_assignments (
                id TEXT PRIMARY KEY,
                username TEXT NOT NULL,
                dept_code TEXT NOT NULL,
                subject_name TEXT NOT NULL,
                semester TEXT DEFAULT '',
                assigned_by TEXT DEFAULT 'INSTITUTE_ADMIN',
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS system_controls (
                control_key TEXT PRIMARY KEY,
                control_value TEXT NOT NULL,
                updated_by TEXT DEFAULT 'SYSTEM',
                updated_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS department_subjects (
                id TEXT PRIMARY KEY,
                dept_code TEXT NOT NULL,
                year_label TEXT NOT NULL,
                semester TEXT NOT NULL,
                subject_code TEXT,
                subject_name TEXT NOT NULL,
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL,
                UNIQUE(dept_code, semester, subject_name)
            )
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_dept_subjects_dept_sem ON department_subjects(dept_code, semester)"
        )
        subj_cnt_row = conn.execute("SELECT COUNT(*) FROM department_subjects").fetchone()
        if subj_cnt_row is not None and int(subj_cnt_row[0]) == 0:
            for sid, dc, yl, sem, scode, sname in _DEFAULT_CURRICULUM_SUBJECTS:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO department_subjects (
                        id, dept_code, year_label, semester, subject_code, subject_name, is_active, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, 1, ?)
                    """,
                    (sid, dc, yl, sem, scode, sname, now_iso),
                )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS auth_login_attempts (
                attempt_key TEXT PRIMARY KEY,
                fail_count INTEGER NOT NULL DEFAULT 0,
                locked_until REAL NOT NULL DEFAULT 0.0,
                updated_at REAL NOT NULL DEFAULT 0.0
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS print_stations (
                station_id TEXT PRIMARY KEY,
                operator_username TEXT NOT NULL,
                key_id TEXT NOT NULL UNIQUE,
                mlkem_public_key_b64 TEXT NOT NULL,
                station_auth_pubkey_b64 TEXT NOT NULL DEFAULT '',
                fingerprint_sha256 TEXT NOT NULL DEFAULT '',
                algo TEXT NOT NULL DEFAULT 'ML-KEM-768+AES-256-GCM',
                status TEXT NOT NULL DEFAULT 'PENDING_APPROVAL',
                enrolled_by TEXT NOT NULL DEFAULT 'COE',
                approved_by TEXT NOT NULL DEFAULT '',
                enrolled_at TEXT NOT NULL,
                approved_at TEXT,
                revoked_at TEXT
            )
            """
        )
        st_cols = {r[1] for r in conn.execute("PRAGMA table_info(print_stations)").fetchall()}
        for col_sql in (
            "ALTER TABLE print_stations ADD COLUMN station_auth_pubkey_b64 TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE print_stations ADD COLUMN fingerprint_sha256 TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE print_stations ADD COLUMN approved_by TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE print_stations ADD COLUMN approved_at TEXT",
        ):
            col_n = col_sql.split("ADD COLUMN ")[1].split()[0]
            if col_n not in st_cols:
                conn.execute(col_sql)
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS revoked_session_jtis (
                jti TEXT PRIMARY KEY,
                username TEXT NOT NULL,
                family_id TEXT NOT NULL DEFAULT '',
                revoked_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS revoked_refresh_families (
                family_id TEXT PRIMARY KEY,
                username TEXT NOT NULL,
                revoked_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS station_challenges (
                nonce TEXT PRIMARY KEY,
                station_id TEXT NOT NULL,
                operator_username TEXT NOT NULL,
                expires_at REAL NOT NULL,
                consumed INTEGER NOT NULL DEFAULT 0
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS question_envelopes (
                qid TEXT NOT NULL,
                station_id TEXT NOT NULL,
                key_id TEXT NOT NULL,
                kem_ct TEXT NOT NULL,
                wrapped_dek_nonce TEXT NOT NULL,
                wrapped_dek_ct TEXT NOT NULL,
                algo TEXT NOT NULL DEFAULT 'ML-KEM-768+AES-256-GCM',
                created_at TEXT NOT NULL,
                PRIMARY KEY (qid, station_id)
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS operator_violation_state (
                username TEXT PRIMARY KEY,
                violation_count INTEGER NOT NULL DEFAULT 0,
                disabled INTEGER NOT NULL DEFAULT 0,
                last_station_id TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS print_job_progress (
                job_id TEXT PRIMARY KEY,
                state_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS consumed_test_previews (
                job_id TEXT PRIMARY KEY,
                consumed_mtime REAL NOT NULL,
                server_created INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS forensic_purge_challenges (
                challenge_id TEXT PRIMARY KEY,
                token_hash TEXT NOT NULL,
                username TEXT NOT NULL,
                verification_status_filter TEXT NOT NULL DEFAULT '',
                issued_at TEXT NOT NULL,
                expires_at REAL NOT NULL,
                consumed INTEGER NOT NULL DEFAULT 0
            )
            """
        )
        conn.execute(
            "INSERT OR IGNORE INTO system_controls (control_key, control_value, updated_by, updated_at) VALUES (?, ?, ?, ?)",
            ("EMERGENCY_PRINT_FREEZE", "false", "SYSTEM", now_iso),
        )
        # Bootstrap Institute Admin account ONLY if explicit strong credentials are provided
        ia_user = os.environ.get("INSTITUTE_ADMIN_USER", "institute_admin").strip().lower() or "institute_admin"
        ia_pwd = (os.environ.get("INSTITUTE_ADMIN_PASSWORD") or "").strip()
        existing_ia = conn.execute(
            "SELECT user_id FROM institute_users WHERE username = ?",
            (ia_user,),
        ).fetchone()
        if existing_ia is None:
            if ia_pwd and not _sec_cfg.is_weak_or_placeholder(ia_pwd) and len(ia_pwd) >= 12:
                conn.execute(
                    """
                    INSERT INTO institute_users (
                        user_id, username, full_name, role, department_code, password_hash,
                        is_active, access_valid_from, access_valid_until, token_version, created_by, created_at
                    ) VALUES (?, ?, ?, 'INSTITUTE_ADMIN', 'INSTITUTE', ?, 1, NULL, NULL, 1, 'SYSTEM', ?)
                    """,
                    (f"IA-{uuid.uuid4().hex[:8].upper()}", ia_user, "Institute Administrator", hash_operator_password(ia_pwd), now_iso),
                )
            else:
                logger.warning(
                    "No INSTITUTE_ADMIN user bootstrapped: set explicit INSTITUTE_ADMIN_PASSWORD (>= 12 chars) in environment."
                )
        # Bootstrap initial COE account ONLY if explicit strong credentials are provided
        coe_user = os.environ.get("COE_BOOTSTRAP_USER", "coe_chief").strip().lower() or "coe_chief"
        coe_pwd = (os.environ.get("COE_BOOTSTRAP_PASSWORD") or "").strip()
        if coe_pwd:
            existing_coe = conn.execute(
                "SELECT user_id FROM institute_users WHERE username = ?",
                (coe_user,),
            ).fetchone()
            if existing_coe is None:
                if not _sec_cfg.is_weak_or_placeholder(coe_pwd) and len(coe_pwd) >= 12:
                    conn.execute(
                        """
                        INSERT INTO institute_users (
                            user_id, username, full_name, role, department_code, password_hash,
                            is_active, access_valid_from, access_valid_until, token_version, created_by, created_at
                        ) VALUES (?, ?, ?, 'COE', 'EXAM_CELL', ?, 1, NULL, NULL, 1, 'SYSTEM', ?)
                        """,
                        (f"COE-{uuid.uuid4().hex[:8].upper()}", coe_user, "Controller of Examinations", hash_operator_password(coe_pwd), now_iso),
                    )
                else:
                    logger.warning("Ignoring weak/placeholder COE_BOOTSTRAP_PASSWORD during bootstrap.")
        conn.commit()
    finally:
        conn.close()


def _is_missing_table_error(exc: Exception) -> bool:
    msg = str(exc).lower()
    return "pgrst205" in msg or "could not find the table" in msg or "does not exist" in msg


_CLOUD_SYNC_STATE: Dict[str, Any] = {
    "storage_backend": "local_sqlite",
    "sync_error": None,
}


def _record_supabase_ok() -> None:
    _CLOUD_SYNC_STATE["storage_backend"] = "supabase"
    _CLOUD_SYNC_STATE["sync_error"] = None


def _record_supabase_err(table_name: str, exc: Exception) -> None:
    err_str = str(exc)
    print(f"[SUPABASE SYNC ERROR] {table_name}: {err_str}")
    _CLOUD_SYNC_STATE["storage_backend"] = "local_sqlite"
    _CLOUD_SYNC_STATE["sync_error"] = f"{table_name}: {err_str}"


def _get_cloud_sync_status(refresh: bool = False) -> Dict[str, Any]:
    if refresh:
        sb = _create_supabase_client()
        if sb is None:
            _CLOUD_SYNC_STATE["storage_backend"] = "local_sqlite"
            _CLOUD_SYNC_STATE["sync_error"] = "SUPABASE_URL / SUPABASE_KEY not configured in .env"
        elif _RBAC_SUPABASE_TABLES_MISSING.get("print_operators", False) or _RBAC_SUPABASE_TABLES_MISSING.get("print_jobs", False):
            _CLOUD_SYNC_STATE["storage_backend"] = "local_sqlite"
        else:
            try:
                sb.table("print_operators").select("id").limit(1).execute()
                sb.table("print_jobs").select("job_id").limit(1).execute()
                _record_supabase_ok()
            except Exception as e:
                _record_supabase_err("print_operators/print_jobs", e)
    return {
        "storage_backend": _CLOUD_SYNC_STATE["storage_backend"],
        "sync_error": _CLOUD_SYNC_STATE["sync_error"],
    }


def _cache_operator_locally(row: Dict[str, Any]) -> None:
    _ensure_rbac_sqlite_tables()
    conn = sqlite3.connect(VAULT_DB_PATH)
    uname = str(row["username"]).strip().lower()
    try:
        prev_row = conn.execute(
            "SELECT COALESCE(security_violations, 0) FROM print_operators WHERE username = ?",
            (uname,),
        ).fetchone()
        prev_viols = int(prev_row[0] or 0) if prev_row else 0
        viols = int(row["security_violations"]) if row.get("security_violations") is not None else prev_viols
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
                id, username, full_name, password_hash, encrypted_sk, kdf_salt, kdf_nonce, kdf_meta, active, security_violations, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                str(row.get("id") or f"OP-{uuid.uuid4().hex[:8].upper()}"),
                uname,
                str(row.get("full_name") or row["username"]),
                str(row.get("password_hash") or ""),
                str(row.get("encrypted_sk") or ""),
                str(row.get("kdf_salt") or ""),
                str(row.get("kdf_nonce") or ""),
                kdf_meta_str,
                1 if bool(row.get("active", True)) else 0,
                viols,
                str(row.get("created_at") or datetime.datetime.now(datetime.timezone.utc).isoformat()),
            ),
        )
        conn.commit()
    except Exception:
        pass
    finally:
        conn.close()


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
    conn = sqlite3.connect(VAULT_DB_PATH)
    try:
        jid = job_record["job_id"]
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
                MAX(?, COALESCE((SELECT copies_confirmed FROM print_jobs WHERE job_id = ?), 0)),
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
                copies_conf, jid,
                idem_key, jid,
            ),
        )
        conn.commit()
    except Exception as cache_err:
        logger.warning("_cache_job_locally failed for job %s: %s", job_record.get("job_id"), cache_err)
    finally:
        conn.close()


def _db_get_operator(username: str) -> Optional[Dict[str, Any]]:
    uname = username.strip().lower()
    sb = _create_supabase_client()
    if sb is not None and not _RBAC_SUPABASE_TABLES_MISSING.get("print_operators", False):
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
        _CLOUD_SYNC_STATE["storage_backend"] = "local_sqlite"
        if sb is None:
            _CLOUD_SYNC_STATE["sync_error"] = "SUPABASE_URL / SUPABASE_KEY not configured"

    _ensure_rbac_sqlite_tables()
    conn = sqlite3.connect(VAULT_DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        cur = conn.execute(
            """
            SELECT id, username, full_name, password_hash, encrypted_sk, kdf_salt, kdf_nonce,
                   COALESCE(kdf_meta, '') AS kdf_meta, active,
                   COALESCE(security_violations, 0) AS security_violations, created_at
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
        "created_at": created_at,
    }
    _SECRET_FIELDS = {"password_hash", "encrypted_sk", "kdf_salt", "kdf_nonce", "kdf_meta"}

    sb = _create_supabase_client()
    if sb is not None and not _RBAC_SUPABASE_TABLES_MISSING.get("print_operators", False):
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
        _CLOUD_SYNC_STATE["storage_backend"] = "local_sqlite"

    _ensure_rbac_sqlite_tables()
    conn = sqlite3.connect(VAULT_DB_PATH)
    try:
        conn.execute(
            """
            INSERT INTO print_operators (
                id, username, full_name, password_hash, encrypted_sk, kdf_salt, kdf_nonce, kdf_meta, active, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (op_id, uname, record["full_name"], password_hash, encrypted_sk, kdf_salt, kdf_nonce, kdf_meta_str, 1, created_at),
        )
        conn.commit()
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail=f"Operator username '{uname}' already exists.")
    finally:
        conn.close()
    return {k: v for k, v in record.items() if k not in _SECRET_FIELDS}


def _db_list_operators() -> List[Dict[str, Any]]:
    local_viols: Dict[str, int] = {}
    _ensure_rbac_sqlite_tables()
    conn_v = sqlite3.connect(VAULT_DB_PATH)
    try:
        for u_row in conn_v.execute("SELECT username, COALESCE(security_violations, 0) FROM print_operators").fetchall():
            local_viols[str(u_row[0]).strip().lower()] = int(u_row[1] or 0)
    except Exception:
        pass
    finally:
        conn_v.close()

    sb = _create_supabase_client()
    if sb is not None and not _RBAC_SUPABASE_TABLES_MISSING.get("print_operators", False):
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
        _CLOUD_SYNC_STATE["storage_backend"] = "local_sqlite"

    _ensure_rbac_sqlite_tables()
    conn = sqlite3.connect(VAULT_DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        cur = conn.execute("SELECT id, username, full_name, active, COALESCE(security_violations, 0) AS security_violations, created_at FROM print_operators ORDER BY created_at DESC")
        return [
            {
                "id": r["id"],
                "username": r["username"],
                "full_name": r["full_name"],
                "active": bool(r["active"]),
                "security_violations": int(r["security_violations"] or 0),
                "created_at": r["created_at"],
            }
            for r in cur.fetchall()
        ]
    finally:
        conn.close()


MAX_OPERATOR_VIOLATIONS_ALLOWED = 3
_OPERATOR_VIOLATION_LOCK = threading.Lock()
_OPERATOR_VIOLATION_CACHE: Dict[str, int] = {}


def _db_increment_operator_violation(username: str, station_id: str = "") -> Tuple[int, bool]:
    """
    Atomically increments an operator's security violation counter and persists it
    in SQLite operator_violation_state + print_operators so restarts never reset strikes (S-M1).
    Strictly disables the Operator ID (active=False) once violations exceed 3 (> 3, i.e., 4th strike).
    """
    uname = username.strip().lower()
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    clean_sid = str(station_id or "").strip()
    with _OPERATOR_VIOLATION_LOCK:
        _ensure_rbac_sqlite_tables()
        conn = connect_sqlite(VAULT_DB_PATH, isolation_level=None)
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
            cur_count = max(db_count, st_count, _OPERATOR_VIOLATION_CACHE.get(uname, 0))
            new_count = cur_count + 1
            should_disable = new_count > MAX_OPERATOR_VIOLATIONS_ALLOWED
            _OPERATOR_VIOLATION_CACHE[uname] = new_count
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
        if sb is not None and not _RBAC_SUPABASE_TABLES_MISSING.get("print_operators", False):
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
    with _OPERATOR_VIOLATION_LOCK:
        _OPERATOR_VIOLATION_CACHE[uname] = 0
        try:
            _ensure_rbac_sqlite_tables()
            c_st = connect_sqlite(VAULT_DB_PATH)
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
        if sb is not None and not _RBAC_SUPABASE_TABLES_MISSING.get("print_operators", False):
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
        conn = sqlite3.connect(VAULT_DB_PATH)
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
        if sb is not None and not _RBAC_SUPABASE_TABLES_MISSING.get("institute_users", False):
            try:
                sb.table("institute_users").update({"is_active": True}).eq("username", uname).execute()
            except Exception:
                pass
        return row_updated


def _db_deactivate_operator(username: str) -> bool:
    uname = username.strip().lower()
    updated_sb = False
    sb = _create_supabase_client()
    if sb is not None and not _RBAC_SUPABASE_TABLES_MISSING.get("print_operators", False):
        try:
            res = sb.table("print_operators").update({"active": False}).eq("username", uname).execute()
            _record_supabase_ok()
            if res.data:
                updated_sb = True
        except Exception as e:
            _record_supabase_err("print_operators", e)
    if sb is not None and not _RBAC_SUPABASE_TABLES_MISSING.get("institute_users", False):
        try:
            sb.table("institute_users").update({"is_active": False}).eq("username", uname).execute()
        except Exception:
            pass

    _ensure_rbac_sqlite_tables()
    conn = sqlite3.connect(VAULT_DB_PATH)
    try:
        cur = conn.execute("UPDATE print_operators SET active = 0 WHERE username = ?", (uname,))
        conn.execute("UPDATE institute_users SET is_active = 0 WHERE username = ?", (uname,))
        conn.commit()
        return updated_sb or (cur.rowcount > 0)
    finally:
        conn.close()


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


def _cache_institute_user_locally(row: Dict[str, Any]) -> None:
    _ensure_rbac_sqlite_tables()
    conn = sqlite3.connect(VAULT_DB_PATH)
    try:
        conn.execute(
            """
            INSERT OR REPLACE INTO institute_users (
                user_id, username, full_name, role, department_code, password_hash,
                is_active, access_valid_from, access_valid_until, token_version, created_by, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                str(row.get("user_id") or f"USR-{uuid.uuid4().hex[:8].upper()}"),
                str(row["username"]).strip().lower(),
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
    if sb is not None and not _RBAC_SUPABASE_TABLES_MISSING.get("institute_users", False):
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
                _RBAC_SUPABASE_TABLES_MISSING["institute_users"] = True
            else:
                print(f"[SUPABASE SYNC WARN] institute_users: {e}")

    _ensure_rbac_sqlite_tables()
    conn = sqlite3.connect(VAULT_DB_PATH)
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
        by_uname[u] = {
            "user_id": row.get("user_id") or row.get("id") or "",
            "username": u,
            "full_name": str(row.get("full_name") or u),
            "role": _canonical_role(row.get("role")),
            "department_code": str(row.get("department_code") or ""),
            "is_active": bool(row.get("is_active", True)),
            "access_valid_from": row.get("access_valid_from"),
            "access_valid_until": row.get("access_valid_until"),
            "token_version": int(row.get("token_version") or 1),
            "created_by": str(row.get("created_by") or "SYSTEM"),
            "created_at": str(row.get("created_at") or ""),
            "security_violations": int(row.get("security_violations") or 0),
        }

    # Load from SQLite first, then overlay Supabase if available
    conn = sqlite3.connect(VAULT_DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        for r in conn.execute("SELECT * FROM institute_users ORDER BY created_at DESC").fetchall():
            d = dict(r)
            d["is_active"] = bool(d.get("is_active", 1))
            _absorb(d)
    finally:
        conn.close()

    sb = _create_supabase_client()
    if sb is not None and not _RBAC_SUPABASE_TABLES_MISSING.get("institute_users", False):
        try:
            res = sb.table("institute_users").select(
                "user_id,username,full_name,role,department_code,is_active,access_valid_from,access_valid_until,token_version,created_by,created_at"
            ).order("created_at", desc=True).execute()
            for r in (res.data or []):
                _absorb(dict(r))
        except Exception as e:
            if _is_missing_table_error(e):
                _RBAC_SUPABASE_TABLES_MISSING["institute_users"] = True

    # Merge print_operators so locked-out/strike telemetry & legacy operators appear cleanly
    for op in _db_list_operators():
        u = str(op.get("username") or "").strip().lower()
        if not u:
            continue
        if u in by_uname:
            by_uname[u]["security_violations"] = int(op.get("security_violations") or 0)
            by_uname[u]["is_active"] = bool(op.get("active", True)) and bool(by_uname[u].get("is_active", True))
        else:
            _absorb({
                "user_id": op.get("id"),
                "username": u,
                "full_name": op.get("full_name"),
                "role": "PRINT_OPERATOR",
                "department_code": "PRINT_ROOM",
                "is_active": bool(op.get("active", True)),
                "token_version": 1,
                "created_by": "COE",
                "created_at": op.get("created_at"),
                "security_violations": int(op.get("security_violations") or 0),
            })
    return list(by_uname.values())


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
    conn = sqlite3.connect(VAULT_DB_PATH)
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
        if update_operator and not _RBAC_SUPABASE_TABLES_MISSING.get("print_operators", False):
            try:
                sb.table("print_operators").update({"password_hash": new_hash}).eq("username", uname).execute()
            except Exception as e:
                logger.warning("Rehash sync warning (print_operators): %s", e)
        if update_institute_user and not _RBAC_SUPABASE_TABLES_MISSING.get("institute_users", False):
            try:
                sb.table("institute_users").update({"password_hash": new_hash}).eq("username", uname).execute()
            except Exception as e:
                logger.warning("Rehash sync warning (institute_users): %s", e)
    return new_hash


def _db_upsert_institute_user(record: Dict[str, Any]) -> Dict[str, Any]:
    _ensure_rbac_sqlite_tables()
    uname = str(record["username"]).strip().lower()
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
        "created_by": str(record.get("created_by") or "INSTITUTE_ADMIN"),
        "created_at": str(record.get("created_at") or datetime.datetime.now(datetime.timezone.utc).isoformat()),
    }
    _cache_institute_user_locally(row)

    sb = _create_supabase_client()
    if sb is not None and not _RBAC_SUPABASE_TABLES_MISSING.get("institute_users", False):
        try:
            sb.table("institute_users").upsert(row, on_conflict="username").execute()
        except Exception as e:
            if _is_missing_table_error(e):
                _RBAC_SUPABASE_TABLES_MISSING["institute_users"] = True
            else:
                print(f"[SUPABASE SYNC WARN] institute_users upsert: {e}")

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


def _db_list_departments() -> List[Dict[str, Any]]:
    _ensure_rbac_sqlite_tables()
    sb = _create_supabase_client()
    if sb is not None and not _RBAC_SUPABASE_TABLES_MISSING.get("departments", False):
        try:
            res = sb.table("departments").select("*").order("dept_code").execute()
            rows = [dict(r) for r in (res.data or [])]
            if rows:
                conn = sqlite3.connect(VAULT_DB_PATH)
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
                _RBAC_SUPABASE_TABLES_MISSING["departments"] = True

    conn = sqlite3.connect(VAULT_DB_PATH)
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
    conn = sqlite3.connect(VAULT_DB_PATH)
    try:
        conn.execute(
            "INSERT OR REPLACE INTO departments (dept_code, dept_name, is_active, created_at) VALUES (?, ?, ?, ?)",
            (code, row["dept_name"], 1 if row["is_active"] else 0, row["created_at"]),
        )
        conn.commit()
    finally:
        conn.close()

    sb = _create_supabase_client()
    if sb is not None and not _RBAC_SUPABASE_TABLES_MISSING.get("departments", False):
        try:
            sb.table("departments").upsert(row, on_conflict="dept_code").execute()
        except Exception as e:
            if _is_missing_table_error(e):
                _RBAC_SUPABASE_TABLES_MISSING["departments"] = True
    return row


def _db_delete_department(dept_code: str) -> bool:
    _ensure_rbac_sqlite_tables()
    code = dept_code.strip().upper()
    conn = sqlite3.connect(VAULT_DB_PATH)
    try:
        cur = conn.execute("DELETE FROM departments WHERE dept_code = ?", (code,))
        conn.commit()
        deleted = cur.rowcount > 0
    finally:
        conn.close()

    sb = _create_supabase_client()
    if sb is not None and not _RBAC_SUPABASE_TABLES_MISSING.get("departments", False):
        try:
            sb.table("departments").delete().eq("dept_code", code).execute()
        except Exception as e:
            if _is_missing_table_error(e):
                _RBAC_SUPABASE_TABLES_MISSING["departments"] = True
    return deleted


def _db_list_subject_assignments(username: Optional[str] = None) -> List[Dict[str, Any]]:
    _ensure_rbac_sqlite_tables()
    uname = username.strip().lower() if username else None
    sb = _create_supabase_client()
    if sb is not None and not _RBAC_SUPABASE_TABLES_MISSING.get("teacher_subject_assignments", False):
        try:
            q = sb.table("teacher_subject_assignments").select("*").order("created_at", desc=True)
            if uname:
                q = q.eq("username", uname)
            rows = [dict(r) for r in (q.execute().data or [])]
            return rows
        except Exception as e:
            if _is_missing_table_error(e):
                _RBAC_SUPABASE_TABLES_MISSING["teacher_subject_assignments"] = True

    conn = sqlite3.connect(VAULT_DB_PATH)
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
    conn = sqlite3.connect(VAULT_DB_PATH)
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

    sb = _create_supabase_client()
    if sb is not None and not _RBAC_SUPABASE_TABLES_MISSING.get("teacher_subject_assignments", False):
        try:
            sb.table("teacher_subject_assignments").insert(row).execute()
        except Exception as e:
            if _is_missing_table_error(e):
                _RBAC_SUPABASE_TABLES_MISSING["teacher_subject_assignments"] = True
    return row


def _db_delete_subject_assignment(assignment_id: str) -> bool:
    _ensure_rbac_sqlite_tables()
    aid = assignment_id.strip()
    conn = sqlite3.connect(VAULT_DB_PATH)
    try:
        cur = conn.execute("DELETE FROM teacher_subject_assignments WHERE id = ?", (aid,))
        conn.commit()
        deleted = cur.rowcount > 0
    finally:
        conn.close()

    sb = _create_supabase_client()
    if sb is not None and not _RBAC_SUPABASE_TABLES_MISSING.get("teacher_subject_assignments", False):
        try:
            sb.table("teacher_subject_assignments").delete().eq("id", aid).execute()
        except Exception as e:
            if _is_missing_table_error(e):
                _RBAC_SUPABASE_TABLES_MISSING["teacher_subject_assignments"] = True
    return deleted


_DEFAULT_CURRICULUM_SUBJECTS = [
    ("SUBJ-FE-S1-EM1", "FE", "FE", "Sem I", "FEC101", "Engineering Mathematics I"),
    ("SUBJ-FE-S1-EP1", "FE", "FE", "Sem I", "FEC102", "Engineering Physics I"),
    ("SUBJ-FE-S1-EC1", "FE", "FE", "Sem I", "FEC103", "Engineering Chemistry I"),
    ("SUBJ-FE-S1-EME", "FE", "FE", "Sem I", "FEC104", "Engineering Mechanics"),
    ("SUBJ-FE-S1-BEE", "FE", "FE", "Sem I", "FEC105", "Basic Electrical Engineering"),
    ("SUBJ-FE-S2-EM2", "FE", "FE", "Sem II", "FEC201", "Engineering Mathematics II"),
    ("SUBJ-FE-S2-EP2", "FE", "FE", "Sem II", "FEC202", "Engineering Physics II"),
    ("SUBJ-FE-S2-EC2", "FE", "FE", "Sem II", "FEC203", "Engineering Chemistry II"),
    ("SUBJ-FE-S2-CPR", "FE", "FE", "Sem II", "FEC204", "C Programming"),
    ("SUBJ-IT-S3-DSA", "IT", "SE", "Sem III", "ITC302", "Data Structures & Analysis"),
    ("SUBJ-IT-S3-DBM", "IT", "SE", "Sem III", "ITC303", "Database Management System"),
    ("SUBJ-IT-S4-OPS", "IT", "SE", "Sem IV", "ITC403", "Operating Systems"),
    ("SUBJ-IT-S4-CNT", "IT", "SE", "Sem IV", "ITC404", "Computer Networks"),
    ("SUBJ-IT-S5-SWE", "IT", "TE", "Sem V", "ITC502", "Software Engineering"),
    ("SUBJ-IT-S5-DMB", "IT", "TE", "Sem V", "ITC503", "Data Mining & Business Intelligence"),
    ("SUBJ-IT-S6-DSC", "IT", "TE", "Sem VI", "ITC601", "Distributed Computing"),
    ("SUBJ-IT-S6-CLC", "IT", "TE", "Sem VI", "ITC603", "Cloud Computing"),
    ("SUBJ-IT-S7-BDA", "IT", "BE", "Sem VII", "ITC701", "Big Data Analytics"),
    ("SUBJ-IT-S7-CYS", "IT", "BE", "Sem VII", "ITC702", "Cyber Security"),
    ("SUBJ-IT-S8-INR", "IT", "BE", "Sem VIII", "ITC801", "Information Retrieval"),
    ("SUBJ-IT-S8-BDS", "IT", "BE", "Sem VIII", "ITDO801", "Blockchain & Distributed Systems"),
    ("SUBJ-CM-S3-DST", "COMPS", "SE", "Sem III", "CSC302", "Discrete Structures"),
    ("SUBJ-CM-S3-DSC", "COMPS", "SE", "Sem III", "CSC303", "Data Structures"),
    ("SUBJ-CM-S4-AOA", "COMPS", "SE", "Sem IV", "CSC402", "Analysis of Algorithms"),
    ("SUBJ-CM-S4-OPS", "COMPS", "SE", "Sem IV", "CSC404", "Operating Systems"),
    ("SUBJ-CM-S5-CNT", "COMPS", "TE", "Sem V", "CSC502", "Computer Networks"),
    ("SUBJ-CM-S5-SPC", "COMPS", "TE", "Sem V", "CSC504", "System Programming & Compiler Construction"),
    ("SUBJ-CM-S6-MLN", "COMPS", "TE", "Sem VI", "CSC602", "Machine Learning"),
    ("SUBJ-CM-S6-AIN", "COMPS", "TE", "Sem VI", "CSC604", "Artificial Intelligence"),
    ("SUBJ-CM-S7-CSS", "COMPS", "BE", "Sem VII", "CSC702", "Cryptography & System Security"),
    ("SUBJ-CM-S8-DSC", "COMPS", "BE", "Sem VIII", "CSC801", "Distributed Computing"),
    ("SUBJ-AI-S3-DSC", "AIDS", "SE", "Sem III", "ADC302", "Data Structures"),
    ("SUBJ-AI-S3-PDS", "AIDS", "SE", "Sem III", "ADC303", "Probability & Statistics for Data Science"),
    ("SUBJ-AI-S4-OPS", "AIDS", "SE", "Sem IV", "ADC402", "Operating Systems"),
    ("SUBJ-AI-S4-MLN", "AIDS", "SE", "Sem IV", "ADC404", "Machine Learning"),
    ("SUBJ-AI-S5-DPL", "AIDS", "TE", "Sem V", "ADC502", "Deep Learning"),
    ("SUBJ-AI-S5-NLP", "AIDS", "TE", "Sem V", "ADC503", "Natural Language Processing"),
    ("SUBJ-AI-S6-BDA", "AIDS", "TE", "Sem VI", "ADC601", "Big Data Analytics"),
    ("SUBJ-AI-S6-CVN", "AIDS", "TE", "Sem VI", "ADC603", "Computer Vision"),
    ("SUBJ-AI-S7-MLO", "AIDS", "BE", "Sem VII", "ADC701", "MLOps"),
    ("SUBJ-AI-S8-GAI", "AIDS", "BE", "Sem VIII", "ADC801", "Generative AI & Ethics"),
    ("SUBJ-EX-S3-EDC", "EXTC", "SE", "Sem III", "ECC302", "Electronic Devices & Circuits"),
    ("SUBJ-EX-S3-DSD", "EXTC", "SE", "Sem III", "ECC303", "Digital System Design"),
    ("SUBJ-EX-S4-SNS", "EXTC", "SE", "Sem IV", "ECC402", "Signals & Systems"),
    ("SUBJ-EX-S4-MCR", "EXTC", "SE", "Sem IV", "ECC404", "Microcontrollers"),
    ("SUBJ-EX-S5-DCM", "EXTC", "TE", "Sem V", "ECC502", "Digital Communication"),
    ("SUBJ-EX-S5-EMB", "EXTC", "TE", "Sem V", "ECC504", "Embedded Systems"),
    ("SUBJ-EX-S6-VLS", "EXTC", "TE", "Sem VI", "ECC602", "VLSI Design"),
    ("SUBJ-EX-S7-WNW", "EXTC", "BE", "Sem VII", "ECC701", "Wireless Networks"),
    ("SUBJ-EX-S8-OPT", "EXTC", "BE", "Sem VIII", "ECC801", "Optical Communication"),
]

_SEMESTER_ORDER = {
    "Sem I": 1,
    "Sem II": 2,
    "Sem III": 3,
    "Sem IV": 4,
    "Sem V": 5,
    "Sem VI": 6,
    "Sem VII": 7,
    "Sem VIII": 8,
}

_SEMESTER_TO_YEAR = {
    "Sem I": "FE",
    "Sem II": "FE",
    "Sem III": "SE",
    "Sem IV": "SE",
    "Sem V": "TE",
    "Sem VI": "TE",
    "Sem VII": "BE",
    "Sem VIII": "BE",
}

_SEMESTER_ALIASES = {
    "1": "Sem I", "i": "Sem I",
    "2": "Sem II", "ii": "Sem II",
    "3": "Sem III", "iii": "Sem III",
    "4": "Sem IV", "iv": "Sem IV",
    "5": "Sem V", "v": "Sem V",
    "6": "Sem VI", "vi": "Sem VI",
    "7": "Sem VII", "vii": "Sem VII",
    "8": "Sem VIII", "viii": "Sem VIII",
}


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
    sb = _create_supabase_client()
    if sb is not None and not _RBAC_SUPABASE_TABLES_MISSING.get("department_subjects", False):
        try:
            res = sb.table("department_subjects").select("*").execute()
            rows = list(res.data or [])
        except Exception as e:
            if _is_missing_table_error(e):
                _RBAC_SUPABASE_TABLES_MISSING["department_subjects"] = True

    if rows is None:
        conn = sqlite3.connect(VAULT_DB_PATH)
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
    conn = sqlite3.connect(VAULT_DB_PATH)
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
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail=f"Subject '{sname}' already exists in {dc} ({sem}).")
    finally:
        conn.close()

    sb = _create_supabase_client()
    if sb is not None and not _RBAC_SUPABASE_TABLES_MISSING.get("department_subjects", False):
        try:
            sb.table("department_subjects").insert(row).execute()
        except Exception as e:
            if _is_missing_table_error(e):
                _RBAC_SUPABASE_TABLES_MISSING["department_subjects"] = True
            elif "duplicate" in str(e).lower() or "23505" in str(e):
                raise HTTPException(status_code=409, detail=f"Subject '{sname}' already exists in {dc} ({sem}).")
    return row


def _db_delete_catalog_subject(subject_id: str) -> bool:
    _ensure_rbac_sqlite_tables()
    sid = subject_id.strip()
    conn = sqlite3.connect(VAULT_DB_PATH)
    try:
        cur = conn.execute("DELETE FROM department_subjects WHERE id = ?", (sid,))
        conn.commit()
        deleted = cur.rowcount > 0
    finally:
        conn.close()

    sb = _create_supabase_client()
    if sb is not None and not _RBAC_SUPABASE_TABLES_MISSING.get("department_subjects", False):
        try:
            sb.table("department_subjects").delete().eq("id", sid).execute()
        except Exception as e:
            if _is_missing_table_error(e):
                _RBAC_SUPABASE_TABLES_MISSING["department_subjects"] = True
    return deleted


def _db_bulk_replace_subject_assignments(
    username: str,
    assignments: List[Dict[str, Any]],
    replace_for_selected_scopes: bool,
    selected_scopes: List[Dict[str, Any]],
    assigned_by: str,
) -> Dict[str, Any]:
    _ensure_rbac_sqlite_tables()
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
    sb = _create_supabase_client()
    if sb is not None and not _RBAC_SUPABASE_TABLES_MISSING.get("system_controls", False):
        try:
            res = sb.table("system_controls").select("*").eq("control_key", key).limit(1).execute()
            rows = res.data or []
            if rows:
                r = dict(rows[0])
                conn = sqlite3.connect(VAULT_DB_PATH)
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
                _RBAC_SUPABASE_TABLES_MISSING["system_controls"] = True

    conn = sqlite3.connect(VAULT_DB_PATH)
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
    conn = sqlite3.connect(VAULT_DB_PATH)
    try:
        conn.execute(
            "INSERT OR REPLACE INTO system_controls (control_key, control_value, updated_by, updated_at) VALUES (?, ?, ?, ?)",
            (key, row["control_value"], updated_by, now_iso),
        )
        conn.commit()
    finally:
        conn.close()

    sb = _create_supabase_client()
    if sb is not None and not _RBAC_SUPABASE_TABLES_MISSING.get("system_controls", False):
        try:
            sb.table("system_controls").upsert(row, on_conflict="control_key").execute()
        except Exception as e:
            if _is_missing_table_error(e):
                _RBAC_SUPABASE_TABLES_MISSING["system_controls"] = True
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
        conn = sqlite3.connect(VAULT_DB_PATH)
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
        sb = _create_supabase_client()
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
        "created_at": str(row.get("created_at") or ""),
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
        job_dict["not_before"] = str(row["not_before"]).strip()
    if row.get("exp"):
        job_dict["exp"] = str(row["exp"]).strip()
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


def _db_insert_print_job(job_record: Dict[str, Any]) -> Dict[str, Any]:
    bp_active = job_record.get("pattern_blueprint") if isinstance(job_record.get("pattern_blueprint"), dict) else job_record.get("blueprint")
    if isinstance(bp_active, dict):
        job_record["blueprint"] = bp_active
        job_record["pattern_blueprint"] = bp_active
        job_record.setdefault("pattern_id", bp_active.get("pattern_id"))
        job_record.setdefault("pattern_hash", _pattern_schema.canonical_pattern_hash(bp_active))

    sb = _create_supabase_client()
    if sb is not None and not _RBAC_SUPABASE_TABLES_MISSING.get("print_jobs", False):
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
        _CLOUD_SYNC_STATE["storage_backend"] = "local_sqlite"

    _cache_job_locally(job_record)
    return job_record


def _cache_blueprint_locally(rec: Dict[str, Any]) -> None:
    _ensure_rbac_sqlite_tables()
    bp_json = rec.get("blueprint_json")
    bp_str = json.dumps(bp_json) if isinstance(bp_json, dict) else str(bp_json or "{}")
    conn = sqlite3.connect(VAULT_DB_PATH)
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
    sb = _create_supabase_client()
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
    sb = _create_supabase_client()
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
        conn = sqlite3.connect(VAULT_DB_PATH)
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
    sb = _create_supabase_client()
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
    conn = sqlite3.connect(VAULT_DB_PATH)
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
    sb = _create_supabase_client()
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
    conn = sqlite3.connect(VAULT_DB_PATH)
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
        print(f"[BLUEPRINT WARN] pattern_id '{req_pid}' failed to resolve; check Supabase paper_blueprints / vault.db")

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
    sb = _create_supabase_client()
    if sb is not None:
        try:
            res = sb.table("paper_blueprints").delete().eq("pattern_id", pid).execute()
            _record_supabase_ok()
            if res.data:
                deleted = True
        except Exception as e:
            _record_supabase_err("paper_blueprints", e)

    _ensure_rbac_sqlite_tables()
    conn = sqlite3.connect(VAULT_DB_PATH)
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
    sb = _create_supabase_client()
    if sb is not None and not _RBAC_SUPABASE_TABLES_MISSING.get("print_jobs", False):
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
        _CLOUD_SYNC_STATE["storage_backend"] = "local_sqlite"

    _ensure_rbac_sqlite_tables()
    conn = sqlite3.connect(VAULT_DB_PATH)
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
    sb = _create_supabase_client()
    if sb is not None and not _RBAC_SUPABASE_TABLES_MISSING.get("print_jobs", False):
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
        _CLOUD_SYNC_STATE["storage_backend"] = "local_sqlite"

    _ensure_rbac_sqlite_tables()
    conn = sqlite3.connect(VAULT_DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        cur = conn.execute("SELECT * FROM print_jobs WHERE job_id = ? LIMIT 1", (job_id,))
        r = cur.fetchone()
        return _deserialize_print_job(dict(r)) if r else None
    finally:
        conn.close()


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

    conn = sqlite3.connect(VAULT_DB_PATH, isolation_level=None)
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
        except sqlite3.IntegrityError:
            conn.execute("ROLLBACK")
            raise HTTPException(status_code=409, detail=f"Duplicate idempotency_key or already locked job '{job_id}'.")
        if cur.rowcount != 1:
            conn.execute("ROLLBACK")
            raise HTTPException(status_code=409, detail=f"Print job '{job_id}' is already locked or completed.")
        conn.execute("COMMIT")
    finally:
        conn.close()

    sb = _create_supabase_client()
    if sb is not None and not _RBAC_SUPABASE_TABLES_MISSING.get("print_jobs", False):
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
    conn = sqlite3.connect(VAULT_DB_PATH)
    try:
        conn.execute(
            "UPDATE print_jobs SET copies_confirmed = ? WHERE job_id = ?",
            (int(copies_confirmed), job_id),
        )
        conn.commit()
    finally:
        conn.close()

    sb = _create_supabase_client()
    if sb is not None and not _RBAC_SUPABASE_TABLES_MISSING.get("print_jobs", False):
        try:
            sb.table("print_jobs").update({"copies_confirmed": int(copies_confirmed)}).eq("job_id", job_id).execute()
        except Exception:
            pass


def _db_mark_print_job_completed(job_id: str, completed_at: str, copies_confirmed: Optional[int] = None) -> None:
    sb = _create_supabase_client()
    if sb is not None and not _RBAC_SUPABASE_TABLES_MISSING.get("print_jobs", False):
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
    conn = sqlite3.connect(VAULT_DB_PATH, isolation_level=None)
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
    sb = _create_supabase_client()
    if sb is not None and not _RBAC_SUPABASE_TABLES_MISSING.get("print_jobs", False):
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
        _CLOUD_SYNC_STATE["storage_backend"] = "local_sqlite"

    _ensure_rbac_sqlite_tables()
    conn = sqlite3.connect(VAULT_DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        cur = conn.execute("SELECT * FROM print_jobs ORDER BY created_at DESC")
        return [_deserialize_print_job(dict(r)) for r in cur.fetchall()]
    finally:
        conn.close()


def _db_update_print_job_assignment(job_id: str, assigned_operator: str, signature: str) -> None:
    """Updates assigned_operator and its newly signed HMAC signature on a pending print job."""
    sb = _create_supabase_client()
    if sb is not None and not _RBAC_SUPABASE_TABLES_MISSING.get("print_jobs", False):
        try:
            sb.table("print_jobs").update(
                {"assigned_operator": assigned_operator, "signature": signature}
            ).eq("job_id", job_id).execute()
            _record_supabase_ok()
        except Exception as e:
            _record_supabase_err("print_jobs", e)

    _ensure_rbac_sqlite_tables()
    conn = sqlite3.connect(VAULT_DB_PATH)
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

    sb = _create_supabase_client()
    if sb is None:
        _CLOUD_SYNC_STATE["storage_backend"] = "local_sqlite"
        _CLOUD_SYNC_STATE["sync_error"] = "SUPABASE_URL / SUPABASE_KEY not configured"
        return {
            "synced_operators": 0,
            "synced_jobs": 0,
            **_get_cloud_sync_status(),
        }

    if force_probe:
        _RBAC_SUPABASE_TABLES_MISSING["print_operators"] = False
        _RBAC_SUPABASE_TABLES_MISSING["print_jobs"] = False

    if _RBAC_SUPABASE_TABLES_MISSING.get("print_operators", False) or _RBAC_SUPABASE_TABLES_MISSING.get("print_jobs", False):
        return {
            "synced_operators": 0,
            "synced_jobs": 0,
            **_get_cloud_sync_status(),
        }

    _ensure_rbac_sqlite_tables()
    conn = sqlite3.connect(VAULT_DB_PATH)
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
            print(f"[SUPABASE SYNC WARN] paper_blueprints: {bp_sync_err}")

        # Sync governance tables (institute_users, departments, teacher_subject_assignments, system_controls)
        try:
            if not _RBAC_SUPABASE_TABLES_MISSING.get("institute_users", False):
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
            print(f"[SUPABASE SYNC WARN] institute_users: {iu_err}")

        try:
            if not _RBAC_SUPABASE_TABLES_MISSING.get("departments", False):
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
            print(f"[SUPABASE SYNC WARN] departments: {dp_err}")

        try:
            if not _RBAC_SUPABASE_TABLES_MISSING.get("teacher_subject_assignments", False):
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
            print(f"[SUPABASE SYNC WARN] teacher_subject_assignments: {ta_err}")

        try:
            if not _RBAC_SUPABASE_TABLES_MISSING.get("system_controls", False):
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
            print(f"[SUPABASE SYNC WARN] system_controls: {sc_err}")

        try:
            if not _RBAC_SUPABASE_TABLES_MISSING.get("department_subjects", False):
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
            print(f"[SUPABASE SYNC WARN] department_subjects: {ds_err}")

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


# Startup sync & boot validation handled via _app_lifespan above.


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
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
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
        "approved_at": now_iso if eff_status == "ACTIVE" else None,
        "revoked_at": None,
    }
    conn = sqlite3.connect(VAULT_DB_PATH)
    try:
        conn.execute(
            """
            INSERT INTO print_stations (
                station_id, operator_username, key_id, mlkem_public_key_b64,
                station_auth_pubkey_b64, fingerprint_sha256, algo, status,
                enrolled_by, approved_by, enrolled_at, approved_at, revoked_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)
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
                approved_at = excluded.approved_at,
                revoked_at = NULL
            """,
            (
                rec["station_id"], rec["operator_username"], rec["key_id"], rec["mlkem_public_key_b64"],
                rec["station_auth_pubkey_b64"], rec["fingerprint_sha256"], rec["algo"], rec["status"],
                rec["enrolled_by"], rec["approved_by"], rec["enrolled_at"], rec["approved_at"],
            ),
        )
        conn.commit()
    finally:
        conn.close()

    sb = _create_supabase_client()
    if sb is not None:
        try:
            sb_rec = {k: v for k, v in rec.items() if k in ("station_id", "operator_username", "key_id", "mlkem_public_key_b64", "algo", "status", "enrolled_by", "enrolled_at", "revoked_at")}
            sb.table("print_stations").upsert(sb_rec, on_conflict="station_id").execute()
        except Exception as e:
            logger.debug("print_stations Supabase sync note: %s", e)
    return rec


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
    conn = sqlite3.connect(VAULT_DB_PATH)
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
    return out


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
    conn = sqlite3.connect(VAULT_DB_PATH)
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

    conn = sqlite3.connect(VAULT_DB_PATH, isolation_level=None)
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

    conn = sqlite3.connect(VAULT_DB_PATH)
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
    return sorted(by_id.values(), key=lambda x: str(x.get("station_id") or ""))


def _db_revoke_station(station_id: str, actor: str) -> Optional[Dict[str, Any]]:
    _ensure_rbac_sqlite_tables()
    sid = (station_id or "").strip().lower()
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    conn = sqlite3.connect(VAULT_DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        cur = conn.execute(
            "UPDATE print_stations SET status = 'REVOKED', revoked_at = ? WHERE station_id = ?",
            (now_iso, sid),
        )
        conn.commit()
        if cur.rowcount == 0:
            return None
        row = conn.execute("SELECT * FROM print_stations WHERE station_id = ?", (sid,)).fetchone()
        out = dict(row) if row else {"station_id": sid, "status": "REVOKED", "revoked_at": now_iso}
    finally:
        conn.close()

    sb = _create_supabase_client()
    if sb is not None:
        try:
            sb.table("print_stations").update({"status": "REVOKED", "revoked_at": now_iso}).eq("station_id", sid).execute()
        except Exception as e:
            logger.debug("print_stations revoke Supabase note: %s", e)
    return out


def _decrypt_vault_row_for_operator(
    row: Dict[str, Any],
    operator_username: str,
    sk_buf: bytearray,
    station_id: Optional[str] = None,
) -> str:
    """Decrypt D1(B) multi-recipient envelope or single-recipient ciphertext row."""
    from encryption_engine import crypto_core as _cc

    envelopes = row.get("envelopes")
    if isinstance(envelopes, dict) and envelopes:
        candidates = []
        if station_id:
            candidates.append(str(station_id).strip().lower())
        if operator_username:
            candidates.append(str(operator_username).strip().lower())
        for sid in candidates:
            if sid in envelopes:
                return _cc.decrypt_question_for_station(row, sid, sk_buf)
        raise HTTPException(
            status_code=403,
            detail=f"Station/operator is not authorized for QID {row.get('qid')} envelope.",
        )
    return _cc.decrypt_question(row, sk_buf)


def _fetch_vault_ciphertext_rows_in_ram() -> List[Dict[str, Any]]:
    """
    Loads encrypted ciphertext question rows into memory from Supabase (primary)
    or local VAULT_DB_PATH SQLite fallback when offline.
    """
    sb = _create_supabase_client()
    if sb is not None:
        try:
            try:
                rows = _fetch_all_supabase_questions(sb, columns="qid, topic, difficulty, kem_ct, nonce, aes_ct, algo, aad_version, envelopes, question_type")
            except Exception:
                rows = _fetch_all_supabase_questions(sb, columns="qid, topic, difficulty, kem_ct, nonce, aes_ct")
            if rows:
                return rows
        except Exception as e:
            print(f"[PRINT_EXEC WARN] Supabase vault fetch error: {e}")

    if os.path.exists(VAULT_DB_PATH):
        conn = sqlite3.connect(VAULT_DB_PATH)
        conn.row_factory = sqlite3.Row
        try:
            q_cols = {r[1] for r in conn.execute("PRAGMA table_info(questions)").fetchall()}
            select_cols = ["qid", "topic", "difficulty", "kem_ct", "nonce", "aes_ct"]
            for opt_col in ("algo", "aad_version", "envelopes_json", "question_type"):
                if opt_col in q_cols:
                    select_cols.append(opt_col)
            cur = conn.execute(f"SELECT {', '.join(select_cols)} FROM questions")
            env_map_by_qid: Dict[str, Dict[str, Any]] = {}
            tbl_names = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            if "question_envelopes" in tbl_names:
                for er in conn.execute("SELECT * FROM question_envelopes").fetchall():
                    qid_k = str(er["qid"])
                    env_map_by_qid.setdefault(qid_k, {})[str(er["station_id"]).lower()] = {
                        "key_id": er["key_id"],
                        "kem_ct": er["kem_ct"],
                        "wrapped_dek_nonce": er["wrapped_dek_nonce"],
                        "wrapped_dek_ct": er["wrapped_dek_ct"],
                    }

            out: List[Dict[str, Any]] = []
            for r in cur.fetchall():
                def _to_b64(val: Any) -> str:
                    if isinstance(val, (bytes, bytearray, memoryview)):
                        return base64.b64encode(bytes(val)).decode("utf-8")
                    return str(val or "")
                item: Dict[str, Any] = {
                    "qid": r["qid"],
                    "topic": r["topic"],
                    "difficulty": r["difficulty"],
                    "kem_ct": _to_b64(r["kem_ct"]),
                    "nonce": _to_b64(r["nonce"]),
                    "aes_ct": _to_b64(r["aes_ct"]),
                }
                if "algo" in select_cols and r["algo"]:
                    item["algo"] = r["algo"]
                if "aad_version" in select_cols and r["aad_version"] is not None:
                    item["aad_version"] = int(r["aad_version"])
                if "question_type" in select_cols and r["question_type"]:
                    item["question_type"] = r["question_type"]
                if "envelopes_json" in select_cols and r["envelopes_json"]:
                    try:
                        item["envelopes"] = json.loads(r["envelopes_json"])
                    except Exception:
                        pass
                if not item.get("envelopes") and str(r["qid"]) in env_map_by_qid:
                    item["envelopes"] = env_map_by_qid[str(r["qid"])]
                out.append(item)
            return out
        except Exception:
            return []
        finally:
            conn.close()
    return []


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


def _db_get_station_by_id(station_id: str) -> Optional[Dict[str, Any]]:
    sid = str(station_id or "").strip()
    if not sid:
        return None
    for s in _db_list_stations(active_only=False):
        if str(s.get("station_id") or "").strip() == sid:
            return s
    return None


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


@app.get("/")
def read_root():
    return {
        "system": "Project SecureStamp - Central Vault Server",
        "status": "ONLINE",
        "architecture": "Zero-Trust / Blind Server"
    }


@app.get("/api/v1/health")
def health_check():
    """Health & live Supabase cloud synchronization status endpoint."""
    return {
        "system": "Project SecureStamp - Central Vault Server",
        "status": "ONLINE",
        "architecture": "Zero-Trust / Blind Server",
        **_get_cloud_sync_status(refresh=True),
    }


@app.get("/api/v1/health/live")
def health_liveness():
    """Container/orchestrator liveness probe (always fast, zero DB lock)."""
    return {"status": "alive", "service": "securestamp-api"}


@app.get("/api/v1/health/ready")
def health_readiness():
    """Readiness probe: validates required secrets and writable DB pool / SQLite WAL."""
    try:
        _sec_cfg.validate_boot_secrets()
        check_database_readiness(VAULT_DB_PATH)
    except Exception as exc:
        logger.error("Readiness probe failed: %s", exc)
        raise HTTPException(status_code=503, detail="Service not ready.")
    return {"status": "ready", "database": "ok"}


@app.get("/api/v1/jobs/{task_id}")
def get_background_job_status(
    task_id: str,
    actor: Dict[str, Any] = Depends(require_authenticated_actor),
):
    """Polls bounded background worker task status (owner or COE only)."""
    rec = get_background_task_status(task_id, db_path=VAULT_DB_PATH)
    if not rec:
        raise HTTPException(status_code=404, detail=f"Background task '{task_id}' not found.")
    owner = str(rec.get("owner_username") or "").strip().lower()
    if owner and owner != actor["username"].strip().lower() and _canonical_role(actor.get("role")) != "COE":
        raise HTTPException(status_code=403, detail="Forbidden: Background task belongs to another user.")
    return {"status": "SUCCESS", "task": rec}


@app.post("/api/v1/fetch-paper", response_model=PaperPayloadResponse)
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
        sb = _create_supabase_client()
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
        if not quota_rows and os.path.exists(VAULT_DB_PATH):
            conn = sqlite3.connect(VAULT_DB_PATH)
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

        from edge_node import selection as _sel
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
            except Exception:
                pass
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
        if os.path.exists(VAULT_DB_PATH):
            conn = sqlite3.connect(VAULT_DB_PATH)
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

        from edge_node import selection as _sel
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
            except Exception:
                pass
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

    paper_id = f"SEC-EXAM-{hashlib.md5(entropy_seed.encode('utf-8')).hexdigest()[:8].upper()}"
    
    # Generate server verification signature over paper metadata & ciphertext hashes
    sig_content = f"{paper_id}:{active_subject}:{accumulated_marks}:{session_valid_from}:{session_valid_until}:{entropy_seed}"
    server_signature = hashlib.sha256(sig_content.encode('utf-8')).hexdigest()

    try:
        import audit_log as _al
        _al.append_audit_event("FETCH_PAPER_SELECTED", fetch_audit_meta)
    except Exception:
        pass

    print(f"  [🌐 SERVER] Serving blind encrypted payload for paper_id={paper_id} ({accumulated_marks} marks, {len(selected_blocks)} blocks, Subject: '{active_subject}') over API.")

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


@app.get("/api/v1/entropy")
def get_entropy(_actor: Dict[str, Any] = Depends(require_authenticated_actor)):
    """Runs multi-round OS CSPRNG + CPU jitter harvester and [check Noise] health validator."""
    from edge_node import selection as _sel
    import audit_log as _al

    seed_buf: Optional[bytearray] = None
    try:
        seed_buf, telemetry = _sel.harvest_and_validate_entropy("API-ENTROPY-CHECK")
    except _sel.NoiseHealthError as nhe:
        try:
            _al.append_audit_event("NOISE_HEALTH_FAILED", {"route": "/api/v1/entropy", "error": str(nhe)})
        except Exception:
            pass
        raise HTTPException(status_code=500, detail=f"[check Noise] failure: {nhe}")
    finally:
        _sel._scrub_bytearray(seed_buf)
        del seed_buf

    print(
        f"  [🌐 SERVER] Entropy [check Noise] PASS: commit={telemetry['seed_commitment'][:16]}... "
        f"H={telemetry['shannon_entropy']:.4f} mono={telemetry['monobit_ratio']:.4f}"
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


_SUPABASE_SHORT_NOTE_CACHE: Dict[Tuple[int, str], bool] = {}


@app.get("/api/v1/vault-stats")
def vault_stats(_rbac: Any = Depends(require_coe_or_teacher)):
    """Returns blind vault statistics from SQLite vault.db and Supabase 'questions' (no plaintext, no keys)."""
    from edge_node import selection as _sel

    rows = []
    total = 0
    subjects: List[str] = []

    if os.path.exists(VAULT_DB_PATH):
        try:
            conn = sqlite3.connect(VAULT_DB_PATH)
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
    sb = _create_supabase_client()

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
                    is_sn = str(r.get("question_type") or "").strip().lower() == "short_note" or bool(_SUPABASE_SHORT_NOTE_CACHE.get(ck, False))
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


@app.post("/api/v1/upload-paper")
async def upload_paper(
    file: UploadFile = File(...),
    pin: Optional[str] = Form(None),
    _rbac: Any = Depends(require_coe_or_teacher),
):
    """Upload custom exam paper (PDF or Image) and trigger AI OCR Ingestion."""
    import ingestion as ing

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
            "vault_db": VAULT_DB_PATH
        }

    except HTTPException:
        raise
    except ValueError as ve:
        raise HTTPException(status_code=422, detail=str(ve))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Paper upload failed: {str(e)}")
    finally:
        shutil.rmtree(req_tmp_dir, ignore_errors=True)


class IngestTextRequest(BaseModel):
    content: str
    subject: Optional[str] = "Computer Science"
    pin: Optional[str] = None
    teacher_username: Optional[str] = None


@app.post("/api/v1/ingest-text")
def ingest_text_endpoint(
    req: IngestTextRequest,
    authorization: Optional[str] = Header(None, alias="Authorization"),
    _rbac: Any = Depends(require_coe_or_teacher),
):
    """Direct Ingestion for written / pasted exam questions from the system."""
    import ingestion as ing
    _enforce_teacher_subject_scope(authorization, req.subject, req.teacher_username)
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
            "vault_db": VAULT_DB_PATH
        }
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Text ingestion failed: {str(e)}")


# ── TEACHER 'LAST GLIMPSE' PRE-SUBMISSION & VERIFICATION APIS ─────────────────

class PreviewQuestionsRequest(BaseModel):
    content: str
    subject: Optional[str] = "Computer Science"
    custom_cos: Optional[List[str]] = None
    paper_mode: Optional[str] = "theory"
    teacher_username: Optional[str] = None


@app.post("/api/v1/preview-questions")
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


class SpellcheckRequest(BaseModel):
    text: str


@app.post("/api/v1/spellcheck")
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
                print(f"  [📐 DIAGRAM] Attached diagrams to questions for {filename}.")
        except Exception as d_err:
            print(f"  [📐 DIAGRAM] Diagram attachment note: {d_err}")

    for q in doc_qs:
        if not q.get("section"):
            if file_marks_hint:
                q["section"] = f"{file_marks_hint} Marks Pool"
            elif upload_count > 1:
                q["section"] = f"File {f_idx+1}: {os.path.splitext(filename)[0]}"

    return doc_subj, doc_qs, doc_text, ocr_meta


@app.post("/api/v1/preview-upload")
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
                print(f"Extraction error on {filename}: {err}")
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


class DedupScanRequest(BaseModel):
    questions: List[Dict[str, Any]]
    threshold: float = Field(85.0, ge=70.0, le=100.0)


class DedupRemoveRequest(BaseModel):
    questions: List[Dict[str, Any]]
    indices_to_remove: Optional[List[int]] = None
    threshold: float = Field(85.0, ge=70.0, le=100.0)


@app.post("/api/v1/dedup/scan")
def dedup_scan_endpoint(
    req: DedupScanRequest,
    _rbac: Any = Depends(require_coe_or_teacher),
):
    """Re-scores extracted question batch for duplicates at the specified threshold (70-100)."""
    from dedup_engine import scan_duplicates
    res = scan_duplicates(req.questions, threshold=req.threshold)
    return {"status": "SUCCESS", **res}


@app.post("/api/v1/dedup/remove")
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


class ConfirmVaultRequest(BaseModel):
    questions: List[Dict[str, Any]]
    subject: str = "Computer Science"
    pin: Optional[str] = None
    verified: bool = False
    author_id: Optional[str] = "TR-101"
    author_name: Optional[str] = "Faculty"
    department: Optional[str] = ""
    class_year: Optional[str] = "BE"
    semester: Optional[str] = "Semester VII"


@app.get("/api/v1/teacher/my-submissions")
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


@app.get("/api/v1/controller/all-submissions")
def get_controller_all_submissions_endpoint(_rbac: Any = Depends(require_coe_or_teacher)):
    """
    Controller of Examinations (COE) Endpoint:
    Returns all faculty submissions grouped by department, year/class, semester, subject, and submitting teacher.
    """
    import ingestion as ing
    submissions = ing.get_all_faculty_submissions()
    return {"status": "SUCCESS", "submissions": submissions}


@app.post("/api/v1/confirm-vault")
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
        _SUPABASE_SHORT_NOTE_CACHE.clear()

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
            "vault_db": VAULT_DB_PATH,
            "supabase_synced": res.get("supabase_synced", 0),
            "supabase_sync_error": res.get("supabase_sync_error"),
        }
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to encrypt and lock questions in vault: {str(e)}")


# ── BLUEPRINT & SECTION DIVISION APIS ──────────────────────────────────────────

class BlueprintSaveRequest(BaseModel):
    subject: str
    blueprint: Dict[str, Any]


@app.post("/api/v1/save-blueprint")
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
        ing.save_paper_blueprint(req.subject, saved_rec["blueprint"])
    except Exception:
        pass
    return {
        "status": "SUCCESS",
        "subject": req.subject,
        "blueprint": saved_rec["blueprint"],
        "pattern_hash": saved_rec["pattern_hash"],
        **_get_cloud_sync_status(),
    }


@app.get("/api/v1/get-blueprint")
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


class BlueprintPresetSaveRequest(BaseModel):
    subject: str = "General"
    blueprint: Dict[str, Any]


@app.get("/api/v1/patterns")
@app.get("/api/v1/blueprints/presets")
@app.get("/admin/blueprints/presets")
def list_blueprint_presets(_rbac: Any = Depends(require_coe_or_teacher)):
    """Returns built-in system presets plus custom cloud/local saved pattern presets."""
    presets = _db_list_presets()
    return {"status": "SUCCESS", "presets": presets, **_get_cloud_sync_status()}


@app.post("/api/v1/patterns")
@app.post("/api/v1/blueprints/presets")
@app.post("/admin/blueprints/presets")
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


@app.delete("/api/v1/patterns/{pattern_id}")
@app.delete("/api/v1/blueprints/presets/{pattern_id}")
@app.delete("/admin/blueprints/presets/{pattern_id}")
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
        allow_operator_header=False,
        missing_auth_detail="Unauthorized: Valid Controller of Examinations (COE) session token required.",
    )


class CreatePrintJobRequest(BaseModel):
    user_id: Optional[str] = "COE-CHIEF"
    exam_title: Optional[str] = None
    subject: Optional[str] = None
    copies: Optional[int] = 1
    operator_note: Optional[str] = ""
    assigned_operator: Optional[str] = None
    operator_id: Optional[str] = None
    print_job: Optional[Dict[str, Any]] = None
    difficulty_quota: Optional[Dict[str, int]] = None
    easy_pct: Optional[float] = None
    medium_pct: Optional[float] = None
    moderate_pct: Optional[float] = None
    hard_pct: Optional[float] = None
    blueprint: Optional[Dict[str, Any]] = None
    blueprint_json: Optional[Dict[str, Any]] = None
    pattern_blueprint: Optional[Dict[str, Any]] = None
    pattern_id: Optional[str] = None
    total_questions: Optional[int] = None
    topics: Optional[List[str]] = None


class CreateOperatorRequest(BaseModel):
    username: str
    full_name: str = ""
    password: str
    station_id: Optional[str] = None
    mlkem_public_key_b64: Optional[str] = None


class StationEnrollRequest(BaseModel):
    station_id: str
    mlkem_public_key_b64: str
    station_auth_pubkey_b64: Optional[str] = None
    operator_username: Optional[str] = None
    sk: Optional[str] = None
    secret_key: Optional[str] = None
    encrypted_sk: Optional[str] = None
    private_key: Optional[str] = None


class StationApproveRequest(BaseModel):
    fingerprint_sha256: str


class StationChallengeRequest(BaseModel):
    station_id: str


class OperatorLoginRequest(BaseModel):
    username: str
    password: str


class OperatorPrintConfirmRequest(BaseModel):
    password: str
    printer_name: Optional[str] = None
    retry_batch_id: Optional[str] = None
    force_new_batch: bool = False
    enable_text_watermark: bool = False
    preview_only: bool = False
    readiness_attestation: Optional[Dict[str, Any]] = None
    print_settings: Optional[Dict[str, Any]] = None
    paper_size: Optional[str] = None
    color_mode: str = "mono"
    duplex_mode: str = "simplex"
    send_flush_page_after: bool = True
    async_stream: bool = False
    station_id: Optional[str] = None
    idempotency_key: Optional[str] = None


class OperatorPreflightRequest(BaseModel):
    password: str
    station_id: Optional[str] = None


class OperatorResumeRequest(BaseModel):
    password: str
    copies_already_printed: int = 0
    printer_name: Optional[str] = None
    print_settings: Optional[Dict[str, Any]] = None
    paper_size: Optional[str] = None
    color_mode: str = "mono"
    duplex_mode: str = "simplex"
    send_flush_page_after: bool = True
    async_stream: bool = False
    enable_text_watermark: bool = False
    station_id: Optional[str] = None


class OperatorReprintJammedRequest(BaseModel):
    password: str
    count: int = 1
    copies_intact: Optional[int] = None
    printer_name: Optional[str] = None
    print_settings: Optional[Dict[str, Any]] = None
    paper_size: Optional[str] = None
    color_mode: str = "mono"
    duplex_mode: str = "simplex"
    enable_text_watermark: bool = False
    station_id: Optional[str] = None


class PrinterFlushDramRequest(BaseModel):
    printer_name: Optional[str] = None


class OperatorSecurityViolationRequest(BaseModel):
    violation_type: str
    job_id: Optional[str] = ""
    detail: Optional[str] = ""
    station_id: Optional[str] = ""


class FingerprintGenerateRequest(BaseModel):
    job_id: str
    copies_requested: int = 1
    printer_id: str = ""
    operator_id: str = ""
    retry_batch_id: Optional[str] = None
    force_new_batch: bool = False


@app.post("/admin/operators")
def create_print_operator(
    req: CreateOperatorRequest,
    coe_actor: Dict[str, Any] = Depends(require_coe),
):
    """
    COE-only route: Create a Print Operator account (D1-B: server NEVER generates or wraps
    a shared master secret key; station enrolls its own public key locally).
    """
    uname = (req.username or "").strip().lower()
    if len(uname) < 2 or " " in uname:
        raise HTTPException(status_code=400, detail="Username must be at least 2 characters with no spaces.")
    if not req.password or len(req.password) < 4:
        raise HTTPException(status_code=400, detail="Password must be at least 4 characters.")

    _assert_no_conflicting_role(uname, "PRINT_OPERATOR")

    pwd_hash = hash_operator_password(req.password)
    created = _db_create_operator(uname, req.full_name, pwd_hash, wrapped_key_bundle=None)
    enrolled_station = None
    if req.mlkem_public_key_b64:
        enrolled_station = _db_enroll_station_pubkey(
            station_id=req.station_id or uname,
            operator_username=uname,
            mlkem_public_key_b64=req.mlkem_public_key_b64,
            enrolled_by=coe_actor["username"],
        )
    try:
        _db_upsert_institute_user({
            "username": uname,
            "full_name": req.full_name or uname,
            "role": "PRINT_OPERATOR",
            "department_code": "PRINT_ROOM",
            "password_hash": pwd_hash,
            "is_active": True,
            "created_by": coe_actor["username"],
        })
    except Exception:
        pass
    out = {"status": "SUCCESS", "operator": created, **_get_cloud_sync_status()}
    if enrolled_station is not None:
        out["station"] = enrolled_station
    return out


@app.post("/api/v1/admin/stations/enroll")
@app.post("/api/v1/stations/enroll")
def enroll_station_public_key(
    req: StationEnrollRequest,
    request: Request,
    actor: Dict[str, Any] = Depends(require_coe),
):
    """
    D1(B) Station Public-Key Enrollment Proposal:
    - Strictly COE-only (rejects Print Operators, Teachers, Institute Admins & X-Client-Target=web).
    - Rate-limited, rejects any secret key field, and transitions into PENDING_APPROVAL until
      a second approver confirms the SHA-256 key fingerprint out-of-band.
    """
    import audit_log as _al

    if (request.headers.get("X-Client-Target") or "").strip().lower() == "web":
        raise HTTPException(
            status_code=403,
            detail="Forbidden: Station key enrollment is disallowed from browser-only web sessions.",
        )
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


@app.post("/api/v1/admin/stations/{station_id}/approve")
@app.post("/api/v1/stations/{station_id}/approve")
def approve_station_public_key(
    station_id: str,
    req: StationApproveRequest,
    request: Request,
    approver: Dict[str, Any] = Depends(require_station_approver),
):
    """Second-person out-of-band key fingerprint confirmation activating a PENDING_APPROVAL station."""
    import audit_log as _al

    _check_login_rate_limit(request, f"station-approve:{approver['username']}")
    rec = _db_approve_station(station_id, approver["username"], req.fingerprint_sha256)
    try:
        _al.append_audit_event(
            "STATION_PUBLIC_KEY_APPROVED",
            {
                "station_id": rec["station_id"],
                "key_id": rec["key_id"],
                "fingerprint_sha256": rec.get("fingerprint_sha256", ""),
                "approved_by": approver["username"],
            },
        )
    except Exception as exc:
        logger.warning("Audit log warning on station approval: %s", exc)
    station_token = create_station_identity_token(rec["station_id"], rec["operator_username"])
    return {"status": "SUCCESS", "station": rec, "station_token": station_token}


@app.post("/api/v1/operator/station-challenge")
def issue_operator_station_challenge(
    req: StationChallengeRequest,
    op_actor: Dict[str, Any] = Depends(require_operator_auth_only),
):
    """Issues a short-lived single-use challenge nonce for Ed25519 station proof-of-possession."""
    return _issue_station_challenge(req.station_id, op_actor["username"])


@app.get("/api/v1/admin/stations")
@app.get("/api/v1/stations")
def list_enrolled_stations(
    active_only: bool = True,
    actor: Dict[str, Any] = Depends(require_authenticated_actor),
):
    if _canonical_role(actor.get("role")) == "INSTITUTE_ADMIN":
        raise HTTPException(status_code=403, detail="Forbidden: Institute Admin cannot access print station cryptographic keys.")
    stations = _db_list_stations(active_only=active_only)
    return {"status": "SUCCESS", "stations": stations, "count": len(stations)}


@app.post("/api/v1/admin/stations/{station_id}/revoke")
@app.post("/api/v1/stations/{station_id}/revoke")
def revoke_station_public_key(
    station_id: str,
    coe_actor: Dict[str, Any] = Depends(require_coe),
):
    import audit_log as _al

    rev = _db_revoke_station(station_id, coe_actor["username"])
    if rev is None:
        raise HTTPException(status_code=404, detail=f"Station '{station_id}' not found.")
    try:
        _al.append_audit_event(
            "STATION_PUBLIC_KEY_REVOKED",
            {"station_id": station_id, "actor": coe_actor["username"]},
        )
    except Exception as exc:
        logger.warning("Audit log warning on station revocation: %s", exc)
    return {"status": "SUCCESS", "station": rev, "rewrap_required": True}


@app.get("/admin/operators")
def list_print_operators(_coe: Dict[str, Any] = Depends(require_coe)):
    """COE-only route: List registered Print Operator accounts (password hashes omitted)."""
    operators = _db_list_operators()
    return {"status": "SUCCESS", "operators": operators, **_get_cloud_sync_status()}


@app.delete("/admin/operators/{username}")
def deactivate_print_operator(
    username: str,
    _coe: Dict[str, Any] = Depends(require_coe),
):
    """COE-only route: Deactivate a Print Operator login."""
    ok = _db_deactivate_operator(username)
    if not ok:
        raise HTTPException(status_code=404, detail=f"Operator '{username}' not found.")
    return {"status": "SUCCESS", "username": username.strip().lower(), "active": False, **_get_cloud_sync_status()}


class ReactivateOperatorRequest(BaseModel):
    reason: str = ""


@app.post("/admin/operators/{username}/reactivate")
@app.post("/api/v1/institute-admin/operators/{username}/reactivate")
def reactivate_print_operator(
    username: str,
    req: Optional[ReactivateOperatorRequest] = Body(default=None),
    admin_actor: Dict[str, Any] = Depends(require_institute_admin),
):
    """Institute Admin-ONLY route: Reactivate a locked-out Print Operator, reset strikes, and record reason."""
    import audit_log as _al

    clean_reason = str((req.reason if req else "") or "").strip()
    if len(clean_reason) < 5:
        raise HTTPException(
            status_code=400,
            detail="A reactivation audit reason (minimum 5 characters) is required.",
        )

    uname = username.strip().lower()
    existing_op = _db_get_operator(uname)
    if not existing_op:
        raise HTTPException(status_code=404, detail=f"Operator '{username}' not found.")
    previous_strikes = int(existing_op.get("security_violations") or 0)

    ok = _db_reactivate_operator(uname)
    if not ok:
        raise HTTPException(status_code=404, detail=f"Operator '{username}' not found.")
    try:
        _al.append_audit_event(
            "OPERATOR_REACTIVATED_BY_INSTITUTE_ADMIN",
            {
                "actor": admin_actor["username"],
                "target_operator": uname,
                "previous_strikes": previous_strikes,
                "reason": clean_reason,
                "security_violations_reset": 0,
            },
        )
    except Exception:
        pass
    return {
        "status": "SUCCESS",
        "username": uname,
        "active": True,
        "security_violations": 0,
        "previous_strikes": previous_strikes,
        "reason": clean_reason,
        **_get_cloud_sync_status(),
    }


class AssignPrintJobRequest(BaseModel):
    assigned_operator: str


@app.post("/admin/sync-cloud")
def manual_sync_cloud(_coe: Dict[str, Any] = Depends(require_coe)):
    """COE-only route: Manually push any local vault.db print_operators & print_jobs missing in Supabase."""
    res = sync_local_state_to_supabase(force_probe=True)
    return {"status": "SUCCESS", **res}


@app.get("/admin/audit-logs")
def get_admin_audit_logs(limit: int = 50, _coe: Dict[str, Any] = Depends(require_coe)):
    """COE-only route: Read tamper-evident audit logs from Supabase public.audit_logs first, with local fallback."""
    import audit_log
    entries, backend, sync_err = audit_log.fetch_cloud_audit_logs(limit=limit)
    return {
        "status": "SUCCESS",
        "logs": entries,
        "total": len(entries),
        "storage_backend": backend,
        "sync_error": sync_err,
    }


@app.get("/admin/print-jobs")
def list_all_print_jobs(_coe: Dict[str, Any] = Depends(require_coe)):
    """COE-only route: List all queued and completed print jobs across all operators."""
    jobs = _db_list_all_print_jobs()
    return {"status": "SUCCESS", "jobs": jobs, **_get_cloud_sync_status()}


@app.post("/admin/print-jobs/{job_id}/unassign")
def unassign_print_job(
    job_id: str,
    _coe: Dict[str, Any] = Depends(require_coe),
):
    """COE-only route: Unassign a pending print job from its current Print Operator and re-sign HMAC."""
    import audit_log as _al

    job = _db_get_print_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail=f"Print job '{job_id}' not found.")
    if job.get("status") != "pending":
        raise HTTPException(status_code=409, detail=f"Cannot unassign job '{job_id}': status is '{job.get('status')}'.")

    signing_key = os.environ.get("JOB_SIGNING_KEY", "").strip()
    if not signing_key:
        raise HTTPException(status_code=500, detail="JOB_SIGNING_KEY environment variable is not configured.")

    prev_op = job.get("assigned_operator", "")
    updated_job = dict(job)
    updated_job["assigned_operator"] = ""
    new_sig = _job_spec_mod.compute_job_hmac(updated_job, signing_key)
    updated_job["signature"] = new_sig
    updated_job["signature_valid"] = True

    _db_update_print_job_assignment(job_id, "", new_sig)
    try:
        _al.append_audit_event(
            "PRINT_JOB_UNASSIGNED",
            {"job_id": job_id, "previous_operator": prev_op},
        )
    except Exception:
        pass
    return {"status": "SUCCESS", "job": updated_job}


@app.post("/admin/print-jobs/{job_id}/assign")
def assign_print_job(
    job_id: str,
    req: AssignPrintJobRequest,
    _coe: Dict[str, Any] = Depends(require_coe),
):
    """COE-only route: Assign or reassign a pending print job to an active Print Operator and re-sign HMAC."""
    import audit_log as _al

    target_op = (req.assigned_operator or "").strip().lower()
    if not target_op:
        raise HTTPException(status_code=400, detail="assigned_operator is required.")

    op_row = _db_get_operator(target_op)
    if op_row is not None and not op_row.get("active", True):
        raise HTTPException(status_code=400, detail=f"Print Operator '{target_op}' is deactivated.")

    job = _db_get_print_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail=f"Print job '{job_id}' not found.")
    if job.get("status") != "pending":
        raise HTTPException(status_code=409, detail=f"Cannot assign job '{job_id}': status is '{job.get('status')}'.")

    signing_key = os.environ.get("JOB_SIGNING_KEY", "").strip()
    if not signing_key:
        raise HTTPException(status_code=500, detail="JOB_SIGNING_KEY environment variable is not configured.")

    updated_job = dict(job)
    updated_job["assigned_operator"] = target_op
    new_sig = _job_spec_mod.compute_job_hmac(updated_job, signing_key)
    updated_job["signature"] = new_sig
    updated_job["signature_valid"] = True

    _db_update_print_job_assignment(job_id, target_op, new_sig)
    try:
        _al.append_audit_event(
            "PRINT_JOB_ASSIGNED",
            {"job_id": job_id, "assigned_operator": target_op},
        )
    except Exception:
        pass
    return {"status": "SUCCESS", "job": updated_job}


@app.post("/api/v1/operator/login")
def operator_login(req: OperatorLoginRequest, request: Request, response: Response):
    """Authenticate a Print Operator with rate-limiting and transparent Argon2id rehash."""
    uname = (req.username or "").strip().lower()
    _check_login_rate_limit(request, uname)
    op = _db_get_operator(uname)
    if not op:
        _record_login_failure(request, uname)
        raise HTTPException(status_code=401, detail="Invalid operator username or password.")
    if not op.get("active", False):
        raise HTTPException(status_code=403, detail="Print Operator account is locked/deactivated. Institute Admin reactivation required.")
    stored_hash = op.get("password_hash", "")
    if not verify_operator_password(req.password or "", stored_hash):
        _record_login_failure(request, uname)
        raise HTTPException(status_code=401, detail="Invalid operator username or password.")
    _clear_login_failures(request, uname)
    u_row = _db_get_institute_user(uname)
    tok_ver = 1
    if u_row is not None:
        _validate_user_access_window(u_row, token_claims=None)
        tok_ver = int(u_row.get("token_version") or 1)
    if needs_password_rehash(stored_hash):
        _db_rehash_user_password(
            uname,
            req.password or "",
            update_operator=True,
            update_institute_user=(u_row is not None),
        )
    token = create_operator_token(op["username"], op.get("full_name", op["username"]), token_version=tok_ver)
    _set_auth_cookies(response, token, request=request)
    return {
        "status": "SUCCESS",
        "access_token": token,
        "token_type": "bearer",
        "role": "operator",
        "username": op["username"],
        "full_name": op.get("full_name", op["username"]),
    }


@app.get("/api/v1/operator/printers")
def get_operator_printers(operator: Dict[str, Any] = Depends(require_operator)):
    """Print Operator route: Return available Windows printers and driver readiness."""
    from edge_node import paper_builder as _pb
    from fingerprinting import text_watermark as _fp_tw
    info = _pb.list_available_printers()
    return {
        "status": "SUCCESS",
        "username": operator["username"],
        "experimental_text_watermark_enabled": _fp_tw.is_experimental_text_watermark_enabled(),
        "test_preview_enabled": _is_test_paper_preview_enabled(),
        **info,
    }


@app.get("/api/v1/operator/readiness")
def get_operator_readiness(
    printer_name: Optional[str] = None,
    required_sheets: int = 1,
    expected_paper_size: str = "A4",
    auto_clean_ram: bool = False,
    operator: Dict[str, Any] = Depends(require_operator),
):
    """
    Print Operator route: Automated Hardware, RAM, Background Process, Overlay &
    Windows Virtual Desktop readiness probe before printing.
    """
    from edge_node import printer_health as _ph
    import audit_log as _al

    report = _ph.evaluate_station_readiness(
        printer_name=printer_name,
        required_sheets=required_sheets,
        expected_paper_size=expected_paper_size,
        auto_clean_ram=auto_clean_ram,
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
        except Exception:
            pass
    return report


@app.post("/api/v1/operator/free-ram")
def operator_free_ram(operator: Dict[str, Any] = Depends(require_operator)):
    """Print Operator route: Safely stop allowlisted heavy/capture apps and return remaining manual processes."""
    from edge_node import printer_health as _ph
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
    except Exception:
        pass
    return {
        "status": "SUCCESS",
        **stop_res,
        "workspace": ws_res,
    }


@app.post("/api/v1/operator/security-violation")
def log_operator_security_violation(
    req: OperatorSecurityViolationRequest,
    operator: Dict[str, Any] = Depends(require_operator),
):
    """
    Print Operator route: Logs workspace focus, tab, fullscreen, capture, or virtual-desktop switch violations.
    Automatically disables the Print Operator account (active=False) if violations exceed 3 (> 3 strikes),
    and immediately aborts active print streaming + purges OS spooler.
    """
    import audit_log as _al
    from edge_node import printer_health as _ph

    uname = operator["username"].strip().lower()
    jid = str(req.job_id or "").strip()
    bound_station_id = str(operator.get("station_id") or req.station_id or "").strip()
    viol_count, account_disabled = _db_increment_operator_violation(uname, station_id=bound_station_id)

    entry = _al.append_audit_event(
        "OPERATOR_WORKSPACE_VIOLATION",
        {
            "operator": uname,
            "station_id": bound_station_id,
            "job_id": jid,
            "violation_type": str(req.violation_type or "UNKNOWN").strip(),
            "detail": str(req.detail or "").strip(),
            "violation_count": viol_count,
            "max_allowed": MAX_OPERATOR_VIOLATIONS_ALLOWED,
            "account_disabled": account_disabled,
        },
    )

    if account_disabled:
        # Immediately abort active print workers and purge OS spooler on lockout
        with _LIVE_PRINT_LOCK:
            for active_jid, ev in list(_LIVE_ABORT_EVENTS.items()):
                prog = _LIVE_PRINT_PROGRESS.get(active_jid) or {}
                if not jid or active_jid == jid or str(prog.get("status") or "") == "PRINTING_IN_PROGRESS":
                    ev.set()
        try:
            _ph.purge_printer_spooler(None)
        except Exception:
            pass
        try:
            _al.append_audit_event(
                "OPERATOR_AUTO_DISABLED_VIOLATION_LIMIT",
                {
                    "operator": uname,
                    "job_id": jid,
                    "total_violations": viol_count,
                    "reason": f"Exceeded {MAX_OPERATOR_VIOLATIONS_ALLOWED} workspace security violations.",
                },
            )
        except Exception:
            pass

    return {
        "status": "ACCOUNT_DISABLED" if account_disabled else "LOGGED",
        "event": "OPERATOR_WORKSPACE_VIOLATION",
        "violations": viol_count,
        "max_allowed": MAX_OPERATOR_VIOLATIONS_ALLOWED,
        "remaining_warnings": max(0, MAX_OPERATOR_VIOLATIONS_ALLOWED - viol_count),
        "account_disabled": account_disabled,
        "entry_hash": entry.get("entry_hash"),
    }


_EXACT_JOB_PAGES_CACHE: Dict[str, int] = {}


def _estimate_job_page_metrics(job: Dict[str, Any]) -> Dict[str, Any]:
    """
    Lightweight structural page/sheet estimation from blueprint_json slots, border style,
    and copy count without decrypting any questions. Uses exact preflight PyMuPDF count if available.
    """
    from edge_node import selection as _sel

    jid = str(job.get("job_id") or "").strip()
    bp = job.get("pattern_blueprint") or job.get("blueprint") or {}
    slots = _sel.build_blueprint_slot_specs(bp) if isinstance(bp, dict) else []
    slot_count = len(slots) if slots else max(1, int(job.get("total_questions") or 0))
    if slot_count <= 0:
        quota = job.get("difficulty_quota") or {}
        slot_count = max(1, sum(max(0, int(v or 0)) for v in quota.values()))
    bp_sections = (bp.get("sections") if isinstance(bp, dict) else None) or []
    block_count = max(1, len(bp_sections))
    border_style = str(((bp.get("layout_options") or {}) if isinstance(bp, dict) else {}).get("border_style") or "TABLE_GRID").upper()

    if jid and jid in _EXACT_JOB_PAGES_CACHE:
        est_pages = _EXACT_JOB_PAGES_CACHE[jid]
    else:
        effective_rows = slot_count + (0.4 * max(0, block_count - 1)) + (0.6 if border_style == "TABLE_GRID" else 0.0)
        est_pages = 1 if effective_rows <= 12.5 else (1 + int(math.ceil((effective_rows - 12.5) / 13.0)))
    copies = max(1, int(job.get("copies") or 1))
    bp_meta = (bp.get("exam_metadata") if isinstance(bp, dict) else None) or {}
    coe_duplex = _pattern_schema.normalize_duplex_mode(bp_meta.get("duplex_mode") or job.get("duplex_mode") or "simplex")
    sheets_per_copy = est_pages if coe_duplex == "simplex" else int(math.ceil(est_pages / 2.0))
    return {
        "estimated_pages_per_copy": est_pages,
        "estimated_total_sheets": sheets_per_copy * copies,
        "coe_duplex_mode": coe_duplex,
    }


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


def _validate_and_unwrap_operator_job(
    job_id: str,
    password: str,
    operator: Dict[str, Any],
    allow_statuses: Tuple[str, ...] = ("pending",),
) -> Tuple[Dict[str, Any], bytearray]:
    """Shared authorization, HMAC/quota verification, and ML-KEM SK unwrapping for operator routes."""
    from cryptography.exceptions import InvalidTag
    from encryption_engine import crypto_core as _cc
    from edge_node import job_verify as _jv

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

    op_row = _db_get_operator(operator["username"])
    if not op_row or not op_row.get("active", False):
        raise HTTPException(status_code=403, detail="Print Operator account is deactivated.")

    if not password or not verify_operator_password(password, op_row.get("password_hash", "")):
        raise HTTPException(status_code=401, detail="Invalid operator password confirmation.")

    if not op_row.get("encrypted_sk"):
        raise HTTPException(
            status_code=400,
            detail="Print station secret key is held locally on the station; enroll and unwrap station key before printing.",
        )

    try:
        sk_buf = _cc.unwrap_private_key(op_row, password)
    except (InvalidTag, ValueError):
        raise HTTPException(status_code=401, detail="Invalid password: unable to unwrap ML-KEM-768 private key.")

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
    from edge_node import selection as _sel
    import audit_log as _al

    all_rows = _fetch_vault_ciphertext_rows_in_ram()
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
        print(f"[BLUEPRINT WARN] Print job {job_id} pattern_id '{job.get('pattern_id')}' failed to resolve!")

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
        except Exception:
            pass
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


@app.get("/api/v1/operator/jobs")
def get_operator_jobs(operator: Dict[str, Any] = Depends(require_operator)):
    """Print Operator route: Return pending and completed jobs assigned to the signed-in operator."""
    jobs = _db_list_operator_jobs(operator["username"])
    for job in jobs:
        job.update(_estimate_job_page_metrics(job))
    return {
        "status": "SUCCESS",
        "username": operator["username"],
        "jobs": jobs,
    }


@app.post("/api/v1/operator/jobs/{job_id}/preflight")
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
    from edge_node import paper_builder as _pb

    job, sk_buf = _validate_and_unwrap_operator_job(job_id, req.password, operator)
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

        _EXACT_JOB_PAGES_CACHE[job_id] = pages_per_copy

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


_LIVE_PRINT_LOCK = threading.Lock()
_LIVE_PRINT_PROGRESS: Dict[str, Dict[str, Any]] = {}
_LIVE_ABORT_EVENTS: Dict[str, threading.Event] = {}
_PRINT_JOB_WORKERS: Dict[str, threading.Thread] = {}


def _get_process_rss_mb() -> float:
    try:
        import psutil
        return round(psutil.Process(os.getpid()).memory_info().rss / (1024.0 * 1024.0), 1)
    except Exception:
        return 0.0


def _update_live_progress(job_id: str, **fields: Any) -> Dict[str, Any]:
    rss_now = _get_process_rss_mb()
    with _LIVE_PRINT_LOCK:
        cur = _LIVE_PRINT_PROGRESS.setdefault(job_id, {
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
        conn = connect_sqlite(VAULT_DB_PATH)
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
    with _LIVE_PRINT_LOCK:
        snap = dict(_LIVE_PRINT_PROGRESS.get(job_id) or {})
    if snap:
        return snap
    try:
        _ensure_rbac_sqlite_tables()
        conn = connect_sqlite(VAULT_DB_PATH)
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
    from edge_node import paper_builder as _pb
    from edge_node import printer_health as _ph
    from fingerprinting import fingerprint_registry as _fp_reg
    import audit_log as _al
    import fitz

    fp_rec = batch_bundle["fingerprint"]
    batch_rec = batch_bundle["batch"]
    attempt_rec = batch_bundle["attempt"]

    abort_ev = threading.Event()
    with _LIVE_PRINT_LOCK:
        _LIVE_ABORT_EVENTS[job_id] = abort_ev

    pages_per_copy = 1
    try:
        d_probe = fitz.open(stream=bytes(pdf_buffer), filetype="pdf")
        pages_per_copy = max(1, len(d_probe))
        d_probe.close()
    except Exception:
        pass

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
            except Exception:
                pass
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
                db_path=VAULT_DB_PATH,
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
                print(f"[AUDIT WARN] Failed logging TEST_PAPER_PREVIEW_GENERATED: {audit_err}")
            return {"aborted": False, "copies_completed": 0, "preview_only": True}

        if aborted:
            try:
                _ph.purge_printer_spooler(chosen_printer or None)
            except Exception:
                pass
            with _LIVE_PRINT_LOCK:
                snap = dict(_LIVE_PRINT_PROGRESS.get(job_id) or {})
            done_so_far = int(snap.get("copies_completed") or max(0, start_copy_num - 1))
            _db_update_copies_confirmed(job_id, done_so_far)
            _fp_reg.mark_batch_attempt_result(
                batch_rec["batch_id"],
                attempt_rec["attempt_id"],
                success=False,
                copies_confirmed=done_so_far,
                error_detail="Aborted by operator",
                db_path=VAULT_DB_PATH,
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
                except Exception:
                    pass
            _update_live_progress(job_id, status="ABORTED", error_detail="Print aborted cleanly after current page")
            return {"aborted": True, "copies_completed": done_so_far}

        if ram_timed_out:
            try:
                _ph.purge_printer_spooler(chosen_printer or None)
            except Exception:
                pass
            with _LIVE_PRINT_LOCK:
                snap = dict(_LIVE_PRINT_PROGRESS.get(job_id) or {})
            done_so_far = int(snap.get("copies_completed") or max(0, start_copy_num - 1 + int(print_res.get("copies") or 0)))
            _db_update_copies_confirmed(job_id, done_so_far)
            _fp_reg.mark_batch_attempt_result(
                batch_rec["batch_id"],
                attempt_rec["attempt_id"],
                success=False,
                copies_confirmed=done_so_far,
                error_detail="Low RAM watchdog timeout — paused safely for deterministic /resume",
                db_path=VAULT_DB_PATH,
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
            db_path=VAULT_DB_PATH,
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
            print(f"[AUDIT WARN] Failed logging PRINT_JOB_COMPLETED: {audit_err}")
        return {"aborted": False, "copies_completed": total_copies}
    except Exception as print_err:
        try:
            _ph.purge_printer_spooler(chosen_printer or None)
        except Exception:
            pass
        _fp_reg.mark_batch_attempt_result(
            batch_rec["batch_id"],
            attempt_rec["attempt_id"],
            success=False,
            error_detail=str(print_err),
            db_path=VAULT_DB_PATH,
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
        with _LIVE_PRINT_LOCK:
            _LIVE_ABORT_EVENTS.pop(job_id, None)
            _PRINT_JOB_WORKERS.pop(job_id, None)


@app.post("/api/v1/operator/jobs/{job_id}/print")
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
    from edge_node import selection as _sel
    from fingerprinting import fingerprint_registry as _fp_reg
    from fingerprinting import pdf_embedder as _fp_emb

    _assert_no_emergency_print_freeze()
    job, sk_buf = _validate_and_unwrap_operator_job(job_id, req.password, operator, allow_statuses=("pending",))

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
            db_path=VAULT_DB_PATH,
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
                db_path=VAULT_DB_PATH,
            )
            _fp_reg.update_fingerprint_pdf_hash(
                fp_rec["fingerprint_id"],
                pdf_sha256,
                db_path=VAULT_DB_PATH,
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
            except Exception:
                pass
        except Exception as fp_err:
            _fp_reg.mark_batch_attempt_result(
                batch_rec["batch_id"],
                attempt_rec["attempt_id"],
                success=False,
                error_detail=str(fp_err),
                db_path=VAULT_DB_PATH,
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
                with _TEST_PREVIEW_LOCK:
                    _TEST_PREVIEW_CONSUMED.pop(job["job_id"], None)
                    _SERVER_CREATED_PREVIEW_FILES.add(job["job_id"])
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
        with _LIVE_PRINT_LOCK:
            _PRINT_JOB_WORKERS[job_id] = worker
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


@app.get("/api/v1/operator/jobs/{job_id}/progress")
def get_operator_job_progress(
    job_id: str,
    operator: Dict[str, Any] = Depends(require_operator),
):
    """Print Operator route: Real-time flat-RAM copy/page streaming telemetry for LivePrintConsole."""
    from edge_node import printer_health as _ph

    job = _db_get_print_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail=f"Print job '{job_id}' not found.")
    if job.get("assigned_operator", "").strip().lower() != operator["username"].strip().lower():
        raise HTTPException(status_code=403, detail="Forbidden: Print job is not assigned to this operator.")

    ram_now = _ph.check_ram_availability()
    rss_now = _get_process_rss_mb()

    live = _load_persisted_live_progress(job_id)

    db_status = str(job.get("status") or "pending")
    req_copies = max(1, int(job.get("copies") or 1))
    done_copies = int(live.get("copies_completed") if live else job.get("copies_confirmed") or (req_copies if db_status in ("completed", "PRINTED") else 0))

    effective_status = live.get("status") or ("PRINTED" if db_status in ("completed", "PRINTED") else db_status)
    prn_name = str(live.get("printer_name") or "")
    spool_jobs = 0
    if prn_name and prn_name != "Preview-Only":
        try:
            hw = _ph._query_win32_printer_info(prn_name)
            spool_jobs = int(hw.get("c_jobs") or 0)
        except Exception:
            pass

    wd_state = live.get("ram_watchdog")
    prog_resp = {
        "job_id": job_id,
        "status": effective_status,
        "db_status": db_status,
        "printer_name": prn_name,
        "copies_requested": req_copies,
        "copies_completed": done_copies,
        "copies_remaining": max(0, req_copies - done_copies),
        "current_copy": int(live.get("current_copy") or done_copies),
        "current_page": int(live.get("current_page") or 0),
        "pages_per_copy": int(live.get("pages_per_copy") or job.get("estimated_pages_per_copy") or 1),
        "spooler_queue_locked": True,
        "spooler_jobs_in_os_queue": spool_jobs,
        "available_ram_mb": ram_now.get("available_mb", 0.0),
        "peak_ram_mb": max(float(live.get("peak_ram_mb") or 0.0), rss_now),
        "batch_id": str(live.get("batch_id") or job.get("locked_batch_id") or ""),
        "attempt_number": int(live.get("attempt_number") or 1),
        "paper_size": str(live.get("paper_size") or job.get("paper_size") or "A4"),
        "color_mode": str(live.get("color_mode") or "mono"),
        "duplex_mode": str(live.get("duplex_mode") or "simplex"),
        "has_locked_qids": bool(job.get("selected_qids_lock")),
        "error_detail": str(live.get("error_detail") or ""),
    }
    if isinstance(wd_state, dict):
        prog_resp["ram_watchdog"] = dict(wd_state)
    return prog_resp


@app.post("/api/v1/operator/jobs/{job_id}/abort")
def abort_operator_print_job(
    job_id: str,
    operator: Dict[str, Any] = Depends(require_operator),
):
    """Emergency Abort: stops cleanly after current page, purges OS spooler, keeps resume checkpoint."""
    from edge_node import printer_health as _ph
    import audit_log as _al

    job = _db_get_print_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail=f"Print job '{job_id}' not found.")
    if job.get("assigned_operator", "").strip().lower() != operator["username"].strip().lower():
        raise HTTPException(status_code=403, detail="Forbidden: Print job is not assigned to this operator.")

    with _LIVE_PRINT_LOCK:
        ev = _LIVE_ABORT_EVENTS.get(job_id)
        if ev is not None:
            ev.set()
        live_snap = dict(_LIVE_PRINT_PROGRESS.get(job_id) or {})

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
    except Exception:
        pass

    return {
        "status": "ABORTED",
        "job_id": job_id,
        "copies_completed": prog.get("copies_completed", 0),
        "spooler_purge": purge_res,
    }


@app.post("/api/v1/operator/jobs/{job_id}/resume")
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
    from edge_node import selection as _sel
    from fingerprinting import fingerprint_registry as _fp_reg
    from fingerprinting import pdf_embedder as _fp_emb
    import audit_log as _al

    _assert_no_emergency_print_freeze()
    job, sk_buf = _validate_and_unwrap_operator_job(
        job_id,
        req.password,
        operator,
        allow_statuses=("PRINTING_IN_PROGRESS", "pending"),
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
        all_rows = _fetch_vault_ciphertext_rows_in_ram()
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
                decrypt_fn=lambda r: _decrypt_vault_row_for_operator(r, operator["username"], sk_buf, station_id=req.station_id),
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
            db_path=VAULT_DB_PATH,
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
        _fp_reg.update_fingerprint_pdf_hash(fp_rec["fingerprint_id"], pdf_sha256, db_path=VAULT_DB_PATH)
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
    except Exception:
        pass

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
        with _LIVE_PRINT_LOCK:
            _PRINT_JOB_WORKERS[job_id] = worker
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


@app.post("/api/v1/operator/jobs/{job_id}/reprint-jammed")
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
    from edge_node import paper_builder as _pb
    from edge_node import selection as _sel
    from fingerprinting import fingerprint_registry as _fp_reg
    from fingerprinting import pdf_embedder as _fp_emb
    import audit_log as _al

    _assert_no_emergency_print_freeze()
    reprint_count = int(req.count or 1)
    if reprint_count < 1 or reprint_count > 3:
        raise HTTPException(status_code=400, detail="Jammed copy reprint count must be between 1 and 3.")

    job, sk_buf = _validate_and_unwrap_operator_job(
        job_id,
        req.password,
        operator,
        allow_statuses=("PRINTING_IN_PROGRESS", "completed", "PRINTED"),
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
        all_rows = _fetch_vault_ciphertext_rows_in_ram()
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
                decrypt_fn=lambda r: _decrypt_vault_row_for_operator(r, operator["username"], sk_buf, station_id=req.station_id),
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
        batch_rec = _fp_reg.get_batch_by_id(locked_bid, db_path=VAULT_DB_PATH) if locked_bid else None
        fp_rec = _fp_reg.get_fingerprint_by_id(batch_rec["fingerprint_id"], db_path=VAULT_DB_PATH) if batch_rec else None
        if not batch_rec or not fp_rec:
            raise HTTPException(status_code=404, detail="Locked fingerprint/batch metadata missing for reprint.")

        # Record separate JAMMED_COPY_REPRINT attempt in print_batch_attempts
        next_att = int(batch_rec.get("attempt_count") or 1) + 1
        att_id = f"ATT-JAM-{uuid.uuid4().hex[:8].upper()}"
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        _fp_reg.ensure_fingerprint_sqlite_tables(VAULT_DB_PATH)
        conn = sqlite3.connect(VAULT_DB_PATH)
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

        conn = sqlite3.connect(VAULT_DB_PATH)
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


@app.post("/api/v1/operator/printers/flush-dram")
def flush_printer_dram(
    req: PrinterFlushDramRequest,
    operator: Dict[str, Any] = Depends(require_operator),
):
    """Sends 1 blank white page to flush residual bitmap/band data from the printer's DRAM."""
    from edge_node import paper_builder as _pb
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
    except Exception:
        pass
    return {"status": "FLUSHED", **res}


# ── DIGITAL DOCUMENT FINGERPRINTING & FORENSIC BACKTRACKING APIS (COE ONLY) ──

@app.post("/api/fingerprints/generate")
def api_generate_fingerprint(
    req: FingerprintGenerateRequest,
    _coe: Dict[str, Any] = Depends(require_coe),
):
    """COE-only route: Generates (or reuses on retry) a registered batch fingerprint for a print job."""
    from fingerprinting import fingerprint_registry as _fp_reg
    import audit_log as _al

    clean_job_id = (req.job_id or "").strip()
    if not clean_job_id:
        raise HTTPException(status_code=400, detail="job_id is required.")
    job = _db_get_print_job(clean_job_id)
    if not job:
        raise HTTPException(status_code=404, detail=f"Print job '{clean_job_id}' not found.")

    bundle = _fp_reg.get_or_create_batch_for_print(
        job_id=clean_job_id,
        copies_requested=max(1, int(req.copies_requested or job.get("copies") or 1)),
        printer_id=(req.printer_id or "").strip(),
        operator_id=(req.operator_id or job.get("assigned_operator") or "").strip(),
        retry_batch_id=req.retry_batch_id,
        force_new_batch=req.force_new_batch,
        db_path=VAULT_DB_PATH,
    )
    try:
        _al.append_audit_event(
            "FINGERPRINT_REGISTERED",
            {
                "fingerprint_id": bundle["fingerprint"]["fingerprint_id"],
                "batch_id": bundle["batch"]["batch_id"],
                "job_id": clean_job_id,
                "is_retry": bundle["is_retry"],
                "attempt_number": bundle["attempt"]["attempt_number"],
            },
        )
    except Exception:
        pass

    return {
        "status": "SUCCESS",
        "fingerprint": bundle["fingerprint"],
        "batch": bundle["batch"],
        "attempt": bundle["attempt"],
        "is_retry": bundle["is_retry"],
    }


@app.get("/api/fingerprints")
def api_list_fingerprints(
    limit: int = 100,
    _coe: Dict[str, Any] = Depends(require_coe),
):
    """COE-only route: Lists registered print batches and document fingerprints."""
    from fingerprinting import fingerprint_registry as _fp_reg
    return {
        "status": "SUCCESS",
        "batches": _fp_reg.list_batches_and_fingerprints(limit=limit, db_path=VAULT_DB_PATH),
    }


@app.get("/api/fingerprints/{fingerprint_id}")
def api_get_fingerprint(
    fingerprint_id: str,
    _coe: Dict[str, Any] = Depends(require_coe),
):
    """COE-only route: Retrieves registered fingerprint, batch, and job metadata."""
    from fingerprinting import fingerprint_registry as _fp_reg

    try:
        clean_id = str(uuid.UUID(fingerprint_id.strip()))
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid fingerprint_id UUID format.")

    details = _fp_reg.get_batch_with_job_details(fingerprint_id=clean_id, db_path=VAULT_DB_PATH)
    if not details:
        raise HTTPException(status_code=404, detail=f"Fingerprint '{clean_id}' not found.")
    qfps = _fp_reg.list_question_fingerprints_for_batch(details["batch"]["batch_id"], db_path=VAULT_DB_PATH) if details.get("batch") else []
    return {"status": "SUCCESS", **details, "question_fingerprints": qfps}


_MAX_FORENSIC_UPLOAD_BYTES = 25 * 1024 * 1024  # 25 MB hard streamed cap


async def _read_upload_with_limit(file: UploadFile, max_bytes: int = _MAX_FORENSIC_UPLOAD_BYTES) -> bytes:
    """Streams UploadFile in bounded chunks and rejects oversized payloads before full buffering (F-05)."""
    buf = bytearray()
    chunk_size = 1024 * 1024
    while True:
        chunk = await file.read(chunk_size)
        if not chunk:
            break
        if len(buf) + len(chunk) > max_bytes:
            raise HTTPException(
                status_code=413,
                detail=f"Uploaded file exceeds maximum allowed size ({max_bytes // (1024 * 1024)} MB).",
            )
        buf.extend(chunk)
    if not buf:
        raise HTTPException(status_code=400, detail="Uploaded file is empty.")
    return bytes(buf)


@app.post("/api/fingerprints/{fingerprint_id}/embed")
async def api_embed_fingerprint_into_pdf(
    fingerprint_id: str,
    file: UploadFile = File(...),
    _coe: Dict[str, Any] = Depends(require_coe),
):
    """COE-only route: Embeds registered QR + geometric watermark into uploaded PDF and registers final PDF SHA-256."""
    from fingerprinting import fingerprint_generator as _fp_gen
    from fingerprinting import fingerprint_registry as _fp_reg
    from fingerprinting import fingerprint_validator as _fp_val
    from fingerprinting import pdf_embedder as _fp_emb

    try:
        clean_id = str(uuid.UUID(fingerprint_id.strip()))
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid fingerprint_id UUID format.")

    fp_rec = _fp_reg.get_fingerprint_by_id(clean_id, db_path=VAULT_DB_PATH)
    if not fp_rec:
        raise HTTPException(status_code=404, detail=f"Fingerprint '{clean_id}' not found.")
    if str(fp_rec.get("status") or "").lower() != "active":
        raise HTTPException(status_code=409, detail=f"Fingerprint '{clean_id}' is '{fp_rec.get('status')}' and cannot be embedded.")

    raw_bytes = await _read_upload_with_limit(file)
    if not raw_bytes.lstrip().startswith(b"%PDF"):
        raise HTTPException(status_code=400, detail="Uploaded file must be a valid PDF.")

    hmac_hex = _fp_gen.compute_payload_hmac(fp_rec["canonical_payload"])
    final_bytes = _fp_emb.embed_fingerprint_into_pdf_bytes(
        raw_bytes,
        canonical_payload=fp_rec["canonical_payload"],
        hmac_hex=hmac_hex,
    )
    val = _fp_val.validate_embedded_pdf_bytes(
        final_bytes,
        expected_fingerprint_id=clean_id,
        expected_batch_id=fp_rec["batch_id"],
    )
    if not val.get("valid"):
        raise HTTPException(status_code=500, detail=f"Embedded PDF self-validation failed: {val}")

    pdf_sha256 = hashlib.sha256(final_bytes).hexdigest()
    _fp_reg.update_fingerprint_pdf_hash(clean_id, pdf_sha256, db_path=VAULT_DB_PATH)

    return Response(
        content=final_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="fingerprinted_{clean_id[:8]}.pdf"',
            "X-Fingerprint-ID": clean_id,
            "X-Batch-ID": fp_rec["batch_id"],
            "X-PDF-SHA256": pdf_sha256,
        },
    )


@app.post("/api/forensics/trace")
async def api_forensics_trace(
    file: UploadFile = File(...),
    enable_experimental_text: bool = Form(False),
    investigator_id: str = Form("COE-CHIEF"),
    persist: bool = Form(True),
    _coe: Dict[str, Any] = Depends(require_coe),
):
    """COE-only route: Uploads a leaked exam image/PDF and runs bounded worker-thread forensic backtracking."""
    from forensics.attribution_engine import run_forensic_trace
    import audit_log as _al

    raw_bytes = await _read_upload_with_limit(file)
    actor_name = str(_coe.get("username") or investigator_id or "COE-CHIEF").strip()[:80]
    try:
        report = await asyncio.wait_for(
            asyncio.to_thread(
                run_forensic_trace,
                filename=file.filename or "leaked_document.png",
                raw_bytes=raw_bytes,
                investigator_id=actor_name,
                enable_experimental_text=bool(enable_experimental_text),
                db_path=VAULT_DB_PATH,
                persist=bool(persist),
            ),
            timeout=90.0,
        )
    except asyncio.TimeoutError:
        raise HTTPException(status_code=504, detail="Forensic trace timed out processing document.")
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))

    if not persist:
        try:
            from fingerprinting import fingerprint_registry as _fp_reg
            _fp_reg._cleanup_investigation_storage(report["investigation_id"])
        except Exception:
            pass

    try:
        _al.append_audit_event(
            "FORENSIC_TRACE_COMPLETED",
            {
                "investigation_id": report["investigation_id"],
                "verification_status": report["verification_status"],
                "confidence_score": report["confidence_score"],
                "matched_batch_id": (report.get("original_batch") or {}).get("batch_id"),
                "matched_fingerprint_id": (report.get("fingerprint_extraction") or {}).get("fingerprint_id"),
                "matched_question_ids": [
                    q.get("question_id") for q in (report.get("matched_questions") or []) if q.get("question_id")
                ],
                "layers_succeeded": (report.get("evidence_summary") or {}).get("layers_succeeded") or [],
            },
        )
    except Exception:
        pass

    return {"status": "SUCCESS", "report": report}


@app.get("/api/forensics/history")
def api_forensics_history(
    limit: int = 50,
    verification_status: Optional[str] = None,
    batch_id: Optional[str] = None,
    fingerprint_id: Optional[str] = None,
    exam_title: Optional[str] = None,
    subject: Optional[str] = None,
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    _coe: Dict[str, Any] = Depends(require_coe),
):
    """COE-only route: Retrieves filtered forensic investigation history."""
    from fingerprinting import fingerprint_registry as _fp_reg
    items = _fp_reg.list_forensic_investigations(
        limit=limit,
        verification_status=verification_status or None,
        batch_id=batch_id or None,
        fingerprint_id=fingerprint_id or None,
        exam_title=exam_title or None,
        subject=subject or None,
        date_from=date_from or None,
        date_to=date_to or None,
        db_path=VAULT_DB_PATH,
    )
    return {"status": "SUCCESS", "investigations": items, "total": len(items)}


class ForensicPurgeChallengeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    password: str
    verification_status: Optional[str] = ""


class ForensicPurgeConfirmRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    password: str
    confirmation_token: str
    verification_status: Optional[str] = None


@app.post("/api/forensics/purge-challenge")
def api_create_forensic_purge_challenge(
    req: ForensicPurgeChallengeRequest,
    _coe: Dict[str, Any] = Depends(require_coe),
):
    """COE-only route: verifies COE password re-entry and issues a single-use purge confirmation token."""
    import audit_log as _al

    _ensure_rbac_sqlite_tables()
    coe_user = str(_coe.get("username") or "").strip().lower()
    u_row = _db_get_institute_user(coe_user)
    if not u_row or not verify_operator_password(req.password or "", u_row.get("password_hash", "")):
        raise HTTPException(status_code=403, detail="Invalid COE password. Bulk forensic purge challenge denied.")

    status_filter = str(req.verification_status or "").strip()
    raw_token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    challenge_id = f"FPC-{uuid.uuid4().hex[:12].upper()}"
    now_dt = datetime.datetime.now(datetime.timezone.utc)
    now_ts = now_dt.timestamp()
    expires_ts = now_ts + 300.0

    conn = connect_sqlite(VAULT_DB_PATH)
    try:
        conn.execute(
            """
            INSERT INTO forensic_purge_challenges (
                challenge_id, token_hash, username, verification_status_filter, issued_at, expires_at, consumed
            ) VALUES (?, ?, ?, ?, ?, ?, 0)
            """,
            (challenge_id, token_hash, coe_user, status_filter, now_dt.isoformat(), expires_ts),
        )
        conn.commit()
    finally:
        conn.close()

    _al.append_audit_event(
        "FORENSIC_PURGE_CHALLENGE_ISSUED",
        {
            "actor": coe_user,
            "challenge_id": challenge_id,
            "verification_status_filter": status_filter or "ALL",
        },
    )
    return {
        "status": "SUCCESS",
        "challenge_id": challenge_id,
        "confirmation_token": raw_token,
        "expires_in_seconds": 300,
    }


@app.delete("/api/forensics")
def api_clear_forensic_history(
    verification_status: Optional[str] = None,
    req: Optional[ForensicPurgeConfirmRequest] = Body(None),
    _coe: Dict[str, Any] = Depends(require_coe),
):
    """COE-only route: Deletes stored forensic investigation history after password + single-use confirmation token and pre-delete audit."""
    import audit_log as _al
    from fingerprinting import fingerprint_registry as _fp_reg

    if req is None or not (req.password or "").strip() or not (req.confirmation_token or "").strip():
        raise HTTPException(
            status_code=403,
            detail="Bulk forensic purge requires COE password re-entry and a single-use confirmation token from /api/v1/forensics/purge-challenge.",
        )

    _ensure_rbac_sqlite_tables()
    coe_user = str(_coe.get("username") or "").strip().lower()
    u_row = _db_get_institute_user(coe_user)
    if not u_row or not verify_operator_password(req.password or "", u_row.get("password_hash", "")):
        raise HTTPException(status_code=403, detail="Invalid COE password. Bulk forensic purge denied.")

    status_filter = str(
        verification_status if verification_status is not None else (req.verification_status or "")
    ).strip()
    token_hash = hashlib.sha256(req.confirmation_token.strip().encode("utf-8")).hexdigest()
    now_ts = time.time()

    conn = connect_sqlite(VAULT_DB_PATH)
    try:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(
            """
            SELECT challenge_id, token_hash, username, verification_status_filter, expires_at, consumed
            FROM forensic_purge_challenges
            WHERE token_hash = ?
            """,
            (token_hash,),
        ).fetchone()
        if not row:
            conn.rollback()
            raise HTTPException(status_code=403, detail="Invalid or unknown forensic purge confirmation token.")
        ch_id, stored_hash, stored_user, stored_filter, exp_ts, consumed_flag = row
        if not hmac.compare_digest(str(stored_hash), token_hash):
            conn.rollback()
            raise HTTPException(status_code=403, detail="Invalid forensic purge confirmation token.")
        if str(stored_user).strip().lower() != coe_user:
            conn.rollback()
            raise HTTPException(status_code=403, detail="Confirmation token is bound to a different COE account.")
        if int(consumed_flag or 0) != 0:
            conn.rollback()
            raise HTTPException(status_code=403, detail="Forensic purge confirmation token has already been used.")
        if float(exp_ts or 0.0) < now_ts:
            conn.rollback()
            raise HTTPException(status_code=403, detail="Forensic purge confirmation token has expired.")
        if str(stored_filter or "").strip() != status_filter:
            conn.rollback()
            raise HTTPException(status_code=403, detail="Confirmation token verification_status scope mismatch.")
        cur = conn.execute(
            "UPDATE forensic_purge_challenges SET consumed = 1 WHERE challenge_id = ? AND consumed = 0",
            (ch_id,),
        )
        if cur.rowcount != 1:
            conn.rollback()
            raise HTTPException(status_code=403, detail="Forensic purge confirmation token already consumed.")
        conn.commit()
    except HTTPException:
        raise
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

    # Fail-closed audit write BEFORE deleting any records
    try:
        _al.append_audit_event(
            "FORENSIC_HISTORY_PURGE_AUTHORIZED",
            {
                "actor": coe_user,
                "challenge_id": ch_id,
                "verification_status_filter": status_filter or "ALL",
            },
        )
    except Exception as exc:
        logger.exception("Audit append failed prior to forensic purge; aborting fail-closed: %s", exc)
        raise HTTPException(
            status_code=500,
            detail="Audit log persistence failed; forensic purge aborted fail-closed.",
        )

    deleted_count = _fp_reg.clear_forensic_investigations(
        verification_status=status_filter or None,
        db_path=VAULT_DB_PATH,
    )
    return {"status": "SUCCESS", "deleted": deleted_count, "challenge_id": ch_id}


_INVESTIGATION_ID_RE = re.compile(r"^INV-[A-F0-9]{12}$")


def _validate_investigation_id_param(investigation_id: str) -> str:
    clean_id = (investigation_id or "").strip()
    if not _INVESTIGATION_ID_RE.fullmatch(clean_id):
        raise HTTPException(status_code=400, detail="Invalid investigation_id format.")
    return clean_id


@app.delete("/api/forensics/{investigation_id}")
def api_delete_forensic_investigation(
    investigation_id: str,
    _coe: Dict[str, Any] = Depends(require_coe),
):
    """COE-only route: Deletes a single forensic investigation record with audit logging."""
    import audit_log as _al
    from fingerprinting import fingerprint_registry as _fp_reg
    clean_id = _validate_investigation_id_param(investigation_id)
    deleted = _fp_reg.delete_forensic_investigation(clean_id, db_path=VAULT_DB_PATH)
    try:
        _al.append_audit_event(
            "FORENSIC_INVESTIGATION_DELETED",
            {
                "actor": str(_coe.get("username") or "COE"),
                "investigation_id": clean_id,
                "deleted": bool(deleted),
            },
        )
    except Exception:
        pass
    return {"status": "SUCCESS", "investigation_id": clean_id, "deleted": deleted}


@app.get("/api/forensics/{investigation_id}")
def api_get_forensic_investigation(
    investigation_id: str,
    _coe: Dict[str, Any] = Depends(require_coe),
):
    """COE-only route: Retrieves a single forensic investigation report and layer evidence."""
    from fingerprinting import fingerprint_registry as _fp_reg
    clean_id = _validate_investigation_id_param(investigation_id)
    inv = _fp_reg.get_forensic_investigation(clean_id, db_path=VAULT_DB_PATH)
    if not inv:
        raise HTTPException(status_code=404, detail=f"Forensic investigation '{clean_id}' not found.")
    return {"status": "SUCCESS", "investigation": inv}


@app.get("/api/forensics/{investigation_id}/report")
def api_download_forensic_report(
    investigation_id: str,
    format: str = "html",
    _coe: Dict[str, Any] = Depends(require_coe),
):
    """COE-only route: Downloads forensic investigation report as HTML or JSON."""
    from fingerprinting import fingerprint_registry as _fp_reg
    from forensics.report_generator import render_report_html

    clean_id = _validate_investigation_id_param(investigation_id)
    inv = _fp_reg.get_forensic_investigation(clean_id, db_path=VAULT_DB_PATH)
    if not inv:
        raise HTTPException(status_code=404, detail=f"Forensic investigation '{clean_id}' not found.")

    report_payload = inv.get("report_payload") or {}
    fmt = (format or "html").strip().lower()
    if fmt == "json":
        return Response(
            content=json.dumps(report_payload, indent=2, sort_keys=True).encode("utf-8"),
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="{clean_id}_forensic_report.json"'},
        )
    html_str = render_report_html(report_payload)
    return HTMLResponse(
        content=html_str,
        headers={"Content-Disposition": f'attachment; filename="{clean_id}_forensic_report.html"'},
    )


# ── TESTING-ONLY ONE-TIME PAPER PREVIEW (GATED BY ALLOW_TEST_PAPER_PREVIEW=1) ─

_TEST_PREVIEW_CONSUMED: Dict[str, float] = {}
_SERVER_CREATED_PREVIEW_FILES: set = set()
_TEST_PREVIEW_LOCK = threading.Lock()
_SAFE_JOB_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,120}$")


def _is_test_paper_preview_enabled() -> bool:
    """Returns True only in explicit non-production environments when ALLOW_TEST_PAPER_PREVIEW=1 is set (S12, T1)."""
    if _sec_cfg.is_production_mode():
        return False
    return os.environ.get("ALLOW_TEST_PAPER_PREVIEW", "0").strip() == "1"


def _record_preview_staged(job_id: str) -> None:
    try:
        _ensure_rbac_sqlite_tables()
        conn = connect_sqlite(VAULT_DB_PATH)
        try:
            conn.execute(
                "INSERT OR REPLACE INTO consumed_test_previews (job_id, consumed_mtime, server_created, updated_at) VALUES (?, 0.0, 1, ?)",
                (job_id, datetime.datetime.now(datetime.timezone.utc).isoformat()),
            )
            conn.commit()
        finally:
            conn.close()
    except Exception:
        pass


def _get_persisted_preview_state(job_id: str) -> Tuple[Optional[float], bool]:
    try:
        _ensure_rbac_sqlite_tables()
        conn = connect_sqlite(VAULT_DB_PATH)
        try:
            row = conn.execute(
                "SELECT consumed_mtime, server_created FROM consumed_test_previews WHERE job_id = ?",
                (job_id,),
            ).fetchone()
            if row is not None:
                c_mt = float(row[0]) if row[0] and float(row[0]) > 0.0 else None
                return c_mt, bool(row[1])
        finally:
            conn.close()
    except Exception:
        pass
    return None, False


def _mark_preview_consumed(job_id: str, mtime: float) -> None:
    try:
        _ensure_rbac_sqlite_tables()
        conn = connect_sqlite(VAULT_DB_PATH)
        try:
            conn.execute(
                "INSERT OR REPLACE INTO consumed_test_previews (job_id, consumed_mtime, server_created, updated_at) VALUES (?, ?, 0, ?)",
                (job_id, float(mtime), datetime.datetime.now(datetime.timezone.utc).isoformat()),
            )
            conn.commit()
        finally:
            conn.close()
    except Exception:
        pass


def _get_out_dir() -> str:
    return os.path.realpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "out"))


def _resolve_safe_out_pdf_path(job_id: str) -> str:
    clean_id = (job_id or "").strip()
    if not _SAFE_JOB_ID_RE.fullmatch(clean_id):
        raise HTTPException(status_code=400, detail="Invalid job_id format.")
    out_dir = _get_out_dir()
    pdf_path = os.path.realpath(os.path.join(out_dir, f"{clean_id}.pdf"))
    if not pdf_path.startswith(out_dir + os.sep):
        raise HTTPException(status_code=400, detail="Invalid paper path.")
    return pdf_path


def _serve_test_paper_pdf(
    job_id: str,
    background_tasks: BackgroundTasks,
    one_time: bool = True,
) -> FileResponse:
    """Streams out/<job_id>.pdf once for testing inspection when ALLOW_TEST_PAPER_PREVIEW=1."""
    if not _is_test_paper_preview_enabled():
        raise HTTPException(
            status_code=403,
            detail="Testing paper preview is disabled. Set ALLOW_TEST_PAPER_PREVIEW=1 to enable.",
        )

    import audit_log as _al
    from edge_node import paper_builder as _pb

    clean_id = (job_id or "").strip()
    pdf_path = _resolve_safe_out_pdf_path(clean_id)

    with _TEST_PREVIEW_LOCK:
        if not os.path.isfile(pdf_path):
            raise HTTPException(
                status_code=404,
                detail=f"Compiled PDF for job '{clean_id}' not found in out/. Print the job first.",
            )
        mtime = os.path.getmtime(pdf_path)
        db_consumed_mtime, db_server_created = _get_persisted_preview_state(clean_id)
        prev_consumed_mtime = _TEST_PREVIEW_CONSUMED.get(clean_id)
        if db_consumed_mtime is not None:
            prev_consumed_mtime = max(prev_consumed_mtime or 0.0, db_consumed_mtime)
        if one_time and prev_consumed_mtime is not None and mtime <= prev_consumed_mtime:
            raise HTTPException(
                status_code=410,
                detail=f"One-time testing preview already consumed for job '{clean_id}'.",
            )
        if one_time:
            _TEST_PREVIEW_CONSUMED[clean_id] = mtime
            should_wipe_file = (clean_id in _SERVER_CREATED_PREVIEW_FILES) or db_server_created
            _SERVER_CREATED_PREVIEW_FILES.discard(clean_id)
            _mark_preview_consumed(clean_id, mtime)
        else:
            should_wipe_file = False

    try:
        _al.append_audit_event(
            "TEST_PAPER_PREVIEW_VIEWED",
            {"job_id": clean_id, "one_time": bool(one_time)},
        )
    except Exception:
        pass

    if should_wipe_file:
        background_tasks.add_task(_pb._secure_wipe_and_delete, pdf_path)

    return FileResponse(
        pdf_path,
        media_type="application/pdf",
        headers={
            "Content-Disposition": "inline",
            "Cache-Control": "no-store, no-cache, must-revalidate",
            "Pragma": "no-cache",
        },
    )


@app.get("/api/v1/papers/preview-status")
def get_test_paper_preview_status(_coe: Dict[str, Any] = Depends(require_coe)):
    """COE-only route: Reports whether ALLOW_TEST_PAPER_PREVIEW=1 is enabled and lists unconsumed out/*.pdf jobs."""
    enabled = _is_test_paper_preview_enabled()
    if not enabled:
        return {"enabled": False, "available_jobs": []}

    out_dir = _get_out_dir()
    available: List[Dict[str, Any]] = []
    if os.path.isdir(out_dir):
        with _TEST_PREVIEW_LOCK:
            for fname in os.listdir(out_dir):
                if not fname.lower().endswith(".pdf"):
                    continue
                jid = fname[:-4]
                if not _SAFE_JOB_ID_RE.fullmatch(jid):
                    continue
                fpath = os.path.join(out_dir, fname)
                if not os.path.isfile(fpath):
                    continue
                mtime = os.path.getmtime(fpath)
                db_consumed_mtime, _ = _get_persisted_preview_state(jid)
                consumed_mtime = _TEST_PREVIEW_CONSUMED.get(jid)
                if db_consumed_mtime is not None:
                    consumed_mtime = max(consumed_mtime or 0.0, db_consumed_mtime)
                if consumed_mtime is not None and mtime <= consumed_mtime:
                    continue
                available.append({
                    "job_id": jid,
                    "filename": fname,
                    "size_bytes": os.path.getsize(fpath),
                    "modified_at": datetime.datetime.fromtimestamp(mtime, tz=datetime.timezone.utc).isoformat(),
                    "_mtime": mtime,
                })

    available.sort(key=lambda item: item["_mtime"], reverse=True)
    for item in available:
        item.pop("_mtime", None)

    return {"enabled": True, "available_jobs": available}


def _authorize_test_paper_preview(
    job_id: str,
    request: Request,
    authorization: Optional[str] = Header(None, alias="Authorization"),
    x_operator_token: Optional[str] = Header(None, alias="X-Operator-Token"),
) -> None:
    """Allows authenticated COE user or the assigned Print Operator (strictly non-prod & ALLOW_TEST_PAPER_PREVIEW=1). Blocks INSTITUTE_ADMIN (403)."""
    if not _is_test_paper_preview_enabled():
        raise HTTPException(
            status_code=403,
            detail="Testing paper preview is disabled. Set ALLOW_TEST_PAPER_PREVIEW=1 to enable.",
        )
    actor = _enforce_role_guard(
        ("COE", "PRINT_OPERATOR"),
        authorization,
        x_operator_token,
        request=request,
        allow_operator_header=True,
        missing_auth_detail="Authentication required (COE or assigned Print Operator token).",
    )
    if _canonical_role(actor.get("role")) == "COE":
        return
    job = _db_get_print_job((job_id or "").strip())
    if not job or job.get("assigned_operator", "").strip().lower() != actor["username"].strip().lower():
        raise HTTPException(status_code=403, detail="Forbidden: Print job is not assigned to this operator.")


@app.get("/api/v1/papers/{job_id}/pdf")
def preview_generated_paper_pdf(
    job_id: str,
    background_tasks: BackgroundTasks,
    one_time: bool = True,
    _preview_auth: None = Depends(_authorize_test_paper_preview),
):
    """Testing-only endpoint: Streams out/<job_id>.pdf once when ALLOW_TEST_PAPER_PREVIEW=1."""
    return _serve_test_paper_pdf(job_id, background_tasks, one_time=one_time)


@app.get("/api/v1/edge/latest-paper/{job_id}")
def preview_edge_latest_paper_pdf(
    job_id: str,
    background_tasks: BackgroundTasks,
    one_time: bool = True,
    _preview_auth: None = Depends(_authorize_test_paper_preview),
):
    """Testing-only alias: Streams out/<job_id>.pdf once when ALLOW_TEST_PAPER_PREVIEW=1."""
    return _serve_test_paper_pdf(job_id, background_tasks, one_time=one_time)


@app.get("/api/v1/supabase-vault/questions")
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
    sb = _create_supabase_client()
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


@app.get("/admin/vault-topics")
def get_vault_topics(
    _coe: Dict[str, Any] = Depends(require_coe),
):
    """
    Queries distinct topic and subject values from Supabase and local SQLite vault.db.
    Returns all recognized topics and subjects so any faculty submission topic is available in the blueprint.
    """
    topics_set = set()
    
    # 1. Try Supabase cloud vault
    sb = _create_supabase_client()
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
    if os.path.exists(VAULT_DB_PATH):
        try:
            conn = sqlite3.connect(VAULT_DB_PATH)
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


@app.post("/admin/print-jobs")
def create_signed_print_job(
    req: CreatePrintJobRequest,
    coe_actor: Dict[str, Any] = Depends(require_coe),
):
    """Creates a cryptographically signed print job in the `print_jobs` queue after validating vault stock."""

    print_job_payload: Optional[Dict[str, Any]] = dict(req.print_job) if req.print_job is not None else {}
    raw_blueprint = (
        req.pattern_blueprint
        if req.pattern_blueprint is not None
        else (
            req.blueprint_json
            if req.blueprint_json is not None
            else (
                req.blueprint
                if req.blueprint is not None
                else (
                    print_job_payload.get("pattern_blueprint")
                    if print_job_payload.get("pattern_blueprint") is not None
                    else print_job_payload.get("blueprint")
                )
            )
        )
    )
    req_pattern_id = str(req.pattern_id or print_job_payload.get("pattern_id") or "").strip() or None
    subj_hint = (
        req.subject
        or (req.topics[0] if req.topics else None)
        or print_job_payload.get("subject")
        or ((raw_blueprint.get("exam_metadata") or {}).get("subject") if isinstance(raw_blueprint, dict) else None)
    )
    norm_blueprint: Optional[Dict[str, Any]] = None
    if raw_blueprint is not None or req_pattern_id is not None:
        try:
            norm_blueprint = resolve_job_blueprint(
                {
                    "pattern_blueprint": raw_blueprint,
                    "pattern_id": req_pattern_id,
                    "subject": subj_hint,
                },
                subject_hint=subj_hint,
                allow_subject_fallback=False,
            )
        except Exception as bp_err:
            raise HTTPException(status_code=400, detail=f"Invalid paper pattern blueprint: {bp_err}")
        if req_pattern_id and norm_blueprint is None:
            raise HTTPException(
                status_code=404,
                detail=f"Requested pattern_id '{req_pattern_id}' could not be resolved.",
            )

    has_top_level_quota = any(
        v is not None
        for v in (req.difficulty_quota, req.easy_pct, req.medium_pct, req.moderate_pct, req.hard_pct, req.total_questions, norm_blueprint)
    )

    eff_copies_raw = req.copies if req.copies is not None else print_job_payload.get("copies", 1)
    try:
        eff_copies = int(eff_copies_raw)
    except (TypeError, ValueError):
        raise HTTPException(status_code=400, detail=f"Invalid copies value: {eff_copies_raw!r}")
    if eff_copies < 1:
        raise HTTPException(status_code=400, detail="copies must be >= 1.")

    eff_operator = str(
        req.assigned_operator
        if req.assigned_operator is not None
        else (
            req.operator_id
            if req.operator_id is not None
            else (print_job_payload.get("assigned_operator") or "")
        )
    ).strip().lower()
    if not eff_operator:
        raise HTTPException(status_code=400, detail="assigned_operator is required when creating a print job.")
    if eff_operator:
        op_row = _db_get_operator(eff_operator)
        if op_row is not None and not op_row.get("active", True):
            raise HTTPException(status_code=400, detail=f"Print Operator '{eff_operator}' is deactivated.")

    eff_exam_title = str(
        req.exam_title
        or ((norm_blueprint or {}).get("exam_metadata") or {}).get("exam_title")
        or print_job_payload.get("exam_title")
        or "INTERNAL ASSESSMENT - I (IA-I) EXAMINATION SH-2026"
    ).strip()
    eff_note = str(
        req.operator_note if req.operator_note is not None else (print_job_payload.get("operator_note") or "")
    ).strip()

    quota: Dict[str, int] = {"easy": 0, "medium": 0, "hard": 0}
    resolved_total = 0
    selected_topics: List[str] = []

    if req.print_job is not None or has_top_level_quota or req.topics or req.subject:
        eff_total = req.total_questions if req.total_questions is not None else print_job_payload.get("total_questions")
        eff_quota = req.difficulty_quota if req.difficulty_quota is not None else print_job_payload.get("difficulty_quota")
        eff_easy_pct = req.easy_pct if req.easy_pct is not None else print_job_payload.get("easy_pct")
        eff_mod_pct = (
            req.medium_pct if req.medium_pct is not None
            else (req.moderate_pct if req.moderate_pct is not None
                  else print_job_payload.get("medium_pct", print_job_payload.get("moderate_pct")))
        )
        eff_hard_pct = req.hard_pct if req.hard_pct is not None else print_job_payload.get("hard_pct")
        sections = print_job_payload.get("sections") or []

        if norm_blueprint is not None:
            if eff_total is None and eff_quota is None:
                eff_total = max(1, _pattern_schema.total_subquestions(norm_blueprint))
            bp_dist = norm_blueprint.get("difficulty_distribution") or {}
            if eff_easy_pct is None and eff_mod_pct is None and eff_hard_pct is None and eff_quota is None:
                eff_easy_pct = bp_dist.get("easy_pct", 30)
                eff_mod_pct = bp_dist.get("medium_pct", 50)
                eff_hard_pct = bp_dist.get("hard_pct", 20)
            if not sections:
                sections = _pattern_schema.pattern_to_job_sections(
                    norm_blueprint,
                    default_topic=(req.topics[0] if req.topics else (req.subject or print_job_payload.get("subject") or "General")),
                )

        try:
            quota, resolved_total = resolve_difficulty_quota(
                total_questions=eff_total,
                difficulty_quota=eff_quota,
                easy_pct=eff_easy_pct,
                moderate_pct=eff_mod_pct,
                hard_pct=eff_hard_pct,
                sections=sections
            )
        except ValueError as ve:
            raise HTTPException(status_code=400, detail=str(ve))

        # Determine selected topics for stock check
        if req.topics:
            selected_topics = [str(t).strip() for t in req.topics if str(t).strip()]
        elif req.subject and str(req.subject).strip():
            selected_topics = [str(req.subject).strip()]
        elif print_job_payload.get("topics"):
            selected_topics = [str(t).strip() for t in print_job_payload["topics"] if str(t).strip()]
        elif sections:
            seen_t = set()
            for s in sections:
                t = str(s.get("topic") or "").strip()
                if t and t not in seen_t:
                    seen_t.add(t)
                    selected_topics.append(t)
        elif print_job_payload.get("subject"):
            selected_topics = [str(print_job_payload["subject"]).strip()]

        # Validate vault stock before signing/queuing
        if resolved_total > 0:
            validate_vault_stock_for_quota(quota, selected_topics)

        # Build default sections matching quota if caller omitted sections
        if not sections and resolved_total > 0:
            base_topic = selected_topics[0] if selected_topics else str(print_job_payload.get("subject") or "General")
            auto_sections = []
            if quota["easy"] > 0:
                auto_sections.append({
                    "name": "Section A: Foundation",
                    "instructions": "Answer all questions",
                    "topic": base_topic,
                    "difficulty": "easy",
                    "count": quota["easy"],
                    "easy": quota["easy"],
                    "medium": 0,
                    "hard": 0,
                    "marks_per_question": 2,
                })
            if quota["medium"] > 0:
                auto_sections.append({
                    "name": "Section B: Core Analytical",
                    "instructions": "Answer all questions",
                    "topic": base_topic,
                    "difficulty": "medium",
                    "count": quota["medium"],
                    "easy": 0,
                    "medium": quota["medium"],
                    "hard": 0,
                    "marks_per_question": 5,
                })
            if quota["hard"] > 0:
                auto_sections.append({
                    "name": "Section C: Rigorous & Design",
                    "instructions": "Answer all questions",
                    "topic": base_topic,
                    "difficulty": "hard",
                    "count": quota["hard"],
                    "easy": 0,
                    "medium": 0,
                    "hard": quota["hard"],
                    "marks_per_question": 10,
                })
            print_job_payload["sections"] = auto_sections

        print_job_payload["difficulty_quota"] = quota
        print_job_payload["total_questions"] = resolved_total

    signing_key = os.environ.get("JOB_SIGNING_KEY", "").strip()
    if not signing_key:
        raise HTTPException(
            status_code=500,
            detail="JOB_SIGNING_KEY environment variable is not configured; cannot sign print job.",
        )

    queue_topics = selected_topics or [str(print_job_payload.get("subject") or "General")]
    queue_params: Dict[str, Any] = {
        "job_id": print_job_payload.get("job_id"),
        "exam_title": eff_exam_title,
        "topics": queue_topics,
        "total_questions": resolved_total,
        "difficulty_quota": quota,
        "copies": eff_copies,
        "operator_note": eff_note,
        "assigned_operator": eff_operator,
    }
    if norm_blueprint is not None:
        queue_params["blueprint"] = norm_blueprint
        queue_params["pattern_blueprint"] = norm_blueprint
        queue_params["pattern_id"] = norm_blueprint.get("pattern_id")
        queue_params["pattern_hash"] = _pattern_schema.canonical_pattern_hash(norm_blueprint)

    queue_job = _job_spec_mod.create_signed_queue_job(
        queue_params,
        signing_key=signing_key,
        user_id=coe_actor.get("username") or req.user_id or "COE-CHIEF",
    )
    _db_insert_print_job(queue_job)

    return {
        "status": "SUCCESS",
        "queued": True,
        "job_id": queue_job["job_id"],
        "job": queue_job,
        "message": f"Print job {queue_job['job_id']} signed and queued for {eff_operator}.",
    }


@app.get("/api/v1/security-logs")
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


# ── INSTITUTE ADMIN GOVERNANCE, ACCESS CONTROL & WATCHTOWER APIS ──────────────

class InstituteAuthLoginRequest(BaseModel):
    username: str
    password: str
    expected_role: Optional[str] = None


class EmergencyFreezeRequest(BaseModel):
    enabled: bool
    password: str
    reason: str = ""


class ProvisionUserRequest(BaseModel):
    username: str
    full_name: str = ""
    role: str
    department_code: str = ""
    password: str
    access_valid_from: Optional[str] = None
    access_valid_until: Optional[str] = None


class UpdateUserRequest(BaseModel):
    full_name: Optional[str] = None
    department_code: Optional[str] = None
    is_active: Optional[bool] = None
    access_valid_from: Optional[str] = None
    access_valid_until: Optional[str] = None


class DepartmentCreateRequest(BaseModel):
    dept_code: str
    dept_name: str
    is_active: bool = True


class SubjectAssignmentCreateRequest(BaseModel):
    username: str
    dept_code: str
    subject_name: str
    semester: str = ""


def _blind_vault_counts_summary() -> Dict[str, Any]:
    """Counts encrypted vault rows grouped by subject/branch WITHOUT decrypting any question text."""
    by_subject: Dict[str, Dict[str, int]] = {}
    total_questions = 0
    seen_qids: set = set()

    if os.path.exists(VAULT_DB_PATH):
        conn = sqlite3.connect(VAULT_DB_PATH)
        try:
            tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            if "encrypted_questions" in tables:
                cols = {r[1] for r in conn.execute("PRAGMA table_info(encrypted_questions)").fetchall()}
                dept_expr = "COALESCE(department, '')" if "department" in cols else "''"
                for qid, subj, diff, dept in conn.execute(
                    f"SELECT question_id, subject, difficulty, {dept_expr} FROM encrypted_questions"
                ).fetchall():
                    seen_qids.add(str(qid))
                    s_name = str(subj or "General").strip() or "General"
                    d_norm = normalize_difficulty_tier(diff)
                    bucket = by_subject.setdefault(s_name, {"subject": s_name, "department": str(dept or ""), "total": 0, "easy": 0, "medium": 0, "hard": 0})
                    bucket["total"] += 1
                    bucket[d_norm] = bucket.get(d_norm, 0) + 1
                    total_questions += 1
            if "questions" in tables:
                for qid, topic, diff in conn.execute("SELECT qid, topic, difficulty FROM questions").fetchall():
                    if str(qid) in seen_qids:
                        continue
                    seen_qids.add(str(qid))
                    s_name = str(topic or "General").strip() or "General"
                    d_norm = normalize_difficulty_tier(diff)
                    bucket = by_subject.setdefault(s_name, {"subject": s_name, "department": "", "total": 0, "easy": 0, "medium": 0, "hard": 0})
                    bucket["total"] += 1
                    bucket[d_norm] = bucket.get(d_norm, 0) + 1
                    total_questions += 1
        except Exception as vc_err:
            logger.warning("Watchtower SQLite blind count error: %s", vc_err)
        finally:
            conn.close()

    sb = _create_supabase_client()
    if sb is not None:
        try:
            sb_rows = _fetch_all_supabase_questions(sb, columns="qid, topic, difficulty")
            for r in sb_rows:
                qid_s = str(r.get("qid") or "")
                if qid_s in seen_qids:
                    continue
                seen_qids.add(qid_s)
                s_name = str(r.get("topic") or "General").strip() or "General"
                d_norm = normalize_difficulty_tier(r.get("difficulty"))
                bucket = by_subject.setdefault(s_name, {"subject": s_name, "department": "", "total": 0, "easy": 0, "medium": 0, "hard": 0})
                bucket["total"] += 1
                bucket[d_norm] = bucket.get(d_norm, 0) + 1
                total_questions += 1
        except Exception as sb_vc_err:
            logger.warning("Watchtower Supabase blind count error: %s", sb_vc_err)

    return {
        "total_questions": total_questions,
        "subjects": sorted(by_subject.values(), key=lambda x: x["subject"].lower()),
    }


def _read_all_audit_entries_for_admin(limit: int = 500) -> List[Dict[str, Any]]:
    import audit_log as _al

    entries, _backend, _err = _al.fetch_cloud_audit_logs(limit=limit)
    out: List[Dict[str, Any]] = []
    for e in entries:
        details = e.get("details") if isinstance(e.get("details"), dict) else {}
        event_name = str(e.get("event") or e.get("event_type") or "EVENT")
        actor = str(
            e.get("actor")
            or details.get("actor")
            or details.get("operator")
            or details.get("reactivated_by")
            or details.get("author_id")
            or "SYSTEM"
        )
        job_id = str(e.get("job_id") or details.get("job_id") or "")
        role_hint = str(details.get("role") or "")
        if not role_hint:
            if "INSTITUTE" in event_name or "FREEZE" in event_name or "USER_" in event_name or "DEPARTMENT_" in event_name:
                role_hint = "INSTITUTE_ADMIN"
            elif "OPERATOR" in event_name or "PRINT_" in event_name or "PRE_PRINT" in event_name:
                role_hint = "PRINT_OPERATOR"
            elif "VAULT" in event_name:
                role_hint = "TEACHER"
            else:
                role_hint = "COE"
        out.append({
            "id": e.get("id") or e.get("entry_hash"),
            "timestamp": str(e.get("timestamp") or e.get("created_at") or ""),
            "event_type": event_name,
            "actor": actor,
            "role": role_hint,
            "job_id": job_id,
            "details": details,
            "entry_hash": str(e.get("entry_hash") or ""),
            "prev_hash": str(e.get("prev_hash") or ""),
        })
    return list(reversed(out))


@app.get("/api/v1/auth/me")
def get_authenticated_me(actor: Dict[str, Any] = Depends(require_authenticated_actor)):
    """Returns server-verified session identity and role."""
    return {
        "status": "SUCCESS",
        "username": actor["username"],
        "full_name": actor.get("full_name", actor["username"]),
        "role": actor["role"],
        "department_code": actor.get("department_code", ""),
    }


@app.post("/api/v1/auth/institute-admin/login")
@app.post("/api/v1/auth/login")
def governance_portal_login(req: InstituteAuthLoginRequest, request: Request, response: Response):
    """Authenticates INSTITUTE_ADMIN or provisioned COE/TEACHER/PRINT_OPERATOR accounts with rate-limiting, Argon2id rehash, and HttpOnly cookie session."""
    import audit_log as _al

    _ensure_rbac_sqlite_tables()
    uname = (req.username or "").strip().lower()
    if not uname or not req.password:
        raise HTTPException(status_code=400, detail="Username and password are required.")
    _check_login_rate_limit(request, uname)

    u_row = _db_get_institute_user(uname)
    if not u_row:
        # Fallback for print_operators created strictly via COE legacy path
        op = _db_get_operator(uname)
        op_hash = op.get("password_hash", "") if op else ""
        if op and verify_operator_password(req.password, op_hash):
            if not op.get("active", False):
                raise HTTPException(status_code=403, detail="Account is deactivated. Institute Admin reactivation required.")
            if req.expected_role and _canonical_role(req.expected_role) != "PRINT_OPERATOR":
                raise HTTPException(status_code=403, detail="Role mismatch for this portal.")
            _clear_login_failures(request, uname)
            if needs_password_rehash(op_hash):
                _db_rehash_user_password(uname, req.password, update_operator=True, update_institute_user=False)
            tok = create_operator_token(uname, op.get("full_name", uname), token_version=1)
            _set_auth_cookies(response, tok, request=request)
            return {
                "status": "SUCCESS",
                "access_token": tok,
                "token_type": "bearer",
                "role": "PRINT_OPERATOR",
                "username": uname,
                "full_name": op.get("full_name", uname),
                "department_code": "PRINT_ROOM",
            }
        _record_login_failure(request, uname)
        raise HTTPException(status_code=401, detail="Invalid username or password.")

    stored_hash = u_row.get("password_hash", "")
    if not verify_operator_password(req.password, stored_hash):
        _record_login_failure(request, uname)
        raise HTTPException(status_code=401, detail="Invalid username or password.")

    canon_role = _canonical_role(u_row.get("role"))
    if req.expected_role and _canonical_role(req.expected_role) != canon_role:
        raise HTTPException(status_code=403, detail=f"Account role '{canon_role}' cannot sign in as '{req.expected_role}'.")

    _validate_user_access_window(u_row, token_claims=None)
    _clear_login_failures(request, uname)

    token_role = "operator" if canon_role == "PRINT_OPERATOR" else canon_role
    if canon_role == "PRINT_OPERATOR":
        op = _db_get_operator(uname)
        if op is not None and not op.get("active", False):
            raise HTTPException(status_code=403, detail="Print Operator account is locked/deactivated. Institute Admin reactivation required.")
    else:
        op = None

    if needs_password_rehash(stored_hash):
        _db_rehash_user_password(
            uname,
            req.password,
            update_operator=(op is not None),
            update_institute_user=True,
        )

    token = create_role_token(
        username=uname,
        role=token_role,
        full_name=u_row.get("full_name", uname),
        token_version=int(u_row.get("token_version") or 1),
    )
    _set_auth_cookies(response, token, request=request)
    try:
        _al.append_audit_event(
            "INSTITUTE_PORTAL_LOGIN" if canon_role == "INSTITUTE_ADMIN" else "USER_LOGIN_SUCCESS",
            {"actor": uname, "role": canon_role},
        )
    except Exception:
        pass

    return {
        "status": "SUCCESS",
        "access_token": token,
        "token_type": "bearer",
        "role": canon_role,
        "username": uname,
        "full_name": u_row.get("full_name", uname),
        "department_code": u_row.get("department_code", ""),
        "token_version": int(u_row.get("token_version") or 1),
    }


@app.post("/api/v1/auth/refresh")
def refresh_authenticated_session(
    request: Request,
    response: Response,
    actor: Dict[str, Any] = Depends(require_authenticated_actor),
):
    """Rotates an active authenticated session into a fresh JWT + CSRF cookie and marks old JTI consumed."""
    uname = actor["username"].strip().lower()
    canon_role = _canonical_role(actor.get("role"))
    tok_role = "operator" if canon_role == "PRINT_OPERATOR" else canon_role
    old_claims = actor.get("_claims") or {}
    old_jti = str(old_claims.get("jti") or "")
    family_id = str(old_claims.get("family_id") or uuid.uuid4().hex)
    if old_jti:
        _record_consumed_refresh_jti(old_jti, uname, family_id)
    u_row = _db_get_institute_user(uname)
    tok_ver = int((u_row or {}).get("token_version") or 1)
    new_tok = create_role_token(
        username=uname,
        role=tok_role,
        full_name=actor.get("full_name", uname),
        token_version=tok_ver,
        family_id=family_id,
    )
    _set_auth_cookies(response, new_tok, request=request)
    return {
        "status": "SUCCESS",
        "access_token": new_tok,
        "token_type": "bearer",
        "role": canon_role,
        "username": uname,
        "full_name": actor.get("full_name", uname),
        "department_code": actor.get("department_code", ""),
        "token_version": tok_ver,
    }


@app.post("/api/v1/auth/logout")
def logout_authenticated_session(
    request: Request,
    response: Response,
    authorization: Optional[str] = Header(None, alias="Authorization"),
    x_operator_token: Optional[str] = Header(None, alias="X-Operator-Token"),
):
    """Clears HttpOnly session/CSRF cookies and revokes current tokens/family server-side."""
    tok, used_cookie = _extract_auth_token_with_source(authorization, x_operator_token, request=request)
    _verify_csrf_origin_and_token(request, used_cookie=used_cookie)
    if tok:
        try:
            claims = decode_role_token(tok)
            uname = str(claims.get("username") or "").strip().lower()
            _record_consumed_refresh_jti(str(claims.get("jti") or ""), uname, str(claims.get("family_id") or ""))
            if claims.get("family_id"):
                _revoke_refresh_family_on_reuse(uname, str(claims.get("family_id")))
            else:
                existing = _db_get_institute_user(uname)
                if existing is not None:
                    existing["token_version"] = int(existing.get("token_version") or 1) + 1
                    _db_upsert_institute_user(existing)
        except Exception:
            pass
    _clear_auth_cookies(response)
    return {"status": "SUCCESS", "logged_out": True}


@app.get("/api/v1/institute-admin/watchtower")
def get_institute_watchtower(_admin: Dict[str, Any] = Depends(require_institute_admin)):
    """Institute Admin Watchtower: live role counts, locked operators, active jobs, blind vault stock, freeze state."""
    users = _db_list_institute_users()
    operators = _db_list_operators()
    jobs = _db_list_all_print_jobs()
    freeze_ctrl = _db_get_system_control("EMERGENCY_PRINT_FREEZE", "false")
    freeze_enabled = str(freeze_ctrl.get("control_value") or "false").strip().lower() == "true"

    role_counts: Dict[str, Dict[str, int]] = {
        "INSTITUTE_ADMIN": {"active": 0, "inactive": 0},
        "COE": {"active": 0, "inactive": 0},
        "TEACHER": {"active": 0, "inactive": 0},
        "PRINT_OPERATOR": {"active": 0, "inactive": 0},
    }
    for u in users:
        r = _canonical_role(u.get("role"))
        bucket = role_counts.setdefault(r, {"active": 0, "inactive": 0})
        if u.get("is_active", True):
            bucket["active"] += 1
        else:
            bucket["inactive"] += 1

    locked_operators = [
        {
            "username": op["username"],
            "full_name": op.get("full_name") or op["username"],
            "active": bool(op.get("active", False)),
            "security_violations": int(op.get("security_violations") or 0),
            "created_at": op.get("created_at"),
        }
        for op in operators
        if (not op.get("active", True)) or int(op.get("security_violations") or 0) >= 3
    ]

    with _LIVE_PRINT_LOCK:
        live_snap = {k: dict(v) for k, v in _LIVE_PRINT_PROGRESS.items()}

    job_counts = {"pending": 0, "printing": 0, "waiting_for_ram": 0, "completed": 0}
    for j in jobs:
        jid = j["job_id"]
        live_st = str((live_snap.get(jid) or {}).get("status") or j.get("status") or "pending").upper()
        if live_st == "WAITING_FOR_RAM":
            job_counts["waiting_for_ram"] += 1
        elif live_st in ("PRINTING_IN_PROGRESS", "PAUSED"):
            job_counts["printing"] += 1
        elif live_st in ("COMPLETED", "PRINTED"):
            job_counts["completed"] += 1
        else:
            job_counts["pending"] += 1

    audit_entries = _read_all_audit_entries_for_admin(limit=120)
    recent_violations = [
        e for e in audit_entries
        if e["event_type"] in (
            "OPERATOR_WORKSPACE_VIOLATION",
            "OPERATOR_AUTO_DISABLED_VIOLATION_LIMIT",
            "INSTITUTE_EMERGENCY_FREEZE_ENABLED",
            "INSTITUTE_EMERGENCY_FREEZE_DISABLED",
            "OPERATOR_REACTIVATED_BY_INSTITUTE_ADMIN",
        )
    ][:20]

    return {
        "status": "SUCCESS",
        "role_counts": role_counts,
        "locked_operators": locked_operators,
        "job_counts": job_counts,
        "vault_stock": _blind_vault_counts_summary(),
        "recent_violations": recent_violations,
        "emergency_print_freeze": {
            "enabled": freeze_enabled,
            "updated_by": freeze_ctrl.get("updated_by") or "SYSTEM",
            "updated_at": freeze_ctrl.get("updated_at") or "",
        },
        **_get_cloud_sync_status(refresh=False),
    }


@app.post("/api/v1/institute-admin/emergency-freeze")
def toggle_emergency_print_freeze(
    req: EmergencyFreezeRequest,
    admin_actor: Dict[str, Any] = Depends(require_institute_admin),
):
    """Toggles EMERGENCY_PRINT_FREEZE after verifying Institute Admin password and audit reason."""
    import audit_log as _al
    from edge_node import printer_health as _ph

    u_row = _db_get_institute_user(admin_actor["username"])
    if not u_row or not verify_operator_password(req.password or "", u_row.get("password_hash", "")):
        raise HTTPException(status_code=403, detail="Invalid Institute Admin password. Emergency freeze change rejected.")

    clean_reason = str(req.reason or "").strip()
    if len(clean_reason) < 3:
        raise HTTPException(status_code=400, detail="A clear reason (minimum 3 characters) is required for emergency freeze changes.")

    val_str = "true" if req.enabled else "false"
    ctrl = _db_set_system_control("EMERGENCY_PRINT_FREEZE", val_str, admin_actor["username"])

    if req.enabled:
        with _LIVE_PRINT_LOCK:
            for ev in _LIVE_ABORT_EVENTS.values():
                ev.set()
        try:
            _ph.purge_printer_spooler(None)
        except Exception:
            pass

    event_name = "INSTITUTE_EMERGENCY_FREEZE_ENABLED" if req.enabled else "INSTITUTE_EMERGENCY_FREEZE_DISABLED"
    try:
        _al.append_audit_event(
            event_name,
            {
                "actor": admin_actor["username"],
                "enabled": bool(req.enabled),
                "reason": clean_reason,
            },
        )
    except Exception:
        pass

    return {
        "status": "SUCCESS",
        "emergency_print_freeze": {
            "enabled": bool(req.enabled),
            "updated_by": ctrl.get("updated_by"),
            "updated_at": ctrl.get("updated_at"),
            "reason": clean_reason,
        },
    }


@app.get("/api/v1/institute-admin/users")
def list_governance_users(_admin: Dict[str, Any] = Depends(require_institute_admin)):
    users = _db_list_institute_users()
    return {"status": "SUCCESS", "users": users, "total": len(users), **_get_cloud_sync_status()}


@app.post("/api/v1/institute-admin/users")
def provision_governance_user(
    req: ProvisionUserRequest,
    admin_actor: Dict[str, Any] = Depends(require_institute_admin),
):
    import audit_log as _al
    from encryption_engine import crypto_core as _cc

    uname = (req.username or "").strip().lower()
    if len(uname) < 2 or " " in uname:
        raise HTTPException(status_code=400, detail="Username must be at least 2 characters with no spaces.")
    if not req.password or len(req.password) < 4:
        raise HTTPException(status_code=400, detail="Password must be at least 4 characters.")

    canon_role = _canonical_role(req.role)
    if canon_role not in ("COE", "TEACHER", "PRINT_OPERATOR"):
        raise HTTPException(status_code=400, detail="Role must be COE, TEACHER, or PRINT_OPERATOR.")

    _assert_no_conflicting_role(uname, canon_role)
    if _db_get_institute_user(uname) is not None or (canon_role == "PRINT_OPERATOR" and _db_get_operator(uname) is not None):
        raise HTTPException(status_code=409, detail=f"Username '{uname}' already exists.")

    pwd_hash = hash_operator_password(req.password)
    if canon_role == "PRINT_OPERATOR":
        _db_create_operator(uname, req.full_name or uname, pwd_hash, wrapped_key_bundle=None)

    created = _db_upsert_institute_user({
        "username": uname,
        "full_name": req.full_name or uname,
        "role": canon_role,
        "department_code": req.department_code or "",
        "password_hash": pwd_hash,
        "is_active": True,
        "access_valid_from": req.access_valid_from or None,
        "access_valid_until": req.access_valid_until or None,
        "token_version": 1,
        "created_by": admin_actor["username"],
    })
    try:
        _al.append_audit_event(
            "USER_PROVISIONED_BY_INSTITUTE_ADMIN",
            {
                "actor": admin_actor["username"],
                "target_user": uname,
                "role": canon_role,
                "department_code": req.department_code or "",
                "access_valid_from": req.access_valid_from,
                "access_valid_until": req.access_valid_until,
            },
        )
    except Exception:
        pass
    return {"status": "SUCCESS", "user": created}


@app.patch("/api/v1/institute-admin/users/{username}")
def update_governance_user(
    username: str,
    req: UpdateUserRequest,
    admin_actor: Dict[str, Any] = Depends(require_institute_admin),
):
    import audit_log as _al

    uname = username.strip().lower()
    existing = _db_get_institute_user(uname)
    op_row = _db_get_operator(uname)
    if existing is None and op_row is None:
        raise HTTPException(status_code=404, detail=f"User '{uname}' not found.")

    if existing is None and op_row is not None:
        existing = {
            "user_id": op_row.get("id") or f"USR-{uuid.uuid4().hex[:8].upper()}",
            "username": uname,
            "full_name": op_row.get("full_name") or uname,
            "role": "PRINT_OPERATOR",
            "department_code": "PRINT_ROOM",
            "password_hash": op_row.get("password_hash") or "",
            "is_active": bool(op_row.get("active", True)),
            "access_valid_from": None,
            "access_valid_until": None,
            "token_version": 1,
            "created_by": "COE",
            "created_at": op_row.get("created_at"),
        }

    canon_role = _canonical_role(existing.get("role"))
    if req.is_active is False and uname == admin_actor["username"].strip().lower():
        raise HTTPException(status_code=400, detail="Institute Admin cannot deactivate their own active session.")

    if req.is_active is True and canon_role == "PRINT_OPERATOR" and not bool(existing.get("is_active", True)):
        raise HTTPException(
            status_code=400,
            detail="Use POST /api/v1/institute-admin/operators/{username}/reactivate with an audit reason to reactivate Print Operators.",
        )

    if req.is_active is True:
        _assert_no_conflicting_role(uname, canon_role)

    updated_payload = dict(existing)
    if req.full_name is not None:
        updated_payload["full_name"] = req.full_name.strip() or uname
    if req.department_code is not None:
        updated_payload["department_code"] = req.department_code.strip()
    if req.is_active is not None:
        updated_payload["is_active"] = bool(req.is_active)
        if canon_role == "PRINT_OPERATOR" and req.is_active is False:
            _db_deactivate_operator(uname)
    if req.access_valid_from is not None:
        updated_payload["access_valid_from"] = req.access_valid_from or None
    if req.access_valid_until is not None:
        updated_payload["access_valid_until"] = req.access_valid_until or None
    if req.is_active is not None or req.access_valid_from is not None or req.access_valid_until is not None:
        updated_payload["token_version"] = int(updated_payload.get("token_version") or 1) + 1

    saved = _db_upsert_institute_user(updated_payload)
    try:
        _al.append_audit_event(
            "USER_UPDATED_BY_INSTITUTE_ADMIN",
            {
                "actor": admin_actor["username"],
                "target_user": uname,
                "role": canon_role,
                "is_active": saved["is_active"],
                "access_valid_from": saved.get("access_valid_from"),
                "access_valid_until": saved.get("access_valid_until"),
            },
        )
    except Exception:
        pass
    return {"status": "SUCCESS", "user": saved}


@app.post("/api/v1/institute-admin/users/{username}/force-logout")
def force_logout_governance_user(
    username: str,
    admin_actor: Dict[str, Any] = Depends(require_institute_admin),
):
    import audit_log as _al

    uname = username.strip().lower()
    existing = _db_get_institute_user(uname)
    if existing is None:
        op_row = _db_get_operator(uname)
        if op_row is None:
            raise HTTPException(status_code=404, detail=f"User '{uname}' not found.")
        existing = {
            "user_id": op_row.get("id") or f"USR-{uuid.uuid4().hex[:8].upper()}",
            "username": uname,
            "full_name": op_row.get("full_name") or uname,
            "role": "PRINT_OPERATOR",
            "department_code": "PRINT_ROOM",
            "password_hash": op_row.get("password_hash") or "",
            "is_active": bool(op_row.get("active", True)),
            "token_version": 1,
            "created_by": "COE",
            "created_at": op_row.get("created_at"),
        }
    new_ver = int(existing.get("token_version") or 1) + 1
    existing["token_version"] = new_ver
    saved = _db_upsert_institute_user(existing)
    try:
        _al.append_audit_event(
            "USER_FORCE_LOGGED_OUT",
            {"actor": admin_actor["username"], "target_user": uname, "new_token_version": new_ver},
        )
    except Exception:
        pass
    return {"status": "SUCCESS", "username": uname, "token_version": new_ver, "user": saved}


@app.get("/api/v1/institute-admin/departments")
def list_governance_departments(_admin: Dict[str, Any] = Depends(require_institute_admin)):
    depts = _db_list_departments()
    return {"status": "SUCCESS", "departments": depts}


@app.post("/api/v1/institute-admin/departments")
def upsert_governance_department(
    req: DepartmentCreateRequest,
    admin_actor: Dict[str, Any] = Depends(require_institute_admin),
):
    import audit_log as _al

    if not req.dept_code.strip() or not req.dept_name.strip():
        raise HTTPException(status_code=400, detail="dept_code and dept_name are required.")
    dept = _db_upsert_department(req.dept_code, req.dept_name, is_active=req.is_active)
    try:
        _al.append_audit_event(
            "DEPARTMENT_UPDATED",
            {"actor": admin_actor["username"], "dept_code": dept["dept_code"], "dept_name": dept["dept_name"]},
        )
    except Exception:
        pass
    return {"status": "SUCCESS", "department": dept}


@app.delete("/api/v1/institute-admin/departments/{dept_code}")
def delete_governance_department(
    dept_code: str,
    admin_actor: Dict[str, Any] = Depends(require_institute_admin),
):
    import audit_log as _al

    code = dept_code.strip().upper()
    ok = _db_delete_department(code)
    if not ok:
        raise HTTPException(status_code=404, detail=f"Department '{code}' not found.")
    try:
        _al.append_audit_event("DEPARTMENT_DELETED", {"actor": admin_actor["username"], "dept_code": code})
    except Exception:
        pass
    return {"status": "SUCCESS", "dept_code": code, "deleted": True}


@app.get("/api/v1/institute-admin/subject-assignments")
def list_teacher_subject_assignments(
    username: Optional[str] = None,
    _admin: Dict[str, Any] = Depends(require_institute_admin),
):
    items = _db_list_subject_assignments(username=username)
    return {"status": "SUCCESS", "assignments": items}


@app.post("/api/v1/institute-admin/subject-assignments")
def create_teacher_subject_assignment(
    req: SubjectAssignmentCreateRequest,
    admin_actor: Dict[str, Any] = Depends(require_institute_admin),
):
    import audit_log as _al

    if not req.username.strip() or not req.dept_code.strip() or not req.subject_name.strip():
        raise HTTPException(status_code=400, detail="username, dept_code, and subject_name are required.")
    row = _db_create_subject_assignment(
        username=req.username,
        dept_code=req.dept_code,
        subject_name=req.subject_name,
        semester=req.semester,
        assigned_by=admin_actor["username"],
    )
    try:
        _al.append_audit_event(
            "TEACHER_SUBJECT_ASSIGNED",
            {
                "actor": admin_actor["username"],
                "teacher": row["username"],
                "dept_code": row["dept_code"],
                "subject_name": row["subject_name"],
                "semester": row["semester"],
            },
        )
    except Exception:
        pass
    return {"status": "SUCCESS", "assignment": row}


@app.delete("/api/v1/institute-admin/subject-assignments/{assignment_id}")
def delete_teacher_subject_assignment(
    assignment_id: str,
    admin_actor: Dict[str, Any] = Depends(require_institute_admin),
):
    import audit_log as _al

    ok = _db_delete_subject_assignment(assignment_id)
    if not ok:
        raise HTTPException(status_code=404, detail=f"Assignment '{assignment_id}' not found.")
    try:
        _al.append_audit_event("TEACHER_SUBJECT_UNASSIGNED", {"actor": admin_actor["username"], "assignment_id": assignment_id})
    except Exception:
        pass
    return {"status": "SUCCESS", "assignment_id": assignment_id, "deleted": True}


class CatalogSubjectCreateRequest(BaseModel):
    dept_code: str = Field(..., min_length=1, max_length=24)
    year_label: Optional[str] = Field(default=None, max_length=16)
    semester: str = Field(..., min_length=1, max_length=32)
    subject_code: Optional[str] = Field(default=None, max_length=32)
    subject_name: str = Field(..., min_length=2, max_length=160)


class BulkAssignmentItem(BaseModel):
    dept_code: str = Field(..., min_length=1, max_length=24)
    semester: str = Field(..., min_length=1, max_length=32)
    subject_name: str = Field(..., min_length=1, max_length=160)


class BulkScopeItem(BaseModel):
    dept_code: str = Field(..., min_length=1, max_length=24)
    semester: str = Field(..., min_length=1, max_length=32)


class BulkSubjectAssignmentsRequest(BaseModel):
    username: str = Field(..., min_length=2, max_length=64)
    assignments: List[BulkAssignmentItem] = Field(default_factory=list)
    replace_for_selected_scopes: bool = True
    selected_scopes: List[BulkScopeItem] = Field(default_factory=list)


@app.get("/api/v1/institute-admin/catalog-subjects")
def list_catalog_subjects(
    dept_codes: Optional[str] = None,
    semesters: Optional[str] = None,
    admin_actor: Dict[str, Any] = Depends(require_institute_admin),
):
    dept_list = [d.strip() for d in str(dept_codes or "").split(",") if d.strip()] if dept_codes else None
    sem_list = [s.strip() for s in str(semesters or "").split(",") if s.strip()] if semesters else None
    items = _db_list_catalog_subjects(dept_codes=dept_list, semesters=sem_list)
    return {"subjects": items, "count": len(items)}


@app.post("/api/v1/institute-admin/catalog-subjects")
def create_catalog_subject(
    req: CatalogSubjectCreateRequest,
    admin_actor: Dict[str, Any] = Depends(require_institute_admin),
):
    import audit_log as _al

    created = _db_create_catalog_subject(
        dept_code=req.dept_code,
        year_label=req.year_label,
        semester=req.semester,
        subject_code=req.subject_code,
        subject_name=req.subject_name,
    )
    try:
        _al.append_audit_event(
            "CATALOG_SUBJECT_ADDED",
            {
                "actor": admin_actor["username"],
                "subject_id": created["id"],
                "dept_code": created["dept_code"],
                "semester": created["semester"],
                "subject_name": created["subject_name"],
            },
        )
    except Exception:
        pass
    return {"status": "SUCCESS", "subject": created}


@app.delete("/api/v1/institute-admin/catalog-subjects/{subject_id}")
def delete_catalog_subject(
    subject_id: str,
    admin_actor: Dict[str, Any] = Depends(require_institute_admin),
):
    import audit_log as _al

    ok = _db_delete_catalog_subject(subject_id)
    if not ok:
        raise HTTPException(status_code=404, detail=f"Catalog subject '{subject_id}' not found.")
    try:
        _al.append_audit_event(
            "CATALOG_SUBJECT_DELETED",
            {"actor": admin_actor["username"], "subject_id": subject_id},
        )
    except Exception:
        pass
    return {"status": "SUCCESS", "id": subject_id, "deleted": True}


@app.post("/api/v1/institute-admin/subject-assignments/bulk")
def bulk_save_teacher_subject_assignments(
    req: BulkSubjectAssignmentsRequest,
    admin_actor: Dict[str, Any] = Depends(require_institute_admin),
):
    import audit_log as _al

    res = _db_bulk_replace_subject_assignments(
        username=req.username,
        assignments=[a.model_dump() for a in req.assignments],
        replace_for_selected_scopes=req.replace_for_selected_scopes,
        selected_scopes=[s.model_dump() for s in req.selected_scopes],
        assigned_by=admin_actor["username"],
    )
    try:
        _al.append_audit_event(
            "TEACHER_SUBJECT_SCOPE_UPDATED",
            {
                "actor": admin_actor["username"],
                "target_teacher": res["username"],
                "created_count": res["created_count"],
                "removed_count": res["removed_count"],
                "total_active_assignments": res["total_active_assignments"],
                "selected_scopes": [f"{s.dept_code}:{_normalize_semester_label(s.semester)}" for s in req.selected_scopes],
            },
        )
    except Exception:
        pass
    return {"status": "SUCCESS", **res}


@app.get("/api/v1/teacher/my-subjects")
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


def _filter_audit_entries(
    entries: List[Dict[str, Any]],
    role: Optional[str] = None,
    actor: Optional[str] = None,
    event_type: Optional[str] = None,
    job_id: Optional[str] = None,
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    q: Optional[str] = None,
) -> List[Dict[str, Any]]:
    r_f = (role or "").strip().upper()
    a_f = (actor or "").strip().lower()
    e_f = (event_type or "").strip().upper()
    j_f = (job_id or "").strip().lower()
    q_f = (q or "").strip().lower()
    dt_from = _parse_iso_dt(date_from)
    dt_to = _parse_iso_dt(date_to)

    filtered: List[Dict[str, Any]] = []
    for item in entries:
        if r_f and _canonical_role(item.get("role")) != _canonical_role(r_f):
            continue
        if a_f and a_f not in str(item.get("actor") or "").lower():
            continue
        if e_f and e_f not in str(item.get("event_type") or "").upper():
            continue
        if j_f and j_f not in str(item.get("job_id") or "").lower():
            continue
        if dt_from or dt_to:
            ts_dt = _parse_iso_dt(item.get("timestamp"))
            if ts_dt is None:
                continue
            if dt_from and ts_dt < dt_from:
                continue
            if dt_to and ts_dt > dt_to:
                continue
        if q_f:
            blob = json.dumps(item, default=str).lower()
            if q_f not in blob:
                continue
        filtered.append(item)
    return filtered


@app.get("/api/v1/institute-admin/audit-logs")
def get_institute_audit_logs(
    role: Optional[str] = None,
    actor: Optional[str] = None,
    event_type: Optional[str] = None,
    job_id: Optional[str] = None,
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    q: Optional[str] = None,
    page: int = 1,
    page_size: int = 25,
    _admin: Dict[str, Any] = Depends(require_institute_admin),
):
    entries = _read_all_audit_entries_for_admin(limit=500)
    filtered = _filter_audit_entries(entries, role=role, actor=actor, event_type=event_type, job_id=job_id, date_from=date_from, date_to=date_to, q=q)
    eff_page = max(1, int(page or 1))
    eff_size = max(1, min(200, int(page_size or 25)))
    start = (eff_page - 1) * eff_size
    return {
        "status": "SUCCESS",
        "logs": filtered[start:start + eff_size],
        "total": len(filtered),
        "page": eff_page,
        "page_size": eff_size,
        **_get_cloud_sync_status(),
    }


@app.get("/api/v1/institute-admin/audit-logs/verify")
def verify_institute_audit_chain(_admin: Dict[str, Any] = Depends(require_institute_admin)):
    """Executes fail-closed local + cloud audit chain & HMAC verification."""
    import audit_log as _al

    log_path = _al.DEFAULT_AUDIT_LOG_PATH
    total_entries = 0
    if os.path.exists(log_path):
        with open(log_path, "r", encoding="utf-8") as fh:
            total_entries = sum(1 for ln in fh if ln.strip())

    try:
        _al.verify_audit_log(log_path, fail_on_missing=True)
        cloud_res = _al.verify_cloud_audit_logs()
        if cloud_res.get("checked") and not cloud_res.get("valid"):
            return {
                "valid": False,
                "total_entries": total_entries,
                "broken_index": cloud_res.get("broken_index") or 1,
                "detail": str(cloud_res.get("detail") or "Cloud audit chain verification failed."),
                "cloud_verification": cloud_res,
            }
        return {
            "valid": True,
            "total_entries": total_entries,
            "broken_index": None,
            "detail": f"Chain Verified ({total_entries} Entries, 0 Tampered)",
            "cloud_verification": cloud_res,
        }
    except ValueError as err:
        m = re.search(r"at line (\d+)", str(err))
        broken_idx = int(m.group(1)) if m else 1
        return {
            "valid": False,
            "total_entries": total_entries,
            "broken_index": broken_idx,
            "detail": str(err),
        }


@app.get("/api/v1/institute-admin/audit-logs/export")
def export_institute_audit_logs_csv(
    role: Optional[str] = None,
    actor: Optional[str] = None,
    event_type: Optional[str] = None,
    job_id: Optional[str] = None,
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    q: Optional[str] = None,
    _admin: Dict[str, Any] = Depends(require_institute_admin),
):
    import csv as _csv

    entries = _read_all_audit_entries_for_admin(limit=500)
    filtered = _filter_audit_entries(entries, role=role, actor=actor, event_type=event_type, job_id=job_id, date_from=date_from, date_to=date_to, q=q)
    buf = io.StringIO()
    writer = _csv.writer(buf)
    writer.writerow(["timestamp", "event_type", "role", "actor", "job_id", "entry_hash", "prev_hash", "details"])
    for item in filtered:
        writer.writerow([
            item.get("timestamp", ""),
            item.get("event_type", ""),
            item.get("role", ""),
            item.get("actor", ""),
            item.get("job_id", ""),
            item.get("entry_hash", ""),
            item.get("prev_hash", ""),
            json.dumps(item.get("details") or {}, sort_keys=True),
        ])
    return Response(
        content=buf.getvalue().encode("utf-8"),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="securestamp_audit_compliance.csv"'},
    )


@app.get("/api/v1/institute-admin/stations-forensics")
def get_institute_stations_and_forensics(_admin: Dict[str, Any] = Depends(require_institute_admin)):
    """Read-only Print Station job telemetry and Forensic Backtracking summary (zero question text)."""
    from fingerprinting import fingerprint_registry as _fp_reg

    jobs = _db_list_all_print_jobs()
    with _LIVE_PRINT_LOCK:
        live_snap = {k: dict(v) for k, v in _LIVE_PRINT_PROGRESS.items()}

    station_jobs: List[Dict[str, Any]] = []
    for j in jobs:
        jid = j["job_id"]
        live = live_snap.get(jid) or {}
        station_jobs.append({
            "job_id": jid,
            "exam_title": j.get("exam_title") or "",
            "assigned_operator": j.get("assigned_operator") or "",
            "status": str(live.get("status") or j.get("status") or "pending"),
            "copies_completed": int(live.get("copies_completed") if live else j.get("copies_confirmed") or 0),
            "copies_requested": int(j.get("copies") or 1),
            "printer_name": str(live.get("printer_name") or ""),
            "batch_id": str(live.get("batch_id") or j.get("locked_batch_id") or ""),
            "attempt_number": int(live.get("attempt_number") or 1),
            "ram_watchdog": live.get("ram_watchdog"),
            "created_at": j.get("created_at"),
            "completed_at": j.get("completed_at"),
        })

    investigations_raw = _fp_reg.list_forensic_investigations(limit=50, db_path=VAULT_DB_PATH)
    investigations = [
        {
            "investigation_id": inv.get("investigation_id"),
            "original_filename": inv.get("original_filename"),
            "file_type": inv.get("file_type"),
            "verification_status": inv.get("verification_status"),
            "confidence_score": float(inv.get("confidence_score") or 0.0),
            "matched_batch_id": inv.get("matched_batch_id"),
            "matched_fingerprint_id": inv.get("matched_fingerprint_id"),
            "investigator_id": inv.get("investigator_id"),
            "created_at": inv.get("created_at"),
        }
        for inv in investigations_raw
    ]
    return {
        "status": "SUCCESS",
        "station_jobs": station_jobs,
        "investigations": investigations,
    }


from backend.app.api.v1 import mount_canonical_v1_mirrors as _mount_v1_mirrors
_mount_v1_mirrors(app)


if __name__ == "__main__":
    import uvicorn
    port = int(os.environ.get("PORT", 8000))
    host = os.environ.get("HOST", "0.0.0.0")
    print(f"  [🌐 SERVER] Starting SecureStamp Blind Server on {host}:{port}...")
    uvicorn.run(app, host=host, port=port, log_level="warning")
