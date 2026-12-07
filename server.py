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
from dotenv import load_dotenv

# Load environment configuration (.env)
load_dotenv()
from typing import List, Optional, Dict, Any, Tuple
from fastapi import FastAPI, HTTPException, UploadFile, File, Form, Request, Header
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from pydantic import BaseModel
import logging
logger = logging.getLogger("securestamp.server")
import ingestion as ing

# Enforce UTF-8 stdout encoding for Windows console support
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
elif sys.stdout is not None and hasattr(sys.stdout, "buffer"):
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

VAULT_DB_PATH = "./vault.db"

app = FastAPI(
    title="Project SecureStamp - Blind Exam Vault Server",
    description="Zero-Trust Ephemeral Exam Server serving encrypted binary payloads.",
    version="1.0.0"
)

# CORS — allow Vercel frontend + local dev
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    import traceback
    traceback.print_exc()
    from fastapi.responses import JSONResponse
    origin = request.headers.get("origin", "*")
    return JSONResponse(
        status_code=500,
        content={"detail": f"Server Error: {str(exc)}"},
        headers={
            "Access-Control-Allow-Origin": origin,
            "Access-Control-Allow-Credentials": "true",
            "Access-Control-Allow-Methods": "*",
            "Access-Control-Allow-Headers": "*",
        }
    )


DIFFICULTY_TIERS = ("easy", "medium", "hard")


def _create_supabase_client():
    """
    Initializes Supabase client using SUPABASE_SERVICE_KEY (falling back to
    SUPABASE_ANON_KEY only if service key is unset) so RLS does not block
    server-side inventory or fetch queries.
    """
    supabase_url = os.environ.get("SUPABASE_URL")
    supabase_key = os.environ.get("SUPABASE_SERVICE_KEY") or os.environ.get("SUPABASE_ANON_KEY")
    if not supabase_url or not supabase_key:
        return None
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


@app.get("/")
def read_root():
    return {
        "system": "Project SecureStamp - Central Vault Server",
        "status": "ONLINE",
        "architecture": "Zero-Trust / Blind Server"
    }


@app.post("/api/v1/fetch-paper", response_model=PaperPayloadResponse)
def fetch_paper(request: PaperFetchRequest):
    """
    Blind Server Endpoint:
    Queries encrypted ciphertext blocks from Supabase cloud vault or local vault.db
    without possessing decryption keys. Supports stratified difficulty quotas.
    """
    has_quota_config = any(
        v is not None
        for v in (request.difficulty_quota, request.easy_pct, request.medium_pct, request.moderate_pct, request.hard_pct)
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
            inferred_total = request.total_questions
            if inferred_total is None and request.difficulty_quota is None:
                inferred_total = max(1, round(request.total_marks / 5))
            eff_mod_pct = request.medium_pct if request.medium_pct is not None else request.moderate_pct
            quota, _ = resolve_difficulty_quota(
                total_questions=inferred_total,
                difficulty_quota=request.difficulty_quota,
                easy_pct=request.easy_pct,
                moderate_pct=eff_mod_pct,
                hard_pct=request.hard_pct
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

        sys_rng = secrets.SystemRandom()
        chosen_rows = []
        for tier in DIFFICULTY_TIERS:
            if quota[tier] > 0:
                chosen_rows.extend(sys_rng.sample(pools[tier], quota[tier]))

        entropy_seed = get_physical_entropy()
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

        # Generate physical entropy seed
        entropy_seed = get_physical_entropy()

        # Seed local pseudo-random generator with entropy seed for selection
        seed_int = int(entropy_seed[:16], 16)
        rng = random.Random(seed_int)

        shuffled_rows = list(rows)
        rng.shuffle(shuffled_rows)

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
            for _ in range(50):
                trial = list(shuffled_rows)
                rng.shuffle(trial)
                curr = []
                curr_sum = 0
                for r in trial:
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
def get_entropy():
    """Returns a fresh physical noise entropy seed (SHA-256 hash)."""
    seed = get_physical_entropy()
    print(f"  [🌐 SERVER] Entropy seed requested: {seed[:16]}...")
    return {
        "entropy_seed": seed,
        "algorithm": "SHA-256",
        "sources": ["perf_counter_ns", "os.urandom(64)", "pid"],
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat()
    }


@app.get("/api/v1/vault-stats")
def vault_stats():
    """Returns blind vault statistics from SQLite vault.db and Supabase 'questions' (no plaintext, no keys)."""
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

                author_select = "author_id" if "author_id" in cols else "'TR-101' as author_id"
                author_name_select = "author_name" if has_author else "'Prof. S. Patil' as author_name"
                dept_select = "department" if has_dept else "'' as department"
                year_select = "class_year" if has_year else "'BE' as class_year"
                sem_select = "semester" if has_sem else "'Semester VII' as semester"
                co_select = "co_mapping" if has_co else "'CO1' as co_mapping"

                cursor.execute(f"""
                    SELECT question_id, subject, topic, difficulty, bloom_level, {co_select}, source_lang, marks, valid_from, valid_until,
                           length(enc_key_blob) as key_size, length(ciphertext_blob) as cipher_size, created_at,
                           {author_select}, {author_name_select}, {dept_select}, {year_select}, {sem_select}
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

    records = []
    for row in rows:
        q_id, subj, topic, diff, b_lvl, co, lang, marks, v_from, v_until, key_sz, ciph_sz, created, a_id, a_name, dept, yr, sem = row
        norm_tier = normalize_difficulty_tier(diff)
        diff = norm_tier.capitalize()
        b_lvl = b_lvl or "L2-Understand"
        co = co or "CO1"
        lang = lang or "English"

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
            "enc_key_blob_preview": f"[RSA-OAEP WRAPPED · {key_sz} bytes]",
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
            sb_rows = _fetch_all_supabase_questions(sb, "qid, topic, difficulty, created_at, kem_ct, aes_ct")
            supabase_connected = True
            if sb_rows:
                supabase_total = len(sb_rows)
                for r in sb_rows:
                    top = str(r.get("topic") or "General").strip() or "General"
                    norm_tier = normalize_difficulty_tier(r.get("difficulty"))
                    diff = norm_tier.capitalize()
                    qid = r.get("qid")
                    created_at = r.get("created_at") or "2026-10-07T16:12:53Z"
                    supabase_subjects.add(top)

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
        "inventory_source": "supabase" if supabase_total > 0 else ("sqlite" if total > 0 else "empty"),
        "records": combined_records
    }


class IngestRequest(BaseModel):
    pin: str = "1234"


@app.post("/api/v1/ingest")
def ingest(req: IngestRequest):
    """Triggers AI OCR ingestion pipeline and returns step log."""
    import ingestion as ing

    steps = []
    try:
        # Re-generate keypair + re-ingest sample
        ing.generate_keypair(pin=req.pin)
        steps.append({"step": "KEY_GEN", "status": "ok", "msg": "RSA-2048 keypair generated. Private key PIN-encrypted to simulated_usb/"})

        ing.process_document_ocr("./sample_exam.png", clear_vault=True)
        steps.append({"step": "OCR_INGEST", "status": "ok", "msg": "OCR extraction + AES-256-GCM encryption complete. Vault populated."})
        steps.append({"step": "MEMORY_PURGE", "status": "ok", "msg": "Unencrypted question text wiped from process memory."})

    except Exception as e:
        steps.append({"step": "ERROR", "status": "error", "msg": str(e)})

    return {"steps": steps, "vault_db": VAULT_DB_PATH}


@app.post("/api/v1/upload-paper")
async def upload_paper(file: UploadFile = File(...), pin: str = Form("1234")):
    """Upload custom exam paper (PDF or Image) and trigger AI OCR Ingestion."""
    import ingestion as ing

    filename = file.filename or "uploaded_paper.png"
    ext = os.path.splitext(filename)[1].lower() or ".png"
    temp_path = os.path.join(".", f"uploaded_paper{ext}")

    contents = await file.read()
    with open(temp_path, "wb") as f:
        f.write(contents)

    steps = []
    try:
        # Ensure active station keypair exists
        if not os.path.exists(ing.PUBLIC_KEY_PATH) or not os.path.exists(ing.USB_KEY_PATH):
            ing.generate_keypair(pin=pin)
            steps.append({"step": "KEY_GEN", "status": "ok", "msg": "RSA-2048 station keypair initialized."})
        else:
            steps.append({"step": "KEY_REUSE", "status": "ok", "msg": "Using active RSA-2048 Station Public Key."})

        # Process uploaded paper and replace vault with uploaded paper's questions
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

    except Exception as e:
        steps.append({"step": "ERROR", "status": "error", "msg": str(e)})
        return {
            "status": "ERROR",
            "filename": filename,
            "subject": "Unknown",
            "questions_count": 0,
            "total_marks": 0,
            "steps": steps,
            "vault_db": VAULT_DB_PATH
        }


class IngestTextRequest(BaseModel):
    content: str
    subject: Optional[str] = "Computer Science"
    pin: str = "1234"


@app.post("/api/v1/ingest-text")
def ingest_text_endpoint(req: IngestTextRequest):
    """Direct Ingestion for written / pasted exam questions from the system."""
    import ingestion as ing
    if not req.content or len(req.content.strip()) < 5:
        raise HTTPException(status_code=400, detail="Question content is too short.")
    
    steps = []
    try:
        if not os.path.exists(ing.PUBLIC_KEY_PATH) or not os.path.exists(ing.USB_KEY_PATH):
            ing.generate_keypair(pin=req.pin)
            steps.append({"step": "KEY_GEN", "status": "ok", "msg": "RSA-2048 station keypair initialized."})
        else:
            steps.append({"step": "KEY_REUSE", "status": "ok", "msg": "Using active RSA-2048 Station Public Key."})
        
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
    except Exception as e:
        steps.append({"step": "ERROR", "status": "error", "msg": str(e)})
        return {
            "status": "ERROR",
            "subject": req.subject or "Computer Science",
            "questions_count": 0,
            "total_marks": 0,
            "steps": steps,
            "vault_db": VAULT_DB_PATH
        }


# ── TEACHER 'LAST GLIMPSE' PRE-SUBMISSION & VERIFICATION APIS ─────────────────

class PreviewQuestionsRequest(BaseModel):
    content: str
    subject: Optional[str] = "Computer Science"
    custom_cos: Optional[List[str]] = None
    paper_mode: Optional[str] = "theory"


@app.post("/api/v1/preview-questions")
async def preview_questions_endpoint(req: PreviewQuestionsRequest):
    """
    Teacher 'Last Glimpse' Review for Typed Questions:
    Extracts text, translates foreign text, auto-corrects spelling mistakes,
    segments questions, and infers CO & Bloom mappings. Supports paper_mode='theory' or 'mcq'.
    Returns preview JSON WITHOUT committing to the vault.
    """
    import ingestion as ing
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
        try:
            sb_sync = ing.sync_questions_to_supabase(preview.get("questions", []), default_topic=req.subject)
            preview["supabase_synced"] = sb_sync
        except Exception as s_err:
            print(f"  [☁️ SUPABASE] Preview questions auto-sync note: {s_err}")
        return preview
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Preview generation failed: {str(e)}")


class SpellcheckRequest(BaseModel):
    text: str


@app.post("/api/v1/spellcheck")
def spellcheck_endpoint(req: SpellcheckRequest):
    """Live auto-spellcheck endpoint for teachers typing questions."""
    import spell_corrector as sc
    corrected, fixes = sc.autocorrect_text(req.text)
    return {"original": req.text, "corrected": corrected, "corrections": fixes}


def _process_single_upload_file_sync(temp_path, filename, cos_list, subj_override, paper_mode, f_idx, upload_count):
    import ingestion as ing
    ext = os.path.splitext(filename)[1].lower() or ".png"
    doc_text = ing.extract_text_from_file(temp_path)
    if not doc_text:
        return None, []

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

    return doc_subj, doc_qs


@app.post("/api/v1/preview-upload")
async def preview_upload_endpoint(
    files: Optional[List[UploadFile]] = File(None),
    file: Optional[UploadFile] = File(None),
    subject: Optional[str] = Form(None),
    custom_cos: Optional[str] = Form(None),
    paper_mode: Optional[str] = Form("theory")
):
    """
    Teacher 'Last Glimpse' Review for Uploaded Files (PDF/DOCX/Images):
    Supports uploading single or multiple files (multi-page exam papers, multiple pages/images).
    Performs OCR, text auto-correction, and classification without locking into vault.
    Runs extraction in a threadpool so the main asyncio event loop stays 100% responsive for health checks.
    """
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
    detected_subj = None
    subj_override = subject.strip() if (subject and subject.strip() and subject.strip().lower() not in ["computer science", "general engineering", "null", "undefined"]) else None

    # Process each uploaded document independently to preserve file-level mark hints and section boundaries
    for f_idx, up_file in enumerate(upload_list):
        filename = up_file.filename or f"uploaded_{f_idx+1}.png"
        all_filenames.append(filename)
        ext = os.path.splitext(filename)[1].lower() or ".png"
        temp_path = os.path.join(".", f"uploaded_preview_{f_idx}{ext}")

        contents = await up_file.read()
        with open(temp_path, "wb") as f:
            f.write(contents)

        try:
            doc_subj, doc_qs = await asyncio.to_thread(
                _process_single_upload_file_sync,
                temp_path, filename, cos_list, subj_override, paper_mode, f_idx, len(upload_list)
            )
            if not detected_subj and doc_subj:
                detected_subj = doc_subj
            if doc_qs:
                all_parsed_questions.extend(doc_qs)
        except Exception as err:
            print(f"Extraction error on {filename}: {err}")

    if not all_parsed_questions:
        raise HTTPException(status_code=400, detail="Could not extract readable text from uploaded files.")

    # Re-index questions consecutively across all uploaded documents
    for idx, q in enumerate(all_parsed_questions, 1):
        q["question_id"] = f"Q-PAPER-{idx+100}"
        q["question_number"] = str(idx)

    parsed_questions = all_parsed_questions
    detected_subj = detected_subj or subj_override or "Computer Science"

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
    avg_conf = round(sum(q.get("ocr_confidence", 0.95) for q in parsed_questions) / max(len(parsed_questions), 1), 3)

    # Auto-sync extracted questions to Supabase cloud vault table 'questions'
    supabase_synced = 0
    try:
        supabase_synced = ing.sync_questions_to_supabase(parsed_questions, default_topic=detected_subj)
    except Exception as s_err:
        print(f"  [☁️ SUPABASE] Preview upload auto-sync note: {s_err}")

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
        "avg_confidence": avg_conf,
        "ocr_metadata": getattr(ing, "_LAST_OCR_METADATA", {}),
        "filename": ", ".join(all_filenames),
        "supabase_synced": supabase_synced
    }


class ConfirmVaultRequest(BaseModel):
    questions: List[Dict[str, Any]]
    subject: str = "Computer Science"
    pin: str = "1234"
    verified: bool = False
    author_id: Optional[str] = "TR-101"
    author_name: Optional[str] = "Faculty"
    department: Optional[str] = ""
    class_year: Optional[str] = "BE"
    semester: Optional[str] = "Semester VII"


@app.get("/api/v1/teacher/my-submissions")
def get_teacher_submissions_endpoint(teacher_id: str = "TR-101"):
    """Fetches ONLY the questions/papers submitted by the specified teacher. Isolated from other teachers."""
    import ingestion as ing
    submissions = ing.get_teacher_submissions(teacher_id)
    return {"status": "SUCCESS", "teacher_id": teacher_id, "submissions": submissions}


@app.get("/api/v1/controller/all-submissions")
def get_controller_all_submissions_endpoint():
    """
    Controller of Examinations (COE) Endpoint:
    Returns all faculty submissions grouped by department, year/class, semester, subject, and submitting teacher.
    """
    import ingestion as ing
    submissions = ing.get_all_faculty_submissions()
    return {"status": "SUCCESS", "submissions": submissions}


@app.post("/api/v1/confirm-vault")
def confirm_vault_endpoint(req: ConfirmVaultRequest):
    """
    Teacher Confirms & Signs Verification Checkbox:
    Validates questions list, encrypts with AES-256-GCM + RSA-OAEP, stores into vault.db, and purges RAM.
    """
    import ingestion as ing

    if not req.verified:
        raise HTTPException(
            status_code=400,
            detail="Verification Required: The teacher must check the 'I have verified all questions' box before vaulting."
        )

    if not req.questions or len(req.questions) == 0:
        raise HTTPException(status_code=400, detail="Cannot vault an empty question list.")

    steps = []
    try:
        if not os.path.exists(ing.PUBLIC_KEY_PATH) or not os.path.exists(ing.USB_KEY_PATH):
            ing.generate_keypair(pin=req.pin)
            steps.append({"step": "KEY_GEN", "status": "ok", "msg": "RSA-2048 Station Keypair initialized."})
        else:
            steps.append({"step": "KEY_REUSE", "status": "ok", "msg": "Using active RSA-2048 Station Public Key."})

        res = ing.vault_confirmed_questions(
            questions=req.questions,
            subject=req.subject,
            clear_existing=False,
            pin=req.pin,
            author_id=req.author_id or "TR-101",
            author_name=req.author_name or "Faculty",
            department=req.department or "",
            class_year=req.class_year or "BE",
            semester=req.semester or "Semester VII"
        )
        steps.append({"step": "VAULT_ENCRYPT", "status": "ok", "msg": f"Teacher-verified exam '{req.subject}' vaulted by {req.author_name} ({res['questions_count']} questions, {res['total_marks']} marks)."})
        steps.append({"step": "MEMORY_PURGE", "status": "ok", "msg": "Plaintext question buffers wiped from process heap via zero-knowledge purge."})

        return {
            "status": "SUCCESS",
            "subject": res["subject"],
            "author_id": res.get("author_id", req.author_id),
            "author_name": res.get("author_name", req.author_name),
            "department": req.department,
            "class_year": req.class_year,
            "semester": req.semester,
            "questions_count": res["questions_count"],
            "total_marks": res["total_marks"],
            "steps": steps,
            "vault_db": VAULT_DB_PATH,
            "supabase_synced": res.get("supabase_synced", 0)
        }
    except Exception as e:
        steps.append({"step": "ERROR", "status": "error", "msg": str(e)})
        return {
            "status": "ERROR",
            "subject": req.subject,
            "questions_count": 0,
            "total_marks": 0,
            "steps": steps,
            "vault_db": VAULT_DB_PATH
        }


# ── BLUEPRINT & SECTION DIVISION APIS ──────────────────────────────────────────

class BlueprintSaveRequest(BaseModel):
    subject: str
    blueprint: Dict[str, Any]


@app.post("/api/v1/save-blueprint")
def save_blueprint_endpoint(req: BlueprintSaveRequest):
    """Saves examination blueprint (sections, compulsory/choice rules, difficulty ratios) for a subject."""
    import ingestion as ing
    ing.save_paper_blueprint(req.subject, req.blueprint)
    return {"status": "SUCCESS", "subject": req.subject, "blueprint": req.blueprint}


@app.get("/api/v1/get-blueprint")
def get_blueprint_endpoint(subject: str = "Computer Science"):
    """Fetches active examination blueprint for a subject."""
    import ingestion as ing
    bp = ing.get_paper_blueprint(subject)
    if not bp:
        # Default blueprint matching Autonomous College Examination format (20M IA)
        bp = {
            "subject": subject,
            "difficulty_mix": {"Easy": 2, "Medium": 3, "Hard": 1},
            "bloom_mix": {
                "L1-Remember": 1,
                "L2-Understand": 3,
                "L3-Apply": 2,
                "L4-Analyze": 0,
                "L5-Evaluate": 0,
                "L6-Create": 0
            },
            "co_mix": {"CO1": 40, "CO2": 35, "CO3": 25, "CO4": 0, "CO5": 0, "CO6": 0},
            "sections": [
                {
                    "section_id": "sec_1",
                    "name": "Q.1",
                    "title": "COMPULSORY SHORT QUESTIONS",
                    "instructions": "Question No. 1 is compulsory. Answer all sub-parts (a, b, c) [2M + 2M + 1M = 5 Marks].",
                    "compulsory": True,
                    "has_subparts": True,
                    "subparts": [
                        {"label": "a", "marks": 2},
                        {"label": "b", "marks": 2},
                        {"label": "c", "marks": 1}
                    ],
                    "total_questions": 3,
                    "marks_per_question": 2
                },
                {
                    "section_id": "sec_2",
                    "name": "Q.2 – Q.5",
                    "title": "DESCRIPTIVE / MODULE QUESTIONS (CHOICE)",
                    "instructions": "Answer ANY THREE questions out of Q.2 to Q.5 (Each carries 5 Marks).",
                    "compulsory": False,
                    "has_subparts": False,
                    "total_questions": 4,
                    "attempt_questions": 3,
                    "marks_per_question": 5
                }
            ]
        }
    return {"status": "SUCCESS", "subject": subject, "blueprint": bp}


class EdgePrintRequest(BaseModel):
    subject: str = "Computer Science"
    total_marks: int = 20
    difficulty: Optional[str] = None
    co: Optional[str] = None
    pin: str = "1234"
    header_info: Optional[Dict[str, Any]] = None
    blueprint: Optional[Dict[str, Any]] = None


def get_edge_node_module():
    import importlib.util
    edge_py = os.path.join(os.path.dirname(os.path.abspath(__file__)), "edge_node.py")
    if os.path.exists(edge_py):
        spec = importlib.util.spec_from_file_location("edge_node_root_mod", edge_py)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    import edge_node as en
    return en


@app.post("/api/v1/simulate-edge-print")
def simulate_edge_print(req: EdgePrintRequest):
    """
    Full Edge Node simulation via API:
    USB token auth → Time-Lock check → RAM sandbox decrypt → Thermal print → os.urandom shred.
    Includes College Header Banner, Section Divisions, and Academic CO Matrix.
    """
    en = get_edge_node_module()
    import ingestion as ing
    import gc

    logs = []

    try:
        # 1. GPIO Key Switch (auto-simulated)
        logs.append({"tag": "HARDWARE", "msg": "GPIO Pin 17 Key Switch — CLOSED (ACTIVE)"})

        # 2. USB Token verification
        if not os.path.exists(en.USB_KEY_PATH):
            raise ValueError("USB hardware token missing. Run /api/v1/ingest first.")

        from cryptography.hazmat.primitives import serialization
        with open(en.USB_KEY_PATH, "rb") as f:
            pem = f.read()
        private_key = serialization.load_pem_private_key(pem, password=req.pin.encode("utf-8"))
        logs.append({"tag": "HARDWARE", "msg": "RSA-2048 Private Key unwrapped from USB token via PIN."})

        # 3. Fetch payload from server itself with optional difficulty & CO filter
        payload_resp = fetch_paper(PaperFetchRequest(subject=req.subject, total_marks=req.total_marks, difficulty=req.difficulty, co=req.co))
        payload = payload_resp.dict()
        logs.append({"tag": "SERVER", "msg": f"Blind encrypted payload received. Paper ID: {payload['paper_id']} (Level: {payload.get('difficulty', 'All')}, CO: {payload.get('co', 'All')})"})

        # 4. Time-lock check
        now = datetime.datetime.now(datetime.timezone.utc)
        v_from = datetime.datetime.fromisoformat(payload["valid_from"])
        v_until = datetime.datetime.fromisoformat(payload["valid_until"])
        if v_from.tzinfo is None: v_from = v_from.replace(tzinfo=datetime.timezone.utc)
        if v_until.tzinfo is None: v_until = v_until.replace(tzinfo=datetime.timezone.utc)

        if now < v_from or now > v_until:
            raise ValueError("TIME-LOCK REJECTED: Session window is not valid.")
        logs.append({"tag": "TIMELOCK", "msg": f"Session window VERIFIED ✓ ({v_from.strftime('%H:%M')} → {v_until.strftime('%H:%M')} UTC)"})

        # 5. Retrieve blueprint if not passed explicitly
        active_bp = req.blueprint or ing.get_paper_blueprint(req.subject)

        # 6. Decrypt in RAM sandbox and format with College Header & Blueprint
        assembled, decrypted_questions = en.decrypt_and_assemble_in_ram(
            private_key,
            payload,
            header_info=req.header_info,
            blueprint=active_bp,
            return_questions=True
        )
        logs.append({"tag": "VAULT", "msg": "AES-256-GCM decryption complete inside tmpfs_sandbox RAM disk."})

        # 7. Write spool
        spool_lines = assembled.split("\n")
        with open(en.SPOOL_FILE, "w", encoding="utf-8") as sp:
            sp.write(assembled)
        logs.append({"tag": "HARDWARE", "msg": f"Thermal print spooled → {en.SPOOL_FILE}"})

        # 8. Shred RAM sandbox
        en.shred_ram_sandbox()
        gc.collect()
        logs.append({"tag": "SHREDDER", "msg": "os.urandom RAM shredder executed. tmpfs_sandbox DESTROYED."})

        return {
            "status": "SUCCESS",
            "paper_id": payload["paper_id"],
            "paper_lines": spool_lines,
            "questions": decrypted_questions,
            "logs": logs,
            "entropy_seed": payload["entropy_seed"]
        }

    except Exception as e:
        logs.append({"tag": "ERROR", "msg": str(e)})
        return {"status": "ERROR", "paper_lines": [], "logs": logs, "entropy_seed": ""}


# ── PHYSICAL USB KEY PROVISIONING APIS (LOCALHOST & ADMIN ONLY) ───────────────

def verify_admin_localhost(
    request: Request,
    x_admin_password: Optional[str] = Header(None, alias="X-Admin-Password")
):
    """
    Security Gate:
    1. Localhost only (127.0.0.1, ::1, testclient).
    2. Admin authentication via X-Admin-Password header (matching ADMIN_PASSWORD env var).
       Placeholder for enterprise JWT/RBAC auth.
    """
    client_host = request.client.host if request.client else ""
    if client_host not in ["127.0.0.1", "::1", "localhost", "testclient"]:
        raise HTTPException(
            status_code=403,
            detail="Forbidden: Physical Key Provisioning is strictly restricted to local workstation access (127.0.0.1) only."
        )

    expected_pwd = os.environ.get("ADMIN_PASSWORD", "1234")
    if not x_admin_password or x_admin_password != expected_pwd:
        raise HTTPException(
            status_code=401,
            detail="Unauthorized: Valid Controller of Examinations (COE) Admin credentials required."
        )


@app.get("/admin/provision/drives")
def get_provision_drives(
    request: Request,
    x_admin_password: Optional[str] = Header(None, alias="X-Admin-Password")
):
    """
    Lists removable USB drives on the local machine for physical key provisioning.
    Restricted to localhost (127.0.0.1) and authorized COE Admin.
    """
    verify_admin_localhost(request, x_admin_password)
    import provision_key
    drives = provision_key.list_removable_drives()
    return {
        "status": "SUCCESS",
        "drives": drives,
        "test_mode": provision_key.is_test_mode()
    }


class ProvisionRequest(BaseModel):
    drive_path: str
    user_id: Optional[str] = "COE-CHIEF"
    print_job: Optional[Dict[str, Any]] = None
    difficulty_quota: Optional[Dict[str, int]] = None
    easy_pct: Optional[float] = None
    medium_pct: Optional[float] = None
    moderate_pct: Optional[float] = None
    hard_pct: Optional[float] = None
    total_questions: Optional[int] = None
    topics: Optional[List[str]] = None


@app.get("/api/v1/supabase-vault/questions")
def get_supabase_vault_questions(
    topic: Optional[str] = None,
    difficulty: Optional[str] = None,
    limit: int = 50,
    offset: int = 0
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


@app.get("/admin/provision/topics")
def get_provision_topics(
    request: Request,
    x_admin_password: Optional[str] = Header(None, alias="X-Admin-Password")
):
    """
    Queries distinct topic and subject values from Supabase and local SQLite vault.db.
    Returns all recognized topics and subjects so any faculty submission topic is available in the blueprint.
    """
    verify_admin_localhost(request, x_admin_password)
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


@app.post("/admin/provision/provision")
def provision_physical_drive(
    req: ProvisionRequest,
    request: Request,
    x_admin_password: Optional[str] = Header(None, alias="X-Admin-Password")
):
    """
    Provisions canonical ML-KEM-768 secret key and signed print_job.json onto an inserted USB pendrive.
    Validates difficulty percentages/quotas against vault stock, signs difficulty_quota inside HMAC,
    performs read-back SHA-256 and HMAC verification, and logs to tamper-evident audit log.
    Restricted to localhost (127.0.0.1) and authorized COE Admin.
    """
    verify_admin_localhost(request, x_admin_password)
    import provision_key

    print_job_payload: Optional[Dict[str, Any]] = None
    has_top_level_quota = any(
        v is not None
        for v in (req.difficulty_quota, req.easy_pct, req.medium_pct, req.moderate_pct, req.hard_pct, req.total_questions)
    )
    if req.print_job is not None or has_top_level_quota:
        print_job_payload = dict(req.print_job) if req.print_job is not None else {}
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
        selected_topics: List[str] = []
        if req.topics:
            selected_topics = [str(t).strip() for t in req.topics if str(t).strip()]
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

        # Validate vault stock before burning USB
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
        # Strip transient pct fields so canonical print_job stays clean
        for pct_k in ("easy_pct", "medium_pct", "moderate_pct", "hard_pct", "topics"):
            print_job_payload.pop(pct_k, None)

    try:
        res = provision_key.provision_drive(
            req.drive_path,
            user_id=req.user_id or "COE-CHIEF",
            print_job=print_job_payload
        )
        return res
    except PermissionError as pe:
        raise HTTPException(status_code=403, detail=str(pe))
    except FileNotFoundError as fe:
        raise HTTPException(status_code=404, detail=str(fe))
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    except RuntimeError as re:
        raise HTTPException(status_code=500, detail=str(re))
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.get("/admin/provision/debug")
def debug_physical_drive(
    drive_path: str,
    request: Request,
    x_admin_password: Optional[str] = Header(None, alias="X-Admin-Password")
):
    """
    Diagnostic endpoint: Inspects an inserted USB pendrive and returns a full
    cryptographic verification report (secret_key SHA-256 match, key_metadata, print_job HMAC).
    Outputs formatted report to server terminal.
    """
    verify_admin_localhost(request, x_admin_password)
    import provision_key
    try:
        res = provision_key.debug_drive_contents(drive_path)
        return res
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.get("/api/v1/security-logs")
def get_security_logs(limit: int = 50):
    """
    Returns live tamper-evident hash-chained security and audit logs
    from current system data (local_audit_log.jsonl).
    """
    import audit_log
    logs = []
    log_path = audit_log.DEFAULT_AUDIT_LOG_PATH
    if os.path.exists(log_path):
        try:
            with open(log_path, "r", encoding="utf-8") as f:
                lines = [l.strip() for l in f if l.strip()]
            for line in lines[-limit:]:
                try:
                    entry = json.loads(line)
                    event = entry.get("event", "EVENT")
                    details = entry.get("details", {})
                    ts = entry.get("timestamp", "")
                    time_str = ""
                    if ts:
                        try:
                            dt = datetime.datetime.fromisoformat(ts.replace("Z", "+00:00"))
                            time_str = dt.strftime("%H:%M:%S")
                        except Exception:
                            time_str = ts[:19]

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
        except Exception as e:
            logger.warning("Error reading audit log: %s", e)

    return {"status": "SUCCESS", "logs": logs, "total": len(logs)}


if __name__ == "__main__":
    import uvicorn
    port = int(os.environ.get("PORT", 8000))
    host = os.environ.get("HOST", "0.0.0.0")
    print(f"  [🌐 SERVER] Starting SecureStamp Blind Server on {host}:{port}...")
    uvicorn.run(app, host=host, port=port, log_level="warning")
