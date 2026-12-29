"""
Module: job_spec.py
Project: SecureStamp - Zero-Trust Ephemeral Post-Quantum Exam Ecosystem
Role: Canonical JSON serialization, Ed25519 job signing (S1/J-01..J-03),
      and signature verification for print jobs.
"""

import base64
import datetime
import hashlib
import hmac
import json
import os
from typing import Any, Dict, List, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MIN_JOB_SIGNING_KEY_BYTES = 32
DEFAULT_JOB_TTL_SECONDS = 86400  # 24 hours

# Only ephemeral DB lifecycle statuses are excluded from the immutable job signature.
# Every field that alters printed output or execution scope IS signed.
_UNSIGNED_FIELDS = frozenset({
    "hmac",
    "signature",
    "signature_alg",
    "signer_pubkey_b64",
    "signature_valid",
    "status",
    "completed_at",
    "copies_confirmed",
    # Blueprint dicts are represented canonically via pattern_hash + pattern_id + paper_size
    # so Postgres JSONB formatting / key ordering never causes false mismatches;
    # job_verify recomputes canonical_pattern_hash(pattern_blueprint) and checks equality.
    "blueprint",
    "pattern_blueprint",
    # Lock payload digest + batch ID are signed via selected_qids_lock_digest + locked_batch_id
    "selected_qids_lock",
    "idempotency_key",
})


def _validate_signing_key(signing_key: str) -> bytes:
    if not signing_key or not isinstance(signing_key, str) or not signing_key.strip():
        raise ValueError("FATAL: JOB_SIGNING_KEY cannot be empty.")
    raw = signing_key.strip().encode("utf-8")
    if len(raw) < MIN_JOB_SIGNING_KEY_BYTES:
        raise ValueError(
            f"FATAL: JOB_SIGNING_KEY must be at least {MIN_JOB_SIGNING_KEY_BYTES} bytes."
        )
    return raw


def _derive_ed25519_keypair(signing_key: str) -> Ed25519PrivateKey:
    key_bytes = _validate_signing_key(signing_key)
    seed = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"securestamp-job-ed25519-v1",
    ).derive(key_bytes)
    return Ed25519PrivateKey.from_private_bytes(seed)


def get_job_signing_public_key_b64(signing_key: str) -> str:
    """Derives the base64 raw 32-byte Ed25519 public key for station-only verification."""
    priv = _derive_ed25519_keypair(signing_key)
    raw_pub = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(raw_pub).decode("ascii")


def compute_selected_qids_lock_digest(lock_obj: Any) -> Optional[str]:
    if not isinstance(lock_obj, dict) or not lock_obj:
        return None
    canon = json.dumps(lock_obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(canon).hexdigest()


def _prepare_signed_payload(job_dict: Dict[str, Any]) -> Dict[str, Any]:
    payload: Dict[str, Any] = {
        k: v for k, v in job_dict.items()
        if k not in _UNSIGNED_FIELDS and v is not None
    }
    raw_bp = (
        job_dict.get("pattern_blueprint")
        if job_dict.get("pattern_blueprint") is not None
        else job_dict.get("blueprint")
    )
    if isinstance(raw_bp, dict) and raw_bp and "pattern_hash" not in payload:
        import pattern_schema as _ps
        payload["pattern_hash"] = _ps.canonical_pattern_hash(raw_bp)
    if isinstance(raw_bp, dict) and raw_bp.get("pattern_id") and "pattern_id" not in payload:
        payload["pattern_id"] = str(raw_bp["pattern_id"]).strip()
    if "paper_size" not in payload:
        import pattern_schema as _ps
        bp_meta = (raw_bp.get("exam_metadata") if isinstance(raw_bp, dict) else None) or {}
        if bp_meta.get("paper_layout_standard"):
            payload["paper_size"] = _ps.normalize_paper_size(bp_meta.get("paper_layout_standard"))
    lock_obj = job_dict.get("selected_qids_lock")
    if isinstance(lock_obj, dict) and lock_obj and "selected_qids_lock_digest" not in payload:
        digest = compute_selected_qids_lock_digest(lock_obj)
        if digest:
            payload["selected_qids_lock_digest"] = digest
    return payload


def compute_job_hmac(job_dict: Dict[str, Any], signing_key: str) -> str:
    """
    Signs canonical job payload with Ed25519 derived from JOB_SIGNING_KEY (>= 32 bytes).
    Function name preserved for backwards compatibility with existing callers.
    """
    priv = _derive_ed25519_keypair(signing_key)
    payload = _prepare_signed_payload(job_dict)
    canonical_bytes = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    sig = priv.sign(canonical_bytes)
    return sig.hex()


_SIGNED_TIMESTAMP_FIELDS = ("created_at", "exp", "not_before")


def _canonicalize_iso_timestamp(val: Any) -> Any:
    """Restore UTC ISO-8601 format (e.g. Postgres TIMESTAMPTZ stripping trailing microsecond zeros or using 'Z')."""
    if not isinstance(val, str):
        return val
    s = val.strip()
    if not s:
        return s
    try:
        dt = datetime.datetime.fromisoformat(s.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return dt.astimezone(datetime.timezone.utc).isoformat()
    except ValueError:
        return s


def verify_job_hmac(
    job_dict: Dict[str, Any],
    signing_key: str = "",
    *,
    public_key_b64: str = "",
) -> bool:
    """
    Verifies the Ed25519 signature ('hmac' or 'signature' field) over canonical job fields
    using either asymmetric public_key_b64 (preferred on print stations) or JOB_SIGNING_KEY,
    and ensures pattern_hash & selected_qids_lock match their signed digests.
    """
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    sig_alg = job_dict.get("signature_alg")
    if sig_alg is not None and str(sig_alg).strip() != "Ed25519":
        return False

    pub_key: Optional[Ed25519PublicKey] = None
    eff_pub_b64 = (public_key_b64 or job_dict.get("signer_pubkey_b64") or "").strip()
    if not signing_key and eff_pub_b64:
        try:
            pub_raw = base64.b64decode(eff_pub_b64, validate=True)
            if len(pub_raw) == 32:
                pub_key = Ed25519PublicKey.from_public_bytes(pub_raw)
        except Exception:
            return False
    elif signing_key:
        try:
            pub_key = _derive_ed25519_keypair(signing_key).public_key()
        except Exception:
            return False
    if pub_key is None:
        return False

    sig_hex = job_dict.get("hmac") or job_dict.get("signature")
    if not sig_hex or not isinstance(sig_hex, str):
        return False

    try:
        sig_bytes = bytes.fromhex(sig_hex.strip())
    except ValueError:
        return False

    # Recompute and compare pattern_hash & selected_qids_lock_digest if payloads are present
    raw_bp = (
        job_dict.get("pattern_blueprint")
        if job_dict.get("pattern_blueprint") is not None
        else job_dict.get("blueprint")
    )
    if isinstance(raw_bp, dict) and raw_bp and job_dict.get("pattern_hash"):
        import pattern_schema as _ps
        try:
            computed_bp_hash = _ps.canonical_pattern_hash(raw_bp)
        except Exception:
            return False
        if not hmac.compare_digest(computed_bp_hash, str(job_dict["pattern_hash"]).strip()):
            return False

    lock_obj = job_dict.get("selected_qids_lock")
    if isinstance(lock_obj, dict) and lock_obj and job_dict.get("selected_qids_lock_digest"):
        computed_lock_dig = compute_selected_qids_lock_digest(lock_obj) or ""
        if not hmac.compare_digest(computed_lock_dig, str(job_dict["selected_qids_lock_digest"]).strip()):
            return False

    payload = _prepare_signed_payload(job_dict)
    canonical_bytes = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

    if len(sig_bytes) == 64:
        try:
            pub_key.verify(sig_bytes, canonical_bytes)
            return True
        except InvalidSignature:
            # Handle Postgres/Supabase TIMESTAMPTZ stripping trailing microsecond zeros (e.g. .317990 -> .31799)
            norm_payload = dict(payload)
            changed = False
            for ts_key in _SIGNED_TIMESTAMP_FIELDS:
                if ts_key in norm_payload:
                    norm_val = _canonicalize_iso_timestamp(norm_payload[ts_key])
                    if norm_val != norm_payload[ts_key]:
                        norm_payload[ts_key] = norm_val
                        changed = True
            if changed:
                norm_bytes = json.dumps(norm_payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
                try:
                    pub_key.verify(sig_bytes, norm_bytes)
                    return True
                except InvalidSignature:
                    return False
            return False
    return False


def compute_difficulty_quota_from_pct(
    total_questions: int,
    easy_pct: float = 0.0,
    moderate_pct: float = 0.0,
    hard_pct: float = 0.0,
) -> Dict[str, int]:
    """
    Deterministic Largest-Remainder (Hamilton) allocation mapping percentage sliders
    into exact non-negative integer counts summing strictly to ``total_questions``.
    """
    if total_questions < 1:
        raise ValueError("total_questions must be >= 1.")

    e_raw = max(0.0, float(easy_pct or 0.0))
    m_raw = max(0.0, float(moderate_pct or 0.0))
    h_raw = max(0.0, float(hard_pct or 0.0))
    total_pct = e_raw + m_raw + h_raw
    if abs(total_pct - 100.0) > 1.0:
        raise ValueError(
            f"Difficulty percentages must total 100% (got {total_pct:.1f}%)."
        )

    exact = [
        ("easy", total_questions * (e_raw / total_pct)),
        ("medium", total_questions * (m_raw / total_pct)),
        ("hard", total_questions * (h_raw / total_pct)),
    ]
    floors = {k: int(v) for k, v in exact}
    remainder = total_questions - sum(floors.values())
    ranked = sorted(exact, key=lambda item: (item[1] - int(item[1]), item[0] == "medium"), reverse=True)
    for idx in range(remainder):
        floors[ranked[idx][0]] += 1
    return floors


def normalize_difficulty_quota(
    difficulty_quota: Optional[Dict[str, Any]] = None,
    sections: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, int]:
    """Canonical lowercase difficulty quota dictionary."""
    if difficulty_quota is not None:
        return {
            "easy": max(0, int(difficulty_quota.get("easy", 0) or 0)),
            "medium": max(
                0,
                int(
                    difficulty_quota.get("medium")
                    if difficulty_quota.get("medium") is not None
                    else (difficulty_quota.get("moderate", 0) or 0)
                ),
            ),
            "hard": max(0, int(difficulty_quota.get("hard", 0) or 0)),
        }

    if sections:
        easy = 0
        medium = 0
        hard = 0
        for sec in sections:
            if any(k in sec for k in ("easy", "medium", "moderate", "hard")):
                easy += max(0, int(sec.get("easy", 0) or 0))
                medium += max(0, int(sec.get("medium", sec.get("moderate", 0)) or 0))
                hard += max(0, int(sec.get("hard", 0) or 0))
            else:
                diff = str(sec.get("difficulty", "medium") or "medium").strip().lower()
                if diff in ("mod", "moderate"):
                    diff = "medium"
                cnt = max(0, int(sec.get("count", 0) or 0))
                if diff == "easy":
                    easy += cnt
                elif diff == "hard":
                    hard += cnt
                else:
                    medium += cnt
        return {"easy": easy, "medium": medium, "hard": hard}

    return {"easy": 0, "medium": 0, "hard": 0}


def _extract_topic_names(raw_topics: Any, cleaned_sections: Optional[List[Dict[str, Any]]] = None) -> List[str]:
    """Extract clean string topic names without stringifying section dicts (J-03)."""
    if isinstance(raw_topics, list) and raw_topics:
        out = []
        for t in raw_topics:
            if isinstance(t, dict):
                t_val = str(t.get("topic") or t.get("subject") or "").strip()
            else:
                t_val = str(t).strip()
            if t_val:
                out.append(t_val)
        if out:
            return out
    if cleaned_sections:
        seen = []
        for s in cleaned_sections:
            t_val = str(s.get("topic") or "").strip()
            if t_val and t_val not in seen:
                seen.append(t_val)
        if seen:
            return seen
    return ["General"]


def create_signed_job(
    job_params: Dict[str, Any],
    signing_key: str,
    user_id: str = "COE-CHIEF",
    ttl_seconds: int = DEFAULT_JOB_TTL_SECONDS,
) -> Dict[str, Any]:
    """Creates a strictly formatted and Ed25519-signed print_job specification."""
    _validate_signing_key(signing_key)

    now_utc = datetime.datetime.now(datetime.timezone.utc)
    job_id = str(job_params.get("job_id") or f"JOB-{now_utc.strftime('%Y%m%d%H%M%S')}").strip()
    created_at = str(job_params.get("created_at") or now_utc.isoformat()).strip()
    not_before = str(job_params.get("not_before") or created_at).strip()
    exp_dt = now_utc + datetime.timedelta(seconds=max(60, int(job_params.get("ttl_seconds") or ttl_seconds)))
    exp = str(job_params.get("exp") or exp_dt.isoformat()).strip()

    raw_sections = job_params.get("sections", [])
    cleaned_sections: List[Dict[str, Any]] = []
    if isinstance(raw_sections, list):
        for s in raw_sections:
            sec_entry = {
                "name": str(s.get("name", "Section")).strip(),
                "instructions": str(s.get("instructions", "Answer all questions.")).strip(),
                "topic": str(s.get("topic", job_params.get("subject", "General"))).strip(),
                "difficulty": str(s.get("difficulty", "medium")).strip().lower(),
                "count": int(s.get("count", 0)),
                "marks_per_question": int(s.get("marks_per_question", 5)),
            }
            if any(k in s for k in ("easy", "medium", "moderate", "hard")):
                sec_entry["easy"] = max(0, int(s.get("easy", 0) or 0))
                sec_entry["medium"] = max(0, int(s.get("medium", s.get("moderate", 0)) or 0))
                sec_entry["hard"] = max(0, int(s.get("hard", 0) or 0))
                if sec_entry["count"] == 0:
                    sec_entry["count"] = sec_entry["easy"] + sec_entry["medium"] + sec_entry["hard"]
            cleaned_sections.append(sec_entry)

    subject_val = str(job_params.get("subject") or "").strip()
    if not cleaned_sections:
        subj = subject_val or "General"
        cleaned_sections = [
            {
                "name": "Section A: Conceptual & Analytical",
                "instructions": "Answer all questions.",
                "topic": subj,
                "difficulty": "easy",
                "count": 2,
                "easy": 2,
                "medium": 0,
                "hard": 0,
                "marks_per_question": 2,
            },
            {
                "name": "Section B: Descriptive & Applied",
                "instructions": "Answer all questions.",
                "topic": subj,
                "difficulty": "medium",
                "count": 3,
                "easy": 0,
                "medium": 3,
                "hard": 0,
                "marks_per_question": 5,
            },
            {
                "name": "Section C: Long Answer & Design",
                "instructions": "Answer all questions.",
                "topic": subj,
                "difficulty": "hard",
                "count": 1,
                "easy": 0,
                "medium": 0,
                "hard": 1,
                "marks_per_question": 10,
            },
        ]

    difficulty_quota = normalize_difficulty_quota(
        job_params.get("difficulty_quota"),
        cleaned_sections,
    )
    quota_total = sum(difficulty_quota.values())
    if "total_questions" in job_params and job_params["total_questions"] is not None:
        total_questions = int(job_params["total_questions"])
        if total_questions != quota_total:
            raise ValueError(
                f"difficulty_quota sum ({quota_total}) does not match total_questions ({total_questions})."
            )
    else:
        total_questions = quota_total

    raw_bp = job_params.get("pattern_blueprint") if job_params.get("pattern_blueprint") is not None else job_params.get("blueprint")
    import pattern_schema as _ps
    bp_norm: Optional[Dict[str, Any]] = None
    if raw_bp is not None:
        bp_norm = _ps.normalize_blueprint_payload(raw_bp, subject=subject_val or None)

    eff_paper_size = _ps.normalize_paper_size(
        job_params.get("paper_size")
        or ((bp_norm.get("exam_metadata") or {}).get("paper_layout_standard") if isinstance(bp_norm, dict) else None)
        or "A4"
    )

    job: Dict[str, Any] = {
        "job_id": job_id,
        "layout": str(job_params.get("layout", "autonomous")).strip(),
        "exam_title": str(job_params.get("exam_title", "INTERNAL ASSESSMENT - I (IA-I) EXAMINATION SH-2026")).strip(),
        "institute": str(job_params.get("institute", "Vasantdada Patil Pratishthan's College of Engineering and Visual Arts")).strip(),
        "duration": str(job_params.get("duration", "1 Hour")).strip(),
        "instructions": str(job_params.get("instructions", "1. Question No. 1 is compulsory.\n2. Answer any three out of remaining four questions.\n3. Each question carries 05 marks.\n4. Assume suitable data wherever required but justify the same.")).strip(),
        "semester_name": str(job_params.get("semester_name", "Class / Sem: Final Year / VIII")).strip(),
        "branch_name": str(job_params.get("branch_name", "Information Technology")).strip(),
        "subject": subject_val or "Data Mining & Analytics",
        "topics": _extract_topic_names(job_params.get("topics"), cleaned_sections),
        "sections": cleaned_sections,
        "total_questions": total_questions,
        "difficulty_quota": difficulty_quota,
        "copies": max(1, int(job_params.get("copies", 5))),
        "paper_size": eff_paper_size,
        "operator_note": str(job_params.get("operator_note") or "").strip(),
        "assigned_operator": str(job_params.get("assigned_operator") or "").strip(),
        "created_at": created_at,
        "not_before": not_before,
        "exp": exp,
        "provisioned_by": str(user_id or "COE-CHIEF").strip(),
    }

    if bp_norm is not None:
        job["blueprint"] = bp_norm
        job["pattern_blueprint"] = bp_norm
        job["pattern_id"] = bp_norm.get("pattern_id")
        job["pattern_hash"] = _ps.canonical_pattern_hash(bp_norm)
    elif job_params.get("pattern_id"):
        job["pattern_id"] = str(job_params["pattern_id"]).strip()
    if job_params.get("locked_batch_id"):
        job["locked_batch_id"] = str(job_params["locked_batch_id"]).strip()
    if isinstance(job_params.get("selected_qids_lock"), dict):
        job["selected_qids_lock"] = job_params["selected_qids_lock"]
        dig = compute_selected_qids_lock_digest(job_params["selected_qids_lock"])
        if dig:
            job["selected_qids_lock_digest"] = dig
    if job_params.get("layout_options") is not None:
        job["layout_options"] = job_params["layout_options"]
    if job_params.get("header_photo_base64") is not None:
        job["header_photo_base64"] = job_params["header_photo_base64"]

    job["signature_alg"] = "Ed25519"
    job["hmac"] = compute_job_hmac(job, signing_key)
    return job


def create_signed_queue_job(
    job_params: Dict[str, Any],
    signing_key: str,
    user_id: str = "COE-CHIEF",
    ttl_seconds: int = DEFAULT_JOB_TTL_SECONDS,
) -> Dict[str, Any]:
    """
    Create a canonically signed (Ed25519) print_jobs queue record binding exam_title,
    topics, total_questions, difficulty_quota, copies, operator_note, assigned_operator,
    paper_size, pattern_id, pattern_hash, not_before, exp, and provisioned_by.
    """
    _validate_signing_key(signing_key)

    now_utc = datetime.datetime.now(datetime.timezone.utc)
    job_id = str(job_params.get("job_id") or f"JOB-{now_utc.strftime('%Y%m%d%H%M%S')}").strip()
    created_at = str(job_params.get("created_at") or now_utc.isoformat()).strip()
    not_before = str(job_params.get("not_before") or created_at).strip()
    exp_dt = now_utc + datetime.timedelta(seconds=max(60, int(job_params.get("ttl_seconds") or ttl_seconds)))
    exp = str(job_params.get("exp") or exp_dt.isoformat()).strip()

    topics = _extract_topic_names(job_params.get("topics"), None)

    total_questions = int(job_params.get("total_questions") or 0)
    quota_in = job_params.get("difficulty_quota")
    if isinstance(quota_in, dict) and quota_in:
        difficulty_quota = normalize_difficulty_quota(quota_in)
    else:
        difficulty_quota = normalize_difficulty_quota({
            "easy": max(0, round(total_questions * 0.3)),
            "medium": max(0, round(total_questions * 0.5)),
            "hard": max(0, total_questions - round(total_questions * 0.3) - round(total_questions * 0.5)),
        })

    if total_questions <= 0:
        total_questions = sum(difficulty_quota.values())

    copies = int(job_params.get("copies", 1))
    if copies < 1:
        raise ValueError("copies must be >= 1")

    raw_bp = job_params.get("pattern_blueprint") if job_params.get("pattern_blueprint") is not None else job_params.get("blueprint")
    import pattern_schema as _ps
    bp_norm: Optional[Dict[str, Any]] = None
    if raw_bp is not None:
        bp_norm = _ps.normalize_blueprint_payload(
            raw_bp,
            subject=topics[0] if topics else None,
        )

    eff_paper_size = _ps.normalize_paper_size(
        job_params.get("paper_size")
        or ((bp_norm.get("exam_metadata") or {}).get("paper_layout_standard") if isinstance(bp_norm, dict) else None)
        or "A4"
    )

    record: Dict[str, Any] = {
        "job_id": job_id,
        "exam_title": str(job_params.get("exam_title") or "EXAMINATION PAPER").strip(),
        "topics": topics,
        "total_questions": int(total_questions),
        "difficulty_quota": difficulty_quota,
        "copies": copies,
        "paper_size": eff_paper_size,
        "operator_note": str(job_params.get("operator_note") or "").strip(),
        "assigned_operator": str(job_params.get("assigned_operator") or "").strip(),
        "status": str(job_params.get("status") or "pending").strip(),
        "created_at": created_at,
        "not_before": not_before,
        "exp": exp,
        "provisioned_by": str(user_id or "COE-CHIEF").strip(),
        "completed_at": job_params.get("completed_at"),
    }
    if bp_norm is not None:
        record["blueprint"] = bp_norm
        record["pattern_blueprint"] = bp_norm
        record["pattern_id"] = bp_norm.get("pattern_id")
        record["pattern_hash"] = _ps.canonical_pattern_hash(bp_norm)
    elif job_params.get("pattern_id"):
        record["pattern_id"] = str(job_params["pattern_id"]).strip()
    if job_params.get("locked_batch_id"):
        record["locked_batch_id"] = str(job_params["locked_batch_id"]).strip()
    if isinstance(job_params.get("selected_qids_lock"), dict):
        record["selected_qids_lock"] = job_params["selected_qids_lock"]
        dig = compute_selected_qids_lock_digest(job_params["selected_qids_lock"])
        if dig:
            record["selected_qids_lock_digest"] = dig

    record["signature_alg"] = "Ed25519"
    record["signature"] = compute_job_hmac(record, signing_key)
    return record


_SEEN_SERVER_TIME_NONCES: Dict[str, int] = {}
_SERVER_TIME_NONCE_LOCK = None


def _get_nonce_lock():
    global _SERVER_TIME_NONCE_LOCK
    if _SERVER_TIME_NONCE_LOCK is None:
        import threading
        _SERVER_TIME_NONCE_LOCK = threading.Lock()
    return _SERVER_TIME_NONCE_LOCK


def sign_server_timestamp(
    nonce: Optional[str] = None,
    *,
    signing_key: str = "",
    issued_at: Optional[datetime.datetime] = None,
) -> Dict[str, Any]:
    """Produce an Ed25519-signed UTC timestamp payload for station clock-skew verification."""
    import secrets as _secrets
    import security_config as _sec_cfg

    eff_key = (signing_key or _sec_cfg.get_job_signing_key()).strip()
    priv = _derive_ed25519_keypair(eff_key)
    pub_raw = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    pub_b64 = base64.b64encode(pub_raw).decode("ascii")

    ts = issued_at or datetime.datetime.now(datetime.timezone.utc)
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=datetime.timezone.utc)
    clean_nonce = str(nonce or _secrets.token_urlsafe(16)).strip()
    if not clean_nonce or len(clean_nonce) > 128:
        raise ValueError("Server timestamp nonce must be 1..128 characters.")

    unix_ts = int(ts.timestamp())
    server_time_utc = ts.isoformat()
    canon = json.dumps(
        {"nonce": clean_nonce, "server_time_utc": server_time_utc, "unix_ts": unix_ts},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    sig_b64 = base64.b64encode(priv.sign(canon)).decode("ascii")
    return {
        "unix_ts": unix_ts,
        "server_time_utc": server_time_utc,
        "nonce": clean_nonce,
        "signature_alg": "Ed25519",
        "signer_pubkey_b64": pub_b64,
        "signature": sig_b64,
    }


def _resolve_nonce_db_path(replay_db_path: Optional[str]) -> str:
    if replay_db_path and str(replay_db_path).strip():
        return str(replay_db_path).strip()
    env_p = (os.environ.get("SECURESTAMP_NONCE_DB_PATH") or "").strip()
    if env_p:
        return env_p
    try:
        from backend.app.core import runtime as _rt
        return _rt.VAULT_DB_PATH
    except Exception:
        return "./vault.db"


def _consume_server_time_nonce_persistent(
    nonce_val: str,
    issued_unix: int,
    now_unix: int,
    ttl_seconds: int,
    *,
    replay_db_path: Optional[str] = None,
) -> None:
    """Atomically record consumed server timestamp nonce in SQLite/PostgreSQL across restarts/workers."""
    expires_unix = issued_unix + ttl_seconds
    cutoff = now_unix - ttl_seconds

    try:
        from backend.app.core.database import connect_sqlite, get_postgres_pool
    except Exception:
        connect_sqlite = None
        get_postgres_pool = None

    if replay_db_path is None and get_postgres_pool is not None:
        pg_pool = get_postgres_pool()
        if pg_pool is not None:
            with pg_pool.connection() as conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS server_time_nonces (
                        nonce TEXT PRIMARY KEY,
                        issued_unix BIGINT NOT NULL,
                        expires_unix BIGINT NOT NULL,
                        consumed_at_unix BIGINT NOT NULL
                    )
                    """
                )
                conn.execute("DELETE FROM server_time_nonces WHERE expires_unix < %s", (cutoff,))
                cur = conn.execute(
                    """
                    INSERT INTO server_time_nonces (nonce, issued_unix, expires_unix, consumed_at_unix)
                    VALUES (%s, %s, %s, %s)
                    ON CONFLICT (nonce) DO NOTHING
                    """,
                    (nonce_val, issued_unix, expires_unix, now_unix),
                )
                if cur.rowcount == 0:
                    raise ValueError("Replayed server timestamp nonce detected.")
            return

    db_path = _resolve_nonce_db_path(replay_db_path)
    parent = os.path.dirname(os.path.abspath(db_path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    if connect_sqlite is not None:
        conn = connect_sqlite(db_path)
    else:
        import sqlite3
        conn = sqlite3.connect(db_path, timeout=15.0)
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS server_time_nonces (
                nonce TEXT PRIMARY KEY,
                issued_unix INTEGER NOT NULL,
                expires_unix INTEGER NOT NULL,
                consumed_at_unix INTEGER NOT NULL
            )
            """
        )
        conn.execute("DELETE FROM server_time_nonces WHERE expires_unix < ?", (cutoff,))
        cur = conn.execute(
            """
            INSERT OR IGNORE INTO server_time_nonces (nonce, issued_unix, expires_unix, consumed_at_unix)
            VALUES (?, ?, ?, ?)
            """,
            (nonce_val, issued_unix, expires_unix, now_unix),
        )
        conn.commit()
        if cur.rowcount == 0:
            raise ValueError("Replayed server timestamp nonce detected.")
    finally:
        conn.close()


def verify_server_timestamp(
    payload: Dict[str, Any],
    *,
    signing_key: str = "",
    public_key_b64: str = "",
    expected_nonce: Optional[str] = None,
    tolerance_seconds: Optional[int] = None,
    now_utc: Optional[datetime.datetime] = None,
    allow_nonce_reuse: bool = False,
    replay_db_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Verify signed server timestamp authenticity, freshness, persistent replay protection, and clock skew."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    import security_config as _sec_cfg

    if not isinstance(payload, dict):
        raise ValueError("Server timestamp payload must be a dictionary.")
    if str(payload.get("signature_alg") or "").strip() != "Ed25519":
        raise ValueError("Unsupported server timestamp signature algorithm (Ed25519 required).")

    eff_pub_b64 = (public_key_b64 or os.environ.get("JOB_SIGNING_PUBLIC_KEY", "")).strip()
    eff_key = (signing_key or os.environ.get("JOB_SIGNING_KEY", "")).strip()
    if eff_pub_b64:
        pub_key = Ed25519PublicKey.from_public_bytes(base64.b64decode(eff_pub_b64, validate=True))
    elif eff_key:
        pub_key = _derive_ed25519_keypair(eff_key).public_key()
    else:
        raise ValueError("No server timestamp verification key configured.")

    nonce_val = str(payload.get("nonce") or "").strip()
    server_time_utc = str(payload.get("server_time_utc") or "").strip()
    unix_ts_raw = payload.get("unix_ts")
    sig_b64 = str(payload.get("signature") or "").strip()
    if not nonce_val or not server_time_utc or unix_ts_raw is None or not sig_b64:
        raise ValueError("Incomplete signed server timestamp payload.")

    unix_ts = int(unix_ts_raw)
    parsed_dt = datetime.datetime.fromisoformat(server_time_utc.replace("Z", "+00:00"))
    if parsed_dt.tzinfo is None:
        parsed_dt = parsed_dt.replace(tzinfo=datetime.timezone.utc)
    if abs(int(parsed_dt.timestamp()) - unix_ts) > 2:
        raise ValueError("Server timestamp string and unix_ts diverge.")

    canon = json.dumps(
        {"nonce": nonce_val, "server_time_utc": server_time_utc, "unix_ts": unix_ts},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    pub_key.verify(base64.b64decode(sig_b64, validate=True), canon)

    if expected_nonce is not None and not hmac.compare_digest(nonce_val, str(expected_nonce).strip()):
        raise ValueError("Server timestamp nonce mismatch.")

    tol = _sec_cfg.get_clock_skew_tolerance_seconds() if tolerance_seconds is None else int(tolerance_seconds)
    now_dt = now_utc or datetime.datetime.now(datetime.timezone.utc)
    if now_dt.tzinfo is None:
        now_dt = now_dt.replace(tzinfo=datetime.timezone.utc)
    now_unix = int(now_dt.timestamp())
    skew_seconds = now_unix - unix_ts
    if abs(skew_seconds) > tol:
        raise ValueError(f"Station clock skew ({skew_seconds}s) exceeds tolerance (+/-{tol}s).")

    if not allow_nonce_reuse:
        with _get_nonce_lock():
            _consume_server_time_nonce_persistent(
                nonce_val,
                unix_ts,
                now_unix,
                max(tol, 300),
                replay_db_path=replay_db_path,
            )

    return {"unix_ts": unix_ts, "server_time_utc": server_time_utc, "skew_seconds": skew_seconds, "tolerance_seconds": tol}
