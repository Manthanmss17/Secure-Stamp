"""
Module: job_spec.py
Project: SecureStamp - Zero-Trust Ephemeral Post-Quantum Exam Ecosystem
Role: Pure functions for canonical JSON serialization, HMAC-SHA256 signing,
      and verification of print_job.json.
"""

import os
import json
import hmac
import hashlib
import datetime
from typing import Any, Dict, List, Optional


def compute_job_hmac(job_dict: Dict[str, Any], signing_key: str) -> str:
    """
    Computes HMAC-SHA256 over the canonical JSON representation of the job
    excluding the 'hmac' key itself.

    Canonical format rule:
      json.dumps(job_without_hmac_field, sort_keys=True, separators=(",",":")).encode("utf-8")
    """
    if not signing_key or not isinstance(signing_key, str) or not signing_key.strip():
        raise ValueError("FATAL: Signing key cannot be empty.")

    # Strip mutable status/signature/computed & redundant alias fields so DB status transitions & computed flags don't alter HMAC
    job_payload = {
        k: v for k, v in job_dict.items()
        if k not in (
            "hmac", "signature", "status", "completed_at", "signature_valid",
            "pattern_blueprint", "pattern_id", "pattern_hash",
            "selected_qids_lock", "locked_batch_id", "copies_confirmed", "paper_size",
        )
    }

    canonical_bytes = json.dumps(job_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    mac = hmac.new(signing_key.encode("utf-8"), canonical_bytes, hashlib.sha256).hexdigest()
    return mac


def verify_job_hmac(job_dict: Dict[str, Any], signing_key: str) -> bool:
    """
    Verifies that the 'hmac' field in job_dict matches the HMAC-SHA256 computed
    over all other fields. Uses constant-time comparison (hmac.compare_digest).
    """
    if not job_dict or not isinstance(job_dict, dict):
        return False
    sig = job_dict.get("hmac") or job_dict.get("signature")
    if not sig or not isinstance(sig, str):
        return False
    if not signing_key:
        return False

    expected_mac = compute_job_hmac(job_dict, signing_key)
    return hmac.compare_digest(sig, expected_mac)


DIFFICULTY_QUOTA_KEYS = ("easy", "medium", "hard")


def normalize_difficulty_quota(
    raw_quota: Optional[Dict[str, Any]],
    sections: Optional[List[Dict[str, Any]]] = None
) -> Dict[str, int]:
    """
    Produces a canonical {"easy": int, "medium": int, "hard": int} quota dict.
    Normalizes keys with .strip().lower() (accepting 'moderate' as alias for 'medium'),
    otherwise aggregates section counts.
    """
    if raw_quota is not None:
        if not isinstance(raw_quota, dict):
            raise ValueError("difficulty_quota must be a dictionary.")

        lowered = {str(k).strip().lower(): v for k, v in raw_quota.items()}

        def _extract(aliases: List[str]) -> int:
            for k in aliases:
                if k in lowered and lowered[k] is not None:
                    val = lowered[k]
                    if isinstance(val, bool) or not isinstance(val, int):
                        try:
                            val = int(val)
                        except (TypeError, ValueError) as exc:
                            raise ValueError(f"Invalid non-integer quota value for '{k}'.") from exc
                    if val < 0:
                        raise ValueError(f"Quota for '{k}' cannot be negative.")
                    return val
            return 0

        return {
            "easy": _extract(["easy", "ez", "low"]),
            "medium": _extract(["medium", "moderate", "med", "mod", "intermediate"]),
            "hard": _extract(["hard", "difficult", "high"]),
        }

    easy_sum = 0
    mod_sum = 0
    hard_sum = 0
    for sec in (sections or []):
        easy_sum += max(0, int(sec.get("easy", 0)))
        mod_sum += max(0, int(sec.get("medium", sec.get("moderate", 0))))
        hard_sum += max(0, int(sec.get("hard", 0)))

    return {
        "easy": easy_sum,
        "medium": mod_sum,
        "hard": hard_sum,
    }


def create_signed_job(
    job_params: Dict[str, Any],
    signing_key: str,
    user_id: str = "COE-CHIEF"
) -> Dict[str, Any]:
    """
    Constructs a complete print_job dictionary adhering to the shared contract:
    {
      "job_id": "JOB-<UTC timestamp compact>",
      "layout": "...",
      "exam_title": "...",
      "institute": "...",
      "duration": "...",
      "instructions": "...",
      "semester_name": "...",
      "branch_name": "...",
      "sections": [
        {"topic": "...", "easy": 2, "medium": 3, "hard": 1}
      ],
      "total_questions": 6,
      "difficulty_quota": {"Easy": 2, "Moderate": 3, "Hard": 1},
      "copies": 1,
      "created_at": "<ISO 8601 UTC>",
      "provisioned_by": "<admin identity>",
      "hmac": "<hex HMAC-SHA256>"
    }
    """
    if not signing_key or not signing_key.strip():
        raise ValueError(
            "FATAL: JOB_SIGNING_KEY environment variable is not set or empty. "
            "Refusing to write an unsigned print job."
        )

    now_utc = datetime.datetime.now(datetime.timezone.utc)
    compact_ts = now_utc.strftime("%Y%m%d%H%M%S")
    job_id = job_params.get("job_id") or f"JOB-{compact_ts}"
    created_at = job_params.get("created_at") or now_utc.isoformat()

    subject_val = str(job_params.get("subject", "Data Mining & Analytics")).strip()

    # Normalize sections list
    try:
        import pattern_schema as _ps
    except Exception:
        _ps = None

    raw_sections = job_params.get("sections") or []
    cleaned_sections = []
    for s in raw_sections:
        if "sub_questions" in s or "question_no" in s or "allocated_marks" in s or "block_type" in s:
            subs = s.get("sub_questions") or s.get("subparts") or []
            block_type = str(s.get("block_type") or "SUB_QUESTIONS").strip().upper()
            if block_type not in ("SUB_QUESTIONS", "SINGLE_QUESTION", "SHORT_NOTE_GROUP"):
                block_type = "SUB_QUESTIONS"
            short_note_count = max(1, int(s.get("short_note_count") or (len(subs) if subs else 2)))
            if _ps is not None:
                cnt = _ps.section_question_count(s)
            elif block_type == "SINGLE_QUESTION":
                cnt = 1
            elif block_type == "SHORT_NOTE_GROUP":
                cnt = max(len(subs), short_note_count)
            else:
                cnt = len(subs) if subs else max(1, int(s.get("count", 1)))
            sec_dict = {
                "id": str(s.get("id") or f"sec_{len(cleaned_sections) + 1}").strip(),
                "question_no": str(s.get("question_no") or s.get("name") or f"Q.{len(cleaned_sections) + 1}").strip(),
                "name": str(s.get("name") or s.get("question_no") or f"Q.{len(cleaned_sections) + 1}").strip(),
                "title": str(s.get("title") or "Answer the following:").strip(),
                "block_type": block_type,
                "attempt_rule": str(s.get("attempt_rule") or "").strip(),
                "short_note_count": short_note_count,
                "allocated_marks": int(s.get("allocated_marks") or sum(int(sp.get("marks", 5)) for sp in subs) or (cnt * 5)),
                "attempt_count": int(s.get("attempt_count") or cnt),
                "attempt_label": str(s.get("attempt_label") or "").strip(),
                "sub_questions": subs,
                "topic": str(s.get("topic") or subject_val or "General").strip(),
                "count": cnt,
                "easy": max(0, int(s.get("easy", 0))),
                "medium": max(0, int(s.get("medium", 0))),
                "hard": max(0, int(s.get("hard", 0))),
            }
            cleaned_sections.append(sec_dict)
        elif "difficulty" in s or "count" in s or "marks_per_question" in s or "name" in s:
            sec_dict = {}
            if "name" in s:
                sec_dict["name"] = str(s["name"]).strip()
            if "instructions" in s:
                sec_dict["instructions"] = str(s["instructions"]).strip()
            sec_dict["topic"] = str(s.get("topic") or subject_val or "Data Mining & Analytics").strip()
            diff = str(s.get("difficulty", "medium")).strip().lower()
            if diff == "moderate":
                diff = "medium"
            sec_dict["difficulty"] = diff
            cnt = max(0, int(s.get("count", 1)))
            sec_dict["count"] = cnt
            if "marks_per_question" in s:
                sec_dict["marks_per_question"] = max(0, int(s.get("marks_per_question", 5)))
            # Enforce edge node selection quotas (easy, medium, hard)
            sec_dict["easy"] = max(0, int(s.get("easy", cnt if diff == "easy" else 0)))
            sec_dict["medium"] = max(0, int(s.get("medium", cnt if diff == "medium" else 0)))
            sec_dict["hard"] = max(0, int(s.get("hard", cnt if diff == "hard" else 0)))
            cleaned_sections.append(sec_dict)
        else:
            # Legacy format support
            sec_dict = {
                "topic": str(s.get("topic", subject_val or "General")).strip(),
                "easy": max(0, int(s.get("easy", 0))),
                "medium": max(0, int(s.get("medium", s.get("moderate", 0)))),
                "hard": max(0, int(s.get("hard", 0))),
            }
            sec_dict["count"] = sec_dict["easy"] + sec_dict["medium"] + sec_dict["hard"]
            sec_dict["difficulty"] = "easy" if sec_dict["easy"] > 0 else "hard" if sec_dict["hard"] > 0 else "medium"
            cleaned_sections.append(sec_dict)

    if not cleaned_sections:
        cleaned_sections = [
            {
                "name": "Section A: Conceptual & Objective",
                "instructions": "Answer all questions",
                "topic": subject_val or "Data Mining & Analytics",
                "difficulty": "easy",
                "count": 2,
                "easy": 2,
                "medium": 0,
                "hard": 0,
                "marks_per_question": 2
            },
            {
                "name": "Section B: Core Analytical Applications",
                "instructions": "Answer any two questions",
                "topic": subject_val or "Data Mining & Analytics",
                "difficulty": "medium",
                "count": 3,
                "easy": 0,
                "medium": 3,
                "hard": 0,
                "marks_per_question": 5
            },
            {
                "name": "Section C: Advanced Design & Case Study",
                "instructions": "Answer the compulsory design problem",
                "topic": subject_val or "Data Mining & Analytics",
                "difficulty": "hard",
                "count": 1,
                "easy": 0,
                "medium": 0,
                "hard": 1,
                "marks_per_question": 10
            }
        ]

    difficulty_quota = normalize_difficulty_quota(
        job_params.get("difficulty_quota"),
        cleaned_sections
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

    job = {
        "job_id": job_id,
        "layout": str(job_params.get("layout", "autonomous")).strip(),
        "exam_title": str(job_params.get("exam_title", "INTERNAL ASSESSMENT - I (IA-I) EXAMINATION SH-2026")).strip(),
        "institute": str(job_params.get("institute", "Vasantdada Patil Pratishthan's College of Engineering and Visual Arts")).strip(),
        "duration": str(job_params.get("duration", "1 Hour")).strip(),
        "instructions": str(job_params.get("instructions", "1. Question No. 1 is compulsory.\n2. Answer any three out of remaining four questions.\n3. Each question carries 05 marks.\n4. Assume suitable data wherever required but justify the same.")).strip(),
        "semester_name": str(job_params.get("semester_name", "Class / Sem: Final Year / VIII")).strip(),
        "branch_name": str(job_params.get("branch_name", "Information Technology")).strip(),
        "subject": subject_val or "Data Mining & Analytics",
        "topics": [str(t).strip() for t in (job_params.get("topics") or cleaned_sections) if str(t).strip()],
        "sections": cleaned_sections,
        "total_questions": total_questions,
        "difficulty_quota": difficulty_quota,
        "copies": max(1, int(job_params.get("copies", 5))),
        "operator_note": str(job_params.get("operator_note") or "").strip(),
        "assigned_operator": str(job_params.get("assigned_operator") or "").strip(),
        "created_at": created_at,
        "provisioned_by": str(user_id or "COE-CHIEF").strip(),
    }

    raw_bp = job_params.get("pattern_blueprint") if job_params.get("pattern_blueprint") is not None else job_params.get("blueprint")
    if raw_bp is not None:
        import pattern_schema as _ps
        bp_norm = _ps.normalize_blueprint_payload(raw_bp, subject=subject_val or None)
        job["blueprint"] = bp_norm
        job["pattern_blueprint"] = bp_norm
        job["pattern_id"] = bp_norm.get("pattern_id")
        job["pattern_hash"] = _ps.canonical_pattern_hash(bp_norm)
    elif job_params.get("pattern_id"):
        job["pattern_id"] = str(job_params["pattern_id"]).strip()
    if job_params.get("layout_options") is not None:
        job["layout_options"] = job_params["layout_options"]
    if job_params.get("header_photo_base64") is not None:
        job["header_photo_base64"] = job_params["header_photo_base64"]

    job["hmac"] = compute_job_hmac(job, signing_key)
    return job


def create_signed_queue_job(
    job_params: Dict[str, Any],
    signing_key: str,
    user_id: str = "COE-CHIEF",
) -> Dict[str, Any]:
    """
    Create a canonically signed print_jobs queue record binding exam_title, topics,
    total_questions, difficulty_quota, copies, operator_note, and assigned_operator.
    """
    if not signing_key:
        raise ValueError("JOB_SIGNING_KEY is required to sign a print queue job.")

    now_utc = datetime.datetime.now(datetime.timezone.utc)
    job_id = str(job_params.get("job_id") or f"JOB-{now_utc.strftime('%Y%m%d%H%M%S')}").strip()
    created_at = str(job_params.get("created_at") or now_utc.isoformat()).strip()

    raw_topics = job_params.get("topics") or []
    topics = [str(t).strip() for t in raw_topics if str(t).strip()]
    if not topics:
        topics = ["General"]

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

    record: Dict[str, Any] = {
        "job_id": job_id,
        "exam_title": str(job_params.get("exam_title") or "EXAMINATION PAPER").strip(),
        "topics": topics,
        "total_questions": int(total_questions),
        "difficulty_quota": difficulty_quota,
        "copies": copies,
        "operator_note": str(job_params.get("operator_note") or "").strip(),
        "assigned_operator": str(job_params.get("assigned_operator") or "").strip(),
        "status": str(job_params.get("status") or "pending").strip(),
        "created_at": created_at,
        "completed_at": job_params.get("completed_at"),
    }
    raw_bp = job_params.get("pattern_blueprint") if job_params.get("pattern_blueprint") is not None else job_params.get("blueprint")
    if raw_bp is not None:
        import pattern_schema as _ps
        bp_norm = _ps.normalize_blueprint_payload(
            raw_bp,
            subject=topics[0] if topics else None,
        )
        record["blueprint"] = bp_norm
        record["pattern_blueprint"] = bp_norm
        record["pattern_id"] = bp_norm.get("pattern_id")
        record["pattern_hash"] = _ps.canonical_pattern_hash(bp_norm)
    elif job_params.get("pattern_id"):
        record["pattern_id"] = str(job_params["pattern_id"]).strip()
    record["signature"] = compute_job_hmac(record, signing_key)
    return record
