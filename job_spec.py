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

    # Strip 'hmac' if present
    job_payload = {k: v for k, v in job_dict.items() if k != "hmac"}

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
    if "hmac" not in job_dict or not job_dict["hmac"]:
        return False
    if not signing_key:
        return False

    expected_mac = compute_job_hmac(job_dict, signing_key)
    return hmac.compare_digest(job_dict["hmac"], expected_mac)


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
    raw_sections = job_params.get("sections") or []
    cleaned_sections = []
    for s in raw_sections:
        if "difficulty" in s or "count" in s or "marks_per_question" in s or "name" in s:
            sec_dict = {}
            if "name" in s:
                sec_dict["name"] = str(s["name"]).strip()
            if "instructions" in s:
                sec_dict["instructions"] = str(s["instructions"]).strip()
            sec_dict["topic"] = str(s.get("topic") or subject_val or "Data Mining & Analytics").strip()
            diff = str(s.get("difficulty", "medium")).strip().lower()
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
                "medium": max(0, int(s.get("medium", 0))),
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
                "marks_per_question": 2
            },
            {
                "name": "Section B: Core Analytical Applications",
                "instructions": "Answer any two questions",
                "topic": subject_val or "Data Mining & Analytics",
                "difficulty": "medium",
                "count": 3,
                "marks_per_question": 5
            },
            {
                "name": "Section C: Advanced Design & Case Study",
                "instructions": "Answer the compulsory design problem",
                "topic": subject_val or "Data Mining & Analytics",
                "difficulty": "hard",
                "count": 1,
                "marks_per_question": 10
            }
        ]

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
        "sections": cleaned_sections,
        "copies": max(1, int(job_params.get("copies", 5))),
        "created_at": created_at,
        "provisioned_by": str(user_id or "COE-CHIEF").strip(),
    }

    job["hmac"] = compute_job_hmac(job, signing_key)
    return job
