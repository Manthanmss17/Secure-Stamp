"""
edge_node/job_verify.py
Authenticates and verifies print_job.json from pendrive root using HMAC-SHA256:
- Enforces JOB_SIGNING_KEY presence on edge node
- Recomputes canonical HMAC-SHA256 over job fields
- Rejects before any vault access if tampered, corrupted, or unsigned
"""

import os
import sys
import json
import logging
from typing import Any, Dict

# Permitted import: job_spec.py from root
# Add project root to sys.path if not present so job_spec can be loaded cleanly
_root_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _root_dir not in sys.path:
    sys.path.insert(0, _root_dir)

import job_spec

logger = logging.getLogger("edge_node.job_verify")


class JobVerificationError(Exception):
    """Raised when print_job.json is missing, malformed, or fails HMAC verification."""
    pass


DIFFICULTY_QUOTA_KEYS = ("easy", "medium", "hard")


def validate_difficulty_quota(job_dict: Dict[str, Any]) -> None:
    """
    Validates difficulty_quota when present in print_job.json.
    Expects canonical lowercase keys {"easy", "medium", "hard"}.
    Legacy jobs that omit difficulty_quota remain valid for backwards compatibility.
    """
    if "difficulty_quota" not in job_dict or job_dict["difficulty_quota"] is None:
        return

    quota = job_dict["difficulty_quota"]
    if not isinstance(quota, dict):
        raise JobVerificationError(
            "Invalid difficulty_quota in print_job.json: expected object with easy, medium, hard."
        )

    normalized_quota: Dict[str, Any] = {}
    for raw_k, raw_v in quota.items():
        k_norm = str(raw_k).strip().lower()
        if k_norm == "moderate":
            k_norm = "medium"
        normalized_quota[k_norm] = raw_v

    missing = [k for k in DIFFICULTY_QUOTA_KEYS if k not in normalized_quota]
    if missing:
        raise JobVerificationError(
            f"Invalid difficulty_quota in print_job.json: missing required key(s) {missing}."
        )

    quota_sum = 0
    for key in DIFFICULTY_QUOTA_KEYS:
        val = normalized_quota[key]
        if isinstance(val, bool) or not isinstance(val, int) or val < 0:
            raise JobVerificationError(
                f"Invalid difficulty_quota['{key}']={val!r}: must be a non-negative integer."
            )
        quota_sum += val

    if "total_questions" in job_dict and job_dict["total_questions"] is not None:
        total_q = job_dict["total_questions"]
        if isinstance(total_q, bool) or not isinstance(total_q, int) or total_q < 0:
            raise JobVerificationError(
                f"Invalid total_questions={total_q!r}: must be a non-negative integer."
            )
        expected_total = total_q
    else:
        sections = job_dict.get("sections") or []
        try:
            import pattern_schema as _ps_cnt
        except Exception:
            _ps_cnt = None
        expected_total = 0
        for s in sections:
            if _ps_cnt is not None and (
                "block_type" in s or "sub_questions" in s or "question_no" in s or "allocated_marks" in s
            ):
                expected_total += max(0, int(_ps_cnt.section_question_count(s)))
            else:
                btype = str(s.get("block_type") or "SUB_QUESTIONS").upper()
                subs = s.get("sub_questions") or []
                if btype == "SINGLE_QUESTION":
                    expected_total += 1
                elif btype == "SHORT_NOTE_GROUP":
                    expected_total += max(len(subs), int(s.get("short_note_count") or 2))
                elif subs:
                    expected_total += max(0, int(len(subs)))
                else:
                    expected_total += max(0, int(
                        s.get("count", int(s.get("easy", 0)) + int(s.get("medium", s.get("moderate", 0))) + int(s.get("hard", 0)))
                    ))

    if quota_sum != expected_total:
        raise JobVerificationError(
            f"Invalid difficulty_quota sum ({quota_sum}) != total_questions ({expected_total})."
        )


def load_and_verify_job(drive_mount: str) -> Dict[str, Any]:
    """
    Loads print_job.json from the drive root and validates its HMAC-SHA256 signature.

    Hard security rule:
    - JOB_SIGNING_KEY must be configured on this edge machine.
    - If signature does not match canonical payload, hard REJECT immediately.

    Args:
        drive_mount: Root path of the pendrive (e.g. 'E:\\' or 'F:\\')

    Returns:
        Verified print job dictionary.

    Raises:
        JobVerificationError: If file is missing or signature verification fails.
    """
    signing_key = os.environ.get("JOB_SIGNING_KEY", "").strip()
    if not signing_key:
        raise JobVerificationError(
            "FATAL: JOB_SIGNING_KEY environment variable is not configured on this edge node. "
            "Refusing to execute unverified print job."
        )

    job_path = os.path.join(drive_mount, "print_job.json")
    if not os.path.exists(job_path):
        raise JobVerificationError(f"Missing print job blueprint on drive: '{job_path}'")

    try:
        with open(job_path, "r", encoding="utf-8") as f:
            job_dict = json.load(f)
    except Exception as e:
        raise JobVerificationError(f"Malformed print_job.json on drive '{drive_mount}': {e}")

    # Check required fields (accept either 'hmac' for USB print_job.json or 'signature' for DB print_jobs)
    if not isinstance(job_dict, dict) or not (job_dict.get("hmac") or job_dict.get("signature")):
        raise JobVerificationError(
            "Invalid print job: missing cryptographic HMAC signature field."
        )

    # Verify HMAC signature
    is_valid = job_spec.verify_job_hmac(job_dict, signing_key)
    if not is_valid:
        raise JobVerificationError(
            f"JOB_TAMPERED: HMAC-SHA256 signature mismatch on drive '{drive_mount}'! "
            f"The print job blueprint has been modified or corrupted. Execution ABORTED."
        )

    # Validate difficulty_quota structural integrity when present
    validate_difficulty_quota(job_dict)

    # Validate signed queue/print metadata fields if present
    if "copies" in job_dict and job_dict["copies"] is not None:
        try:
            copies_val = int(job_dict["copies"])
        except (TypeError, ValueError):
            raise JobVerificationError(f"Invalid copies count: {job_dict['copies']!r}")
        if copies_val < 1:
            raise JobVerificationError(f"Invalid copies count ({copies_val}): must be >= 1.")

    if "topics" in job_dict and job_dict["topics"] is not None:
        if not isinstance(job_dict["topics"], list) or not job_dict["topics"]:
            raise JobVerificationError("Invalid topics: must be a non-empty list of topic names.")

    if "exam_title" in job_dict and not str(job_dict.get("exam_title") or "").strip():
        raise JobVerificationError("Invalid exam_title: must not be empty.")

    bp_obj = job_dict.get("pattern_blueprint") if job_dict.get("pattern_blueprint") is not None else job_dict.get("blueprint")
    if bp_obj is not None:
        try:
            import pattern_schema as _ps
            _ps.PaperPatternBlueprint.model_validate(bp_obj)
            job_dict["blueprint"] = bp_obj
            job_dict["pattern_blueprint"] = bp_obj
            if not job_dict.get("pattern_id") and isinstance(bp_obj, dict) and bp_obj.get("pattern_id"):
                job_dict["pattern_id"] = bp_obj["pattern_id"]
            if not job_dict.get("pattern_hash") and isinstance(bp_obj, dict):
                job_dict["pattern_hash"] = _ps.canonical_pattern_hash(bp_obj)
        except Exception as bp_exc:
            raise JobVerificationError(f"Invalid blueprint schema in print_job.json: {bp_exc}") from bp_exc

    if job_dict.get("header_photo_base64"):
        try:
            import pattern_schema as _ps
            _buf = _ps.extract_base64_image_bytes(job_dict["header_photo_base64"])
            if _buf is not None:
                _buf[:] = b"\x00" * len(_buf)
        except Exception as img_exc:
            raise JobVerificationError(f"Invalid header_photo_base64 in print_job.json: {img_exc}") from img_exc

    logger.info("Successfully verified print job %s (HMAC valid)", job_dict.get("job_id"))
    return job_dict
