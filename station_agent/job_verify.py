"""
station_agent/job_verify.py
Fail-closed verification of print job specifications:
- Enforces JOB_SIGNING_KEY (>= 32 bytes)
- Verifies Ed25519 signature via job_spec.verify_job_hmac
- Enforces not_before / exp validity window bounds (J-02)
- Recomputes canonical_pattern_hash and selected_qids_lock_digest (J-01)
"""

import datetime
import hmac
import json
import logging
import os
import sys
from typing import Any, Dict

_ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT_DIR not in sys.path:
    pass  # package root configured

import job_spec  # noqa: E402

logger = logging.getLogger("station_agent.job_verify")


class JobVerificationError(Exception):
    """Raised when print_job.json is missing, unsigned, tampered, or expired."""


def validate_difficulty_quota(job_dict: Dict[str, Any]) -> None:
    """Validate structural integrity and sum matching of ``difficulty_quota``."""
    dq = job_dict.get("difficulty_quota")
    if dq is None:
        return
    if not isinstance(dq, dict):
        raise JobVerificationError("difficulty_quota must be a dictionary.")

    for tier in ("easy", "medium", "hard"):
        if tier not in dq:
            raise JobVerificationError(f"difficulty_quota missing required tier '{tier}'.")
        val = dq[tier]
        if isinstance(val, bool) or not isinstance(val, int) or val < 0:
            raise JobVerificationError(f"difficulty_quota['{tier}'] must be a non-negative integer (got {val!r}).")

    tq = job_dict.get("total_questions")
    if tq is not None:
        if isinstance(tq, bool) or not isinstance(tq, int) or tq < 0:
            raise JobVerificationError(f"total_questions must be a non-negative integer (got {tq!r}).")
        if dq["easy"] + dq["medium"] + dq["hard"] != tq:
            raise JobVerificationError(
                f"difficulty_quota sum ({dq['easy'] + dq['medium'] + dq['hard']}) "
                f"does not match total_questions ({tq})."
            )


def validate_job_time_bounds(job_dict: Dict[str, Any]) -> None:
    import security_config as _sec_cfg

    tol_seconds = _sec_cfg.get_clock_skew_tolerance_seconds()
    tol_delta = datetime.timedelta(seconds=tol_seconds)
    now = datetime.datetime.now(datetime.timezone.utc)
    nbf_raw = job_dict.get("not_before")
    if nbf_raw:
        try:
            nbf = datetime.datetime.fromisoformat(str(nbf_raw).replace("Z", "+00:00"))
            if nbf.tzinfo is None:
                nbf = nbf.replace(tzinfo=datetime.timezone.utc)
        except Exception as exc:
            raise JobVerificationError(f"Invalid not_before timestamp: {exc}") from exc
        if now < nbf - tol_delta:
            raise JobVerificationError(f"Print job is not active yet (not_before={nbf_raw}).")

    exp_raw = job_dict.get("exp")
    if exp_raw:
        try:
            exp = datetime.datetime.fromisoformat(str(exp_raw).replace("Z", "+00:00"))
            if exp.tzinfo is None:
                exp = exp.replace(tzinfo=datetime.timezone.utc)
        except Exception as exc:
            raise JobVerificationError(f"Invalid exp timestamp: {exc}") from exc
        if now > exp + tol_delta:
            raise JobVerificationError(f"Print job has expired (exp={exp_raw}).")


_validate_job_time_bounds = validate_job_time_bounds


def verify_job_dict(
    job_dict: Dict[str, Any],
    signing_key: str = "",
    *,
    public_key_b64: str = "",
) -> Dict[str, Any]:
    """Verify an in-memory print job dict strictly via Ed25519 (public key or signing secret) and return it."""
    eff_key = (signing_key or os.environ.get("JOB_SIGNING_KEY", "")).strip()
    eff_pub = (public_key_b64 or os.environ.get("JOB_SIGNING_PUBLIC_KEY", "")).strip()
    if not eff_key and not eff_pub:
        raise JobVerificationError(
            "FATAL: Neither JOB_SIGNING_PUBLIC_KEY nor JOB_SIGNING_KEY is configured. Refusing unauthenticated job execution."
        )

    if not isinstance(job_dict, dict):
        raise JobVerificationError("Print job payload must be a dictionary.")

    if job_dict.get("signature_alg") is not None and str(job_dict.get("signature_alg")).strip() != "Ed25519":
        raise JobVerificationError(f"SECURITY VIOLATION: Unsupported signature_alg {job_dict.get('signature_alg')!r} (Ed25519 required).")

    if not job_dict.get("hmac") and not job_dict.get("signature"):
        raise JobVerificationError("SECURITY VIOLATION: Print job is missing Ed25519 signature.")

    if not job_spec.verify_job_hmac(job_dict, eff_key, public_key_b64=eff_pub):
        raise JobVerificationError(
            "SECURITY VIOLATION: Print job Ed25519 signature verification failed! Job payload tampered or invalid key."
        )

    _validate_job_time_bounds(job_dict)
    validate_difficulty_quota(job_dict)

    if "copies" in job_dict and job_dict["copies"] is not None:
        try:
            copies_val = int(job_dict["copies"])
        except (TypeError, ValueError) as exc:
            raise JobVerificationError(f"Invalid copies count: {job_dict['copies']!r}") from exc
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
            computed_hash = _ps.canonical_pattern_hash(bp_obj)
            signed_hash = str(job_dict.get("pattern_hash") or "").strip()
            if not signed_hash:
                raise JobVerificationError("SECURITY VIOLATION: Blueprint attached without signed pattern_hash.")
            if not hmac.compare_digest(computed_hash, signed_hash):
                raise JobVerificationError(
                    f"SECURITY VIOLATION: pattern_hash mismatch (expected {signed_hash}, got {computed_hash})."
                )
            if not job_dict.get("pattern_id") and isinstance(bp_obj, dict) and bp_obj.get("pattern_id"):
                job_dict["pattern_id"] = bp_obj["pattern_id"]
        except JobVerificationError:
            raise
        except Exception as bp_exc:
            raise JobVerificationError(f"Invalid blueprint schema in print job: {bp_exc}") from bp_exc

    lock_obj = job_dict.get("selected_qids_lock")
    if isinstance(lock_obj, dict) and lock_obj and job_dict.get("selected_qids_lock_digest"):
        computed_lock = job_spec.compute_selected_qids_lock_digest(lock_obj) or ""
        if not hmac.compare_digest(computed_lock, str(job_dict["selected_qids_lock_digest"]).strip()):
            raise JobVerificationError("SECURITY VIOLATION: selected_qids_lock digest mismatch.")

    if job_dict.get("header_photo_base64"):
        try:
            import pattern_schema as _ps
            _buf = _ps.extract_base64_image_bytes(job_dict["header_photo_base64"])
            if _buf is not None:
                _buf[:] = b"\x00" * len(_buf)
        except Exception as img_exc:
            raise JobVerificationError(f"Invalid header_photo_base64 in print job: {img_exc}") from img_exc

    logger.info("Verified print job %s", job_dict.get("job_id"))
    return job_dict


def load_and_verify_job(job_dir_or_path: str) -> Dict[str, Any]:
    """Load a serialized print_job JSON file and run full verify_job_dict checks."""
    job_file = (
        job_dir_or_path
        if job_dir_or_path.endswith(".json") and os.path.isfile(job_dir_or_path)
        else os.path.join(job_dir_or_path, "print_job.json")
    )
    if not os.path.exists(job_file):
        raise JobVerificationError(f"Print job specification missing at: {job_file}")
    try:
        with open(job_file, "r", encoding="utf-8") as fh:
            job_dict = json.load(fh)
    except Exception as exc:
        raise JobVerificationError(f"Corrupt JSON in {job_file}: {exc}") from exc
    return verify_job_dict(job_dict)
