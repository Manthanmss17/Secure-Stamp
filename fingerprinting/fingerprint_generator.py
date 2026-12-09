"""
fingerprinting/fingerprint_generator.py
Generates canonical, versioned batch fingerprints and HMAC-SHA256 authentication tags.
"""

import os
import json
import hmac
import uuid
import hashlib
import secrets
import datetime
from typing import Any, Dict, Optional

PAYLOAD_VERSION = 1
WATERMARK_VERSION = 1


def get_fingerprint_hmac_secret() -> bytes:
    """
    Returns the backend-only HMAC key for authenticating document fingerprints.
    Uses FINGERPRINT_HMAC_SECRET if configured, or deterministically derives one
    via HMAC-SHA256 from VERIFICATION_MASTER_SECRET / JOB_SIGNING_KEY.
    """
    explicit = os.environ.get("FINGERPRINT_HMAC_SECRET", "").strip()
    if explicit:
        return explicit.encode("utf-8")

    root_secret = (
        os.environ.get("VERIFICATION_MASTER_SECRET", "").strip()
        or os.environ.get("JOB_SIGNING_KEY", "").strip()
    )
    if not root_secret:
        raise RuntimeError(
            "FATAL: Neither FINGERPRINT_HMAC_SECRET, VERIFICATION_MASTER_SECRET, "
            "nor JOB_SIGNING_KEY is configured on the backend."
        )
    return hmac.new(
        root_secret.encode("utf-8"),
        b"securestamp-document-fingerprint-hmac-v1",
        hashlib.sha256,
    ).digest()


def create_canonical_payload(
    job_id: str,
    batch_id: Optional[str] = None,
    fingerprint_id: Optional[str] = None,
    timestamp: Optional[str] = None,
    nonce: Optional[str] = None,
    version: int = PAYLOAD_VERSION,
) -> Dict[str, Any]:
    """
    Builds a deterministic, versioned fingerprint payload containing only
    identification metadata (zero confidential exam content or PII).
    """
    clean_job_id = str(job_id or "").strip()
    if not clean_job_id:
        raise ValueError("job_id is required to generate a document fingerprint.")

    eff_batch_id = str(uuid.UUID(batch_id)) if batch_id else str(uuid.uuid4())
    eff_fp_id = str(uuid.UUID(fingerprint_id)) if fingerprint_id else str(uuid.uuid4())
    eff_ts = (
        str(timestamp).strip()
        if timestamp
        else datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    )
    eff_nonce = str(nonce).strip() if nonce else secrets.token_hex(16)

    return {
        "version": int(version),
        "batch_id": eff_batch_id,
        "fingerprint_id": eff_fp_id,
        "job_id": clean_job_id,
        "timestamp": eff_ts,
        "nonce": eff_nonce,
    }


def serialize_canonical_payload(payload: Dict[str, Any]) -> bytes:
    """Deterministic UTF-8 canonical JSON serialization."""
    canonical = {
        "version": int(payload["version"]),
        "batch_id": str(payload["batch_id"]),
        "fingerprint_id": str(payload["fingerprint_id"]),
        "job_id": str(payload["job_id"]),
        "timestamp": str(payload["timestamp"]),
        "nonce": str(payload["nonce"]),
    }
    return json.dumps(canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def compute_payload_hmac(payload: Dict[str, Any], secret: Optional[bytes] = None) -> str:
    """Computes full 64-char hex HMAC-SHA256 tag over the canonical payload."""
    key = secret if secret is not None else get_fingerprint_hmac_secret()
    return hmac.new(key, serialize_canonical_payload(payload), hashlib.sha256).hexdigest()


def compute_fingerprint_hash(payload: Dict[str, Any]) -> str:
    """Computes SHA-256 hex digest of the canonical payload for indexing."""
    return hashlib.sha256(serialize_canonical_payload(payload)).hexdigest()


def verify_payload_hmac(
    payload: Dict[str, Any],
    tag_hex: str,
    secret: Optional[bytes] = None,
) -> bool:
    """Constant-time verification of full HMAC-SHA256 tag against canonical payload."""
    if not payload or not tag_hex or not isinstance(tag_hex, str):
        return False
    try:
        expected = compute_payload_hmac(payload, secret=secret)
    except Exception:
        return False
    return hmac.compare_digest(expected, tag_hex.strip().lower())
