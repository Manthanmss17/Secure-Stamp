"""
forensics/fingerprint_verifier.py
Stage D: Authenticates recovered QR and Geometric fingerprint payloads using
HMAC-SHA256 and checks the fingerprint registry (including revocation status).
"""

from typing import Any, Dict, Optional
from fingerprinting.fingerprint_generator import (
    compute_fingerprint_hash,
    compute_payload_hmac,
    verify_payload_hmac,
)
from fingerprinting.fingerprint_registry import (
    DEFAULT_DB_PATH,
    get_fingerprint_by_id,
    get_fingerprint_by_prefix,
)


def verify_qr_evidence(
    qr_result: Dict[str, Any],
    secret: Optional[bytes] = None,
    db_path: str = DEFAULT_DB_PATH,
) -> Dict[str, Any]:
    """Authenticates decoded QR payload via full HMAC-SHA256 and DB registry check."""
    if qr_result.get("status") != "SUCCESS" or not qr_result.get("decoded"):
        return {
            "authenticated": False,
            "tampered": qr_result.get("status") == "PARTIAL",
            "revoked": False,
            "fingerprint_id": None,
            "batch_id": None,
            "job_id": None,
            "payload_hash": "",
            "registry_record": None,
            "reason": qr_result.get("error") or "No QR payload decoded",
        }

    dec = qr_result["decoded"]
    payload = dec["payload"]
    tag = dec["hmac"]
    payload_hash = compute_fingerprint_hash(payload)

    hmac_ok = verify_payload_hmac(payload, tag, secret=secret)
    if not hmac_ok:
        return {
            "authenticated": False,
            "tampered": True,
            "revoked": False,
            "fingerprint_id": payload.get("fingerprint_id"),
            "batch_id": payload.get("batch_id"),
            "job_id": payload.get("job_id"),
            "payload_hash": payload_hash,
            "registry_record": None,
            "reason": "QR HMAC-SHA256 authentication failed.",
        }

    reg = get_fingerprint_by_id(payload["fingerprint_id"], db_path=db_path)
    if reg is None:
        return {
            "authenticated": False,
            "tampered": True,
            "revoked": False,
            "fingerprint_id": payload["fingerprint_id"],
            "batch_id": payload["batch_id"],
            "job_id": payload["job_id"],
            "payload_hash": payload_hash,
            "registry_record": None,
            "reason": "Authenticated payload not found in registered fingerprint database.",
        }

    if reg.get("batch_id") != payload["batch_id"] or reg.get("job_id") != payload["job_id"]:
        return {
            "authenticated": False,
            "tampered": True,
            "revoked": False,
            "fingerprint_id": payload["fingerprint_id"],
            "batch_id": payload["batch_id"],
            "job_id": payload["job_id"],
            "payload_hash": payload_hash,
            "registry_record": reg,
            "reason": "QR identifiers mismatch registered fingerprint record.",
        }

    if str(reg.get("status") or "").lower() != "active":
        return {
            "authenticated": False,
            "tampered": False,
            "revoked": True,
            "fingerprint_id": payload["fingerprint_id"],
            "batch_id": payload["batch_id"],
            "job_id": payload["job_id"],
            "payload_hash": payload_hash,
            "registry_record": reg,
            "reason": f"Registered fingerprint status is '{reg.get('status')}' (revoked/invalid).",
        }

    return {
        "authenticated": True,
        "tampered": False,
        "revoked": False,
        "fingerprint_id": payload["fingerprint_id"],
        "batch_id": payload["batch_id"],
        "job_id": payload["job_id"],
        "payload_hash": payload_hash,
        "registry_record": reg,
        "reason": "QR HMAC-SHA256 and registry status verified.",
    }


def verify_geometric_evidence(
    geo_result: Dict[str, Any],
    secret: Optional[bytes] = None,
    db_path: str = DEFAULT_DB_PATH,
) -> Dict[str, Any]:
    """
    Authenticates Reed-Solomon-decoded geometric packet by looking up the
    registered canonical payload and verifying the 64-bit HMAC-SHA256 prefix.
    """
    if geo_result.get("status") != "SUCCESS" or not geo_result.get("decoded"):
        return {
            "authenticated": False,
            "tampered": False,
            "revoked": False,
            "fingerprint_id": None,
            "batch_id": None,
            "job_id": None,
            "payload_hash": "",
            "registry_record": None,
            "reason": "Geometric watermark not recovered.",
        }

    dec = geo_result["decoded"]
    fp_id = dec.get("fingerprint_id")
    fp_prefix = dec.get("fingerprint_id_prefix")
    hmac_prefix = dec["hmac_prefix"]
    ecc_tel = geo_result.get("ecc_telemetry") or {}
    erasures_used = int(ecc_tel.get("erasures_used") or 0)
    if fp_id:
        reg = get_fingerprint_by_id(fp_id, db_path=db_path)
    elif fp_prefix:
        reg = get_fingerprint_by_prefix(fp_prefix, db_path=db_path)
        if reg:
            fp_id = reg["fingerprint_id"]
    else:
        reg = None

    if reg is None:
        # When high-erasure RS decoding (cropped image) produces a spurious candidate
        # with zero remaining parity slack, treat it as unverified extraction rather than tampering.
        is_likely_false_erasure = erasures_used >= 8
        return {
            "authenticated": False,
            "tampered": not is_likely_false_erasure,
            "revoked": False,
            "fingerprint_id": None if is_likely_false_erasure else fp_id,
            "batch_id": None,
            "job_id": None,
            "payload_hash": "",
            "registry_record": None,
            "reason": (
                "Geometric RS erasure decode candidate did not match registry (treated as failed extraction due to crop erasures)."
                if is_likely_false_erasure
                else "Geometric fingerprint_id not found in registry."
            ),
        }

    expected_hmac = compute_payload_hmac(reg["canonical_payload"], secret=secret)
    if not hmac_prefix or expected_hmac[:len(hmac_prefix)] != hmac_prefix:
        return {
            "authenticated": False,
            "tampered": True,
            "revoked": False,
            "fingerprint_id": fp_id,
            "batch_id": reg.get("batch_id"),
            "job_id": reg.get("job_id"),
            "payload_hash": reg.get("fingerprint_hash", ""),
            "registry_record": reg,
            "reason": "Geometric 64-bit HMAC prefix failed verification against registered payload.",
        }

    if str(reg.get("status") or "").lower() != "active":
        return {
            "authenticated": False,
            "tampered": False,
            "revoked": True,
            "fingerprint_id": fp_id,
            "batch_id": reg.get("batch_id"),
            "job_id": reg.get("job_id"),
            "payload_hash": reg.get("fingerprint_hash", ""),
            "registry_record": reg,
            "reason": f"Registered fingerprint status is '{reg.get('status')}' (revoked/invalid).",
        }

    return {
        "authenticated": True,
        "tampered": False,
        "revoked": False,
        "fingerprint_id": fp_id,
        "batch_id": reg.get("batch_id"),
        "job_id": reg.get("job_id"),
        "payload_hash": reg.get("fingerprint_hash", ""),
        "registry_record": reg,
        "reason": "Geometric RS-decoded payload and 64-bit HMAC prefix verified against registry.",
    }
