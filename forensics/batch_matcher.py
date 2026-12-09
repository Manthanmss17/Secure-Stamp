"""
forensics/batch_matcher.py
Stage E: Retrieves registered print batch and job metadata from database and
checks cross-layer consistency across QR and Geometric extractions.
"""

from typing import Any, Dict, Optional
from fingerprinting.fingerprint_registry import DEFAULT_DB_PATH, get_batch_with_job_details


def match_batch_from_evidence(
    qr_auth: Dict[str, Any],
    geo_auth: Dict[str, Any],
    db_path: str = DEFAULT_DB_PATH,
) -> Dict[str, Any]:
    """
    Cross-checks authenticated Layer 1 (QR) and Layer 2 (Geometric) identities
    and retrieves full original print batch + job context.
    """
    qr_ok = bool(qr_auth.get("authenticated"))
    geo_ok = bool(geo_auth.get("authenticated"))

    qr_fp = qr_auth.get("fingerprint_id") if qr_ok else None
    geo_fp = geo_auth.get("fingerprint_id") if geo_ok else None

    if qr_ok and geo_ok and qr_fp != geo_fp:
        cand_a = get_batch_with_job_details(fingerprint_id=qr_fp, db_path=db_path)
        cand_b = get_batch_with_job_details(fingerprint_id=geo_fp, db_path=db_path)
        return {
            "agreement": False,
            "conflict": True,
            "candidates": [c for c in (cand_a, cand_b) if c is not None],
            "primary_match": None,
        }

    target_fp = qr_fp or geo_fp
    if not target_fp:
        return {
            "agreement": False,
            "conflict": False,
            "candidates": [],
            "primary_match": None,
        }

    matched = get_batch_with_job_details(fingerprint_id=target_fp, db_path=db_path)
    return {
        "agreement": bool(qr_ok and geo_ok and qr_fp == geo_fp),
        "conflict": False,
        "candidates": [matched] if matched else [],
        "primary_match": matched,
    }
