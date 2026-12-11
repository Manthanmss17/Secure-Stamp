"""
forensics/fingerprint_verifier.py
Stage D: Authenticates recovered QR and Geometric fingerprint payloads using
HMAC-SHA256 and checks the fingerprint registry (including revocation status).
"""

import hmac
from typing import Any, Dict, List, Optional
from fingerprinting.fingerprint_generator import (
    compute_fingerprint_hash,
    compute_payload_hmac,
    compute_question_payload_hmac,
    verify_payload_hmac,
)
from fingerprinting.fingerprint_registry import (
    DEFAULT_DB_PATH,
    get_fingerprint_by_id,
    get_fingerprint_by_prefix,
    get_question_fingerprint_by_id,
    get_question_fingerprint_by_prefix,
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
    clean_prefix = str(hmac_prefix or "").strip().lower()
    if not clean_prefix or not hmac.compare_digest(expected_hmac[: len(clean_prefix)].lower(), clean_prefix):
        return {
            "authenticated": False,
            "tampered": True,
            "revoked": False,
            "fingerprint_id": fp_id,
            "batch_id": reg.get("batch_id"),
            "job_id": reg.get("job_id"),
            "payload_hash": reg.get("fingerprint_hash", ""),
            "registry_record": reg,
            "reason": "Geometric HMAC-SHA256 authentication failed against registered payload.",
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


def verify_question_geometric_evidence(
    q_geo_result: Dict[str, Any],
    secret: Optional[bytes] = None,
    db_path: str = DEFAULT_DB_PATH,
) -> Dict[str, Any]:
    """
    Authenticates every Question-Level (v4) and legacy interior (v3/v2) geometric
    packet against registered question_fingerprints / document_fingerprints using
    exact constant-time HMAC-SHA256 verification (no Hamming distance on HMAC digests).
    """
    raw_matches = q_geo_result.get("matches") or []
    if q_geo_result.get("status") != "SUCCESS" or not raw_matches:
        return {
            "authenticated": False,
            "tampered": False,
            "revoked": False,
            "conflict": False,
            "authenticated_questions": [],
            "fingerprint_id": None,
            "batch_id": None,
            "job_id": None,
            "payload_hash": "",
            "reason": "No question-level geometric watermark decoded.",
        }

    verified_list: List[Dict[str, Any]] = []
    any_tampered = False
    any_revoked = False
    last_reason = ""
    distinct_batches: set = set()

    for item in raw_matches:
        ver = int(item.get("version") or 4)
        ecc_tel = item.get("ecc_telemetry") or {}
        erasures_used = int(ecc_tel.get("erasures_used") or 0)
        errors_corrected = int(ecc_tel.get("errors_corrected") or 0)
        clean_hmac_prefix = str(item.get("hmac_prefix") or "").strip().lower()

        if ver == 4:
            qfp_id = item.get("question_fingerprint_id")
            qfp_prefix = item.get("question_fingerprint_id_prefix")
            reg_q = (
                get_question_fingerprint_by_id(qfp_id, db_path=db_path)
                if qfp_id
                else get_question_fingerprint_by_prefix(qfp_prefix or "", db_path=db_path)
            )
            if reg_q is None:
                if erasures_used < 8:
                    any_tampered = True
                    last_reason = "Question fingerprint ID not found in registry."
                else:
                    last_reason = "High-erasure candidate did not match registered question fingerprint."
                continue

            expected_q_hmac = compute_question_payload_hmac(reg_q["canonical_payload"], secret=secret)
            if not clean_hmac_prefix or not hmac.compare_digest(
                expected_q_hmac[: len(clean_hmac_prefix)].lower(), clean_hmac_prefix
            ):
                any_tampered = True
                last_reason = "Question-level HMAC-SHA256 verification failed against registered payload."
                continue

            parent_fp = get_fingerprint_by_id(reg_q["document_fingerprint_id"], db_path=db_path)
            q_status = str(reg_q.get("status") or "").lower()
            p_status = str((parent_fp or {}).get("status") or "active").lower()
            if q_status != "active" or p_status != "active":
                any_revoked = True
                last_reason = f"Registered question/batch fingerprint status is revoked/inactive ({q_status}/{p_status})."
                continue

            distinct_batches.add(reg_q["batch_id"])
            verified_list.append({
                "authenticated": True,
                "version": 4,
                "question_fingerprint_id": reg_q["question_fingerprint_id"],
                "document_fingerprint_id": reg_q["document_fingerprint_id"],
                "batch_id": reg_q["batch_id"],
                "job_id": reg_q["job_id"],
                "exam_id": reg_q.get("exam_id") or "",
                "question_id": reg_q["question_id"],
                "question_label": reg_q.get("question_label") or "",
                "question_sequence": reg_q.get("question_sequence"),
                "printer_id": reg_q.get("printer_id") or "",
                "fingerprint_version": int(reg_q.get("fingerprint_version") or 4),
                "payload_hash": reg_q.get("fingerprint_hash") or "",
                "errors_corrected": errors_corrected,
                "erasures_used": erasures_used,
                "method": item.get("method"),
                "page_index": item.get("page_index", 1),
            })
        else:
            # Legacy v2 / v3 interior geometric attribution (batch-level)
            legacy_auth = verify_geometric_evidence(
                {"status": "SUCCESS", "decoded": item, "ecc_telemetry": ecc_tel},
                secret=secret,
                db_path=db_path,
            )
            if legacy_auth.get("authenticated"):
                distinct_batches.add(legacy_auth["batch_id"])
                verified_list.append({
                    "authenticated": True,
                    "version": ver,
                    "question_fingerprint_id": None,
                    "document_fingerprint_id": legacy_auth["fingerprint_id"],
                    "batch_id": legacy_auth["batch_id"],
                    "job_id": legacy_auth["job_id"],
                    "exam_id": "",
                    "question_id": None,
                    "question_label": "",
                    "question_sequence": None,
                    "printer_id": "",
                    "fingerprint_version": ver,
                    "payload_hash": legacy_auth.get("payload_hash") or "",
                    "errors_corrected": errors_corrected,
                    "erasures_used": erasures_used,
                    "method": item.get("method"),
                    "page_index": item.get("page_index", 1),
                })
            elif legacy_auth.get("tampered"):
                any_tampered = True
                last_reason = legacy_auth.get("reason") or last_reason
            elif legacy_auth.get("revoked"):
                any_revoked = True
                last_reason = legacy_auth.get("reason") or last_reason

    if verified_list:
        first = verified_list[0]
        return {
            "authenticated": True,
            "tampered": False,
            "revoked": False,
            "conflict": len(distinct_batches) > 1,
            "distinct_batches": sorted(distinct_batches),
            "authenticated_questions": verified_list,
            "fingerprint_id": first["document_fingerprint_id"],
            "batch_id": first["batch_id"],
            "job_id": first["job_id"],
            "payload_hash": first["payload_hash"],
            "reason": (
                f"Authenticated {len(verified_list)} question-level geometric watermark(s) via constant-time HMAC-SHA256."
            ),
        }

    return {
        "authenticated": False,
        "tampered": bool(any_tampered and not any_revoked),
        "revoked": bool(any_revoked),
        "conflict": False,
        "authenticated_questions": [],
        "fingerprint_id": None,
        "batch_id": None,
        "job_id": None,
        "payload_hash": "",
        "reason": last_reason or "Question-level geometric watermark failed verification.",
    }


def verify_question_image_evidence(
    q_img_result: Dict[str, Any],
    secret: Optional[bytes] = None,
    db_path: str = DEFAULT_DB_PATH,
) -> Dict[str, Any]:
    """
    Authenticates recovered Layer 2B (QIMG v5) payloads against `question_fingerprints`
    using constant-time HMAC-SHA256 verification and revocation checks.
    """
    if not q_img_result or q_img_result.get("status") != "SUCCESS":
        return {
            "authenticated": False,
            "tampered": False,
            "revoked": False,
            "conflict": False,
            "authenticated_questions": [],
            "fingerprint_id": None,
            "batch_id": None,
            "job_id": None,
            "payload_hash": "",
            "reason": (q_img_result or {}).get("error") or "No Layer 2B QIMG payload recovered.",
        }

    decoded_items = q_img_result.get("decoded_questions") or []
    verified_list: List[Dict[str, Any]] = []
    distinct_batches: set = set()
    any_tampered = False
    any_revoked = False
    last_reason = ""

    for item in decoded_items:
        dec = item.get("decoded") or {}
        qfp_id_direct = dec.get("question_fingerprint_id")
        qfp_prefix = str(dec.get("question_fingerprint_id_prefix") or "").strip().lower()
        clean_hmac_prefix = str(dec.get("hmac_prefix") or "").strip().lower()

        reg_q = None
        if qfp_id_direct:
            reg_q = get_question_fingerprint_by_id(str(qfp_id_direct), db_path=db_path)
        if reg_q is None and qfp_prefix:
            reg_q = get_question_fingerprint_by_prefix(qfp_prefix, db_path=db_path)

        if not reg_q:
            any_tampered = True
            last_reason = f"Layer 2B QIMG question fingerprint prefix '{qfp_prefix}' not found in registry."
            continue

        canon_q = reg_q.get("canonical_payload") or {}
        if not canon_q or len(clean_hmac_prefix) < 6:
            any_tampered = True
            last_reason = "Layer 2B QIMG missing canonical payload or HMAC prefix."
            continue

        expected_hmac = compute_question_payload_hmac(canon_q, secret=secret).lower()
        if not hmac.compare_digest(expected_hmac[: len(clean_hmac_prefix)], clean_hmac_prefix):
            any_tampered = True
            last_reason = (
                f"Layer 2B QIMG HMAC verification failed for question '{reg_q.get('question_label')}'."
            )
            continue

        q_status = str(reg_q.get("status") or "active").lower()
        parent_fp = get_fingerprint_by_id(reg_q["document_fingerprint_id"], db_path=db_path)
        p_status = str((parent_fp or {}).get("status") or "active").lower()
        if q_status != "active" or p_status != "active":
            any_revoked = True
            last_reason = f"Question fingerprint '{reg_q.get('question_fingerprint_id')}' status is revoked/invalid."
            continue

        distinct_batches.add(reg_q["batch_id"])
        verified_list.append({
            "question_fingerprint_id": reg_q["question_fingerprint_id"],
            "document_fingerprint_id": reg_q["document_fingerprint_id"],
            "batch_id": reg_q["batch_id"],
            "job_id": reg_q["job_id"],
            "exam_id": reg_q.get("exam_id"),
            "printer_id": reg_q.get("printer_id"),
            "question_id": reg_q.get("question_id"),
            "question_label": reg_q.get("question_label"),
            "question_sequence": reg_q.get("question_sequence"),
            "payload_hash": str(reg_q.get("fingerprint_hash") or ""),
            "decode_mode": item.get("decode_mode"),
            "page_index": item.get("page_index", 1),
            "row_y_mm": item.get("row_y_mm"),
        })

    if verified_list:
        first = verified_list[0]
        return {
            "authenticated": True,
            "tampered": False,
            "revoked": False,
            "conflict": len(distinct_batches) > 1,
            "distinct_batches": sorted(distinct_batches),
            "authenticated_questions": verified_list,
            "fingerprint_id": first["document_fingerprint_id"],
            "batch_id": first["batch_id"],
            "job_id": first["job_id"],
            "payload_hash": first["payload_hash"],
            "reason": (
                f"Authenticated {len(verified_list)} Layer 2B QIMG question fingerprint(s) via constant-time HMAC-SHA256."
            ),
        }

    return {
        "authenticated": False,
        "tampered": bool(any_tampered and not any_revoked),
        "revoked": bool(any_revoked),
        "conflict": False,
        "authenticated_questions": [],
        "fingerprint_id": None,
        "batch_id": None,
        "job_id": None,
        "payload_hash": "",
        "reason": last_reason or "Layer 2B QIMG fingerprint failed verification.",
    }
