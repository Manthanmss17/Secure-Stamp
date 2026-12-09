"""
forensics/attribution_engine.py
Orchestrates Stages A-E of the Forensic Backtracking Engine, computes
transparent evidence-based attribution scores, classifies verification status,
and persists forensic_investigations + forensic_evidence records.
"""

import datetime
import uuid
from typing import Any, Dict, List, Optional, Tuple

from fingerprinting.fingerprint_registry import DEFAULT_DB_PATH, save_forensic_investigation
from fingerprinting.text_watermark import is_experimental_text_watermark_enabled
from .batch_matcher import match_batch_from_evidence
from .fingerprint_verifier import verify_geometric_evidence, verify_qr_evidence
from .geometric_extractor import extract_geometric_multipage
from .image_preprocessor import preprocess_page
from .qr_extractor import extract_qr_from_image
from .report_generator import build_investigation_report
from .text_extractor import extract_text_watermark_from_pdf
from .upload_handler import load_pages_as_bgr, store_forensic_upload, validate_uploaded_document


def _compute_status_and_score(
    qr_auth: Dict[str, Any],
    geo_auth: Dict[str, Any],
    batch_match: Dict[str, Any],
    pdf_hash_match: Optional[bool],
) -> Tuple[str, float, List[Dict[str, Any]]]:
    """
    Transparent, calibrated evidence-based scoring model (0.0 .. 1.0):
      - QR HMAC-SHA256 + registry match        : +0.60
      - Geometric RS + 64-bit HMAC + registry  : +0.35 (or +0.65 solo attribution weight if QR unavailable)
      - Cross-layer identity agreement bonus   : +0.05
      - Exact registered PDF SHA-256 match     : +0.05 (capped at 1.0)
    """
    breakdown: List[Dict[str, Any]] = []

    if batch_match.get("conflict"):
        breakdown.append({"signal": "cross_layer_conflict", "delta": 0.0, "detail": "QR and Geometric layers returned different batch identities."})
        return "MULTIPLE_CANDIDATES", 0.35, breakdown

    if qr_auth.get("tampered") or geo_auth.get("tampered") or qr_auth.get("revoked") or geo_auth.get("revoked"):
        reason = qr_auth.get("reason") if (qr_auth.get("tampered") or qr_auth.get("revoked")) else geo_auth.get("reason")
        breakdown.append({"signal": "authentication_or_revocation_failure", "delta": 0.0, "detail": reason})
        return "INVALID_OR_TAMPERED", 0.0, breakdown

    qr_ok = bool(qr_auth.get("authenticated"))
    geo_ok = bool(geo_auth.get("authenticated"))

    if not qr_ok and not geo_ok:
        breakdown.append({"signal": "no_authenticated_layer", "delta": 0.0, "detail": "Neither QR nor Geometric layer recovered a verifiable payload."})
        return "UNIDENTIFIED", 0.0, breakdown

    score = 0.0
    if qr_ok:
        score += 0.60
        breakdown.append({"signal": "qr_hmac_verified", "delta": 0.60, "detail": "Layer 1 QR full HMAC-SHA256 & registry verified."})
    if geo_ok:
        w = 0.35 if qr_ok else 0.65
        score += w
        breakdown.append({"signal": "geometric_ecc_hmac_verified", "delta": w, "detail": "Layer 2 Geometric RS decode & 64-bit HMAC prefix verified."})
    if batch_match.get("agreement"):
        score += 0.05
        breakdown.append({"signal": "cross_layer_agreement", "delta": 0.05, "detail": "QR and Geometric layers independently confirm identical batch/fingerprint."})
    if pdf_hash_match is True:
        score += 0.05
        breakdown.append({"signal": "pdf_sha256_exact_match", "delta": 0.05, "detail": "Uploaded PDF SHA-256 exactly matches registered finalized PDF."})

    score = min(1.0, round(score, 4))

    if qr_ok or pdf_hash_match is True:
        return "VERIFIED", score, breakdown
    return "PROBABLE_MATCH", score, breakdown


def run_forensic_trace(
    filename: str,
    raw_bytes: bytes,
    investigator_id: str = "COE-CHIEF",
    enable_experimental_text: Optional[bool] = None,
    secret: Optional[bytes] = None,
    db_path: str = DEFAULT_DB_PATH,
    persist: bool = True,
) -> Dict[str, Any]:
    """
    Executes the complete forensic backtracking pipeline:
      Validate & Store -> Render Pages -> Preprocess -> Stage A (QR) ->
      Stage B (Geometric) -> Stage C (Experimental Text) -> Stage D (HMAC & Registry) ->
      Stage E (Batch Matching & Scoring) -> Persist Investigation & Evidence.
    """
    upload_info = validate_uploaded_document(filename, raw_bytes)
    investigation_id = f"INV-{uuid.uuid4().hex[:12].upper()}"
    created_at = datetime.datetime.now(datetime.timezone.utc).isoformat()

    ctype = "application/pdf" if upload_info["file_type"] == "pdf" else f"image/{upload_info['file_type']}"
    storage_ref = store_forensic_upload(investigation_id, upload_info["safe_filename"], raw_bytes, content_type=ctype)

    pages_bgr, _ = load_pages_as_bgr(raw_bytes, upload_info["file_type"])
    preprocessed_pages = [preprocess_page(p) for p in pages_bgr]
    quality_summary = [
        {"page": idx + 1, **pp["quality"], "steps": pp["preprocessing_steps"]}
        for idx, pp in enumerate(preprocessed_pages)
    ]

    # Stage A: QR Extraction across all pages (stop on first verified QR, or keep best failure)
    qr_res: Dict[str, Any] = {"layer_type": "qr", "status": "FAILED", "decoded": None}
    for idx, pp in enumerate(preprocessed_pages):
        cand = extract_qr_from_image(pp["work_bgr"], warped_a4_bgr=pp["warped_a4_bgr"])
        cand["page_index"] = idx + 1
        if cand.get("status") == "SUCCESS":
            qr_res = cand
            break
        if cand.get("status") == "PARTIAL" or qr_res.get("status") == "FAILED":
            qr_res = cand

    # Stage B: Geometric Watermark Extraction (per-page + multipage soft combine)
    geo_inputs = [(pp["work_bgr"], pp["warped_a4_bgr"]) for pp in preprocessed_pages]
    geo_res = extract_geometric_multipage(geo_inputs, db_path=db_path)

    # Stage D (Authenticate QR & Geometric independently)
    qr_auth = verify_qr_evidence(qr_res, secret=secret, db_path=db_path)
    geo_auth = verify_geometric_evidence(geo_res, secret=secret, db_path=db_path)

    # Stage E (Batch Matching)
    batch_match = match_batch_from_evidence(qr_auth, geo_auth, db_path=db_path)
    primary = batch_match.get("primary_match")
    primary_fp = (primary or {}).get("fingerprint") if primary else None

    # Stage C: Experimental Text Extraction (skipped unless enabled)
    use_text = is_experimental_text_watermark_enabled(enable_experimental_text)
    text_res = extract_text_watermark_from_pdf(
        raw_bytes if upload_info["file_type"] == "pdf" else None,
        expected_fingerprint_id=(primary_fp or {}).get("fingerprint_id"),
        enabled=use_text,
        fallback_image_bgr=preprocessed_pages[0]["work_bgr"] if preprocessed_pages else None,
        warped_a4_bgr=preprocessed_pages[0]["warped_a4_bgr"] if preprocessed_pages else None,
    )

    pdf_hash_match: Optional[bool] = None
    if upload_info["file_type"] == "pdf" and primary_fp and primary_fp.get("pdf_sha256"):
        pdf_hash_match = (upload_info["sha256"] == primary_fp.get("pdf_sha256"))

    verification_status, confidence_score, score_breakdown = _compute_status_and_score(
        qr_auth=qr_auth,
        geo_auth=geo_auth,
        batch_match=batch_match,
        pdf_hash_match=pdf_hash_match,
    )

    report = build_investigation_report(
        investigation_id=investigation_id,
        created_at=created_at,
        upload_info=upload_info,
        storage_reference=storage_ref,
        page_count=len(pages_bgr),
        quality_summary=quality_summary,
        qr_res=qr_res,
        geo_res=geo_res,
        text_res=text_res,
        qr_auth=qr_auth,
        geo_auth=geo_auth,
        batch_match=batch_match,
        verification_status=verification_status,
        confidence_score=confidence_score,
        score_breakdown=score_breakdown,
        investigator_id=investigator_id,
    )

    if persist:
        inv_record = {
            "investigation_id": investigation_id,
            "uploaded_file_reference": storage_ref,
            "original_filename": upload_info["safe_filename"],
            "file_type": upload_info["file_type"],
            "page_count": len(pages_bgr),
            "matched_fingerprint_id": (primary_fp or {}).get("fingerprint_id") if not batch_match.get("conflict") else None,
            "matched_batch_id": ((primary or {}).get("batch") or {}).get("batch_id") if not batch_match.get("conflict") else None,
            "verification_status": verification_status,
            "confidence_score": confidence_score,
            "investigator_id": investigator_id,
            "report_payload": report,
            "created_at": created_at,
        }
        evidence_records = [
            {
                "evidence_id": f"EV-{uuid.uuid4().hex[:12].upper()}",
                "investigation_id": investigation_id,
                "layer_type": "qr",
                "extraction_status": str(qr_res.get("status") or "FAILED"),
                "recovered_payload_hash": qr_auth.get("payload_hash") or "",
                "evidence_metadata": {
                    "method": qr_res.get("method"),
                    "authenticated": bool(qr_auth.get("authenticated")),
                    "reason": qr_auth.get("reason"),
                    "fingerprint_id": qr_auth.get("fingerprint_id"),
                },
                "created_at": created_at,
            },
            {
                "evidence_id": f"EV-{uuid.uuid4().hex[:12].upper()}",
                "investigation_id": investigation_id,
                "layer_type": "geometric",
                "extraction_status": str(geo_res.get("status") or "FAILED"),
                "recovered_payload_hash": geo_auth.get("payload_hash") or "",
                "evidence_metadata": {
                    "method": geo_res.get("method"),
                    "authenticated": bool(geo_auth.get("authenticated")),
                    "reason": geo_auth.get("reason"),
                    "ecc_telemetry": geo_res.get("ecc_telemetry"),
                    "fingerprint_id": geo_auth.get("fingerprint_id"),
                },
                "created_at": created_at,
            },
            {
                "evidence_id": f"EV-{uuid.uuid4().hex[:12].upper()}",
                "investigation_id": investigation_id,
                "layer_type": "text",
                "extraction_status": str(text_res.get("status") or "SKIPPED"),
                "recovered_payload_hash": "",
                "evidence_metadata": {
                    "reason": text_res.get("reason"),
                    "matched": text_res.get("matched"),
                },
                "created_at": created_at,
            },
        ]
        save_forensic_investigation(inv_record, evidence_records, db_path=db_path)

    return report
