"""
forensics/attribution_engine.py
Orchestrates Stages A-E of the Forensic Backtracking Engine, computes
transparent evidence-based attribution scores, classifies verification status,
and persists forensic_investigations + forensic_evidence records.
"""

import datetime
import uuid
from typing import Any, Dict, List, Optional, Tuple

from fingerprinting.fingerprint_generator import compute_payload_hmac, verify_payload_hmac
from fingerprinting.fingerprint_registry import (
    DEFAULT_DB_PATH,
    get_batch_with_job_details,
    save_forensic_investigation,
)
from fingerprinting.text_watermark import is_experimental_text_watermark_enabled
from .batch_matcher import match_batch_from_evidence
from .fingerprint_verifier import (
    verify_geometric_evidence,
    verify_qr_evidence,
    verify_question_geometric_evidence,
    verify_question_image_evidence,
)
from .geometric_extractor import (
    extract_page_border_geometric_multipage,
    extract_question_watermarks_multipage,
)
from .image_preprocessor import preprocess_page
from .image_watermark_extractor import extract_question_image_watermarks_multipage
from .qr_extractor import extract_qr_from_image
from .report_generator import build_investigation_report
from .text_extractor import extract_text_watermark_from_pdf
from .upload_handler import load_pages_as_bgr, store_forensic_upload, validate_uploaded_document


def _compute_status_and_score(
    qr_auth: Dict[str, Any],
    geo_auth: Dict[str, Any],
    q_geo_auth: Optional[Dict[str, Any]],
    batch_match: Dict[str, Any],
    pdf_hash_match: Optional[bool],
    page_geo_res: Optional[Dict[str, Any]] = None,
    q_geo_res: Optional[Dict[str, Any]] = None,
    text_verified: bool = False,
    q_img_auth: Optional[Dict[str, Any]] = None,
    q_img_res: Optional[Dict[str, Any]] = None,
) -> Tuple[str, float, List[Dict[str, Any]]]:
    """
    Transparent, calibrated evidence-based scoring model (0.0 .. 1.0) incorporating
    cryptographic verification, ECC recovery fidelity, multi-question corroboration,
    cross-layer agreement, and exact PDF SHA-256 verification.
    Never awards points for unauthenticated or tampered patterns.
    """
    q_geo_auth = q_geo_auth or {}
    q_img_auth = q_img_auth or {}
    page_geo_res = page_geo_res or {}
    q_geo_res = q_geo_res or {}
    q_img_res = q_img_res or {}
    breakdown: List[Dict[str, Any]] = []

    if batch_match.get("conflict"):
        breakdown.append({"signal": "cross_layer_conflict", "delta": 0.0, "detail": "Extraction layers or spliced questions returned different batch identities."})
        return "MULTIPLE_CANDIDATES", 0.35, breakdown

    qr_ok = bool(qr_auth.get("authenticated"))
    page_geo_ok = bool(geo_auth.get("authenticated"))
    q_geo_ok = bool(q_geo_auth.get("authenticated"))
    q_img_ok = bool(q_img_auth.get("authenticated"))
    any_geo_ok = page_geo_ok or q_geo_ok or q_img_ok

    # Real cryptographic/registry failure: decoded payload failed HMAC, mismatched DB, or revoked.
    # Never let an un-decoded PARTIAL QR detection mask another layer's cryptographically verified match.
    qr_real_tamper = bool(qr_auth.get("tampered") and (qr_auth.get("fingerprint_id") or qr_auth.get("payload_hash") or not (any_geo_ok or text_verified)))
    if (
        qr_real_tamper
        or geo_auth.get("tampered")
        or q_geo_auth.get("tampered")
        or q_img_auth.get("tampered")
        or qr_auth.get("revoked")
        or geo_auth.get("revoked")
        or q_geo_auth.get("revoked")
        or q_img_auth.get("revoked")
    ):
        reason = (
            qr_auth.get("reason")
            if (qr_real_tamper or qr_auth.get("revoked"))
            else (
                geo_auth.get("reason")
                if (geo_auth.get("tampered") or geo_auth.get("revoked"))
                else (
                    q_geo_auth.get("reason")
                    if (q_geo_auth.get("tampered") or q_geo_auth.get("revoked"))
                    else q_img_auth.get("reason")
                )
            )
        )
        breakdown.append({"signal": "authentication_or_revocation_failure", "delta": 0.0, "detail": reason})
        return "INVALID_OR_TAMPERED", 0.0, breakdown

    if not qr_ok and not any_geo_ok and not text_verified:
        breakdown.append({"signal": "no_authenticated_layer", "delta": 0.0, "detail": "Neither QR, Page-Border Geometric, Question-Level Geometric/Image, nor Text Steganography recovered a verifiable payload."})
        return "UNIDENTIFIED", 0.0, breakdown

    score = 0.0
    if qr_ok:
        score += 0.55
        breakdown.append({"signal": "qr_hmac_verified", "delta": 0.55, "detail": "Layer 1 QR full 256-bit HMAC-SHA256 & registry verified."})
    if any_geo_ok:
        w = 0.35 if qr_ok else 0.62
        score += w
        detail_parts = []
        if page_geo_ok:
            detail_parts.append("Layer 1 Page-Border RS & HMAC verified")
        if q_geo_ok:
            q_cnt = len(q_geo_auth.get("authenticated_questions") or [])
            detail_parts.append(f"Layer 2A Question-Level Geometric ({q_cnt} question(s)) RS & HMAC verified")
        if q_img_ok:
            qi_cnt = len(q_img_auth.get("authenticated_questions") or [])
            detail_parts.append(f"Layer 2B Question-Level Robust Image ({qi_cnt} question(s)) HMAC verified")
        breakdown.append({"signal": "geometric_ecc_hmac_verified", "delta": w, "detail": "; ".join(detail_parts)})

        # ECC signal fidelity weight (only awarded after cryptographic HMAC verification!)
        tel = (q_geo_res.get("ecc_telemetry") if q_geo_ok else (page_geo_res.get("ecc_telemetry") if page_geo_ok else {})) or {}
        err_c = int(tel.get("errors_corrected") or 0)
        era_c = int(tel.get("erasures_used") or 0)
        ecc_load = 2 * err_c + era_c
        ecc_bonus = 0.03 if (page_geo_ok or q_geo_ok) and ecc_load <= 4 else (0.015 if (page_geo_ok or q_geo_ok) and ecc_load <= 10 else 0.0)
        if ecc_bonus > 0:
            score += ecc_bonus
            breakdown.append({"signal": "ecc_fidelity", "delta": ecc_bonus, "detail": f"Low ECC correction overhead ({err_c} errors, {era_c} erasures)."})
    matched_qs_union = batch_match.get("matched_questions") or q_geo_auth.get("authenticated_questions") or q_img_auth.get("authenticated_questions") or []
    if (q_geo_ok or q_img_ok) and len(matched_qs_union) >= 2:
        score += 0.05
        breakdown.append({"signal": "multi_question_corroboration", "delta": 0.05, "detail": "2+ distinct question watermarks independently confirm the same batch."})
    if batch_match.get("agreement"):
        score += 0.05
        breakdown.append({"signal": "cross_layer_agreement", "delta": 0.05, "detail": "Multiple independent layers confirm identical batch/fingerprint."})
    if pdf_hash_match is True:
        score += 0.05
        breakdown.append({"signal": "pdf_sha256_exact_match", "delta": 0.05, "detail": "Uploaded PDF SHA-256 exactly matches registered finalized PDF."})
    if text_verified:
        t_bonus = 0.04 if (qr_ok or any_geo_ok) else 0.48
        score += t_bonus
        breakdown.append({"signal": "text_steganography_hmac_verified", "delta": t_bonus, "detail": "Layer 3 Word/Line spacing steganography verified against HMAC-bound batch keys."})

    score = min(1.0, round(score, 4))

    if pdf_hash_match is False:
        breakdown.append({
            "signal": "pdf_sha256_mismatch",
            "delta": 0.0,
            "detail": "Uploaded PDF SHA-256 differs from registered finalized PDF; downgraded from VERIFIED.",
        })
        if score >= 0.60:
            return "PROBABLE_MATCH", score, breakdown
        return "INCONCLUSIVE", score, breakdown

    if score >= 0.80:
        return "VERIFIED", score, breakdown
    if score >= 0.60:
        return "PROBABLE_MATCH", score, breakdown
    return "INCONCLUSIVE", score, breakdown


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

    # Decode & validate pages strictly BEFORE writing evidence artifact to storage (F-08)
    pages_bgr, _ = load_pages_as_bgr(raw_bytes, upload_info["file_type"])
    ctype = "application/pdf" if upload_info["file_type"] == "pdf" else f"image/{upload_info['file_type']}"
    storage_ref = (
        store_forensic_upload(investigation_id, upload_info["safe_filename"], raw_bytes, content_type=ctype)
        if persist
        else ""
    )

    try:
        return _run_forensic_trace_pipeline(
            investigation_id=investigation_id,
            created_at=created_at,
            upload_info=upload_info,
            storage_ref=storage_ref,
            pages_bgr=pages_bgr,
            raw_bytes=raw_bytes,
            investigator_id=investigator_id,
            enable_experimental_text=enable_experimental_text,
            secret=secret,
            db_path=db_path,
            persist=persist,
        )
    except Exception:
        if persist:
            try:
                from fingerprinting.fingerprint_registry import _cleanup_investigation_storage
                _cleanup_investigation_storage(investigation_id)
            except Exception:
                pass
        raise


def _run_forensic_trace_pipeline(
    *,
    investigation_id: str,
    created_at: str,
    upload_info: Dict[str, Any],
    storage_ref: str,
    pages_bgr: List[Any],
    raw_bytes: bytes,
    investigator_id: str,
    enable_experimental_text: Optional[bool],
    secret: Optional[bytes],
    db_path: str,
    persist: bool,
) -> Dict[str, Any]:
    preprocessed_pages = [preprocess_page(p) for p in pages_bgr]
    quality_summary = [
        {"page": idx + 1, **pp["quality"], "steps": pp["preprocessing_steps"]}
        for idx, pp in enumerate(preprocessed_pages)
    ]

    # Stage A: QR Extraction across all representations (warped A4, deskewed, work, original screenshot)
    qr_res: Dict[str, Any] = {"layer_type": "qr", "status": "FAILED", "decoded": None}
    for idx, pp in enumerate(preprocessed_pages):
        cand = extract_qr_from_image(
            pp["work_bgr"],
            warped_a4_bgr=pp["warped_a4_bgr"],
            original_bgr=pp["original_bgr"],
            deskewed_bgr=pp.get("deskewed_bgr"),
        )
        cand["page_index"] = idx + 1
        if cand.get("status") == "SUCCESS":
            qr_res = cand
            break
        if cand.get("status") == "PARTIAL" or qr_res.get("status") == "FAILED":
            qr_res = cand

    # Stage B1 & B2: Page-Level Fiducial Geometric + Question-Level Distributed Geometric
    pgeo_inputs = [
        (pp["work_bgr"], pp["warped_a4_bgr"], pp.get("microdot_gray"), pp.get("original_bgr"), pp.get("deskewed_bgr"))
        for pp in preprocessed_pages
    ]
    geo_inputs = [(pp["work_bgr"], pp["warped_a4_bgr"], pp.get("microdot_gray")) for pp in preprocessed_pages]
    page_geo_res = extract_page_border_geometric_multipage(pgeo_inputs)
    aligned_canon = page_geo_res.pop("aligned_canon_gray", None)

    # If PGEO locked an A4 fiducial alignment where initial boundary warp missed, retry QR & enhance QGEO
    if aligned_canon is not None:
        import cv2 as _cv2
        aligned_bgr = _cv2.cvtColor(aligned_canon, _cv2.COLOR_GRAY2BGR)
        if qr_res.get("status") != "SUCCESS":
            qr_retry = extract_qr_from_image(aligned_bgr, warped_a4_bgr=aligned_bgr)
            if qr_retry.get("status") == "SUCCESS":
                qr_retry["page_index"] = page_geo_res.get("page_index", 1)
                qr_res = qr_retry
        q_inputs = [
            (pp["work_bgr"], pp["warped_a4_bgr"] if pp["warped_a4_bgr"] is not None else aligned_bgr, pp.get("microdot_gray"))
            for pp in preprocessed_pages
        ]
    else:
        q_inputs = geo_inputs

    q_geo_res = extract_question_watermarks_multipage(q_inputs, db_path=db_path, secret=secret)

    # Layer 2B: Question-Level Robust Image-Based Fingerprint (QIMG v5)
    q_img_inputs = [
        (
            pp["work_bgr"],
            pp["warped_a4_bgr"] if pp["warped_a4_bgr"] is not None else (aligned_bgr if aligned_canon is not None else None),
            pp.get("microdot_gray"),
            pp.get("original_bgr"),
            pp.get("deskewed_bgr"),
            pp.get("flat_gray"),
            pp.get("enhanced_gray"),
        )
        for pp in preprocessed_pages
    ]
    q_img_res = extract_question_image_watermarks_multipage(q_img_inputs, db_path=db_path, secret=secret)

    # Effective aggregate geometric result for legacy compatibility
    geo_res = (
        page_geo_res
        if page_geo_res.get("status") == "SUCCESS"
        else (q_geo_res if q_geo_res.get("status") == "SUCCESS" else page_geo_res)
    )

    # Stage D (Authenticate QR, Page-Border Geometric, Question Geometric, and Question Image independently)
    qr_auth = verify_qr_evidence(qr_res, secret=secret, db_path=db_path)
    geo_auth = verify_geometric_evidence(page_geo_res, secret=secret, db_path=db_path)
    q_geo_auth = verify_question_geometric_evidence(q_geo_res, secret=secret, db_path=db_path)
    q_img_auth = verify_question_image_evidence(q_img_res, secret=secret, db_path=db_path)

    # Stage E (Batch Matching)
    batch_match = match_batch_from_evidence(
        qr_auth,
        geo_auth,
        q_geo_auth=q_geo_auth,
        q_img_auth=q_img_auth,
        db_path=db_path,
    )
    primary = batch_match.get("primary_match")
    primary_fp = (primary or {}).get("fingerprint") if primary else None
    primary_hmac: Optional[str] = None
    if primary_fp and primary_fp.get("canonical_payload"):
        try:
            primary_hmac = compute_payload_hmac(primary_fp["canonical_payload"], secret=secret)
        except Exception:
            primary_hmac = None

    # Stage C: Dual-Channel Text Steganography (Word Spacing + Line Spacing & Layout)
    use_text = is_experimental_text_watermark_enabled(enable_experimental_text)
    text_res = extract_text_watermark_from_pdf(
        raw_bytes if upload_info["file_type"] == "pdf" else None,
        expected_fingerprint_id=(primary_fp or {}).get("fingerprint_id"),
        enabled=use_text,
        fallback_image_bgr=preprocessed_pages[0]["work_bgr"] if preprocessed_pages else None,
        warped_a4_bgr=preprocessed_pages[0]["warped_a4_bgr"] if preprocessed_pages else None,
        aligned_canon_gray=aligned_canon,
        flat_gray=preprocessed_pages[0].get("flat_gray") if preprocessed_pages else None,
        enhanced_gray=preprocessed_pages[0].get("enhanced_gray") if preprocessed_pages else None,
        expected_hmac_hex=primary_hmac,
        db_path=db_path,
        secret=secret,
    )

    # If neither QR nor Geometric recovered a batch (and no conflict exists), check cryptographically verified Text-Stego registry match
    text_verified = bool(text_res.get("status") == "SUCCESS" and text_res.get("recovered_fingerprint_id"))
    if not primary and not batch_match.get("conflict") and text_verified and text_res.get("recovered_fingerprint_id"):
        details = get_batch_with_job_details(fingerprint_id=text_res["recovered_fingerprint_id"], db_path=db_path)
        if details and details.get("fingerprint"):
            fp_rec_t = details["fingerprint"]
            if use_text and str(fp_rec_t.get("status") or "").lower() == "active" and fp_rec_t.get("canonical_payload"):
                batch_match = {
                    "matched": True,
                    "primary_match": details,
                    "candidates": [details],
                    "agreement": False,
                    "conflict": False,
                    "matched_questions": [],
                }
                primary = details
                primary_fp = fp_rec_t
            else:
                text_verified = False
        else:
            text_verified = False

    pdf_hash_match: Optional[bool] = None
    if upload_info["file_type"] == "pdf" and primary_fp and primary_fp.get("pdf_sha256"):
        pdf_hash_match = (upload_info["sha256"] == primary_fp.get("pdf_sha256"))

    verification_status, confidence_score, score_breakdown = _compute_status_and_score(
        qr_auth=qr_auth,
        geo_auth=geo_auth,
        q_geo_auth=q_geo_auth,
        batch_match=batch_match,
        pdf_hash_match=pdf_hash_match,
        page_geo_res=page_geo_res,
        q_geo_res=q_geo_res,
        text_verified=bool(text_verified and primary is not None),
        q_img_auth=q_img_auth,
        q_img_res=q_img_res,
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
        page_geo_res=page_geo_res,
        q_geo_res=q_geo_res,
        q_img_res=q_img_res,
        text_res=text_res,
        qr_auth=qr_auth,
        geo_auth=geo_auth,
        q_geo_auth=q_geo_auth,
        q_img_auth=q_img_auth,
        batch_match=batch_match,
        verification_status=verification_status,
        confidence_score=confidence_score,
        score_breakdown=score_breakdown,
        investigator_id=investigator_id,
    )

    if persist:
        matched_q_list = batch_match.get("matched_questions") or []
        first_mq = next((m for m in matched_q_list if m.get("question_id")), None)
        inv_record = {
            "investigation_id": investigation_id,
            "uploaded_file_reference": storage_ref,
            "original_filename": upload_info["safe_filename"],
            "file_type": upload_info["file_type"],
            "page_count": len(pages_bgr),
            "matched_fingerprint_id": (primary_fp or {}).get("fingerprint_id") if not batch_match.get("conflict") else None,
            "matched_batch_id": ((primary or {}).get("batch") or {}).get("batch_id") if not batch_match.get("conflict") else None,
            "matched_question_id": (first_mq or {}).get("question_id") if not batch_match.get("conflict") else None,
            "matched_question_fingerprint_id": (first_mq or {}).get("question_fingerprint_id") if not batch_match.get("conflict") else None,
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
                "layer_type": "page_geometric",
                "extraction_status": str(page_geo_res.get("status") or "FAILED"),
                "recovered_payload_hash": geo_auth.get("payload_hash") or "",
                "evidence_metadata": {
                    "method": page_geo_res.get("method"),
                    "authenticated": bool(geo_auth.get("authenticated")),
                    "reason": geo_auth.get("reason"),
                    "ecc_telemetry": page_geo_res.get("ecc_telemetry"),
                    "fingerprint_id": geo_auth.get("fingerprint_id"),
                },
                "created_at": created_at,
            },
            {
                "evidence_id": f"EV-{uuid.uuid4().hex[:12].upper()}",
                "investigation_id": investigation_id,
                "layer_type": "question_geometric",
                "extraction_status": str(q_geo_res.get("status") or "FAILED"),
                "recovered_payload_hash": q_geo_auth.get("payload_hash") or "",
                "evidence_metadata": {
                    "method": q_geo_res.get("method"),
                    "authenticated": bool(q_geo_auth.get("authenticated")),
                    "reason": q_geo_auth.get("reason"),
                    "ecc_telemetry": q_geo_res.get("ecc_telemetry"),
                    "matched_questions": matched_q_list,
                },
                "created_at": created_at,
            },
            {
                "evidence_id": f"EV-{uuid.uuid4().hex[:12].upper()}",
                "investigation_id": investigation_id,
                "layer_type": "question_image",
                "extraction_status": str(q_img_res.get("status") or "FAILED"),
                "recovered_payload_hash": q_img_auth.get("payload_hash") or "",
                "evidence_metadata": {
                    "method": q_img_res.get("method"),
                    "authenticated": bool(q_img_auth.get("authenticated")),
                    "reason": q_img_auth.get("reason"),
                    "recovered_count": int(q_img_res.get("recovered_count") or 0),
                    "authenticated_questions": q_img_auth.get("authenticated_questions") or [],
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
                    "word_spacing": text_res.get("word_spacing"),
                    "line_spacing": text_res.get("line_spacing"),
                },
                "created_at": created_at,
            },
        ]
        save_forensic_investigation(inv_record, evidence_records, db_path=db_path)

    return report
