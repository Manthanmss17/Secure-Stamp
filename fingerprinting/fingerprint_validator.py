"""
fingerprinting/fingerprint_validator.py
Pre-release verification of finalized PDF bytes before returning or printing.
"""

from typing import Any, Dict, List, Optional
import hmac
import fitz
import numpy as np


def validate_embedded_pdf_bytes(
    pdf_bytes: bytes,
    expected_fingerprint_id: str,
    expected_batch_id: str,
    expected_question_fingerprint_ids: Optional[List[str]] = None,
    secret: Optional[bytes] = None,
    db_path: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Renders page 1 of the finalized PDF in memory and verifies that Layer 1 (QR + Page-Level
    Geometric Watermark) and Layer 2 (Question-Level Geometric Watermark) extract cleanly.
    """
    from forensics.qr_extractor import extract_qr_from_image
    from forensics.geometric_extractor import (
        extract_geometric_from_image,
        extract_question_watermarks_from_image,
    )
    from .fingerprint_generator import verify_payload_hmac

    doc = fitz.open(stream=pdf_bytes, filetype="pdf")
    page_bgrs = []
    try:
        page_count = len(doc)
        if page_count == 0:
            return {"valid": False, "error": "Generated PDF has zero pages."}
        for page in doc:
            pix = page.get_pixmap(dpi=250, colorspace=fitz.csRGB, alpha=False)
            img = np.frombuffer(pix.samples, dtype=np.uint8).reshape(pix.height, pix.width, 3)
            page_bgrs.append(img[:, :, ::-1].copy())
    finally:
        doc.close()

    eff_db = db_path or "./vault.db"
    qr_ok = True
    qr_res: Dict[str, Any] = {}
    geo_ok = True
    geo_res: Dict[str, Any] = {}
    all_q_matches: List[Dict[str, Any]] = []
    for idx_p, bgr in enumerate(page_bgrs):
        p_qr = extract_qr_from_image(bgr)
        if idx_p == 0:
            qr_res = p_qr
        p_qr_ok = False
        if p_qr.get("status") == "SUCCESS" and p_qr.get("decoded"):
            dec = p_qr["decoded"]
            p = dec["payload"]
            p_qr_ok = (
                p.get("fingerprint_id") == expected_fingerprint_id
                and p.get("batch_id") == expected_batch_id
                and verify_payload_hmac(p, dec["hmac"], secret=secret)
            )
        qr_ok = qr_ok and p_qr_ok

        p_geo = extract_geometric_from_image(bgr, db_path=eff_db)
        if idx_p == 0:
            geo_res = p_geo
        p_geo_ok = False
        if p_geo.get("status") == "SUCCESS" and p_geo.get("decoded"):
            p_geo_ok = hmac.compare_digest(
                str(p_geo["decoded"].get("fingerprint_id") or ""),
                str(expected_fingerprint_id),
            )
        geo_ok = geo_ok and p_geo_ok

        if expected_question_fingerprint_ids:
            q_res = extract_question_watermarks_from_image(bgr, db_path=eff_db)
            all_q_matches.extend(q_res.get("matches") or [])

    q_geo_ok = True
    q_geo_count = 0
    if expected_question_fingerprint_ids:
        q_geo_count = len(all_q_matches)
        exp_prefixes = {
            str(qfp).replace("-", "").lower()[:22]
            for qfp in expected_question_fingerprint_ids
            if qfp
        }
        q_geo_ok = any(
            str(m.get("question_fingerprint_id_prefix") or "").lower() in exp_prefixes
            or str(m.get("question_fingerprint_id") or "") in expected_question_fingerprint_ids
            for m in all_q_matches
        )

    return {
        "valid": bool(qr_ok and geo_ok),
        "page_count": page_count,
        "qr_verified": bool(qr_ok),
        "geometric_verified": bool(geo_ok),
        "question_geometric_verified": bool(q_geo_ok),
        "question_geometric_decoded_count": q_geo_count,
        "qr_detail": qr_res.get("status"),
        "geometric_detail": geo_res.get("status"),
    }
