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
    try:
        page_count = len(doc)
        if page_count == 0:
            return {"valid": False, "error": "Generated PDF has zero pages."}
        page = doc[0]
        pix = page.get_pixmap(dpi=250, colorspace=fitz.csRGB, alpha=False)
        img = np.frombuffer(pix.samples, dtype=np.uint8).reshape(pix.height, pix.width, 3)
        # Convert RGB -> BGR for OpenCV extractors
        bgr = img[:, :, ::-1].copy()
    finally:
        doc.close()

    qr_res = extract_qr_from_image(bgr)
    qr_ok = False
    if qr_res.get("status") == "SUCCESS" and qr_res.get("decoded"):
        dec = qr_res["decoded"]
        p = dec["payload"]
        qr_ok = (
            p.get("fingerprint_id") == expected_fingerprint_id
            and p.get("batch_id") == expected_batch_id
            and verify_payload_hmac(p, dec["hmac"], secret=secret)
        )

    eff_db = db_path or "./vault.db"
    geo_res = extract_geometric_from_image(bgr, db_path=eff_db)
    geo_ok = False
    if geo_res.get("status") == "SUCCESS" and geo_res.get("decoded"):
        geo_ok = hmac.compare_digest(
            str(geo_res["decoded"].get("fingerprint_id") or ""),
            str(expected_fingerprint_id),
        )

    q_geo_ok = True
    q_geo_count = 0
    if expected_question_fingerprint_ids:
        q_res = extract_question_watermarks_from_image(bgr, db_path=eff_db)
        matches = q_res.get("matches") or []
        q_geo_count = len(matches)
        exp_prefixes = {
            str(qfp).replace("-", "").lower()[:22]
            for qfp in expected_question_fingerprint_ids
            if qfp
        }
        q_geo_ok = any(
            str(m.get("question_fingerprint_id_prefix") or "").lower() in exp_prefixes
            or str(m.get("question_fingerprint_id") or "") in expected_question_fingerprint_ids
            for m in matches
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
