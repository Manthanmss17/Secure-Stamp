"""
fingerprinting/fingerprint_validator.py
Pre-release verification of finalized PDF bytes before returning or printing.
"""

from typing import Any, Dict, List
import fitz
import numpy as np


def validate_embedded_pdf_bytes(
    pdf_bytes: bytes,
    expected_fingerprint_id: str,
    expected_batch_id: str,
    secret: bytes = None,
) -> Dict[str, Any]:
    """
    Renders page 1 of the finalized PDF in memory and verifies that both
    Layer 1 (QR) and Layer 2 (Geometric Watermark) extract and authenticate cleanly.
    """
    from forensics.qr_extractor import extract_qr_from_image
    from forensics.geometric_extractor import extract_geometric_from_image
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

    geo_res = extract_geometric_from_image(bgr)
    geo_ok = False
    if geo_res.get("status") == "SUCCESS" and geo_res.get("decoded"):
        geo_ok = geo_res["decoded"].get("fingerprint_id") == expected_fingerprint_id

    return {
        "valid": bool(qr_ok and geo_ok),
        "page_count": page_count,
        "qr_verified": bool(qr_ok),
        "geometric_verified": bool(geo_ok),
        "qr_detail": qr_res.get("status"),
        "geometric_detail": geo_res.get("status"),
    }
