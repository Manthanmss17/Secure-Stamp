"""
fingerprinting/pdf_embedder.py
Integrates Layer 1 (QR), Layer 2 (Geometric Watermark), and optional Layer 3
(Experimental Text Watermark) directly into the SecureStamp PDF generation pipeline.
"""

import hashlib
from typing import Any, Dict, List, Optional, Tuple
import fitz

from .fingerprint_generator import compute_payload_hmac, get_fingerprint_hmac_secret
from .geometric_watermark import (
    MM_TO_PT,
    QR_SIZE_MM,
    QR_X_MM,
    QR_Y_MM,
    draw_geometric_watermark_on_page,
    encode_question_watermark_bits,
    encode_watermark_bits,
)
from .payload_encoder import encode_qr_payload
from .qr_fingerprint import generate_qr_png_bytes
from .text_watermark import (
    compute_question_gap_deltas,
    compute_question_indent_deltas,
    is_experimental_text_watermark_enabled,
)


def embed_fingerprint_into_pdf_bytes(
    pdf_bytes: bytes,
    canonical_payload: Dict[str, Any],
    hmac_hex: Optional[str] = None,
) -> bytes:
    """
    Embeds Layer 1 (top-right QR code) and Layer 2 (distributed geometric watermark)
    into safe non-content zones across every page of a compiled A4 PDF.
    """
    if not pdf_bytes:
        raise ValueError("pdf_bytes cannot be empty.")

    eff_hmac = hmac_hex or compute_payload_hmac(canonical_payload, secret=get_fingerprint_hmac_secret())
    qr_str = encode_qr_payload(canonical_payload, eff_hmac)
    qr_png = generate_qr_png_bytes(qr_str, box_size=10, border=4)
    wm_bits = encode_watermark_bits(canonical_payload, eff_hmac)
    q_bits = encode_question_watermark_bits(canonical_payload, eff_hmac)

    qr_rect = fitz.Rect(
        QR_X_MM * MM_TO_PT,
        QR_Y_MM * MM_TO_PT,
        (QR_X_MM + QR_SIZE_MM) * MM_TO_PT,
        (QR_Y_MM + QR_SIZE_MM) * MM_TO_PT,
    )

    doc = fitz.open(stream=pdf_bytes, filetype="pdf")
    try:
        for page in doc:
            page.insert_image(qr_rect, stream=qr_png, keep_proportion=True, overlay=True)
            draw_geometric_watermark_on_page(page, wm_bits, q_bits=q_bits)
        final_bytes = doc.tobytes(deflate=True, garbage=3)
    finally:
        doc.close()

    return final_bytes


def build_and_embed_exam_pdf_in_memory(
    job: Dict[str, Any],
    decrypted_questions: List[Dict[str, Any]],
    canonical_payload: Dict[str, Any],
    hmac_hex: Optional[str] = None,
    enable_text_watermark: Optional[bool] = None,
    validate_extraction: bool = True,
) -> Tuple[bytearray, str, Dict[str, Any]]:
    """
    End-to-end RAM PDF generation & fingerprint embedding:
      1. Computes Layer 3 spacing deltas (enabled by default unless turned off).
      2. Renders exam PDF in RAM via edge_node.paper_builder with reserved safe zones.
      3. Embeds Layer 1 QR + Layer 2 Geometric Watermark on every page.
      4. Optionally runs pre-release self-extraction validation.
      5. Computes SHA-256 of the finalized PDF bytes AFTER all modifications.
    """
    from edge_node import paper_builder as _pb
    from .fingerprint_validator import validate_embedded_pdf_bytes

    use_text_wm = is_experimental_text_watermark_enabled(enable_text_watermark)
    gap_deltas = (
        compute_question_gap_deltas(canonical_payload["fingerprint_id"], len(decrypted_questions))
        if use_text_wm
        else None
    )
    indent_deltas = (
        compute_question_indent_deltas(canonical_payload["fingerprint_id"], len(decrypted_questions))
        if use_text_wm
        else None
    )

    raw_pdf_buf = _pb.build_exam_pdf_in_memory(
        job,
        decrypted_questions,
        reserve_fingerprint_zones=True,
        question_gap_deltas=gap_deltas,
        question_indent_deltas=indent_deltas,
    )

    eff_hmac = hmac_hex or compute_payload_hmac(canonical_payload, secret=get_fingerprint_hmac_secret())
    final_bytes = embed_fingerprint_into_pdf_bytes(
        bytes(raw_pdf_buf),
        canonical_payload=canonical_payload,
        hmac_hex=eff_hmac,
    )
    # Wipe un-fingerprinted intermediate buffer
    raw_pdf_buf[:] = b"\x00" * len(raw_pdf_buf)

    validation_report: Dict[str, Any] = {"valid": True, "skipped": not validate_extraction}
    if validate_extraction:
        validation_report = validate_embedded_pdf_bytes(
            final_bytes,
            expected_fingerprint_id=str(canonical_payload["fingerprint_id"]),
            expected_batch_id=str(canonical_payload["batch_id"]),
        )
        if not validation_report.get("valid"):
            raise RuntimeError(
                f"Pre-release fingerprint self-validation failed: {validation_report}"
            )

    pdf_sha256 = hashlib.sha256(final_bytes).hexdigest()
    return bytearray(final_bytes), pdf_sha256, {
        **validation_report,
        "text_watermark_enabled": use_text_wm,
        "pdf_sha256": pdf_sha256,
    }
