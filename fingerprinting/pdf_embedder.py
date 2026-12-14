"""
fingerprinting/pdf_embedder.py
Integrates Layer 1 (QR), Layer 2 (Geometric Watermark), and optional Layer 3
(Experimental Text Watermark) directly into the SecureStamp PDF generation pipeline.
"""

import hashlib
from typing import Any, Dict, List, Optional, Tuple
import fitz

from .fingerprint_generator import (
    compute_payload_hmac,
    compute_question_payload_hmac,
    create_question_fingerprint_payload,
    get_fingerprint_hmac_secret,
)
from .geometric_watermark import (
    MM_TO_PT,
    QR_SIZE_MM,
    QR_X_MM,
    QR_Y_MM,
    draw_geometric_watermark_on_page,
    encode_question_v4_watermark_bits,
    encode_question_watermark_bits,
    encode_watermark_bits,
)
from .image_watermark import (
    draw_question_image_watermarks_on_page,
    encode_question_image_v5_bits,
)
from .payload_encoder import encode_qr_payload
from .qr_fingerprint import generate_qr_png_bytes
from .text_watermark import (
    compute_question_gap_deltas,
    compute_question_indent_deltas,
    compute_question_line_height_deltas,
    compute_word_spacing_bits,
    is_experimental_text_watermark_enabled,
)


def embed_fingerprint_into_pdf_bytes(
    pdf_bytes: bytes,
    canonical_payload: Dict[str, Any],
    hmac_hex: Optional[str] = None,
    page_question_entries: Optional[Dict[int, List[Dict[str, Any]]]] = None,
    coverage_report_out: Optional[List[Dict[str, Any]]] = None,
) -> bytes:
    """
    Embeds Layer 1 (top-right QR code + outer page-level geometric watermark)
    and Layer 2 (per-question distributed subtle geometric watermark) across every page.
    """
    if not pdf_bytes:
        raise ValueError("pdf_bytes cannot be empty.")

    eff_hmac = hmac_hex or compute_payload_hmac(canonical_payload, secret=get_fingerprint_hmac_secret())
    qr_str = encode_qr_payload(canonical_payload, eff_hmac)
    qr_png = generate_qr_png_bytes(qr_str, box_size=10, border=4)
    wm_bits = encode_watermark_bits(canonical_payload, eff_hmac)
    fallback_q_bits = encode_question_watermark_bits(canonical_payload, eff_hmac)

    qr_rect = fitz.Rect(
        QR_X_MM * MM_TO_PT,
        QR_Y_MM * MM_TO_PT,
        (QR_X_MM + QR_SIZE_MM) * MM_TO_PT,
        (QR_Y_MM + QR_SIZE_MM) * MM_TO_PT,
    )

    doc = fitz.open(stream=pdf_bytes, filetype="pdf")
    try:
        for pg_idx, page in enumerate(doc, start=1):
            page.insert_image(qr_rect, stream=qr_png, keep_proportion=True, overlay=True)
            entries = (page_question_entries or {}).get(pg_idx)
            draw_geometric_watermark_on_page(
                page,
                wm_bits,
                q_bits=fallback_q_bits,
                question_entries=entries,
                coverage_report_out=coverage_report_out,
            )
            draw_question_image_watermarks_on_page(
                page,
                question_entries=entries,
                coverage_report_out=coverage_report_out,
            )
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
    printer_id: str = "",
    exam_id: Optional[str] = None,
    db_path: Optional[str] = None,
    question_fingerprints: Optional[List[Dict[str, Any]]] = None,
    secret: Optional[bytes] = None,
) -> Tuple[bytearray, str, Dict[str, Any]]:
    """
    End-to-end RAM PDF generation & multi-layer fingerprint embedding:
      1. Optionally computes Layer 3 spacing deltas (disabled by default).
      2. Renders exam PDF in RAM via station_agent.paper_builder capturing question regions.
      3. Generates/reuses unique Question-Level fingerprints mapped to batch + job + question + printer.
      4. Embeds Layer 1 (QR + page-level grid) and Layer 2 (per-question microdots) on every page.
      5. Optionally runs pre-release self-extraction validation.
      6. Computes SHA-256 of the finalized PDF bytes AFTER all modifications.
    """
    from station_agent import paper_builder as _pb
    from .fingerprint_registry import get_or_create_question_fingerprints_for_batch
    from .fingerprint_validator import validate_embedded_pdf_bytes

    eff_secret = secret if secret is not None else get_fingerprint_hmac_secret()
    eff_hmac = hmac_hex or compute_payload_hmac(canonical_payload, secret=eff_secret)

    use_text_wm = is_experimental_text_watermark_enabled(enable_text_watermark)
    gap_deltas = (
        compute_question_gap_deltas(canonical_payload["fingerprint_id"], len(decrypted_questions), hmac_hex=eff_hmac)
        if use_text_wm
        else None
    )
    indent_deltas = (
        compute_question_indent_deltas(canonical_payload["fingerprint_id"], len(decrypted_questions), hmac_hex=eff_hmac)
        if use_text_wm
        else None
    )
    line_height_deltas = (
        compute_question_line_height_deltas(canonical_payload["fingerprint_id"], len(decrypted_questions), hmac_hex=eff_hmac)
        if use_text_wm
        else None
    )
    word_spacing_bits = (
        compute_word_spacing_bits(canonical_payload["fingerprint_id"], hmac_hex=eff_hmac)
        if use_text_wm
        else None
    )

    q_regions: List[Dict[str, Any]] = []
    raw_pdf_buf = _pb.build_exam_pdf_in_memory(
        job,
        decrypted_questions,
        reserve_fingerprint_zones=True,
        question_gap_deltas=gap_deltas,
        question_indent_deltas=indent_deltas,
        question_line_height_deltas=line_height_deltas,
        question_word_spacing_bits=word_spacing_bits,
        pattern_blueprint=job.get("pattern_blueprint") or job.get("blueprint"),
        rendered_regions_out=q_regions,
    )
    eff_exam_id = str(exam_id or job.get("exam_title") or job.get("job_id") or "").strip()

    q_specs = [
        {
            "question_id": reg["question_id"],
            "question_label": reg["question_label"],
            "question_sequence": reg["q_seq"],
        }
        for reg in q_regions
    ]
    if question_fingerprints is not None:
        qfp_records = question_fingerprints
    elif db_path:
        qfp_records = get_or_create_question_fingerprints_for_batch(
            batch_id=str(canonical_payload["batch_id"]),
            document_fingerprint_id=str(canonical_payload["fingerprint_id"]),
            job_id=str(canonical_payload["job_id"]),
            exam_id=eff_exam_id,
            printer_id=printer_id or "",
            question_specs=q_specs,
            secret=eff_secret,
            db_path=db_path,
        )
    else:
        qfp_records = []
        for spec in q_specs:
            qp = create_question_fingerprint_payload(
                exam_id=eff_exam_id,
                job_id=str(canonical_payload["job_id"]),
                batch_id=str(canonical_payload["batch_id"]),
                document_fingerprint_id=str(canonical_payload["fingerprint_id"]),
                question_id=spec["question_id"],
                question_label=spec["question_label"],
                printer_id=printer_id or "",
            )
            qfp_records.append({
                "question_fingerprint_id": qp["question_fingerprint_id"],
                "canonical_payload": qp,
                "hmac": compute_question_payload_hmac(qp, secret=eff_secret),
                "question_id": spec["question_id"],
                "question_label": spec["question_label"],
                "question_sequence": spec["question_sequence"],
                "status": "active",
            })

    page_q_entries: Dict[int, List[Dict[str, Any]]] = {}
    for idx, reg in enumerate(q_regions):
        if idx >= len(qfp_records):
            continue
        qfp_item = qfp_records[idx]
        q_hmac = qfp_item.get("hmac") or compute_question_payload_hmac(
            qfp_item["canonical_payload"], secret=eff_secret
        )
        q_v4_bits = encode_question_v4_watermark_bits(qfp_item["canonical_payload"], q_hmac)
        q_img_bits = encode_question_image_v5_bits(qfp_item["canonical_payload"], q_hmac)
        pg_num = int(reg["page"])
        page_q_entries.setdefault(pg_num, []).append({
            "q_seq": reg["q_seq"],
            "question_id": reg["question_id"],
            "question_label": reg["question_label"],
            "y_row_mm": reg.get("y_row_mm"),
            "y_mid_mm": reg["y_mid_mm"],
            "y_bot_mm": reg["y_bot_mm"],
            "x_l_mm": reg.get("x_l_mm"),
            "x_r_mm": reg.get("x_r_mm"),
            "col_index": reg.get("col_index", 0),
            "layout_mode": reg.get("layout_mode"),
            "q_bits": q_v4_bits,
            "q_img_bits": q_img_bits,
        })

    q_coverage: List[Dict[str, Any]] = []
    final_bytes = embed_fingerprint_into_pdf_bytes(
        bytes(raw_pdf_buf),
        canonical_payload=canonical_payload,
        hmac_hex=eff_hmac,
        page_question_entries=page_q_entries,
        coverage_report_out=q_coverage,
    )
    # Wipe un-fingerprinted intermediate buffer
    raw_pdf_buf[:] = b"\x00" * len(raw_pdf_buf)

    validation_report: Dict[str, Any] = {"valid": True, "skipped": not validate_extraction}
    if validate_extraction:
        expected_qfps = [str(item["question_fingerprint_id"]) for item in qfp_records]
        validation_report = validate_embedded_pdf_bytes(
            final_bytes,
            expected_fingerprint_id=str(canonical_payload["fingerprint_id"]),
            expected_batch_id=str(canonical_payload["batch_id"]),
            expected_question_fingerprint_ids=expected_qfps,
            secret=eff_secret,
            db_path=db_path,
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
        "question_fingerprints_count": len(qfp_records),
        "question_coverage": q_coverage,
        "question_coverage_complete": all(bool(item.get("coverage_achieved", True)) for item in q_coverage) if q_coverage else True,
        "question_fingerprints": [
            {
                "question_fingerprint_id": item["question_fingerprint_id"],
                "question_id": item.get("question_id"),
                "question_label": item.get("question_label"),
                "question_sequence": item.get("question_sequence"),
            }
            for item in qfp_records
        ],
    }
