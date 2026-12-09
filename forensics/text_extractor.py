"""
forensics/text_extractor.py
Stage C: Experimental dual-channel text-level layout steganography extractor.
Runs ONLY when explicitly enabled (disabled by default).
Extracts question-body horizontal micro-indent (+-0.55mm) and inter-question
vertical gap (+-0.45mm) from digital PDFs (PyMuPDF) and aligned raster scans/photos
without modifying any words, characters, punctuation, or examination content.
"""

import re
from typing import Any, Dict, List, Optional, Tuple
import cv2
import fitz
import numpy as np

from fingerprinting.geometric_watermark import CANON_H_PX, CANON_W_PX
from fingerprinting.text_watermark import TAG_BIT_COUNT, fingerprint_to_layout_bits
from .geometric_extractor import _align_to_canonical_a4

PT_TO_MM = 25.4 / 72.0
_Q_LABEL_RE = re.compile(r"^Q(\d+)\.$")


def _extract_pdf_layout_channels(pdf_bytes: bytes) -> Tuple[List[Tuple[int, float]], List[Tuple[int, float]]]:
    """
    Measures (q_num, body_indent_mm) and same-page (q_num, inter_question_gap_mm)
    from digital PDF text coordinates via PyMuPDF.
    """
    indents: List[Tuple[int, float]] = []
    gaps: List[Tuple[int, float]] = []

    doc = fitz.open(stream=pdf_bytes, filetype="pdf")
    try:
        for page in doc:
            page_dict = page.get_text("dict")
            lines_flat: List[Tuple[str, Tuple[float, float, float, float]]] = []
            for block in page_dict.get("blocks", []):
                for line in block.get("lines", []):
                    txt = "".join(span.get("text", "") for span in line.get("spans", [])).strip()
                    bbox = line.get("bbox")
                    if txt and bbox:
                        lines_flat.append((txt, tuple(float(v) * PT_TO_MM for v in bbox)))

            q_blocks: List[Tuple[int, float, float, float]] = []  # (q_num, label_x0, top_mm, bot_mm)
            cur_q: Optional[int] = None
            cur_label_x0: float = 0.0
            cur_top: float = 0.0
            cur_bot: float = 0.0
            got_first_body = False

            for txt, bbox in lines_flat:
                m = _Q_LABEL_RE.match(txt)
                if m:
                    if cur_q is not None:
                        q_blocks.append((cur_q, cur_label_x0, cur_top, cur_bot))
                    cur_q = int(m.group(1))
                    cur_label_x0 = bbox[0]
                    cur_top = bbox[1]
                    cur_bot = bbox[3]
                    got_first_body = False
                elif cur_q is not None:
                    if "-- ALL THE BEST --" in txt or txt.startswith("Page ") or "| SecureStamp" in txt:
                        q_blocks.append((cur_q, cur_label_x0, cur_top, cur_bot))
                        cur_q = None
                    elif txt.startswith("[") and txt.endswith("Marks]"):
                        continue
                    else:
                        if not got_first_body:
                            indent_mm = bbox[0] - cur_label_x0
                            if 8.0 <= indent_mm <= 16.0:
                                indents.append((cur_q, round(indent_mm, 3)))
                            got_first_body = True
                        cur_bot = max(cur_bot, bbox[3])

            if cur_q is not None:
                q_blocks.append((cur_q, cur_label_x0, cur_top, cur_bot))

            for idx in range(len(q_blocks) - 1):
                gap_mm = q_blocks[idx + 1][2] - q_blocks[idx][3]
                if 2.0 <= gap_mm <= 8.0:
                    gaps.append((q_blocks[idx][0], round(gap_mm, 3)))
    finally:
        doc.close()

    return indents, gaps


def _measure_indents_on_canonical_a4(canon_gray: np.ndarray, valid_mask: Optional[np.ndarray] = None) -> List[Tuple[int, float]]:
    """
    Locates Q{n}. ... [xx Marks] question header rows in canonical 2100x2970
    coordinates (10 px/mm) and measures (x_body - x_label) / 10.0 mm for each.
    Supports both inline (Q{n}. + text + [Marks] on row 1) and legacy 2-line layout.
    """
    # Invert dark text ink only (<175 ignores faint hidden micro-dots on paper background)
    _, inv = cv2.threshold(canon_gray, 175, 255, cv2.THRESH_BINARY_INV)
    if valid_mask is not None:
        inv[valid_mask == 0] = 0

    h, w = inv.shape[:2]
    q_col = np.sum(inv[:, 142:232] > 0, axis=1)
    mid_eroded = cv2.erode(inv[:, 285:1690], np.ones((1, 10), dtype=np.uint8))
    mid_col = np.sum(mid_eroded > 0, axis=1)
    marks_col = np.sum(inv[:, 1755:1960] > 0, axis=1)
    gap_l_col = np.sum(inv[:, 238:264] > 0, axis=1)
    gap_r_col = np.sum(inv[:, 1726:1752] > 0, axis=1)
    mid_raw = np.sum(inv[:, 285:1690] > 0, axis=1)

    legacy_row = (q_col >= 8) & (marks_col >= 8) & (mid_col <= 2)
    inline_row = (q_col >= 6) & (marks_col >= 6) & (gap_l_col <= 2) & (gap_r_col <= 2) & (mid_raw >= 10)
    header_row_flag = legacy_row | inline_row

    # Group contiguous rows into label bands (typically ~25-45 px tall)
    bands: List[Tuple[int, int]] = []
    start: Optional[int] = None
    for y in range(260, min(h - 150, 2740)):
        if header_row_flag[y]:
            if start is None:
                start = y
        else:
            if start is not None:
                if y - start >= 12:
                    bands.append((start, y))
                start = None
    if start is not None and (min(h - 150, 2740) - start) >= 12:
        bands.append((start, min(h - 150, 2740)))

    results: List[Tuple[int, float]] = []
    for q_idx, (y0, y1) in enumerate(bands, start=1):
        # Measure leftmost ink column of Q{n}. label
        lbl_proj = np.sum(inv[y0:y1, 140:230] > 0, axis=0)
        lbl_xs = np.where(lbl_proj >= 3)[0]
        if len(lbl_xs) == 0:
            continue
        x_label_px = 140 + int(lbl_xs[0])

        # Check inline body ink on same row first, else look directly below header row (legacy 2-line)
        inline_slice = inv[y0:y1, 260:1720]
        if int(np.sum(inline_slice > 0)) >= 20:
            body_xs = np.where(np.sum(inline_slice > 0, axis=0) >= 2)[0]
            if len(body_xs) == 0:
                continue
            x_body_px = 260 + int(body_xs[0])
        else:
            body_slice = inv[y1 + 8 : min(h - 50, y1 + 95), 240:1700]
            if body_slice.size == 0:
                continue
            row_ink = np.sum(body_slice > 0, axis=1)
            active_rows = np.where(row_ink >= 10)[0]
            if len(active_rows) == 0:
                continue
            by0 = int(active_rows[0])
            by1 = by0
            while by1 < len(row_ink) and row_ink[by1] >= 4:
                by1 += 1
            line_band = body_slice[by0 : max(by0 + 1, by1), :]
            body_xs = np.where(np.sum(line_band > 0, axis=0) >= 2)[0]
            if len(body_xs) == 0:
                continue
            x_body_px = 240 + int(body_xs[0])

        indent_mm = (x_body_px - x_label_px) / 10.0
        if 9.0 <= indent_mm <= 15.0:
            results.append((q_idx, round(float(indent_mm), 3)))

    return results


def _measure_indents_crop_relative(gray: np.ndarray) -> List[Tuple[int, float]]:
    """
    Crop-invariant question-row indent scanner for trimmed or landscape screenshots
    that contain multiple questions (Q1..Qn) without full outer A4 page borders.
    Scales horizontal measurements dynamically from the Q{n}. <-> [xx Marks] span (178mm).
    """
    _, inv = cv2.threshold(gray, 175, 255, cv2.THRESH_BINARY_INV)
    h, w = inv.shape[:2]
    ys_ink = np.where(np.sum(inv > 0, axis=1) >= 6)[0]
    if len(ys_ink) < 20:
        return []

    xs_row_min: List[int] = []
    xs_row_max: List[int] = []
    for y in ys_ink:
        xs = np.where(inv[y] > 0)[0]
        if len(xs) >= 2 and (xs[-1] - xs[0]) > 0.45 * w:
            xs_row_min.append(int(xs[0]))
            xs_row_max.append(int(xs[-1]))
    if len(xs_row_min) < 5:
        return []

    x_min = float(np.percentile(xs_row_min, 5))
    x_max = float(np.percentile(xs_row_max, 95))
    span_px = x_max - x_min
    if span_px < 200.0:
        return []
    s = span_px / 178.0
    if s < 2.0:
        return []

    lx0, lx1 = max(0, int(x_min - 3.0 * s)), min(w, int(x_min + 9.0 * s))
    mx0, mx1 = max(0, int(x_min + 14.0 * s)), min(w, int(x_max - 26.0 * s))
    rx0, rx1 = max(0, int(x_max - 24.0 * s)), min(w, int(x_max + 4.0 * s))
    gl0, gl1 = max(0, int(x_min + 7.8 * s)), min(w, int(x_min + 10.4 * s))
    gr0, gr1 = max(0, int(x_max - 21.4 * s)), min(w, int(x_max - 18.8 * s))
    if mx1 <= mx0 or rx1 <= rx0 or lx1 <= lx0 or gl1 <= gl0 or gr1 <= gr0:
        return []

    q_col = np.sum(inv[:, lx0:lx1] > 0, axis=1)
    k_er = max(3, int(round(1.0 * s)))
    mid_col = np.sum(cv2.erode(inv[:, mx0:mx1], np.ones((1, k_er), dtype=np.uint8)) > 0, axis=1)
    mid_raw = np.sum(inv[:, mx0:mx1] > 0, axis=1)
    marks_col = np.sum(inv[:, rx0:rx1] > 0, axis=1)
    gap_l_col = np.sum(inv[:, gl0:gl1] > 0, axis=1)
    gap_r_col = np.sum(inv[:, gr0:gr1] > 0, axis=1)
    min_ink = max(3, int(round(0.8 * s)))
    gap_tol = max(1, int(0.2 * s))

    legacy_row = (q_col >= min_ink) & (marks_col >= min_ink) & (mid_col <= gap_tol)
    inline_row = (q_col >= min_ink) & (marks_col >= min_ink) & (gap_l_col <= gap_tol) & (gap_r_col <= gap_tol) & (mid_raw >= max(6, int(1.5 * s)))
    header_row_flag = legacy_row | inline_row

    bands: List[Tuple[int, int]] = []
    start: Optional[int] = None
    min_bh = max(5, int(round(1.0 * s)))
    for y in range(h):
        if header_row_flag[y]:
            if start is None:
                start = y
        elif start is not None:
            if y - start >= min_bh:
                bands.append((start, y))
            start = None
    if start is not None and (h - start) >= min_bh:
        bands.append((start, h))

    results: List[Tuple[int, float]] = []
    for q_idx, (y0, y1) in enumerate(bands, start=1):
        lbl_xs = np.where(np.sum(inv[y0:y1, lx0:lx1] > 0, axis=0) >= max(2, int(0.3 * s)))[0]
        if len(lbl_xs) == 0:
            continue
        x_label_px = lx0 + int(lbl_xs[0])

        bx0 = min(w, int(x_label_px + 9.5 * s))
        bx1 = min(w, int(x_max - 20.0 * s))
        inline_slice = inv[y0:y1, bx0:bx1] if bx1 > bx0 else np.empty((0, 0), dtype=np.uint8)
        if inline_slice.size > 0 and int(np.sum(inline_slice > 0)) >= max(8, int(2.0 * s)):
            body_xs = np.where(np.sum(inline_slice > 0, axis=0) >= max(1, int(0.2 * s)))[0]
            if len(body_xs) == 0:
                continue
            x_body_px = bx0 + int(body_xs[0])
        else:
            bx0_leg = min(w, int(x_label_px + 7.0 * s))
            bx1_leg = min(w, int(x_max - 8.0 * s))
            by_a = min(h, y1 + max(2, int(round(0.7 * s))))
            by_b = min(h, y1 + int(round(9.5 * s)))
            body_slice = inv[by_a:by_b, bx0_leg:bx1_leg]
            if body_slice.size == 0:
                continue

            row_ink = np.sum(body_slice > 0, axis=1)
            active_rows = np.where(row_ink >= max(4, int(s)))[0]
            if len(active_rows) == 0:
                continue
            by0 = int(active_rows[0])
            by1 = by0
            while by1 < len(row_ink) and row_ink[by1] >= max(2, int(0.4 * s)):
                by1 += 1
            body_xs = np.where(np.sum(body_slice[by0 : max(by0 + 1, by1), :] > 0, axis=0) >= max(1, int(0.2 * s)))[0]
            if len(body_xs) == 0:
                continue
            x_body_px = bx0_leg + int(body_xs[0])

        indent_mm = (x_body_px - x_label_px) / s
        if 8.5 <= indent_mm <= 15.5:
            results.append((q_idx, round(float(indent_mm), 3)))
    return results


def _extract_raster_indents(bgr: np.ndarray, warped_a4_bgr: Optional[np.ndarray] = None) -> List[Tuple[int, float]]:
    """Finds best canonical A4 alignment (or crop-relative span) and measures question-body micro-indents."""
    candidates: List[np.ndarray] = []
    if warped_a4_bgr is not None:
        candidates.append(cv2.cvtColor(warped_a4_bgr, cv2.COLOR_BGR2GRAY))
    raw_gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY) if bgr.ndim == 3 else bgr
    candidates.append(raw_gray)

    best: List[Tuple[int, float]] = []
    for gray in candidates:
        for align_name, canon, mask in _align_to_canonical_a4(gray):
            # Prefer fiducial/homography/top2 alignments over raw direct stretch on cropped images
            if gray.shape[0] < gray.shape[1] and align_name.startswith("direct_"):
                continue
            indents = _measure_indents_on_canonical_a4(canon, valid_mask=mask)
            if len(indents) > len(best):
                best = indents
            if len(best) >= 4 and (max(v for _, v in best) - min(v for _, v in best)) >= 0.45:
                return best

    # Fallback for cropped multi-question screenshots where A4 margins/fiducials were trimmed
    if len(best) < 3:
        for g_src in (raw_gray, cv2.rotate(raw_gray, cv2.ROTATE_180)):
            rel_indents = _measure_indents_crop_relative(g_src)
            if len(rel_indents) > len(best):
                best = rel_indents
            if len(best) >= 4 and (max(v for _, v in best) - min(v for _, v in best)) >= 0.45:
                return best
    return best


def extract_text_watermark_from_pdf(
    pdf_bytes: Optional[bytes],
    expected_fingerprint_id: Optional[str] = None,
    enabled: bool = False,
    fallback_image_bgr: Optional[np.ndarray] = None,
    warped_a4_bgr: Optional[np.ndarray] = None,
) -> Dict[str, Any]:
    """
    Extracts Layer 3 experimental micro-indent & vertical spacing watermark
    from digital PDFs or aligned raster scans/screenshots when enabled.
    """
    if not enabled:
        return {
            "layer_type": "text",
            "status": "SKIPPED",
            "reason": "Disabled by default (experimental). Enable the Layer 3 checkbox and print with ENABLE_EXPERIMENTAL_TEXT_WATERMARK=1 to test.",
            "recovered_bits": [],
            "matched": None,
        }

    # 1. Digital PDF path (dual channel: horizontal micro-indent + vertical gap)
    if pdf_bytes:
        indents, gaps = _extract_pdf_layout_channels(pdf_bytes)
        if len(indents) < 3 and len(gaps) < 3:
            return {
                "layer_type": "text",
                "status": "FAILED",
                "reason": f"Insufficient question blocks ({len(indents)} indents, {len(gaps)} gaps) to measure layout modulation.",
                "recovered_bits": [],
                "matched": False,
            }

        indent_vals = [v for _, v in indents]
        gap_vals = [v for _, v in gaps]
        indent_spread = (max(indent_vals) - min(indent_vals)) if len(indent_vals) >= 2 else 0.0
        gap_spread = (max(gap_vals) - min(gap_vals)) if len(gap_vals) >= 2 else 0.0

        if indent_spread < 0.40 and gap_spread < 0.35:
            return {
                "layer_type": "text",
                "status": "FAILED",
                "reason": "Uniform question layout observed (12.0mm indent / 4.0mm gap); paper was printed without Layer 3 enabled.",
                "recovered_bits": [],
                "question_blocks_observed": max(len(indents), len(gaps)),
                "matched": False,
            }

        recovered_pairs: List[Tuple[int, int]] = []  # (bit_index, bit_val)
        indent_mid = 0.5 * (min(indent_vals) + max(indent_vals)) if indent_vals else 12.0
        gap_mid = 0.5 * (min(gap_vals) + max(gap_vals)) if gap_vals else 4.0
        for q_num, ind_val in indents:
            if indent_spread >= 0.40:
                recovered_pairs.append(((q_num - 1) % TAG_BIT_COUNT, 1 if ind_val > indent_mid else 0))
        for q_num, gap_val in gaps:
            if gap_spread >= 0.35:
                recovered_pairs.append(((q_num - 1 + 8) % TAG_BIT_COUNT, 1 if gap_val > gap_mid else 0))

        if expected_fingerprint_id and recovered_pairs:
            expected_bits = fingerprint_to_layout_bits(expected_fingerprint_id, TAG_BIT_COUNT)
            matches = sum(1 for bit_idx, b in recovered_pairs if b == expected_bits[bit_idx])
            ratio = matches / len(recovered_pairs)
            ok = ratio >= 0.85
            return {
                "layer_type": "text",
                "status": "SUCCESS" if ok else "FAILED",
                "reason": (
                    f"Matched {matches}/{len(recovered_pairs)} dual-channel layout bits ({ratio*100:.0f}%) across {len(indents)} question(s)."
                    if ok
                    else f"Layout spacing modulation mismatch ({matches}/{len(recovered_pairs)} bits matched)."
                ),
                "recovered_bits": [b for _, b in recovered_pairs],
                "question_blocks_observed": len(indents),
                "matched": ok,
            }

        return {
            "layer_type": "text",
            "status": "PARTIAL",
            "reason": f"Measured {len(recovered_pairs)} modulated layout signals; awaiting matched fingerprint ID to verify.",
            "recovered_bits": [b for _, b in recovered_pairs],
            "question_blocks_observed": len(indents),
            "matched": None,
        }

    # 2. Raster Image / Screenshot / Scan path (horizontal micro-indent channel)
    if fallback_image_bgr is not None:
        indents = _extract_raster_indents(fallback_image_bgr, warped_a4_bgr=warped_a4_bgr)
        if len(indents) < 3:
            return {
                "layer_type": "text",
                "status": "FAILED",
                "reason": f"Detected {len(indents)} aligned question block(s) in raster image (need >=3 for layout steganography).",
                "recovered_bits": [],
                "question_blocks_observed": len(indents),
                "matched": False,
            }

        vals = [v for _, v in indents]
        spread = max(vals) - min(vals)
        if spread < 0.40:
            return {
                "layer_type": "text",
                "status": "FAILED",
                "reason": f"Uniform question indent observed across {len(indents)} question(s) ({min(vals):.2f}..{max(vals):.2f}mm); Layer 3 was not embedded during printing.",
                "recovered_bits": [],
                "question_blocks_observed": len(indents),
                "matched": False,
            }

        mid = 0.5 * (min(vals) + max(vals))
        recovered_bits = [(q_num, 1 if v > mid else 0) for q_num, v in indents]

        if expected_fingerprint_id:
            expected_bits = fingerprint_to_layout_bits(expected_fingerprint_id, TAG_BIT_COUNT)
            matches = sum(1 for q_num, b in recovered_bits if b == expected_bits[(q_num - 1) % TAG_BIT_COUNT])
            ratio = matches / len(recovered_bits)
            ok = ratio >= 0.80
            return {
                "layer_type": "text",
                "status": "SUCCESS" if ok else "FAILED",
                "reason": (
                    f"Recovered micro-indent steganography from raster image: matched {matches}/{len(recovered_bits)} question bits ({ratio*100:.0f}%)."
                    if ok
                    else f"Raster micro-indent mismatch ({matches}/{len(recovered_bits)} bits matched)."
                ),
                "recovered_bits": [b for _, b in recovered_bits],
                "question_blocks_observed": len(indents),
                "matched": ok,
            }

        return {
            "layer_type": "text",
            "status": "PARTIAL",
            "reason": f"Detected micro-indent modulation across {len(indents)} question(s) in raster image.",
            "recovered_bits": [b for _, b in recovered_bits],
            "question_blocks_observed": len(indents),
            "matched": None,
        }

    return {
        "layer_type": "text",
        "status": "FAILED",
        "reason": "No PDF or image content available for text spacing extraction.",
        "recovered_bits": [],
        "matched": False,
    }
