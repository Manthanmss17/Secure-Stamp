"""
forensics/text_extractor.py
Stage C: Dual-channel text-level steganography extractor (Word Spacing + Line Spacing & Layout).
Supports digital PDFs (PyMuPDF exact geometry) and aligned raster scans/screenshots/photos.
Never modifies question wording, characters, punctuation, equations, marks, or diagrams.
Reports honest per-channel states: VERIFIED / FAILED / NOT_ENABLED / NOT_RECOVERABLE / NOT_PRESENT.
"""

import re
from typing import Any, Dict, List, Optional, Tuple
import cv2
import fitz
import numpy as np

from fingerprinting.fingerprint_generator import compute_payload_hmac, verify_payload_hmac
from fingerprinting.fingerprint_registry import DEFAULT_DB_PATH, get_fingerprint_by_id, list_active_fingerprints
from fingerprinting.geometric_watermark import CANON_H_PX, CANON_W_PX
from fingerprinting.text_watermark import (
    LINE_TAG_BITS,
    TAG_BIT_COUNT,
    WORD_TAG_BITS,
    compute_line_spacing_bits,
    compute_word_spacing_bits,
    decode_sec12_8_soft,
    fingerprint_to_layout_bits,
)
from .geometric_extractor import _align_to_canonical_a4, _strip_border_lines

PT_TO_MM = 25.4 / 72.0
_Q_LABEL_RE = re.compile(r"^(?:Q\.?\s*\d+\.?|[a-zA-Z]\)|[A-Z]\.?|\(\s*[a-zA-Z0-9]+\s*\))$", re.IGNORECASE)
_MARKS_TOKEN_RE = re.compile(r"^\[?\d{1,3}\s*(?:M|Marks?)\]?$", re.IGNORECASE)


def _is_non_question_banner(line_txt: str) -> bool:
    t = line_txt.strip()
    if not t:
        return True
    upper = t.upper()
    if upper.startswith("SECTION") or "-- ALL THE BEST --" in upper or "| SECURESTAMP" in upper:
        return True
    if re.match(r"^PAGE\s+\d+$", upper) or upper.startswith("Q.NO") or upper.startswith("QP CODE"):
        return True
    return False


def _merge_two_column_blocks(
    col0_blocks: List[Dict[str, Any]],
    col1_blocks: List[Dict[str, Any]],
    pair_tol: float,
) -> List[Tuple[int, Dict[str, Any]]]:
    """
    Merges left (col 0) and right (col 1) TWO_COLUMN question blocks in strict horizontal
    pair order, preventing float-rounding or slight camera tilt from swapping row peers.
    """
    ordered: List[Tuple[int, Dict[str, Any]]] = []
    i0, i1 = 0, 0
    n0, n1 = len(col0_blocks), len(col1_blocks)
    while i0 < n0 and i1 < n1:
        t0 = float(col0_blocks[i0]["top"])
        t1 = float(col1_blocks[i1]["top"])
        if abs(t0 - t1) <= pair_tol:
            ordered.append((0, col0_blocks[i0]))
            ordered.append((1, col1_blocks[i1]))
            i0 += 1
            i1 += 1
        elif t0 < t1:
            ordered.append((0, col0_blocks[i0]))
            i0 += 1
        else:
            ordered.append((1, col1_blocks[i1]))
            i1 += 1
    while i0 < n0:
        ordered.append((0, col0_blocks[i0]))
        i0 += 1
    while i1 < n1:
        ordered.append((1, col1_blocks[i1]))
        i1 += 1
    return ordered


def _parse_pdf_column_blocks(
    words_mm: List[Tuple[float, float, float, float, str]],
    lbl_max_x: float,
    body_max_x: float,
    cont_min_x: float,
) -> List[Dict[str, Any]]:
    """Groups PDF word boxes inside one layout column into question blocks with per-line L-R word-gap diffs."""
    lines_by_y: Dict[int, List[Tuple[float, float, float, float, str]]] = {}
    for x0, x1, y0, y1, txt in words_mm:
        y_key = int(round(y0 * 1.4))
        lines_by_y.setdefault(y_key, []).append((x0, x1, y0, y1, txt))

    blocks: List[Dict[str, Any]] = []
    cur: Optional[Dict[str, Any]] = None

    for yk in sorted(lines_by_y.keys()):
        row_words = sorted(lines_by_y[yk], key=lambda t: t[0])
        full_txt = " ".join(w[4] for w in row_words).strip()
        if _is_non_question_banner(full_txt):
            if cur is not None:
                blocks.append(cur)
                cur = None
            continue

        first_w = row_words[0]
        is_q_start = bool(_Q_LABEL_RE.match(first_w[4])) and first_w[0] <= lbl_max_x
        if is_q_start:
            if cur is not None:
                blocks.append(cur)
            cur = {
                "lbl_x0": first_w[0],
                "top": first_w[2],
                "bot": first_w[3],
                "y0_list": [],
                "got_body": False,
                "indent_mm": None,
                "line_diffs": [],
            }
            body_words = [
                w for w in row_words[1:]
                if w[0] >= first_w[0] + 6.5 and w[0] <= body_max_x and not w[4].startswith("[") and not w[4].endswith("Marks]")
            ]
        elif cur is not None:
            body_words = [
                w for w in row_words
                if cont_min_x <= w[0] <= body_max_x and not w[4].startswith("[") and not w[4].endswith("Marks]")
            ]
        else:
            continue

        if not body_words:
            continue

        line_top = min(w[2] for w in body_words)
        line_bot = max(w[3] for w in body_words)
        cur["top"] = min(cur["top"], line_top)
        cur["bot"] = max(cur["bot"], line_bot)
        cur["y0_list"].append(line_top)

        if not cur["got_body"]:
            indent_mm = body_words[0][0] - cur["lbl_x0"]
            if 8.0 <= indent_mm <= 18.0:
                cur["indent_mm"] = round(indent_mm, 3)
            cur["got_body"] = True

        diff_val: Optional[float] = None
        if len(body_words) >= 3:
            lgaps = [round(wb[0] - wa[1], 3) for wa, wb in zip(body_words, body_words[1:]) if 0.28 <= (wb[0] - wa[1]) <= 4.80]
            if len(lgaps) >= 2:
                half = len(lgaps) // 2
                diff_val = round(float(np.median(lgaps[:half]) - np.median(lgaps[-half:])), 3)
        cur["line_diffs"].append(diff_val)

    if cur is not None:
        blocks.append(cur)
    return blocks


def _extract_pdf_dual_channels(pdf_bytes: bytes) -> Dict[str, Any]:
    """
    Extracts exact digital PDF measurements for:
      - Word Spacing (within-question inter-word horizontal gaps in mm)
      - Line Spacing & Layout (wrapped line-height baseline steps, inter-question vertical gaps, micro-indents)
    Supports both single-column and TWO_COLUMN layouts.
    """
    word_gaps: List[Tuple[int, float]] = []  # (slot_idx, gap_mm)
    line_steps: List[Tuple[int, float]] = []  # (q_idx_0, step_mm)
    inter_gaps: List[Tuple[int, float]] = []  # (q_idx_0, gap_mm)
    indents: List[Tuple[int, float]] = []  # (q_idx_0, indent_mm)

    doc = fitz.open(stream=pdf_bytes, filetype="pdf")
    try:
        global_gap_cursor = 0
        global_q_idx = 0
        for page in doc:
            words_raw = page.get_text("words")
            words_mm: List[Tuple[float, float, float, float, str]] = []
            right_q_labels = 0
            for w in words_raw:
                x0, y0 = float(w[0]) * PT_TO_MM, float(w[1]) * PT_TO_MM
                x1, y1, txt = float(w[2]) * PT_TO_MM, float(w[3]) * PT_TO_MM, str(w[4])
                if y0 < 80.0 or y0 > 272.0:
                    continue
                words_mm.append((x0, x1, y0, y1, txt))
                if 104.0 <= x0 <= 122.0 and _Q_LABEL_RE.match(txt):
                    right_q_labels += 1

            is_two_col = right_q_labels >= 2
            if is_two_col:
                col0_blocks = _parse_pdf_column_blocks([w for w in words_mm if w[0] < 104.0], 26.0, 85.5, 21.5)
                col1_blocks = _parse_pdf_column_blocks([w for w in words_mm if w[0] >= 104.0], 122.0, 180.5, 116.5)
                ordered = _merge_two_column_blocks(col0_blocks, col1_blocks, pair_tol=12.0)
            else:
                col0_blocks = _parse_pdf_column_blocks(words_mm, 26.0, 174.5, 22.0)
                ordered = [(0, b) for b in col0_blocks]

            assigned: List[Tuple[int, int, Dict[str, Any]]] = []
            for col_idx, blk in ordered:
                q_i = global_q_idx
                global_q_idx += 1
                if blk["indent_mm"] is not None:
                    indents.append((q_i, blk["indent_mm"]))
                for dv in blk["line_diffs"]:
                    if dv is not None:
                        word_gaps.append((global_gap_cursor, dv))
                        global_gap_cursor += 1
                for ya, yb in zip(blk["y0_list"], blk["y0_list"][1:]):
                    step_m = yb - ya
                    if 4.2 <= step_m <= 6.3:
                        line_steps.append((q_i, round(step_m, 3)))
                assigned.append((col_idx, q_i, blk))

            if not is_two_col:
                for idx in range(len(assigned) - 1):
                    _, q_i, b0 = assigned[idx]
                    _, _, b1 = assigned[idx + 1]
                    gap_m = b1["top"] - b0["bot"]
                    if 2.0 <= gap_m <= 7.8:
                        inter_gaps.append((q_i, round(gap_m, 3)))
    finally:
        doc.close()

    return {
        "word_gaps": word_gaps,
        "line_steps": line_steps,
        "inter_gaps": inter_gaps,
        "indents": indents,
        "question_count": global_q_idx,
    }


def _binarize_illumination_safe(canon_g: np.ndarray, mask: Optional[np.ndarray]) -> np.ndarray:
    """Threshold black text strokes while excluding QGEO dots (diff~41) and QIMG patches (diff~16)."""
    bg = cv2.GaussianBlur(canon_g, (0, 0), 14.0)
    bg_diff = cv2.subtract(bg, canon_g)
    mean_val = float(np.mean(canon_g))
    if mean_val < 208.0:
        _, inv_diff = cv2.threshold(bg_diff, 48, 255, cv2.THRESH_BINARY)
        inv_adapt = cv2.adaptiveThreshold(
            canon_g, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C, cv2.THRESH_BINARY_INV, 31, 18
        )
        inv = cv2.bitwise_and(inv_adapt, inv_diff)
    else:
        _, inv = cv2.threshold(canon_g, 168, 255, cv2.THRESH_BINARY_INV)
    if mask is not None:
        inv[mask == 0] = 0
    return inv


def _estimate_band_baseline(band_ink: np.ndarray, y0: int, y1: int) -> float:
    """Estimates typographic x-height baseline row inside [y0..y1] to avoid ascender/descender bias."""
    if band_ink.size == 0:
        return 0.5 * (y0 + y1)
    rp = np.sum(band_ink, axis=1).astype(np.float32)
    pk = float(np.max(rp)) if len(rp) > 0 else 0.0
    if pk > 0.0:
        core = np.where(rp >= 0.42 * pk)[0]
        if len(core) >= 3:
            return float(y0) + float(core[-1])
    return 0.5 * (y0 + y1)


def _scan_raster_column_blocks(
    inv_c: np.ndarray,
    body_x0: int,
    body_x1: int,
    lbl_x0_def: int,
    lbl_x1_def: int,
    marks_x0: int,
    marks_x1: int,
) -> Dict[str, Any]:
    """Scans one horizontal column slice of a canonical (2100x2970) binarized page for text stego channels."""
    body_w = body_x1 - body_x0
    body_proj = np.sum(inv_c[845:2675, body_x0:body_x1] > 0, axis=1)
    min_row_ink = 16 if body_w < 800 else 24
    row_ink_thresh = max(min_row_ink, int(0.08 * float(np.max(body_proj)))) if len(body_proj) > 0 else min_row_ink
    bands: List[Tuple[int, int]] = []
    st: Optional[int] = None
    for off, val in enumerate(body_proj):
        yy = 845 + off
        if val >= row_ink_thresh:
            if st is None:
                st = yy
        elif st is not None:
            if yy - st >= 10:
                bands.append((st, yy))
            st = None
    if st is not None and (2675 - st) >= 10:
        bands.append((st, 2675))

    if not bands:
        return {"blocks": [], "within_line_spread": 0.0}

    band_heights = [b1 - b0 for b0, b1 in bands]
    if float(np.median(band_heights)) > 52.0 or len(bands) > 75:
        return {"blocks": [], "within_line_spread": 0.0}

    lbl_search_x0 = max(120, lbl_x0_def - 4)
    lbl_search_x1 = min(1980, lbl_x1_def + 2)
    lbl_col_proj = np.sum(inv_c[845:2675, lbl_search_x0:lbl_search_x1] > 0, axis=0)
    active_lbl_cols = np.where(lbl_col_proj >= 14)[0]
    if len(active_lbl_cols) >= 5:
        lx0 = max(lbl_search_x0, lbl_search_x0 + int(active_lbl_cols[0]) - 4)
        lx1 = min(lbl_search_x1, max(lx0 + 45, lbl_search_x0 + int(active_lbl_cols[-1]) + 4))
    else:
        lx0, lx1 = lbl_x0_def, lbl_x1_def

    page_has_marks_col = any(
        int(np.sum(inv_c[y0:y1, marks_x0:marks_x1] > 0)) >= 12
        and len(np.where(np.sum(inv_c[y0:y1, lx0:lx1] > 0, axis=0) >= 3)[0]) >= 4
        for y0, y1 in bands
    )

    banner_x0 = body_x0 + int(0.20 * body_w)
    banner_x1 = body_x0 + int(0.267 * body_w)
    blocks: List[Dict[str, Any]] = []
    cur_q: Optional[Dict[str, Any]] = None

    for y0, y1 in bands:
        if (y1 - y0) > 65:
            continue
        lbl_slice = inv_c[y0:y1, lx0:lx1]
        lbl_xs = np.where(np.sum(lbl_slice > 0, axis=0) >= 3)[0]
        body_xs_all = np.where(np.sum(inv_c[y0:y1, body_x0:body_x1] > 0, axis=0) >= 2)[0]
        has_lbl_raw = len(lbl_xs) >= 4
        has_marks = int(np.sum(inv_c[y0:y1, marks_x0:marks_x1] > 0)) >= 12
        if cur_q is None and page_has_marks_col and has_lbl_raw and not has_marks:
            continue
        has_lbl = (has_lbl_raw and has_marks) if page_has_marks_col else has_lbl_raw
        if not has_lbl and len(body_xs_all) > 0 and (body_x0 + int(body_xs_all[0])) > banner_x0 and cur_q is None:
            continue
        if len(body_xs_all) > 0 and (body_x0 + int(body_xs_all[0])) > banner_x1 and not has_lbl:
            if cur_q is not None:
                blocks.append(cur_q)
                cur_q = None
            continue

        line_band_ink = inv_c[y0:y1, body_x0:body_x1] > 0
        ym = _estimate_band_baseline(line_band_ink, y0, y1)
        indent_mm = None
        if has_lbl:
            if cur_q is not None:
                blocks.append(cur_q)
            if len(body_xs_all) > 0:
                cand_ind = ((body_x0 + int(body_xs_all[0])) - (lx0 + int(lbl_xs[0]))) / 10.0
                if 8.0 <= cand_ind <= 17.5:
                    indent_mm = round(float(cand_ind), 3)
            cur_q = {"top": float(y0), "bot": float(y1), "ym_list": [ym], "indent": indent_mm, "line_diffs": []}
        elif cur_q is not None:
            cur_q["bot"] = max(cur_q["bot"], float(y1))
            cur_q["ym_list"].append(ym)
        else:
            continue

        # Require >= 5px (0.50mm) so intra-glyph letter gaps (~3-4px) never pollute inter-word gaps
        tall_y0, tall_y1 = max(845, y0 - 8), min(2675, y1 + 8)
        ext_col_counts = np.sum(inv_c[tall_y0:tall_y1, body_x0:body_x1] > 0, axis=0)
        is_vert_rule = ext_col_counts >= max(18, (y1 - y0) + 6)
        col_ink = np.sum(line_band_ink, axis=0) >= 1
        col_ink[is_vert_rule] = False
        ones = np.where(col_ink)[0]
        diff_val: Optional[float] = None
        if len(ones) >= 20:
            span_px = int(ones[-1] - ones[0])
            lgaps_px: List[int] = []
            run0 = 0
            for v in col_ink[ones[0] : ones[-1] + 1]:
                if not v:
                    run0 += 1
                else:
                    if 5 <= run0 <= 48:
                        lgaps_px.append(run0)
                    run0 = 0
            n_real_6px = sum(1 for gp in lgaps_px if gp >= 6)
            has_wide_space = bool(lgaps_px) and max(lgaps_px) >= 7
            # Exclude 1-word / 2-word tail lines that lack >= 2 real inter-word spaces (or <36% width without >=3 spaces)
            if (
                len(lgaps_px) >= 2
                and has_wide_space
                and (n_real_6px >= 3 or (n_real_6px >= 2 and span_px >= int(0.36 * body_w)) or span_px >= int(0.45 * body_w))
            ):
                lgaps = [round(gp / 10.0, 2) for gp in lgaps_px]
                half = len(lgaps) // 2
                diff_val = round(float(np.median(lgaps[:half]) - np.median(lgaps[-half:])), 3)
        cur_q["line_diffs"].append(diff_val)

    if cur_q is not None:
        blocks.append(cur_q)
    return {"blocks": blocks, "within_line_spread": 0.0}


def _scan_raster_canon_dual(canon_g: np.ndarray, mask: Optional[np.ndarray]) -> Dict[str, Any]:
    """Scans one canonical A4 raster candidate (supports 1-column and TWO_COLUMN papers)."""
    inv = _binarize_illumination_safe(canon_g, mask)
    inv_c = _strip_border_lines(inv)

    # Detect TWO_COLUMN paper: central gutter (1035..1075) sparse relative to body ink + discrete right Q-labels
    body_active_rows = int(np.sum(np.sum(inv_c[845:2675, 250:855] > 0, axis=1) >= 16))
    gutter_row_ink = np.sum(inv_c[845:2675, 1035:1075] > 0, axis=1)
    gutter_busy_rows = int(np.sum(gutter_row_ink >= 6))
    gutter_ratio = gutter_busy_rows / max(1, body_active_rows)
    right_lbl_rows = np.sum(inv_c[845:2675, 1095:1185] > 0, axis=1) >= 4
    right_lbl_clusters = 0
    in_rc = False
    for flg in right_lbl_rows:
        if flg and not in_rc:
            right_lbl_clusters += 1
            in_rc = True
        elif not flg:
            in_rc = False

    is_two_col = (body_active_rows >= 40) and (gutter_ratio <= 0.22) and (right_lbl_clusters >= 2)
    word_gaps: List[Tuple[int, float]] = []
    line_steps: List[Tuple[int, float]] = []
    inter_gaps: List[Tuple[int, float]] = []
    indents: List[Tuple[int, float]] = []
    q_blocks_final: List[Tuple[int, Dict[str, Any]]] = []

    if is_two_col:
        c0 = _scan_raster_column_blocks(inv_c, 250, 855, 145, 235, 856, 1005)["blocks"]
        c1 = _scan_raster_column_blocks(inv_c, 1200, 1805, 1095, 1190, 1806, 1960)["blocks"]
        q_blocks_final = _merge_two_column_blocks(c0, c1, pair_tol=120.0)
    else:
        c0 = _scan_raster_column_blocks(inv_c, 255, 1735, 142, 226, 1745, 1965)["blocks"]
        q_blocks_final = [(0, b) for b in c0]

    gap_cursor = 0
    for qi, (_col_idx, blk) in enumerate(q_blocks_final):
        if blk["indent"] is not None:
            indents.append((qi, blk["indent"]))
        for dv in blk["line_diffs"]:
            if dv is not None:
                word_gaps.append((gap_cursor, dv))
                gap_cursor += 1
        ym_list = blk["ym_list"]
        for ya, yb in zip(ym_list, ym_list[1:]):
            st_mm = (yb - ya) / 10.0
            if 4.0 <= st_mm <= 6.5:
                line_steps.append((qi, round(st_mm, 2)))

    if not is_two_col:
        for idx in range(len(q_blocks_final) - 1):
            b0 = q_blocks_final[idx][1]
            b1 = q_blocks_final[idx + 1][1]
            g_mm = (b1["top"] - b0["bot"]) / 10.0
            if 2.0 <= g_mm <= 9.2:
                inter_gaps.append((idx, round(g_mm, 2)))

    is_bot_cropped_mask = False
    if mask is not None:
        ys_v = np.where(np.any(mask[845:2675, 250:1750] > 0, axis=1))[0]
        if len(ys_v) > 0 and (845 + int(ys_v[0])) >= 1050:
            is_bot_cropped_mask = True

    return {
        "word_gaps": word_gaps,
        "within_line_spread": 0.0,
        "line_steps": line_steps,
        "inter_gaps": inter_gaps,
        "indents": indents,
        "question_count": len(q_blocks_final),
        "top_cropped": is_bot_cropped_mask,
    }


def _extract_raster_word_and_line_channels(
    bgr: np.ndarray,
    warped_a4_bgr: Optional[np.ndarray] = None,
    aligned_canon_gray: Optional[np.ndarray] = None,
    flat_gray: Optional[np.ndarray] = None,
    enhanced_gray: Optional[np.ndarray] = None,
) -> Dict[str, Any]:
    """
    Measures word-spacing gaps, intra-question line baselines, inter-question vertical gaps,
    and micro-indents on canonicalized 2100x2970 (10 px/mm) raster images.
    Uses illumination-normalized adaptive thresholding so dim/shadowed photos stay sharp,
    and rejects degraded/single-line crops honestly as NOT_RECOVERABLE.
    """
    best_canon: Optional[np.ndarray] = None
    best_mask: Optional[np.ndarray] = None
    best_q_count = -1

    cands: List[Tuple[str, np.ndarray, Optional[np.ndarray]]] = []
    if aligned_canon_gray is not None:
        cands.append(("pgeo_canon", aligned_canon_gray, None))
    raw_g = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY) if bgr.ndim == 3 else bgr
    is_landscape_crop = raw_g.shape[0] < raw_g.shape[1]
    for aname, can, msk in _align_to_canonical_a4(raw_g):
        if not (is_landscape_crop and aname.startswith("direct_")):
            cands.append((aname, can, msk))
    for eg_tag, eg_arr in (("flat_gray", flat_gray), ("enh_gray", enhanced_gray)):
        if eg_arr is not None:
            for aname, can, msk in _align_to_canonical_a4(eg_arr)[:2]:
                if not (is_landscape_crop and aname.startswith("direct_")):
                    cands.append((f"{eg_tag}_{aname}", can, msk))
    if warped_a4_bgr is not None and not is_landscape_crop:
        wg = cv2.cvtColor(warped_a4_bgr, cv2.COLOR_BGR2GRAY) if warped_a4_bgr.ndim == 3 else warped_a4_bgr
        for aname, can, msk in _align_to_canonical_a4(wg):
            cands.append((f"warp_{aname}", can, msk))

    def _maybe_orient_upright_180(canon_g: np.ndarray, msk: Optional[np.ndarray]) -> Tuple[np.ndarray, Optional[np.ndarray]]:
        # Full-page 180-deg check when both top header (40..360) and bottom footer (2610..2930) are inside valid frame
        if msk is not None:
            if float(np.mean(msk[40:360, 150:1950])) < 200.0 or float(np.mean(msk[2610:2930, 150:1950])) < 200.0:
                return canon_g, msk
        inv_quick = _binarize_illumination_safe(canon_g, msk)
        top_ink = int(np.sum(inv_quick[40:360, 150:1950] > 0))
        bot_ink = int(np.sum(inv_quick[2610:2930, 150:1950] > 0))
        if bot_ink > 6000 and top_ink * 2.5 < bot_ink:
            return cv2.rotate(canon_g, cv2.ROTATE_180), (cv2.rotate(msk, cv2.ROTATE_180) if msk is not None else None)
        return canon_g, msk

    best_scan: Dict[str, Any] = {"word_gaps": [], "within_line_spread": 0.0, "line_steps": [], "inter_gaps": [], "indents": [], "question_count": 0}
    seen_tags = set()
    all_scans: List[Tuple[int, str, Dict[str, Any]]] = []
    is_dim_or_lowq = float(np.mean(raw_g)) < 210.0 or min(raw_g.shape[:2]) < 1200

    for tag, canon, msk in cands[:10]:
        if tag in seen_tags:
            continue
        seen_tags.add(tag)
        canon_u, msk_u = _maybe_orient_upright_180(canon, msk)
        sc = _scan_raster_canon_dual(canon_u, msk_u)
        qc = sc["question_count"]
        if qc < 1 or qc > 22:
            continue
        if tag == "pgeo_canon" or "fiducial_homography" in tag:
            canon_bonus = 40
        elif tag.startswith(("flat_gray_", "enh_gray_")):
            canon_bonus = 0
        elif "tri3" in tag:
            canon_bonus = 30
        elif "top2" in tag or "bot2" in tag:
            canon_bonus = 24
        elif tag.startswith("warp_"):
            canon_bonus = 10
        else:
            canon_bonus = 20
        score_s = qc * 12 + min(24, len(sc["word_gaps"])) + canon_bonus
        all_scans.append((score_s, tag, sc))
        best_score = best_scan.get("_best_score", -1)
        if score_s > best_score:
            best_scan = sc
            best_scan["_best_score"] = score_s
            best_canon = canon_u
            best_mask = msk_u
        # Fast exit only when crisp full-contrast primary homography has no weak/ambiguous slots
        if (not is_dim_or_lowq) and qc >= 3 and len(sc["word_gaps"]) >= 3 and canon_bonus >= 40:
            if all(abs(v) >= 0.25 for _, v in sc["word_gaps"]):
                break

    # Fuse differential word gaps across sharp aligned representations (exclude flat_gray washout) when dim/blur caused soft ambiguities
    if best_scan.get("question_count", 0) >= 3 and best_scan.get("word_gaps"):
        b_qc = best_scan["question_count"]
        b_nw = len(best_scan["word_gaps"])
        compat = [sc for _, _t, sc in all_scans if sc["question_count"] == b_qc and len(sc["word_gaps"]) == b_nw and not _t.startswith("flat_gray_")]
        if len(compat) >= 2:
            fused_wg = []
            for pos in range(b_nw):
                idx0 = best_scan["word_gaps"][pos][0]
                slot_vals = [c["word_gaps"][pos][1] for c in compat[:4]]
                fused_wg.append((idx0, round(float(np.median(slot_vals)), 3)))
            best_scan = dict(best_scan)
            best_scan["word_gaps"] = fused_wg

    # Isotropic full-width mid-page crop fallback if corner anchors yielded < 2 questions
    if best_scan.get("question_count", 0) < 2 and is_landscape_crop and raw_g.shape[1] >= 700:
        iso_h = int(round(raw_g.shape[0] * (CANON_W_PX / float(raw_g.shape[1]))))
        if 160 <= iso_h <= 1810:
            can_iso = np.full((CANON_H_PX, CANON_W_PX), 255, dtype=np.uint8)
            msk_iso = np.zeros((CANON_H_PX, CANON_W_PX), dtype=np.uint8)
            y_put = 850 if iso_h <= 1800 else 845
            y_end = min(2675, y_put + iso_h)
            resized_strip = cv2.resize(raw_g, (CANON_W_PX, y_end - y_put), interpolation=cv2.INTER_CUBIC)
            can_iso[y_put:y_end, :] = resized_strip
            msk_iso[y_put:y_end, :] = 255
            sc_iso = _scan_raster_canon_dual(can_iso, msk_iso)
            if sc_iso.get("question_count", 0) > best_scan.get("question_count", 0):
                # Force top_cropped=True so mid-page strips never assume offset=0
                sc_iso["top_cropped"] = True
                best_scan = sc_iso

    # Secondary 180-degree recovery if fewer than 2 question blocks were detected
    if best_scan.get("question_count", 0) < 2:
        for _tag, canon, msk in cands[:2]:
            can_180 = cv2.rotate(canon, cv2.ROTATE_180)
            msk_180 = cv2.rotate(msk, cv2.ROTATE_180) if msk is not None else None
            sc_180 = _scan_raster_canon_dual(can_180, msk_180)
            score_180 = sc_180["question_count"] * 10 + min(40, len(sc_180["word_gaps"]))
            if score_180 > best_scan.get("_best_score", -1) and sc_180["question_count"] >= 2:
                best_scan = sc_180
                best_scan["_best_score"] = score_180
                best_canon = can_180
                best_mask = msk_180
    best_scan.pop("_best_score", None)

    return best_scan


def _decode_sync_and_score_channel(
    observations: List[Tuple[int, float]],
    mod_bits: int,
    expected_bits: Optional[List[int]],
    scale_norm: float = 0.45,
    min_bits: int = 4,
    allow_crop_shift: bool = False,
    is_pdf: bool = False,
) -> Dict[str, Any]:
    """
    Aggregates signed per-slot soft LLR scores, applies Hamming (12, 8) SEC decoding when a full
    12-bit codeword is observed, optionally checks small +/-1..2 line synchronization slips when
    unshifted verification fails on >= 8 slots (or full cycle shifts on top-cropped lower-page images),
    and returns calibrated evidence confidence.
    """
    def _eval_offset(off: int) -> Dict[str, Any]:
        votes: Dict[int, List[float]] = {}
        for idx, val in observations:
            votes.setdefault((idx + off) % mod_bits, []).append(float(val))
        slot_means = {k: float(np.mean(vs)) for k, vs in votes.items()}
        raw_bits = {k: (1 if m > 0.0 else 0) for k, m in slot_means.items()}
        total = len(raw_bits)
        llr_scale = {k: max(-2.0, min(2.0, m / max(0.1, scale_norm))) for k, m in slot_means.items()}

        if mod_bits == 12:
            corr_bits, ecc_meta = decode_sec12_8_soft(llr_scale)
            eff_bits = corr_bits if ecc_meta.get("ecc_ok") else raw_bits
        else:
            ecc_meta = {"ecc_ok": False, "errors_corrected": 0, "complete_codeword": False}
            eff_bits = raw_bits

        if expected_bits:
            raw_matched = sum(1 for k, b in raw_bits.items() if b == expected_bits[k % len(expected_bits)])
            corr_matched_cand = sum(1 for k, b in eff_bits.items() if b == expected_bits[k % len(expected_bits)])
            # Only apply 1-bit SEC flip if it actually improves/matches expected agreement (>= raw_matched)
            if ecc_meta.get("ecc_ok") and corr_matched_cand < raw_matched:
                eff_bits = raw_bits
                corr_matched = raw_matched
                ecc_meta = {**ecc_meta, "ecc_ok": False, "errors_corrected": 0}
            else:
                corr_matched = corr_matched_cand
            if off == 0 and not allow_crop_shift:
                if total == 12 and ecc_meta.get("complete_codeword"):
                    ok = (total >= min_bits) and ((bool(ecc_meta.get("ecc_ok")) and corr_matched == 12) or (raw_matched >= 10))
                else:
                    ok = (total >= min_bits) and ((corr_matched / max(1, total)) >= 0.78)
            else:
                if total == 12 and ecc_meta.get("complete_codeword"):
                    ok = bool(ecc_meta.get("ecc_ok")) and (corr_matched == 12)
                else:
                    min_shift_bits = (4 if min_bits <= 3 else 8) if allow_crop_shift else 8
                    ok = (total >= min_shift_bits) and (raw_matched == total)
        else:
            raw_matched = 0
            corr_matched = 0
            ok = False

        mean_margin = float(np.mean([min(1.0, abs(v)) for v in llr_scale.values()])) if llr_scale else 0.0
        cov = min(1.0, total / float(mod_bits))
        if expected_bits:
            acc = corr_matched / max(1, total)
            raw_conf = 0.65 * acc + 0.20 * cov + 0.15 * mean_margin
            if not ok:
                raw_conf = min(0.35, 0.55 * acc * cov)
            else:
                if off != 0:
                    raw_conf -= 0.04
                if int(ecc_meta.get("errors_corrected", 0)) > 0:
                    raw_conf -= 0.02
        else:
            raw_conf = (0.45 * cov + 0.15 * mean_margin) + (0.10 if ecc_meta.get("ecc_ok") else 0.0)

        return {
            "ok": ok,
            "sync_offset": off,
            "bits_matched": corr_matched if expected_bits else 0,
            "bits_raw_matched": raw_matched if expected_bits else 0,
            "bits_total": total,
            "recovered_bits": eff_bits,
            "ecc_ok": bool(ecc_meta.get("ecc_ok")),
            "ecc_errors_corrected": int(ecc_meta.get("errors_corrected", 0)),
            "complete_codeword": bool(ecc_meta.get("complete_codeword")),
            "confidence": round(max(0.0, min(0.99, raw_conf)), 3),
        }

    base = _eval_offset(0)
    if expected_bits:
        # Digital PDFs are exact; anchored scans with a valid 12-bit SEC codeword at off=0 never need slip-shifting
        can_try_shift = allow_crop_shift or (not is_pdf and not (base["ecc_ok"] and base["bits_total"] == 12))
        if can_try_shift and not base["ok"] and (base["bits_total"] >= 8 or (allow_crop_shift and base["bits_total"] >= max(4, min_bits))):
            offsets = list(range(1, mod_bits)) if allow_crop_shift else [-1, 1, -2, 2]
            shifted_hits = []
            for off in offsets:
                cand = _eval_offset(off)
                if cand["ok"]:
                    shifted_hits.append(cand)
            if shifted_hits:
                shifted_hits.sort(key=lambda c: (c["bits_matched"], c["ecc_ok"], c["confidence"]), reverse=True)
                return shifted_hits[0]
    elif not base["ecc_ok"] and base["bits_total"] == 12:
        for off in (-1, 1):
            cand = _eval_offset(off)
            if cand["ecc_ok"]:
                return cand
    return base


def _evaluate_word_channel(
    scan: Dict[str, Any],
    is_pdf: bool,
    expected_word_bits: Optional[List[int]] = None,
) -> Dict[str, Any]:
    wg: List[Tuple[int, float]] = [(idx, v) for idx, v in (scan.get("word_gaps") or []) if abs(v) <= 1.35]

    if len(wg) < 4:
        return {
            "state": "NOT_RECOVERABLE",
            "reason": f"Only {len(wg)} multi-gap question line(s) recovered for word-spacing measurement (need >= 4).",
            "bits_matched": 0,
            "bits_total": 0,
            "recovered_bits": {},
            "confidence": 0.0,
            "ecc_ok": False,
            "ecc_errors_corrected": 0,
            "sync_offset": 0,
        }

    vals = [v for _, v in wg]
    p15, p85 = float(np.percentile(vals, 15)), float(np.percentile(vals, 85))
    spread = p85 - p15
    med_abs = float(np.median([abs(v) for v in vals]))
    min_spread = 0.45 if is_pdf else 0.36
    min_abs = 0.36 if is_pdf else 0.28
    if spread < min_spread and med_abs < min_abs:
        return {
            "state": "NOT_PRESENT",
            "reason": f"Uniform inter-word spacing observed (left-right diff {p15:+.2f}..{p85:+.2f}mm, spread={spread:.2f}mm); word-spacing modulation not present or smoothed.",
            "bits_matched": 0,
            "bits_total": 0,
            "recovered_bits": {},
            "confidence": 0.0,
            "ecc_ok": False,
            "ecc_errors_corrected": 0,
            "sync_offset": 0,
        }

    scored = _decode_sync_and_score_channel(
        wg,
        WORD_TAG_BITS,
        expected_word_bits,
        scale_norm=0.45,
        min_bits=4,
        allow_crop_shift=bool(scan.get("top_cropped")),
        is_pdf=is_pdf,
    )
    rec_bits = scored["recovered_bits"]

    if expected_word_bits:
        matched = scored["bits_matched"]
        total = scored["bits_total"]
        ratio = matched / max(1, total)
        ok = scored["ok"]
        if (not ok) and bool(scan.get("top_cropped")) and total < 8:
            return {
                "state": "NOT_RECOVERABLE",
                "reason": f"Top-cropped extract recovered {total} modulated word-spacing bit(s) without page anchor (need >= 8 for unanchored shift recovery).",
                "bits_matched": 0,
                "bits_total": total,
                "recovered_bits": rec_bits,
                "confidence": 0.0,
                "ecc_ok": scored["ecc_ok"],
                "ecc_errors_corrected": scored["ecc_errors_corrected"],
                "sync_offset": 0,
            }
        extras = []
        if scored["ecc_errors_corrected"]:
            extras.append(f"SEC fixed {scored['ecc_errors_corrected']} bit")
        elif scored["ecc_ok"]:
            extras.append("SEC valid")
        if scored["sync_offset"]:
            extras.append(f"sync={scored['sync_offset']:+d}")
        extra_str = f" [{', '.join(extras)}]" if extras else ""
        return {
            "state": "VERIFIED" if ok else "FAILED",
            "reason": (
                f"Word-spacing steganography verified: matched {matched}/{total} HMAC-bound bit(s) ({ratio*100:.0f}%, L-R diff spread {p15:+.2f}..{p85:+.2f}mm){extra_str}."
                if ok
                else f"Word-spacing modulation mismatch ({matched}/{total} bits matched expected batch key)."
            ),
            "bits_matched": matched,
            "bits_total": total,
            "recovered_bits": rec_bits,
            "confidence": scored["confidence"],
            "ecc_ok": scored["ecc_ok"],
            "ecc_errors_corrected": scored["ecc_errors_corrected"],
            "sync_offset": scored["sync_offset"],
        }

    return {
        "state": "NOT_RECOVERABLE",
        "reason": f"Recovered {len(rec_bits)}/{WORD_TAG_BITS} modulated word-spacing bits without a registered fingerprint match.",
        "bits_matched": 0,
        "bits_total": len(rec_bits),
        "recovered_bits": rec_bits,
        "confidence": scored["confidence"],
        "ecc_ok": scored["ecc_ok"],
        "ecc_errors_corrected": scored["ecc_errors_corrected"],
        "sync_offset": scored["sync_offset"],
    }


def _evaluate_line_channel(
    scan: Dict[str, Any],
    is_pdf: bool,
    expected_line_bits: Optional[List[int]] = None,
    expected_layout_bits: Optional[List[int]] = None,
) -> Dict[str, Any]:
    line_steps: List[Tuple[int, float]] = scan.get("line_steps") or []
    inter_gaps: List[Tuple[int, float]] = scan.get("inter_gaps") or []
    indents: List[Tuple[int, float]] = scan.get("indents") or []

    n_meas = max(len(line_steps), len(inter_gaps), len(indents))
    if n_meas < 3:
        return {
            "state": "NOT_RECOVERABLE",
            "reason": f"Detected {n_meas} question line/gap measurement(s) (need >= 3 for line-spacing extraction).",
            "bits_matched": 0,
            "bits_total": 0,
            "recovered_bits": {},
            "confidence": 0.0,
            "ecc_ok": False,
            "ecc_errors_corrected": 0,
            "sync_offset": 0,
        }

    ls_vals = [v for _, v in line_steps]
    ig_vals = [v for _, v in inter_gaps]
    in_vals = [v for _, v in indents]
    ls_lo = (min(ls_vals) if len(ls_vals) <= 10 else float(np.percentile(ls_vals, 10))) if len(ls_vals) >= 3 else 0.0
    ls_hi = (max(ls_vals) if len(ls_vals) <= 10 else float(np.percentile(ls_vals, 90))) if len(ls_vals) >= 3 else 0.0
    ig_lo = (min(ig_vals) if len(ig_vals) <= 10 else float(np.percentile(ig_vals, 10))) if len(ig_vals) >= 3 else 0.0
    ig_hi = (max(ig_vals) if len(ig_vals) <= 10 else float(np.percentile(ig_vals, 90))) if len(ig_vals) >= 3 else 0.0
    ls_spread = max(0.0, ls_hi - ls_lo)
    ig_spread = max(0.0, ig_hi - ig_lo)
    in_spread = (max(in_vals) - min(in_vals)) if len(in_vals) >= 3 else 0.0

    min_ls_spread = 0.36 if is_pdf else 0.35
    min_ig_spread = 0.65 if is_pdf else 0.62
    from fingerprinting.text_watermark import INDENT_MODULATION_MM
    use_indents = float(INDENT_MODULATION_MM or 0.0) >= 0.25
    min_in_spread = (0.40 if is_pdf else 0.55) if use_indents else 999.0
    if ls_spread < min_ls_spread and ig_spread < min_ig_spread and in_spread < min_in_spread:
        return {
            "state": "NOT_PRESENT",
            "reason": f"Uniform line/gap spacing observed (line spread={ls_spread:.2f}mm, gap spread={ig_spread:.2f}mm); modulation absent or not preserved.",
            "bits_matched": 0,
            "bits_total": 0,
            "recovered_bits": {},
            "confidence": 0.0,
            "ecc_ok": False,
            "ecc_errors_corrected": 0,
            "sync_offset": 0,
        }

    # Combine intra-question line-height deltas and inter-question gap deltas as signed LLR observations
    line_obs: List[Tuple[int, float]] = []
    if ls_spread >= min_ls_spread:
        ls_mid = 0.5 * (ls_lo + ls_hi)
        for q_i, val in line_steps:
            line_obs.append((q_i, (val - ls_mid) / max(0.2, ls_spread)))
    if ig_spread >= min_ig_spread:
        ig_mid = 0.5 * (ig_lo + ig_hi)
        for q_i, val in inter_gaps:
            line_obs.append((q_i, (val - ig_mid) / max(0.2, ig_spread)))

    scored_line = _decode_sync_and_score_channel(
        line_obs,
        LINE_TAG_BITS,
        expected_line_bits,
        scale_norm=0.45,
        min_bits=3,
        allow_crop_shift=bool(scan.get("top_cropped")),
        is_pdf=is_pdf,
    )
    rec_line_bits: Dict[int, int] = scored_line["recovered_bits"]
    rec_ind_bits: Dict[int, int] = {}
    if in_spread >= min_in_spread:
        in_mid = 0.5 * (min(in_vals) + max(in_vals))
        rec_ind_bits = {q_i % TAG_BIT_COUNT: (1 if val > in_mid else 0) for q_i, val in indents}

    if expected_line_bits or expected_layout_bits:
        if expected_layout_bits and rec_ind_bits:
            m_ind = sum(1 for k, b in rec_ind_bits.items() if b == expected_layout_bits[k % len(expected_layout_bits)])
            t_ind = len(rec_ind_bits)
            matched = scored_line["bits_matched"] + m_ind
            total = scored_line["bits_total"] + t_ind
            ratio = matched / max(1, total)
            ok = (total >= 3 and ratio >= 0.78)
        else:
            matched = scored_line["bits_matched"]
            total = scored_line["bits_total"]
            ratio = matched / max(1, total)
            ok = scored_line["ok"]
            if (not ok) and bool(scan.get("top_cropped")) and total < 4:
                return {
                    "state": "NOT_RECOVERABLE",
                    "reason": f"Top-cropped extract recovered {total} modulated line/gap bit(s) without page anchor (need >= 4 for shift check).",
                    "bits_matched": 0,
                    "bits_total": total,
                    "recovered_bits": rec_line_bits,
                    "confidence": 0.0,
                    "ecc_ok": scored_line["ecc_ok"],
                    "ecc_errors_corrected": scored_line["ecc_errors_corrected"],
                    "sync_offset": 0,
                }

        extras = []
        if scored_line["ecc_errors_corrected"]:
            extras.append(f"SEC fixed {scored_line['ecc_errors_corrected']} bit")
        elif scored_line["ecc_ok"]:
            extras.append("SEC valid")
        if scored_line["sync_offset"]:
            extras.append(f"sync={scored_line['sync_offset']:+d}")
        extra_str = f" [{', '.join(extras)}]" if extras else ""
        return {
            "state": "VERIFIED" if ok else "FAILED",
            "reason": (
                f"Line-spacing & layout steganography verified: matched {matched}/{total} bit(s) ({ratio*100:.0f}%, line_spread={ls_spread:.2f}mm, gap_spread={ig_spread:.2f}mm){extra_str}."
                if ok
                else f"Line-spacing/layout modulation mismatch ({matched}/{total} bits matched)."
            ),
            "bits_matched": matched,
            "bits_total": total,
            "recovered_bits": rec_line_bits or rec_ind_bits,
            "confidence": scored_line["confidence"],
            "ecc_ok": scored_line["ecc_ok"],
            "ecc_errors_corrected": scored_line["ecc_errors_corrected"],
            "sync_offset": scored_line["sync_offset"],
        }

    return {
        "state": "NOT_RECOVERABLE",
        "reason": f"Measured modulated line/gap spacing across {n_meas} block(s); awaiting registered fingerprint match.",
        "bits_matched": 0,
        "bits_total": len(rec_line_bits or rec_ind_bits),
        "recovered_bits": rec_line_bits or rec_ind_bits,
        "confidence": scored_line["confidence"],
        "ecc_ok": scored_line["ecc_ok"],
        "ecc_errors_corrected": scored_line["ecc_errors_corrected"],
        "sync_offset": scored_line["sync_offset"],
    }


def _match_text_channels_against_registry(
    scan: Dict[str, Any],
    is_pdf: bool,
    db_path: str = DEFAULT_DB_PATH,
    secret: Optional[bytes] = None,
) -> Optional[Dict[str, Any]]:
    """
    When QR and Geometric failed or were absent, checks whether strong Word+Line text
    steganography bits uniquely match an active registered batch in SQLite/Supabase and
    passes HMAC-SHA256 verification.
    """
    ws_pre = _evaluate_word_channel(scan, is_pdf, expected_word_bits=None)
    ls_pre = _evaluate_line_channel(scan, is_pdf, expected_line_bits=None, expected_layout_bits=None)
    ws_rec = ws_pre.get("recovered_bits") or {}
    ls_rec = ls_pre.get("recovered_bits") or {}
    total_obs = len(ws_rec) + len(ls_rec)
    if total_obs < 11 or len(ws_rec) < 6:
        return None

    try:
        active_fps = list_active_fingerprints(db_path=db_path, include_inactive=False, limit=120)
    except Exception:
        return None
    if not active_fps:
        return None

    scored: List[Tuple[int, int, int, Dict[str, Any], str]] = []
    for fp in active_fps:
        try:
            cp = fp.get("canonical_payload")
            if not cp:
                continue
            hmac_hex = compute_payload_hmac(cp, secret=secret)
            if not verify_payload_hmac(cp, hmac_hex, secret=secret):
                continue
            exp_w = compute_word_spacing_bits(str(fp["fingerprint_id"]), hmac_hex=hmac_hex)
            exp_l = compute_line_spacing_bits(str(fp["fingerprint_id"]), hmac_hex=hmac_hex)
            m_w = sum(1 for k, b in ws_rec.items() if b == exp_w[k % len(exp_w)])
            m_l = sum(1 for k, b in ls_rec.items() if b == exp_l[k % len(exp_l)])
            ecc_bonus = (1 if (ws_pre.get("ecc_ok") and m_w == 12) else 0) + (1 if (ls_pre.get("ecc_ok") and m_l == 12) else 0)
            scored.append((m_w + m_l, ecc_bonus, total_obs, fp, hmac_hex))
        except Exception:
            continue

    if not scored:
        return None
    scored.sort(key=lambda t: (t[0], t[1]), reverse=True)
    best_m, best_ecc_bonus, best_tot, best_fp, best_hmac = scored[0]
    second_m = scored[1][0] if len(scored) > 1 else -1
    # Require >= 88% agreement and clear separation over any runner-up batch
    if (best_m / max(1, best_tot)) >= 0.88 and (second_m < 0 or (best_m - second_m) >= 2):
        return {
            "fingerprint_id": str(best_fp["fingerprint_id"]),
            "batch_id": str(best_fp["batch_id"]),
            "hmac_hex": best_hmac,
            "matched_bits": best_m,
            "total_bits": best_tot,
            "ecc_bonus": best_ecc_bonus,
        }
    return None


def extract_text_watermark_from_pdf(
    pdf_bytes: Optional[bytes],
    expected_fingerprint_id: Optional[str] = None,
    enabled: bool = True,
    fallback_image_bgr: Optional[np.ndarray] = None,
    warped_a4_bgr: Optional[np.ndarray] = None,
    aligned_canon_gray: Optional[np.ndarray] = None,
    flat_gray: Optional[np.ndarray] = None,
    enhanced_gray: Optional[np.ndarray] = None,
    expected_hmac_hex: Optional[str] = None,
    db_path: str = DEFAULT_DB_PATH,
    secret: Optional[bytes] = None,
) -> Dict[str, Any]:
    """
    Extracts Layer 3 dual-channel Text Steganography:
      - Channel 3A: Word Spacing modulation
      - Channel 3B: Line Spacing / Gap / Micro-indent modulation
    Verifies recovered bits against HMAC-bound fingerprint keys and reports honest
    per-channel states (VERIFIED / FAILED / NOT_ENABLED / NOT_RECOVERABLE / NOT_PRESENT).
    """
    if not enabled:
        msg = "Disabled explicitly (NOT_ENABLED)."
        return {
            "layer_type": "text",
            "status": "SKIPPED",
            "layer_state": "NOT_ENABLED",
            "reason": msg,
            "word_spacing": {"state": "NOT_ENABLED", "reason": msg, "bits_matched": 0, "bits_total": 0},
            "line_spacing": {"state": "NOT_ENABLED", "reason": msg, "bits_matched": 0, "bits_total": 0},
            "recovered_bits": [],
            "matched": None,
        }

    is_pdf = bool(pdf_bytes)
    if pdf_bytes:
        scan = _extract_pdf_dual_channels(pdf_bytes)
    elif fallback_image_bgr is not None:
        scan = _extract_raster_word_and_line_channels(
            fallback_image_bgr,
            warped_a4_bgr=warped_a4_bgr,
            aligned_canon_gray=aligned_canon_gray,
            flat_gray=flat_gray,
            enhanced_gray=enhanced_gray,
        )
    else:
        msg = "No PDF or image content available for text steganography extraction."
        return {
            "layer_type": "text",
            "status": "FAILED",
            "layer_state": "NOT_RECOVERABLE",
            "reason": msg,
            "word_spacing": {"state": "NOT_RECOVERABLE", "reason": msg, "bits_matched": 0, "bits_total": 0},
            "line_spacing": {"state": "NOT_RECOVERABLE", "reason": msg, "bits_matched": 0, "bits_total": 0},
            "recovered_bits": [],
            "matched": False,
        }

    eff_fp_id = expected_fingerprint_id
    eff_hmac = expected_hmac_hex
    matched_fp_from_text: Optional[Dict[str, Any]] = None

    # Resolve HMAC from registry if fingerprint_id is known but caller didn't pass expected_hmac_hex
    if eff_fp_id and not eff_hmac:
        try:
            fp_rec = get_fingerprint_by_id(eff_fp_id, db_path=db_path)
            if fp_rec and fp_rec.get("canonical_payload"):
                eff_hmac = compute_payload_hmac(fp_rec["canonical_payload"], secret=secret)
        except Exception:
            eff_hmac = None

    # Independent registry lookup if neither QR nor Geo identified a batch yet
    if not eff_fp_id:
        reg_hit = _match_text_channels_against_registry(scan, is_pdf=is_pdf, db_path=db_path, secret=secret)
        if reg_hit:
            eff_fp_id = reg_hit["fingerprint_id"]
            eff_hmac = reg_hit["hmac_hex"]
            matched_fp_from_text = reg_hit

    exp_word = compute_word_spacing_bits(eff_fp_id, hmac_hex=eff_hmac) if eff_fp_id else None
    exp_line = compute_line_spacing_bits(eff_fp_id, hmac_hex=eff_hmac) if eff_fp_id else None
    exp_layout = fingerprint_to_layout_bits(eff_fp_id, TAG_BIT_COUNT, hmac_hex=eff_hmac) if eff_fp_id else None

    ws_res = _evaluate_word_channel(scan, is_pdf=is_pdf, expected_word_bits=exp_word)
    ls_res = _evaluate_line_channel(scan, is_pdf=is_pdf, expected_line_bits=exp_line, expected_layout_bits=exp_layout)

    ws_ok = ws_res["state"] == "VERIFIED"
    ls_ok = ls_res["state"] == "VERIFIED"
    is_top_cropped = bool(scan.get("top_cropped"))
    # Unanchored/top-cropped verification requires cross-channel agreement and geometrically valid (ws_off >= ls_off) alignment
    if is_top_cropped:
        ws_off = int(ws_res.get("sync_offset", 0) or 0)
        ls_off = int(ls_res.get("sync_offset", 0) or 0)
        if ls_ok and int(ls_res.get("bits_total", 0) or 0) < 8 and not ws_ok:
            ls_ok = False
            ls_res = {**ls_res, "state": "NOT_RECOVERABLE", "reason": "Insufficient unanchored line bits for standalone crop-shift verification."}
        if ws_ok and int(ws_res.get("bits_total", 0) or 0) < 12:
            if ls_res["state"] == "FAILED":
                ws_ok = False
                ws_res = {**ws_res, "state": "FAILED", "reason": ws_res["reason"] + " (rejected: crop shift conflicts with line channel)"}
            elif ls_ok and (ws_off < 1 or ls_off < 1 or ws_off < ls_off or ws_off > max(8, 4 * ls_off)):
                ws_ok = False
                ls_ok = False
                ws_res = {**ws_res, "state": "FAILED", "reason": ws_res["reason"] + f" (rejected: shifted offsets ws={ws_off}, ls={ls_off} inconsistent)"}
                ls_res = {**ls_res, "state": "FAILED", "reason": ls_res["reason"] + " (inconsistent crop offset)"}
            elif (not ls_ok) and int(ws_res.get("bits_total", 0) or 0) < 10:
                # 8-9 unanchored bits without line-channel corroboration risk ~4.7% circular-shift collisions
                ws_ok = False
                ws_res = {**ws_res, "state": "NOT_RECOVERABLE", "reason": ws_res["reason"] + " (uncorroborated <10-bit unanchored crop)", "confidence": 0.0}
    else:
        ws_shifted = bool(ws_ok and ws_res.get("sync_offset", 0) != 0 and ws_res.get("bits_total", 0) < 12)
        ls_shifted = bool(ls_ok and ls_res.get("sync_offset", 0) != 0 and ls_res.get("bits_total", 0) < 8)
        if ws_shifted and ls_res["state"] == "FAILED":
            ws_ok = False
            ws_res = {**ws_res, "state": "FAILED", "reason": ws_res["reason"] + " (rejected: slip-shift conflicts with line channel)"}
        if ls_shifted and not ws_ok:
            ls_ok = False
            ls_res = {**ls_res, "state": "NOT_RECOVERABLE", "reason": "Insufficient line bits for standalone slip-shift verification."}

    # Never allow a partial coincidence on one channel to override a complete 12-bit SEC mismatch or strong active contradiction
    ws_sec_conflict = bool(ws_res["state"] == "FAILED" and ws_res.get("ecc_ok") and ws_res.get("bits_total", 0) == 12)
    ls_sec_conflict = bool(ls_res["state"] == "FAILED" and ls_res.get("ecc_ok") and ls_res.get("bits_total", 0) == 12)
    ws_strong_fail = bool(
        ws_res["state"] == "FAILED"
        and ws_res.get("bits_total", 0) >= 8
        and (ws_res.get("bits_matched", 0) / max(1, ws_res.get("bits_total", 1))) <= 0.67
    )
    ls_strong_fail = bool(
        ls_res["state"] == "FAILED"
        and ls_res.get("bits_total", 0) >= 8
        and (ls_res.get("bits_matched", 0) / max(1, ls_res.get("bits_total", 1))) <= 0.67
    )
    if ws_sec_conflict or ls_sec_conflict:
        ws_ok = False
        ls_ok = False
    if ws_strong_fail and ls_ok and not (ls_res.get("ecc_ok") or ls_res.get("bits_matched", 0) == ls_res.get("bits_total", 0)):
        ls_ok = False
    if ls_strong_fail and ws_ok and not (ws_res.get("ecc_ok") or ws_res.get("bits_matched", 0) == ws_res.get("bits_total", 0)):
        ws_ok = False
    # Each 12-bit channel carries 8 data bits (~1/140 balanced patterns); when the independent
    # companion channel is actively present and explicitly FAILED, reject single-channel collision
    if ws_ok and ls_res["state"] == "FAILED":
        ws_ok = False
    if is_pdf and ls_ok and ws_res["state"] == "FAILED":
        ls_ok = False

    any_ok = ws_ok or ls_ok

    if any_ok and not (ws_res["state"] == "FAILED" and ls_res["state"] == "FAILED"):
        overall_status = "SUCCESS"
        overall_state = "VERIFIED"
    elif ws_res["state"] == "NOT_PRESENT" and ls_res["state"] == "NOT_PRESENT":
        overall_status = "FAILED"
        overall_state = "NOT_PRESENT"
    elif "FAILED" in (ws_res["state"], ls_res["state"]):
        overall_status = "FAILED"
        overall_state = "FAILED"
    else:
        overall_status = "FAILED"
        overall_state = "NOT_RECOVERABLE"

    combined_reason = f"Word Spacing: {ws_res['state']} ({ws_res['reason']}) | Line Spacing: {ls_res['state']} ({ls_res['reason']})"
    rec_list = [b for _, b in sorted((ws_res.get("recovered_bits") or {}).items())] + [
        b for _, b in sorted((ls_res.get("recovered_bits") or {}).items())
    ]

    ws_conf = float(ws_res.get("confidence", 0.0) or 0.0)
    ls_conf = float(ls_res.get("confidence", 0.0) or 0.0)
    if any_ok:
        confs = [c for ok_f, c in ((ws_ok, ws_conf), (ls_ok, ls_conf)) if ok_f]
        overall_conf = round(float(np.mean(confs)), 3) if confs else 0.0
    elif overall_state in ("NOT_PRESENT", "NOT_RECOVERABLE"):
        overall_conf = 0.0
    else:
        overall_conf = round(max(ws_conf, ls_conf), 3)

    return {
        "layer_type": "text",
        "status": overall_status,
        "layer_state": overall_state,
        "reason": combined_reason,
        "confidence": overall_conf,
        "text_confidence": overall_conf,
        "word_spacing": {
            "state": ws_res["state"],
            "reason": ws_res["reason"],
            "bits_matched": ws_res.get("bits_matched", 0),
            "bits_total": ws_res.get("bits_total", 0),
            "confidence": ws_conf,
            "ecc_ok": bool(ws_res.get("ecc_ok", False)),
            "ecc_errors_corrected": int(ws_res.get("ecc_errors_corrected", 0)),
            "sync_offset": int(ws_res.get("sync_offset", 0)),
        },
        "line_spacing": {
            "state": ls_res["state"],
            "reason": ls_res["reason"],
            "bits_matched": ls_res.get("bits_matched", 0),
            "bits_total": ls_res.get("bits_total", 0),
            "confidence": ls_conf,
            "ecc_ok": bool(ls_res.get("ecc_ok", False)),
            "ecc_errors_corrected": int(ls_res.get("ecc_errors_corrected", 0)),
            "sync_offset": int(ls_res.get("sync_offset", 0)),
        },
        "recovered_fingerprint_id": eff_fp_id if any_ok else None,
        "recovered_batch_id": (matched_fp_from_text or {}).get("batch_id"),
        "matched_from_text_registry": bool(matched_fp_from_text and any_ok),
        "recovered_bits": rec_list,
        "question_blocks_observed": scan.get("question_count", 0),
        "matched": any_ok,
    }
