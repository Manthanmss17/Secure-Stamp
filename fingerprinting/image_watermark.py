"""
Layer 2B: Question-Level Robust Image-Based Fingerprint (QIMG, v5).
Complements the geometric microdot watermark (Layer 2A / QGEO) by embedding
differential 0.48x0.48 mm micro-tone pairs encoding RS(20, 12) = 160 bits of the
authenticated batch + question fingerprint inside guard-cleared question whitespace.

Design goals:
- Natural visual appearance: very low-contrast patches (RGB 238,239,241 vs white)
  distributed in quasi-random staggered bands (< 1% area coverage, mean delta < 0.30).
- Border-independent: anchored to each question region [x_l_mm..x_r_mm] and y_anchor_mm,
  with a bottom-up flipped secondary copy on multi-line questions.
- Mobile/scan/blur survival: 0.48x0.48 mm spatial support + balanced +/-0.38 mm
  differential pair cancels shadows, JPEG-60 compression, and brightness gradients.
"""

from typing import Any, Dict, List, Optional, Tuple
import numpy as np

from .error_correction import bytes_to_bits, rs_encode_qimg
from .geometric_watermark import (
    MM_TO_PT,
    PAGE_H_MM,
    PAGE_W_MM,
    Q_BOX_L_MM,
    Q_BOX_R_MM,
    _collect_content_guard_rects_mm,
    _quasi_random_u_band,
    _rect_overlaps_guards,
    build_question_slot_offsets_uv_mm,
    question_uv_to_mm,
)
from .payload_encoder import encode_question_image_v5_packet

Q_IMG_BITS_PER_COPY = 160
Q_IMG_PAIR_DX_MM = 0.32
Q_IMG_PATCH_W_MM = 0.38
Q_IMG_PATCH_H_MM = 0.38
# Subtle matte-paper micro-tone (~93.7% luminance) with compact 0.38x0.38 mm patches:
# keeps Step-7 pixel-changed area under 3.95% on TWO_COLUMN while preserving >8-sigma SNR on 900px JPG-65.
QIMG_DARK_RGB_NORM = (238.0 / 255.0, 239.0 / 255.0, 241.0 / 255.0)

_QGEO_TEMPLATE_UV_MM: List[Tuple[float, float]] = build_question_slot_offsets_uv_mm()


def encode_question_image_v5_bits(
    q_canonical_payload: Dict[str, Any],
    q_hmac_hex: str,
) -> List[int]:
    """Encode authenticated question fingerprint payload into 160 RS(20, 12) bits."""
    pkt = encode_question_image_v5_packet(q_canonical_payload, q_hmac_hex)
    encoded = rs_encode_qimg(pkt)
    return bytes_to_bits(encoded)


def _interleaved_midpoints(
    dot_us: List[float],
    min_gap: float = 0.0085,
    max_count: int = 36,
) -> List[float]:
    """Pick u coordinates centered cleanly between adjacent QGEO dots."""
    s = sorted(float(u) for u in dot_us if 0.105 <= float(u) <= 0.895)
    mids: List[Tuple[float, float]] = []
    for a, b in zip(s[:-1], s[1:]):
        gap = b - a
        if gap >= min_gap:
            mids.append((gap, round(0.5 * (a + b), 4)))
    mids.sort(key=lambda t: (-t[0], t[1]))
    return sorted(u for _, u in mids[:max_count])


def build_question_image_slot_offsets_uv_mm() -> List[Tuple[float, float]]:
    """
    Build deterministic 160-slot (u, dy_mm) template inside a question region.
    All slots stay strictly within a single question's tight vertical crop envelope
    (dy in [-3.40 .. +4.85] for 1-line, plus trailing right/gutter up to +6.40) so
    both 1-line and multi-line questions achieve >= 110 intact slots per primary copy.
    """
    rng = np.random.Generator(np.random.PCG64(20260615))
    slots: List[Tuple[float, float]] = []

    def _add_band(
        count: int,
        base_dy: float,
        segs: List[Tuple[float, float]],
        min_sep: float,
        dy_jit: float = 0.02,
    ) -> None:
        us = _quasi_random_u_band(count, segs, rng, min_sep_u=min_sep)
        for u in us:
            dy = base_dy + float(rng.uniform(-dy_jit, dy_jit))
            slots.append((round(float(u), 4), round(float(dy), 2)))

    # Lower corridors (+3.72, +4.28, +4.84) distributed across left & right whitespace
    # so both 1-line and wrapped multi-line Line-2 questions retain >= 105 intact slots.
    _add_band(48, 3.72, [(0.115, 0.375), (0.395, 0.888)], min_sep=0.0112)
    _add_band(48, 4.28, [(0.115, 0.375), (0.395, 0.888)], min_sep=0.0112)
    _add_band(34, 4.84, [(0.115, 0.375), (0.395, 0.888)], min_sep=0.0135)

    # Trailing lower-right whitespace on 2-line / 3-line / wide-gap questions
    _add_band(12, 5.65, [(0.440, 0.888)], min_sep=0.016)

    # Largest interleaved midpoints between QGEO Band 1 (-3.39) & Band 2 (+3.16) dots
    b1_mids = _interleaved_midpoints([u for u, _ in _QGEO_TEMPLATE_UV_MM[:64]], min_gap=0.0115, max_count=4)
    b2_mids = _interleaved_midpoints([u for u, _ in _QGEO_TEMPLATE_UV_MM[64:128]], min_gap=0.0115, max_count=4)
    for u in b1_mids:
        slots.append((round(float(u), 4), round(-3.39 + float(rng.uniform(-0.015, 0.015)), 2)))
    for u in b2_mids:
        slots.append((round(float(u), 4), round(3.16 + float(rng.uniform(-0.015, 0.015)), 2)))

    # Line-1 right whitespace + left inter-column gap (u~0.054) + outer right gutter
    extra = [
        (0.78, -1.95), (0.85, -1.95),
        (0.78, 1.95), (0.85, 1.95),
        (0.054, -1.15), (0.054, 0.00), (0.054, 1.15), (0.054, 2.35),
        (0.054, 3.75), (0.955, 3.75), (0.955, 4.35), (0.955, 5.10),
    ]
    for u_e, dy_e in extra:
        slots.append((round(u_e, 4), round(dy_e + float(rng.uniform(-0.015, 0.015)), 2)))

    return slots[:Q_IMG_BITS_PER_COPY]


Q_IMG_SLOT_OFFSETS_UV_MM: List[Tuple[float, float]] = build_question_image_slot_offsets_uv_mm()


def _draw_patch_mm(
    shape: Any,
    cx_mm: float,
    cy_mm: float,
    w_mm: float = Q_IMG_PATCH_W_MM,
    h_mm: float = Q_IMG_PATCH_H_MM,
    color: Tuple[float, float, float] = QIMG_DARK_RGB_NORM,
) -> None:
    """Queue a subtle rectangular micro-tone patch centered at (cx_mm, cy_mm)."""
    import fitz

    hw = 0.5 * w_mm
    hh = 0.5 * h_mm
    rect = fitz.Rect(
        (cx_mm - hw) * MM_TO_PT,
        (cy_mm - hh) * MM_TO_PT,
        (cx_mm + hw) * MM_TO_PT,
        (cy_mm + hh) * MM_TO_PT,
    )
    shape.draw_rect(rect)
    shape.finish(color=None, fill=color, width=0)


def draw_question_image_watermarks_on_page(
    page: Any,
    question_entries: Optional[List[Dict[str, Any]]] = None,
    coverage_report_out: Optional[List[Dict[str, Any]]] = None,
) -> int:
    """
    Embed Layer 2B (QIMG) subtle differential patches into guard-cleared whitespace
    within each question region on `page`. Never modifies text, marks, borders, or QGEO dots.
    Returns count of patches drawn.
    """
    if not question_entries:
        return 0

    text_guards_mm, draw_guards_mm = _collect_content_guard_rects_mm(page)
    all_guards_mm = list(text_guards_mm) + list(draw_guards_mm)

    col_buckets: Dict[int, List[Dict[str, Any]]] = {}
    for e in question_entries:
        col_idx = int(e.get("col_index", 0) or 0)
        col_buckets.setdefault(col_idx, []).append(e)
    next_y_by_seq: Dict[int, float] = {}
    for bucket in col_buckets.values():
        bucket_sorted = sorted(bucket, key=lambda x: float(x["y_mid_mm"]))
        for idx_b, ent in enumerate(bucket_sorted):
            if idx_b + 1 < len(bucket_sorted):
                nxt = bucket_sorted[idx_b + 1]
                nxt_top = float(nxt.get("y_row_mm") or (float(nxt["y_mid_mm"]) - 2.6))
                next_y_by_seq[id(ent)] = nxt_top - 1.15
            else:
                next_y_by_seq[id(ent)] = PAGE_H_MM - 7.0

    shape = page.new_shape()
    drawn_count = 0
    hw = 0.5 * Q_IMG_PATCH_W_MM
    hh = 0.5 * Q_IMG_PATCH_H_MM

    for entry in question_entries:
        q_img_bits = entry.get("q_img_bits")
        if not q_img_bits or len(q_img_bits) != Q_IMG_BITS_PER_COPY:
            continue

        x_l = float(entry.get("x_l_mm") or Q_BOX_L_MM)
        x_r = float(entry.get("x_r_mm") or Q_BOX_R_MM)
        y_anchor = float(entry["y_mid_mm"])
        y0 = float(entry.get("y_row_mm") or entry.get("y0_mm") or max(6.0, y_anchor - 2.6))
        y1 = float(entry.get("y_bot_mm") or entry.get("y1_mm") or min(PAGE_H_MM - 6.0, y_anchor + 7.0))

        y_min_q = max(7.0, min(y0 - 1.10, y_anchor - 3.70))
        y_max_q = min(PAGE_H_MM - 7.0, next_y_by_seq.get(id(entry), y1 + 3.0), max(y1 + 2.8, y_anchor + 6.4))

        anchors: List[Tuple[str, float, float]] = [("primary_upright", y_anchor, 1.0)]
        if (y_max_q - y0) >= 11.5 and (y1 - y0) >= 8.5:
            anchors.append(("secondary_flipped", y_max_q + 2.65, -1.0))

        placed_centers: List[Tuple[float, float]] = []
        primary_slots = 0
        secondary_slots = 0

        for label, anc_y, sign_y in anchors:
            for idx, (u, dy) in enumerate(Q_IMG_SLOT_OFFSETS_UV_MM):
                cx, _ = question_uv_to_mm((u, 0.0), x_l, x_r)
                cy = anc_y + sign_y * float(dy)
                if not (y_min_q <= cy <= y_max_q):
                    continue
                if not (8.0 <= cx - Q_IMG_PAIR_DX_MM - hw and cx + Q_IMG_PAIR_DX_MM + hw <= PAGE_W_MM - 8.0):
                    continue

                bit = int(q_img_bits[idx]) & 1
                dark_cx = cx - Q_IMG_PAIR_DX_MM if bit == 1 else cx + Q_IMG_PAIR_DX_MM
                pair_box = (
                    cx - Q_IMG_PAIR_DX_MM - hw,
                    cy - hh,
                    cx + Q_IMG_PAIR_DX_MM + hw,
                    cy + hh,
                )
                if _rect_overlaps_guards(pair_box, all_guards_mm, pad_mm=0.10):
                    continue

                if any(
                    abs(dark_cx - pcx) < (Q_IMG_PATCH_W_MM + 0.10) and abs(cy - pcy) < (Q_IMG_PATCH_H_MM + 0.10)
                    for pcx, pcy in placed_centers
                ):
                    continue

                _draw_patch_mm(shape, dark_cx, cy)
                placed_centers.append((dark_cx, cy))
                drawn_count += 1
                if label == "primary_upright":
                    primary_slots += 1
                else:
                    secondary_slots += 1

        if coverage_report_out is not None:
            coverage_report_out.append({
                "question_id": entry.get("question_id"),
                "q_seq": entry.get("q_seq"),
                "page": int(page.number) + 1,
                "layer": "question_image_v5",
                "primary_slots": primary_slots,
                "secondary_slots": secondary_slots,
                "total_slots": primary_slots + secondary_slots,
                "coverage_adequate": (primary_slots >= 96 or secondary_slots >= 96),
            })

    if drawn_count > 0:
        shape.commit(overlay=True)
    return drawn_count
