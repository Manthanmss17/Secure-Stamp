"""
fingerprinting/geometric_watermark.py
Layer 2: Self-calibrating distributed geometric watermark across safe A4 regions.
Places 4 corner synchronization fiducials + 640 differential diagonal micro-dot cells
strictly inside non-content margins, top strip, and bottom safe strip.
"""

from typing import Any, Dict, List, Optional, Tuple
import numpy as np
import fitz
import re

from .error_correction import (
    RS_NSYM,
    RS_Q3_NSYM,
    RS_Q_NSYM,
    bytes_to_bits,
    rs_encode,
    rs_encode_compact,
    rs_encode_v3,
)
from .payload_encoder import (
    BINARY_PACKET_LEN,
    COMPACT_PACKET_LEN,
    COMPACT_V3_PACKET_LEN,
    QUESTION_V4_PACKET_LEN,
    encode_binary_packet,
    encode_compact_question_packet,
    encode_compact_v3_packet,
    encode_question_v4_packet,
)

PAGE_W_MM = 210.0
PAGE_H_MM = 297.0
MM_TO_PT = 72.0 / 25.4
CANON_PX_PER_MM = 10.0
CANON_W_PX = int(PAGE_W_MM * CANON_PX_PER_MM)  # 2100
CANON_H_PX = int(PAGE_H_MM * CANON_PX_PER_MM)  # 2970

# Reserved Layer 1 QR Zone (top-right corner, clear of TR fiducial and content)
QR_X_MM = 171.0
QR_Y_MM = 3.0
QR_SIZE_MM = 21.0

# 4 Corner Concentric Fiducial Centers (mm)
FIDUCIAL_CENTERS_MM: List[Tuple[float, float]] = [
    (9.0, 9.0),     # Top-Left
    (200.0, 9.0),   # Top-Right
    (9.0, 288.0),   # Bottom-Left
    (200.0, 288.0), # Bottom-Right
]

FIDUCIAL_OUTER_R_MM = 1.45
FIDUCIAL_MID_R_MM = 0.88
FIDUCIAL_CORE_R_MM = 0.38

# Bit capacity: (25 + 15) * 8 = 320 bits per copy * 2 redundant copies = 640 cells
BITS_PER_COPY = (BINARY_PACKET_LEN + RS_NSYM) * 8  # 320
REDUNDANCY_COPIES = 2
TOTAL_WM_CELLS = BITS_PER_COPY * REDUNDANCY_COPIES  # 640

DOT_OFFSET_MM = 0.44
DOT_RADIUS_MM = 0.175
# Subtle paper-blended tones so watermarks appear as natural paper grain yet survive scans & phone cameras
WM_COLOR_RGB_NORM = (214.0 / 255.0, 215.0 / 255.0, 217.0 / 255.0)
FIDUCIAL_COLOR_RGB_NORM = (188.0 / 255.0, 191.0 / 255.0, 194.0 / 255.0)

# Subtle Interior Question-Zone Geometric Watermark (layout-aware, border-independent, non-grid)
Q_BOX_L_MM = 15.0
Q_BOX_R_MM = 195.0
Q_BOX_SPAN_MM = Q_BOX_R_MM - Q_BOX_L_MM  # 180.0mm canonical full row width
Q_TEXT_LEFT_X_MM = 16.25
Q_TEXT_RIGHT_X_MM = 193.75
Q_DOT_OFFSET_MM = 0.35
Q_DOT_RADIUS_MM = 0.165
Q_GAP_DY_MM = -3.38  # Clears TABLE_GRID horizontal rule (-4.1mm) AND line-1 text (-2.7mm) identically
Q_BITS_PER_COPY = (COMPACT_V3_PACKET_LEN + RS_Q3_NSYM) * 8  # 224 bits = 28 bytes
Q_V2_BITS_PER_COPY = (COMPACT_PACKET_LEN + RS_Q_NSYM) * 8  # 232 bits = 29 bytes (legacy v2)
_Q_LABEL_HDR_RE = re.compile(
    r"^(?:Q\.?\s*\d+(?:\([a-zA-Z0-9]+\))?|\([a-zA-Z0-9]{1,3}\)|[a-zA-Z]\)|[A-Z]|\d+[\.\)])\s*\.?$"
)


def _quasi_random_u_band(
    count: int,
    segments: List[Tuple[float, float]],
    rng: np.random.Generator,
    min_sep_u: float = 0.011,
) -> List[float]:
    """Generates irregular, non-uniformly spaced u positions across allowed segments (never a grid)."""
    total_w = sum(max(0.0, b - a) for a, b in segments)
    if total_w <= 0 or count <= 0:
        return []
    out: List[float] = []
    # Stratified quasi-random sampling across merged segments then organic perturbation
    for idx in range(count):
        target_t = (idx + 0.5 + float(rng.uniform(-0.36, 0.36))) / float(count)
        target_t = min(0.995, max(0.005, target_t)) * total_w
        acc = 0.0
        u_val = segments[0][0]
        for a, b in segments:
            seg_w = max(0.0, b - a)
            if acc + seg_w >= target_t:
                u_val = a + (target_t - acc)
                break
            acc += seg_w
        # Enforce gentle separation from previous u in same band
        if out and abs(u_val - out[-1]) < min_sep_u:
            u_val = min(segments[-1][1], out[-1] + min_sep_u)
        out.append(round(float(u_val), 4))
    return out


def build_question_slot_offsets_uv_mm() -> List[Tuple[float, float]]:
    """
    Deterministic, subtle, non-clustered 224-slot (u, dy_mm) template inside any question region box
    [x_l_mm .. x_r_mm] x [y_mid_mm + dy]. Completely independent of outer page borders:
      - Keeps every byte's 8 slots inside contiguous collision-free subzones so RS(28, 16) receives
        >= 18 intact bytes across 1-line/2-line/3-line standard, bordered, TABLE_GRID, and TWO_COLUMN layouts
      - Avoids rectangular sub-clusters under Q1. labels and [Marks] badges (wide staggered scatter)
      - Avoids TABLE_GRID vertical dividers (u ~ 0.089 and u ~ 0.911) and horizontal rules (-3.93, +9.48mm)
    """
    rng = np.random.Generator(np.random.PCG64(20260410))

    # Avoid vertical TABLE_GRID column dividers (u=0.089, u=0.911) in every band
    safe_segs = [(0.015, 0.072), (0.106, 0.894), (0.926, 0.985)]

    # 1. Band 1: Upper Interior Scattered Zone (64 cells = 8 bytes, clears -3.93mm rule, title & Line 1 text across all layouts)
    up_us = _quasi_random_u_band(64, safe_segs, rng, min_sep_u=0.012)
    gap_bytes: List[List[Tuple[float, float]]] = [[] for _ in range(8)]
    for i, u in enumerate(up_us):
        wave = 0.01 if (i % 2 == 0) else -0.01
        dy = -3.39 + wave
        gap_bytes[i // 8].append((round(u, 4), round(dy, 2)))

    # 2. Band 2: Lower-Line-1 Corridor (64 cells = 8 bytes, clears Line 1, rules & next Band 1 even on 7.7mm subq)
    # Keep Pure Outer Side Byte separate from Middle bytes so multi-line wraps never corrupt outer-gutter bytes!
    low1_bytes: List[List[Tuple[float, float]]] = []
    # Byte 2.0: Pure outer left+right margins at dy=+3.16
    b2_outer_us = [(0.015, 3.14), (0.031, 3.18), (0.047, 3.14), (0.063, 3.18), (0.931, 3.14), (0.948, 3.18), (0.965, 3.14), (0.982, 3.18)]
    low1_bytes.append(b2_outer_us)
    # Bytes 2.1..2.7: Middle [0.108..0.892] at dy=+3.16 +/- 0.02
    dn_mid_us = _quasi_random_u_band(56, [(0.108, 0.892)], rng, min_sep_u=0.013)
    for b_i in range(7):
        seg_b = dn_mid_us[b_i * 8 : (b_i + 1) * 8]
        low1_bytes.append([
            (round(u, 4), round(3.16 + (-0.02 if (j % 2 == 0) else 0.02), 2))
            for j, u in enumerate(seg_b)
        ])

    # 3. Band 3: Mid-Line Interior Gutters at Line-1 Height (32 cells = 4 bytes)
    mid_side_bytes: List[List[Tuple[float, float]]] = []
    l_in: List[Tuple[float, float]] = []
    for dy_row, u_pair in zip((-1.74, -0.58, 0.58, 1.74), ((0.047, 0.063), (0.049, 0.065), (0.047, 0.063), (0.049, 0.065))):
        for u_b in u_pair:
            l_in.append((
                round(min(0.066, max(0.046, u_b + float(rng.uniform(-0.0008, 0.0008)))), 4),
                round(dy_row + float(rng.uniform(-0.04, 0.04)), 2),
            ))
    mid_side_bytes.append(l_in)

    for dy_row in (-1.65, 0.00, 1.65):
        rt_u = _quasi_random_u_band(8, [(0.768, 0.892)], rng, min_sep_u=0.013)
        mid_side_bytes.append([
            (u, round(dy_row + (0.08 if (j % 2 == 0) else -0.08) + float(rng.uniform(-0.04, 0.04)), 2))
            for j, u in enumerate(rt_u)
        ])

    # 4. Band 4: Below-Line-1 Pure Outer Side Gutters (48 cells = 6 bytes: 3 pure left + 3 pure right across dy=+4.30..+9.45)
    body_side_bytes: List[List[Tuple[float, float]]] = []
    left_rows: List[List[Tuple[float, float]]] = []
    for r_i, dy_row in enumerate((4.30, 5.33, 6.36, 7.39, 8.42, 9.45)):
        row_us = (0.013, 0.029, 0.046, 0.062) if (r_i % 2 == 0) else (0.020, 0.037, 0.054, 0.064)
        left_rows.append([
            (
                round(min(0.066, max(0.011, u_b + float(rng.uniform(-0.0010, 0.0010)))), 4),
                round(dy_row + float(rng.uniform(-0.04, 0.04)), 2),
            )
            for u_b in row_us
        ])
    body_side_bytes.extend([left_rows[0] + left_rows[1], left_rows[2] + left_rows[3], left_rows[4] + left_rows[5]])

    rm_rows: List[List[Tuple[float, float]]] = []
    for r_i, dy_row in enumerate((4.30, 5.33, 6.36, 7.39, 8.42, 9.45)):
        row_us = (0.929, 0.947, 0.965, 0.983) if (r_i % 2 == 0) else (0.937, 0.955, 0.973, 0.985)
        rm_rows.append([
            (
                round(min(0.987, max(0.927, u_b + float(rng.uniform(-0.0010, 0.0010)))), 4),
                round(dy_row + float(rng.uniform(-0.04, 0.04)), 2),
            )
            for u_b in row_us
        ])
    body_side_bytes.extend([rm_rows[0] + rm_rows[1], rm_rows[2] + rm_rows[3], rm_rows[4] + rm_rows[5]])

    # 5. Band 5: Lower Body / Trailing Right Continuation (16 cells = 2 bytes at dy=+7.50/+8.55)
    tail_us = _quasi_random_u_band(16, [(0.112, 0.742)], rng, min_sep_u=0.015)
    tail_bytes: List[List[Tuple[float, float]]] = [[] for _ in range(2)]
    for i, u in enumerate(tail_us):
        dy = (7.50 if (i % 2 == 0) else 8.55) + float(rng.uniform(-0.04, 0.04))
        tail_bytes[i // 8].append((round(u, 4), round(dy, 2)))

    all_bytes = gap_bytes + low1_bytes + mid_side_bytes + body_side_bytes + tail_bytes
    assert len(all_bytes) == 28
    byte_perm = rng.permutation(28)
    slots: List[Tuple[float, float]] = []
    for b in byte_perm:
        slots.extend(all_bytes[int(b)])
    assert len(slots) == Q_BITS_PER_COPY
    return slots


Q_SLOT_OFFSETS_UV_MM: List[Tuple[float, float]] = build_question_slot_offsets_uv_mm()


def question_uv_to_mm(
    slot_uv: Tuple[float, float],
    x_l_mm: float = Q_BOX_L_MM,
    x_r_mm: float = Q_BOX_R_MM,
) -> Tuple[float, float]:
    """Maps normalized question slot (u, dy_mm) into absolute horizontal mm within [x_l_mm, x_r_mm]."""
    u, dy = slot_uv
    span = max(20.0, float(x_r_mm) - float(x_l_mm))
    return (round(float(x_l_mm) + float(u) * span, 2), float(dy))


def build_question_slot_offsets_mm() -> List[Tuple[float, float]]:
    """Legacy 1-column canonical (cx_mm, dy_mm) projection of Q_SLOT_OFFSETS_UV_MM."""
    return [question_uv_to_mm(uv, Q_BOX_L_MM, Q_BOX_R_MM) for uv in Q_SLOT_OFFSETS_UV_MM]


def build_question_v2_slot_offsets_mm() -> List[Tuple[float, float]]:
    """Legacy 232-bit slot geometry retained for matching earlier single-question prints."""
    rng = np.random.Generator(np.random.PCG64(20260409))
    slots: List[Tuple[float, float]] = []
    for i in range(68):
        cx = 27.5 + i * 2.13 + float(rng.uniform(-0.14, 0.14))
        dy = -1.05 + float(rng.uniform(-0.22, 0.22))
        slots.append((round(cx, 2), round(dy, 2)))
    for i in range(68):
        cx = 28.5 + i * 2.13 + float(rng.uniform(-0.14, 0.14))
        dy = 1.05 + float(rng.uniform(-0.22, 0.22))
        slots.append((round(cx, 2), round(dy, 2)))
    for i in range(90):
        cx = 17.5 + i * 1.96 + float(rng.uniform(-0.12, 0.12))
        dy = -4.70 + float(rng.uniform(-0.35, 0.35))
        slots.append((round(cx, 2), round(dy, 2)))
    for dy_base in (5.2, 7.6):
        for cx_base in (18.0, 20.8, 23.6):
            cx = cx_base + float(rng.uniform(-0.14, 0.14))
            dy = dy_base + float(rng.uniform(-0.20, 0.20))
            slots.append((round(cx, 2), round(dy, 2)))
    perm = rng.permutation(Q_V2_BITS_PER_COPY)
    return [slots[int(i)] for i in perm]


Q_SLOT_OFFSETS_MM: List[Tuple[float, float]] = build_question_slot_offsets_mm()
Q_V2_SLOT_OFFSETS_MM: List[Tuple[float, float]] = build_question_v2_slot_offsets_mm()


def build_safe_cell_grid_mm() -> List[Tuple[float, float]]:
    """
    Returns deterministic list of 640 (cx_mm, cy_mm) centers strictly inside
    non-content A4 safe regions, shuffled deterministically across all 4 bands
    so partial cropping/occlusion spreads errors evenly across RS blocks.
    """
    top_cells: List[Tuple[float, float]] = []
    for y in (7.8, 10.9, 14.0, 17.1):
        x = 16.0
        while x <= 167.2:
            top_cells.append((round(x, 2), y))
            x += 2.4

    left_cells: List[Tuple[float, float]] = []
    y = 28.0
    while y <= 270.4:
        for x in (6.2, 9.6):
            left_cells.append((x, round(y, 2)))
        y += 2.4

    right_cells: List[Tuple[float, float]] = []
    y = 28.0
    while y <= 270.4:
        for x in (200.0, 203.2):
            right_cells.append((x, round(y, 2)))
        y += 2.4

    bottom_cells: List[Tuple[float, float]] = []
    x = 18.0
    while x <= 188.4:
        bottom_cells.append((round(x, 2), 278.5))
        x += 2.4

    # Allocate balanced quota from all 4 safe bands -> 220 + 175 + 175 + 70 = 640
    # Copy 0 (first 320 cells): Top + Right Margin (survives left/bottom damage)
    # Copy 1 (next 320 cells): Left Margin + Bottom Strip (survives top/right damage)
    copy0_pool = top_cells[:220] + right_cells[:100]
    copy1_pool = left_cells[:175] + right_cells[100:175] + bottom_cells[:70]
    assert len(copy0_pool) == BITS_PER_COPY and len(copy1_pool) == BITS_PER_COPY

    rng0 = np.random.Generator(np.random.PCG64(20260401))
    rng1 = np.random.Generator(np.random.PCG64(20260402))
    perm0 = rng0.permutation(BITS_PER_COPY)
    perm1 = rng1.permutation(BITS_PER_COPY)
    rng_j = np.random.Generator(np.random.PCG64(20260403))
    raw_grid = [copy0_pool[int(i)] for i in perm0] + [copy1_pool[int(i)] for i in perm1]
    jittered: List[Tuple[float, float]] = []
    for cx, cy in raw_grid:
        jx = round(cx + float(rng_j.uniform(-0.62, 0.62)), 2)
        jy = round(cy + float(rng_j.uniform(-0.55, 0.55)), 2)
        jittered.append((jx, jy))
    return jittered


SAFE_CELL_GRID_MM: List[Tuple[float, float]] = build_safe_cell_grid_mm()


def encode_watermark_bits(payload: dict, hmac_hex: str) -> List[int]:
    """Encodes canonical payload + HMAC into 320 Reed-Solomon protected bits."""
    packet = encode_binary_packet(payload, hmac_hex)
    rs_packet = rs_encode(packet)
    bits = bytes_to_bits(rs_packet)
    assert len(bits) == BITS_PER_COPY
    return bits


def encode_question_watermark_bits(payload: dict, hmac_hex: str) -> List[int]:
    """Encodes canonical payload + 32-bit HMAC prefix into 224 RS(28,16) byte-grouped bits (legacy v3)."""
    packet = encode_compact_v3_packet(payload, hmac_hex)
    rs_packet = rs_encode_v3(packet)
    bits = bytes_to_bits(rs_packet)
    assert len(bits) == Q_BITS_PER_COPY
    return bits


def encode_question_v4_watermark_bits(question_payload: dict, question_hmac_hex: str) -> List[int]:
    """Encodes a question-level v4 payload + HMAC prefix into 224 RS(28,16) byte-grouped bits."""
    packet = encode_question_v4_packet(question_payload, question_hmac_hex)
    rs_packet = rs_encode_v3(packet)
    bits = bytes_to_bits(rs_packet)
    assert len(bits) == Q_BITS_PER_COPY
    return bits


def encode_question_v2_bits(payload: dict, hmac_hex: str) -> List[int]:
    """Legacy 232-bit RS(29,21) encoder retained for matching earlier single-question prints."""
    packet = encode_compact_question_packet(payload, hmac_hex)
    rs_packet = rs_encode_compact(packet)
    bits = bytes_to_bits(rs_packet)
    assert len(bits) == Q_V2_BITS_PER_COPY
    return bits


def detect_pdf_question_regions_from_structure(page: fitz.Page) -> List[Dict[str, Any]]:
    """
    Priority 2 layout-aware question detector using PDF text coordinates and column geometry.
    Handles single-column, BORDERED, NO_BORDER, TABLE_GRID, SUB_QUESTIONS, and 2-column pages
    without conditioning placement on outer border lines.
    """
    pt_to_mm = 1.0 / MM_TO_PT
    anchors: List[Dict[str, Any]] = []
    page_dict = page.get_text("dict")
    for block in page_dict.get("blocks", []):
        for line in block.get("lines", []):
            txt = "".join(span.get("text", "") for span in line.get("spans", [])).strip()
            if not txt:
                continue
            m = _Q_LABEL_HDR_RE.match(txt)
            if not m:
                continue
            bbox = line.get("bbox")
            if not bbox:
                continue
            x0_mm = float(bbox[0]) * pt_to_mm
            y_mid_mm = 0.5 * (float(bbox[1]) + float(bbox[3])) * pt_to_mm
            if y_mid_mm < 55.0:
                continue
            # Classify left/single column vs right column in multi-column layouts
            if x0_mm <= 40.0:
                col_idx, x_l, x_r = 0, 15.0, 195.0
            elif 102.0 <= x0_mm <= 135.0:
                col_idx, x_l, x_r = 1, 110.0, 195.0
            else:
                continue
            if any(a["col_index"] == col_idx and abs(a["y_mid_mm"] - y_mid_mm) < 4.5 for a in anchors):
                continue
            anchors.append({
                "question_label": txt.rstrip("."),
                "y_mid_mm": round(y_mid_mm, 3),
                "y_row_mm": round(float(bbox[1]) * pt_to_mm, 3),
                "y_bot_mm": round(float(bbox[3]) * pt_to_mm, 3),
                "x_l_mm": x_l,
                "x_r_mm": x_r,
                "col_index": col_idx,
            })

    # If both col 0 and col 1 exist at similar Y levels, narrow col 0 x_r_mm to left column width (100mm)
    has_col1 = any(a["col_index"] == 1 for a in anchors)
    if has_col1:
        for a in anchors:
            if a["col_index"] == 0:
                a["x_r_mm"] = 100.0

    anchors.sort(key=lambda a: (a["col_index"], a["y_mid_mm"]))
    for i, a in enumerate(anchors):
        next_same_col = [b for b in anchors[i + 1 :] if b["col_index"] == a["col_index"]]
        if next_same_col:
            a["y_bot_mm"] = round(min(272.0, next_same_col[0]["y_row_mm"] - 2.0), 3)
        a["q_seq"] = i + 1
        a["question_id"] = a.get("question_id") or f"Q-{i + 1}"
    return anchors


def _detect_ocr_question_regions_on_page(page: fitz.Page) -> List[Dict[str, Any]]:
    """
    Priority 3 OCR/raster question-region fallback when PDF structure has zero selectable text.
    """
    import cv2

    pix = page.get_pixmap(dpi=150, colorspace=fitz.csGRAY, alpha=False)
    gray = np.frombuffer(pix.samples, dtype=np.uint8).reshape(pix.height, pix.width).copy()
    h, w = gray.shape[:2]
    px_per_mm = w / PAGE_W_MM
    _, txt = cv2.threshold(gray, 0, 255, cv2.THRESH_BINARY_INV + cv2.THRESH_OTSU)
    # Remove long vertical/horizontal border lines before detecting text bands
    v_kern = np.ones((max(25, h // 5), 1), np.uint8)
    h_kern = np.ones((1, max(40, w // 4)), np.uint8)
    txt_clean = cv2.subtract(txt, cv2.morphologyEx(txt, cv2.MORPH_OPEN, v_kern))
    txt_clean = cv2.subtract(txt_clean, cv2.morphologyEx(txt_clean, cv2.MORPH_OPEN, h_kern))

    regions: List[Dict[str, Any]] = []
    row_ink = np.sum(txt_clean > 0, axis=1)
    y_start: Optional[int] = None
    seq = 0
    for y in range(h):
        if row_ink[y] >= 5:
            if y_start is None:
                y_start = y
        elif y_start is not None:
            bh = y - y_start
            if 4 <= bh <= max(18, int(0.04 * w)):
                ym_mm = (0.5 * (y_start + y)) / px_per_mm
                if 55.0 <= ym_mm <= 272.0:
                    xs = np.where(np.sum(txt_clean[y_start:y, :] > 0, axis=0) >= 1)[0]
                    if len(xs) >= 8 and (xs[-1] - xs[0]) >= 0.35 * w:
                        seq += 1
                        regions.append({
                            "q_seq": seq,
                            "question_id": f"OCR-Q-{seq}",
                            "question_label": f"Q{seq}",
                            "y_mid_mm": round(ym_mm, 3),
                            "y_row_mm": round(y_start / px_per_mm, 3),
                            "y_bot_mm": round(y / px_per_mm, 3),
                            "x_l_mm": 15.0,
                            "x_r_mm": 195.0,
                            "col_index": 0,
                        })
            y_start = None
    return regions


def identify_question_regions_on_page(
    page: fitz.Page,
    rendered_regions: Optional[List[Dict[str, Any]]] = None,
    page_num: int = 1,
) -> List[Dict[str, Any]]:
    """
    Layout-aware question region resolution using priority:
      1. Explicit rendered_regions from document builder / blueprint
      2. PDF text & drawing structure (vector PDFs across all border/column formats)
      3. OCR / ink segmentation fallback for flattened raster PDFs
    """
    if rendered_regions:
        filtered = [dict(r) for r in rendered_regions if int(r.get("page") or 1) == int(page_num)]
        if filtered:
            return filtered
    struct_regions = detect_pdf_question_regions_from_structure(page)
    if struct_regions:
        return struct_regions
    return _detect_ocr_question_regions_on_page(page)


def find_question_anchors_on_page(page: fitz.Page) -> List[Tuple[int, float]]:
    """Returns sorted (q_num, y_mid_mm) for every Q{n}./subquestion label on a fitz.Page."""
    regs = detect_pdf_question_regions_from_structure(page)
    out: List[Tuple[int, float]] = []
    for idx, r in enumerate(regs, 1):
        m_num = re.search(r"\d+", str(r.get("question_label") or ""))
        q_num = int(m_num.group(0)) if m_num else idx
        out.append((q_num, float(r["y_mid_mm"])))
    out.sort(key=lambda item: item[1])
    return out


def _collect_content_guard_rects_mm(page: fitz.Page) -> Tuple[List[Tuple[float, float, float, float]], List[Tuple[float, float, float, float]]]:
    """Collects (word_and_image_boxes_mm, thin_rule_boxes_mm) for strict non-overlap checks."""
    pt_to_mm = 1.0 / MM_TO_PT
    text_guards: List[Tuple[float, float, float, float]] = []
    rule_guards: List[Tuple[float, float, float, float]] = []
    for w in page.get_text("words"):
        text_guards.append((w[0] * pt_to_mm, w[1] * pt_to_mm, w[2] * pt_to_mm, w[3] * pt_to_mm))
    for img_info in page.get_images(full=True):
        try:
            for r in page.get_image_rects(img_info[0]):
                text_guards.append((r.x0 * pt_to_mm, r.y0 * pt_to_mm, r.x1 * pt_to_mm, r.y1 * pt_to_mm))
        except Exception:
            pass
    for drw in page.get_drawings():
        r = drw.get("rect")
        if not r:
            continue
        fill = drw.get("fill")
        box = (r.x0 * pt_to_mm, r.y0 * pt_to_mm, r.x1 * pt_to_mm, r.y1 * pt_to_mm)
        if fill is None:
            # Decompose stroked borders/rectangles/lines into thin perimeter segments so page/table frames NEVER block interior whitespace
            bw = box[2] - box[0]
            bh = box[3] - box[1]
            if bh <= 1.0 or bw <= 1.0:
                rule_guards.append(box)
            else:
                items = drw.get("items") or []
                decomposed = False
                for it in items:
                    kind = it[0] if it else None
                    if kind == "re" and len(it) >= 2:
                        rr = it[1]
                        rx0, ry0, rx1, ry1 = rr.x0 * pt_to_mm, rr.y0 * pt_to_mm, rr.x1 * pt_to_mm, rr.y1 * pt_to_mm
                        rule_guards.append((rx0, ry0, rx1, ry0))
                        rule_guards.append((rx0, ry1, rx1, ry1))
                        rule_guards.append((rx0, ry0, rx0, ry1))
                        rule_guards.append((rx1, ry0, rx1, ry1))
                        decomposed = True
                    elif kind == "l" and len(it) >= 3:
                        p1, p2 = it[1], it[2]
                        x1, y1 = p1.x * pt_to_mm, p1.y * pt_to_mm
                        x2, y2 = p2.x * pt_to_mm, p2.y * pt_to_mm
                        rule_guards.append((min(x1, x2), min(y1, y2), max(x1, x2), max(y1, y2)))
                        decomposed = True
                if not decomposed:
                    x0, y0, x1, y1 = box
                    rule_guards.extend([
                        (x0, y0, x1, y0),
                        (x0, y1, x1, y1),
                        (x0, y0, x0, y1),
                        (x1, y0, x1, y1),
                    ])
        else:
            if (box[3] - box[1]) <= 1.0:
                rule_guards.append(box)
            else:
                text_guards.append(box)
    return text_guards, rule_guards


def _rect_overlaps_guards(
    box_mm: Tuple[float, float, float, float],
    guards_mm: List[Tuple[float, float, float, float]],
    pad_mm: float = 0.35,
) -> bool:
    bx0, by0, bx1, by1 = box_mm
    for gx0, gy0, gx1, gy1 in guards_mm:
        if bx1 > (gx0 - pad_mm) and bx0 < (gx1 + pad_mm) and by1 > (gy0 - pad_mm) and by0 < (gy1 + pad_mm):
            return True
    return False


def _draw_bullseye(shape: Any, cx_mm: float, cy_mm: float, outer_r: float, mid_r: float, core_r: float) -> None:
    center = fitz.Point(cx_mm * MM_TO_PT, cy_mm * MM_TO_PT)
    shape.draw_circle(center, outer_r * MM_TO_PT)
    shape.finish(color=None, fill=FIDUCIAL_COLOR_RGB_NORM)
    shape.draw_circle(center, mid_r * MM_TO_PT)
    shape.finish(color=None, fill=(1.0, 1.0, 1.0))
    shape.draw_circle(center, core_r * MM_TO_PT)
    shape.finish(color=None, fill=FIDUCIAL_COLOR_RGB_NORM)


def _draw_dot_cell(shape: Any, cx_mm: float, cy_mm: float, bit: int, d_mm: float, r_mm: float) -> None:
    r_pt = r_mm * MM_TO_PT
    if bit:
        p1 = fitz.Point((cx_mm - d_mm) * MM_TO_PT, (cy_mm - d_mm) * MM_TO_PT)
        p2 = fitz.Point((cx_mm + d_mm) * MM_TO_PT, (cy_mm + d_mm) * MM_TO_PT)
    else:
        p1 = fitz.Point((cx_mm + d_mm) * MM_TO_PT, (cy_mm - d_mm) * MM_TO_PT)
        p2 = fitz.Point((cx_mm - d_mm) * MM_TO_PT, (cy_mm + d_mm) * MM_TO_PT)
    shape.draw_circle(p1, r_pt)
    shape.finish(color=None, fill=WM_COLOR_RGB_NORM)
    shape.draw_circle(p2, r_pt)
    shape.finish(color=None, fill=WM_COLOR_RGB_NORM)


def _draw_question_slot_copy(
    shape: Any,
    y_anchor_mm: float,
    bits_vec: List[int],
    text_guards: List[Tuple[float, float, float, float]],
    rule_guards: List[Tuple[float, float, float, float]],
    x_l_mm: float = Q_BOX_L_MM,
    x_r_mm: float = Q_BOX_R_MM,
    flip_vertical: bool = False,
    min_cy_mm: float = 22.0,
    max_cy_mm: float = PAGE_H_MM - 22.0,
    dry_run: bool = False,
) -> Dict[str, Any]:
    """Draws one subtle 224-bit question-level micro-texture packet strictly inside question whitespace."""
    cell_reach = Q_DOT_OFFSET_MM + Q_DOT_RADIUS_MM
    drawn = 0
    byte_hits = [0] * 28
    for slot_idx, uv in enumerate(Q_SLOT_OFFSETS_UV_MM):
        cx_mm, dy_mm = question_uv_to_mm(uv, x_l_mm=x_l_mm, x_r_mm=x_r_mm)
        eff_dy = -dy_mm if flip_vertical else dy_mm
        cy_mm = y_anchor_mm + eff_dy
        if (cy_mm - cell_reach) < min_cy_mm or (cy_mm + cell_reach) > max_cy_mm:
            continue
        cell_box = (cx_mm - cell_reach, cy_mm - cell_reach, cx_mm + cell_reach, cy_mm + cell_reach)
        if _rect_overlaps_guards(cell_box, text_guards, pad_mm=0.07) or _rect_overlaps_guards(cell_box, rule_guards, pad_mm=0.02):
            continue
        if not dry_run:
            _draw_dot_cell(shape, cx_mm, cy_mm, bits_vec[slot_idx], Q_DOT_OFFSET_MM, Q_DOT_RADIUS_MM)
        drawn += 1
        byte_hits[slot_idx // 8] += 1
    intact_bytes = sum(1 for c in byte_hits if c == 8)
    return {
        "slots_drawn": drawn,
        "intact_bytes": intact_bytes,
        "coverage_achieved": bool(drawn >= 120 and intact_bytes >= 15),
    }


def draw_geometric_watermark_on_page(
    page: fitz.Page,
    bits: List[int],
    q_bits: Optional[List[int]] = None,
    question_entries: Optional[List[dict]] = None,
    coverage_report_out: Optional[List[Dict[str, Any]]] = None,
) -> None:
    """
    Border-independent watermark renderer:
      - Layer 1: Subtle page-level fiducials & guard-filtered margin speckle (never dictates layout strategy)
      - Layer 2 (Primary): Layout-aware subtle question-level micro-scatter placed uniformly inside each
        question's safe interior whitespace regardless of COMPLETE_BORDER, NO_BORDER, PARTIAL_BORDER,
        TABLE_GRID, SUB_QUESTIONS, or 2-COLUMN page layouts.
    """
    if len(bits) != BITS_PER_COPY:
        raise ValueError(f"Expected {BITS_PER_COPY} watermark bits, got {len(bits)}")
    if q_bits is not None and len(q_bits) != Q_BITS_PER_COPY:
        raise ValueError(f"Expected {Q_BITS_PER_COPY} interior question bits, got {len(q_bits)}")

    text_guards, rule_guards = _collect_content_guard_rects_mm(page)

    shape = page.new_shape()

    # 1. Layer 1: Subtle corner synchronization fiducials & guard-safe page-level cells
    for cx_mm, cy_mm in FIDUCIAL_CENTERS_MM:
        _draw_bullseye(shape, cx_mm, cy_mm, FIDUCIAL_OUTER_R_MM, FIDUCIAL_MID_R_MM, FIDUCIAL_CORE_R_MM)

    l1_reach = DOT_OFFSET_MM + DOT_RADIUS_MM
    for cell_idx, (cx_mm, cy_mm) in enumerate(SAFE_CELL_GRID_MM):
        cbox = (cx_mm - l1_reach, cy_mm - l1_reach, cx_mm + l1_reach, cy_mm + l1_reach)
        if _rect_overlaps_guards(cbox, rule_guards, pad_mm=0.12) or _rect_overlaps_guards(cbox, text_guards, pad_mm=0.20):
            continue
        _draw_dot_cell(shape, cx_mm, cy_mm, bits[cell_idx % BITS_PER_COPY], DOT_OFFSET_MM, DOT_RADIUS_MM)

    # 2. Layer 2: Primary Question-Level placement (identical strategy across all border/table styles)
    resolved_entries = question_entries
    if not resolved_entries and q_bits:
        resolved_entries = [
            {**reg, "q_bits": q_bits}
            for reg in identify_question_regions_on_page(page, rendered_regions=None)
        ]

    if resolved_entries:
        # Group per column so vertically adjacent questions don't crowd neighbor top bands
        cols: Dict[int, List[dict]] = {}
        for entry in resolved_entries:
            col_k = int(entry.get("col_index") or (1 if float(entry.get("x_l_mm") or Q_BOX_L_MM) >= 100.0 else 0))
            cols.setdefault(col_k, []).append(entry)

        for col_k, col_entries in cols.items():
            sorted_entries = sorted(col_entries, key=lambda item: float(item["y_mid_mm"]))
            for idx, entry in enumerate(sorted_entries):
                ebits = entry.get("q_bits") or q_bits
                if not ebits or len(ebits) != Q_BITS_PER_COPY:
                    continue
                y_mid_mm = float(entry["y_mid_mm"])
                x_l_mm = float(entry.get("x_l_mm") or (110.0 if col_k == 1 else Q_BOX_L_MM))
                x_r_mm = float(entry.get("x_r_mm") or Q_BOX_R_MM)
                next_y_mid = float(sorted_entries[idx + 1]["y_mid_mm"]) if (idx + 1 < len(sorted_entries)) else None
                primary_max_cy = min(PAGE_H_MM - 22.0, next_y_mid - 3.88) if next_y_mid is not None else (PAGE_H_MM - 22.0)

                # Always anchor cleanly at y_mid_mm so extractor and embedder align identically across all layouts
                cov = _draw_question_slot_copy(
                    shape, y_mid_mm, ebits, text_guards, rule_guards,
                    x_l_mm=x_l_mm, x_r_mm=x_r_mm, flip_vertical=False, max_cy_mm=primary_max_cy, dry_run=False,
                )

                y_bot_mm = float(entry.get("y_bot_mm") or y_mid_mm)
                if (y_bot_mm - y_mid_mm) >= 12.0:
                    y_sec_mid = y_bot_mm - 2.8
                    max_cy = min(PAGE_H_MM - 22.0, next_y_mid - 4.20) if next_y_mid is not None else (PAGE_H_MM - 22.0)
                    min_cy = max(22.0, y_mid_mm + 4.4)
                    sec_cov = _draw_question_slot_copy(
                        shape,
                        y_sec_mid,
                        ebits,
                        text_guards,
                        rule_guards,
                        x_l_mm=x_l_mm,
                        x_r_mm=x_r_mm,
                        flip_vertical=True,
                        min_cy_mm=min_cy,
                        max_cy_mm=max_cy,
                    )
                    cov["secondary_slots_drawn"] = sec_cov["slots_drawn"]

                if coverage_report_out is not None:
                    coverage_report_out.append({
                        "question_id": entry.get("question_id"),
                        "question_label": entry.get("question_label"),
                        "col_index": col_k,
                        "x_l_mm": x_l_mm,
                        "x_r_mm": x_r_mm,
                        **cov,
                    })

    shape.commit(overlay=True)
