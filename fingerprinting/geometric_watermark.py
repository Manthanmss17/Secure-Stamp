"""
fingerprinting/geometric_watermark.py
Layer 2: Self-calibrating distributed geometric watermark across safe A4 regions.
Places 4 corner synchronization fiducials + 640 differential diagonal micro-dot cells
strictly inside non-content margins, top strip, and bottom safe strip.
"""

from typing import Any, List, Optional, Tuple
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
    encode_binary_packet,
    encode_compact_question_packet,
    encode_compact_v3_packet,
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

FIDUCIAL_OUTER_R_MM = 1.35
FIDUCIAL_MID_R_MM = 0.80
FIDUCIAL_CORE_R_MM = 0.34

# Bit capacity: (25 + 15) * 8 = 320 bits per copy * 2 redundant copies = 640 cells
BITS_PER_COPY = (BINARY_PACKET_LEN + RS_NSYM) * 8  # 320
REDUNDANCY_COPIES = 2
TOTAL_WM_CELLS = BITS_PER_COPY * REDUNDANCY_COPIES  # 640

DOT_OFFSET_MM = 0.52
DOT_RADIUS_MM = 0.23
# Ultra-faint paper-blended tones so watermarks stay imperceptible to readers yet OpenCV-recoverable
WM_COLOR_RGB_NORM = (224.0 / 255.0, 226.0 / 255.0, 224.0 / 255.0)
FIDUCIAL_COLOR_RGB_NORM = (204.0 / 255.0, 207.0 / 255.0, 210.0 / 255.0)

# Interior Question-Zone Geometric Watermark (zero visible bullseyes or divider lines)
# Compact v3: Every single question carries a byte-grouped 224-bit RS(28, 16) packet (tolerates 12 erased bytes!)
Q_TEXT_LEFT_X_MM = 16.25
Q_TEXT_RIGHT_X_MM = 193.75
Q_DOT_OFFSET_MM = 0.45
Q_DOT_RADIUS_MM = 0.24
Q_GAP_DY_MM = -4.10  # Clears both SECTION rule (~99mm) and question header (~102.7mm) cleanly
Q_BITS_PER_COPY = (COMPACT_V3_PACKET_LEN + RS_Q3_NSYM) * 8  # 224 bits = 28 bytes
Q_V2_BITS_PER_COPY = (COMPACT_PACKET_LEN + RS_Q_NSYM) * 8  # 232 bits = 29 bytes (legacy v2)
_Q_LABEL_HDR_RE = re.compile(r"^Q(\d+)\.$")


def build_question_slot_offsets_mm() -> List[Tuple[float, float]]:
    """
    Deterministic byte-grouped, jittered 224 (cx_mm, dy_mm) interior slots around each inline question row.
    Inline format renders Q{n}., line-1 text, and [xx Marks] on the same baseline y_mid:
      - 11 bytes (88 bits) in Top Gap Row A (dy = -3.70mm, full width)
      - 8 bytes  (64 bits) in Top Gap Row B (dy = -4.90mm, full width)
      - 2 bytes  (16 bits) in Right Under-Marks Gutter (cx=175..193.5mm, dy=+3.85/+5.15mm)
      - 1 byte   (8 bits)  in Left Indent Gutter (cx=16.5..24.6mm, dy=+4.00/+5.25mm)
      - 6 bytes  (48 bits) in Flanking Margin Strips (cx=12.0..13.8 & 196.2..198.0mm, dy=-3.5..+5.3mm)
    Grouping bits into 8-bit RS bytes guarantees cropped or guarded sub-bands stay cleanly
    within the 12-byte RS(28, 16) erasure budget while avoiding all printed words.
    """
    rng = np.random.Generator(np.random.PCG64(20260410))

    gap_a_bytes: List[List[Tuple[float, float]]] = [[] for _ in range(11)]
    for i in range(88):
        cx = 17.5 + i * 2.00 + float(rng.uniform(-0.12, 0.12))
        dy = -3.72 + float(rng.uniform(-0.16, 0.16))
        gap_a_bytes[i // 8].append((round(cx, 2), round(dy, 2)))

    gap_b_bytes: List[List[Tuple[float, float]]] = [[] for _ in range(8)]
    for i in range(64):
        cx = 18.4 + i * 2.74 + float(rng.uniform(-0.12, 0.12))
        dy = -4.92 + float(rng.uniform(-0.14, 0.14))
        gap_b_bytes[i // 8].append((round(cx, 2), round(dy, 2)))

    under_marks_bytes: List[List[Tuple[float, float]]] = [[] for _ in range(2)]
    um_cxs = [175.4 + k * 2.50 for k in range(8)]
    for r_i, dy_base in enumerate((3.85, 5.15)):
        for cx_base in um_cxs:
            cx = cx_base + float(rng.uniform(-0.10, 0.10))
            dy = dy_base + float(rng.uniform(-0.12, 0.12))
            under_marks_bytes[r_i].append((round(cx, 2), round(dy, 2)))

    gut_byte: List[Tuple[float, float]] = []
    for dy_base in (4.00, 5.25):
        for cx_base in (16.8, 19.3, 21.8, 24.3):
            cx = cx_base + float(rng.uniform(-0.10, 0.10))
            dy = dy_base + float(rng.uniform(-0.12, 0.12))
            gut_byte.append((round(cx, 2), round(dy, 2)))

    side_bytes: List[List[Tuple[float, float]]] = [[] for _ in range(6)]
    side_xs = (11.9, 13.5, 196.5, 198.1)
    side_dys = (-3.6, -2.0, -0.4, 1.2, 2.8, 4.4)
    # 4 cols x 6 rows x 2 extra bottom rows (-4.8, +5.8 on inner col) = 48 dots = 6 bytes
    side_coords: List[Tuple[float, float]] = []
    for sx in side_xs:
        for sdy in side_dys:
            side_coords.append((sx + float(rng.uniform(-0.08, 0.08)), sdy + float(rng.uniform(-0.10, 0.10))))
    for sx in (11.9, 12.7, 13.5, 196.5, 197.3, 198.1):
        for sdy in (-4.8, 5.7, 6.9, -2.8):
            if len(side_coords) < 48:
                side_coords.append((sx + float(rng.uniform(-0.08, 0.08)), sdy + float(rng.uniform(-0.10, 0.10))))
    for idx, (cx, dy) in enumerate(side_coords[:48]):
        side_bytes[idx // 8].append((round(cx, 2), round(dy, 2)))

    all_bytes = gap_a_bytes + gap_b_bytes + under_marks_bytes + [gut_byte] + side_bytes
    assert len(all_bytes) == 28
    byte_perm = rng.permutation(28)
    slots: List[Tuple[float, float]] = []
    for b in byte_perm:
        slots.extend(all_bytes[int(b)])
    assert len(slots) == Q_BITS_PER_COPY
    return slots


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
    for y in (8.0, 11.0, 14.0, 17.0):
        x = 16.0
        while x <= 167.2:
            top_cells.append((round(x, 2), y))
            x += 2.4

    left_cells: List[Tuple[float, float]] = []
    y = 28.0
    while y <= 270.4:
        for x in (6.5, 10.0):
            left_cells.append((x, round(y, 2)))
        y += 2.4

    right_cells: List[Tuple[float, float]] = []
    y = 28.0
    while y <= 270.4:
        for x in (199.0, 202.5):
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
        jx = round(cx + float(rng_j.uniform(-0.35, 0.35)), 2)
        jy = round(cy + float(rng_j.uniform(-0.35, 0.35)), 2)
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
    """Encodes canonical payload + 32-bit HMAC prefix into 224 RS(28,16) byte-grouped bits."""
    packet = encode_compact_v3_packet(payload, hmac_hex)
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


def find_question_anchors_on_page(page: fitz.Page) -> List[Tuple[int, float]]:
    """Returns sorted (q_num, y_mid_mm) for every Q{n}. question header on a fitz.Page."""
    pt_to_mm = 1.0 / MM_TO_PT
    anchors: List[Tuple[int, float]] = []
    seen_q: set = set()
    page_dict = page.get_text("dict")
    for block in page_dict.get("blocks", []):
        for line in block.get("lines", []):
            txt = "".join(span.get("text", "") for span in line.get("spans", [])).strip()
            m = _Q_LABEL_HDR_RE.match(txt)
            if not m:
                continue
            q_num = int(m.group(1))
            bbox = line.get("bbox")
            if not bbox or q_num in seen_q:
                continue
            x0_mm = float(bbox[0]) * pt_to_mm
            if x0_mm > 30.0:
                continue
            y_mid_mm = 0.5 * (float(bbox[1]) + float(bbox[3])) * pt_to_mm
            anchors.append((q_num, y_mid_mm))
            seen_q.add(q_num)
    anchors.sort(key=lambda item: item[1])
    return anchors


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
        if r:
            box = (r.x0 * pt_to_mm, r.y0 * pt_to_mm, r.x1 * pt_to_mm, r.y1 * pt_to_mm)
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


def draw_geometric_watermark_on_page(
    page: fitz.Page,
    bits: List[int],
    q_bits: Optional[List[int]] = None,
) -> None:
    """
    Draws the 4 outer corner bullseyes + 640 outer safe-margin micro-dot cells
    PLUS self-contained 232-bit per-question micro-cells inside every question
    block (strictly avoiding all text/drawing/image boxes).
    """
    if len(bits) != BITS_PER_COPY:
        raise ValueError(f"Expected {BITS_PER_COPY} watermark bits, got {len(bits)}")
    if q_bits is not None and len(q_bits) != Q_BITS_PER_COPY:
        raise ValueError(f"Expected {Q_BITS_PER_COPY} interior question bits, got {len(q_bits)}")

    text_guards, rule_guards = _collect_content_guard_rects_mm(page)
    q_anchors = find_question_anchors_on_page(page)

    shape = page.new_shape()

    # 1. Outer corner synchronization bullseyes
    for cx_mm, cy_mm in FIDUCIAL_CENTERS_MM:
        _draw_bullseye(shape, cx_mm, cy_mm, FIDUCIAL_OUTER_R_MM, FIDUCIAL_MID_R_MM, FIDUCIAL_CORE_R_MM)

    # 2. Outer margin / header / footer 640 differential micro-dot cells
    for cell_idx, (cx_mm, cy_mm) in enumerate(SAFE_CELL_GRID_MM):
        _draw_dot_cell(shape, cx_mm, cy_mm, bits[cell_idx % BITS_PER_COPY], DOT_OFFSET_MM, DOT_RADIUS_MM)

    # 3. Imperceptible interior question-zone micro-cells (each question carries all 224 compact bits)
    if q_bits:
        cell_reach = Q_DOT_OFFSET_MM + Q_DOT_RADIUS_MM
        for _q_num, y_mid_mm in q_anchors:
            for slot_idx, (cx_mm, dy_mm) in enumerate(Q_SLOT_OFFSETS_MM):
                cy_mm = y_mid_mm + dy_mm
                if cy_mm < 22.0 or cy_mm > (PAGE_H_MM - 22.0):
                    continue
                cell_box = (cx_mm - cell_reach, cy_mm - cell_reach, cx_mm + cell_reach, cy_mm + cell_reach)
                if _rect_overlaps_guards(cell_box, text_guards, pad_mm=0.25) or _rect_overlaps_guards(cell_box, rule_guards, pad_mm=0.05):
                    continue
                _draw_dot_cell(shape, cx_mm, cy_mm, q_bits[slot_idx], Q_DOT_OFFSET_MM, Q_DOT_RADIUS_MM)

    shape.commit(overlay=True)
