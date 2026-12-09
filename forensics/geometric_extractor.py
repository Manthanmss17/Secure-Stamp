"""
forensics/geometric_extractor.py
Stage B: Self-calibrating perspective, rotation, and cropped-page affine
alignment via concentric fiducials, differential diagonal cell sampling,
validity-masked multi-copy combining, and Reed-Solomon erasure/error decoding.
"""

from typing import Any, Dict, List, Optional, Tuple
import cv2
import numpy as np

from fingerprinting.fingerprint_generator import compute_payload_hmac
from fingerprinting.fingerprint_registry import DEFAULT_DB_PATH, list_active_fingerprints
from fingerprinting.geometric_watermark import (
    BITS_PER_COPY,
    CANON_H_PX,
    CANON_PX_PER_MM,
    CANON_W_PX,
    DOT_OFFSET_MM,
    FIDUCIAL_CENTERS_MM,
    Q_BITS_PER_COPY,
    Q_DOT_OFFSET_MM,
    Q_SLOT_OFFSETS_MM,
    Q_TEXT_LEFT_X_MM,
    Q_TEXT_RIGHT_X_MM,
    Q_V2_BITS_PER_COPY,
    Q_V2_SLOT_OFFSETS_MM,
    SAFE_CELL_GRID_MM,
    TOTAL_WM_CELLS,
    encode_question_v2_bits,
    encode_question_watermark_bits,
)
from .error_corrector import decode_and_correct_bits, decode_and_correct_compact_bits, decode_and_correct_v3_bits

FIDUCIAL_CANON_PX = np.array(
    [[cx * CANON_PX_PER_MM, cy * CANON_PX_PER_MM] for cx, cy in FIDUCIAL_CENTERS_MM],
    dtype=np.float32,
)


def _find_bullseye_in_roi(
    gray_roi: np.ndarray,
    expected_local_xy: Optional[Tuple[float, float]] = None,
) -> Optional[Tuple[float, float]]:
    """
    Detects a 3-ring concentric bullseye fiducial inside a corner ROI using
    nested contour hierarchy (RETR_TREE) with sub-pixel centroid refinement.
    """
    if gray_roi.size == 0:
        return None
    h, w = gray_roi.shape[:2]
    blur = cv2.GaussianBlur(gray_roi, (3, 3), 0)

    candidates: List[Tuple[float, float, float]] = []
    for binary in (
        cv2.adaptiveThreshold(blur, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C, cv2.THRESH_BINARY_INV, 25, 4),
        cv2.adaptiveThreshold(blur, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C, cv2.THRESH_BINARY_INV, 19, 3),
        cv2.threshold(blur, 0, 255, cv2.THRESH_BINARY_INV + cv2.THRESH_OTSU)[1],
    ):
        contours, hierarchy = cv2.findContours(binary, cv2.RETR_TREE, cv2.CHAIN_APPROX_SIMPLE)
        if hierarchy is None or len(contours) == 0:
            continue
        hier = hierarchy[0]
        for idx, cnt in enumerate(contours):
            child_idx = hier[idx][2]
            if child_idx < 0:
                continue
            grandchild_idx = hier[child_idx][2]
            if grandchild_idx < 0:
                continue
            area = cv2.contourArea(cnt)
            if area < 35 or area > 0.25 * h * w:
                continue
            peri = cv2.arcLength(cnt, True)
            if peri <= 0:
                continue
            circ = 4.0 * np.pi * area / (peri * peri)
            if circ < 0.50:
                continue
            m = cv2.moments(cnt)
            if m["m00"] <= 0:
                continue
            cx = float(m["m10"] / m["m00"])
            cy = float(m["m01"] / m["m00"])
            dist = (
                float(np.hypot(cx - expected_local_xy[0], cy - expected_local_xy[1]))
                if expected_local_xy is not None
                else 0.0
            )
            candidates.append((dist - 50.0 * circ, cx, cy))

    if not candidates:
        return None
    candidates.sort(key=lambda t: t[0])
    return candidates[0][1], candidates[0][2]


def _find_global_bullseyes(
    gray: np.ndarray,
    min_area: float = 18.0,
) -> List[Tuple[float, float]]:
    """Finds all concentric bullseye fiducials across the full image."""
    h, w = gray.shape[:2]
    blur = cv2.GaussianBlur(gray, (3, 3), 0)
    best: List[Tuple[float, float]] = []

    for binary in (
        cv2.adaptiveThreshold(blur, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C, cv2.THRESH_BINARY_INV, 31, 4),
        cv2.adaptiveThreshold(blur, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C, cv2.THRESH_BINARY_INV, 21, 3),
        cv2.threshold(blur, 0, 255, cv2.THRESH_BINARY_INV + cv2.THRESH_OTSU)[1],
    ):
        contours, hierarchy = cv2.findContours(binary, cv2.RETR_TREE, cv2.CHAIN_APPROX_SIMPLE)
        if hierarchy is None:
            continue
        hier = hierarchy[0]
        found: List[Tuple[float, float]] = []
        for idx, cnt in enumerate(contours):
            c1 = hier[idx][2]
            if c1 < 0 or hier[c1][2] < 0:
                continue
            area = cv2.contourArea(cnt)
            if area < min_area or area > 0.02 * h * w:
                continue
            peri = cv2.arcLength(cnt, True)
            if peri <= 0:
                continue
            circ = 4.0 * np.pi * area / (peri * peri)
            if circ < 0.52:
                continue
            m = cv2.moments(cnt)
            if m["m00"] > 0:
                pt = (float(m["m10"] / m["m00"]), float(m["m01"] / m["m00"]))
                # Deduplicate close detections within 10px
                if not any(np.hypot(pt[0] - x, pt[1] - y) < 10.0 for x, y in found):
                    found.append(pt)
        if len(found) > len(best):
            best = found

    return best


def _warp_from_two_fiducials(
    gray: np.ndarray,
    p_a: Tuple[float, float],
    p_b: Tuple[float, float],
    canon_a: Tuple[float, float],
    canon_b: Tuple[float, float],
    out_size: Tuple[int, int] = (CANON_W_PX, CANON_H_PX),
) -> Tuple[np.ndarray, np.ndarray]:
    """
    Computes an exact similarity affine warp from two fiducial endpoints
    (e.g. Top-Left + Top-Right on a cropped screenshot or question corridor)
    to canonical coordinates. Returns (warped_gray, valid_mask).
    """
    dx = p_b[0] - p_a[0]
    dy = p_b[1] - p_a[1]
    cdx = canon_b[0] - canon_a[0]
    cdy = canon_b[1] - canon_a[1]

    # Orthogonal vector rotated +90 deg clockwise in image space (x right, y down)
    src3 = np.array(
        [p_a, p_b, (p_a[0] - dy * 0.5, p_a[1] + dx * 0.5)],
        dtype=np.float32,
    )
    dst3 = np.array(
        [canon_a, canon_b, (canon_a[0] - cdy * 0.5, canon_a[1] + cdx * 0.5)],
        dtype=np.float32,
    )
    mat = cv2.getAffineTransform(src3, dst3)
    warped = cv2.warpAffine(gray, mat, out_size, flags=cv2.INTER_CUBIC, borderValue=255)
    mask = cv2.warpAffine(
        np.full_like(gray, 255),
        mat,
        out_size,
        flags=cv2.INTER_NEAREST,
        borderValue=0,
    )
    return warped, mask


def _align_to_canonical_a4(gray: np.ndarray) -> List[Tuple[str, np.ndarray, Optional[np.ndarray]]]:
    """
    Produces candidate canonical 2100x2970 grayscale frames + optional valid_mask via:
      1. Full-image 4-bullseye homography alignment
      2. Cropped-page 2-bullseye similarity alignment (top/bottom/left/right pairs)
      3. Portrait A4 direct resize + corner fiducial refinement across 90-deg rotations
    """
    frames: List[Tuple[str, np.ndarray, Optional[np.ndarray]]] = []

    # 1. Global bullseye detection (works regardless of aspect ratio or cropping!)
    for rot_tag, g_rot in (
        ("0deg", gray),
        ("180deg", cv2.rotate(gray, cv2.ROTATE_180)),
    ):
        rh, rw = g_rot.shape[:2]
        pts = _find_global_bullseyes(g_rot)

        if len(pts) >= 4:
            arr = np.array(pts, dtype=np.float32)
            s = arr.sum(axis=1)
            tl = arr[np.argmin(s)]
            br = arr[np.argmax(s)]
            diff = np.diff(arr, axis=1)
            tr = arr[np.argmin(diff)]
            bl = arr[np.argmax(diff)]
            quad_w = float(np.hypot(tr[0] - tl[0], tr[1] - tl[1]))
            quad_h = float(np.hypot(bl[0] - tl[0], bl[1] - tl[1]))
            if quad_w > 0.35 * rw and quad_h > 0.85 * quad_w:
                quad = np.array([tl, tr, bl, br], dtype=np.float32)
                mat = cv2.getPerspectiveTransform(quad, FIDUCIAL_CANON_PX)
                warped = cv2.warpPerspective(g_rot, mat, (CANON_W_PX, CANON_H_PX), flags=cv2.INTER_CUBIC, borderValue=255)
                mask = cv2.warpPerspective(np.full_like(g_rot, 255), mat, (CANON_W_PX, CANON_H_PX), flags=cv2.INTER_NEAREST, borderValue=0)
                frames.append((f"fiducial_homography_{rot_tag}", warped, mask))

        # 2. Cropped screenshot / partial-page 2-fiducial alignment (Top-2 / Bottom-2)
        if len(pts) >= 2:
            min_y = min(p[1] for p in pts)
            max_y = max(p[1] for p in pts)
            top_pts = sorted([p for p in pts if p[1] <= min(0.45 * rh, min_y + 0.12 * rh)], key=lambda p: p[0])
            if len(top_pts) >= 2 and (top_pts[-1][0] - top_pts[0][0]) > 0.45 * rw:
                w_img, w_mask = _warp_from_two_fiducials(
                    g_rot,
                    top_pts[0],
                    top_pts[-1],
                    tuple(FIDUCIAL_CANON_PX[0]),
                    tuple(FIDUCIAL_CANON_PX[1]),
                )
                frames.append((f"top2_affine_{rot_tag}", w_img, w_mask))

            bot_pts = sorted([p for p in pts if p[1] >= max(0.55 * rh, max_y - 0.12 * rh)], key=lambda p: p[0])
            if len(bot_pts) >= 2 and (bot_pts[-1][0] - bot_pts[0][0]) > 0.45 * rw:
                w_img, w_mask = _warp_from_two_fiducials(
                    g_rot,
                    bot_pts[0],
                    bot_pts[-1],
                    tuple(FIDUCIAL_CANON_PX[2]),
                    tuple(FIDUCIAL_CANON_PX[3]),
                )
                frames.append((f"bot2_affine_{rot_tag}", w_img, w_mask))

        # Also check explicit TL/TR ROIs directly on cropped top-half screenshots
        tl_roi = _find_bullseye_in_roi(g_rot[0 : max(1, int(rh * 0.35)), 0 : max(1, int(rw * 0.25))])
        tr_x0 = max(0, int(rw * 0.75))
        tr_roi = _find_bullseye_in_roi(g_rot[0 : max(1, int(rh * 0.35)), tr_x0:rw])
        if tl_roi is not None and tr_roi is not None:
            p_tl = tl_roi
            p_tr = (tr_x0 + tr_roi[0], tr_roi[1])
            if (p_tr[0] - p_tl[0]) > 0.45 * rw and abs(p_tr[1] - p_tl[1]) < 0.20 * rh:
                w_img, w_mask = _warp_from_two_fiducials(
                    g_rot,
                    p_tl,
                    p_tr,
                    tuple(FIDUCIAL_CANON_PX[0]),
                    tuple(FIDUCIAL_CANON_PX[1]),
                )
                frames.append((f"top2_roi_{rot_tag}", w_img, w_mask))

    # 3. Direct portrait A4 resize + corner refinement across 4 orientations
    for label, src in (
        ("0deg", gray),
        ("180deg", cv2.rotate(gray, cv2.ROTATE_180)),
        ("90deg", cv2.rotate(gray, cv2.ROTATE_90_CLOCKWISE)),
        ("270deg", cv2.rotate(gray, cv2.ROTATE_90_COUNTERCLOCKWISE)),
    ):
        sh, sw = src.shape[:2]
        if sh < sw:
            continue
        canon = cv2.resize(src, (CANON_W_PX, CANON_H_PX), interpolation=cv2.INTER_CUBIC)

        win = int(9.0 * CANON_PX_PER_MM)
        refined: List[List[float]] = []
        all_ok = True
        for fx, fy in FIDUCIAL_CANON_PX:
            x0 = max(0, int(fx) - win)
            y0 = max(0, int(fy) - win)
            x1 = min(CANON_W_PX, int(fx) + win)
            y1 = min(CANON_H_PX, int(fy) + win)
            hit = _find_bullseye_in_roi(canon[y0:y1, x0:x1], (fx - x0, fy - y0))
            if hit is None:
                all_ok = False
                break
            refined.append([x0 + hit[0], y0 + hit[1]])

        if all_ok:
            mat = cv2.getPerspectiveTransform(np.array(refined, dtype=np.float32), FIDUCIAL_CANON_PX)
            refined_canon = cv2.warpPerspective(canon, mat, (CANON_W_PX, CANON_H_PX), flags=cv2.INTER_CUBIC, borderValue=255)
            frames.append((f"corner_refined_{label}", refined_canon, None))

        frames.append((f"direct_{label}", canon, None))

    return frames


def _sample_cell_scores(
    canon_gray: np.ndarray,
    valid_mask: Optional[np.ndarray] = None,
) -> Tuple[np.ndarray, np.ndarray]:
    """
    Computes differential diagonal darkness scores and cell validity mask for all
    640 watermark cells.
    """
    d_px = DOT_OFFSET_MM * CANON_PX_PER_MM
    r = 3
    scores = np.zeros(TOTAL_WM_CELLS, dtype=np.float32)
    cell_valid = np.ones(TOTAL_WM_CELLS, dtype=bool)
    dark = 255.0 - canon_gray.astype(np.float32)

    def patch_mean(x: float, y: float) -> float:
        ix = int(round(x))
        iy = int(round(y))
        x0 = max(0, ix - r)
        y0 = max(0, iy - r)
        x1 = min(CANON_W_PX, ix + r + 1)
        y1 = min(CANON_H_PX, iy + r + 1)
        if x1 <= x0 or y1 <= y0:
            return 0.0
        return float(np.mean(dark[y0:y1, x0:x1]))

    for idx, (cx_mm, cy_mm) in enumerate(SAFE_CELL_GRID_MM):
        cx = cx_mm * CANON_PX_PER_MM
        cy = cy_mm * CANON_PX_PER_MM
        ix, iy = int(round(cx)), int(round(cy))
        if valid_mask is not None:
            x0 = max(0, ix - 8)
            y0 = max(0, iy - 8)
            x1 = min(CANON_W_PX, ix + 9)
            y1 = min(CANON_H_PX, iy + 9)
            if x1 <= x0 or y1 <= y0 or np.min(valid_mask[y0:y1, x0:x1]) == 0:
                cell_valid[idx] = False
                continue

        diag_main = patch_mean(cx - d_px, cy - d_px) + patch_mean(cx + d_px, cy + d_px)
        diag_anti = patch_mean(cx + d_px, cy - d_px) + patch_mean(cx - d_px, cy + d_px)
        scores[idx] = diag_main - diag_anti

    return scores, cell_valid


def _decode_from_scores(
    scores: np.ndarray,
    cell_valid: Optional[np.ndarray] = None,
) -> Tuple[Optional[Dict[str, Any]], Dict[str, Any]]:
    """
    Combines available redundant copies cleanly (excluding out-of-frame cells)
    and tries Reed-Solomon decoding with erasure positions, plus per-copy fallbacks.
    """
    v_all = cell_valid if cell_valid is not None else np.ones(TOTAL_WM_CELLS, dtype=bool)
    v0 = v_all[:BITS_PER_COPY]
    v1 = v_all[BITS_PER_COPY : 2 * BITS_PER_COPY]
    s0 = scores[:BITS_PER_COPY]
    s1 = scores[BITS_PER_COPY : 2 * BITS_PER_COPY]

    comb = np.zeros(BITS_PER_COPY, dtype=np.float32)
    comb_v = np.zeros(BITS_PER_COPY, dtype=bool)
    for i in range(BITS_PER_COPY):
        if v0[i] and v1[i]:
            comb[i] = s0[i] + s1[i]
            comb_v[i] = True
        elif v0[i]:
            comb[i] = s0[i]
            comb_v[i] = True
        elif v1[i]:
            comb[i] = s1[i]
            comb_v[i] = True

    candidates = [
        ("combined_soft", comb, comb_v),
        ("copy_0", s0, v0),
        ("copy_1", s1, v1),
    ]
    last_telemetry: Dict[str, Any] = {}
    for mode, vec, vmask in candidates:
        if int(np.sum(vmask)) < 160:
            continue
        bits = [1 if float(v) > 0.0 else 0 for v in vec]
        decoded, telemetry = decode_and_correct_bits(bits, valid_mask=list(bool(x) for x in vmask))
        last_telemetry = {**telemetry, "copy_mode": mode}
        if decoded is not None:
            return decoded, last_telemetry
    return None, last_telemetry


def _sample_question_strip(
    strip_gray: np.ndarray,
    strip_mask: np.ndarray,
    canon_dy: float = -3.5,
    slot_offsets: Optional[List[Tuple[float, float]]] = None,
) -> Tuple[np.ndarray, np.ndarray]:
    """Samples jittered interior cells on a locally warped 2100x320 question strip."""
    use_slots = slot_offsets if slot_offsets is not None else Q_SLOT_OFFSETS_MM
    coords = [(cx_mm * CANON_PX_PER_MM, 200.0 + canon_dy + dy_mm * CANON_PX_PER_MM) for cx_mm, dy_mm in use_slots]

    d_px = Q_DOT_OFFSET_MM * CANON_PX_PER_MM
    r = 2
    sh, sw = strip_gray.shape[:2]
    dark = 255.0 - strip_gray.astype(np.float32)
    scores = np.zeros(len(coords), dtype=np.float32)
    valid = np.ones(len(coords), dtype=bool)

    def patch_mean(px: float, py: float) -> float:
        ix, iy = int(round(px)), int(round(py))
        x0, x1 = max(0, ix - r), min(sw, ix + r + 1)
        y0, y1 = max(0, iy - r), min(sh, iy + r + 1)
        if x1 <= x0 or y1 <= y0:
            return 0.0
        return float(np.mean(dark[y0:y1, x0:x1]))

    for idx, (cx, cy) in enumerate(coords):
        ix, iy = int(round(cx)), int(round(cy))
        x0, x1 = max(0, ix - 7), min(sw, ix + 8)
        y0, y1 = max(0, iy - 7), min(sh, iy + 8)
        if x1 <= x0 or y1 <= y0 or np.min(strip_mask[y0:y1, x0:x1]) == 0:
            valid[idx] = False
            continue
        diag_main = patch_mean(cx - d_px, cy - d_px) + patch_mean(cx + d_px, cy + d_px)
        diag_anti = patch_mean(cx + d_px, cy - d_px) + patch_mean(cx - d_px, cy + d_px)
        scores[idx] = diag_main - diag_anti
        if abs(scores[idx]) < 0.25:
            valid[idx] = False

    return scores, valid


def _deskew_dark_text(gray: np.ndarray) -> np.ndarray:
    """Deskews minor angular tilt (-10..+10 deg) using dark text horizontal projection variance."""
    h, w = gray.shape[:2]
    scale = min(1.0, 650.0 / max(1, max(h, w)))
    small = cv2.resize(gray, None, fx=scale, fy=scale, interpolation=cv2.INTER_AREA) if scale < 0.99 else gray
    _, txt = cv2.threshold(small, 0, 255, cv2.THRESH_BINARY_INV + cv2.THRESH_OTSU)
    sh, sw = small.shape[:2]
    best_ang = 0.0
    best_var = float(np.var(np.sum(txt > 0, axis=1)))
    for ang in np.arange(-10.0, 10.25, 0.5):
        if abs(ang) < 0.2:
            continue
        rm = cv2.getRotationMatrix2D((sw / 2.0, sh / 2.0), float(ang), 1.0)
        rot_t = cv2.warpAffine(txt, rm, (sw, sh), flags=cv2.INTER_NEAREST, borderValue=0)
        v = float(np.var(np.sum(rot_t > 0, axis=1)))
        if v > best_var:
            best_var = v
            best_ang = float(ang)
    if abs(best_ang) < 0.4:
        return gray
    rm_full = cv2.getRotationMatrix2D((w / 2.0, h / 2.0), best_ang, 1.0)
    return cv2.warpAffine(gray, rm_full, (w, h), flags=cv2.INTER_CUBIC, borderValue=255)


def _find_text_question_rows(gray: np.ndarray) -> List[Tuple[Tuple[float, float], Tuple[float, float]]]:
    """
    Detects printed 'Q{n}. ... [xx Marks]' question header rows directly from
    dark printed ink (supports both inline Q{n}.+text+[Marks] and legacy 2-line headers).
    Returns sorted [(L_txt_i, R_txt_i), ...].
    """
    h, w = gray.shape[:2]
    _, txt = cv2.threshold(gray, 0, 255, cv2.THRESH_BINARY_INV + cv2.THRESH_OTSU)
    row_ink = np.sum(txt > 0, axis=1)

    bands: List[Tuple[int, int]] = []
    start: Optional[int] = None
    for y in range(h):
        if row_ink[y] >= 5:
            if start is None:
                start = y
        elif start is not None:
            if 4 <= (y - start) <= max(18, int(0.04 * w)):
                bands.append((start, y))
            start = None
    if start is not None and 4 <= (h - start) <= max(18, int(0.04 * w)):
        bands.append((start, h))

    cands: List[Tuple[Tuple[float, float], Tuple[float, float], float]] = []
    for y0, y1 in bands:
        col_ink = np.sum(txt[y0:y1, :] > 0, axis=0)
        xs = np.where(col_ink >= 1)[0]
        if len(xs) < 8:
            continue
        x_l = int(xs[0])
        x_r = int(xs[-1])
        span = x_r - x_l
        if span < 0.45 * w:
            continue

        left_ink = int(np.sum(txt[y0:y1, x_l : x_l + int(0.045 * span)] > 0))
        right_ink = int(np.sum(txt[y0:y1, x_r - int(0.115 * span) : x_r + 1] > 0))
        if left_ink < 8 or right_ink < 14:
            continue

        # 1) Legacy 2-line header: wide empty span in the middle
        mid_l = x_l + int(0.09 * span)
        mid_r = x_r - int(0.15 * span)
        is_legacy_empty_mid = mid_r > mid_l and int(np.sum(txt[y0:y1, mid_l:mid_r] > 0)) <= 4

        # 2) Inline header: clean blank vertical gutters after Q{n}. and before [xx Marks], with body ink in middle
        g1_a, g1_b = x_l + int(0.043 * span), x_l + int(0.059 * span)
        g2_a, g2_b = x_r - int(0.118 * span), x_r - int(0.102 * span)
        body_a, body_b = x_l + int(0.068 * span), x_r - int(0.130 * span)
        is_inline_hdr = (
            g1_b > g1_a
            and g2_b > g2_a
            and body_b > body_a
            and int(np.sum(txt[y0:y1, g1_a:g1_b] > 0)) <= 2
            and int(np.sum(txt[y0:y1, g2_a:g2_b] > 0)) <= 2
            and int(np.sum(txt[y0:y1, body_a:body_b] > 0)) >= 18
        )

        if not (is_legacy_empty_mid or is_inline_hdr):
            continue

        ym = 0.5 * (y0 + y1)
        cands.append(((float(x_l), ym), (float(x_r), ym), float(span)))

    if not cands:
        return []
    if len(cands) == 1:
        return [(cands[0][0], cands[0][1])]

    spans = [c[2] for c in cands]
    med_span = float(np.median(spans))
    return [(pl, pr) for pl, pr, sp in cands if 0.88 * med_span <= sp <= 1.12 * med_span]


def _try_verified_interior_correlation(
    warped_rows: List[Tuple[np.ndarray, np.ndarray]],
    rot_tag: str,
    pass_tag: str,
    db_path: str,
) -> Optional[Dict[str, Any]]:
    """
    High-significance fallback for heavily cropped/rule-occluded interior strips
    where scattered missing bits exceed RS erasure slack: requires >= 150 valid
    bits and >= 92% match (p < 1e-20) against an active registered fingerprint.
    """
    try:
        active_fps = list_active_fingerprints(db_path=db_path, include_inactive=False, limit=120)
    except Exception:
        return None
    if not active_fps:
        return None

    dy_cands = (-5.0, -3.5, -2.0, 0.0, 2.0, 4.0, 5.0)
    for ver_tag, slot_offsets, enc_fn in (
        ("v3", Q_SLOT_OFFSETS_MM, encode_question_watermark_bits),
        ("v2", Q_V2_SLOT_OFFSETS_MM, encode_question_v2_bits),
    ):
        nbits = len(slot_offsets)
        # Pre-sample all dy candidates once per row
        per_row_cands: List[List[Tuple[float, np.ndarray, np.ndarray, List[int]]]] = []
        for wi, wm in warped_rows:
            r_list: List[Tuple[float, np.ndarray, np.ndarray, List[int]]] = []
            for dy in dy_cands:
                sc, vl = _sample_question_strip(wi, wm, canon_dy=dy, slot_offsets=slot_offsets)
                if int(np.sum(vl)) >= 50:
                    r_list.append((dy, sc, vl, [1 if float(x) > 0.0 else 0 for x in sc]))
            if r_list:
                per_row_cands.append(r_list)

        if not per_row_cands:
            continue

        best_ratio = 0.0
        best_match_cnt = 0
        best_valid_cnt = 0
        best_fp = None
        best_hmac = ""

        for fp in active_fps:
            try:
                cp = fp.get("canonical_payload")
                if not cp:
                    continue
                hmac_hex = compute_payload_hmac(cp)
                exp_bits = enc_fn(cp, hmac_hex)
            except Exception:
                continue

            # For each row select its best vertical nudge (>= 85% row match avoids edge clip/inverted shift)
            acc_s = np.zeros(nbits, dtype=np.float32)
            acc_v = np.zeros(nbits, dtype=bool)
            for r_list in per_row_cands:
                best_row = None
                best_row_score = -1.0
                for _dy, sc, vl, g_bits in r_list:
                    vc = int(np.sum(vl))
                    mc = sum(1 for i in range(nbits) if vl[i] and g_bits[i] == exp_bits[i])
                    if vc > 0 and (mc / vc) > best_row_score:
                        best_row_score = mc / vc
                        best_row = (sc, vl)
                if best_row is not None and best_row_score >= 0.85:
                    rsc, rvl = best_row
                    for i in range(nbits):
                        if rvl[i]:
                            acc_s[i] += rsc[i]
                            acc_v[i] = True

            n_valid = int(np.sum(acc_v))
            if n_valid < 150:
                continue
            got_bits = [1 if float(x) > 0.0 else 0 for x in acc_s]
            m_cnt = sum(1 for i in range(nbits) if acc_v[i] and got_bits[i] == exp_bits[i])
            ratio = m_cnt / max(1, n_valid)
            if ratio >= 0.92 and (ratio > best_ratio or (ratio == best_ratio and m_cnt > best_match_cnt)):
                best_ratio = ratio
                best_match_cnt = m_cnt
                best_valid_cnt = n_valid
                best_fp = fp
                best_hmac = hmac_hex

        if best_fp is not None:
            return {
                "layer_type": "geometric",
                "status": "SUCCESS",
                "decoded": {
                    "version": 3 if ver_tag == "v3" else 2,
                    "fingerprint_id": best_fp["fingerprint_id"],
                    "hmac_prefix": best_hmac[:8],
                },
                "ecc_telemetry": {
                    "ok": True,
                    "errors_corrected": best_valid_cnt - best_match_cnt,
                    "erasures_used": nbits - best_valid_cnt,
                    "matched_bits": f"{best_match_cnt}/{best_valid_cnt}",
                    "alignment": f"question_interior_corr_{ver_tag}:{rot_tag}:{pass_tag}",
                    "rows_used": len(warped_rows),
                },
                "method": f"question_interior_{ver_tag}_corr:{rot_tag}:rows={len(warped_rows)}",
                "raw_scores": None,
            }
    return None


def _extract_question_interior(gray: np.ndarray, db_path: str = DEFAULT_DB_PATH) -> Optional[Dict[str, Any]]:
    """
    Recovers Layer 2 from tightly cropped question-only images (even a single
    isolated question crop with all borders and QR cropped off) by locking onto
    existing printed question headers ('Q{n}.' and '[xx Marks]').
    """
    for rot_tag, g_rot in (
        ("0deg", gray),
        ("180deg", cv2.rotate(gray, cv2.ROTATE_180)),
        ("90deg", cv2.rotate(gray, cv2.ROTATE_90_CLOCKWISE)),
        ("270deg", cv2.rotate(gray, cv2.ROTATE_90_COUNTERCLOCKWISE)),
    ):
        for pass_tag, g_work in (("raw", g_rot), ("deskew", _deskew_dark_text(g_rot))):
            rows = _find_text_question_rows(g_work)
            if not rows:
                continue

            warped_rows: List[Tuple[np.ndarray, np.ndarray]] = []
            for p_l, p_r in rows:
                w_img, w_mask = _warp_from_two_fiducials(
                    g_work,
                    p_l,
                    p_r,
                    (Q_TEXT_LEFT_X_MM * CANON_PX_PER_MM, 200.0),
                    (Q_TEXT_RIGHT_X_MM * CANON_PX_PER_MM, 200.0),
                    out_size=(CANON_W_PX, 320),
                )
                warped_rows.append((w_img, w_mask))

            # 1. Blind Reed-Solomon v3 (224-bit, RS(28,16)) & v2 (232-bit, RS(29,21))
            for canon_dy in (-5.0, -3.5, -2.0, 0.0, 2.0, 4.0, 5.0):
                per_row_v3 = [_sample_question_strip(wi, wm, canon_dy=canon_dy, slot_offsets=Q_SLOT_OFFSETS_MM) for wi, wm in warped_rows]
                acc_s3 = np.zeros(Q_BITS_PER_COPY, dtype=np.float32)
                acc_v3 = np.zeros(Q_BITS_PER_COPY, dtype=bool)
                for rs, rv in per_row_v3:
                    for slot_i in range(len(rs)):
                        if rv[slot_i]:
                            acc_s3[slot_i] += rs[slot_i]
                            acc_v3[slot_i] = True
                attempt_v3: List[Tuple[str, np.ndarray, np.ndarray]] = [("combined", acc_s3, acc_v3)]
                if len(per_row_v3) > 1:
                    for r_i, (rs, rv) in enumerate(per_row_v3):
                        attempt_v3.append((f"row_{r_i}", rs, rv))
                for vec_tag, vec_s, vec_v in attempt_v3:
                    if int(np.sum(vec_v)) < 128:
                        continue
                    bits = [1 if float(v) > 0.0 else 0 for v in vec_s]
                    decoded, telemetry = decode_and_correct_v3_bits(bits, valid_mask=list(bool(x) for x in vec_v))
                    if decoded is not None:
                        return {
                            "layer_type": "geometric",
                            "status": "SUCCESS",
                            "decoded": decoded,
                            "ecc_telemetry": {
                                **telemetry,
                                "alignment": f"question_interior_v3:{rot_tag}:{pass_tag}:dy={canon_dy}:{vec_tag}",
                                "rows_used": len(rows),
                            },
                            "method": f"question_interior_v3:{rot_tag}:rows={len(rows)}",
                            "raw_scores": None,
                        }

            # 2. High-significance active-registry correlation fallback for heavily clipped partial crops
            corr_res = _try_verified_interior_correlation(warped_rows, rot_tag, pass_tag, db_path=db_path)
            if corr_res is not None:
                return corr_res
    return None


def extract_geometric_from_image(
    bgr: np.ndarray,
    warped_a4_bgr: Optional[np.ndarray] = None,
    db_path: str = DEFAULT_DB_PATH,
) -> Dict[str, Any]:
    """
    Extracts and Reed-Solomon-decodes the Layer 2 distributed geometric watermark
    from a single page image (full page, rotated, perspective-warped, or question-only cropped).
    """
    candidate_inputs: List[Tuple[str, np.ndarray]] = []
    gray_orig = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY) if bgr.ndim == 3 else bgr
    # Check original first so top-2 fiducials on cropped screenshots align immediately
    candidate_inputs.append(("original", gray_orig))
    if warped_a4_bgr is not None:
        candidate_inputs.append(("warped_a4", cv2.cvtColor(warped_a4_bgr, cv2.COLOR_BGR2GRAY)))

    all_scores: List[np.ndarray] = []
    last_err: Dict[str, Any] = {}

    for src_name, gray in candidate_inputs:
        for align_name, canon, mask in _align_to_canonical_a4(gray):
            scores, cvalid = _sample_cell_scores(canon, valid_mask=mask)
            if align_name.startswith(("corner_refined_0deg", "fiducial_homography_0deg")):
                all_scores.append(scores)
            decoded, telemetry = _decode_from_scores(scores, cell_valid=cvalid)
            last_err = {**telemetry, "alignment": f"{src_name}:{align_name}"}
            if decoded is not None:
                return {
                    "layer_type": "geometric",
                    "status": "SUCCESS",
                    "decoded": decoded,
                    "ecc_telemetry": last_err,
                    "method": f"{src_name}:{align_name}:{telemetry.get('copy_mode')}",
                    "raw_scores": scores,
                }

    # Interior question-zone fallback (survives crops that strip all 4 borders/QR)
    interior_res = _extract_question_interior(gray_orig, db_path=db_path)
    if interior_res is not None:
        return interior_res

    return {
        "layer_type": "geometric",
        "status": "FAILED",
        "decoded": None,
        "ecc_telemetry": last_err,
        "method": None,
        "raw_scores": all_scores[0] if all_scores else None,
    }


def extract_geometric_multipage(
    page_items: List[Tuple[np.ndarray, Optional[np.ndarray]]],
    db_path: str = DEFAULT_DB_PATH,
) -> Dict[str, Any]:
    """
    Runs geometric extraction per page and also performs cross-page soft-score
    accumulation when single-page SNR is noisy.
    """
    collected_scores: List[np.ndarray] = []
    best_fail: Dict[str, Any] = {"layer_type": "geometric", "status": "FAILED", "decoded": None}

    for page_idx, (bgr, warped) in enumerate(page_items):
        res = extract_geometric_from_image(bgr, warped_a4_bgr=warped, db_path=db_path)
        if res.get("status") == "SUCCESS":
            res.pop("raw_scores", None)
            res["page_index"] = page_idx + 1
            return res
        if res.get("raw_scores") is not None:
            collected_scores.append(res["raw_scores"])
        res.pop("raw_scores", None)
        best_fail = res

    if len(collected_scores) > 1:
        summed = np.sum(collected_scores, axis=0)
        decoded, telemetry = _decode_from_scores(summed)
        if decoded is not None:
            return {
                "layer_type": "geometric",
                "status": "SUCCESS",
                "decoded": decoded,
                "ecc_telemetry": {**telemetry, "pages_combined": len(collected_scores)},
                "method": f"multipage_soft_combine_{len(collected_scores)}p",
            }

    return best_fail
