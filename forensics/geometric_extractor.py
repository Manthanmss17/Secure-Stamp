"""
forensics/geometric_extractor.py
Stage B: Self-calibrating perspective, rotation, and cropped-page affine
alignment via concentric fiducials, differential diagonal cell sampling,
validity-masked multi-copy combining, and Reed-Solomon erasure/error decoding.
"""

from typing import Any, Dict, List, Optional, Tuple
import cv2
import numpy as np

from fingerprinting.fingerprint_generator import compute_payload_hmac, compute_question_payload_hmac
from fingerprinting.fingerprint_registry import (
    DEFAULT_DB_PATH,
    list_active_fingerprints,
    list_active_question_fingerprints,
)
from fingerprinting.geometric_watermark import (
    BITS_PER_COPY,
    CANON_H_PX,
    CANON_PX_PER_MM,
    CANON_W_PX,
    DOT_OFFSET_MM,
    FIDUCIAL_CENTERS_MM,
    Q_BITS_PER_COPY,
    Q_BOX_L_MM,
    Q_BOX_R_MM,
    Q_DOT_OFFSET_MM,
    Q_SLOT_OFFSETS_MM,
    Q_SLOT_OFFSETS_UV_MM,
    Q_TEXT_LEFT_X_MM,
    Q_TEXT_RIGHT_X_MM,
    Q_V2_BITS_PER_COPY,
    Q_V2_SLOT_OFFSETS_MM,
    SAFE_CELL_GRID_MM,
    TOTAL_WM_CELLS,
    encode_question_v2_bits,
    encode_question_v4_watermark_bits,
    encode_question_watermark_bits,
    question_uv_to_mm,
)
from .error_corrector import (
    decode_and_correct_bits,
    decode_and_correct_compact_bits,
    decode_and_correct_compact_bits_gf2,
    decode_and_correct_question_bits,
    decode_and_correct_v3_bits,
)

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
        cv2.adaptiveThreshold(blur, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C, cv2.THRESH_BINARY_INV, 25, 3),
        cv2.adaptiveThreshold(blur, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C, cv2.THRESH_BINARY_INV, 19, 2),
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
            if area < 18 or area > 0.25 * h * w:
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


def _is_isolated_corner_mark(binary_inv: np.ndarray, cx: float, cy: float, area: float) -> bool:
    """Rejects interior characters like O/0/8 surrounded tightly by horizontal text neighbors."""
    h, w = binary_inv.shape[:2]
    r_est = max(4.0, float(np.sqrt(max(area, 1.0) / np.pi)))
    ix, iy = int(round(cx)), int(round(cy))
    in_r = int(round(1.35 * r_est))
    out_r = int(round(3.2 * r_est))
    x0, y0 = max(0, ix - out_r), max(0, iy - out_r)
    x1, y1 = min(w, ix + out_r + 1), min(h, iy + out_r + 1)
    if x1 <= x0 or y1 <= y0:
        return False
    patch = (binary_inv[y0:y1, x0:x1] > 0).copy()
    px, py = ix - x0, iy - y0
    ix0, iy0 = max(0, px - in_r), max(0, py - in_r)
    ix1, iy1 = min(patch.shape[1], px + in_r + 1), min(patch.shape[0], py + in_r + 1)
    patch[iy0:iy1, ix0:ix1] = False
    annulus_area = max(1, patch.size - (ix1 - ix0) * (iy1 - iy0))
    return (float(np.sum(patch)) / float(annulus_area)) <= 0.14


def _make_bullseye_template(r_outer_mm: float = 1.45) -> np.ndarray:
    """Generates ideal normalized grayscale template matching rendered corner bullseye."""
    sz = int(round((r_outer_mm * 2.0 + 1.4) * CANON_PX_PER_MM)) | 1
    tmpl = np.full((sz, sz), 255.0, dtype=np.float32)
    c = sz // 2
    scale = CANON_PX_PER_MM
    r1 = max(2, int(round(r_outer_mm * scale)))
    r2 = max(1, int(round((r_outer_mm * 0.60) * scale)))
    r3 = max(1, int(round((r_outer_mm * 0.25) * scale)))
    cv2.circle(tmpl, (c, c), r1, 194.0, -1, lineType=cv2.LINE_AA)
    cv2.circle(tmpl, (c, c), r2, 255.0, -1, lineType=cv2.LINE_AA)
    cv2.circle(tmpl, (c, c), r3, 194.0, -1, lineType=cv2.LINE_AA)
    return tmpl


_BULLSEYE_TMPLS = [_make_bullseye_template(1.45), _make_bullseye_template(0.95)]


def _find_bullseye_by_template(gray_roi: np.ndarray, expected_xy: Tuple[float, float]) -> Optional[Tuple[float, float, float]]:
    """Template-correlation fallback when low DPI or blur prevents 3-ring contour nesting."""
    rh, rw = gray_roi.shape[:2]
    g_f = gray_roi.astype(np.float32)
    best_score = 0.0
    best_xy: Optional[Tuple[float, float]] = None
    for tmpl in _BULLSEYE_TMPLS:
        th, tw = tmpl.shape[:2]
        if rh <= th + 4 or rw <= tw + 4:
            continue
        res = cv2.matchTemplate(g_f, tmpl, cv2.TM_CCOEFF_NORMED)
        _, max_val, _, max_loc = cv2.minMaxLoc(res)
        if max_val > best_score:
            best_score = float(max_val)
            best_xy = (float(max_loc[0] + tw * 0.5), float(max_loc[1] + th * 0.5))
    if best_xy is not None and best_score >= 0.56:
        return best_xy[0], best_xy[1], best_score
    return None


def _find_global_bullseyes(
    gray: np.ndarray,
    min_area: float = 8.0,
) -> List[Tuple[float, float]]:
    """Finds isolated concentric bullseye fiducials across the full image."""
    h, w = gray.shape[:2]
    gray_clahe = cv2.createCLAHE(clipLimit=2.0, tileGridSize=(8, 8)).apply(gray)
    blur = cv2.GaussianBlur(gray, (3, 3), 0)
    blur_c = cv2.GaussianBlur(gray_clahe, (3, 3), 0)
    best: List[Tuple[float, float]] = []

    for binary in (
        cv2.adaptiveThreshold(blur, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C, cv2.THRESH_BINARY_INV, 31, 3),
        cv2.adaptiveThreshold(blur, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C, cv2.THRESH_BINARY_INV, 21, 2),
        cv2.adaptiveThreshold(blur_c, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C, cv2.THRESH_BINARY_INV, 29, 4),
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
            if circ < 0.50:
                continue
            m = cv2.moments(cnt)
            if m["m00"] > 0:
                pt = (float(m["m10"] / m["m00"]), float(m["m01"] / m["m00"]))
                if not _is_isolated_corner_mark(binary, pt[0], pt[1], area):
                    continue
                if not any(np.hypot(pt[0] - x, pt[1] - y) < 12.0 for x, y in found):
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

    h0, w0 = gray.shape[:2]
    is_narrow_strip = (w0 >= 400 and h0 < int(0.42 * w0)) or (h0 < 220 and w0 >= 300)

    # 1. Global bullseye detection (skip corner fiducial warps on narrow horizontal strips)
    if not is_narrow_strip:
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

            # 2. Cropped screenshot / widescreen viewer 2- or 3-fiducial alignment
            if len(pts) >= 2:
                min_y = min(p[1] for p in pts)
                max_y = max(p[1] for p in pts)
                top_pts = sorted([p for p in pts if p[1] <= min(0.50 * rh, min_y + 0.14 * rh)], key=lambda p: p[0])
                bot_pts = sorted([p for p in pts if p[1] >= max(0.50 * rh, max_y - 0.14 * rh)], key=lambda p: p[0])

                # Try 3-corner affine when 3 distinct extreme corners exist (e.g., obscured/cropped 4th corner)
                if len(pts) == 3:
                    xs_p = sorted(pts, key=lambda p: p[0])
                    ys_p = sorted(pts, key=lambda p: p[1])
                    if xs_p[2][0] - xs_p[0][0] > 0.18 * rw and ys_p[2][1] - ys_p[0][1] > 0.25 * rh:
                        src_tri = []
                        dst_tri = []
                        x_mid = 0.5 * (xs_p[0][0] + xs_p[2][0])
                        y_mid = 0.5 * (ys_p[0][1] + ys_p[2][1])
                        used_slots = set()
                        for px, py in pts:
                            slot = (2 if py > y_mid else 0) + (1 if px > x_mid else 0)
                            if slot not in used_slots:
                                used_slots.add(slot)
                                src_tri.append([px, py])
                                dst_tri.append(FIDUCIAL_CANON_PX[slot])
                        if len(src_tri) == 3:
                            mat3 = cv2.getAffineTransform(np.array(src_tri, dtype=np.float32), np.array(dst_tri, dtype=np.float32))
                            w3 = cv2.warpAffine(g_rot, mat3, (CANON_W_PX, CANON_H_PX), flags=cv2.INTER_CUBIC, borderValue=255)
                            m3 = cv2.warpAffine(np.full_like(g_rot, 255), mat3, (CANON_W_PX, CANON_H_PX), flags=cv2.INTER_NEAREST, borderValue=0)
                            frames.append((f"tri3_affine_{rot_tag}", w3, m3))

                if len(top_pts) >= 2 and (top_pts[-1][0] - top_pts[0][0]) > 0.18 * rw:
                    w_img, w_mask = _warp_from_two_fiducials(
                        g_rot,
                        top_pts[0],
                        top_pts[-1],
                        tuple(FIDUCIAL_CANON_PX[0]),
                        tuple(FIDUCIAL_CANON_PX[1]),
                    )
                    frames.append((f"top2_affine_{rot_tag}", w_img, w_mask))

                if len(bot_pts) >= 2 and (bot_pts[-1][0] - bot_pts[0][0]) > 0.18 * rw:
                    w_img, w_mask = _warp_from_two_fiducials(
                        g_rot,
                        bot_pts[0],
                        bot_pts[-1],
                        tuple(FIDUCIAL_CANON_PX[2]),
                        tuple(FIDUCIAL_CANON_PX[3]),
                    )
                    frames.append((f"bot2_affine_{rot_tag}", w_img, w_mask))

                left_pts = sorted([p for p in pts if p[0] <= min(0.45 * rw, min(x for x, _ in pts) + 0.14 * rw)], key=lambda p: p[1])
                right_pts = sorted([p for p in pts if p[0] >= max(0.55 * rw, max(x for x, _ in pts) - 0.14 * rw)], key=lambda p: p[1])
                if len(left_pts) >= 2 and (left_pts[-1][1] - left_pts[0][1]) > 0.25 * rh:
                    w_img, w_mask = _warp_from_two_fiducials(
                        g_rot,
                        left_pts[0],
                        left_pts[-1],
                        tuple(FIDUCIAL_CANON_PX[0]),
                        tuple(FIDUCIAL_CANON_PX[2]),
                    )
                    frames.append((f"left2_affine_{rot_tag}", w_img, w_mask))
                if len(right_pts) >= 2 and (right_pts[-1][1] - right_pts[0][1]) > 0.25 * rh:
                    w_img, w_mask = _warp_from_two_fiducials(
                        g_rot,
                        right_pts[0],
                        right_pts[-1],
                        tuple(FIDUCIAL_CANON_PX[1]),
                        tuple(FIDUCIAL_CANON_PX[3]),
                    )
                    frames.append((f"right2_affine_{rot_tag}", w_img, w_mask))

            # Also check explicit TL/TR/BL/BR corner ROIs (contour OR template match) on cropped halves
            tl_win = g_rot[0 : max(1, int(rh * 0.35)), 0 : max(1, int(rw * 0.30))]
            tr_x0 = max(0, int(rw * 0.65))
            tr_win = g_rot[0 : max(1, int(rh * 0.35)), tr_x0:rw]
            tl_roi = _find_bullseye_in_roi(tl_win)
            if tl_roi is None and tl_win.shape[0] >= 40 and tl_win.shape[1] >= 40:
                th_tl = _find_bullseye_by_template(tl_win, (tl_win.shape[1] * 0.3, tl_win.shape[0] * 0.3))
                if th_tl is not None and th_tl[2] >= 0.48:
                    tl_roi = (th_tl[0], th_tl[1])
            tr_roi = _find_bullseye_in_roi(tr_win)
            if tr_roi is None and tr_win.shape[0] >= 40 and tr_win.shape[1] >= 40:
                th_tr = _find_bullseye_by_template(tr_win, (tr_win.shape[1] * 0.7, tr_win.shape[0] * 0.3))
                if th_tr is not None and th_tr[2] >= 0.48:
                    tr_roi = (th_tr[0], th_tr[1])
            if tl_roi is not None and tr_roi is not None:
                p_tl = tl_roi
                p_tr = (tr_x0 + tr_roi[0], tr_roi[1])
                if (p_tr[0] - p_tl[0]) > 0.20 * rw and abs(p_tr[1] - p_tl[1]) < 0.20 * rh:
                    w_img, w_mask = _warp_from_two_fiducials(
                        g_rot,
                        p_tl,
                        p_tr,
                        tuple(FIDUCIAL_CANON_PX[0]),
                        tuple(FIDUCIAL_CANON_PX[1]),
                    )
                    frames.append((f"top2_roi_{rot_tag}", w_img, w_mask))

    # 3. Direct portrait A4 resize + corner refinement (contour OR template match) across 4 orientations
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

        win = int(9.5 * CANON_PX_PER_MM)
        refined: List[List[float]] = []
        all_ok = True
        for fx, fy in FIDUCIAL_CANON_PX:
            x0 = max(0, int(fx) - win)
            y0 = max(0, int(fy) - win)
            x1 = min(CANON_W_PX, int(fx) + win)
            y1 = min(CANON_H_PX, int(fy) + win)
            hit = _find_bullseye_in_roi(canon[y0:y1, x0:x1], (fx - x0, fy - y0))
            if hit is None:
                thit = _find_bullseye_by_template(canon[y0:y1, x0:x1], (fx - x0, fy - y0))
                if thit is not None:
                    hit = (thit[0], thit[1])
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

        m_mm = patch_mean(cx - d_px, cy - d_px)
        m_pp = patch_mean(cx + d_px, cy + d_px)
        m_mp = patch_mean(cx + d_px, cy - d_px)
        m_pm = patch_mean(cx - d_px, cy + d_px)
        # Treat dark border/frame stroke overlaps as RS erasures instead of injecting +-200 bit flips
        if max(m_mm, m_pp, m_mp, m_pm) - min(m_mm, m_pp, m_mp, m_pm) >= 95.0:
            cell_valid[idx] = False
            continue
        diag_main = m_mm + m_pp
        diag_anti = m_mp + m_pm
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


def _prep_strip_buffers(
    strip_gray: np.ndarray,
    strip_mask: np.ndarray,
) -> Tuple[np.ndarray, np.ndarray, int, int]:
    """Precomputes 5x5 dark mean map and eroded valid-region mask once per strip."""
    sh, sw = strip_gray.shape[:2]
    dark = 255.0 - strip_gray.astype(np.float32)
    mean5 = cv2.boxFilter(dark, ddepth=-1, ksize=(5, 5), normalize=True, borderType=cv2.BORDER_REPLICATE)
    mask_min9 = cv2.erode((strip_mask > 0).astype(np.uint8), np.ones((9, 9), dtype=np.uint8))
    return mean5, mask_min9, sh, sw


def _sample_question_strip(
    strip_gray: Optional[np.ndarray],
    strip_mask: Optional[np.ndarray],
    canon_dy: float = -2.0,
    slot_offsets: Optional[List[Tuple[float, float]]] = None,
    flip_vertical: bool = False,
    y_scale: float = 1.0,
    proj_k: float = 0.0,
    prepped: Optional[Tuple[np.ndarray, np.ndarray, int, int]] = None,
    box_l_mm: float = Q_BOX_L_MM,
    box_r_mm: float = Q_BOX_R_MM,
    y_grad: float = 0.0,
) -> Tuple[np.ndarray, np.ndarray]:
    """Samples subtle interior cells on a locally warped question strip normalized to [box_l_mm .. box_r_mm]."""
    d_px = Q_DOT_OFFSET_MM * CANON_PX_PER_MM
    if prepped is not None:
        mean5, mask_min15, sh, sw = prepped
    else:
        assert strip_gray is not None and strip_mask is not None
        mean5, mask_min15, sh, sw = _prep_strip_buffers(strip_gray, strip_mask)

    if slot_offsets is not None:
        use_slots_mm = slot_offsets
    else:
        use_slots_mm = [question_uv_to_mm(uv, x_l_mm=box_l_mm, x_r_mm=box_r_mm) for uv in Q_SLOT_OFFSETS_UV_MM]

    n = len(use_slots_mm)
    xm0 = 0.5 * (box_l_mm + box_r_mm)
    xr = max(10.0, 0.5 * (box_r_mm - box_l_mm))
    u_arr = np.array([(cx_mm - xm0) / xr for cx_mm, _ in use_slots_mm], dtype=np.float32)
    if abs(proj_k) > 1e-6:
        u_proj = (u_arr + proj_k) / np.maximum(0.25, 1.0 + proj_k * u_arr)
        cx_arr = (xm0 + u_proj * xr) * CANON_PX_PER_MM
    else:
        cx_arr = np.array([cx_mm * CANON_PX_PER_MM for cx_mm, _ in use_slots_mm], dtype=np.float32)
    dy_arr = np.array([(-dy_mm if flip_vertical else dy_mm) for _, dy_mm in use_slots_mm], dtype=np.float32)
    cy_arr = 200.0 + canon_dy + dy_arr * (y_scale + y_grad * u_arr) * CANON_PX_PER_MM
    ix_arr = np.rint(cx_arr).astype(np.int32)
    iy_arr = np.rint(cy_arr).astype(np.int32)

    in_bounds = (ix_arr >= 5) & (ix_arr < sw - 5) & (iy_arr >= 5) & (iy_arr < sh - 5)
    valid = in_bounds.copy()
    ib_idx = np.where(in_bounds)[0]
    if len(ib_idx) == 0:
        return np.zeros(n, dtype=np.float32), np.zeros(n, dtype=bool)

    valid[ib_idx] = mask_min15[iy_arr[ib_idx], ix_arr[ib_idx]] > 0
    v_idx = np.where(valid)[0]
    scores = np.zeros(n, dtype=np.float32)
    if len(v_idx) == 0:
        return scores, valid

    cx_v = cx_arr[v_idx]
    cy_v = cy_arr[v_idx]
    x_m = np.clip(np.rint(cx_v - d_px).astype(np.int32), 0, sw - 1)
    x_p = np.clip(np.rint(cx_v + d_px).astype(np.int32), 0, sw - 1)
    y_m = np.clip(np.rint(cy_v - d_px).astype(np.int32), 0, sh - 1)
    y_p = np.clip(np.rint(cy_v + d_px).astype(np.int32), 0, sh - 1)

    c_mm = mean5[y_m, x_m]
    c_pp = mean5[y_p, x_p]
    c_mp = mean5[y_m, x_p]
    c_pm = mean5[y_p, x_m]
    diag_main = c_mm + c_pp
    diag_anti = c_mp + c_pm
    diffs = diag_main - diag_anti
    scores[v_idx] = diffs
    # Reject foreground ink collisions (text/border strokes produce sharp >=36 corner span)
    c_span = np.maximum.reduce([c_mm, c_pp, c_mp, c_pm]) - np.minimum.reduce([c_mm, c_pp, c_mp, c_pm])
    valid[v_idx] = (np.abs(diffs) >= 0.25) & (c_span < 36.0)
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


def _strip_border_lines(txt: np.ndarray) -> np.ndarray:
    """
    Removes long vertical and horizontal border/table lines cleanly before text-band
    segmentation so COMPLETE_BORDER, PARTIAL_BORDER, TABLE_GRID, and NO_BORDER papers
    produce identical question row detections.
    """
    h, w = txt.shape[:2]
    v_len = max(18, int(0.55 * h)) if h < int(0.25 * w) else max(24, min(int(0.05 * h), int(0.07 * w)))
    h_len = max(35, int(0.35 * w))
    v_lines = cv2.morphologyEx(txt, cv2.MORPH_OPEN, np.ones((v_len, 1), np.uint8))
    h_lines = cv2.morphologyEx(txt, cv2.MORPH_OPEN, np.ones((1, h_len), np.uint8))
    line_mask = cv2.dilate(cv2.bitwise_or(v_lines, h_lines), np.ones((3, 3), np.uint8), iterations=1)
    return cv2.subtract(txt, line_mask)


def _find_question_row_specs(gray: np.ndarray) -> List[Tuple[Tuple[float, float], Tuple[float, float], str]]:
    """
    Detects question header rows uniformly across COMPLETE_BORDER, PARTIAL_BORDER,
    NO_BORDER, TABLE_GRID, SUB_QUESTIONS, and TWO_COLUMN papers.
    Returns sorted [((xl, yl), (xr, yr), row_mode), ...] where row_mode is 'box', 'twocol', or 'text'.
    """
    h, w = gray.shape[:2]
    _, txt = cv2.threshold(gray, 0, 255, cv2.THRESH_BINARY_INV + cv2.THRESH_OTSU)
    # Adaptive line mask captures subtle light-grey (#CBD5E1 / #94A3B8) table rules as well as dark borders
    txt_lines = cv2.adaptiveThreshold(gray, 255, cv2.ADAPTIVE_THRESH_MEAN_C, cv2.THRESH_BINARY_INV, 41, 4)
    txt_for_grid = cv2.bitwise_or(txt, txt_lines)
    txt_clean = _strip_border_lines(txt)
    row_ink_raw = np.sum(txt > 0, axis=1)
    row_ink_clean = np.sum(txt_clean > 0, axis=1)

    bands: List[Tuple[int, int]] = []
    start: Optional[int] = None
    for y in range(h):
        if row_ink_clean[y] >= 5:
            if start is None:
                start = y
        elif start is not None:
            if 4 <= (y - start) <= max(18, int(0.04 * w)):
                bands.append((start, y))
            start = None
    if start is not None and 4 <= (h - start) <= max(18, int(0.04 * w)):
        bands.append((start, h))

    cands: List[Tuple[Tuple[float, float], Tuple[float, float], float, str]] = []

    # A) Detect TABLE_GRID horizontal divider lines separating bordered question rows (incl. light-grey borders)
    v_len_raw = max(18, int(0.55 * h)) if h < int(0.25 * w) else max(24, min(int(0.05 * h), int(0.07 * w)))
    v_lines_only = cv2.morphologyEx(txt_for_grid, cv2.MORPH_OPEN, np.ones((v_len_raw, 1), np.uint8))
    h_lines_only = cv2.morphologyEx(cv2.subtract(txt_for_grid, v_lines_only), cv2.MORPH_OPEN, np.ones((1, max(35, int(0.35 * w))), np.uint8))
    row_ink_grid = np.sum(h_lines_only > 0, axis=1)
    grid_row_mask = row_ink_grid >= int(0.48 * w)
    grid_ys: List[int] = []
    g_start: Optional[int] = None
    for y in range(h):
        if grid_row_mask[y]:
            if g_start is None:
                g_start = y
        elif g_start is not None:
            if (y - g_start) <= 8:
                grid_ys.append(int(round(0.5 * (g_start + y))))
            g_start = None
    if len(grid_ys) >= 2:
        for gi in range(len(grid_ys) - 1):
            gy0, gy1 = grid_ys[gi], grid_ys[gi + 1]
            # Confirm genuine bordered table row (vertical divider columns spanning inside [gy0..gy1])
            v_span = np.sum(v_lines_only[gy0:gy1, :] > 0, axis=0)
            v_cols = np.where(v_span >= max(8, int(0.60 * (gy1 - gy0))))[0]
            if len(v_cols) < 2:
                continue
            gx_l, gx_r = int(v_cols[0]), int(v_cols[-1])
            gspan = gx_r - gx_l
            if gspan < 0.45 * w:
                continue
            s_est = gspan / 180.0
            row_h_mm = (gy1 - gy0) / max(1.0, s_est)
            if 6.8 <= row_h_mm <= 85.0:
                ym_row = float(gy0) + 4.1 * s_est
                inner_bands = [
                    (by0, by1) for by0, by1 in bands
                    if by0 >= gy0 + 2 and by1 <= min(gy1 - 1, gy0 + int(9.5 * s_est))
                ]
                if inner_bands:
                    ym_row = 0.5 * (inner_bands[0][0] + inner_bands[0][1])
                if ym_row < gy1:
                    cands.append(((float(gx_l), ym_row), (float(gx_r), ym_row), float(gspan), "box"))

    # B) Detect clean text question header rows (including 2-column horizontal pairs!)
    def _eval_segment(y0: int, y1: int, sx_l: int, sx_r: int, is_sub_col: bool = False) -> Optional[Tuple[Tuple[float, float], Tuple[float, float], float, str]]:
        span = sx_r - sx_l
        if span < (0.25 * w if is_sub_col else 0.40 * w):
            return None
        left_ink = int(np.sum(txt_clean[y0:y1, sx_l : sx_l + int(0.065 * span)] > 0))
        right_ink = int(np.sum(txt_clean[y0:y1, sx_r - int(0.155 * span) : sx_r + 1] > 0))
        if left_ink < 5 or right_ink < 10:
            return None

        mid_l = sx_l + int(0.09 * span)
        mid_r = sx_r - int(0.15 * span)
        is_legacy_empty_mid = mid_r > mid_l and int(np.sum(txt_clean[y0:y1, mid_l:mid_r] > 0)) <= 4

        g1_a, g1_b = sx_l + int(0.032 * span), sx_l + int(0.135 * span)
        g2_a, g2_b = sx_r - int(0.185 * span), sx_r - int(0.025 * span)
        body_a, body_b = sx_l + int(0.095 * span), sx_r - int(0.115 * span)
        step1 = max(2, int(0.005 * span))
        win_g = max(3, int(0.014 * span))
        has_left_gap = g1_b > g1_a and any(
            int(np.sum(txt_clean[y0:y1, gx : min(g1_b, gx + win_g)] > 0)) <= 2
            for gx in range(g1_a, max(g1_a + 1, g1_b - win_g), step1)
        )
        has_right_gap = g2_b > g2_a and any(
            int(np.sum(txt_clean[y0:y1, gx : min(g2_b, gx + win_g)] > 0)) <= 2
            for gx in range(g2_a, max(g2_a + 1, g2_b - win_g), step1)
        )
        is_inline_hdr = (
            has_left_gap
            and has_right_gap
            and body_b > body_a
            and int(np.sum(txt_clean[y0:y1, body_a:body_b] > 0)) >= 14
        )
        if not (is_legacy_empty_mid or is_inline_hdr):
            return None

        ym = 0.5 * (y0 + y1)
        ym_l, ym_r = ym, ym
        pad_lr = max(4, int(0.008 * span))
        ly0, ly1 = max(0, y0 - pad_lr), min(h, y1 + pad_lr)
        l_ys = np.where(np.sum(txt_clean[ly0:ly1, sx_l : sx_l + int(0.095 * span)] > 0, axis=1) >= 1)[0]
        r_ys = np.where(np.sum(txt_clean[ly0:ly1, sx_r - int(0.175 * span) : sx_r + 1] > 0, axis=1) >= 1)[0]
        if len(l_ys) > 0 and len(r_ys) > 0:
            cand_yl = float(ly0) + 0.5 * (float(l_ys[0]) + float(l_ys[-1]))
            cand_yr = float(ly0) + 0.5 * (float(r_ys[0]) + float(r_ys[-1]))
            if abs(cand_yl - cand_yr) <= max(24.0, 0.03 * span):
                ym_l, ym_r = cand_yl, cand_yr
        bh = max(1, y1 - y0)
        mode = "twocol" if (is_sub_col or (span / float(bh)) < 31.5) else "text"
        return ((float(sx_l), ym_l), (float(sx_r), ym_r), float(span), mode)

    for y0, y1 in bands:
        col_ink = np.sum(txt_clean[y0:y1, :] > 0, axis=0)
        xs = np.where(col_ink >= 1)[0]
        if len(xs) < 8:
            continue
        x_l, x_r = int(xs[0]), int(xs[-1])

        # Check for clean center column gutter separating left & right 2-column question rows
        mid_a, mid_b = int(0.455 * w), int(0.545 * w)
        gutter_xs = np.where(col_ink[mid_a:mid_b] == 0)[0]
        did_split = False
        if len(gutter_xs) >= max(8, int(0.03 * w)):
            # Largest blank run near center
            splits = np.where(np.diff(gutter_xs) > 1)[0]
            runs = np.split(gutter_xs, splits + 1)
            longest = max(runs, key=len)
            if len(longest) >= max(8, int(0.03 * w)):
                g_mid = mid_a + int(0.5 * (longest[0] + longest[-1]))
                xs_left = xs[xs < g_mid]
                xs_right = xs[xs > g_mid]
                res_l = _eval_segment(y0, y1, int(xs_left[0]), int(xs_left[-1]), is_sub_col=True) if len(xs_left) >= 8 else None
                res_r = _eval_segment(y0, y1, int(xs_right[0]), int(xs_right[-1]), is_sub_col=True) if len(xs_right) >= 8 else None
                full_hdr = _eval_segment(y0, y1, x_l, x_r, is_sub_col=False)
                # Only treat as a 2-column split if BOTH columns have question headers OR full-row isn't a single contiguous 1-col header
                if (res_l is not None and res_r is not None) or (full_hdr is None and (res_l is not None or res_r is not None)):
                    if res_l is not None:
                        if not any(abs(0.5 * (res_l[0][1] + res_l[1][1]) - 0.5 * (c[0][1] + c[1][1])) < max(10.0, 0.01 * w) and abs(res_l[0][0] - c[0][0]) < 0.25 * w for c in cands):
                            cands.append(res_l)
                        did_split = True
                    if res_r is not None:
                        if not any(abs(0.5 * (res_r[0][1] + res_r[1][1]) - 0.5 * (c[0][1] + c[1][1])) < max(10.0, 0.01 * w) and abs(res_r[0][0] - c[0][0]) < 0.25 * w for c in cands):
                            cands.append(res_r)
                        did_split = True
        if did_split:
            continue

        res = _eval_segment(y0, y1, x_l, x_r, is_sub_col=False)
        if res is not None:
            ym_res = 0.5 * (res[0][1] + res[1][1])
            if not any(abs(ym_res - 0.5 * (c[0][1] + c[1][1])) < max(10.0, 0.01 * w) and abs(res[0][0] - c[0][0]) < 0.25 * w for c in cands):
                cands.append(res)

    if not cands:
        return []
    cands.sort(key=lambda c: (0 if c[0][0] < 0.45 * w else 1, c[0][1]))
    if len(cands) == 1:
        return [(cands[0][0], cands[0][1], cands[0][3])]

    twocol_cands = [(pl, pr, md) for pl, pr, sp, md in cands if md == "twocol"]
    wide_cands = [(pl, pr, sp, md) for pl, pr, sp, md in cands if md != "twocol"]
    if twocol_cands and len(twocol_cands) >= len(wide_cands):
        return twocol_cands
    spans = [c[2] for c in wide_cands] if wide_cands else [c[2] for c in cands]
    med_span = float(np.median(spans))
    return [(pl, pr, md) for pl, pr, sp, md in (wide_cands or cands) if 0.82 * med_span <= sp <= 1.18 * med_span]


def _find_text_question_rows(gray: np.ndarray) -> List[Tuple[Tuple[float, float], Tuple[float, float]]]:
    """Backward-compatible wrapper returning [(p_l, p_r), ...] question row coordinates."""
    return [(pl, pr) for pl, pr, _md in _find_question_row_specs(gray)]


def _find_bottom_body_rows(gray: np.ndarray) -> List[Tuple[Tuple[float, float], Tuple[float, float]]]:
    """
    Fallback anchor detector for partial-question crops where the Q{n}. top row was cut off:
    locates bottom lines followed by whitespace gap using border-stripped column bounds.
    """
    h, w = gray.shape[:2]
    _, txt = cv2.threshold(gray, 0, 255, cv2.THRESH_BINARY_INV + cv2.THRESH_OTSU)
    txt_clean = _strip_border_lines(txt)
    row_ink = np.sum(txt_clean > 0, axis=1)
    bands: List[Tuple[int, int]] = []
    start: Optional[int] = None
    for y in range(h):
        if row_ink[y] >= 8:
            if start is None:
                start = y
        elif start is not None:
            if 4 <= (y - start) <= max(20, int(0.04 * w)):
                bands.append((start, y))
            start = None
    if not bands:
        return []

    full_lefts: List[int] = []
    full_rights: List[int] = []
    for y0, y1 in bands:
        xs = np.where(np.sum(txt_clean[y0:y1, :] > 0, axis=0) >= 1)[0]
        if len(xs) >= 10:
            full_lefts.append(int(xs[0]))
            full_rights.append(int(xs[-1]))
    if not full_lefts:
        return []
    # Question body left starts around ~27.5mm (11.5mm right of Q{n}.=16mm) when header cut off
    body_l = float(np.percentile(full_lefts, 10))
    body_r = float(np.percentile(full_rights, 90))
    body_span = body_r - body_l
    if body_span < 0.35 * w:
        return []
    s_est = body_span / 145.0
    est_q_l = max(0.0, body_l - 12.0 * s_est)
    est_q_r = min(float(w - 1), body_r + 22.0 * s_est)

    out: List[Tuple[Tuple[float, float], Tuple[float, float]]] = []
    for i, (y0, y1) in enumerate(bands):
        gap_below = (bands[i + 1][0] - y1) if (i + 1 < len(bands)) else (h - y1)
        if gap_below >= max(8, int(round(1.8 * s_est))):
            ym = 0.5 * (y0 + y1)
            out.append(((est_q_l, ym), (est_q_r, ym)))
    return out


def _try_verified_interior_correlation(
    warped_rows: List[Tuple[np.ndarray, np.ndarray]],
    rot_tag: str,
    pass_tag: str,
    db_path: str,
    flip_vertical: bool = False,
    corr_cache: Optional[Dict[str, Any]] = None,
    prepped_rows: Optional[List[Tuple[np.ndarray, np.ndarray, int, int]]] = None,
    box_l_mm: float = Q_BOX_L_MM,
    box_r_mm: float = Q_BOX_R_MM,
    secret: Optional[bytes] = None,
) -> List[Dict[str, Any]]:
    """
    High-significance fallback for heavily cropped/rule-occluded interior strips
    where scattered missing bits exceed RS erasure slack: supports active v4
    question records and v3/v2 batch records with strict cryptographic margin checks.
    """
    dy_cands = (-2.0, 0.0, -3.5, -4.0, -4.5, -5.0, -5.5, -6.0, 2.0, 4.0)
    results: List[Dict[str, Any]] = []
    seen_qfps: set = set()
    p_rows = prepped_rows if prepped_rows is not None else [_prep_strip_buffers(wi, wm) for wi, wm in warped_rows]

    # 1. Per-row vectorized matching against registered v4 question_fingerprints
    if corr_cache is not None and "v4_matrix" in corr_cache:
        mat, qfp_meta = corr_cache["v4_matrix"]
    else:
        try:
            active_qfps = list_active_question_fingerprints(db_path=db_path, include_inactive=False, limit=600)
        except Exception:
            active_qfps = []

        exp_vecs: List[np.ndarray] = []
        qfp_meta = []
        for qfp in active_qfps:
            try:
                cp = qfp.get("canonical_payload")
                if not cp:
                    continue
                q_hmac = compute_question_payload_hmac(cp, secret=secret)
                q_bits = encode_question_v4_watermark_bits(cp, q_hmac)
                exp_vecs.append(np.array([1.0 if b else -1.0 for b in q_bits], dtype=np.float32))
                qfp_meta.append((qfp, q_hmac))
            except Exception:
                continue
        mat = np.stack(exp_vecs, axis=0) if exp_vecs else None
        if corr_cache is not None:
            corr_cache["v4_matrix"] = (mat, qfp_meta)

    if mat is not None and len(qfp_meta) > 0:
        sweep_cfgs: List[Tuple[float, float, Tuple[float, ...]]] = [(1.0, 0.0, dy_cands)]
        if rot_tag in ("0deg", "180deg") and not flip_vertical:
            for y_sc in (0.90, 0.94, 1.05):
                for pk in (0.0, -0.035, 0.035, -0.025, 0.025, -0.045, 0.045, -0.015, 0.015):
                    if y_sc == 1.0 and pk == 0.0:
                        continue
                    sweep_cfgs.append((y_sc, pk, (-2.0, 0.0, -3.5)))

        for y_sc, pk, d_list in sweep_cfgs:
            for row_i, pr_buf in enumerate(p_rows):
                import math as _math
                best_ratio = 0.0
                best_match_cnt = 0
                best_valid_cnt = 0
                best_idx = -1
                best_dy = 0.0
                best_z = 0.0
                best_margin = 0
                best_obs_bits: List[bool] = []
                best_valid_mask: List[bool] = []
                n_cands = len(qfp_meta)
                bonf_z = max(4.5, 4.0 + _math.sqrt(2.0 * _math.log(max(2, n_cands))))
                for dy in d_list:
                    sc, vl = _sample_question_strip(
                        None,
                        None,
                        canon_dy=dy,
                        slot_offsets=None,
                        flip_vertical=flip_vertical,
                        y_scale=y_sc,
                        proj_k=pk,
                        prepped=pr_buf,
                        box_l_mm=box_l_mm,
                        box_r_mm=box_r_mm,
                    )
                    n_valid = int(np.sum(vl))
                    if n_valid < 140:
                        continue
                    # When clean dot signal is present, exclude weak paper-ringing slots (<2.2) from ratio denominator
                    strong_mask = vl & (np.abs(sc) >= 2.2)
                    use_mask = strong_mask if int(np.sum(strong_mask)) >= 120 else vl
                    eff_valid = int(np.sum(use_mask))
                    obs = np.where(use_mask, np.where(sc > 0.0, 1.0, -1.0), 0.0).astype(np.float32)
                    dots = mat @ obs
                    m_cnts = ((dots + eff_valid) * 0.5).astype(np.int32)
                    top_idx = int(np.argmax(m_cnts))
                    m_cnt = int(m_cnts[top_idx])
                    if n_cands > 1:
                        runner_up = int(np.partition(m_cnts, -2)[-2])
                        margin_bits = m_cnt - runner_up
                        min_margin = max(6, int(0.06 * eff_valid))
                    else:
                        margin_bits = eff_valid
                        min_margin = 0
                    z_stat = (m_cnt - 0.5 * eff_valid) / max(1e-6, _math.sqrt(0.25 * eff_valid))
                    ratio = m_cnt / max(1, eff_valid)
                    if (
                        ratio >= 0.90
                        and z_stat >= bonf_z
                        and margin_bits >= min_margin
                        and (ratio > best_ratio or (ratio == best_ratio and m_cnt > best_match_cnt))
                    ):
                        best_ratio = ratio
                        best_match_cnt = m_cnt
                        best_valid_cnt = eff_valid
                        best_idx = top_idx
                        best_dy = dy
                        best_z = z_stat
                        best_margin = margin_bits
                        best_obs_bits = [bool(x) for x in (sc > 0.0)]
                        best_valid_mask = [bool(x) for x in use_mask]
                if best_idx >= 0:
                    qfp_rec, _q_hmac = qfp_meta[best_idx]
                    qfp_id = str(qfp_rec["question_fingerprint_id"])
                    if qfp_id not in seen_qfps:
                        seen_qfps.add(qfp_id)
                        results.append({
                            "version": 4,
                            "verification_mode": "bit_correlation",
                            "question_fingerprint_id": qfp_id,
                            "question_fingerprint_id_prefix": qfp_id.replace("-", "").lower()[:22],
                            "observed_bits": best_obs_bits,
                            "valid_mask": best_valid_mask,
                            "row_index": row_i,
                            "ecc_telemetry": {
                                "ok": True,
                                "errors_corrected": best_valid_cnt - best_match_cnt,
                                "erasures_used": Q_BITS_PER_COPY - best_valid_cnt,
                                "matched_bits": f"{best_match_cnt}/{best_valid_cnt}",
                                "z_score": round(best_z, 2),
                                "runner_up_margin_bits": best_margin,
                                "alignment": f"question_v4_corr:{rot_tag}:{pass_tag}:row_{row_i}:dy={best_dy}:ys={y_sc}:k={pk}",
                                "rows_used": len(warped_rows),
                            },
                            "method": f"question_v4_corr:{rot_tag}:row={row_i}",
                        })
            if results:
                return results

    # 2. Legacy v3 / v2 batch-level vectorized interior correlation fallback (cached in corr_cache)
    for ver_tag, slot_offsets, enc_fn in (
        ("v3", Q_SLOT_OFFSETS_MM, encode_question_watermark_bits),
        ("v2", Q_V2_SLOT_OFFSETS_MM, encode_question_v2_bits),
    ):
        cache_key = f"legacy_{ver_tag}"
        if corr_cache is not None and cache_key in corr_cache:
            mat_leg, exp_bool_leg, leg_meta = corr_cache[cache_key]
        else:
            if corr_cache is not None and "active_fps" in corr_cache:
                active_fps = corr_cache["active_fps"]
            else:
                try:
                    active_fps = list_active_fingerprints(db_path=db_path, include_inactive=False, limit=250)
                except Exception:
                    active_fps = []
                if corr_cache is not None:
                    corr_cache["active_fps"] = active_fps
            leg_vecs: List[np.ndarray] = []
            leg_bools: List[np.ndarray] = []
            leg_meta: List[Tuple[Dict[str, Any], str]] = []
            for fp in active_fps:
                try:
                    cp = fp.get("canonical_payload")
                    if not cp:
                        continue
                    hmac_hex = compute_payload_hmac(cp, secret=secret)
                    exp_bits = enc_fn(cp, hmac_hex)
                    b_arr = np.array(exp_bits, dtype=bool)
                    leg_bools.append(b_arr)
                    leg_vecs.append(np.where(b_arr, 1.0, -1.0).astype(np.float32))
                    leg_meta.append((fp, hmac_hex))
                except Exception:
                    continue
            mat_leg = np.stack(leg_vecs, axis=0) if leg_vecs else None
            exp_bool_leg = np.stack(leg_bools, axis=0) if leg_bools else None
            if corr_cache is not None:
                corr_cache[cache_key] = (mat_leg, exp_bool_leg, leg_meta)

        if mat_leg is None or len(leg_meta) == 0:
            continue

        nbits = len(slot_offsets)
        min_vc_row = 55 if ver_tag == "v2" else 50
        min_vc_comb = 60 if ver_tag == "v2" else 145
        per_row_cands: List[List[Tuple[np.ndarray, np.ndarray, np.ndarray, int]]] = []
        for pr_buf in p_rows:
            r_list: List[Tuple[np.ndarray, np.ndarray, np.ndarray, int]] = []
            for dy in dy_cands:
                sc, vl = _sample_question_strip(
                    None, None, canon_dy=dy, slot_offsets=slot_offsets, flip_vertical=flip_vertical, prepped=pr_buf
                )
                strong_vl = vl & (np.abs(sc) >= 2.8)
                use_vl = strong_vl if int(np.sum(strong_vl)) >= min_vc_row else vl
                vc = int(np.sum(use_vl))
                if vc >= min_vc_row:
                    obs = np.where(use_vl, np.where(sc > 0.0, 1.0, -1.0), 0.0).astype(np.float32)
                    r_list.append((sc, use_vl, obs, vc))
            if r_list:
                per_row_cands.append(r_list)

        if not per_row_cands:
            continue

        k_cnt = len(leg_meta)
        acc_s = np.zeros((k_cnt, nbits), dtype=np.float32)
        acc_v = np.zeros((k_cnt, nbits), dtype=bool)
        for r_list in per_row_cands:
            best_scores = np.full(k_cnt, -1.0, dtype=np.float32)
            best_choice = np.full(k_cnt, -1, dtype=np.int32)
            for c_idx, (_sc, _vl, obs, vc) in enumerate(r_list):
                dots = mat_leg @ obs
                m_cnts = (dots + float(vc)) * 0.5
                ratios = m_cnts / float(vc)
                better = ratios > best_scores
                best_scores = np.where(better, ratios, best_scores)
                best_choice = np.where(better, c_idx, best_choice)
            for c_idx, (rsc, rvl, _obs, _vc) in enumerate(r_list):
                hits = (best_choice == c_idx) & (best_scores >= 0.85)
                if np.any(hits):
                    acc_s[np.ix_(hits, rvl)] += rsc[rvl]
                    acc_v[np.ix_(hits, rvl)] = True

        n_valid_arr = np.sum(acc_v, axis=1)
        cand_idx = np.where(n_valid_arr >= min_vc_comb)[0]
        if len(cand_idx) == 0:
            continue

        best_ratio = 0.0
        best_match_cnt = 0
        best_valid_cnt = 0
        best_fp = None
        best_hmac = ""
        scored_cands: List[Tuple[float, int, int, int]] = []
        for k in cand_idx:
            nv = int(n_valid_arr[k])
            got_b = acc_s[k] > 0.0
            mc = int(np.sum((got_b == exp_bool_leg[k]) & acc_v[k]))
            ratio = mc / max(1, nv)
            req_ratio = 0.92 if nv >= 145 else 0.94
            if ratio >= req_ratio:
                if nv < 145 and float(np.median(np.abs(acc_s[k][acc_v[k]]))) < 11.0:
                    continue
                scored_cands.append((ratio, mc, nv, int(k)))

        best_z_leg = 0.0
        best_margin_leg = 0
        best_obs_leg: List[bool] = []
        best_valid_leg: List[bool] = []
        if scored_cands:
            import math as _math
            scored_cands.sort(key=lambda t: (t[0], t[1]), reverse=True)
            top_ratio, top_mc, top_nv, top_k = scored_cands[0]
            runner_up_mc = scored_cands[1][1] if len(scored_cands) > 1 else -1
            bonf_leg_z = max(4.5, 4.0 + _math.sqrt(2.0 * _math.log(max(2, len(leg_meta)))))
            z_leg = (top_mc - 0.5 * top_nv) / max(1e-6, _math.sqrt(0.25 * top_nv))
            if (
                z_leg >= bonf_leg_z
                and (top_nv >= 145 or runner_up_mc < 0 or (top_mc - runner_up_mc) >= max(8, int(0.14 * top_nv)))
            ):
                best_ratio = top_ratio
                best_match_cnt = top_mc
                best_valid_cnt = top_nv
                best_z_leg = z_leg
                best_margin_leg = (top_mc - runner_up_mc) if runner_up_mc >= 0 else top_nv
                best_obs_leg = [bool(x) for x in (acc_s[top_k] > 0.0)]
                best_valid_leg = [bool(x) for x in acc_v[top_k]]
                best_fp, _best_hmac = leg_meta[top_k]

        if best_fp is not None:
            return [{
                "version": 3 if ver_tag == "v3" else 2,
                "verification_mode": "bit_correlation",
                "fingerprint_id": best_fp["fingerprint_id"],
                "observed_bits": best_obs_leg,
                "valid_mask": best_valid_leg,
                "row_index": 0,
                "ecc_telemetry": {
                    "ok": True,
                    "errors_corrected": best_valid_cnt - best_match_cnt,
                    "erasures_used": nbits - best_valid_cnt,
                    "matched_bits": f"{best_match_cnt}/{best_valid_cnt}",
                    "z_score": round(best_z_leg, 2),
                    "runner_up_margin_bits": best_margin_leg,
                    "alignment": f"question_interior_corr_{ver_tag}:{rot_tag}:{pass_tag}",
                    "rows_used": len(warped_rows),
                },
                "method": f"question_interior_{ver_tag}_corr:{rot_tag}:rows={len(warped_rows)}",
            }]
    return []


def _scan_question_rows_on_gray(
    g_work: np.ndarray,
    rows: List[Tuple[Tuple[float, float], Tuple[float, float]]],
    rot_tag: str,
    pass_tag: str,
    db_path: str,
    flip_vertical: bool = False,
    corr_cache: Optional[Dict[str, Any]] = None,
    row_modes: Optional[List[str]] = None,
    secret: Optional[bytes] = None,
) -> List[Dict[str, Any]]:
    dy_cands = [-2.0, 0.0, -3.5, -4.0, -4.5, -5.0, -5.5, -6.0, -1.0, 1.5, -6.5, 3.0, -2.5, -1.5]
    matches: List[Dict[str, Any]] = []
    seen_keys: set = set()

    primary_mode = "text"
    if row_modes:
        if row_modes.count("box") >= max(1, len(row_modes) // 2):
            primary_mode = "box"
        elif row_modes.count("twocol") >= max(1, len(row_modes) // 2):
            primary_mode = "twocol"
    if primary_mode == "box":
        anchor_configs = [
            (Q_BOX_L_MM, Q_BOX_R_MM, Q_BOX_L_MM, Q_BOX_R_MM),
            (21.8, 188.2, Q_BOX_L_MM, Q_BOX_R_MM),
            (Q_TEXT_LEFT_X_MM, Q_TEXT_RIGHT_X_MM, Q_BOX_L_MM, Q_BOX_R_MM),
        ]
    elif primary_mode == "twocol":
        # Two-column cells span ~85mm (e.g., [15..100mm] or [110..195mm]) with ~16.1..98.8mm text endpoints
        anchor_configs = [
            (16.1, 98.9, 15.0, 100.0),
            (16.0, 99.0, 15.0, 100.0),
            (15.3, 99.7, 15.0, 100.0),
            (15.0, 100.0, 15.0, 100.0),
        ]
    else:
        anchor_configs = [
            (Q_TEXT_LEFT_X_MM, Q_TEXT_RIGHT_X_MM, Q_BOX_L_MM, Q_BOX_R_MM),
            (18.0, Q_TEXT_RIGHT_X_MM, Q_BOX_L_MM, Q_BOX_R_MM),
            (Q_BOX_L_MM, Q_BOX_R_MM, Q_BOX_L_MM, Q_BOX_R_MM),
            (21.8, 188.2, Q_BOX_L_MM, Q_BOX_R_MM),
        ]

    for left_x_mm, right_x_mm, box_l_mm, box_r_mm in anchor_configs:
        slot_coords_mm = [question_uv_to_mm(uv, x_l_mm=box_l_mm, x_r_mm=box_r_mm) for uv in Q_SLOT_OFFSETS_UV_MM]
        # Compute vertical separation to next detected row so tight subquestions mask out neighbor top-gap intrusion
        row_keep_masks: List[Optional[np.ndarray]] = []
        for idx_r, (p_l, p_r) in enumerate(rows):
            keep_m: Optional[np.ndarray] = None
            if not flip_vertical and idx_r + 1 < len(rows):
                span_px = float(np.hypot(p_r[0] - p_l[0], p_r[1] - p_l[1]))
                px_per_mm = span_px / max(1.0, right_x_mm - left_x_mm)
                ym_curr = 0.5 * (p_l[1] + p_r[1])
                ym_next = 0.5 * (rows[idx_r + 1][0][1] + rows[idx_r + 1][1][1])
                gap_mm = (ym_next - ym_curr) / max(0.5, px_per_mm)
                if 4.0 <= gap_mm < 11.5:
                    lim_dy = gap_mm - 4.15
                    keep_m = np.array([dy <= lim_dy for _, dy in slot_coords_mm], dtype=bool)
            if keep_m is None and not flip_vertical and len(rows) > 1 and left_x_mm >= 17.5 and right_x_mm > 150.0:
                keep_m = np.array([dy <= 3.60 for _, dy in slot_coords_mm], dtype=bool)
            row_keep_masks.append(keep_m)

        warped_rows: List[Tuple[np.ndarray, np.ndarray]] = []
        prepped_rows: List[Tuple[np.ndarray, np.ndarray, int, int]] = []
        for p_l, p_r in rows:
            w_img, w_mask = _warp_from_two_fiducials(
                g_work,
                p_l,
                p_r,
                (left_x_mm * CANON_PX_PER_MM, 200.0),
                (right_x_mm * CANON_PX_PER_MM, 200.0),
                out_size=(CANON_W_PX, 320),
            )
            warped_rows.append((w_img, w_mask))
            prepped_rows.append(_prep_strip_buffers(w_img, w_mask))

        # 1. Decode EACH question row independently via blind RS(28, 16) (captures v4 per-question IDs & v3)
        is_primary_cfg = (left_x_mm == anchor_configs[0][0])
        dy_probe = list(dy_cands) if is_primary_cfg else [-2.0, 0.0, -3.5, -1.0, 1.5]
        for r_i, pr_buf in enumerate(prepped_rows):
            keep_m = row_keep_masks[r_i]
            for canon_dy in list(dy_probe):
                rs, rv = _sample_question_strip(
                    None, None, canon_dy=canon_dy, slot_offsets=slot_coords_mm,
                    flip_vertical=flip_vertical, prepped=pr_buf, box_l_mm=box_l_mm, box_r_mm=box_r_mm,
                )
                if keep_m is not None:
                    rv = rv & keep_m
                if int(np.sum(rv)) < 128:
                    continue
                bits = [1 if float(v) > 0.0 else 0 for v in rs]
                decoded, telemetry = decode_and_correct_question_bits(bits, valid_mask=list(bool(x) for x in rv))
                if decoded is not None:
                    if canon_dy in dy_probe:
                        dy_probe.remove(canon_dy)
                        dy_probe.insert(0, canon_dy)
                    key = str(
                        decoded.get("question_fingerprint_id_prefix")
                        or decoded.get("fingerprint_id_prefix")
                        or decoded.get("fingerprint_id")
                    )
                    if key not in seen_keys:
                        seen_keys.add(key)
                        matches.append({
                            **decoded,
                            "row_index": r_i,
                            "ecc_telemetry": {
                                **telemetry,
                                "alignment": f"question_interior_v{decoded.get('version', 4)}:{rot_tag}:{pass_tag}:{primary_mode}:lx={left_x_mm}:row_{r_i}:dy={canon_dy}:{'flip' if flip_vertical else 'up'}",
                                "rows_used": len(rows),
                            },
                            "method": f"question_interior_v{decoded.get('version', 4)}:{rot_tag}:row={r_i}",
                        })
                    break

        if matches:
            return matches

        # 1b. Peak-contrast projective/foreshortening blind RS rescue on failed upright rows
        if is_primary_cfg and rot_tag == "0deg" and prepped_rows:
            for r_i, pr_buf in enumerate(prepped_rows):
                best_peaks: List[Tuple[float, np.ndarray, np.ndarray, float, float, float, float]] = []
                for y_sc in (0.91, 0.94, 0.98, 1.03):
                    for pk in (-0.032, 0.032, -0.020, 0.020, 0.0):
                        for yg in (-0.03, 0.0, 0.03):
                            for dy in (-1.5, -0.5, 0.5):
                                rs, rv = _sample_question_strip(
                                    None, None, canon_dy=dy, slot_offsets=slot_coords_mm,
                                    flip_vertical=flip_vertical, y_scale=y_sc, proj_k=pk, y_grad=yg, prepped=pr_buf,
                                    box_l_mm=box_l_mm, box_r_mm=box_r_mm,
                                )
                                if int(np.sum(rv)) < 135:
                                    continue
                                contrast = float(np.median(np.abs(rs[rv])))
                                best_peaks.append((contrast, rs, rv, dy, y_sc, pk, yg))
                best_peaks.sort(key=lambda t: t[0], reverse=True)
                for _c, rs, rv, dy, y_sc, pk, yg in best_peaks[:12]:
                    bits = [1 if float(v) > 0.0 else 0 for v in rs]
                    decoded, telemetry = decode_and_correct_question_bits(bits, valid_mask=list(bool(x) for x in rv))
                    if decoded is not None:
                        key = str(decoded.get("question_fingerprint_id_prefix") or decoded.get("fingerprint_id_prefix") or decoded.get("fingerprint_id"))
                        if key not in seen_keys:
                            seen_keys.add(key)
                            matches.append({
                                **decoded,
                                "row_index": r_i,
                                "ecc_telemetry": {
                                    **telemetry,
                                    "alignment": f"question_interior_proj:{rot_tag}:{pass_tag}:row_{r_i}:dy={dy}:ys={y_sc}:k={pk}:yg={yg}",
                                    "rows_used": len(rows),
                                },
                                "method": f"question_interior_proj:{rot_tag}:row={r_i}",
                            })
                        break
            if matches:
                return matches

        # 2. Legacy v3 combined fallback ONLY if no individual row decoded
        if is_primary_cfg and len(warped_rows) > 1:
            for canon_dy in (-5.0, -3.5, -2.0, 0.0, 2.0, 4.0):
                acc_s3 = np.zeros(Q_BITS_PER_COPY, dtype=np.float32)
                acc_v3 = np.zeros(Q_BITS_PER_COPY, dtype=bool)
                for pr_buf in prepped_rows:
                    rs, rv = _sample_question_strip(
                        None, None, canon_dy=canon_dy, slot_offsets=slot_coords_mm,
                        flip_vertical=flip_vertical, prepped=pr_buf, box_l_mm=box_l_mm, box_r_mm=box_r_mm,
                    )
                    for slot_i in range(len(rs)):
                        if rv[slot_i]:
                            acc_s3[slot_i] += rs[slot_i]
                            acc_v3[slot_i] = True
                if int(np.sum(acc_v3)) >= 128:
                    bits = [1 if float(v) > 0.0 else 0 for v in acc_s3]
                    decoded, telemetry = decode_and_correct_question_bits(
                        bits, valid_mask=list(bool(x) for x in acc_v3), allow_v3_fallback=True
                    )
                    if decoded is not None and decoded.get("version") == 3:
                        matches.append({
                            **decoded,
                            "row_index": 0,
                            "ecc_telemetry": {
                                **telemetry,
                                "alignment": f"question_interior_v3:{rot_tag}:{pass_tag}:dy={canon_dy}:combined",
                                "rows_used": len(rows),
                            },
                            "method": f"question_interior_v3:{rot_tag}:rows={len(rows)}",
                        })
                        return matches

        # 2b. Blind legacy v2 RS(29,21) + GF(2) soft-erasure decode for single-question v2 prints
        if is_primary_cfg and not flip_vertical and rot_tag in ("0deg", "180deg", "warped_0deg") and not matches and prepped_rows:
            for r_i, pr_buf in enumerate(prepped_rows):
                v2_cands: List[Tuple[float, np.ndarray, np.ndarray, float]] = []
                for canon_dy in (-4.0, -4.5, -3.5, -5.0, -2.0, 0.0, -6.0, -5.5, 1.5):
                    rs2, rv2 = _sample_question_strip(
                        None, None, canon_dy=canon_dy, slot_offsets=Q_V2_SLOT_OFFSETS_MM,
                        flip_vertical=flip_vertical, prepped=pr_buf,
                    )
                    if int(np.sum(rv2)) >= 176:
                        med_s = float(np.median(np.abs(rs2[rv2])))
                        if med_s >= 13.0:
                            v2_cands.append((med_s, rs2, rv2, canon_dy))
                v2_cands.sort(key=lambda t: t[0], reverse=True)
                for _med_s, rs2, rv2, canon_dy in v2_cands[:1]:
                    dec2, tel2 = decode_and_correct_compact_bits_gf2(rs2, rv2)
                    if dec2 is not None:
                        key = str(dec2.get("fingerprint_id") or "")
                        if key and key not in seen_keys:
                            seen_keys.add(key)
                            matches.append({
                                **dec2,
                                "row_index": r_i,
                                "ecc_telemetry": {
                                    **tel2,
                                    "alignment": f"question_v2_gf2:{rot_tag}:{pass_tag}:row_{r_i}:dy={canon_dy}",
                                    "rows_used": len(rows),
                                },
                                "method": f"question_v2_gf2:{rot_tag}:row={r_i}",
                            })
                        break
            if matches:
                return matches

            # 2c. Cross-row complementary legacy v2 combining (e.g. top-cut Q_i + bottom-clipped Q_{i+1})
            if len(prepped_rows) >= 2:
                comb_s2 = np.zeros(Q_V2_BITS_PER_COPY, dtype=np.float32)
                comb_v2 = np.zeros(Q_V2_BITS_PER_COPY, dtype=bool)
                rows_contributed = 0
                for pr_buf in prepped_rows:
                    best_r2: Optional[Tuple[float, float, int, float, np.ndarray, np.ndarray]] = None
                    for canon_dy in (-7.0, -6.0, -5.5, -5.0, -4.5, -4.0, -3.5, -2.0, 0.0, 2.0, 4.0, 6.0, 7.0, 7.5, 8.0, 9.0):
                        rs2, rv2 = _sample_question_strip(
                            None, None, canon_dy=canon_dy, slot_offsets=Q_V2_SLOT_OFFSETS_MM,
                            flip_vertical=flip_vertical, prepped=pr_buf,
                        )
                        sv2 = rv2 & (np.abs(rs2) >= 2.8)
                        n_sv2 = int(np.sum(sv2))
                        if n_sv2 >= 40:
                            med2 = float(np.median(np.abs(rs2[sv2])))
                            if med2 >= 12.0:
                                sc_key = med2 * min(1.0, float(n_sv2) / 70.0)
                                if best_r2 is None or sc_key > best_r2[0]:
                                    best_r2 = (sc_key, med2, n_sv2, canon_dy, rs2, sv2)
                    if best_r2 is not None:
                        _, _, _, _, brs2, bsv2 = best_r2
                        comb_s2[bsv2] += brs2[bsv2]
                        comb_v2 |= bsv2
                        rows_contributed += 1
                if rows_contributed >= 2 and int(np.sum(comb_v2)) >= 176:
                    dec2c, tel2c = decode_and_correct_compact_bits_gf2(comb_s2, comb_v2)
                    if dec2c is not None:
                        key = str(dec2c.get("fingerprint_id") or "")
                        if key and key not in seen_keys:
                            seen_keys.add(key)
                            matches.append({
                                **dec2c,
                                "row_index": 0,
                                "ecc_telemetry": {
                                    **tel2c,
                                    "alignment": f"question_v2_comb:{rot_tag}:{pass_tag}:rows={rows_contributed}",
                                    "rows_used": len(rows),
                                },
                                "method": f"question_v2_comb:{rot_tag}:rows={rows_contributed}",
                            })
            if matches:
                return matches

        # 3. High-significance active-registry correlation fallback ONLY when blind RS did not decode any row
        if warped_rows and (is_primary_cfg or rot_tag in ("0deg", "180deg")):
            corr_matches = _try_verified_interior_correlation(
                warped_rows,
                rot_tag,
                pass_tag,
                db_path=db_path,
                flip_vertical=flip_vertical,
                corr_cache=corr_cache,
                prepped_rows=prepped_rows,
                box_l_mm=box_l_mm,
                box_r_mm=box_r_mm,
                secret=secret,
            )
            for cm in corr_matches:
                key = str(cm.get("question_fingerprint_id") or cm.get("fingerprint_id") or "")
                if key and key not in seen_keys:
                    seen_keys.add(key)
                    matches.append(cm)
            if matches:
                return matches

    return matches


def extract_question_watermarks_from_image(
    bgr: np.ndarray,
    warped_a4_bgr: Optional[np.ndarray] = None,
    db_path: str = DEFAULT_DB_PATH,
    corr_cache: Optional[Dict[str, Any]] = None,
    microdot_gray: Optional[np.ndarray] = None,
    secret: Optional[bytes] = None,
) -> Dict[str, Any]:
    """
    Layer 2: Question-Level Distributed Geometric Watermark extraction.
    Works with or without outer page border & QR code, supporting full pages,
    multi-question crops, single-question crops, and partial-question bottom crops.
    Returns all uniquely decoded question items in `matches`.
    """
    gray_orig = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY) if bgr.ndim == 3 else bgr
    all_matches: List[Dict[str, Any]] = []
    seen_keys: set = set()
    local_cache: Dict[str, Any] = corr_cache if corr_cache is not None else {}

    def _add_matches(cands: List[Dict[str, Any]]) -> None:
        for m in cands:
            k = str(
                m.get("question_fingerprint_id_prefix")
                or m.get("question_fingerprint_id")
                or m.get("fingerprint_id_prefix")
                or m.get("fingerprint_id")
                or ""
            )
            if k and k not in seen_keys:
                seen_keys.add(k)
                all_matches.append(m)

    # Fast path on upright canonical warped / fiducial-aligned full page if available
    if warped_a4_bgr is not None:
        g_w = cv2.cvtColor(warped_a4_bgr, cv2.COLOR_BGR2GRAY) if warped_a4_bgr.ndim == 3 else warped_a4_bgr
        specs_w = _find_question_row_specs(g_w)
        if specs_w:
            rows_w = [(pl, pr) for pl, pr, _m in specs_w]
            modes_w = [md for _pl, _pr, md in specs_w]
            _add_matches(_scan_question_rows_on_gray(g_w, rows_w, "warped_0deg", "raw", db_path, flip_vertical=False, corr_cache=local_cache, row_modes=modes_w, secret=secret))

    # Multi-orientation + deskew scan on preprocessed & microdot-enhanced representations
    gray_sources: List[Tuple[str, np.ndarray]] = [("work", gray_orig)]
    if microdot_gray is not None:
        gray_sources.append(("microdot", microdot_gray))

    if not all_matches:
        for src_label, g_base in gray_sources:
            rots_to_try = (
                [("0deg", g_base), ("180deg", cv2.rotate(g_base, cv2.ROTATE_180))]
                if src_label == "microdot"
                else [
                    ("0deg", g_base),
                    ("180deg", cv2.rotate(g_base, cv2.ROTATE_180)),
                    ("90deg", cv2.rotate(g_base, cv2.ROTATE_90_CLOCKWISE)),
                    ("270deg", cv2.rotate(g_base, cv2.ROTATE_90_COUNTERCLOCKWISE)),
                ]
            )
            for rot_tag, g_rot in rots_to_try:
                pass_modes = (("raw", g_rot),) if src_label == "microdot" else (("raw", g_rot), ("deskew", _deskew_dark_text(g_rot)))
                for pass_tag, g_work in pass_modes:
                    specs = _find_question_row_specs(g_work)
                    if specs:
                        rows = [(pl, pr) for pl, pr, _m in specs]
                        modes = [md for _pl, _pr, md in specs]
                        _add_matches(_scan_question_rows_on_gray(g_work, rows, rot_tag, f"{src_label}_{pass_tag}", db_path, flip_vertical=False, corr_cache=local_cache, row_modes=modes, secret=secret))
                    if not all_matches:
                        bot_rows = _find_bottom_body_rows(g_work)
                        if bot_rows:
                            _add_matches(_scan_question_rows_on_gray(g_work, bot_rows, rot_tag, f"{src_label}_{pass_tag}_bot", db_path, flip_vertical=True, corr_cache=local_cache, secret=secret))
                    if all_matches:
                        break
                if all_matches:
                    break
            if all_matches:
                break

    if all_matches:
        first = all_matches[0]
        return {
            "layer_type": "question_geometric",
            "status": "SUCCESS",
            "matches": all_matches,
            "decoded": first,
            "ecc_telemetry": first.get("ecc_telemetry") or {},
            "method": first.get("method"),
        }

    return {
        "layer_type": "question_geometric",
        "status": "FAILED",
        "matches": [],
        "decoded": None,
        "ecc_telemetry": {"ok": False, "error": "No question-level geometric watermark decoded"},
        "method": None,
    }


def extract_question_watermarks_multipage(
    page_items: List[Tuple[Any, ...]],
    db_path: str = DEFAULT_DB_PATH,
    secret: Optional[bytes] = None,
) -> Dict[str, Any]:
    """Runs Question-Level Geometric extraction across all pages and aggregates recovered questions."""
    combined_matches: List[Dict[str, Any]] = []
    seen_keys: set = set()
    first_telemetry: Dict[str, Any] = {"ok": False, "error": "No question-level geometric watermark decoded"}
    first_method: Optional[str] = None

    shared_cache: Dict[str, Any] = {}
    for page_idx, item in enumerate(page_items):
        bgr = item[0]
        warped = item[1] if len(item) > 1 else None
        micro = item[2] if len(item) > 2 else None
        res = extract_question_watermarks_from_image(
            bgr, warped_a4_bgr=warped, db_path=db_path, corr_cache=shared_cache, microdot_gray=micro, secret=secret
        )
        if res.get("status") == "SUCCESS":
            for m in (res.get("matches") or []):
                k = str(
                    m.get("question_fingerprint_id_prefix")
                    or m.get("question_fingerprint_id")
                    or m.get("fingerprint_id_prefix")
                    or m.get("fingerprint_id")
                    or ""
                )
                if k and k not in seen_keys:
                    seen_keys.add(k)
                    m["page_index"] = page_idx + 1
                    combined_matches.append(m)
            if first_method is None:
                first_method = res.get("method")
                first_telemetry = res.get("ecc_telemetry") or first_telemetry

    if combined_matches:
        return {
            "layer_type": "question_geometric",
            "status": "SUCCESS",
            "matches": combined_matches,
            "decoded": combined_matches[0],
            "ecc_telemetry": first_telemetry,
            "method": first_method,
        }
    return {
        "layer_type": "question_geometric",
        "status": "FAILED",
        "matches": [],
        "decoded": None,
        "ecc_telemetry": first_telemetry,
        "method": None,
    }


def _extract_question_interior(gray: np.ndarray, db_path: str = DEFAULT_DB_PATH) -> Optional[Dict[str, Any]]:
    """Backward-compatible wrapper returning first recovered question-region watermark."""
    q_res = extract_question_watermarks_from_image(gray, warped_a4_bgr=None, db_path=db_path)
    if q_res.get("status") == "SUCCESS" and q_res.get("decoded"):
        return {
            "layer_type": "geometric",
            "status": "SUCCESS",
            "decoded": q_res["decoded"],
            "ecc_telemetry": q_res.get("ecc_telemetry") or {},
            "method": q_res.get("method"),
            "raw_scores": None,
        }
    return None


def extract_page_border_geometric_from_image(
    bgr: np.ndarray,
    warped_a4_bgr: Optional[np.ndarray] = None,
    microdot_gray: Optional[np.ndarray] = None,
    original_bgr: Optional[np.ndarray] = None,
    deskewed_bgr: Optional[np.ndarray] = None,
) -> Dict[str, Any]:
    """
    Layer 1 Page-Level Geometric Extractor (outer borders / top-bottom safe strips, v1).
    Does not run question-interior fallback.
    """
    candidate_inputs: List[Tuple[str, np.ndarray]] = []
    gray_work = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY) if bgr.ndim == 3 else bgr
    if warped_a4_bgr is not None:
        candidate_inputs.append(("warped_a4", cv2.cvtColor(warped_a4_bgr, cv2.COLOR_BGR2GRAY)))
    candidate_inputs.append(("work", gray_work))
    if original_bgr is not None:
        gray_orig = cv2.cvtColor(original_bgr, cv2.COLOR_BGR2GRAY) if original_bgr.ndim == 3 else original_bgr
        if gray_orig.shape != gray_work.shape or not np.array_equal(gray_orig, gray_work):
            candidate_inputs.append(("original", gray_orig))
    if deskewed_bgr is not None:
        gray_dsk = cv2.cvtColor(deskewed_bgr, cv2.COLOR_BGR2GRAY) if deskewed_bgr.ndim == 3 else deskewed_bgr
        candidate_inputs.append(("deskewed", gray_dsk))
    if microdot_gray is not None:
        candidate_inputs.append(("microdot", microdot_gray))

    all_scores: List[np.ndarray] = []
    last_err: Dict[str, Any] = {}
    border_evidence_detected = False

    for src_name, gray in candidate_inputs:
        for align_name, canon, mask in _align_to_canonical_a4(gray):
            if any(
                align_name.startswith(pref)
                for pref in ("fiducial_", "corner_refined_", "tri3_", "top2_", "bot2_", "left2_", "right2_")
            ):
                border_evidence_detected = True
            scores, cvalid = _sample_cell_scores(canon, valid_mask=mask)
            if align_name.startswith(("corner_refined_0deg", "fiducial_homography_0deg", "tri3_affine_0deg")):
                all_scores.append(scores)
            decoded, telemetry = _decode_from_scores(scores, cell_valid=cvalid)
            last_err = {**telemetry, "alignment": f"{src_name}:{align_name}"}
            if decoded is not None:
                return {
                    "layer_type": "page_geometric",
                    "status": "SUCCESS",
                    "border_evidence_detected": True,
                    "decoded": decoded,
                    "ecc_telemetry": last_err,
                    "method": f"{src_name}:{align_name}:{telemetry.get('copy_mode')}",
                    "raw_scores": scores,
                    "aligned_canon_gray": canon,
                }

    h_in, w_in = bgr.shape[:2] if bgr is not None else (0, 0)
    is_cropped_aspect = (w_in >= 300 and h_in < int(0.62 * w_in)) or h_in < 420 or w_in < 420

    # Check if margin cell bands carry genuine border signal only on non-cropped pages
    if not border_evidence_detected and all_scores and not is_cropped_aspect:
        best_s = all_scores[0]
        if int(np.sum(np.abs(best_s) >= 14.0)) >= 280:
            border_evidence_detected = True

    if is_cropped_aspect and not border_evidence_detected:
        pb_diag = "BORDER_CROPPED_OUT"
        err_msg = "Outer page-border margins and corner fiducials were cropped out of the uploaded evidence."
    elif border_evidence_detected:
        pb_diag = "BORDER_DETECTED_DECODE_FAILED"
        err_msg = last_err.get("error") or "Page-border pattern detected on margins but Reed-Solomon decode failed."
    else:
        pb_diag = "BORDER_ABSENT_OR_UNWATERMARKED"
        err_msg = "No page-border corner fiducials or watermark cells detected (borderless or unwatermarked document)."

    return {
        "layer_type": "page_geometric",
        "status": "FAILED",
        "border_evidence_detected": border_evidence_detected,
        "page_border_diagnosis": pb_diag,
        "decoded": None,
        "ecc_telemetry": last_err,
        "method": None,
        "raw_scores": all_scores[0] if all_scores else None,
        "aligned_canon_gray": None,
        "error": err_msg,
    }


def extract_page_border_geometric_multipage(
    page_items: List[Tuple[Any, ...]],
) -> Dict[str, Any]:
    """Runs Layer 1 Page-Level border geometric extraction across pages with soft-score combining."""
    collected_scores: List[np.ndarray] = []
    any_border_evidence = False
    best_fail: Dict[str, Any] = {"layer_type": "page_geometric", "status": "FAILED", "border_evidence_detected": False, "decoded": None}

    for page_idx, item in enumerate(page_items):
        bgr = item[0]
        warped = item[1] if len(item) > 1 else None
        micro = item[2] if len(item) > 2 else None
        orig = item[3] if len(item) > 3 else None
        dsk = item[4] if len(item) > 4 else None
        res = extract_page_border_geometric_from_image(
            bgr,
            warped_a4_bgr=warped,
            microdot_gray=micro,
            original_bgr=orig,
            deskewed_bgr=dsk,
        )
        if res.get("status") == "SUCCESS":
            res.pop("raw_scores", None)
            res["page_index"] = page_idx + 1
            res.setdefault("page_border_diagnosis", "BORDER_VERIFIED")
            return res
        if res.get("border_evidence_detected"):
            any_border_evidence = True
        if res.get("raw_scores") is not None:
            collected_scores.append(res["raw_scores"])
        res.pop("raw_scores", None)
        best_fail = res

    if len(collected_scores) > 1:
        summed = np.sum(collected_scores, axis=0)
        decoded, telemetry = _decode_from_scores(summed)
        if decoded is not None:
            return {
                "layer_type": "page_geometric",
                "status": "SUCCESS",
                "border_evidence_detected": True,
                "page_border_diagnosis": "BORDER_VERIFIED",
                "decoded": decoded,
                "ecc_telemetry": {**telemetry, "pages_combined": len(collected_scores)},
                "method": f"multipage_soft_combine_{len(collected_scores)}p",
            }
    if any_border_evidence:
        best_fail["border_evidence_detected"] = True
        best_fail["page_border_diagnosis"] = "BORDER_DETECTED_DECODE_FAILED"
    return best_fail


def extract_geometric_from_image(
    bgr: np.ndarray,
    warped_a4_bgr: Optional[np.ndarray] = None,
    db_path: str = DEFAULT_DB_PATH,
) -> Dict[str, Any]:
    """
    Extracts and Reed-Solomon-decodes Page-Level Layer 1 border geometric watermark
    first, falling back to Layer 2 Question-Level interior detection when borders are absent.
    """
    page_res = extract_page_border_geometric_from_image(bgr, warped_a4_bgr=warped_a4_bgr)
    if page_res.get("status") == "SUCCESS":
        return {**page_res, "layer_type": "geometric"}

    gray_orig = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY) if bgr.ndim == 3 else bgr
    interior_res = _extract_question_interior(gray_orig, db_path=db_path)
    if interior_res is not None:
        return interior_res

    return {
        "layer_type": "geometric",
        "status": "FAILED",
        "decoded": None,
        "ecc_telemetry": page_res.get("ecc_telemetry") or {},
        "method": None,
        "raw_scores": page_res.get("raw_scores"),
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
