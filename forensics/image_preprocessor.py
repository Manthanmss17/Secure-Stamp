"""
forensics/image_preprocessor.py
OpenCV preprocessing for uploaded photographs, scans, and photocopies:
resizing, grayscale, denoising, CLAHE contrast enhancement, boundary detection,
perspective warp, and deskewing.
"""

from typing import Any, Dict, List, Optional, Tuple
import cv2
import numpy as np

from fingerprinting.geometric_watermark import CANON_H_PX, CANON_W_PX


def assess_image_quality(bgr: np.ndarray) -> Dict[str, Any]:
    """Computes objective resolution, sharpness, brightness, and contrast metrics."""
    h, w = bgr.shape[:2]
    gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY) if bgr.ndim == 3 else bgr
    lap_var = float(cv2.Laplacian(gray, cv2.CV_64F).var())
    mean_lum = float(np.mean(gray))
    std_lum = float(np.std(gray))
    return {
        "width_px": int(w),
        "height_px": int(h),
        "sharpness_laplacian": round(lap_var, 2),
        "mean_brightness": round(mean_lum, 2),
        "contrast_std": round(std_lum, 2),
        "low_resolution": bool(min(w, h) < 900),
    }


def _order_quad_points(pts: np.ndarray) -> np.ndarray:
    """Orders 4 (x, y) points as [TL, TR, BR, BL]."""
    rect = np.zeros((4, 2), dtype=np.float32)
    s = pts.sum(axis=1)
    rect[0] = pts[np.argmin(s)]
    rect[2] = pts[np.argmax(s)]
    diff = np.diff(pts, axis=1)
    rect[1] = pts[np.argmin(diff)]
    rect[3] = pts[np.argmax(diff)]
    return rect


def detect_document_boundary_and_warp(bgr: np.ndarray) -> Tuple[Optional[np.ndarray], bool]:
    """
    Attempts to locate the largest 4-corner paper contour on either a dark desk
    or a light-grey modal/viewer backdrop and warp it to canonical A4 (2100x2970).
    Rejects narrow cropped strips whose quad aspect ratio cannot represent a page.
    """
    h, w = bgr.shape[:2]
    # Narrow horizontal question strips cannot hold a full A4 page sheet
    if max(h, w) / max(1.0, float(min(h, w))) > 2.6:
        return None, False
    img_area = float(h * w)
    gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY) if bgr.ndim == 3 else bgr
    # Already-aligned full A4 white-margin sheet: do not crop inside a COMPLETE_BORDER frame
    if 1.28 <= (h / max(1.0, float(w))) <= 1.52:
        edge_min = min(
            float(np.median(gray[0, :])),
            float(np.median(gray[-1, :])),
            float(np.median(gray[:, 0])),
            float(np.median(gray[:, -1])),
        )
        if edge_min >= 230.0:
            return None, False
    blurred = cv2.GaussianBlur(gray, (5, 5), 0)

    _, thresh_otsu = cv2.threshold(blurred, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
    edges_strong = cv2.dilate(cv2.Canny(blurred, 50, 150), np.ones((3, 3), np.uint8), iterations=1)
    edges_soft = cv2.dilate(cv2.Canny(blurred, 10, 32), np.ones((3, 3), np.uint8), iterations=1)
    bright_sheet = cv2.morphologyEx(((blurred >= 246).astype(np.uint8) * 255), cv2.MORPH_CLOSE, np.ones((9, 9), np.uint8))

    for binary in (thresh_otsu, edges_strong, edges_soft, bright_sheet):
        contours, _ = cv2.findContours(binary, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)
        contours = sorted(contours, key=cv2.contourArea, reverse=True)[:6]
        for cnt in contours:
            area = cv2.contourArea(cnt)
            if area < 0.25 * img_area or area > 0.985 * img_area:
                continue
            peri = cv2.arcLength(cnt, True)
            approx = cv2.approxPolyDP(cnt, 0.02 * peri, True)
            if len(approx) == 4:
                quad = _order_quad_points(approx.reshape(4, 2).astype(np.float32))
                qw = float(np.hypot(quad[1][0] - quad[0][0], quad[1][1] - quad[0][1]))
                qh = float(np.hypot(quad[3][0] - quad[0][0], quad[3][1] - quad[0][1]))
                if min(qw, qh) < 120.0:
                    continue
                ratio = max(qw, qh) / max(1.0, min(qw, qh))
                if not (1.12 <= ratio <= 1.75):
                    continue
                if qw > qh:
                    dst_w, dst_h = CANON_H_PX, CANON_W_PX
                else:
                    dst_w, dst_h = CANON_W_PX, CANON_H_PX
                dst = np.array(
                    [[0, 0], [dst_w - 1, 0], [dst_w - 1, dst_h - 1], [0, dst_h - 1]],
                    dtype=np.float32,
                )
                mat = cv2.getPerspectiveTransform(quad, dst)
                warped = cv2.warpPerspective(bgr, mat, (dst_w, dst_h), flags=cv2.INTER_CUBIC)
                if dst_w > dst_h:
                    warped = cv2.rotate(warped, cv2.ROTATE_90_COUNTERCLOCKWISE)
                return warped, True

    return None, False


def _estimate_skew_angle(gray: np.ndarray) -> float:
    """Estimates minor rotational skew (-15..+15 deg) from dark foreground pixels."""
    _, inv = cv2.threshold(gray, 0, 255, cv2.THRESH_BINARY_INV + cv2.THRESH_OTSU)
    coords = np.column_stack(np.where(inv > 0))
    if len(coords) < 500:
        return 0.0
    if len(coords) > 25000:
        step = len(coords) // 25000
        coords = coords[::step]
    pts = coords[:, ::-1].astype(np.float32)
    rect = cv2.minAreaRect(pts)
    angle = rect[2]
    if angle < -45:
        angle = 90 + angle
    elif angle > 45:
        angle = angle - 90
    if abs(angle) < 0.35 or abs(angle) > 18.0:
        return 0.0
    return round(float(angle), 2)


def estimate_and_correct_skew(gray: np.ndarray) -> Tuple[np.ndarray, float]:
    """Estimates minor rotational skew (-15..+15 deg) from dark foreground pixels and deskews."""
    angle = _estimate_skew_angle(gray)
    if angle == 0.0:
        return gray, 0.0
    h, w = gray.shape[:2]
    center = (w / 2.0, h / 2.0)
    rot_m = cv2.getRotationMatrix2D(center, angle, 1.0)
    rotated = cv2.warpAffine(gray, rot_m, (w, h), flags=cv2.INTER_CUBIC, borderMode=cv2.BORDER_REPLICATE)
    return rotated, angle


def _estimate_blur_score(bgr_or_gray: np.ndarray) -> float:
    """Computes scale-normalized Laplacian variance at ~1000px max side."""
    g = cv2.cvtColor(bgr_or_gray, cv2.COLOR_BGR2GRAY) if bgr_or_gray.ndim == 3 else bgr_or_gray
    h, w = g.shape[:2]
    if max(h, w) > 1000:
        s = 1000.0 / max(h, w)
        g = cv2.resize(g, None, fx=s, fy=s, interpolation=cv2.INTER_AREA)
    return float(cv2.Laplacian(g, cv2.CV_64F).var())


def restore_document_image(bgr: np.ndarray) -> Tuple[np.ndarray, List[str], Dict[str, Any]]:
    """
    Adaptive document restoration for low-light, shadowed, yellowed, or blurred photos:
      1. Flat-field local illumination division brightens dim lighting & removes shadows
         while preserving micro-dot ink-to-paper ratios.
      2. Mild noise suppression + unsharp-mask deblurring restores out-of-focus text/QR/dots.
    Returns (restored_bgr, applied_steps, diagnostics).
    """
    h, w = bgr.shape[:2]
    gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY) if bgr.ndim == 3 else bgr.copy()
    mean_lum = float(np.mean(gray))
    p90_lum = float(np.percentile(gray, 90))
    blur_score = _estimate_blur_score(gray)

    # Estimate smooth paper illumination field at 1/4 scale (eliminates foreground text)
    sh, sw = max(32, h // 4), max(32, w // 4)
    small_g = cv2.resize(gray, (sw, sh), interpolation=cv2.INTER_AREA)
    k = max(9, (min(sh, sw) // 14) | 1)
    dil = cv2.dilate(small_g, np.ones((k, k), np.uint8))
    bg_small = cv2.GaussianBlur(dil, (0, 0), sigmaX=max(3.0, k * 0.6))
    bg_full = cv2.resize(bg_small, (w, h), interpolation=cv2.INTER_CUBIC)

    ch0, ch1 = int(0.15 * h), max(int(0.85 * h), int(0.15 * h) + 1)
    cw0, cw1 = int(0.15 * w), max(int(0.85 * w), int(0.15 * w) + 1)
    inner_bg = bg_full[ch0:ch1, cw0:cw1]
    shadow_spread = float(np.percentile(inner_bg, 95) - np.percentile(inner_bg, 15)) if inner_bg.size else 0.0

    is_low_light = mean_lum < 200.0 or p90_lum < 222.0
    is_shadowed = shadow_spread > 24.0 and float(np.percentile(inner_bg, 15)) > 20.0
    is_blurry = blur_score < 130.0

    steps: List[str] = []
    out_bgr = bgr.copy()

    if is_low_light or is_shadowed:
        # Per-channel flat-field normalization removes warm bulb cast & shadows equally
        bg_safe = np.maximum(bg_full.astype(np.float32), 18.0)[:, :, None]
        if out_bgr.ndim == 2:
            out_bgr = cv2.cvtColor(out_bgr, cv2.COLOR_GRAY2BGR)
        norm = (out_bgr.astype(np.float32) / bg_safe) * 252.0
        out_bgr = np.clip(norm, 0, 255).astype(np.uint8)
        # Mild mid-tone gamma separation without shifting pure white paper background
        out_f = out_bgr.astype(np.float32) / 255.0
        out_bgr = np.clip(np.power(out_f, 1.10) * 255.0, 0, 255).astype(np.uint8)
        if is_low_light:
            steps.append("low_light_brighten")
        if is_shadowed:
            steps.append("shadow_removal")

    if is_blurry:
        # Sharpen directly without pre-blurring so small QR modules & microdots remain crisp
        gauss = cv2.GaussianBlur(out_bgr, (0, 0), sigmaX=1.15)
        out_bgr = cv2.addWeighted(out_bgr, 1.55, gauss, -0.55, 0)
        steps.append("deblur_sharpen")

    # Also build microdot-optimized background-normalized grayscale (always divide gentle vignette > 4.0)
    out_g = cv2.cvtColor(out_bgr, cv2.COLOR_BGR2GRAY) if out_bgr.ndim == 3 else out_bgr.copy()
    bg_g = np.maximum(bg_full.astype(np.float32), 18.0)
    if is_low_light or is_shadowed:
        flat_g = np.clip((gray.astype(np.float32) / bg_g) * 253.0, 0, 255)
    elif shadow_spread > 4.0:
        flat_g = np.clip((out_g.astype(np.float32) / bg_g) * 253.0, 0, 255)
        steps.append("bg_normalize")
    else:
        flat_g = out_g.astype(np.float32)
    flat_gray_u8 = np.clip(flat_g, 0, 255).astype(np.uint8)
    # Piecewise contrast stretch around paper baseline [180..255] without altering black text ink (<140)
    micro_g = np.where(flat_g >= 180.0, 255.0 - (255.0 - flat_g) * 1.90, flat_g)
    microdot_gray = np.clip(micro_g, 0, 255).astype(np.uint8)

    diag = {
        "low_light_detected": bool(is_low_light),
        "shadow_detected": bool(is_shadowed),
        "blur_detected": bool(is_blurry),
        "normalized_sharpness": round(blur_score, 2),
        "shadow_spread": round(shadow_spread, 2),
        "restoration_applied": bool(steps),
        "microdot_gray": microdot_gray,
        "flat_gray": flat_gray_u8,
    }
    return out_bgr, steps, diag


def preprocess_page(bgr: np.ndarray) -> Dict[str, Any]:
    """
    Full page preprocessing pipeline preserving original_bgr while producing
    multi-representation forensic copies:
      1. Quality assessment
      2. Resolution normalization (microdot-safe bicubic)
      3. Document boundary detection & perspective warp
      4. Flat-field illumination, shadow removal, and deblur sharpening
      5. Grayscale + Denoised + CLAHE + Adaptive thresholding + Multi-scale + Microdot + Deskewing
    """
    steps: List[str] = []
    quality = assess_image_quality(bgr)
    h, w = bgr.shape[:2]

    work_raw_bgr = bgr
    if max(w, h) > 3200:
        scale = 2800.0 / max(w, h)
        work_raw_bgr = cv2.resize(bgr, None, fx=scale, fy=scale, interpolation=cv2.INTER_AREA)
        steps.append("downscale")
    elif max(w, h) < 1400:
        scale = min(2.0, 1800.0 / max(w, h))
        work_raw_bgr = cv2.resize(bgr, None, fx=scale, fy=scale, interpolation=cv2.INTER_CUBIC)
        steps.append("upscale_low_res")

    warped_raw_bgr, boundary_found = detect_document_boundary_and_warp(work_raw_bgr)
    if boundary_found:
        steps.append("boundary_perspective_warp")

    restored_bgr, restore_steps, restore_diag = restore_document_image(work_raw_bgr)
    microdot_gray = restore_diag.pop("microdot_gray")
    flat_gray = restore_diag.pop("flat_gray")
    quality.update(restore_diag)
    if restore_steps:
        steps.extend(restore_steps)
        work_bgr = restored_bgr
    else:
        work_bgr = work_raw_bgr

    if warped_raw_bgr is not None:
        warped_restored, w_steps, w_diag = restore_document_image(warped_raw_bgr)
        w_diag.pop("microdot_gray", None)
        w_diag.pop("flat_gray", None)
        warped_bgr = warped_restored if w_steps else warped_raw_bgr
    else:
        warped_bgr = None

    gray = cv2.cvtColor(work_bgr, cv2.COLOR_BGR2GRAY)
    steps.append("grayscale")

    denoised = cv2.GaussianBlur(gray, (3, 3), 0)
    steps.append("denoise")

    clahe = cv2.createCLAHE(clipLimit=2.2, tileGridSize=(8, 8))
    enhanced_gray = clahe.apply(flat_gray if flat_gray is not None else denoised)
    steps.append("clahe_contrast")

    adaptive_thresh = cv2.adaptiveThreshold(
        enhanced_gray, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C, cv2.THRESH_BINARY, 31, 5
    )
    steps.append("adaptive_threshold")

    deskewed_gray, skew_angle = estimate_and_correct_skew(enhanced_gray)
    deskewed_bgr = work_bgr
    deskewed_micro = microdot_gray
    deskewed_flat = flat_gray
    if abs(skew_angle) > 0:
        steps.append(f"deskew_{skew_angle}deg")
        wh, ww = work_bgr.shape[:2]
        rot_m = cv2.getRotationMatrix2D((ww / 2.0, wh / 2.0), skew_angle, 1.0)
        deskewed_bgr = cv2.warpAffine(work_bgr, rot_m, (ww, wh), flags=cv2.INTER_CUBIC, borderValue=(255, 255, 255))
        deskewed_micro = cv2.warpAffine(microdot_gray, rot_m, (ww, wh), flags=cv2.INTER_CUBIC, borderValue=255)
        deskewed_flat = cv2.warpAffine(flat_gray, rot_m, (ww, wh), flags=cv2.INTER_CUBIC, borderValue=255)

    scale_variants: List[Tuple[str, np.ndarray]] = [
        ("deskewed", deskewed_bgr),
        ("work", work_bgr),
        ("original", bgr),
    ]
    if max(work_bgr.shape[:2]) >= 800:
        scale_variants.append(("scale_0.75x", cv2.resize(deskewed_bgr, None, fx=0.75, fy=0.75, interpolation=cv2.INTER_AREA)))
    if max(work_bgr.shape[:2]) <= 2200:
        scale_variants.append(("scale_1.25x", cv2.resize(deskewed_bgr, None, fx=1.25, fy=1.25, interpolation=cv2.INTER_CUBIC)))
    steps.append("multi_scale")
    if warped_bgr is not None:
        scale_variants.insert(0, ("warped_a4", warped_bgr))

    return {
        "original_bgr": bgr,
        "raw_work_bgr": work_raw_bgr,
        "work_bgr": work_bgr,
        "deskewed_bgr": deskewed_bgr,
        "enhanced_bgr": restored_bgr,
        "gray": gray,
        "denoised_gray": denoised,
        "flat_gray": deskewed_flat,
        "enhanced_gray": enhanced_gray,
        "adaptive_thresh": adaptive_thresh,
        "microdot_gray": deskewed_micro,
        "deskewed_gray": deskewed_gray,
        "warped_a4_bgr": warped_bgr,
        "scale_variants": scale_variants,
        "boundary_detected": boundary_found,
        "skew_angle_deg": skew_angle,
        "quality": quality,
        "preprocessing_steps": steps,
    }
