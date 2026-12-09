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
    Attempts to locate the largest 4-corner bright paper contour on a darker
    background and warp it to canonical A4 dimensions (2100x2970).
    """
    h, w = bgr.shape[:2]
    img_area = float(h * w)
    gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY) if bgr.ndim == 3 else bgr
    blurred = cv2.GaussianBlur(gray, (5, 5), 0)

    # Try Otsu bright-paper threshold first, then Canny edges
    _, thresh = cv2.threshold(blurred, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
    edges = cv2.Canny(blurred, 50, 150)
    edges = cv2.dilate(edges, np.ones((3, 3), np.uint8), iterations=1)

    for binary in (thresh, edges):
        contours, _ = cv2.findContours(binary, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)
        contours = sorted(contours, key=cv2.contourArea, reverse=True)[:5]
        for cnt in contours:
            area = cv2.contourArea(cnt)
            if area < 0.25 * img_area or area > 0.985 * img_area:
                continue
            peri = cv2.arcLength(cnt, True)
            approx = cv2.approxPolyDP(cnt, 0.02 * peri, True)
            if len(approx) == 4:
                quad = _order_quad_points(approx.reshape(4, 2).astype(np.float32))
                dst = np.array(
                    [[0, 0], [CANON_W_PX - 1, 0], [CANON_W_PX - 1, CANON_H_PX - 1], [0, CANON_H_PX - 1]],
                    dtype=np.float32,
                )
                mat = cv2.getPerspectiveTransform(quad, dst)
                warped = cv2.warpPerspective(bgr, mat, (CANON_W_PX, CANON_H_PX), flags=cv2.INTER_CUBIC)
                return warped, True

    return None, False


def estimate_and_correct_skew(gray: np.ndarray) -> Tuple[np.ndarray, float]:
    """Estimates minor rotational skew (-15..+15 deg) from dark foreground pixels and deskews."""
    h, w = gray.shape[:2]
    _, inv = cv2.threshold(gray, 0, 255, cv2.THRESH_BINARY_INV + cv2.THRESH_OTSU)
    coords = np.column_stack(np.where(inv > 0))
    if len(coords) < 500:
        return gray, 0.0

    # Sample up to 25000 points for speed
    if len(coords) > 25000:
        step = len(coords) // 25000
        coords = coords[::step]

    pts = coords[:, ::-1].astype(np.float32)  # (x, y)
    rect = cv2.minAreaRect(pts)
    angle = rect[2]
    if angle < -45:
        angle = 90 + angle
    elif angle > 45:
        angle = angle - 90

    if abs(angle) < 0.35 or abs(angle) > 18.0:
        return gray, 0.0

    center = (w / 2.0, h / 2.0)
    rot_m = cv2.getRotationMatrix2D(center, angle, 1.0)
    rotated = cv2.warpAffine(gray, rot_m, (w, h), flags=cv2.INTER_CUBIC, borderMode=cv2.BORDER_REPLICATE)
    return rotated, round(float(angle), 2)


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
        # Gentle dark-text gamma punch (only darkens ink < 170 without lifting white microdots)
        out_f = out_bgr.astype(np.float32) / 255.0
        out_bgr = np.clip(np.power(out_f, 1.12) * 255.0, 0, 255).astype(np.uint8)
        if is_low_light:
            steps.append("low_light_brighten")
        if is_shadowed:
            steps.append("shadow_removal")

    if is_blurry:
        smooth = cv2.GaussianBlur(out_bgr, (3, 3), 0)
        gauss = cv2.GaussianBlur(smooth, (0, 0), sigmaX=1.8)
        out_bgr = cv2.addWeighted(smooth, 1.85, gauss, -0.85, 0)
        steps.append("deblur_sharpen")

    diag = {
        "low_light_detected": bool(is_low_light),
        "shadow_detected": bool(is_shadowed),
        "blur_detected": bool(is_blurry),
        "normalized_sharpness": round(blur_score, 2),
        "shadow_spread": round(shadow_spread, 2),
        "restoration_applied": bool(steps),
    }
    return out_bgr, steps, diag


def preprocess_page(bgr: np.ndarray) -> Dict[str, Any]:
    """
    Full page preprocessing pipeline:
      1. Quality assessment
      2. Resolution normalization
      3. Document boundary detection & perspective warp
      4. Adaptive low-light brightening, shadow removal, and deblur sharpening
      5. Grayscale + CLAHE contrast enhancement + deskewing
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
        scale = 1800.0 / max(w, h)
        work_raw_bgr = cv2.resize(bgr, None, fx=scale, fy=scale, interpolation=cv2.INTER_CUBIC)
        steps.append("upscale_low_res")

    # Detect page contour on raw brightness first (bright sheet vs dark desk), then restore both
    warped_raw_bgr, boundary_found = detect_document_boundary_and_warp(work_raw_bgr)
    if boundary_found:
        steps.append("boundary_perspective_warp")

    restored_bgr, restore_steps, restore_diag = restore_document_image(work_raw_bgr)
    quality.update(restore_diag)
    if restore_steps:
        steps.extend(restore_steps)
        work_bgr = restored_bgr
    else:
        work_bgr = work_raw_bgr

    if warped_raw_bgr is not None:
        warped_restored, w_steps, _ = restore_document_image(warped_raw_bgr)
        warped_bgr = warped_restored if w_steps else warped_raw_bgr
    else:
        warped_bgr = None

    gray = cv2.cvtColor(work_bgr, cv2.COLOR_BGR2GRAY)
    steps.append("grayscale")

    denoised = cv2.GaussianBlur(gray, (3, 3), 0)
    steps.append("denoise")

    clahe = cv2.createCLAHE(clipLimit=2.2, tileGridSize=(8, 8))
    enhanced_gray = clahe.apply(denoised)
    steps.append("clahe_contrast")

    deskewed_gray, skew_angle = estimate_and_correct_skew(enhanced_gray)
    if abs(skew_angle) > 0:
        steps.append(f"deskew_{skew_angle}deg")

    return {
        "original_bgr": bgr,
        "raw_work_bgr": work_raw_bgr,
        "work_bgr": work_bgr,
        "enhanced_bgr": restored_bgr,
        "gray": gray,
        "enhanced_gray": enhanced_gray,
        "deskewed_gray": deskewed_gray,
        "warped_a4_bgr": warped_bgr,
        "boundary_detected": boundary_found,
        "skew_angle_deg": skew_angle,
        "quality": quality,
        "preprocessing_steps": steps,
    }
