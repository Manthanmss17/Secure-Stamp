"""
Module: OCR Image Preprocessor (ocr_preprocessor.py)
Project SecureStamp - Robust Adaptive Image Preprocessing Pipeline

Provides condition-aware image preprocessing for:
- Scanned question papers
- Mobile camera photos (uneven lighting, perspective, shadows)
- Low-resolution images
- Skewed / rotated documents
- Blurry text and noisy backgrounds
"""

import os
import math
import numpy as np
import cv2
from PIL import Image
from typing import Tuple, Dict, Any, Optional


def assess_image_condition(image_bgr: np.ndarray) -> Dict[str, Any]:
    """
    Analyzes image characteristics to dynamically decide which preprocessing
    steps are required without degrading already-clean documents.
    """
    h, w = image_bgr.shape[:2]
    gray = cv2.cvtColor(image_bgr, cv2.COLOR_BGR2GRAY) if len(image_bgr.shape) == 3 else image_bgr

    # 1. Blur Detection using Laplacian variance
    laplacian_var = float(cv2.Laplacian(gray, cv2.CV_64F).var())
    is_blurry = laplacian_var < 110.0

    # 2. Lighting & Contrast Analysis
    mean_brightness = float(np.mean(gray))
    std_brightness = float(np.std(gray))
    # Low contrast if standard deviation is low
    is_low_contrast = std_brightness < 45.0
    # Shadow / uneven illumination check: compare quartile brightness
    h_mid, w_mid = h // 2, w // 2
    quadrants = [
        np.mean(gray[:h_mid, :w_mid]),
        np.mean(gray[:h_mid, w_mid:]),
        np.mean(gray[h_mid:, :w_mid]),
        np.mean(gray[h_mid:, w_mid:])
    ]
    max_quad_diff = float(max(quadrants) - min(quadrants))
    has_uneven_lighting = max_quad_diff > 35.0

    # 3. Resolution Assessment
    is_low_res = (w < 1100 or h < 1100)
    is_giant_res = (w > 2600 or h > 2600)

    # 4. Noise estimation using high-frequency residual
    blurred = cv2.GaussianBlur(gray, (5, 5), 0)
    noise_sigma = float(np.std(gray.astype(np.float32) - blurred.astype(np.float32)))
    is_noisy = noise_sigma > 12.0

    return {
        "width": w,
        "height": h,
        "laplacian_var": laplacian_var,
        "is_blurry": is_blurry,
        "mean_brightness": mean_brightness,
        "std_brightness": std_brightness,
        "is_low_contrast": is_low_contrast,
        "has_uneven_lighting": has_uneven_lighting,
        "max_quad_diff": max_quad_diff,
        "is_low_res": is_low_res,
        "is_giant_res": is_giant_res,
        "noise_sigma": noise_sigma,
        "is_noisy": is_noisy
    }


def detect_skew_angle(gray: np.ndarray) -> float:
    """
    Estimates document rotation / skew angle using Hough line transform.
    Returns angle in degrees (-45.0 to +45.0).
    """
    edges = cv2.Canny(gray, 50, 150, apertureSize=3)
    lines = cv2.HoughLinesP(edges, 1, np.pi / 180, threshold=120, minLineLength=100, maxLineGap=15)

    if lines is None or len(lines) < 5:
        # Fallback to minAreaRect on foreground contours
        thresh = cv2.threshold(gray, 0, 255, cv2.THRESH_BINARY_INV + cv2.THRESH_OTSU)[1]
        coords = np.column_stack(np.where(thresh > 0))
        if len(coords) < 100:
            return 0.0
        rect = cv2.minAreaRect(coords)
        angle = rect[-1]
        if angle < -45:
            angle = -(90 + angle)
        elif angle > 45:
            angle = 90 - angle
        return float(angle)

    angles = []
    lines_reshaped = lines.reshape(-1, 4)
    for x1, y1, x2, y2 in lines_reshaped:
        dx = x2 - x1
        dy = y2 - y1
        if dx == 0:
            continue
        angle_deg = math.degrees(math.atan2(dy, dx))
        # Keep angles close to horizontal (-45 to 45)
        if -45.0 <= angle_deg <= 45.0:
            angles.append(angle_deg)

    if not angles:
        return 0.0

    # Return median angle to reject outliers
    median_angle = float(np.median(angles))
    return median_angle


def rotate_image(image: np.ndarray, angle: float, bg_color: Tuple[int, int, int] = (255, 255, 255)) -> np.ndarray:
    """Rotates image around its center with boundary expansion and clean background padding."""
    if abs(angle) < 0.35:
        return image

    h, w = image.shape[:2]
    center = (w // 2, h // 2)

    rot_matrix = cv2.getRotationMatrix2D(center, angle, 1.0)
    cos = np.abs(rot_matrix[0, 0])
    sin = np.abs(rot_matrix[0, 1])

    # Compute new bounding dimensions
    new_w = int((h * sin) + (w * cos))
    new_h = int((h * cos) + (w * sin))

    # Adjust transformation matrix for translation
    rot_matrix[0, 2] += (new_w / 2) - center[0]
    rot_matrix[1, 2] += (new_h / 2) - center[1]

    fill_val = bg_color if len(image.shape) == 3 else 255
    rotated = cv2.warpAffine(
        image,
        rot_matrix,
        (new_w, new_h),
        flags=cv2.INTER_CUBIC,
        borderMode=cv2.BORDER_CONSTANT,
        borderValue=fill_val
    )
    return rotated


def remove_shadows_and_flatten_lighting(gray: np.ndarray) -> np.ndarray:
    """
    Removes severe shadows and phone flash gradients by estimating
    the background illumination through morphological dilation/closing,
    then dividing the foreground by the estimated background.
    """
    # Large structuring element to capture background gradient without small text glyphs
    k_size = 35
    kernel = cv2.getStructuringElement(cv2.MORPH_RECT, (k_size, k_size))
    # Morphological closing to estimate illumination background
    background = cv2.morphologyEx(gray, cv2.MORPH_CLOSE, kernel)

    # Division normalizes lighting variations
    # Avoid zero division
    norm = np.clip(gray.astype(np.float32) / np.maximum(background.astype(np.float32), 1.0) * 255.0, 0, 255)
    return norm.astype(np.uint8)


def enhance_contrast_clahe(gray: np.ndarray, clip_limit: float = 2.0, grid_size: int = 8) -> np.ndarray:
    """Applies Contrast Limited Adaptive Histogram Equalization (CLAHE)."""
    clahe = cv2.createCLAHE(clipLimit=clip_limit, tileGridSize=(grid_size, grid_size))
    return clahe.apply(gray)


def sharpen_image(gray: np.ndarray, strength: float = 1.2) -> np.ndarray:
    """Enhances blurred glyph edges using unsharp masking."""
    gaussian = cv2.GaussianBlur(gray, (0, 0), 2.0)
    sharpened = cv2.addWeighted(gray, 1.0 + strength, gaussian, -strength, 0)
    return np.clip(sharpened, 0, 255).astype(np.uint8)


def adaptive_preprocess_image(
    image_input: Any,
    deskew: bool = True,
    remove_shadows: bool = True,
    target_dpi_approx: int = 250
) -> Tuple[np.ndarray, Dict[str, Any]]:
    """
    Master adaptive preprocessing pipeline for exam document OCR:
    - Accepts numpy array (BGR or Gray), PIL Image, or file path.
    - Diagnoses image condition.
    - Conditionally applies deskewing, lighting equalization, CLAHE, denoising, sharpening, and scaling.
    - Returns preprocessed 3-channel RGB image (optimal for EasyOCR/PyTesseract) and diagnostic stats.
    """
    # 1. Normalize input to numpy BGR
    if isinstance(image_input, str):
        if not os.path.exists(image_input):
            raise FileNotFoundError(f"Image file not found: {image_input}")
        img = cv2.imread(image_input)
        if img is None:
            # Fallback to PIL for rare formats
            pil_img = Image.open(image_input).convert('RGB')
            img = cv2.cvtColor(np.array(pil_img), cv2.COLOR_RGB2BGR)
    elif isinstance(image_input, Image.Image):
        img = cv2.cvtColor(np.array(image_input.convert('RGB')), cv2.COLOR_RGB2BGR)
    elif isinstance(image_input, np.ndarray):
        if len(image_input.shape) == 2:
            img = cv2.cvtColor(image_input, cv2.COLOR_GRAY2BGR)
        elif image_input.shape[2] == 4:
            img = cv2.cvtColor(image_input, cv2.COLOR_BGRA2BGR)
        else:
            img = image_input.copy()
    else:
        raise ValueError(f"Unsupported image input type: {type(image_input)}")

    applied_steps = []
    diag = assess_image_condition(img)

    h, w = img.shape[:2]

    # 2. Rescaling: Upscale low-res, downscale excessively huge files
    if diag["is_low_res"]:
        scale_factor = min(2.0, 1800.0 / max(w, h))
        if scale_factor > 1.15:
            new_w, new_h = int(w * scale_factor), int(h * scale_factor)
            img = cv2.resize(img, (new_w, new_h), interpolation=cv2.INTER_CUBIC)
            applied_steps.append(f"Upscaled {scale_factor:.2f}x to {new_w}x{new_h}")
    elif diag["is_giant_res"]:
        max_dim = 2400
        scale = max_dim / max(w, h)
        new_w, new_h = int(w * scale), int(h * scale)
        img = cv2.resize(img, (new_w, new_h), interpolation=cv2.INTER_AREA)
        applied_steps.append(f"Downscaled to {new_w}x{new_h}")

    gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)

    # 3. Deskewing
    skew_angle = 0.0
    if deskew:
        skew_angle = detect_skew_angle(gray)
        if abs(skew_angle) >= 0.45 and abs(skew_angle) <= 45.0:
            img = rotate_image(img, skew_angle)
            gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
            applied_steps.append(f"Deskewed by {skew_angle:.2f} deg")

    # 4. Shadow / Uneven Illumination Removal
    if remove_shadows and (diag["has_uneven_lighting"] or diag["max_quad_diff"] > 25.0):
        gray = remove_shadows_and_flatten_lighting(gray)
        applied_steps.append("Flattened uneven lighting & shadows")

    # 5. Contrast Enhancement (CLAHE)
    if diag["is_low_contrast"] or diag["mean_brightness"] < 130 or diag["mean_brightness"] > 220:
        gray = enhance_contrast_clahe(gray, clip_limit=2.2, grid_size=8)
        applied_steps.append("Enhanced contrast with CLAHE")

    # 6. Denoising if noisy background detected
    if diag["is_noisy"]:
        gray = cv2.bilateralFilter(gray, d=7, sigmaColor=40, sigmaSpace=40)
        applied_steps.append("Bilateral noise filtering")

    # 7. Edge sharpening if blurry text detected
    if diag["is_blurry"]:
        gray = sharpen_image(gray, strength=1.3)
        applied_steps.append("Sharpened blurry text edges")

    # Final RGB representation for EasyOCR inference
    out_rgb = cv2.cvtColor(gray, cv2.COLOR_GRAY2RGB)

    diag["applied_steps"] = applied_steps
    diag["detected_skew_angle"] = skew_angle

    return out_rgb, diag
