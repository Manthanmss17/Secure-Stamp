"""
forensics/qr_extractor.py
Stage A: Multi-engine QR extraction using zxing-cpp (if installed) and
OpenCV QRCodeDetector across warped A4 & original images, wide top-right ROIs,
upscaled/sharpened/CLAHE/Otsu variants, and 90-degree rotations.
"""

from typing import Any, Dict, List, Optional, Tuple
import cv2
import numpy as np

try:
    import zxingcpp
except ImportError:
    zxingcpp = None

from fingerprinting.payload_encoder import decode_qr_payload


def _try_zxing_decode(img: np.ndarray, deep: bool = False) -> Optional[str]:
    if zxingcpp is None:
        return None
    try:
        results = zxingcpp.read_barcodes(img)
        for res in results:
            txt = (getattr(res, "text", None) or "").strip()
            if txt:
                return txt
        if deep:
            for bin_mode in (zxingcpp.Binarizer.LocalAverage, zxingcpp.Binarizer.GlobalHistogram):
                results = zxingcpp.read_barcodes(img, binarizer=bin_mode, try_rotate=True, try_downscale=True)
                for res in results:
                    txt = (getattr(res, "text", None) or "").strip()
                    if txt:
                        return txt
    except Exception:
        pass
    return None


def _order_qr_quad(pts: np.ndarray) -> np.ndarray:
    rect = np.zeros((4, 2), dtype=np.float32)
    s = pts.sum(axis=1)
    rect[0] = pts[np.argmin(s)]
    rect[2] = pts[np.argmax(s)]
    diff = np.diff(pts, axis=1)
    rect[1] = pts[np.argmin(diff)]
    rect[3] = pts[np.argmax(diff)]
    return rect


def _try_decode_qr_single(detector: cv2.QRCodeDetector, img: np.ndarray, try_curved: bool = True) -> Optional[str]:
    zx_txt = _try_zxing_decode(img)
    if zx_txt:
        return zx_txt
    try:
        text, pts, _ = detector.detectAndDecode(img)
        if text and text.strip():
            return text.strip()
        if try_curved and max(img.shape[:2]) <= 1800:
            text_c, _, _ = detector.detectAndDecodeCurved(img)
            if text_c and text_c.strip():
                return text_c.strip()
        if pts is not None and len(pts) > 0:
            q_pts = pts.reshape(-1, 2).astype(np.float32)
            h, w = img.shape[:2]
            if len(q_pts) == 4:
                ordered = _order_qr_quad(q_pts)
                if np.min(ordered[:, 0]) >= -20 and np.max(ordered[:, 0]) <= w + 20 and np.min(ordered[:, 1]) >= -20 and np.max(ordered[:, 1]) <= h + 20:
                    dst = np.array([[48, 48], [332, 48], [332, 332], [48, 332]], dtype=np.float32)
                    mat = cv2.getPerspectiveTransform(ordered, dst)
                    w_qr = cv2.warpPerspective(img, mat, (380, 380), flags=cv2.INTER_CUBIC, borderValue=255)
                    gw = w_qr if w_qr.ndim == 2 else cv2.cvtColor(w_qr, cv2.COLOR_BGR2GRAY)
                    gw_sharp = cv2.addWeighted(gw, 1.75, cv2.GaussianBlur(gw, (0, 0), 1.1), -0.75, 0)
                    _, gw_otsu = cv2.threshold(gw_sharp, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
                    gw_adapt = cv2.adaptiveThreshold(gw_sharp, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C, cv2.THRESH_BINARY, 25, 3)
                    for sub_w in (gw, gw_sharp, gw_otsu, gw_adapt):
                        zxw = _try_zxing_decode(sub_w, deep=True)
                        if zxw:
                            return zxw
                        tw, _, _ = detector.detectAndDecode(sub_w)
                        if tw and tw.strip():
                            return tw.strip()

            xs = q_pts[:, 0]
            ys = q_pts[:, 1]
            pad = max(16, int(0.20 * max(xs.max() - xs.min(), ys.max() - ys.min())))
            x0 = max(0, int(xs.min()) - pad)
            y0 = max(0, int(ys.min()) - pad)
            x1 = min(w, int(xs.max()) + pad)
            y1 = min(h, int(ys.max()) + pad)
            if x1 > x0 and y1 > y0:
                crop = cv2.resize(img[y0:y1, x0:x1], None, fx=3.0, fy=3.0, interpolation=cv2.INTER_CUBIC)
                g_crop = crop if crop.ndim == 2 else cv2.cvtColor(crop, cv2.COLOR_BGR2GRAY)
                _, otsu = cv2.threshold(g_crop, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
                blur = cv2.GaussianBlur(g_crop, (0, 0), 1.2)
                sharp = cv2.addWeighted(g_crop, 1.75, blur, -0.75, 0)
                adapt = cv2.adaptiveThreshold(sharp, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C, cv2.THRESH_BINARY, 25, 4)
                for sub in (g_crop, sharp, otsu, adapt):
                    zx2 = _try_zxing_decode(sub)
                    if zx2:
                        return zx2
                    t2, _, _ = detector.detectAndDecode(sub)
                    if t2 and t2.strip():
                        return t2.strip()
    except Exception:
        pass
    return None


def _candidate_crops(img: np.ndarray, is_warped_a4: bool = False) -> List[Tuple[str, np.ndarray]]:
    h, w = img.shape[:2]
    candidates: List[Tuple[str, np.ndarray]] = []

    if is_warped_a4 and h >= 2000 and w >= 1500:
        # Exact canonical QR corridor (162..204mm x 0..34mm in 2100x2970) plus generous TR
        qr_canon = img[0 : max(1, int(h * 0.14)), max(0, int(w * 0.72)) : w]
        if qr_canon.size > 0:
            candidates.append(("canon_qr", qr_canon))
            candidates.append(("canon_qr_2x", cv2.resize(qr_canon, None, fx=2.0, fy=2.0, interpolation=cv2.INTER_CUBIC)))

    # Generous top-right & top-mid-right ROIs cover full pages, browser modals, & cropped screenshots
    tr_wide = img[0 : max(1, int(h * 0.45)), max(0, int(w * 0.55)) : w]
    if tr_wide.size > 0:
        candidates.append(("tr_wide", tr_wide))
        candidates.append(("tr_wide_2x", cv2.resize(tr_wide, None, fx=2.0, fy=2.0, interpolation=cv2.INTER_CUBIC)))
        if max(tr_wide.shape[:2]) < 950:
            candidates.append(("tr_wide_3x", cv2.resize(tr_wide, None, fx=3.0, fy=3.0, interpolation=cv2.INTER_CUBIC)))

    # Skip redundant full/corner sweeps on horizontal cropped single-question strips
    is_short_strip = h < int(0.32 * w)
    if is_short_strip:
        return candidates

    tr_half = img[0 : max(1, int(h * 0.55)), max(0, int(w * 0.36)) : w]
    if tr_half.size > 0 and max(tr_half.shape[:2]) < 1400:
        candidates.append(("tr_half_2x", cv2.resize(tr_half, None, fx=2.0, fy=2.0, interpolation=cv2.INTER_CUBIC)))
        if max(tr_half.shape[:2]) < 900:
            candidates.append(("tr_half_3x", cv2.resize(tr_half, None, fx=3.0, fy=3.0, interpolation=cv2.INTER_CUBIC)))

    candidates.append(("full", img))
    if max(h, w) < 1500:
        candidates.append(("full_2x", cv2.resize(img, None, fx=2.0, fy=2.0, interpolation=cv2.INTER_CUBIC)))

    cw = max(1, int(w * 0.42))
    ch = max(1, int(h * 0.42))
    for label, roi in (
        ("roi_tl", img[0:ch, 0:cw]),
        ("roi_br", img[max(0, h - ch) : h, max(0, w - cw) : w]),
        ("roi_bl", img[max(0, h - ch) : h, 0:cw]),
    ):
        if roi.size > 0:
            candidates.append((f"{label}_2x", cv2.resize(roi, None, fx=2.0, fy=2.0, interpolation=cv2.INTER_CUBIC)))
    return candidates


def extract_qr_from_image(
    bgr: np.ndarray,
    warped_a4_bgr: Optional[np.ndarray] = None,
    original_bgr: Optional[np.ndarray] = None,
    deskewed_bgr: Optional[np.ndarray] = None,
) -> Dict[str, Any]:
    """
    Runs multi-engine QR detection (zxing-cpp + OpenCV QRCodeDetector + quad perspective rectification)
    across warped A4, original pixel-sharp screenshot, deskewed/restored images, and multi-scale ROIs.
    """
    detector = cv2.QRCodeDetector()
    sources: List[Tuple[str, np.ndarray]] = []
    seen_ids = set()
    for s_name, s_img in (
        ("warped_a4", warped_a4_bgr),
        ("deskewed", deskewed_bgr),
        ("work", bgr),
        ("original_raw", original_bgr),
    ):
        if s_img is None or id(s_img) in seen_ids:
            continue
        if s_name == "original_raw" and bgr is not None and s_img.shape == bgr.shape:
            # Skip duplicate raw image if identical size to work_bgr
            if np.array_equal(s_img[:16, :16], bgr[:16, :16]):
                continue
        seen_ids.add(id(s_img))
        sources.append((s_name, s_img))

    clahe = cv2.createCLAHE(clipLimit=2.2, tileGridSize=(8, 8))
    saw_undecodable_qr = False
    partial_hit: Optional[Dict[str, Any]] = None

    for src_name, src_img in sources:
        rots = (
            [("0deg", src_img), ("180deg", cv2.rotate(src_img, cv2.ROTATE_180))]
            if src_name in ("warped_a4", "original_raw", "deskewed")
            else [
                ("0deg", src_img),
                ("180deg", cv2.rotate(src_img, cv2.ROTATE_180)),
                ("90deg", cv2.rotate(src_img, cv2.ROTATE_90_CLOCKWISE)),
                ("270deg", cv2.rotate(src_img, cv2.ROTATE_90_COUNTERCLOCKWISE)),
            ]
        )
        for rot_label, rot_img in rots:
            if rot_label == "0deg":
                cand_list = _candidate_crops(rot_img, is_warped_a4=(src_name == "warped_a4"))
            else:
                h, w = rot_img.shape[:2]
                t_roi = rot_img[0 : max(1, int(h * 0.48)), max(0, int(w * 0.50)) : w]
                cand_list = [
                    ("tr_wide_2x", cv2.resize(t_roi, None, fx=2.0, fy=2.0, interpolation=cv2.INTER_CUBIC)),
                    ("full", rot_img),
                ]

            for crop_name, crop in cand_list:
                gray = cv2.cvtColor(crop, cv2.COLOR_BGR2GRAY) if crop.ndim == 3 else crop
                _, otsu = cv2.threshold(gray, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
                variants = [("gray", gray), ("otsu", otsu)]
                if rot_label == "0deg":
                    sharp = cv2.addWeighted(gray, 1.75, cv2.GaussianBlur(gray, (0, 0), 1.1), -0.75, 0)
                    enh = clahe.apply(gray)
                    adapt = cv2.adaptiveThreshold(sharp, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C, cv2.THRESH_BINARY, 31, 4)
                    variants.extend([("sharp", sharp), ("clahe", enh), ("adapt", adapt)])

                for variant_name, variant in variants:
                    raw = _try_decode_qr_single(detector, variant, try_curved=(rot_label == "0deg"))
                    if raw:
                        decoded = decode_qr_payload(raw)
                        if decoded is not None:
                            return {
                                "layer_type": "qr",
                                "status": "SUCCESS",
                                "raw_text": raw,
                                "decoded": decoded,
                                "method": f"{src_name}:{rot_label}:{crop_name}:{variant_name}",
                            }
                        saw_undecodable_qr = True
                        if partial_hit is None:
                            partial_hit = {
                                "layer_type": "qr",
                                "status": "PARTIAL",
                                "raw_text": raw,
                                "decoded": None,
                                "method": f"{src_name}:{rot_label}:{crop_name}:{variant_name}",
                                "error": "QR decoded but payload schema is invalid.",
                            }

            if rot_label == "0deg":
                try:
                    ok_box, _ = detector.detect(rot_img)
                    if ok_box:
                        saw_undecodable_qr = True
                except Exception:
                    pass

    if partial_hit is not None:
        return partial_hit

    return {
        "layer_type": "qr",
        "status": "FAILED",
        "raw_text": None,
        "decoded": None,
        "method": None,
        "error": "QR finder pattern detected but unreadable (low resolution, blur, or severe distortion)" if saw_undecodable_qr else "No QR code detected in candidate regions",
    }
