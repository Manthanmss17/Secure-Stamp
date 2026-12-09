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


def _try_zxing_decode(img: np.ndarray) -> Optional[str]:
    if zxingcpp is None:
        return None
    try:
        results = zxingcpp.read_barcodes(img)
        for res in results:
            txt = (getattr(res, "text", None) or "").strip()
            if txt:
                return txt
    except Exception:
        pass
    return None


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
            xs = pts.reshape(-1, 2)[:, 0]
            ys = pts.reshape(-1, 2)[:, 1]
            h, w = img.shape[:2]
            pad = max(16, int(0.20 * max(xs.max() - xs.min(), ys.max() - ys.min())))
            x0 = max(0, int(xs.min()) - pad)
            y0 = max(0, int(ys.min()) - pad)
            x1 = min(w, int(xs.max()) + pad)
            y1 = min(h, int(ys.max()) + pad)
            if x1 > x0 and y1 > y0:
                crop = cv2.resize(img[y0:y1, x0:x1], None, fx=3.0, fy=3.0, interpolation=cv2.INTER_LINEAR)
                g_crop = crop if crop.ndim == 2 else cv2.cvtColor(crop, cv2.COLOR_BGR2GRAY)
                _, otsu = cv2.threshold(g_crop, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
                blur = cv2.GaussianBlur(g_crop, (0, 0), 1.4)
                sharp = cv2.addWeighted(g_crop, 1.7, blur, -0.7, 0)
                for sub in (g_crop, otsu, sharp):
                    zx2 = _try_zxing_decode(sub)
                    if zx2:
                        return zx2
                    t2, _, _ = detector.detectAndDecode(sub)
                    if t2 and t2.strip():
                        return t2.strip()
    except Exception:
        pass
    return None


def _candidate_crops(img: np.ndarray) -> List[Tuple[str, np.ndarray]]:
    h, w = img.shape[:2]
    candidates: List[Tuple[str, np.ndarray]] = []

    # Generous top-right ROI (0..45% height, 55%..100% width) covers full pages & cropped top-half screenshots
    tr_wide = img[0 : max(1, int(h * 0.45)), max(0, int(w * 0.55)) : w]
    if tr_wide.size > 0:
        candidates.append(("tr_wide", tr_wide))
        candidates.append(("tr_wide_2x", cv2.resize(tr_wide, None, fx=2.0, fy=2.0, interpolation=cv2.INTER_LINEAR)))
        if max(tr_wide.shape[:2]) < 900:
            candidates.append(("tr_wide_3x", cv2.resize(tr_wide, None, fx=3.0, fy=3.0, interpolation=cv2.INTER_LINEAR)))

    candidates.append(("full", img))
    if max(h, w) < 1300:
        candidates.append(("full_2x", cv2.resize(img, None, fx=2.0, fy=2.0, interpolation=cv2.INTER_LINEAR)))

    cw = max(1, int(w * 0.42))
    ch = max(1, int(h * 0.42))
    for label, roi in (
        ("roi_tl", img[0:ch, 0:cw]),
        ("roi_br", img[max(0, h - ch) : h, max(0, w - cw) : w]),
        ("roi_bl", img[max(0, h - ch) : h, 0:cw]),
    ):
        if roi.size > 0:
            candidates.append((f"{label}_2x", cv2.resize(roi, None, fx=2.0, fy=2.0, interpolation=cv2.INTER_LINEAR)))
    return candidates


def extract_qr_from_image(
    bgr: np.ndarray,
    warped_a4_bgr: Optional[np.ndarray] = None,
) -> Dict[str, Any]:
    """
    Runs multi-pass QR detection (zxing-cpp + OpenCV QRCodeDetector) across
    warped A4 & original images, wide top-right ROIs, and rotations.
    """
    detector = cv2.QRCodeDetector()
    sources: List[Tuple[str, np.ndarray]] = []
    if warped_a4_bgr is not None:
        sources.append(("warped_a4", warped_a4_bgr))
    sources.append(("original", bgr))

    clahe = cv2.createCLAHE(clipLimit=2.0, tileGridSize=(8, 8))
    saw_undecodable_qr = False

    for src_name, src_img in sources:
        rots = (
            [("0deg", src_img), ("180deg", cv2.rotate(src_img, cv2.ROTATE_180))]
            if src_name == "warped_a4"
            else [
                ("0deg", src_img),
                ("180deg", cv2.rotate(src_img, cv2.ROTATE_180)),
                ("90deg", cv2.rotate(src_img, cv2.ROTATE_90_CLOCKWISE)),
                ("270deg", cv2.rotate(src_img, cv2.ROTATE_90_COUNTERCLOCKWISE)),
            ]
        )
        for rot_label, rot_img in rots:
            if rot_label == "0deg":
                cand_list = _candidate_crops(rot_img)
            else:
                h, w = rot_img.shape[:2]
                t_roi = rot_img[0 : max(1, int(h * 0.45)), max(0, int(w * 0.55)) : w]
                cand_list = [
                    ("tr_wide_2x", cv2.resize(t_roi, None, fx=2.0, fy=2.0, interpolation=cv2.INTER_LINEAR)),
                    ("full", rot_img),
                ]

            for crop_name, crop in cand_list:
                gray = cv2.cvtColor(crop, cv2.COLOR_BGR2GRAY) if crop.ndim == 3 else crop
                _, otsu = cv2.threshold(gray, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
                variants = [("gray", gray), ("otsu", otsu)]
                if rot_label == "0deg":
                    enh = clahe.apply(gray)
                    variants.append(("clahe", enh))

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
                        return {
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

    return {
        "layer_type": "qr",
        "status": "FAILED",
        "raw_text": None,
        "decoded": None,
        "method": None,
        "error": "QR region detected but unreadable" if saw_undecodable_qr else "No QR code decoded",
    }
