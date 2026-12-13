"""
forensics/image_watermark_extractor.py
Extracts Layer 2B (Question-Level Robust Image-Based Fingerprint, QIMG v5) from
full-page PDFs, clean screenshots, mobile-camera photographs, grayscale scans,
and cropped single-question / multi-question images.

Imports exact geometry and slot coordinates directly from `fingerprinting.image_watermark`
to guarantee 1:1 encoder-decoder coordinate compatibility.
"""

from typing import Any, Dict, List, Optional, Tuple
import cv2
import numpy as np

from fingerprinting.fingerprint_generator import compute_question_payload_hmac, get_fingerprint_hmac_secret
from fingerprinting.fingerprint_registry import DEFAULT_DB_PATH, list_active_question_fingerprints
from fingerprinting.geometric_watermark import Q_BOX_L_MM, Q_BOX_R_MM, question_uv_to_mm
from fingerprinting.image_watermark import (
    Q_IMG_BITS_PER_COPY,
    Q_IMG_PAIR_DX_MM,
    Q_IMG_PATCH_W_MM,
    Q_IMG_SLOT_OFFSETS_UV_MM,
    encode_question_image_v5_bits,
)
from .error_corrector import decode_and_correct_qimg_v5_bits_gf2
from .geometric_extractor import (
    CANON_H_PX,
    CANON_W_PX,
    _align_to_canonical_a4,
    _deskew_dark_text,
    _find_bottom_body_rows,
    _find_question_row_specs,
    _warp_from_two_fiducials,
)

# Minimum quality thresholds for blind RS(20, 12) + fallback vector correlation
QIMG_MIN_VALID_SLOTS_BLIND = 102
QIMG_MIN_VALID_SLOTS_CORR = 76
QIMG_CORR_MIN_AGREEMENT = 0.84
QIMG_CORR_MIN_MARGIN = 0.10
QIMG_CORR_MIN_TSTAT = 4.6


def _prep_qimg_buffers(
    gray: np.ndarray,
    mask: Optional[np.ndarray] = None,
) -> Dict[str, np.ndarray]:
    """Precompute blurred box-average, min-erode, and local paper-white maps in canonical 10 px/mm space."""
    g_f = gray.astype(np.float32)
    # 3x3 box average covers ~0.34x0.34 mm patch cleanly at 10 px/mm without bleeding across +/-0.28 mm pair
    blur5 = cv2.blur(g_f, (3, 3))
    # 7x7 erosion detects black ink glyphs, dots, and table borders inside a pair window
    erode7 = cv2.erode(gray, np.ones((7, 7), dtype=np.uint8))
    # Wide morphological closing estimates local paper reflectance (shadow/illumination invariant)
    paper = cv2.morphologyEx(gray, cv2.MORPH_CLOSE, np.ones((31, 31), dtype=np.uint8)).astype(np.float32)
    paper = np.maximum(paper, 75.0)
    if mask is None:
        m_u8 = np.full(gray.shape[:2], 255, dtype=np.uint8)
    else:
        m_u8 = mask
    return {
        "blur5": blur5,
        "erode7": erode7,
        "paper": paper,
        "mask": m_u8,
    }


def _sample_qimg_slots(
    buf: Dict[str, np.ndarray],
    y_anchor_mm: float,
    box_l_mm: float = Q_BOX_L_MM,
    box_r_mm: float = Q_BOX_R_MM,
    flip_vertical: bool = False,
) -> Tuple[np.ndarray, np.ndarray]:
    """
    Sample 160 differential patch scores (mean_right - mean_left) normalized by local paper brightness.
    Positive score => left patch darker => bit 1.
    Negative score => right patch darker => bit 0.
    """
    blur5 = buf["blur5"]
    erode7 = buf["erode7"]
    paper = buf["paper"]
    m_u8 = buf["mask"]
    h, w = blur5.shape[:2]

    scores = np.zeros(Q_IMG_BITS_PER_COPY, dtype=np.float32)
    valid = np.zeros(Q_IMG_BITS_PER_COPY, dtype=bool)
    sign_y = -1.0 if flip_vertical else 1.0
    dx_px = int(round(Q_IMG_PAIR_DX_MM * 10.0))

    for i, (u, dy_mm) in enumerate(Q_IMG_SLOT_OFFSETS_UV_MM):
        cx_mm, _ = question_uv_to_mm((u, 0.0), box_l_mm, box_r_mm)
        cy_mm = y_anchor_mm + sign_y * float(dy_mm)
        cx_px = int(round(cx_mm * 10.0))
        cy_px = int(round(cy_mm * 10.0))

        lx = cx_px - dx_px
        rx = cx_px + dx_px
        if not (4 <= lx and rx < w - 4 and 4 <= cy_px < h - 4):
            continue
        if m_u8[cy_px, lx] < 200 or m_u8[cy_px, rx] < 200:
            continue

        loc_min = int(erode7[cy_px, cx_px])
        loc_paper = float(paper[cy_px, cx_px])
        # Reject black ink, table borders, and Δ~41 QGEO dots while preserving Δ~16 QIMG patches
        if loc_min < (loc_paper - 32.0):
            continue

        l_val = float(blur5[cy_px, lx])
        r_val = float(blur5[cy_px, rx])
        if l_val < (loc_paper - 30.0) or r_val < (loc_paper - 30.0):
            continue

        norm_diff = float((r_val - l_val) * (255.0 / loc_paper))
        if abs(norm_diff) > 38.0 or abs(norm_diff) < 0.95:
            continue

        scores[i] = norm_diff
        valid[i] = True

    return scores, valid


def _try_decode_or_match_scores(
    scores: np.ndarray,
    valid: np.ndarray,
    candidates: Optional[List[Dict[str, Any]]] = None,
) -> Optional[Dict[str, Any]]:
    """
    Attempt blind RS(20, 12) GF(2) decoding first; if channel SNR/erasure prevents
    full blind ECC, perform strict signal-gated correlation against registered v5 bits.
    """
    strong_valid = valid & (np.abs(scores) >= 1.6)
    n_strong = int(np.sum(strong_valid))
    if n_strong >= QIMG_MIN_VALID_SLOTS_BLIND:
        dec, tel = decode_and_correct_qimg_v5_bits_gf2(scores, strong_valid)
        if dec is not None:
            return {
                "decoded": dec,
                "decode_mode": "blind_rs_gf2",
                "ecc_telemetry": tel,
                "valid_slots": n_strong,
                "raw_scores": scores.copy(),
                "raw_valid": strong_valid.copy(),
            }

    n_valid = int(np.sum(valid))
    if not candidates or n_valid < QIMG_MIN_VALID_SLOTS_CORR:
        return None

    # Ensure real differential tone energy exists (guards against blank/random/unwatermarked images)
    v_scores = scores[valid]
    abs_mean = float(np.mean(np.abs(v_scores)))
    std_s = float(np.std(v_scores)) + 1e-6
    t_stat_mag = float(abs_mean / (std_s / max(1.0, np.sqrt(float(n_valid)))))
    if abs_mean < 1.3 or t_stat_mag < 2.2:
        return None

    pred_bits = (v_scores >= 0.0).astype(np.int32)
    scored_cands: List[Tuple[float, float, float, Dict[str, Any]]] = []
    for cand in candidates:
        c_bits = cand["bits"][valid]
        agree = float(np.mean(pred_bits == c_bits))
        signed = np.where(c_bits == 1, 1.0, -1.0)
        corr_vec = v_scores * signed
        c_mean = float(np.mean(corr_vec))
        c_se = (float(np.std(corr_vec)) + 1e-6) / max(1.0, np.sqrt(float(n_valid)))
        t_val = float(c_mean / c_se)
        scored_cands.append((agree, t_val, c_mean, cand))

    scored_cands.sort(key=lambda item: (item[0], item[1]), reverse=True)
    if not scored_cands:
        return None

    best_agree, best_t, best_mean, best_cand = scored_cands[0]
    second_agree = scored_cands[1][0] if len(scored_cands) > 1 else 0.5
    margin = best_agree - second_agree

    if (
        best_agree >= QIMG_CORR_MIN_AGREEMENT
        and best_t >= QIMG_CORR_MIN_TSTAT
        and margin >= QIMG_CORR_MIN_MARGIN
    ):
        return {
            "decoded": {
                "version": 5,
                "verification_mode": "bit_correlation",
                "question_fingerprint_id_prefix": best_cand["qfp_hex"][:14],
                "question_fingerprint_id": best_cand["qfp_id"],
                "observed_bits": [bool(x) for x in (scores >= 0.0)],
                "valid_mask": [bool(x) for x in valid],
                "correlation_verified_match": True,
            },
            "decode_mode": "signal_gated_vector_correlation",
            "ecc_telemetry": {
                "method": "paired_differential_correlation",
                "agreement": round(best_agree, 4),
                "margin": round(margin, 4),
                "t_statistic": round(best_t, 2),
                "mean_signed_contrast": round(best_mean, 2),
                "valid_slots": n_valid,
            },
            "valid_slots": n_valid,
            "raw_scores": scores.copy(),
            "raw_valid": valid.copy(),
        }
    return None


def _build_qimg_candidates(
    db_path: str,
    secret: Optional[bytes] = None,
) -> List[Dict[str, Any]]:
    """Build active v5 160-bit templates for strict correlation fallback."""
    try:
        eff_secret = secret if secret is not None else get_fingerprint_hmac_secret()
    except Exception:
        return []
    recs = list_active_question_fingerprints(db_path=db_path, include_inactive=False, limit=400)
    out: List[Dict[str, Any]] = []
    for r in recs:
        try:
            canon = r.get("canonical_payload") or {}
            if not canon:
                continue
            q_hmac = str(r.get("hmac_tag") or "") or compute_question_payload_hmac(canon, secret=eff_secret)
            bits = np.array(encode_question_image_v5_bits(canon, q_hmac), dtype=np.int32)
            qfp_id = str(r.get("question_fingerprint_id") or "")
            out.append({
                "qfp_id": qfp_id,
                "qfp_hex": qfp_id.replace("-", "").lower(),
                "hmac_hex": q_hmac.lower(),
                "bits": bits,
            })
        except Exception:
            continue
    return out


def _normalize_crop_strips(gray: np.ndarray) -> List[Tuple[str, np.ndarray, float, float, float]]:
    """
    Generate canonical 10 px/mm strips for cropped question / two-question images
    without requiring outer page borders.
    Returns list of (tag, strip_gray_10pxmm, y_anchor_mm, box_l_mm, box_r_mm).
    """
    strips: List[Tuple[str, np.ndarray, float, float, float]] = []
    h, w = gray.shape[:2]
    if h < 45 or w < 220:
        return strips

    for variant_tag, g_var in (("deskew", _deskew_dark_text(gray)), ("raw", gray)):
        row_specs = _find_question_row_specs(g_var)
        # If landscape / screenshot strip already near full printable width
        for p_left, p_right, _kind in row_specs[:6]:
            span_px = float(p_right[0] - p_left[0])
            if span_px < 0.25 * w:
                continue
            # Full printable box spans ~178 mm from Q-label center to [Marks] right edge
            scale_px_per_mm = span_px / 178.0
            if not (2.0 <= scale_px_per_mm <= 35.0):
                continue
            # Warp row horizontally so left label=16.0mm (160px) and right badge=194.0mm (1940px)
            w_strip, _ = _warp_from_two_fiducials(
                g_var,
                p_left,
                p_right,
                (160.0, 600.0),
                (1940.0, 600.0),
                out_size=(2100, 1200),
            )
            strips.append((f"crop_{variant_tag}", w_strip, 60.0, Q_BOX_L_MM, Q_BOX_R_MM))
        if strips:
            break

    # Fallback uniform-width scale assumption when only 1 line or [Marks] edge missing
    if not strips and w >= 350 and h <= 2200:
        aspect = w / float(h)
        if aspect >= 1.1:
            scale = 1920.0 / float(w)
            new_h = max(80, min(1600, int(round(h * scale))))
            resized = cv2.resize(gray, (1920, new_h), interpolation=cv2.INTER_CUBIC)
            canvas = np.full((new_h + 120, 2100), 255, dtype=np.uint8)
            canvas[60 : 60 + new_h, 90:2010] = resized
            row_specs = _find_question_row_specs(canvas)
            for p_left, _, _ in row_specs[:4]:
                strips.append(("crop_width_fit", canvas, float(p_left[1]) / 10.0, Q_BOX_L_MM, Q_BOX_R_MM))

    return strips


def extract_question_image_watermarks_from_image(
    bgr: np.ndarray,
    warped_a4_bgr: Optional[np.ndarray] = None,
    flat_gray: Optional[np.ndarray] = None,
    enhanced_gray: Optional[np.ndarray] = None,
    microdot_gray: Optional[np.ndarray] = None,
    original_bgr: Optional[np.ndarray] = None,
    deskewed_bgr: Optional[np.ndarray] = None,
    db_path: str = DEFAULT_DB_PATH,
    secret: Optional[bytes] = None,
    candidates: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """
    Extract Layer 2B (QIMG v5) fingerprints from a single image / page.
    Supports full A4 pages, 900px mobile photos, screenshots, and cropped questions.
    """
    base_gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY) if bgr.ndim == 3 else bgr
    eff_cands = candidates if candidates is not None else _build_qimg_candidates(db_path=db_path, secret=secret)

    found_questions: List[Dict[str, Any]] = []
    seen_q_keys: set = set()
    best_valid = 0
    best_err: Optional[str] = None

    # 1. Try full-page / A4 canonical frames when image covers >= 50% of a page or fiducials align
    h0, w0 = base_gray.shape[:2]
    is_crop_strip = (w0 > h0 * 1.15) or (h0 < 720 and w0 >= 650)

    if not is_crop_strip:
        frames = _align_to_canonical_a4(base_gray)
        for tag_ex, bgr_ex in (("warped_a4", warped_a4_bgr), ("orig_bgr", original_bgr), ("deskewed_bgr", deskewed_bgr)):
            if bgr_ex is not None:
                g_ex = cv2.cvtColor(bgr_ex, cv2.COLOR_BGR2GRAY) if bgr_ex.ndim == 3 else bgr_ex
                for sf_lbl, sf_g, sf_m in _align_to_canonical_a4(g_ex)[:2]:
                    frames.append((f"{tag_ex}_{sf_lbl}", sf_g, sf_m))
        # Also test background-normalized / contrast-enhanced copies resized to canonical A4
        extra_grays: List[Tuple[str, np.ndarray]] = []
        if flat_gray is not None:
            extra_grays.append(("flat_a4", cv2.resize(flat_gray, (CANON_W_PX, CANON_H_PX), interpolation=cv2.INTER_CUBIC)))
        if enhanced_gray is not None:
            extra_grays.append(("enh_a4", cv2.resize(enhanced_gray, (CANON_W_PX, CANON_H_PX), interpolation=cv2.INTER_CUBIC)))

        frame_list: List[Tuple[str, np.ndarray, Optional[np.ndarray]]] = list(frames[:3])
        for eg_lbl, eg in extra_grays:
            frame_list.append((eg_lbl, eg, None))

        for f_label, canon_g, canon_m in frame_list:
            row_specs = _find_question_row_specs(canon_g)
            if not row_specs:
                continue
            buf = _prep_qimg_buffers(canon_g, canon_m)
            for p_left, p_right, _kind in row_specs:
                row_y_mm = 0.5 * (float(p_left[1]) + float(p_right[1])) / 10.0
                box_l = max(8.0, min(18.0, float(p_left[0]) / 10.0 - 1.0)) if p_left[0] > 80 else Q_BOX_L_MM
                box_r = min(202.0, max(190.0, float(p_right[0]) / 10.0 + 1.0)) if p_right[0] > 1500 else Q_BOX_R_MM

                matched_row = False
                for dy_off in (0.0, -0.4, 0.4, -0.8, 0.8):
                    scores, valid = _sample_qimg_slots(buf, row_y_mm + dy_off, box_l_mm=box_l, box_r_mm=box_r)
                    best_valid = max(best_valid, int(np.sum(valid)))
                    hit = _try_decode_or_match_scores(scores, valid, candidates=eff_cands)
                    if hit is not None:
                        q_key = (
                            hit["decoded"].get("question_fingerprint_id_prefix"),
                            round(row_y_mm / 3.0),
                        )
                        if q_key not in seen_q_keys:
                            seen_q_keys.add(q_key)
                            hit["row_y_mm"] = round(row_y_mm, 2)
                            hit["frame_source"] = f_label
                            hit["flip_vertical"] = False
                            found_questions.append(hit)
                        matched_row = True
                        break
                if matched_row and len(found_questions) >= len(row_specs):
                    break

            # Scan bottom boundaries on tall multi-line questions if primary upright missed some rows
            if len(found_questions) < max(1, len(row_specs)):
                bot_rows = _find_bottom_body_rows(canon_g)
                for p_bl, p_br in bot_rows:
                    bot_y_mm = 0.5 * (float(p_bl[1]) + float(p_br[1])) / 10.0
                    for dy_sec in (2.65, 2.15, 3.15):
                        scores, valid = _sample_qimg_slots(
                            buf,
                            bot_y_mm + dy_sec,
                            box_l_mm=Q_BOX_L_MM,
                            box_r_mm=Q_BOX_R_MM,
                            flip_vertical=True,
                        )
                        best_valid = max(best_valid, int(np.sum(valid)))
                        hit = _try_decode_or_match_scores(scores, valid, candidates=eff_cands)
                        if hit is not None:
                            q_key = (
                                hit["decoded"].get("question_fingerprint_id_prefix"),
                                "sec",
                            )
                            if q_key not in seen_q_keys:
                                seen_q_keys.add(q_key)
                                hit["row_y_mm"] = round(bot_y_mm, 2)
                                hit["frame_source"] = f"{f_label}_secondary"
                                hit["flip_vertical"] = True
                                found_questions.append(hit)
                            break

            if found_questions:
                break

    # 2. Cropped-question / borderless strip recovery (1 question, 2 questions, partial crop)
    if not found_questions:
        crop_sources: List[Tuple[str, np.ndarray]] = [("base", base_gray)]
        if flat_gray is not None:
            crop_sources.append(("flat", flat_gray))
        if enhanced_gray is not None:
            crop_sources.append(("enh", enhanced_gray))

        for src_tag, src_g in crop_sources:
            for s_lbl, strip_g, anc_mm, bl_mm, br_mm in _normalize_crop_strips(src_g):
                buf = _prep_qimg_buffers(strip_g, None)
                for dy_off in (0.0, -0.5, 0.5, -1.0, 1.0, -1.5, 1.5):
                    scores, valid = _sample_qimg_slots(buf, anc_mm + dy_off, box_l_mm=bl_mm, box_r_mm=br_mm)
                    best_valid = max(best_valid, int(np.sum(valid)))
                    hit = _try_decode_or_match_scores(scores, valid, candidates=eff_cands)
                    if hit is not None:
                        q_key = (hit["decoded"].get("question_fingerprint_id_prefix"), round(anc_mm / 3.0))
                        if q_key not in seen_q_keys:
                            seen_q_keys.add(q_key)
                            hit["row_y_mm"] = round(anc_mm, 2)
                            hit["frame_source"] = f"{src_tag}_{s_lbl}"
                            hit["flip_vertical"] = False
                            found_questions.append(hit)
                        break
            if found_questions:
                break

    if found_questions:
        return {
            "layer_type": "question_image",
            "status": "SUCCESS",
            "recovered_count": len(found_questions),
            "decoded_questions": found_questions,
            "best_valid_slots": best_valid,
            "method": found_questions[0].get("decode_mode"),
        }

    return {
        "layer_type": "question_image",
        "status": "FAILED",
        "recovered_count": 0,
        "decoded_questions": [],
        "best_valid_slots": best_valid,
        "error": best_err or (
            f"Insufficient intact Layer 2B QIMG slots/SNR ({best_valid}/160 clear slots)."
            if best_valid > 0
            else "No aligned question whitespace suitable for Layer 2B QIMG extraction."
        ),
    }


def extract_question_image_watermarks_multipage(
    page_items: List[Tuple[Any, ...]],
    db_path: str = DEFAULT_DB_PATH,
    secret: Optional[bytes] = None,
) -> Dict[str, Any]:
    """Runs Layer 2B Question-Level Robust Image Fingerprint extraction across uploaded pages."""
    eff_cands = _build_qimg_candidates(db_path=db_path, secret=secret)
    all_found: List[Dict[str, Any]] = []
    seen_prefixes: set = set()
    best_valid = 0
    last_err = ""

    for page_idx, item in enumerate(page_items):
        bgr = item[0]
        warped = item[1] if len(item) > 1 else None
        micro = item[2] if len(item) > 2 else None
        orig = item[3] if len(item) > 3 else None
        dsk = item[4] if len(item) > 4 else None
        flat = item[5] if len(item) > 5 else None
        enh = item[6] if len(item) > 6 else None

        res = extract_question_image_watermarks_from_image(
            bgr,
            warped_a4_bgr=warped,
            flat_gray=flat,
            enhanced_gray=enh,
            microdot_gray=micro,
            original_bgr=orig,
            deskewed_bgr=dsk,
            db_path=db_path,
            secret=secret,
            candidates=eff_cands,
        )
        best_valid = max(best_valid, int(res.get("best_valid_slots") or 0))
        if res.get("status") == "SUCCESS":
            for qd in res.get("decoded_questions") or []:
                pref = (qd.get("decoded") or {}).get("question_fingerprint_id_prefix")
                if pref and pref not in seen_prefixes:
                    seen_prefixes.add(pref)
                    qd["page_index"] = page_idx + 1
                    all_found.append(qd)
        elif res.get("error"):
            last_err = str(res["error"])

    if all_found:
        return {
            "layer_type": "question_image",
            "status": "SUCCESS",
            "recovered_count": len(all_found),
            "decoded_questions": all_found,
            "best_valid_slots": best_valid,
            "method": all_found[0].get("decode_mode"),
        }

    return {
        "layer_type": "question_image",
        "status": "FAILED",
        "recovered_count": 0,
        "decoded_questions": [],
        "best_valid_slots": best_valid,
        "error": last_err or "No verifiable Layer 2B QIMG pattern recovered across uploaded page(s).",
    }
