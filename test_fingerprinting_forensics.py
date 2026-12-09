"""
test_fingerprinting_forensics.py
Automated verification suite for SecureStamp Digital Document Fingerprinting
and Forensic Backtracking Engine.
Tests genuine generated PDFs, scans, camera perspectives, rotations, grayscale,
noise, B&W photocopies, partial damage, ECC, HMAC, batch reuse, and attribution.
"""

import os
import sys
import io
import json
import uuid
import shutil
import hashlib
import tempfile
import sqlite3
import datetime

import cv2
import fitz
import numpy as np

# Disable Supabase network calls during isolated offline test suite
os.environ["SUPABASE_URL"] = ""
os.environ["SUPABASE_SERVICE_KEY"] = ""
os.environ["SUPABASE_ANON_KEY"] = ""
os.environ["SUPABASE_KEY"] = ""
os.environ.setdefault("JOB_SIGNING_KEY", "test-signing-key-0123456789abcdef0123456789abcdef")

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fingerprinting import (
    compute_payload_hmac,
    create_canonical_payload,
    decode_qr_payload,
    encode_binary_packet,
    encode_qr_payload,
    verify_payload_hmac,
)
from fingerprinting.error_correction import rs_decode, rs_encode
from fingerprinting.fingerprint_registry import (
    ensure_fingerprint_sqlite_tables,
    get_or_create_batch_for_print,
    mark_batch_attempt_result,
    set_fingerprint_status,
    update_fingerprint_pdf_hash,
)
from fingerprinting.geometric_watermark import (
    CANON_H_PX,
    CANON_W_PX,
    QR_SIZE_MM,
    QR_X_MM,
    QR_Y_MM,
    SAFE_CELL_GRID_MM,
)
from fingerprinting.pdf_embedder import build_and_embed_exam_pdf_in_memory, embed_fingerprint_into_pdf_bytes
from forensics.attribution_engine import run_forensic_trace
from forensics.geometric_extractor import extract_geometric_from_image
from forensics.qr_extractor import extract_qr_from_image
from edge_node import paper_builder


def _render_pdf_page_bgr(pdf_bytes: bytes, page_idx: int = 0, dpi: int = 200) -> np.ndarray:
    doc = fitz.open(stream=pdf_bytes, filetype="pdf")
    try:
        pix = doc[page_idx].get_pixmap(dpi=dpi, colorspace=fitz.csRGB, alpha=False)
        rgb = np.frombuffer(pix.samples, dtype=np.uint8).reshape(pix.height, pix.width, 3)
        return cv2.cvtColor(rgb, cv2.COLOR_RGB2BGR)
    finally:
        doc.close()


def _bgr_to_png_bytes(bgr: np.ndarray) -> bytes:
    ok, buf = cv2.imencode(".png", bgr)
    assert ok
    return bytes(buf)


def _bgr_to_jpg_bytes(bgr: np.ndarray, quality: int = 80) -> bytes:
    ok, buf = cv2.imencode(".jpg", bgr, [int(cv2.IMWRITE_JPEG_QUALITY), quality])
    assert ok
    return bytes(buf)


def _seed_print_job(db_path: str, job_id: str, exam_title: str, topics: list, copies: int = 5) -> None:
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS print_jobs (
                job_id TEXT PRIMARY KEY,
                exam_title TEXT NOT NULL,
                topics TEXT NOT NULL,
                total_questions INTEGER NOT NULL,
                difficulty_quota TEXT NOT NULL,
                copies INTEGER NOT NULL DEFAULT 1,
                operator_note TEXT NOT NULL DEFAULT '',
                assigned_operator TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                signature TEXT NOT NULL,
                created_at TEXT NOT NULL,
                completed_at TEXT
            )
            """
        )
        conn.execute(
            """
            INSERT OR REPLACE INTO print_jobs (
                job_id, exam_title, topics, total_questions, difficulty_quota,
                copies, operator_note, assigned_operator, status, signature, created_at, completed_at
            ) VALUES (?, ?, ?, ?, ?, ?, '', 'op_station_1', 'completed', 'sig', ?, ?)
            """,
            (
                job_id,
                exam_title,
                json.dumps(topics),
                8,
                json.dumps({"easy": 3, "medium": 3, "hard": 2}),
                copies,
                datetime.datetime.now(datetime.timezone.utc).isoformat(),
                datetime.datetime.now(datetime.timezone.utc).isoformat(),
            ),
        )
        conn.commit()
    finally:
        conn.close()


def _simulate_camera_photo(bgr: np.ndarray) -> np.ndarray:
    """Places A4 sheet on a dark desk background and applies perspective warp + mild blur."""
    h, w = bgr.shape[:2]
    pad = 180
    canvas = np.full((h + 2 * pad, w + 2 * pad, 3), (38, 42, 48), dtype=np.uint8)
    canvas[pad : pad + h, pad : pad + w] = bgr

    src = np.array([[pad, pad], [pad + w, pad], [pad + w, pad + h], [pad, pad + h]], dtype=np.float32)
    dst = np.array(
        [
            [pad + 35, pad + 20],
            [pad + w - 25, pad + 55],
            [pad + w - 45, pad + h - 15],
            [pad + 15, pad + h - 45],
        ],
        dtype=np.float32,
    )
    mat = cv2.getPerspectiveTransform(src, dst)
    warped = cv2.warpPerspective(canvas, mat, (w + 2 * pad, h + 2 * pad), borderValue=(38, 42, 48))
    return cv2.GaussianBlur(warped, (3, 3), 0)


def _rotate_bound(bgr: np.ndarray, angle_deg: float) -> np.ndarray:
    h, w = bgr.shape[:2]
    center = (w / 2.0, h / 2.0)
    m = cv2.getRotationMatrix2D(center, angle_deg, 1.0)
    cos = abs(m[0, 0])
    sin = abs(m[0, 1])
    nw = int((h * sin) + (w * cos))
    nh = int((h * cos) + (w * sin))
    m[0, 2] += (nw / 2.0) - center[0]
    m[1, 2] += (nh / 2.0) - center[1]
    return cv2.warpAffine(bgr, m, (nw, nh), borderValue=(255, 255, 255))


def main() -> int:
    tmp_dir = tempfile.mkdtemp(prefix="securestamp_fp_test_")
    db_path = os.path.join(tmp_dir, "test_vault.db")
    old_storage_dir = None

    import forensics.upload_handler as uh
    old_storage_dir = uh.LOCAL_FORENSIC_STORAGE_DIR
    uh.LOCAL_FORENSIC_STORAGE_DIR = os.path.join(tmp_dir, "forensic_storage")

    try:
        ensure_fingerprint_sqlite_tables(db_path)

        # ── 1. FINGERPRINT GENERATION & RETRY TESTS ──
        print("\n[1] Fingerprint Generation, Batch Uniqueness & Retry Reuse...")
        p1 = create_canonical_payload("JOB-FP-001")
        p2 = create_canonical_payload("JOB-FP-001")
        assert p1["batch_id"] != p2["batch_id"]
        assert p1["fingerprint_id"] != p2["fingerprint_id"]

        tag1 = compute_payload_hmac(p1)
        assert verify_payload_hmac(p1, tag1) is True
        tampered = dict(p1)
        tampered["job_id"] = "JOB-TAMPERED"
        assert verify_payload_hmac(tampered, tag1) is False

        _seed_print_job(db_path, "JOB-FP-001", "DATA MINING END-SEM 2026", ["Data Mining"], copies=10)
        b_first = get_or_create_batch_for_print("JOB-FP-001", copies_requested=10, printer_id="HP-Laser-1", operator_id="op_station_1", db_path=db_path)
        assert b_first["is_retry"] is False
        assert b_first["attempt"]["attempt_number"] == 1
        mark_batch_attempt_result(b_first["batch"]["batch_id"], b_first["attempt"]["attempt_id"], success=False, error_detail="Paper jam", db_path=db_path)

        b_retry = get_or_create_batch_for_print("JOB-FP-001", copies_requested=10, printer_id="HP-Laser-1", operator_id="op_station_1", db_path=db_path)
        assert b_retry["is_retry"] is True
        assert b_retry["batch"]["batch_id"] == b_first["batch"]["batch_id"]
        assert b_retry["fingerprint"]["fingerprint_id"] == b_first["fingerprint"]["fingerprint_id"]
        assert b_retry["attempt"]["attempt_number"] == 2

        b_new = get_or_create_batch_for_print("JOB-FP-001", copies_requested=10, printer_id="HP-Laser-1", operator_id="op_station_1", force_new_batch=True, db_path=db_path)
        assert b_new["is_retry"] is False
        assert b_new["batch"]["batch_id"] != b_first["batch"]["batch_id"]
        assert b_new["fingerprint"]["fingerprint_id"] != b_first["fingerprint"]["fingerprint_id"]
        print("  [PASS] Unique batch generation, HMAC auth/rejection, and retry reuse verified.")

        # ── 2. PDF GENERATION, EMBEDDING, PLACEMENT & SHA-256 TESTS ──
        print("\n[2] PDF Layout, Safe Placement, Content Integrity & Post-Embed SHA-256...")
        questions = [
            {
                "qid": f"Q-{i+1}",
                "text": f"Question #{i+1}: Explain the cryptographic and architectural properties of SecureStamp layer {i+1} with examples.",
                "difficulty": "Medium",
                "marks": 5,
            }
            for i in range(12)
        ]
        job_spec = {
            "job_id": "JOB-FP-001",
            "institute": "VASANTDADA PATIL PRATISHTHAN'S COLLEGE OF ENGINEERING AND VISUAL ARTS",
            "exam_title": "DATA MINING END-SEM 2026",
            "duration": "2 Hours",
            "copies": 5,
            "sections": [{"topic": "Data Mining", "easy": 4, "medium": 5, "hard": 3}],
        }

        unmarked_buf = paper_builder.build_exam_pdf_in_memory(job_spec, questions, reserve_fingerprint_zones=True)
        fp_rec = b_retry["fingerprint"]
        pdf_buf, pdf_sha256, val_rep = build_and_embed_exam_pdf_in_memory(
            job_spec,
            questions,
            canonical_payload=fp_rec["canonical_payload"],
            hmac_hex=b_retry["hmac"],
            validate_extraction=True,
        )
        assert val_rep["valid"] is True and val_rep["qr_verified"] and val_rep["geometric_verified"]
        assert hashlib.sha256(bytes(unmarked_buf)).hexdigest() != pdf_sha256
        update_fingerprint_pdf_hash(fp_rec["fingerprint_id"], pdf_sha256, db_path=db_path)
        mark_batch_attempt_result(b_retry["batch"]["batch_id"], b_retry["attempt"]["attempt_id"], success=True, copies_confirmed=10, db_path=db_path)

        # Verify all geometric cells sit strictly outside content region (15..195mm x 25..276mm) and QR zone
        for cx, cy in SAFE_CELL_GRID_MM:
            in_content = (14.5 <= cx <= 195.5) and (24.5 <= cy <= 276.5)
            in_qr = (QR_X_MM - 1.0 <= cx <= QR_X_MM + QR_SIZE_MM + 1.0) and (QR_Y_MM - 1.0 <= cy <= QR_Y_MM + QR_SIZE_MM + 1.0)
            assert not in_content, f"Geometric cell ({cx}, {cy}) overlaps content area!"
            assert not in_qr, f"Geometric cell ({cx}, {cy}) overlaps QR zone!"

        # Verify text extraction still finds every question untouched
        doc = fitz.open(stream=bytes(pdf_buf), filetype="pdf")
        full_text = "\n".join(page.get_text() for page in doc)
        page_count = len(doc)
        doc.close()
        assert page_count >= 2
        for i in range(12):
            assert f"Q{i+1}." in full_text
            assert f"Question #{i+1}:" in full_text
        print(f"  [PASS] {page_count}-page PDF embedded, safe zones verified, all 12 questions intact, SHA-256={pdf_sha256[:16]}...")

        # ── 3. QR & GEOMETRIC ROBUSTNESS BENCHMARK ON ACTUAL GENERATED PDF ──
        print("\n[3] Running QR & Geometric Extraction Matrix on Real Distortions...")
        base_200 = _render_pdf_page_bgr(bytes(pdf_buf), 0, dpi=200)
        low_110 = _render_pdf_page_bgr(bytes(pdf_buf), 0, dpi=110)

        rng = np.random.default_rng(42)
        noisy = np.clip(base_200.astype(np.int16) + rng.normal(0, 12, base_200.shape), 0, 255).astype(np.uint8)
        gray_3ch = cv2.cvtColor(cv2.cvtColor(base_200, cv2.COLOR_BGR2GRAY), cv2.COLOR_GRAY2BGR)
        _, bw_thresh = cv2.threshold(cv2.cvtColor(base_200, cv2.COLOR_BGR2GRAY), 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
        bw_photocopy = cv2.cvtColor(bw_thresh, cv2.COLOR_GRAY2BGR)
        resized_75 = cv2.resize(base_200, None, fx=0.75, fy=0.75, interpolation=cv2.INTER_AREA)
        rot_180 = cv2.rotate(base_200, cv2.ROTATE_180)
        rot_90 = cv2.rotate(base_200, cv2.ROTATE_90_CLOCKWISE)
        tilted_7 = _rotate_bound(base_200, 7.0)
        cam_photo = _simulate_camera_photo(base_200)
        scan_jpg = cv2.imdecode(np.frombuffer(_bgr_to_jpg_bytes(_render_pdf_page_bgr(bytes(pdf_buf), 0, dpi=150), quality=60), np.uint8), cv2.IMREAD_COLOR)

        # Partial QR damage (mask ~15% of QR interior data modules, preserving 3 corner finder patterns)
        partial_qr = base_200.copy()
        h0, w0 = partial_qr.shape[:2]
        qx0 = int((QR_X_MM / 210.0) * w0)
        qy0 = int((QR_Y_MM / 297.0) * h0)
        qsz = int((QR_SIZE_MM / 210.0) * w0)
        partial_qr[qy0 + int(0.55 * qsz) : qy0 + int(0.82 * qsz), qx0 + int(0.55 * qsz) : qx0 + int(0.82 * qsz)] = 255

        # Partial margin crop/occlusion (wipe bottom safe strip & top-half left margin)
        partial_wm = base_200.copy()
        partial_wm[int(0.92 * h0) : int(0.95 * h0), :] = 255
        partial_wm[int(0.15 * h0) : int(0.45 * h0), 0 : int(0.06 * w0)] = 255

        # Cropped top-half screenshot (similar to a WhatsApp screenshot crop)
        top_half_crop = cv2.resize(base_200[0 : int(0.42 * h0), :], (1000, int(1000 * (0.42 * h0) / w0)), interpolation=cv2.INTER_AREA)

        test_cases = [
            ("original_200dpi", base_200),
            ("low_res_110dpi", low_110),
            ("scan_150dpi_jpg60", scan_jpg),
            ("grayscale", gray_3ch),
            ("gaussian_noise_sigma12", noisy),
            ("bw_photocopy_otsu", bw_photocopy),
            ("resized_0.75x", resized_75),
            ("rotated_90deg", rot_90),
            ("rotated_180deg", rot_180),
            ("tilted_7deg", tilted_7),
            ("camera_perspective", cam_photo),
            ("partial_qr_damage", partial_qr),
            ("partial_wm_occlusion", partial_wm),
            ("top_half_crop", top_half_crop),
        ]

        qr_pass = 0
        geo_pass = 0
        for name, img in test_cases:
            from forensics.image_preprocessor import preprocess_page
            pp = preprocess_page(img)
            qr_r = extract_qr_from_image(pp["work_bgr"], warped_a4_bgr=pp["warped_a4_bgr"])
            geo_r = extract_geometric_from_image(pp["work_bgr"], warped_a4_bgr=pp["warped_a4_bgr"])
            q_ok = qr_r.get("status") == "SUCCESS" and qr_r["decoded"]["payload"]["fingerprint_id"] == fp_rec["fingerprint_id"]
            g_ok = geo_r.get("status") == "SUCCESS" and geo_r["decoded"]["fingerprint_id"] == fp_rec["fingerprint_id"]
            qr_pass += int(q_ok)
            geo_pass += int(g_ok)
            print(f"    {name:24s} | QR: {'PASS' if q_ok else 'FAIL':4s} | GEO: {'PASS' if g_ok else 'FAIL':4s}")

        print(f"  Measured Rates -> QR: {qr_pass}/{len(test_cases)}, Geometric: {geo_pass}/{len(test_cases)}")
        assert qr_pass >= 10, f"QR pass rate unexpectedly low: {qr_pass}/{len(test_cases)}"
        assert geo_pass >= 10, f"Geometric pass rate unexpectedly low: {geo_pass}/{len(test_cases)}"

        # ── 4. FORENSIC ATTRIBUTION ENGINE SCENARIO TESTS ──
        print("\n[4] Forensic Backtracking Scenarios (VERIFIED, PROBABLE_MATCH, INVALID, CONFLICT, UNIDENTIFIED, MULTIPAGE)...")

        # 4a. Original PDF -> VERIFIED + exact pdf_hash_comparison
        rep_pdf = run_forensic_trace("leaked_orig.pdf", bytes(pdf_buf), db_path=db_path, persist=True)
        assert rep_pdf["verification_status"] == "VERIFIED", rep_pdf
        assert rep_pdf["fingerprint_extraction"]["pdf_hash_comparison"] is True
        assert rep_pdf["original_batch"]["batch_id"] == b_retry["batch"]["batch_id"]

        # 4b. Destroy QR completely -> PROBABLE_MATCH via Geometric Watermark
        no_qr_img = base_200.copy()
        no_qr_img[max(0, qy0 - 15) : qy0 + qsz + 15, max(0, qx0 - 15) : qx0 + qsz + 15] = 255
        rep_prob = run_forensic_trace("qr_cropped_scan.jpg", _bgr_to_jpg_bytes(no_qr_img, 85), db_path=db_path, persist=True)
        assert rep_prob["verification_status"] == "PROBABLE_MATCH", rep_prob
        assert rep_prob["original_batch"]["batch_id"] == b_retry["batch"]["batch_id"]

        # 4c. Unknown / un-fingerprinted document -> UNIDENTIFIED
        blank_doc = np.full((1400, 1000, 3), 255, dtype=np.uint8)
        cv2.putText(blank_doc, "UNRELATED DOCUMENT", (120, 400), cv2.FONT_HERSHEY_SIMPLEX, 1.5, (0, 0, 0), 3)
        rep_unk = run_forensic_trace("unknown.png", _bgr_to_png_bytes(blank_doc), db_path=db_path, persist=True)
        assert rep_unk["verification_status"] == "UNIDENTIFIED", rep_unk

        # 4d. Conflicting QR (Batch A) vs Geometric (Batch B) -> MULTIPLE_CANDIDATES
        fp_b = b_new["fingerprint"]
        pdf_b, _, _ = build_and_embed_exam_pdf_in_memory(job_spec, questions, canonical_payload=fp_b["canonical_payload"], hmac_hex=b_new["hmac"], validate_extraction=True)
        img_b = _render_pdf_page_bgr(bytes(pdf_b), 0, dpi=200)
        conflict_img = base_200.copy()
        conflict_img[max(0, qy0 - 10) : qy0 + qsz + 10, max(0, qx0 - 10) : qx0 + qsz + 10] = img_b[max(0, qy0 - 10) : qy0 + qsz + 10, max(0, qx0 - 10) : qx0 + qsz + 10]
        rep_conf = run_forensic_trace("spliced_conflict.png", _bgr_to_png_bytes(conflict_img), db_path=db_path, persist=True)
        assert rep_conf["verification_status"] == "MULTIPLE_CANDIDATES", rep_conf
        assert len(rep_conf["candidate_matches"]) == 2

        # 4e. Multipage PDF where Page 1 is blank and Page 2 carries Batch A -> VERIFIED
        mp_doc = fitz.open()
        mp_doc.new_page(width=595, height=842)  # blank page 1
        src_doc = fitz.open(stream=bytes(pdf_buf), filetype="pdf")
        mp_doc.insert_pdf(src_doc, from_page=0, to_page=0)
        mp_bytes = mp_doc.tobytes()
        mp_doc.close()
        src_doc.close()
        rep_mp = run_forensic_trace("multipage_leak.pdf", mp_bytes, db_path=db_path, persist=True)
        assert rep_mp["verification_status"] == "VERIFIED", rep_mp
        assert rep_mp["uploaded_document"]["page_count"] == 2

        # 4f. Revoked fingerprint + tampered HMAC -> INVALID_OR_TAMPERED
        set_fingerprint_status(fp_rec["fingerprint_id"], "revoked", db_path=db_path)
        rep_rev = run_forensic_trace("revoked_doc.png", _bgr_to_png_bytes(base_200), db_path=db_path, persist=True)
        assert rep_rev["verification_status"] == "INVALID_OR_TAMPERED", rep_rev

        # 4g. Simulated WhatsApp 1003x585 screenshot (JPEG q=65) of newly generated PDF -> VERIFIED via QR + Geometric; also check explicit disable flag returns SKIPPED
        set_fingerprint_status(fp_rec["fingerprint_id"], "active", db_path=db_path)
        wa_crop = base_200[0 : int(0.45 * h0), :]
        wa_scaled = cv2.resize(wa_crop, (1003, int(1003 * wa_crop.shape[0] / w0)), interpolation=cv2.INTER_AREA)
        rep_wa = run_forensic_trace("whatsapp_screenshot.jpg", _bgr_to_jpg_bytes(wa_scaled, 65), enable_experimental_text=False, db_path=db_path, persist=True)
        assert rep_wa["verification_status"] == "VERIFIED", rep_wa
        assert rep_wa["fingerprint_extraction"]["qr_status"] == "SUCCESS", rep_wa
        assert rep_wa["fingerprint_extraction"]["geometric_status"] == "SUCCESS", rep_wa
        assert rep_wa["fingerprint_extraction"]["text_status"] == "SKIPPED", rep_wa

        # 4h. Layer 3 Text Watermark (enabled automatically by default): PDF + Raster scan + explicit-off negative check
        pdf_l3, sha_l3, _ = build_and_embed_exam_pdf_in_memory(
            job_spec,
            questions,
            canonical_payload=fp_rec["canonical_payload"],
            hmac_hex=b_retry["hmac"],
            validate_extraction=True,
        )
        update_fingerprint_pdf_hash(fp_rec["fingerprint_id"], sha_l3, db_path=db_path)
        rep_l3_pdf = run_forensic_trace("text_wm_enabled.pdf", bytes(pdf_l3), db_path=db_path, persist=True)
        assert rep_l3_pdf["verification_status"] == "VERIFIED", rep_l3_pdf
        assert rep_l3_pdf["fingerprint_extraction"]["text_status"] == "SUCCESS", rep_l3_pdf

        l3_scan = _render_pdf_page_bgr(bytes(pdf_l3), 0, dpi=150)
        rep_l3_img = run_forensic_trace("text_wm_scan.jpg", _bgr_to_jpg_bytes(l3_scan, 75), db_path=db_path, persist=True)
        assert rep_l3_img["verification_status"] == "VERIFIED", rep_l3_img
        assert rep_l3_img["fingerprint_extraction"]["text_status"] == "SUCCESS", rep_l3_img

        # Negative check: paper explicitly printed WITHOUT Layer 3 must NOT falsely match Layer 3
        pdf_no_l3, _, _ = build_and_embed_exam_pdf_in_memory(
            job_spec,
            questions,
            canonical_payload=fp_rec["canonical_payload"],
            hmac_hex=b_retry["hmac"],
            enable_text_watermark=False,
            validate_extraction=True,
        )
        rep_l3_neg = run_forensic_trace("no_text_wm.pdf", bytes(pdf_no_l3), db_path=db_path, persist=True)
        assert rep_l3_neg["fingerprint_extraction"]["text_status"] == "FAILED", rep_l3_neg

        # 4i. Tight question-only crop (all 4 outer borders, QR, header, and corner fiducials stripped) -> PROBABLE_MATCH via interior question cells
        crop_q_only = base_200[int(0.45 * h0) : int(0.84 * h0), int(0.07 * w0) : int(0.93 * w0)]
        crop_q_only = cv2.resize(crop_q_only, (1000, int(1000 * crop_q_only.shape[0] / crop_q_only.shape[1])), interpolation=cv2.INTER_AREA)
        rep_qcrop = run_forensic_trace("questions_only_no_borders.jpg", _bgr_to_jpg_bytes(crop_q_only, 75), db_path=db_path, persist=True)
        assert rep_qcrop["verification_status"] == "PROBABLE_MATCH", rep_qcrop
        assert rep_qcrop["fingerprint_extraction"]["geometric_status"] == "SUCCESS", rep_qcrop
        assert rep_qcrop["original_batch"]["batch_id"] == b_retry["batch"]["batch_id"]

        # 4j. Single-question tight WhatsApp crop (685x97 JPEG-75 containing only Q2.) -> PROBABLE_MATCH via compact 232-bit RS(29,21)
        doc_q1 = fitz.open(stream=bytes(pdf_buf), filetype="pdf")
        from fingerprinting.geometric_watermark import find_question_anchors_on_page
        q2_ymm = find_question_anchors_on_page(doc_q1[0])[1][1]
        doc_q1.close()
        y1_px = max(0, int(((q2_ymm - 8.0) / 297.0) * h0))
        y2_px = min(h0, int(((q2_ymm + 17.0) / 297.0) * h0))
        crop_1q = cv2.resize(base_200[y1_px:y2_px, int(0.055 * w0) : int(0.945 * w0)], (685, 97), interpolation=cv2.INTER_AREA)
        rep_1q = run_forensic_trace("single_question_685x97.jpg", _bgr_to_jpg_bytes(crop_1q, 75), db_path=db_path, persist=True)
        assert rep_1q["verification_status"] == "PROBABLE_MATCH", rep_1q
        assert rep_1q["fingerprint_extraction"]["geometric_status"] == "SUCCESS", rep_1q
        assert rep_1q["original_batch"]["batch_id"] == b_retry["batch"]["batch_id"]

        # 4k. Low-light + warm bulb cast + focus blur full-page recovery -> VERIFIED via automatic restoration
        dim_blur = cv2.GaussianBlur(
            np.clip(base_200.astype(np.float32) * np.array([0.28, 0.34, 0.38]), 0, 255).astype(np.uint8),
            (5, 5),
            1.2,
        )
        rep_dim = run_forensic_trace("lowlight_blur.jpg", _bgr_to_jpg_bytes(dim_blur, 75), db_path=db_path, persist=True)
        assert rep_dim["verification_status"] == "VERIFIED", rep_dim
        assert rep_dim["original_batch"]["batch_id"] == b_retry["batch"]["batch_id"]
        assert "low_light_brighten" in rep_dim["uploaded_document"]["image_quality"][0]["steps"]

        print("  [PASS] All 11 forensic attribution scenarios (VERIFIED, PROBABLE_MATCH, UNIDENTIFIED, MULTIPLE_CANDIDATES, MULTIPAGE, INVALID_OR_TAMPERED, WHATSAPP_CROP, LAYER3_PDF_AND_RASTER, QUESTIONS_ONLY_NO_BORDERS, SINGLE_QUESTION_685X97, LOWLIGHT_BLUR) passed!")

        # ── 5. EXISTING PAPER_BUILDER LAYOUT TEST SUITE ──
        print("\n[5] Running Existing paper_builder.py Mandatory Layout Tests...")
        assert paper_builder.run_paper_builder_tests() is True
        return 0
    finally:
        uh.LOCAL_FORENSIC_STORAGE_DIR = old_storage_dir
        shutil.rmtree(tmp_dir, ignore_errors=True)
        if os.path.isdir("./out"):
            for fn in ("TEST-ORPHAN-15Q.pdf", "TEST-STRESS-25Q.pdf"):
                p = os.path.join("./out", fn)
                if os.path.exists(p):
                    os.remove(p)
            if not os.listdir("./out"):
                os.rmdir("./out")


if __name__ == "__main__":
    sys.exit(main())
