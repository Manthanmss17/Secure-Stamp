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
import time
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
from tests.offline_guard import enforce_offline_env
enforce_offline_env()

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


def _seed_print_job(db_path: str, job_id: str, exam_title: str, topics: list = None, copies: int = 5) -> None:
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
                json.dumps(topics if topics is not None else ["Security", "Forensics"]),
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

        unmarked_t0 = time.perf_counter()
        unmarked_buf = paper_builder.build_exam_pdf_in_memory(job_spec, questions, reserve_fingerprint_zones=True)
        unmarked_ms = (time.perf_counter() - unmarked_t0) * 1000.0
        fp_rec = b_retry["fingerprint"]
        embed_t0 = time.perf_counter()
        pdf_buf, pdf_sha256, val_rep = build_and_embed_exam_pdf_in_memory(
            job_spec,
            questions,
            canonical_payload=fp_rec["canonical_payload"],
            hmac_hex=b_retry["hmac"],
            printer_id="HP-Laser-1",
            exam_id="DATA MINING END-SEM 2026",
            db_path=db_path,
            validate_extraction=True,
        )
        embed_ms = (time.perf_counter() - embed_t0) * 1000.0
        assert val_rep["valid"] is True and val_rep["qr_verified"] and val_rep["geometric_verified"]
        assert val_rep.get("question_geometric_verified") is True
        assert val_rep.get("question_fingerprints_count") == 12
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

        from fingerprinting.fingerprint_registry import list_question_fingerprints_for_batch
        qfps_batch_a = list_question_fingerprints_for_batch(b_retry["batch"]["batch_id"], db_path=db_path)
        assert len(qfps_batch_a) == 12
        qfp_prefix_set_a = {q["question_fingerprint_id"].replace("-", "").lower()[:22] for q in qfps_batch_a}

        qr_pass = 0
        geo_pass = 0
        for name, img in test_cases:
            from forensics.image_preprocessor import preprocess_page
            pp = preprocess_page(img)
            qr_r = extract_qr_from_image(pp["work_bgr"], warped_a4_bgr=pp["warped_a4_bgr"])
            geo_r = extract_geometric_from_image(pp["work_bgr"], warped_a4_bgr=pp["warped_a4_bgr"], db_path=db_path)
            q_ok = qr_r.get("status") == "SUCCESS" and qr_r["decoded"]["payload"]["fingerprint_id"] == fp_rec["fingerprint_id"]
            g_dec = geo_r.get("decoded") or {}
            g_ok = geo_r.get("status") == "SUCCESS" and (
                g_dec.get("fingerprint_id") == fp_rec["fingerprint_id"]
                or str(g_dec.get("question_fingerprint_id_prefix") or "").lower() in qfp_prefix_set_a
            )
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
        pdf_b, _, _ = build_and_embed_exam_pdf_in_memory(
            job_spec,
            questions,
            canonical_payload=fp_b["canonical_payload"],
            hmac_hex=b_new["hmac"],
            printer_id="Canon-Room-2",
            exam_id="DATA MINING END-SEM 2026",
            db_path=db_path,
            validate_extraction=True,
        )
        img_b = _render_pdf_page_bgr(bytes(pdf_b), 0, dpi=200)
        conflict_img = base_200.copy()
        conflict_img[max(0, qy0 - 10) : qy0 + qsz + 10, max(0, qx0 - 10) : qx0 + qsz + 10] = img_b[max(0, qy0 - 10) : qy0 + qsz + 10, max(0, qx0 - 10) : qx0 + qsz + 10]
        rep_conf = run_forensic_trace("spliced_conflict.png", _bgr_to_png_bytes(conflict_img), db_path=db_path, persist=True)
        assert rep_conf["verification_status"] == "MULTIPLE_CANDIDATES", rep_conf
        assert len(rep_conf["candidate_matches"]) == 2

        # 4e. Multipage PDF where Page 1 is blank and Page 2 carries Batch A -> downgraded to PROBABLE_MATCH (pdf_hash_match=False)
        mp_doc = fitz.open()
        mp_doc.new_page(width=595, height=842)  # blank page 1
        src_doc = fitz.open(stream=bytes(pdf_buf), filetype="pdf")
        mp_doc.insert_pdf(src_doc, from_page=0, to_page=0)
        mp_bytes = mp_doc.tobytes()
        mp_doc.close()
        src_doc.close()
        rep_mp = run_forensic_trace("multipage_leak.pdf", mp_bytes, db_path=db_path, persist=True)
        assert rep_mp["verification_status"] == "PROBABLE_MATCH", rep_mp
        assert rep_mp["uploaded_document"]["page_count"] == 2

        # 4f. Revoked fingerprint + tampered HMAC -> INVALID_OR_TAMPERED
        set_fingerprint_status(fp_rec["fingerprint_id"], "revoked", db_path=db_path)
        rep_rev = run_forensic_trace("revoked_doc.png", _bgr_to_png_bytes(base_200), db_path=db_path, persist=True)
        assert rep_rev["verification_status"] == "INVALID_OR_TAMPERED", rep_rev

        # 4g. Simulated WhatsApp 1003x585 screenshot (JPEG q=65): verify explicit opt-out returns SKIPPED / NOT_ENABLED
        set_fingerprint_status(fp_rec["fingerprint_id"], "active", db_path=db_path)
        wa_crop = base_200[0 : int(0.45 * h0), :]
        wa_scaled = cv2.resize(wa_crop, (1003, int(1003 * wa_crop.shape[0] / w0)), interpolation=cv2.INTER_AREA)
        rep_wa = run_forensic_trace(
            "whatsapp_screenshot.jpg",
            _bgr_to_jpg_bytes(wa_scaled, 65),
            enable_experimental_text=False,
            db_path=db_path,
            persist=True,
        )
        assert rep_wa["verification_status"] == "VERIFIED", rep_wa
        assert rep_wa["fingerprint_extraction"]["qr_status"] == "SUCCESS", rep_wa
        assert rep_wa["fingerprint_extraction"]["geometric_status"] == "SUCCESS", rep_wa
        assert rep_wa["fingerprint_extraction"]["text_status"] == "SKIPPED", rep_wa
        assert rep_wa["fingerprint_extraction"]["text_word_spacing_state"] == "NOT_ENABLED"
        assert rep_wa["fingerprint_extraction"]["text_line_spacing_state"] == "NOT_ENABLED"

        # 4h. Experimental Layer 3 Text Watermark (when explicitly enabled): PDF + Raster scan + negative check
        pdf_l3, sha_l3, _ = build_and_embed_exam_pdf_in_memory(
            job_spec,
            questions,
            canonical_payload=fp_rec["canonical_payload"],
            hmac_hex=b_retry["hmac"],
            enable_text_watermark=True,
            db_path=db_path,
            validate_extraction=True,
        )
        update_fingerprint_pdf_hash(fp_rec["fingerprint_id"], sha_l3, db_path=db_path)
        rep_l3_pdf = run_forensic_trace("text_wm_enabled.pdf", bytes(pdf_l3), enable_experimental_text=True, db_path=db_path, persist=True)
        assert rep_l3_pdf["verification_status"] == "VERIFIED", rep_l3_pdf
        assert rep_l3_pdf["fingerprint_extraction"]["text_status"] == "SUCCESS", rep_l3_pdf

        l3_scan = _render_pdf_page_bgr(bytes(pdf_l3), 0, dpi=150)
        rep_l3_img = run_forensic_trace("text_wm_scan.jpg", _bgr_to_jpg_bytes(l3_scan, 75), enable_experimental_text=True, db_path=db_path, persist=True)
        assert rep_l3_img["verification_status"] == "VERIFIED", rep_l3_img
        assert rep_l3_img["fingerprint_extraction"]["text_status"] == "SUCCESS", rep_l3_img

        # Negative check: paper explicitly printed WITHOUT Layer 3 must NOT falsely match Layer 3
        pdf_no_l3, _, _ = build_and_embed_exam_pdf_in_memory(
            job_spec,
            questions,
            canonical_payload=fp_rec["canonical_payload"],
            hmac_hex=b_retry["hmac"],
            enable_text_watermark=False,
            db_path=db_path,
            validate_extraction=True,
        )
        rep_l3_neg = run_forensic_trace("no_text_wm.pdf", bytes(pdf_no_l3), enable_experimental_text=True, db_path=db_path, persist=True)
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

        print("  [PASS] All 11 forensic attribution scenarios passed!")

        # ── 5. QUESTION-LEVEL DISTRIBUTED GEOMETRIC FINGERPRINTING SUITE (12 CASES) ──
        print("\n[5] Running Question-Level Fingerprinting & Backtracking Matrix...")
        from fingerprinting.fingerprint_registry import set_question_fingerprint_status
        from fingerprinting.geometric_watermark import Q_SLOT_OFFSETS_MM

        # Q1: Full-page extraction reports Page-Level + Question-Level independently
        rep_full = run_forensic_trace("full_page_v4.png", _bgr_to_png_bytes(base_200), db_path=db_path, persist=True)
        assert rep_full["verification_status"] == "VERIFIED"
        assert rep_full["fingerprint_extraction"]["page_geometric_status"] == "SUCCESS"
        assert rep_full["fingerprint_extraction"]["question_geometric_status"] == "SUCCESS"
        assert len(rep_full["matched_questions"]) >= 1

        # Q2 & Q3: Distinct individual questions from the SAME exam distinguish Q-2 vs Q-3
        doc_anc = fitz.open(stream=bytes(pdf_buf), filetype="pdf")
        anc_list = find_question_anchors_on_page(doc_anc[0])
        doc_anc.close()
        q3_ymm = anc_list[2][1]
        y3_1 = max(0, int(((q3_ymm - 7.0) / 297.0) * h0))
        y3_2 = min(h0, int(((q3_ymm + 11.0) / 297.0) * h0))
        crop_q3_only = base_200[y3_1:y3_2, int(0.055 * w0) : int(0.945 * w0)]
        rep_q3 = run_forensic_trace("single_q3.jpg", _bgr_to_jpg_bytes(crop_q3_only, 80), db_path=db_path, persist=True)
        assert rep_q3["verification_status"] == "PROBABLE_MATCH", rep_q3
        qids_q3 = {mq["question_id"] for mq in rep_q3["matched_questions"]}
        assert "Q-3" in qids_q3 and "Q-2" not in qids_q3, rep_q3["matched_questions"]
        assert rep_q3["matched_questions"][0]["printer_id"] == "HP-Laser-1"

        # Q4: Partial question extraction (bottom half of tall multi-line question, header stripped)
        tall_qs = [
            {
                "qid": f"TALL-{i+1}",
                "text": (
                    f"Tall Question #{i+1}: "
                    + "Analyze multi-stage cryptographic key wrapping, zero-knowledge RAM scrubbing, "
                    "symmetric authenticated encryption modes, and print spool memory isolation in depth. " * 3
                ),
                "difficulty": "Hard",
                "marks": 10,
            }
            for i in range(4)
        ]
        b_tall = get_or_create_batch_for_print("JOB-FP-001", copies_requested=2, printer_id="Brother-Lab-3", operator_id="op_station_1", force_new_batch=True, db_path=db_path)
        pdf_tall, _, _ = build_and_embed_exam_pdf_in_memory(
            {**job_spec, "sections": [{"topic": "Crypto", "easy": 0, "medium": 0, "hard": 4}]},
            tall_qs,
            canonical_payload=b_tall["fingerprint"]["canonical_payload"],
            hmac_hex=b_tall["hmac"],
            printer_id="Brother-Lab-3",
            exam_id="CRYPTO END-SEM",
            db_path=db_path,
            validate_extraction=True,
        )
        tall_bgr = _render_pdf_page_bgr(bytes(pdf_tall), 0, dpi=200)
        doc_t = fitz.open(stream=bytes(pdf_tall), filetype="pdf")
        t_anc = find_question_anchors_on_page(doc_t[0])
        doc_t.close()
        ht, wt = tall_bgr.shape[:2]
        # Crop strictly bottom half of TALL-1 (skip Q1. top row at t_anc[0][1], end before Q2 at t_anc[1][1]-4)
        part_y1 = int(((t_anc[0][1] + 5.5) / 297.0) * ht)
        part_y2 = int(((t_anc[1][1] - 3.0) / 297.0) * ht)
        partial_crop = tall_bgr[part_y1:part_y2, int(0.055 * wt) : int(0.945 * wt)]
        rep_partial = run_forensic_trace("partial_q1_bottom.jpg", _bgr_to_jpg_bytes(partial_crop, 80), db_path=db_path, persist=True)
        assert rep_partial["verification_status"] == "PROBABLE_MATCH", rep_partial
        assert any(mq["question_id"] == "TALL-1" for mq in rep_partial["matched_questions"]), rep_partial["matched_questions"]

        # Q6 & Q7 & Q8: Blur+JPEG-55, Perspective Warp, and Damaged Microdots on single-question crop
        q2_crop_raw = base_200[max(0, int(((q2_ymm - 6.5) / 297.0) * h0)) : min(h0, int(((q2_ymm + 10.5) / 297.0) * h0)), int(0.055 * w0) : int(0.945 * w0)]
        q2_blur_comp = cv2.GaussianBlur(q2_crop_raw, (3, 3), 0.7)
        rep_q2_blur = run_forensic_trace("q2_blur_jpg55.jpg", _bgr_to_jpg_bytes(q2_blur_comp, 55), db_path=db_path, persist=True)
        assert rep_q2_blur["verification_status"] == "PROBABLE_MATCH", rep_q2_blur
        assert any(mq["question_id"] == "Q-2" for mq in rep_q2_blur["matched_questions"])

        qh, qw = q2_crop_raw.shape[:2]
        p_src = np.float32([[0, 0], [qw, 0], [0, qh], [qw, qh]])
        p_dst = np.float32([[8, 4], [qw - 6, 10], [4, qh - 4], [qw - 10, qh - 6]])
        M_q = cv2.getPerspectiveTransform(p_src, p_dst)
        q2_persp = cv2.warpPerspective(q2_crop_raw, M_q, (qw, qh), borderValue=(255, 255, 255))
        rep_q2_persp = run_forensic_trace("q2_persp.jpg", _bgr_to_jpg_bytes(q2_persp, 80), db_path=db_path, persist=True)
        assert rep_q2_persp["verification_status"] == "PROBABLE_MATCH", rep_q2_persp

        q2_dmg = q2_crop_raw.copy()
        q2_dmg[:, int(0.30 * qw) : int(0.45 * qw)] = 255  # wipe vertical swath across middle of Q2 dots
        rep_q2_dmg = run_forensic_trace("q2_damaged.jpg", _bgr_to_jpg_bytes(q2_dmg, 80), db_path=db_path, persist=True)
        assert rep_q2_dmg["verification_status"] == "PROBABLE_MATCH", rep_q2_dmg

        # Q9: Revoked/invalid question fingerprint MUST NOT be reported VERIFIED or PROBABLE_MATCH
        q3_fp_rec = next(q for q in qfps_batch_a if q["question_id"] == "Q-3")
        set_question_fingerprint_status(q3_fp_rec["question_fingerprint_id"], "revoked", db_path=db_path)
        rep_q3_rev = run_forensic_trace("revoked_q3.jpg", _bgr_to_jpg_bytes(crop_q3_only, 80), db_path=db_path, persist=True)
        assert rep_q3_rev["verification_status"] == "INVALID_OR_TAMPERED", rep_q3_rev
        set_question_fingerprint_status(q3_fp_rec["question_fingerprint_id"], "active", db_path=db_path)

        # Q10: Subquestion Blueprint Layout (Q1(a), Q1(b), Q1(c), Q2(A)) distinguishes subquestions cleanly
        sub_bp = {
            "name": "SUBQUESTION_PATTERN",
            "exam_metadata": {"exam_title": "SUBQ END-SEM 2026", "max_marks": 20},
            "layout_options": {"border_style": "NO_BORDER", "show_co_column": False, "show_blooms_column": False},
            "sections": [
                {
                    "question_no": "Q.1",
                    "title": "Answer all subquestions:",
                    "block_type": "SUB_QUESTIONS",
                    "allocated_marks": 12,
                    "sub_questions": [{"label": "a", "marks": 4}, {"label": "b", "marks": 4}, {"label": "c", "marks": 4}],
                },
                {
                    "question_no": "Q.2",
                    "title": "Long question:",
                    "block_type": "SINGLE_QUESTION",
                    "allocated_marks": 8,
                    "sub_questions": [{"label": "", "marks": 8}],
                },
            ],
        }
        sub_qs = [
            {"qid": "SUB-1A", "text": "Subquestion Q1(a): Define HMAC authentication and replay protection cleanly.", "marks": 4},
            {"qid": "SUB-1B", "text": "Subquestion Q1(b): Explain Reed-Solomon erasure coding for noisy documents.", "marks": 4},
            {"qid": "SUB-1C", "text": "Subquestion Q1(c): Compare document-level QR vs interior question microdots.", "marks": 4},
            {"qid": "MAIN-2", "text": "Question Q2: Architect full SecureStamp backtracking across cropped photos.", "marks": 8},
        ]
        b_sub = get_or_create_batch_for_print("JOB-FP-001", copies_requested=3, printer_id="Epson-COE-1", operator_id="op_station_1", force_new_batch=True, db_path=db_path)
        pdf_sub, _, val_sub = build_and_embed_exam_pdf_in_memory(
            {**job_spec, "pattern_blueprint": sub_bp},
            sub_qs,
            canonical_payload=b_sub["fingerprint"]["canonical_payload"],
            hmac_hex=b_sub["hmac"],
            printer_id="Epson-COE-1",
            exam_id="SUBQ END-SEM 2026",
            db_path=db_path,
            validate_extraction=True,
        )
        assert val_sub["question_fingerprints_count"] == 4
        assert [q["question_label"] for q in val_sub["question_fingerprints"]] == ["Q.1(a)", "Q.1(b)", "Q.1(c)", "Q.2"]
        sub_bgr = _render_pdf_page_bgr(bytes(pdf_sub), 0, dpi=200)
        hs, ws = sub_bgr.shape[:2]
        doc_s = fitz.open(stream=bytes(pdf_sub), filetype="pdf")
        s_anc = find_question_anchors_on_page(doc_s[0])
        doc_s.close()
        sub_b_ymm = s_anc[1][1]
        sub_crop_b = sub_bgr[max(0, int(((sub_b_ymm - 4.5) / 297.0) * hs)) : min(hs, int(((sub_b_ymm + 8.5) / 297.0) * hs)), int(0.055 * ws) : int(0.945 * ws)]
        rep_sub_b = run_forensic_trace("sub_q1b.jpg", _bgr_to_jpg_bytes(sub_crop_b, 80), db_path=db_path, persist=True)
        assert rep_sub_b["verification_status"] == "PROBABLE_MATCH", rep_sub_b
        assert any(mq["question_id"] == "SUB-1B" and mq["question_label"] == "Q.1(b)" for mq in rep_sub_b["matched_questions"]), rep_sub_b["matched_questions"]

        # Q11: Different printer-specific batches distinguish HP-Laser-1 vs Canon-Room-2 on same exam
        img_b200 = _render_pdf_page_bgr(bytes(pdf_b), 0, dpi=200)
        q2_b_crop = img_b200[max(0, int(((q2_ymm - 6.5) / 297.0) * h0)) : min(h0, int(((q2_ymm + 10.5) / 297.0) * h0)), int(0.055 * w0) : int(0.945 * w0)]
        rep_canon_q2 = run_forensic_trace("canon_q2.jpg", _bgr_to_jpg_bytes(q2_b_crop, 80), db_path=db_path, persist=True)
        assert rep_canon_q2["verification_status"] == "PROBABLE_MATCH", rep_canon_q2
        assert rep_canon_q2["original_batch"]["batch_id"] == b_new["batch"]["batch_id"]
        assert rep_canon_q2["matched_questions"][0]["printer_id"] == "Canon-Room-2"

        # Q12: Performance & PDF File Size Overhead Benchmark
        size_unmarked = len(bytes(unmarked_buf))
        size_embedded = len(bytes(pdf_buf))
        print(
            f"  [PASS] Question-Level Matrix passed! Overhead: PDF build unmarked={unmarked_ms:.1f}ms ({size_unmarked}B) -> embedded+validated={embed_ms:.1f}ms ({size_embedded}B, +{size_embedded - size_unmarked}B)"
        )

        # ── 6. EXISTING PAPER_BUILDER LAYOUT TEST SUITE ──
        print("\n[6] Running Existing paper_builder.py Mandatory Layout Tests...")
        assert paper_builder.run_paper_builder_tests(output_dir=os.path.join(tmp_dir, "pb_tests")) is True

        # ── 7. BORDER-INDEPENDENT, SUBTLE PLACEMENT & 5-LAYOUT SAMPLE ARTIFACT SUITE ──
        print("\n[7] Running Border-Independent 5-Layout Subtle Placement & Crop Suite...")
        vis_out_dir = os.path.join(tmp_dir, "visual_samples")
        os.makedirs(vis_out_dir, exist_ok=True)
        layout_qs = [
            {
                "qid": f"LAY-{i + 1}",
                "text": f"Question #{i + 1}: Explain distributed question-level fingerprinting and HMAC authentication in SecureStamp.",
                "difficulty": "Medium",
                "marks": 5,
            }
            for i in range(4)
        ]
        layout_bp_secs = [
            {
                "question_no": "Q.1",
                "title": "Attempt all:",
                "block_type": "SUB_QUESTIONS",
                "allocated_marks": 10,
                "sub_questions": [{"label": "a", "marks": 5}, {"label": "b", "marks": 5}],
            },
            {
                "question_no": "Q.2",
                "title": "Answer in detail:",
                "block_type": "SINGLE_QUESTION",
                "allocated_marks": 10,
                "sub_questions": [{"label": "", "marks": 10}],
            },
        ]
        layout_configs = [
            ("COMPLETE_BORDER", {"layout_options": {"border_style": "COMPLETE_BORDER"}}, layout_qs, "LAY-2"),
            ("NO_BORDER", {"layout_options": {"border_style": "NO_BORDER"}}, layout_qs, "LAY-2"),
            ("PARTIAL_BORDER", {"layout_options": {"border_style": "PARTIAL_BORDER"}}, layout_qs, "LAY-2"),
            ("TABLE_GRID", {"pattern_blueprint": {"name": "TBL-S7", "layout_options": {"border_style": "TABLE_GRID"}, "sections": layout_bp_secs}}, layout_qs[:3], "LAY-1"),
            ("TWO_COLUMN", {"layout_options": {"border_style": "NO_BORDER", "columns": 2}}, layout_qs, "LAY-3"),
        ]
        from fingerprinting.geometric_watermark import detect_pdf_question_regions_from_structure
        border_pct_deltas = {}
        for l_idx, (style_name, extra_job, q_subset, expected_crop_qid) in enumerate(layout_configs):
            l_job_id = f"JOB-S7-{style_name}"
            l_printer = f"Printer-{style_name}"
            _seed_print_job(db_path, l_job_id, exam_title=f"{style_name} SAMPLE EXAM 2026")
            b_lay = get_or_create_batch_for_print(
                l_job_id, copies_requested=2, printer_id=l_printer, operator_id="op_s7", force_new_batch=True, db_path=db_path
            )
            fp_lay = b_lay["fingerprint"]
            l_spec = {
                "job_id": l_job_id,
                "institute": "SECURE STAMP VERIFICATION INSTITUTE",
                "exam_title": f"{style_name} SAMPLE EXAM 2026",
                "duration": "2 Hours",
                "copies": 2,
                **extra_job,
            }
            from fingerprinting.text_watermark import (
                compute_question_gap_deltas,
                compute_question_indent_deltas,
                compute_question_line_height_deltas,
                compute_word_spacing_bits,
                is_experimental_text_watermark_enabled,
            )
            use_twm = is_experimental_text_watermark_enabled()
            unmarked_l = paper_builder.build_exam_pdf_in_memory(
                l_spec,
                q_subset,
                reserve_fingerprint_zones=True,
                question_gap_deltas=compute_question_gap_deltas(fp_lay["fingerprint_id"], len(q_subset), b_lay["hmac"]) if use_twm else None,
                question_indent_deltas=compute_question_indent_deltas(fp_lay["fingerprint_id"], len(q_subset), b_lay["hmac"]) if use_twm else None,
                question_line_height_deltas=compute_question_line_height_deltas(fp_lay["fingerprint_id"], len(q_subset), b_lay["hmac"]) if use_twm else None,
                question_word_spacing_bits=compute_word_spacing_bits(fp_lay["fingerprint_id"], b_lay["hmac"]) if use_twm else None,
            )
            embedded_l, sha_l, val_l = build_and_embed_exam_pdf_in_memory(
                l_spec,
                q_subset,
                canonical_payload=fp_lay["canonical_payload"],
                hmac_hex=b_lay["hmac"],
                printer_id=l_printer,
                exam_id=l_spec["exam_title"],
                db_path=db_path,
                validate_extraction=True,
            )
            update_fingerprint_pdf_hash(fp_lay["fingerprint_id"], sha_l, db_path=db_path)
            assert val_l.get("question_coverage_complete") is True, f"{style_name} coverage incomplete: {val_l.get('question_coverage')}"

            with open(os.path.join(vis_out_dir, f"{style_name}_before.pdf"), "wb") as f_out:
                f_out.write(bytes(unmarked_l))
            with open(os.path.join(vis_out_dir, f"{style_name}_after.pdf"), "wb") as f_out:
                f_out.write(bytes(embedded_l))

            img_u_l = _render_pdf_page_bgr(bytes(unmarked_l), 0, dpi=200)
            img_f_l = _render_pdf_page_bgr(bytes(embedded_l), 0, dpi=200)
            h_l, w_l = img_f_l.shape[:2]
            diff_l = np.abs(img_u_l.astype(np.int16) - img_f_l.astype(np.int16))
            y_band0, y_band1 = int((92.0 / 297.0) * h_l), int((145.0 / 297.0) * h_l)
            roi_diff = diff_l[y_band0:y_band1, int(0.05 * w_l) : int(0.95 * w_l)]
            mean_abs_delta = float(np.mean(roi_diff))
            pct_changed_delta = float(np.mean(np.max(roi_diff, axis=2) > 2)) * 100.0
            border_pct_deltas[style_name] = pct_changed_delta
            assert mean_abs_delta < 1.0, f"{style_name} too visually prominent: mean={mean_abs_delta}"
            assert pct_changed_delta < 4.0, f"{style_name} too dense: pct={pct_changed_delta}%"
            cv2.imwrite(os.path.join(vis_out_dir, f"{style_name}_before_q.png"), img_u_l[y_band0:y_band1, :])
            cv2.imwrite(os.path.join(vis_out_dir, f"{style_name}_after_q.png"), img_f_l[y_band0:y_band1, :])

            # Full-page VERIFIED check
            rep_full_l = run_forensic_trace(f"{style_name}_full.png", _bgr_to_png_bytes(img_f_l), db_path=db_path, persist=True)
            assert rep_full_l["verification_status"] == "VERIFIED", f"{style_name} full failed: {rep_full_l}"
            assert rep_full_l["fingerprint_extraction"]["qr_status"] == "SUCCESS"
            assert rep_full_l["fingerprint_extraction"]["page_geometric_status"] == "SUCCESS"
            assert rep_full_l["fingerprint_extraction"]["question_geometric_status"] == "SUCCESS"

            # Cropped single-question JPEG (no border, no QR) check
            doc_l = fitz.open(stream=bytes(embedded_l), filetype="pdf")
            regs_l = detect_pdf_question_regions_from_structure(doc_l[0])
            doc_l.close()
            r_tgt = regs_l[min(1, len(regs_l) - 1)]
            ym_t = r_tgt["y_mid_mm"]
            pad_t = 4.3 if style_name == "TABLE_GRID" else 6.0
            pad_b = 9.7 if style_name == "TABLE_GRID" else 9.5
            cy_0 = max(0, int(((ym_t - pad_t) / 297.0) * h_l))
            cy_1 = min(h_l, int(((ym_t + pad_b) / 297.0) * h_l))
            cx_0 = int(((r_tgt["x_l_mm"] - 2.0) / 210.0) * w_l) if style_name == "TWO_COLUMN" else int(0.055 * w_l)
            cx_1 = int(((r_tgt["x_r_mm"] + 2.0) / 210.0) * w_l) if style_name == "TWO_COLUMN" else int(0.945 * w_l)
            crop_l = img_f_l[cy_0:cy_1, cx_0:cx_1]
            rep_crop_l = run_forensic_trace(f"{style_name}_crop.jpg", _bgr_to_jpg_bytes(crop_l, 80), db_path=db_path, persist=True)
            assert rep_crop_l["verification_status"] == "PROBABLE_MATCH", f"{style_name} crop failed: {rep_crop_l}"
            assert any(mq["question_id"] == expected_crop_qid for mq in rep_crop_l["matched_questions"]), (
                f"{style_name} wrong question matched: {rep_crop_l['matched_questions']}"
            )

            # Degraded grayscale + compressed crop test on standard/bordered & table layouts
            if style_name in ("COMPLETE_BORDER", "NO_BORDER", "TABLE_GRID"):
                gray_crop = cv2.cvtColor(cv2.cvtColor(crop_l, cv2.COLOR_BGR2GRAY), cv2.COLOR_GRAY2BGR)
                rep_gray_l = run_forensic_trace(f"{style_name}_crop_gray.jpg", _bgr_to_jpg_bytes(gray_crop, 75), db_path=db_path, persist=True)
                assert rep_gray_l["verification_status"] == "PROBABLE_MATCH", f"{style_name} gray crop failed: {rep_gray_l}"

            print(
                f"  [PASS] {style_name}: cov=True, vis_mean={mean_abs_delta:.2f}, px_changed={pct_changed_delta:.2f}%, "
                f"full=VERIFIED, crop=PROBABLE_MATCH ({expected_crop_qid})"
            )

        # Confirm border presence/absence parity (no border-only collapse!)
        assert abs(border_pct_deltas["COMPLETE_BORDER"] - border_pct_deltas["NO_BORDER"]) < 0.15, border_pct_deltas
        assert abs(border_pct_deltas["PARTIAL_BORDER"] - border_pct_deltas["NO_BORDER"]) < 0.15, border_pct_deltas
        print(f"  [PASS] Border-independence pixel parity verified: {border_pct_deltas}")

        # ── 8. MULTI-LAYER SCREENSHOT, PHONE PHOTOGRAPH & HONEST STATE E2E SUITE ──
        print("\n[8] Running Screenshot, Mobile Phone Photo, Cropped QR, & State Semantics E2E Suite...")
        e2e_job_id = "JOB-S8-E2E"
        _seed_print_job(db_path, e2e_job_id, exam_title="END SEMESTER SECURITY TEST 2026")
        b_e2e = get_or_create_batch_for_print(
            e2e_job_id, copies_requested=3, printer_id="HP-Laser-COE", operator_id="op_s8", force_new_batch=True, db_path=db_path
        )
        fp_e2e = b_e2e["fingerprint"]
        e2e_qs = [
            {"qid": f"E2E-{i + 1}", "text": f"Question #{i + 1}: Explain multi-layer forensic backtracking and HMAC authentication.", "difficulty": "Medium", "marks": 5}
            for i in range(4)
        ]
        e2e_spec = {
            "job_id": e2e_job_id,
            "institute": "SECURESTAMP TEST INSTITUTE",
            "exam_title": "END SEMESTER SECURITY TEST 2026",
            "duration": "2 Hours",
            "copies": 3,
            "layout_options": {"border_style": "TABLE_GRID"},
        }
        e2e_pdf, e2e_sha, e2e_val = build_and_embed_exam_pdf_in_memory(
            e2e_spec, e2e_qs,
            canonical_payload=fp_e2e["canonical_payload"], hmac_hex=b_e2e["hmac"],
            enable_text_watermark=True,
            printer_id="HP-Laser-COE", exam_id="END SEMESTER SECURITY TEST 2026", db_path=db_path, validate_extraction=True,
        )
        update_fingerprint_pdf_hash(fp_e2e["fingerprint_id"], e2e_sha, db_path=db_path)

        # 8a. Exact PDF -> VERIFIED + pdf_hash_status == MATCH + QR, PGEO, QGEO, and Layer 3 Text (Word+Line) VERIFIED
        rep_s8_pdf = run_forensic_trace("s8_exact.pdf", bytes(e2e_pdf), enable_experimental_text=True, db_path=db_path, persist=True)
        ext8p = rep_s8_pdf["fingerprint_extraction"]
        assert rep_s8_pdf["verification_status"] == "VERIFIED", rep_s8_pdf
        assert ext8p["pdf_hash_status"] == "MATCH"
        assert ext8p["pdf_hash_comparison"] is True
        assert ext8p["layer_states"]["qr"] == "VERIFIED"
        assert ext8p["layer_states"]["page_geometric"] == "VERIFIED"
        assert ext8p["layer_states"]["question_geometric"] == "VERIFIED"
        assert ext8p["layer_states"]["text"] == "VERIFIED"
        assert ext8p["text_word_spacing_state"] == "VERIFIED"
        assert ext8p["text_line_spacing_state"] == "VERIFIED"
        assert ext8p["hmac_verification_status"] == "VERIFIED"

        # Render 200dpi page for raster captures
        e2e_200 = _render_pdf_page_bgr(bytes(e2e_pdf), 0, dpi=200)
        he, we = e2e_200.shape[:2]

        # 8b. Clean digital screenshot (1100px wide PNG)
        shot_1100 = cv2.resize(e2e_200, (1100, int(1100 * he / we)), interpolation=cv2.INTER_AREA)
        rep_s8_shot = run_forensic_trace("s8_screenshot.png", _bgr_to_png_bytes(shot_1100), db_path=db_path, persist=True)
        ext8s = rep_s8_shot["fingerprint_extraction"]
        assert rep_s8_shot["verification_status"] == "VERIFIED", rep_s8_shot
        assert ext8s["pdf_hash_status"] == "NOT_VERIFIABLE_FROM_RASTER_EVIDENCE"
        assert ext8s["pdf_hash_comparison"] is None
        assert ext8s["layer_states"]["qr"] == "VERIFIED"
        assert ext8s["layer_states"]["page_geometric"] == "VERIFIED"
        assert ext8s["layer_states"]["question_geometric"] == "VERIFIED"
        assert ext8s["hmac_verification_status"] == "VERIFIED"

        # 8c. Simulated mobile phone photograph (angled perspective, desk border, uneven warm shadow, mild blur, JPEG 75)
        bg_d = np.full((2400, 1800, 3), (58, 65, 74), dtype=np.uint8)
        M_ph = cv2.getPerspectiveTransform(
            np.float32([[0, 0], [we, 0], [we, he], [0, he]]),
            np.float32([[180, 170], [1590, 230], [1650, 2210], [125, 2170]]),
        )
        wp_ph = cv2.warpPerspective(e2e_200, M_ph, (1800, 2400), dst=bg_d, borderMode=cv2.BORDER_TRANSPARENT)
        yy_p, xx_p = np.mgrid[0:2400, 0:1800].astype(np.float32)
        sh_p = np.clip(0.93 - 0.32 * (xx_p / 1800.0) - 0.16 * (yy_p / 2400.0), 0.45, 1.0)
        cam_ph = cv2.GaussianBlur(
            (wp_ph.astype(np.float32) * np.stack([sh_p * 0.91, sh_p * 0.95, sh_p], axis=2)).astype(np.uint8),
            (3, 3),
            0.55,
        )
        rep_s8_phone = run_forensic_trace("s8_phone_photo.jpg", _bgr_to_jpg_bytes(cam_ph, 75), db_path=db_path, persist=True)
        ext8ph = rep_s8_phone["fingerprint_extraction"]
        assert rep_s8_phone["verification_status"] == "VERIFIED", rep_s8_phone
        assert ext8ph["pdf_hash_status"] == "NOT_VERIFIABLE_FROM_RASTER_EVIDENCE"
        assert ext8ph["layer_states"]["qr"] == "VERIFIED"
        assert ext8ph["layer_states"]["page_geometric"] == "VERIFIED"
        assert ext8ph["layer_states"]["question_geometric"] == "VERIFIED"
        assert ext8ph["hmac_verification_status"] == "VERIFIED"

        # 8d. Cropped QR code only -> INCONCLUSIVE (< 0.80 threshold; QR layer itself VERIFIED, Page/Question geo absent)
        qrx0 = int(((QR_X_MM - 4.0) / 210.0) * we); qry0 = int((max(0, QR_Y_MM - 2.0) / 297.0) * he)
        qrx1 = int(((QR_X_MM + QR_SIZE_MM + 4.0) / 210.0) * we); qry1 = int(((QR_Y_MM + QR_SIZE_MM + 4.0) / 297.0) * he)
        qr_only = e2e_200[qry0:qry1, qrx0:qrx1]
        rep_s8_qr = run_forensic_trace("s8_qr_crop.png", _bgr_to_png_bytes(qr_only), db_path=db_path, persist=True)
        assert rep_s8_qr["verification_status"] == "INCONCLUSIVE", rep_s8_qr
        assert rep_s8_qr["fingerprint_extraction"]["layer_states"]["qr"] == "VERIFIED"
        assert rep_s8_qr["fingerprint_extraction"]["pdf_hash_status"] == "NOT_VERIFIABLE_FROM_RASTER_EVIDENCE"

        # 8e. Cropped single question with experimental text enabled -> PROBABLE_MATCH + text honestly NOT_RECOVERABLE
        d_e = fitz.open(stream=bytes(e2e_pdf), filetype="pdf")
        e_anc = find_question_anchors_on_page(d_e[0])
        d_e.close()
        ym_e = e_anc[1][1]
        q_only = e2e_200[max(0, int(((ym_e - 4.5) / 297.0) * he)) : min(he, int(((ym_e + 9.5) / 297.0) * he)), int(0.055 * we) : int(0.945 * we)]
        rep_s8_q = run_forensic_trace("s8_single_q.jpg", _bgr_to_jpg_bytes(q_only, 80), enable_experimental_text=True, db_path=db_path, persist=True)
        ext8q = rep_s8_q["fingerprint_extraction"]
        assert rep_s8_q["verification_status"] == "PROBABLE_MATCH", rep_s8_q
        assert ext8q["layer_states"]["qr"] == "NOT_PRESENT"
        assert ext8q["layer_states"]["question_geometric"] == "VERIFIED"
        assert ext8q["layer_states"]["text"] in ("NOT_RECOVERABLE", "NOT_PRESENT")
        assert ext8q["pdf_hash_status"] == "NOT_VERIFIABLE_FROM_RASTER_EVIDENCE"
        # 8f. Standalone Text Steganography + COMPLETE_BORDER PGEO partial-crop + negative Layer-3 verification
        from fingerprinting.text_watermark import (
            compute_question_gap_deltas,
            compute_question_indent_deltas,
            compute_question_line_height_deltas,
            compute_word_spacing_bits,
        )
        cb_job_id = "JOB-S8-CB"
        _seed_print_job(db_path, cb_job_id, exam_title="COMPLETE BORDER TEST 2026")
        b_cb = get_or_create_batch_for_print(
            cb_job_id, copies_requested=2, printer_id="HP-Laser-CB", operator_id="op_s8", force_new_batch=True, db_path=db_path
        )
        fp_cb = b_cb["fingerprint"]
        cb_pdf, cb_sha, _ = build_and_embed_exam_pdf_in_memory(
            {**e2e_spec, "job_id": cb_job_id, "exam_title": "COMPLETE BORDER TEST 2026", "layout_options": {"border_style": "COMPLETE_BORDER"}},
            e2e_qs,
            canonical_payload=fp_cb["canonical_payload"],
            hmac_hex=b_cb["hmac"],
            printer_id="HP-Laser-CB",
            exam_id="COMPLETE BORDER TEST 2026",
            db_path=db_path,
            validate_extraction=True,
        )
        update_fingerprint_pdf_hash(fp_cb["fingerprint_id"], cb_sha, db_path=db_path)
        cb_200 = _render_pdf_page_bgr(bytes(cb_pdf), 0, dpi=200)
        cb_top55 = cb_200[0 : int(0.55 * cb_200.shape[0]), :]
        rep_cb_top = run_forensic_trace("cb_top55.png", _bgr_to_png_bytes(cb_top55), db_path=db_path, persist=True)
        assert rep_cb_top["verification_status"] == "VERIFIED", rep_cb_top
        assert rep_cb_top["fingerprint_extraction"]["page_geometric_state"] == "VERIFIED", rep_cb_top

        # Pure standalone text-steganography PDF (no QR, no PGEO, no QGEO) -> INCONCLUSIVE (< 0.60, WS+LS+HMAC verified when experimental text enabled)
        txt_only_qs = [
            {
                "qid": f"TXT-{i + 1}",
                "text": (
                    f"Question #{i + 1}: Explain multi-layer forensic backtracking, cryptographic HMAC-SHA256 "
                    "verification, Reed-Solomon error correction, and layout preservation across distributed exam batches."
                ),
                "difficulty": "Medium",
                "marks": 5,
            }
            for i in range(6)
        ]
        txt_only_pdf = paper_builder.build_exam_pdf_in_memory(
            {**e2e_spec, "job_id": cb_job_id, "exam_title": "COMPLETE BORDER TEST 2026", "layout_options": {"border_style": "NO_BORDER"}},
            txt_only_qs,
            question_gap_deltas=compute_question_gap_deltas(fp_cb["fingerprint_id"], len(txt_only_qs), b_cb["hmac"]),
            question_indent_deltas=compute_question_indent_deltas(fp_cb["fingerprint_id"], len(txt_only_qs), b_cb["hmac"]),
            question_line_height_deltas=compute_question_line_height_deltas(fp_cb["fingerprint_id"], len(txt_only_qs), b_cb["hmac"]),
            question_word_spacing_bits=compute_word_spacing_bits(fp_cb["fingerprint_id"], b_cb["hmac"]),
        )
        rep_txt_only = run_forensic_trace("s8_text_only.pdf", bytes(txt_only_pdf), enable_experimental_text=True, db_path=db_path, persist=True)
        ext_txt = rep_txt_only["fingerprint_extraction"]
        assert rep_txt_only["verification_status"] == "INCONCLUSIVE", rep_txt_only
        assert ext_txt["page_geometric_state"] == "NOT_PRESENT", ext_txt
        assert ext_txt["text_word_spacing_state"] == "VERIFIED", ext_txt
        assert ext_txt["text_line_spacing_state"] == "VERIFIED", ext_txt
        assert ext_txt["hmac_verification_status"] == "VERIFIED", ext_txt

        # 8g. Legacy v2 under-section GF(2) soft erasure, v2 top-cut cross-row combining, and multi-question v4 crop
        from fingerprinting.geometric_watermark import (
            MM_TO_PT,
            Q_DOT_OFFSET_MM,
            Q_V2_SLOT_OFFSETS_MM,
            WM_COLOR_RGB_NORM,
            encode_question_v2_bits,
        )
        v2_job_id = "JOB-S8-V2"
        _seed_print_job(db_path, v2_job_id, exam_title="LEGACY V2 RECOVERY 2026")
        b_v2 = get_or_create_batch_for_print(
            v2_job_id, copies_requested=5, printer_id="HP-Laser-V2", operator_id="op_v2", force_new_batch=True, db_path=db_path
        )
        fp_v2 = b_v2["fingerprint"]
        v2_qs = [
            {"qid": "V2-1", "text": "What is User relevance feedback: How this will contribute to get results.", "marks": 2},
            {"qid": "V2-2", "text": "VALID_WINDOW: 2026-01-01T00:00:00Z TO 2026-12-31T23:59:59Z", "marks": 2},
            {"qid": "V2-3", "text": "Compare inverted index compression with Elias-gamma and Golomb encoding schemes.", "marks": 3},
        ]
        v2_raw_pdf = paper_builder.build_exam_pdf_in_memory(
            {"job_id": v2_job_id, "institute": "INST", "exam_title": "LEGACY V2 RECOVERY 2026", "duration": "1H", "copies": 5, "layout_options": {"border_style": "NO_BORDER"}},
            v2_qs,
        )
        d_v2 = fitz.open(stream=bytes(v2_raw_pdf), filetype="pdf")
        p_v2 = d_v2[0]
        v2_anc = find_question_anchors_on_page(p_v2)
        v2_bits = encode_question_v2_bits(fp_v2["canonical_payload"], b_v2["hmac"])
        sh_v2 = p_v2.new_shape()
        for _qi, y_anc_mm in v2_anc:
            for (cx_mm, dy_mm), bit_v in zip(Q_V2_SLOT_OFFSETS_MM, v2_bits):
                cy_mm = y_anc_mm + dy_mm
                # Simulate guard-skipping slots right on a section rule (> -4.88mm kept for Q1)
                if _qi == 1 and dy_mm < -4.88:
                    continue
                pts = (
                    ((cx_mm - Q_DOT_OFFSET_MM, cy_mm - Q_DOT_OFFSET_MM), (cx_mm + Q_DOT_OFFSET_MM, cy_mm + Q_DOT_OFFSET_MM))
                    if bit_v
                    else ((cx_mm + Q_DOT_OFFSET_MM, cy_mm - Q_DOT_OFFSET_MM), (cx_mm - Q_DOT_OFFSET_MM, cy_mm + Q_DOT_OFFSET_MM))
                )
                for px_m, py_m in pts:
                    sh_v2.draw_circle(fitz.Point(px_m * MM_TO_PT, py_m * MM_TO_PT), 0.15 * MM_TO_PT)
                    sh_v2.finish(color=WM_COLOR_RGB_NORM, fill=WM_COLOR_RGB_NORM, width=0.05)
        sh_v2.commit()
        pix_v2 = p_v2.get_pixmap(dpi=120)
        bgr_v2 = cv2.imdecode(np.frombuffer(pix_v2.tobytes("png"), np.uint8), cv2.IMREAD_COLOR)
        d_v2.close()
        hv2, wv2 = bgr_v2.shape[:2]
        sv2 = wv2 / 210.0

        # Under-section Q1 crop with 20 scattered erased bits (~88px tall, ~887px wide)
        q1_y_mm = v2_anc[0][1]
        img_v2_sec = bgr_v2[max(0, int((q1_y_mm - 6.7) * sv2)) : int((q1_y_mm + 12.0) * sv2), int(12.5 * sv2) : int(198.5 * sv2)]
        rep_v2_sec = run_forensic_trace("v2_under_section.png", _bgr_to_png_bytes(img_v2_sec), db_path=db_path, persist=True)
        assert rep_v2_sec["verification_status"] == "PROBABLE_MATCH", rep_v2_sec
        assert rep_v2_sec["fingerprint_extraction"]["fingerprint_id"] == fp_v2["fingerprint_id"], rep_v2_sec
        assert rep_v2_sec["fingerprint_extraction"]["hmac_verification_status"] == "VERIFIED", rep_v2_sec

        # Top-cut Q2 + bottom-clipped Q3 crop (~72px tall, ~882px wide)
        q2_y_mm = v2_anc[1][1]
        q3_y_mm = v2_anc[2][1]
        img_v2_topcut = bgr_v2[int((q2_y_mm - 1.5) * sv2) : int((q3_y_mm + 0.5) * sv2), int(14.3 * sv2) : int(198.0 * sv2)]
        rep_v2_tc = run_forensic_trace("v2_top_cut.png", _bgr_to_png_bytes(img_v2_topcut), db_path=db_path, persist=True)
        assert rep_v2_tc["verification_status"] == "PROBABLE_MATCH", rep_v2_tc
        assert rep_v2_tc["fingerprint_extraction"]["fingerprint_id"] == fp_v2["fingerprint_id"], rep_v2_tc
        assert rep_v2_tc["fingerprint_extraction"]["hmac_verification_status"] == "VERIFIED", rep_v2_tc

        # Multi-question crop on e2e v4 page (Q1 + Q2 together -> >=2 question_ids decoded)
        mq_y0 = max(0, int(((e_anc[0][1] - 5.5) / 297.0) * he))
        mq_y1 = min(he, int(((e_anc[1][1] + 9.5) / 297.0) * he))
        multi_q_crop = e2e_200[mq_y0:mq_y1, int(0.055 * we) : int(0.945 * we)]
        rep_mq = run_forensic_trace("s8_multi_q.jpg", _bgr_to_jpg_bytes(multi_q_crop, 82), db_path=db_path, persist=True)
        mq_ids = {m["question_id"] for m in (rep_mq.get("matched_questions") or [])}
        assert {"E2E-1", "E2E-2"}.issubset(mq_ids), rep_mq.get("matched_questions")

        print("  [PASS] Step [8] Screenshot, Phone Photo, Cropped QR, Exact PDF Hash, COMPLETE_BORDER PGEO, Dual Text Channels, & Legacy v2 Recovery passed!")

        # ------------------------------------------------------------------
        # Step [9]: Advanced Multi-Layer QIMG + PGEO Diagnosis + Dim Mobile + 10-Case Regression
        # ------------------------------------------------------------------
        print("[9] Verifying Layer 2B (QIMG), PGEO Crop Diagnosis, Dim Mobile Text/QIMG Recovery, & 10-Case Matrix...")
        # Case 9.1: Original PDF exposes Layer 2B QIMG independently alongside QR/PGEO/QGEO
        assert ext8p.get("question_image_state") == "VERIFIED", ext8p
        assert int(ext8p.get("question_image_recovered_count") or 0) >= 2, ext8p

        # Case 9.2: Full-page PNG screenshot preserves QIMG + HMAC + PDF raster separation
        assert ext8s.get("question_image_state") == "VERIFIED", ext8s

        # Case 9.3: Cropped single-question image -> PGEO reports NOT_PRESENT (BORDER_CROPPED_OUT), QIMG VERIFIED
        assert ext8q.get("page_geometric_state") == "NOT_PRESENT", ext8q
        assert ext8q.get("page_border_diagnosis") == "BORDER_CROPPED_OUT", ext8q
        assert ext8q.get("question_image_state") == "VERIFIED", ext8q

        # Case 9.4: Dim 900px mobile photo with shadow gradient + JPEG-65 compression
        s9_w = 900
        s9_h = int(round(s9_w * he / we))
        dim_base = cv2.resize(e2e_200, (s9_w, s9_h), interpolation=cv2.INTER_AREA).astype(np.float32)
        yy9, xx9 = np.mgrid[0:s9_h, 0:s9_w]
        grad9 = 0.56 + 0.14 * (xx9 / float(s9_w)) - 0.10 * (yy9 / float(s9_h))
        dim_bgr = np.clip(dim_base * grad9[:, :, None], 0, 255).astype(np.uint8)
        rep_9_mob = run_forensic_trace("s9_dim_mobile.jpg", _bgr_to_jpg_bytes(dim_bgr, 65), enable_experimental_text=True, db_path=db_path, persist=True)
        ext9m = rep_9_mob["fingerprint_extraction"]
        assert rep_9_mob["verification_status"] == "VERIFIED", rep_9_mob
        assert ext9m["fingerprint_id"] == fp_e2e["fingerprint_id"], ext9m
        assert ext9m["question_image_state"] == "VERIFIED", ext9m
        assert ext9m["hmac_verification_status"] == "VERIFIED", ext9m
        assert ext9m["pdf_hash_status"] == "NOT_VERIFIABLE_FROM_RASTER_EVIDENCE", ext9m

        # Case 9.5: Grayscale scan + Compressed JPEG-60
        gray_scan = cv2.cvtColor(cv2.cvtColor(e2e_200, cv2.COLOR_BGR2GRAY), cv2.COLOR_GRAY2BGR)
        rep_9_gray = run_forensic_trace("s9_gray_jpg60.jpg", _bgr_to_jpg_bytes(gray_scan, 60), db_path=db_path, persist=True)
        assert rep_9_gray["verification_status"] == "VERIFIED", rep_9_gray
        assert rep_9_gray["fingerprint_extraction"]["fingerprint_id"] == fp_e2e["fingerprint_id"]

        # Case 9.6: NO_BORDER layout stripped of outer margins -> QIMG/QGEO still recover batch, PGEO -> NOT_PRESENT
        nb_job_id = "JOB-S9-NOBORDER"
        _seed_print_job(db_path, nb_job_id, exam_title="NO BORDER QIMG TEST 2026")
        b_nb = get_or_create_batch_for_print(
            nb_job_id, copies_requested=2, printer_id="Laser-NB", operator_id="op_nb", force_new_batch=True, db_path=db_path
        )
        fp_nb = b_nb["fingerprint"]
        nb_pdf, nb_sha, _ = build_and_embed_exam_pdf_in_memory(
            {**e2e_spec, "job_id": nb_job_id, "exam_title": "NO BORDER QIMG TEST 2026", "layout_options": {"border_style": "NO_BORDER"}},
            e2e_qs,
            canonical_payload=fp_nb["canonical_payload"],
            hmac_hex=b_nb["hmac"],
            validate_extraction=False,
            db_path=db_path,
        )
        update_fingerprint_pdf_hash(fp_nb["fingerprint_id"], nb_sha, db_path=db_path)
        nb_200 = _render_pdf_page_bgr(bytes(nb_pdf), 0, dpi=200)
        h_nb, w_nb = nb_200.shape[:2]
        nb_inner = nb_200[int(0.28 * h_nb) : int(0.88 * h_nb), int(0.06 * w_nb) : int(0.94 * w_nb)]
        rep_nb = run_forensic_trace("s9_noborder_inner.png", _bgr_to_png_bytes(nb_inner), db_path=db_path, persist=True)
        assert rep_nb["verification_status"] == "PROBABLE_MATCH", rep_nb
        assert rep_nb["fingerprint_extraction"]["fingerprint_id"] == fp_nb["fingerprint_id"], rep_nb
        assert rep_nb["fingerprint_extraction"]["page_geometric_state"] == "NOT_PRESENT", rep_nb

        # Case 9.7: Unwatermarked negative check -> NEVER VERIFIED / PROBABLE_MATCH
        raw_unwm = paper_builder.build_exam_pdf_in_memory(
            {**e2e_spec, "job_id": "UNWM-9", "exam_title": "CLEAN PAPER"},
            e2e_qs,
        )
        unwm_200 = _render_pdf_page_bgr(bytes(raw_unwm), 0, dpi=150)
        rep_unwm = run_forensic_trace("s9_unwatermarked.png", _bgr_to_png_bytes(unwm_200), db_path=db_path, persist=True)
        assert rep_unwm["verification_status"] in ("UNIDENTIFIED", "INVALID_OR_TAMPERED"), rep_unwm
        assert rep_unwm["fingerprint_extraction"]["question_image_state"] != "VERIFIED", rep_unwm
        assert rep_unwm["fingerprint_extraction"]["question_geometric_state"] != "VERIFIED", rep_unwm
        assert rep_unwm["fingerprint_extraction"]["page_geometric_state"] == "NOT_PRESENT", rep_unwm
        # Unwatermarked NO_BORDER interior body crop -> strictly non-matching (never VERIFIED/PROBABLE_MATCH)
        raw_unwm_nb = paper_builder.build_exam_pdf_in_memory(
            {**e2e_spec, "job_id": "UNWM-9B", "exam_title": "CLEAN PAPER NB", "layout_options": {"border_style": "NO_BORDER"}},
            e2e_qs,
        )
        unwm_nb_200 = _render_pdf_page_bgr(bytes(raw_unwm_nb), 0, dpi=150)
        unwm_body = unwm_nb_200[int(0.38 * unwm_nb_200.shape[0]) : int(0.85 * unwm_nb_200.shape[0]), :]
        rep_unwm_body = run_forensic_trace("s9_unwatermarked_body.png", _bgr_to_png_bytes(unwm_body), db_path=db_path, persist=True)
        assert rep_unwm_body["verification_status"] in ("UNIDENTIFIED", "INVALID_OR_TAMPERED"), rep_unwm_body
        assert rep_unwm_body["fingerprint_extraction"]["page_geometric_state"] == "NOT_PRESENT", rep_unwm_body
        assert rep_unwm_body["fingerprint_extraction"]["question_geometric_state"] != "VERIFIED", rep_unwm_body
        assert rep_unwm_body["fingerprint_extraction"]["question_image_state"] != "VERIFIED", rep_unwm_body
        blank_ctrl = np.full((600, 900, 3), 252, dtype=np.uint8)
        cv2.putText(blank_ctrl, "UNWATERMARKED CONTROL", (120, 300), cv2.FONT_HERSHEY_SIMPLEX, 1.0, (25, 25, 25), 2)
        rep_blank_ctrl = run_forensic_trace("s9_blank_ctrl.png", _bgr_to_png_bytes(blank_ctrl), db_path=db_path, persist=True)
        assert rep_blank_ctrl["verification_status"] == "UNIDENTIFIED", rep_blank_ctrl

        # Case 9.8: Supplied real forensic images regression log (if present in local storage; explicit SKIP if absent)
        base_dir = os.path.dirname(os.path.abspath(__file__))
        for sup_label, sup_rel in (
            ("img1_Q2_top_cut", os.path.join("forensic_storage", "INV-130DBA32E3ED", "img1_Q2_top_cut.png")),
            ("img2_Q1_under_section", os.path.join("forensic_storage", "INV-3C4CBDD3CA93", "img2_Q1_under_section.png")),
            ("WhatsApp_Image", os.path.join("forensic_storage", "INV-87E9E73832F7", "WhatsApp_Image.jpeg")),
        ):
            sup_path = os.path.join(base_dir, sup_rel)
            if os.path.isfile(sup_path):
                with open(sup_path, "rb") as sf:
                    sup_rep = run_forensic_trace(os.path.basename(sup_path), sf.read(), enable_experimental_text=True, db_path=db_path, persist=False)
                se = sup_rep["fingerprint_extraction"]
                assert sup_rep["verification_status"] in ("UNIDENTIFIED", "PROBABLE_MATCH", "VERIFIED"), sup_rep
                if sup_label == "WhatsApp_Image":
                    assert se["page_geometric_state"] != "VERIFIED" and se["question_image_state"] != "VERIFIED"
                print(f"    [SUPPLIED {sup_label}] status={sup_rep['verification_status']} pgeo={se['page_geometric_state']} ({se.get('page_border_diagnosis')}) qgeo={se['question_geometric_state']} qimg={se.get('question_image_state')}")
            else:
                print(f"    [SKIP] Supplied fixture missing: {sup_rel}")

        print("  [PASS] Step [9] Layer 2B QIMG, PGEO Diagnosis, Dim Mobile Photo, NO_BORDER, & Supplied Regression passed!")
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
