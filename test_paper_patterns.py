"""
Verification suite for VPPCOE&VA Internal Assessment (20M) & End-Semester (80M)
Paper Pattern & Preview extensions:
- exam_metadata extensions (course_code, division, exam_date, time_slot, instructions_heading,
  show_question_paper_code_label, document_control_code, center_watermark_base64 <= 150 KB)
- layout_options extensions (sub_question_label_style LOWER_PAREN vs UPPER_SPLIT_COL,
  bl_display_format L_PREFIX vs NUMERIC, and "BL" column header)
- 3 section block_type modes (SUB_QUESTIONS, SINGLE_QUESTION, SHORT_NOTE_GROUP)
- RAM-only PDF generation + full 3-layer forensic watermark survival validation.
"""

import base64
import copy
import io
import json
import os
import tempfile
import unittest
from PIL import Image
import fitz

# Isolate tests from remote Supabase and configure deterministic test secrets
from tests.offline_guard import enforce_offline_env
enforce_offline_env()

import pattern_schema
import job_spec
from fingerprinting import fingerprint_registry, pdf_embedder
from station_agent import job_verify, paper_builder


def _make_png_uri(width: int = 160, height: int = 160, rgba: bool = False) -> str:
    mode = "RGBA" if rgba else "RGB"
    color = (30, 64, 175, 180) if rgba else (30, 64, 175)
    img = Image.new(mode, (width, height), color=color)
    bio = io.BytesIO()
    img.save(bio, format="PNG")
    return "data:image/png;base64," + base64.b64encode(bio.getvalue()).decode("ascii")


def _make_questions(count: int) -> list:
    return [
        {
            "qid": f"Q-{i + 1}",
            "text": f"Discuss architectural verification step #{i + 1} with suitable diagrams.",
            "difficulty": "medium",
            "marks": 5,
            "co_mapping": f"CO{(i % 4) + 1}",
            "bloom_level": f"L{(i % 6) + 1}",
        }
        for i in range(count)
    ]


class TestPaperPatternsVPPCOE(unittest.TestCase):
    def test_01_ia_20m_and_endsem_80m_system_presets(self):
        presets = {p["pattern_id"]: p for p in pattern_schema.get_system_presets()}
        self.assertIn("pat_ia_20m", presets)
        self.assertIn("pat_endsem_80m", presets)
        self.assertIn("pat_midterm_30m", presets)

        # IA-20M preset checks
        ia = pattern_schema.PaperPatternBlueprint.model_validate(presets["pat_ia_20m"])
        self.assertEqual(ia.exam_metadata.instructions_heading, "N.B.:")
        self.assertEqual(ia.exam_metadata.division, "A/B")
        self.assertEqual(ia.exam_metadata.course_code, "CHC701")
        self.assertEqual(ia.layout_options.sub_question_label_style, "LOWER_PAREN")
        self.assertEqual(ia.layout_options.bl_display_format, "NUMERIC")
        self.assertEqual([s.block_type for s in ia.sections], [
            "SUB_QUESTIONS",
            "SINGLE_QUESTION",
            "SINGLE_QUESTION",
            "SINGLE_QUESTION",
            "SHORT_NOTE_GROUP",
        ])
        # Slots: Q1(3) + Q2(1) + Q3(1) + Q4(1) + Q5(2 short notes) = 8
        self.assertEqual(pattern_schema.total_subquestions(ia), 8)

        # End-Sem 80M preset checks
        es = pattern_schema.PaperPatternBlueprint.model_validate(presets["pat_endsem_80m"])
        self.assertEqual(es.exam_metadata.instructions_heading, "Note :-")
        self.assertTrue(es.exam_metadata.show_question_paper_code_label)
        self.assertTrue(es.exam_metadata.document_control_code)
        self.assertEqual(es.layout_options.sub_question_label_style, "UPPER_SPLIT_COL")
        self.assertEqual(es.layout_options.bl_display_format, "L_PREFIX")
        self.assertEqual(es.sections[0].attempt_rule, "Solve any four")
        # Slots: Q1(5) + Q2..Q5(3*4=12) = 17
        self.assertEqual(pattern_schema.total_subquestions(es), 17)

    def test_02_center_watermark_150kb_guard(self):
        ia = copy.deepcopy(pattern_schema.get_system_presets()[0])
        ia["exam_metadata"]["center_watermark_base64"] = _make_png_uri(120, 120, rgba=True)
        validated = pattern_schema.PaperPatternBlueprint.model_validate(ia)
        self.assertIsNotNone(validated.exam_metadata.center_watermark_base64)

        oversized = "data:image/png;base64," + base64.b64encode(os.urandom(160 * 1024)).decode("ascii")
        ia_bad = copy.deepcopy(ia)
        ia_bad["exam_metadata"]["center_watermark_base64"] = oversized
        with self.assertRaises(Exception):
            pattern_schema.PaperPatternBlueprint.model_validate(ia_bad)

    def test_03_render_ia_20m_pdf_and_watermark_extraction(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmpdir:
            db_path = os.path.join(tmpdir, "fp_ia.db")
            ia = copy.deepcopy(pattern_schema.get_system_presets()[0])
            ia["exam_metadata"]["center_watermark_base64"] = _make_png_uri(140, 140, rgba=True)

            bundle = fingerprint_registry.get_or_create_batch_for_print(
                job_id="JOB-VPP-IA-20M",
                copies_requested=1,
                printer_id="PRN-IA",
                operator_id="op_ia",
                db_path=db_path,
            )
            questions = _make_questions(8)
            job_payload = {
                "job_id": "JOB-VPP-IA-20M",
                "copies": 1,
                "blueprint": ia,
                "layout_options": ia["layout_options"],
                "sections": ia["sections"],
            }
            pdf_buf, _, report = pdf_embedder.build_and_embed_exam_pdf_in_memory(
                job_payload,
                questions,
                canonical_payload=bundle["fingerprint"]["canonical_payload"],
                hmac_hex=bundle["hmac"],
                enable_text_watermark=False,
                validate_extraction=True,
            )
            self.assertTrue(report.get("valid"), f"Watermark extraction failed on IA-20M: {report}")

            doc = fitz.open(stream=bytes(pdf_buf), filetype="pdf")
            try:
                text = "\n".join(p.get_text("text") for p in doc)
                self.assertIn("N.B.:", text)
                self.assertIn("CHC701", text)
                self.assertIn("Div: A/B", text)
                self.assertIn("BL", text)
                self.assertIn("Write short note on anyone:", text)
                self.assertIn("1) Discuss", text)
                self.assertIn("2) Discuss", text)
                # NUMERIC BL format should NOT show "L1" / "L2" in table cells
                self.assertNotIn("L1", text)
                # Verify center watermark PNG image exists strictly inside center safe bounds
                mm_per_pt = 25.4 / 72.0
                imgs = doc[0].get_images(full=True)
                rects_mm = []
                for info in imgs:
                    for r in doc[0].get_image_rects(info[0]):
                        rects_mm.append((r.x0 * mm_per_pt, r.y0 * mm_per_pt, r.x1 * mm_per_pt, r.y1 * mm_per_pt))
                center_rects = [rc for rc in rects_mm if rc[0] >= 40.0 and rc[1] >= 70.0 and rc[3] <= 230.0]
                self.assertTrue(center_rects, f"Expected centered emblem inside safe content box, got {rects_mm}")
            finally:
                doc.close()
            pdf_buf[:] = b"\x00" * len(pdf_buf)

    def test_04_render_endsem_80m_upper_split_col_and_iso_footer(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmpdir:
            db_path = os.path.join(tmpdir, "fp_es.db")
            es = copy.deepcopy([p for p in pattern_schema.get_system_presets() if p["pattern_id"] == "pat_endsem_80m"][0])

            bundle = fingerprint_registry.get_or_create_batch_for_print(
                job_id="JOB-VPP-ENDSEM-80M",
                copies_requested=1,
                printer_id="PRN-ES",
                operator_id="op_es",
                db_path=db_path,
            )
            questions = _make_questions(17)
            job_payload = {
                "job_id": "JOB-VPP-ENDSEM-80M",
                "copies": 1,
                "blueprint": es,
                "layout_options": es["layout_options"],
                "sections": es["sections"],
            }
            pdf_buf, _, report = pdf_embedder.build_and_embed_exam_pdf_in_memory(
                job_payload,
                questions,
                canonical_payload=bundle["fingerprint"]["canonical_payload"],
                hmac_hex=bundle["hmac"],
                enable_text_watermark=False,
                validate_extraction=True,
            )
            self.assertTrue(report.get("valid"), f"Watermark extraction failed on EndSem-80M: {report}")

            doc = fitz.open(stream=bytes(pdf_buf), filetype="pdf")
            try:
                text_p0 = doc[0].get_text("text")
                text_all = "\n".join(p.get_text("text") for p in doc)
                self.assertIn("Note :-", text_p0)
                self.assertIn("ILO7013", text_p0)
                self.assertIn("Solve any four", text_p0)
                self.assertIn("BL", text_p0)
                self.assertIn("L1", text_all)
                self.assertIn("Question Paper Code", text_p0)
                self.assertIn("VPPCOE&VA-DM-ES-FF-34-00-29/12/23", text_p0)

                # Confirm ISO footer words sit strictly above bottom watermark band (y < 277.4mm)
                mm_per_pt = 25.4 / 72.0
                for w in doc[0].get_text("words"):
                    if "VPPCOE&VA-DM-ES-FF" in w[4]:
                        y1_mm = w[3] * mm_per_pt
                        self.assertLess(y1_mm, 277.0, f"Footer ISO code overlaps bottom watermark band: y1={y1_mm:.2f}mm")
            finally:
                doc.close()
            pdf_buf[:] = b"\x00" * len(pdf_buf)

    def test_05_signed_job_spec_and_job_verify_block_counts(self):
        ia = copy.deepcopy(pattern_schema.get_system_presets()[0])
        signing_key = os.environ["JOB_SIGNING_KEY"]
        signed = job_spec.create_signed_job({
            "exam_title": "IA-I TEST SIGNED",
            "copies": 1,
            "blueprint": ia,
            "sections": ia["sections"],
            "difficulty_quota": pattern_schema.derive_difficulty_quota(ia),
        }, signing_key)
        self.assertEqual(signed["total_questions"], 8)
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmpdir:
            jpath = os.path.join(tmpdir, "print_job.json")
            with open(jpath, "w", encoding="utf-8") as fh:
                json.dump(signed, fh)
            verified = job_verify.load_and_verify_job(tmpdir)
            self.assertEqual(verified["total_questions"], 8)

    def test_06_blank_institute_title_and_editable_max_marks(self):
        ia = copy.deepcopy(pattern_schema.get_system_presets()[0])
        ia["header_photo_base64"] = _make_png_uri(240, 44)
        ia["exam_metadata"]["institute_name"] = ""
        ia["exam_metadata"]["exam_title"] = ""
        ia["exam_metadata"]["max_marks"] = 45

        validated = pattern_schema.PaperPatternBlueprint.model_validate(ia)
        self.assertEqual(validated.exam_metadata.institute_name, "")
        self.assertEqual(validated.exam_metadata.exam_title, "")
        self.assertEqual(validated.exam_metadata.max_marks, 45)

        questions = _make_questions(8)
        job_payload = {
            "job_id": "JOB-BLANK-HDR",
            "copies": 1,
            "blueprint": validated.model_dump(),
            "layout_options": ia["layout_options"],
            "header_photo_base64": ia["header_photo_base64"],
            "sections": ia["sections"],
        }
        pdf_buf = paper_builder.build_exam_pdf_in_memory(job_payload, questions)
        doc = fitz.open(stream=bytes(pdf_buf), filetype="pdf")
        try:
            text_p0 = doc[0].get_text("text")
            self.assertNotIn("VASANTDADA", text_p0)
            self.assertNotIn("INTERNAL ASSESSMENT", text_p0)
            self.assertIn("Max Marks: 45", text_p0)
        finally:
            doc.close()
        pdf_buf[:] = b"\x00" * len(pdf_buf)

        # Also confirm non-empty long institute/title wraps strictly left of QR box (x1 <= 167mm)
        ia_long = copy.deepcopy(pattern_schema.get_system_presets()[0])
        ia_long["exam_metadata"]["institute_name"] = "VERY LONG AUTONOMOUS INSTITUTE OF POST QUANTUM CRYPTOGRAPHY AND ENGINEERING"
        validated_long = pattern_schema.PaperPatternBlueprint.model_validate(ia_long)
        pdf_buf2 = paper_builder.build_exam_pdf_in_memory(
            {
                "job_id": "JOB-QR-BOUND",
                "copies": 1,
                "blueprint": validated_long.model_dump(),
                "layout_options": ia_long["layout_options"],
                "sections": ia_long["sections"],
            },
            questions,
        )
        doc2 = fitz.open(stream=bytes(pdf_buf2), filetype="pdf")
        try:
            mm_per_pt = 25.4 / 72.0
            for w in doc2[0].get_text("words"):
                if "CRYPTOGRAPHY" in w[4] or "AUTONOMOUS" in w[4]:
                    x1_mm = w[2] * mm_per_pt
                    self.assertLessEqual(x1_mm, 168.0, f"Header text word '{w[4]}' entered QR x-zone: x1={x1_mm:.2f}mm")
        finally:
            doc2.close()
        pdf_buf2[:] = b"\x00" * len(pdf_buf2)

    def test_07_e2e_job_sign_selection_ram_pdf_no_legacy_fallback(self):
        from kyber_py.ml_kem import ML_KEM_768
        from encryption_engine import crypto_core
        from station_agent import selection
        import server

        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmpdir:
            orig_db = server.VAULT_DB_PATH
            orig_missing = dict(server._RBAC_SUPABASE_TABLES_MISSING)
            orig_sb = server._create_supabase_client
            server.VAULT_DB_PATH = os.path.join(tmpdir, "e2e_vault.db")
            server._RBAC_SUPABASE_TABLES_MISSING["print_jobs"] = True
            server._create_supabase_client = lambda: None
            try:
                ia = copy.deepcopy(pattern_schema.get_system_presets()[0])  # 5 blocks, 8 slots, Max Marks: 20, SHORT_NOTE_GROUP at Q.5
                ia["header_photo_base64"] = _make_png_uri(260, 46)
                ia["layout_options"]["border_style"] = "TABLE_GRID"
                ia["layout_options"]["show_co_column"] = True
                ia["layout_options"]["show_blooms_column"] = True

                signing_key = os.environ["JOB_SIGNING_KEY"]
                quota = pattern_schema.derive_difficulty_quota(ia)
                signed_job = job_spec.create_signed_queue_job({
                    "job_id": "JOB-E2E-PATTERN-IA",
                    "exam_title": ia["exam_metadata"]["exam_title"],
                    "topics": ["PatternE2E"],
                    "total_questions": pattern_schema.total_subquestions(ia),
                    "difficulty_quota": quota,
                    "copies": 1,
                    "assigned_operator": "op_e2e",
                    "pattern_blueprint": ia,
                }, signing_key=signing_key)
                self.assertIn("pattern_blueprint", signed_job)

                # Simulate DB insert + deserialize roundtrip with blueprint preservation
                server._db_insert_print_job(signed_job)
                # Simulate remote row returning WITHOUT blueprint_json column (must still recover from local SQLite)
                stripped_row = {k: v for k, v in signed_job.items() if k not in ("blueprint", "pattern_blueprint", "blueprint_json")}
                deserialized = server._deserialize_print_job(stripped_row)
                self.assertTrue(deserialized["signature_valid"])
                self.assertIsNotNone(deserialized.get("pattern_blueprint"))

                resolved_bp = server.resolve_job_blueprint(deserialized, subject_hint="PatternE2E", allow_subject_fallback=False)
                self.assertIsNotNone(resolved_bp)

                # Encrypt 10 vault rows, run [check Noise] selection, decrypt in RAM
                pk, sk = ML_KEM_768.keygen()
                sk_buf = bytearray(sk)
                vault_rows = []
                for idx in range(10):
                    tier = "easy" if idx < 3 else ("medium" if idx < 8 else "hard")
                    vault_rows.append(crypto_core.encrypt_question({
                        "qid": idx + 1,
                        "topic": "PatternE2E",
                        "difficulty": tier,
                        "text": f"Analyze zero-trust protocol step #{idx + 1}.",
                    }, pk))

                selected_records, _, _ = selection.select_stratified_with_telemetry(
                    all_vault_rows=vault_rows,
                    sections=pattern_schema.pattern_to_job_sections(resolved_bp, default_topic="PatternE2E"),
                    difficulty_quota=deserialized["difficulty_quota"],
                    key_serial="OP-op_e2e",
                    job_id=deserialized["job_id"],
                    assigned_operator="op_e2e",
                    emit_shortfall_audit=False,
                    pattern_blueprint=resolved_bp,
                )
                decrypted_questions = [
                    {
                        "qid": r["qid"],
                        "text": crypto_core.decrypt_question(r, sk_buf),
                        "difficulty": r["difficulty"],
                        "marks": 5,
                        "bloom_level": f"L{(i % 6) + 1}",
                        "co_mapping": f"CO{(i % 4) + 1}",
                    }
                    for i, r in enumerate(selected_records)
                ]
                crypto_core.scrub_bytearray(sk_buf)

                bundle = fingerprint_registry.get_or_create_batch_for_print(
                    job_id=deserialized["job_id"],
                    copies_requested=1,
                    printer_id="E2E-PRN",
                    operator_id="op_e2e",
                    db_path=os.path.join(tmpdir, "e2e_fp.db"),
                )
                pdf_job = {
                    "job_id": deserialized["job_id"],
                    "copies": 1,
                    "blueprint": resolved_bp,
                    "pattern_blueprint": resolved_bp,
                    "layout_options": resolved_bp["layout_options"],
                    "header_photo_base64": resolved_bp["header_photo_base64"],
                    "sections": resolved_bp["sections"],
                }
                pdf_buf, _, report = pdf_embedder.build_and_embed_exam_pdf_in_memory(
                    pdf_job,
                    decrypted_questions,
                    canonical_payload=bundle["fingerprint"]["canonical_payload"],
                    hmac_hex=bundle["hmac"],
                    enable_text_watermark=False,
                    validate_extraction=True,
                )
                self.assertTrue(report.get("valid"), f"Forensic watermark check failed: {report}")

                doc = fitz.open(stream=bytes(pdf_buf), filetype="pdf")
                try:
                    text = "\n".join(p.get_text("text") for p in doc)
                    self.assertNotIn("SECTION - I", text)
                    self.assertNotIn("Max Marks: 29", text)
                    self.assertIn("Max Marks: 20", text)
                    self.assertIn("N.B.:", text)
                    self.assertIn("Write short note on anyone:", text)
                    self.assertIn("CO", text)
                    self.assertIn("BL", text)
                    imgs = doc[0].get_images(full=True)
                    self.assertGreaterEqual(len(imgs), 2, "Expected both header photo and forensic QR image XObjects")
                finally:
                    doc.close()
                pdf_buf[:] = b"\x00" * len(pdf_buf)
            finally:
                server.VAULT_DB_PATH = orig_db
                server._RBAC_SUPABASE_TABLES_MISSING.clear()
                server._RBAC_SUPABASE_TABLES_MISSING.update(orig_missing)
                server._create_supabase_client = orig_sb

    def test_08_short_note_classification_envelope_and_guard(self):
        import json
        import question_classifier as qc
        from encryption_engine import crypto_core
        from kyber_py.ml_kem import ML_KEM_768
        from station_agent import selection

        # Auto-classification heuristics
        self.assertEqual(qc.classify_short_note_type("Write a short note on Deadlock prevention", marks=5), "short_note")
        self.assertEqual(qc.classify_short_note_type("Define Normalization.", marks=5), "short_note")
        self.assertEqual(
            qc.classify_short_note_type(
                "Explain the three-phase commit protocol in detail. Compare its message complexity with two-phase commit. Also draw a state transition diagram showing coordinator recovery steps.",
                marks=10,
            ),
            "standard",
        )
        self.assertEqual(
            qc.classify_short_note_type("Compare TCP and UDP.\na) State header sizes.\nb) Discuss congestion control.", marks=5),
            "standard",
        )

        # Encrypted JSON envelope round-trip with intact AAD + legacy backwards compatibility
        pk, sk = ML_KEM_768.keygen()
        enc = crypto_core.encrypt_question(
            {
                "qid": 501,
                "topic": "ShortNoteTest",
                "difficulty": "medium",
                "text": json.dumps({"text": "Write a short note on MapReduce.", "question_type": "short_note"}),
            },
            pk,
        )
        pt_raw = crypto_core.decrypt_question(enc, sk)
        pt_text, qt_tag = selection.unpack_decrypted_question_payload(pt_raw)
        self.assertEqual(pt_text, "Write a short note on MapReduce.")
        self.assertEqual(qt_tag, "short_note")

        legacy_text, legacy_qt = selection.unpack_decrypted_question_payload("Legacy raw prompt string")
        self.assertEqual(legacy_text, "Legacy raw prompt string")
        self.assertIsNone(legacy_qt)

        # Universal Q.1..Q.n SHORT_NOTE_GROUP enforcement (here Q.1 and Q.3 both SHORT_NOTE_GROUP, Q.2 is 10M long)
        custom_bp = {
            "sections": [
                {"id": "s1", "question_no": "Q.1", "block_type": "SHORT_NOTE_GROUP", "allocated_marks": 5, "short_note_count": 2},
                {"id": "s2", "question_no": "Q.2", "block_type": "SINGLE_QUESTION", "allocated_marks": 10},
                {"id": "s3", "question_no": "Q.3", "block_type": "SHORT_NOTE_GROUP", "allocated_marks": 5, "short_note_count": 1},
            ]
        }
        long_text_a = "Design a normalized relational schema for a hospital billing and patient monitoring platform. Explain Boyce-Codd normal form violations and decomposition steps in full detail."
        long_text_b = "Derive the Backpropagation gradient update equations for a multi-layer perceptron. Explain vanishing gradients and batch normalization mathematically with worked examples."
        pool = [
            {"qid": 1, "question": long_text_a, "difficulty": "medium", "question_type": "standard"},
            {"qid": 2, "question": "Define ACID properties.", "difficulty": "easy", "question_type": "short_note"},
            {"qid": 3, "question": long_text_b, "difficulty": "hard", "question_type": "standard"},
            {"qid": 4, "question": "Write a short note on Star Schema.", "difficulty": "medium", "question_type": "short_note"},
            {"qid": 5, "question": "State CAP theorem.", "difficulty": "medium", "question_type": "short_note"},
        ]
        ordered = selection.partition_and_assign_blueprint_slots(pool, pattern_blueprint=custom_bp)
        self.assertEqual(len(ordered), 4)
        # Q.1 (idx 0,1) and Q.3 (idx 3) MUST be short notes only
        self.assertEqual(ordered[0]["question_type"], "short_note")
        self.assertEqual(ordered[1]["question_type"], "short_note")
        self.assertEqual(ordered[3]["question_type"], "short_note")
        # Q.2 (10M slot at idx 2) MUST prefer standard long analytical question
        self.assertEqual(ordered[2]["question_type"], "standard")

        # Fail closed when short_note_pool is insufficient
        insufficient_pool = [p for p in pool if p["question_type"] != "short_note"][:3] + [pool[1]]
        with self.assertRaises(selection.ShortNoteShortfallError) as ctx:
            selection.partition_and_assign_blueprint_slots(insufficient_pool, pattern_blueprint=custom_bp)
        self.assertIn("Insufficient Short Note questions in Vault", str(ctx.exception))

    def test_09_side_by_side_header_and_qr_watermark_extraction(self):
        import io
        import base64
        import fitz
        from PIL import Image
        import pattern_schema
        from fingerprinting import pdf_embedder

        img = Image.new("RGB", (500, 110), color=(30, 58, 138))
        bio = io.BytesIO()
        img.save(bio, format="PNG")
        hdr_b64 = "data:image/png;base64," + base64.b64encode(bio.getvalue()).decode("ascii")

        bp = copy.deepcopy({p["pattern_id"]: p for p in pattern_schema.get_system_presets()}["pat_ia_20m"])
        bp["header_photo_base64"] = hdr_b64
        job = {
            "job_id": "JOB-HDR-SIDE-01",
            "exam_title": bp["exam_metadata"]["exam_title"],
            "copies": 1,
            "blueprint": bp,
            "pattern_blueprint": bp,
            "header_photo_base64": hdr_b64,
            "sections": bp["sections"],
        }
        qs = [
            {"qid": i + 1, "text": f"Short prompt {i + 1}", "difficulty": "medium", "marks": 2, "co_mapping": "CO1", "bloom_level": "L2"}
            for i in range(8)
        ]
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmpdir:
            db_path = os.path.join(tmpdir, "fp_hdr.db")
            bundle = fingerprint_registry.get_or_create_batch_for_print(
                job_id="JOB-HDR-SIDE-01",
                copies_requested=1,
                printer_id="PRN-HDR",
                operator_id="op_hdr",
                db_path=db_path,
            )
            pdf_buf, _, report = pdf_embedder.build_and_embed_exam_pdf_in_memory(
                job,
                qs,
                canonical_payload=bundle["fingerprint"]["canonical_payload"],
                hmac_hex=bundle["hmac"],
                enable_text_watermark=False,
                validate_extraction=True,
            )
            self.assertTrue(report.get("valid"), f"Extraction validation failed: {report}")
            doc = fitz.open(stream=bytes(pdf_buf), filetype="pdf")
            try:
                page0 = doc[0]
                mm_per_pt = 25.4 / 72.0
                imgs = page0.get_images(full=True)
                rects = []
                for info in imgs:
                    for r in page0.get_image_rects(info[0]):
                        rects.append((r.x0 * mm_per_pt, r.y0 * mm_per_pt, r.x1 * mm_per_pt, r.y1 * mm_per_pt))
                side_hdrs = [rc for rc in rects if rc[0] >= 14.5 and rc[2] <= 168.5 and rc[1] >= 2.8 and rc[3] <= 24.5]
                self.assertTrue(side_hdrs, f"Expected side-by-side header in [15..168mm, 3..24.5mm], got {rects}")
                # Confirm exam title starts below 26mm (after max(qr_y1, hdr_bot) + 8pt)
                blocks = [b for b in page0.get_text("blocks") if b[4].strip() and b[1] * mm_per_pt < 260]
                min_text_y_mm = min(b[1] * mm_per_pt for b in blocks)
                self.assertGreaterEqual(min_text_y_mm, 26.0, f"Title text started too high ({min_text_y_mm}mm), rects={rects}")
            finally:
                doc.close()
            pdf_buf[:] = b"\x00" * len(pdf_buf)

    def test_10_operator_queue_estimates_preflight_and_422_guard(self):
        import json
        import sqlite3
        import tempfile
        from fastapi.testclient import TestClient
        from kyber_py.ml_kem import ML_KEM_768
        from encryption_engine import crypto_core
        from station_agent import paper_builder
        import pattern_schema
        import server

        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmpdir:
            orig_db = server.VAULT_DB_PATH
            orig_missing = dict(server._RBAC_SUPABASE_TABLES_MISSING)
            orig_fetch = server._fetch_vault_ciphertext_rows_in_ram
            orig_stock = server.validate_vault_stock_for_quota
            orig_sb = server._create_supabase_client

            server.VAULT_DB_PATH = os.path.join(tmpdir, "vault_preflight.db")
            server._RBAC_SUPABASE_TABLES_MISSING["print_operators"] = True
            server._RBAC_SUPABASE_TABLES_MISSING["print_jobs"] = True
            server._create_supabase_client = lambda: None
            server.validate_vault_stock_for_quota = lambda quota, topics=None: None

            pk, sk = ML_KEM_768.keygen()
            sk_buf = bytearray(sk)

            long_text = (
                "Analyze the distributed consensus guarantees of Raft under network partitions. "
                "Contrast leader election safety with Paxos quorum intersections in multi-region clusters. "
                "Derive exact failover latencies across five replicas."
            )
            mixed_rows = []
            only_long_rows = []
            for idx in range(10):
                tier = "easy" if idx < 3 else ("medium" if idx < 8 else "hard")
                is_sn = idx < 3
                sn_payload = json.dumps({"text": f"Write a short note on Raft term #{idx + 1}.", "question_type": "short_note"})
                std_payload = json.dumps({"text": f"{long_text} Variant #{idx + 1}.", "question_type": "standard"})
                mixed_rows.append(
                    crypto_core.encrypt_question(
                        {"qid": idx + 1, "topic": "PreflightSubj", "difficulty": tier, "text": sn_payload if is_sn else std_payload},
                        pk,
                    )
                )
                only_long_rows.append(
                    crypto_core.encrypt_question(
                        {"qid": idx + 101, "topic": "PreflightSubj", "difficulty": tier, "text": std_payload},
                        pk,
                    )
                )

            current_rows = {"data": list(mixed_rows)}
            server._fetch_vault_ciphertext_rows_in_ram = lambda: list(current_rows["data"])

            try:
                client = TestClient(server.app)
                from tests.offline_guard import make_coe_headers
                coe_hdr = make_coe_headers(server)
                r_op = client.post("/admin/operators", headers=coe_hdr, json={"username": "op_pre", "full_name": "Op Pre", "password": "pw123"})
                self.assertEqual(r_op.status_code, 200)
                from tests.offline_guard import store_test_operator_wrapped_key
                store_test_operator_wrapped_key(server.VAULT_DB_PATH, "op_pre", sk_buf, "pw123")

                r_login = client.post("/api/v1/operator/login", json={"username": "op_pre", "password": "pw123"})
                self.assertEqual(r_login.status_code, 200)
                op_hdr = {"Authorization": f"Bearer {r_login.json()['access_token']}"}

                bp = copy.deepcopy({p["pattern_id"]: p for p in pattern_schema.get_system_presets()}["pat_ia_20m"])
                r_job = client.post(
                    "/admin/print-jobs",
                    headers=coe_hdr,
                    json={
                        "exam_title": "Preflight IA Test",
                        "topics": ["PreflightSubj"],
                        "total_questions": 8,
                        "difficulty_quota": {"easy": 2, "medium": 5, "hard": 1},
                        "copies": 5,
                        "assigned_operator": "op_pre",
                        "pattern_id": bp["pattern_id"],
                        "blueprint": bp,
                        "pattern_blueprint": bp,
                    },
                )
                self.assertEqual(r_job.status_code, 200, r_job.text)
                job_id = r_job.json()["job_id"]

                # 1. GET /api/v1/operator/jobs includes estimates
                r_jobs = client.get("/api/v1/operator/jobs", headers=op_hdr)
                self.assertEqual(r_jobs.status_code, 200)
                job_entry = next(j for j in r_jobs.json()["jobs"] if j["job_id"] == job_id)
                self.assertGreaterEqual(job_entry["estimated_pages_per_copy"], 1)
                self.assertEqual(job_entry["estimated_total_sheets"], job_entry["estimated_pages_per_copy"] * 5)

                # 2. POST /preflight returns exact JSON metrics, leaves status pending, writes no disk PDF
                out_pdf_path = server._resolve_safe_out_pdf_path(job_id)
                if os.path.exists(out_pdf_path):
                    os.remove(out_pdf_path)

                from station_agent import api as station_api
                station_client = TestClient(station_api.station_app)
                r_pre = station_client.post(f"/api/v1/operator/jobs/{job_id}/preflight", headers=op_hdr, json={"password": "pw123"})
                self.assertEqual(r_pre.status_code, 200, r_pre.text)
                pre_data = r_pre.json()
                self.assertEqual(pre_data["job_id"], job_id)
                self.assertEqual(pre_data["copies"], 5)
                self.assertEqual(pre_data["paper_size"], "A4")
                self.assertGreaterEqual(pre_data["pages_per_copy"], 1)
                self.assertEqual(pre_data["total_pages_single_sided"], pre_data["pages_per_copy"] * 5)
                self.assertEqual(
                    pre_data["has_odd_page_warning"],
                    (pre_data["pages_per_copy"] % 2 == 1),
                )
                self.assertFalse(os.path.exists(out_pdf_path), "Preflight must NEVER write PDF to disk")

                r_jobs_after = client.get("/api/v1/operator/jobs", headers=op_hdr)
                self.assertEqual(next(j for j in r_jobs_after.json()["jobs"] if j["job_id"] == job_id)["status"], "pending")

                # 3. With zero short notes in vault, fail closed with HTTP 422
                current_rows["data"] = list(only_long_rows)
                r_pre_422 = station_client.post(f"/api/v1/operator/jobs/{job_id}/preflight", headers=op_hdr, json={"password": "pw123"})
                self.assertEqual(r_pre_422.status_code, 422, r_pre_422.text)
                self.assertIn("Insufficient Short Note questions", r_pre_422.text)

                r_print_422 = station_client.post(
                    f"/api/v1/operator/jobs/{job_id}/print",
                    headers=op_hdr,
                    json={"password": "pw123", "preview_only": True},
                )
                self.assertEqual(r_print_422.status_code, 422, r_print_422.text)
            finally:
                sk_buf[:] = b"\x00" * len(sk_buf)
                server.VAULT_DB_PATH = orig_db
                server._RBAC_SUPABASE_TABLES_MISSING.clear()
                server._RBAC_SUPABASE_TABLES_MISSING.update(orig_missing)
                server._fetch_vault_ciphertext_rows_in_ram = orig_fetch
                server.validate_vault_stock_for_quota = orig_stock
                server._create_supabase_client = orig_sb

    def test_11_clean_page_footer_and_optional_closing_text(self):
        import sqlite3
        from forensics.attribution_engine import run_forensic_trace

        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmpdir:
            db_path = os.path.join(tmpdir, "fp_footer.db")
            conn = sqlite3.connect(db_path)
            conn.execute("CREATE TABLE IF NOT EXISTS print_jobs (job_id TEXT PRIMARY KEY, exam_title TEXT)")
            conn.commit()
            conn.close()
            qs = _make_questions(8)

            # 1. Custom closing_text + forensic QR/geometric verification
            bp_custom = copy.deepcopy({p["pattern_id"]: p for p in pattern_schema.get_system_presets()}["pat_ia_20m"])
            bp_custom["exam_metadata"]["closing_text"] = "*** END OF QUESTION PAPER ***"
            validated_custom = pattern_schema.PaperPatternBlueprint.model_validate(bp_custom).model_dump()
            self.assertEqual(validated_custom["exam_metadata"]["closing_text"], "*** END OF QUESTION PAPER ***")

            bundle1 = fingerprint_registry.get_or_create_batch_for_print(
                job_id="JOB-CLEAN-FOOTER-01",
                copies_requested=1,
                printer_id="PRN-1",
                operator_id="op_1",
                db_path=db_path,
            )
            pdf_buf1, sha1, report1 = pdf_embedder.build_and_embed_exam_pdf_in_memory(
                {
                    "job_id": "JOB-CLEAN-FOOTER-01",
                    "copies": 1,
                    "blueprint": validated_custom,
                    "sections": validated_custom["sections"],
                },
                qs,
                canonical_payload=bundle1["fingerprint"]["canonical_payload"],
                hmac_hex=bundle1["hmac"],
                enable_text_watermark=False,
                validate_extraction=True,
            )
            self.assertTrue(report1.get("valid"), f"Watermark validation failed: {report1}")
            fingerprint_registry.update_fingerprint_pdf_hash(bundle1["fingerprint"]["fingerprint_id"], sha1, db_path=db_path)
            fingerprint_registry.mark_batch_attempt_result(
                bundle1["batch"]["batch_id"],
                bundle1["attempt"]["attempt_id"],
                success=True,
                copies_confirmed=1,
                db_path=db_path,
            )

            doc1 = fitz.open(stream=bytes(pdf_buf1), filetype="pdf")
            try:
                text1 = "\n".join(p.get_text("text") for p in doc1)
                self.assertIn("Page 1", text1)
                self.assertNotIn("| JOB-", text1)
                self.assertNotIn("| SecureStamp", text1)
                self.assertIn("*** END OF QUESTION PAPER ***", text1)
                self.assertNotIn("-- ALL THE BEST --", text1)
            finally:
                doc1.close()

            trace = run_forensic_trace("clean_footer.pdf", bytes(pdf_buf1), db_path=db_path, persist=False)
            self.assertEqual(trace.get("verification_status"), "VERIFIED", f"Forensic trace failed: {trace}")
            pdf_buf1[:] = b"\x00" * len(pdf_buf1)

            # 2. Blank closing_text ("") hides closing line cleanly
            bp_blank = copy.deepcopy({p["pattern_id"]: p for p in pattern_schema.get_system_presets()}["pat_ia_20m"])
            bp_blank["exam_metadata"]["closing_text"] = ""
            validated_blank = pattern_schema.PaperPatternBlueprint.model_validate(bp_blank).model_dump()
            self.assertEqual(validated_blank["exam_metadata"]["closing_text"], "")

            pdf_buf2 = paper_builder.build_exam_pdf_in_memory(
                {
                    "job_id": "JOB-CLEAN-FOOTER-02",
                    "copies": 1,
                    "blueprint": validated_blank,
                    "sections": validated_blank["sections"],
                },
                qs,
                reserve_fingerprint_zones=True,
            )
            doc2 = fitz.open(stream=bytes(pdf_buf2), filetype="pdf")
            try:
                text2 = "\n".join(p.get_text("text") for p in doc2)
                self.assertIn("Page 1", text2)
                self.assertNotIn("| JOB-", text2)
                self.assertNotIn("| SecureStamp", text2)
                self.assertNotIn("-- ALL THE BEST --", text2)
                self.assertNotIn("END OF QUESTION PAPER", text2)
            finally:
                doc2.close()
            pdf_buf2[:] = b"\x00" * len(pdf_buf2)

    def test_12_post_admin_print_jobs_preserves_blueprint_and_operator(self):
        import sqlite3
        from fastapi.testclient import TestClient
        import server

        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmpdir:
            orig_db = server.VAULT_DB_PATH
            orig_missing = dict(server._RBAC_SUPABASE_TABLES_MISSING)
            orig_stock = server.validate_vault_stock_for_quota
            orig_sb = server._create_supabase_client

            server.VAULT_DB_PATH = os.path.join(tmpdir, "vault_dispatch.db")
            server._RBAC_SUPABASE_TABLES_MISSING["print_operators"] = True
            server._RBAC_SUPABASE_TABLES_MISSING["print_jobs"] = True
            server._RBAC_SUPABASE_TABLES_MISSING["paper_patterns"] = True
            server.validate_vault_stock_for_quota = lambda quota, topics=None: None
            server._create_supabase_client = lambda: None

            try:
                client = TestClient(server.app)
                from tests.offline_guard import make_coe_headers
                coe_hdr = make_coe_headers(server)
                r_op = client.post(
                    "/admin/operators",
                    headers=coe_hdr,
                    json={"username": "op_dispatch", "full_name": "Dispatch Station", "password": "pw123"},
                )
                self.assertEqual(r_op.status_code, 200, r_op.text)

                bp = copy.deepcopy({p["pattern_id"]: p for p in pattern_schema.get_system_presets()}["pat_ia_20m"])
                r_job = client.post(
                    "/admin/print-jobs",
                    headers=coe_hdr,
                    json={
                        "subject": "CloudTestSubj",
                        "pattern_id": bp["pattern_id"],
                        "blueprint_json": bp,
                        "copies": 7,
                        "operator_id": "op_dispatch",
                        "total_questions": 8,
                        "difficulty_quota": {"easy": 2, "medium": 5, "hard": 1},
                        "topics": ["CloudTestSubj"],
                    },
                )
                self.assertEqual(r_job.status_code, 200, r_job.text)
                body = r_job.json()
                job = body.get("job") or {}
                self.assertEqual(job.get("assigned_operator"), "op_dispatch")
                self.assertEqual(job.get("copies"), 7)
                self.assertEqual(job.get("pattern_id"), bp["pattern_id"])
                self.assertEqual((job.get("pattern_blueprint") or {}).get("pattern_id"), bp["pattern_id"])

                r_list = client.get("/admin/print-jobs", headers=coe_hdr)
                self.assertEqual(r_list.status_code, 200, r_list.text)
                stored = next(j for j in r_list.json()["jobs"] if j["job_id"] == body["job_id"])
                self.assertEqual(stored["assigned_operator"], "op_dispatch")
                self.assertEqual(stored["copies"], 7)
                self.assertEqual(stored["pattern_id"], bp["pattern_id"])
                self.assertEqual((stored.get("pattern_blueprint") or {}).get("pattern_id"), bp["pattern_id"])
            finally:
                server.VAULT_DB_PATH = orig_db
                server._RBAC_SUPABASE_TABLES_MISSING.clear()
                server._RBAC_SUPABASE_TABLES_MISSING.update(orig_missing)
                server.validate_vault_stock_for_quota = orig_stock
                server._create_supabase_client = orig_sb

    def test_13_ram_pdf_watermark_safe_zones_and_custom_preset_crud(self):
        import base64
        import io
        from PIL import Image
        from fastapi.testclient import TestClient
        import server

        im = Image.new("RGB", (240, 44), color=(25, 55, 109))
        bio = io.BytesIO()
        im.save(bio, format="PNG")
        photo_uri = "data:image/png;base64," + base64.b64encode(bio.getvalue()).decode("ascii")

        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmpdir:
            db_path = os.path.join(tmpdir, "test_fp_merged.db")
            qs = _make_questions(8)
            for border_style, show_co, show_blooms in [
                ("TABLE_GRID", True, True),
                ("TABLE_GRID", False, True),
                ("NO_BORDER", False, False),
            ]:
                bp = copy.deepcopy(pattern_schema.get_system_presets()[0])
                bp["header_photo_base64"] = photo_uri
                bp["layout_options"] = {
                    "border_style": border_style,
                    "show_co_column": show_co,
                    "show_blooms_column": show_blooms,
                }
                job_id = f"JOB-FP-{border_style}-{int(show_co)}{int(show_blooms)}"
                bundle = fingerprint_registry.get_or_create_batch_for_print(
                    job_id=job_id,
                    copies_requested=1,
                    printer_id="TEST-PRN",
                    operator_id="op_test",
                    db_path=db_path,
                )
                pdf_buf, pdf_sha, report = pdf_embedder.build_and_embed_exam_pdf_in_memory(
                    {
                        "job_id": job_id,
                        "copies": 1,
                        "blueprint": bp,
                        "layout_options": bp["layout_options"],
                        "header_photo_base64": photo_uri,
                        "sections": bp["sections"],
                    },
                    qs,
                    canonical_payload=bundle["fingerprint"]["canonical_payload"],
                    hmac_hex=bundle["hmac"],
                    enable_text_watermark=False,
                    validate_extraction=True,
                )
                self.assertTrue(report.get("valid"), f"Fingerprint validation failed for {border_style}: {report}")
                self.assertEqual(len(pdf_sha), 64)
                doc = fitz.open(stream=bytes(pdf_buf), filetype="pdf")
                try:
                    page0 = doc[0]
                    mm_per_pt = 25.4 / 72.0
                    imgs = page0.get_images(full=True)
                    self.assertGreaterEqual(len(imgs), 2)
                    rects_mm = [
                        (r.x0 * mm_per_pt, r.y0 * mm_per_pt, r.x1 * mm_per_pt, r.y1 * mm_per_pt)
                        for info in imgs
                        for r in page0.get_image_rects(info[0])
                    ]
                    header_rects = [
                        rc for rc in rects_mm
                        if rc[0] >= 14.5 and rc[2] <= 168.5 and rc[1] >= 2.8 and rc[3] <= 24.5
                    ]
                    self.assertTrue(header_rects, f"Header photo must sit left of QR zone, got {rects_mm}")
                finally:
                    doc.close()
                pdf_buf[:] = b"\x00" * len(pdf_buf)

            orig_db = server.VAULT_DB_PATH
            orig_missing = dict(server._RBAC_SUPABASE_TABLES_MISSING)
            orig_stock = server.validate_vault_stock_for_quota
            orig_sb = server._create_supabase_client
            orig_preview = os.environ.get("ALLOW_TEST_PAPER_PREVIEW")
            server.VAULT_DB_PATH = os.path.join(tmpdir, "vault_presets.db")
            server._RBAC_SUPABASE_TABLES_MISSING["print_operators"] = True
            server._RBAC_SUPABASE_TABLES_MISSING["print_jobs"] = True
            server._RBAC_SUPABASE_TABLES_MISSING["paper_patterns"] = True
            server.validate_vault_stock_for_quota = lambda quota, topics=None: None
            server._create_supabase_client = lambda: None
            os.environ["ALLOW_TEST_PAPER_PREVIEW"] = "0"
            try:
                client = TestClient(server.app)
                from tests.offline_guard import make_coe_headers
                coe_hdr = make_coe_headers(server)
                custom_bp = copy.deepcopy(pattern_schema.get_system_presets()[0])
                custom_bp["pattern_id"] = "pat_custom_unit_test"
                custom_bp["name"] = "Unit Test Preset"
                custom_bp["is_system_preset"] = False
                custom_bp["header_photo_base64"] = photo_uri
                self.assertEqual(
                    client.post("/api/v1/blueprints/presets", headers=coe_hdr, json={"subject": "PatternTest", "blueprint": custom_bp}).status_code,
                    200,
                )
                self.assertEqual(client.delete("/api/v1/blueprints/presets/pat_ia_20m", headers=coe_hdr).status_code, 400)
                self.assertEqual(client.delete("/api/v1/blueprints/presets/pat_custom_unit_test", headers=coe_hdr).status_code, 200)
                self.assertFalse(client.get("/api/v1/papers/preview-status", headers=coe_hdr).json()["enabled"])
            finally:
                server.VAULT_DB_PATH = orig_db
                server._RBAC_SUPABASE_TABLES_MISSING.clear()
                server._RBAC_SUPABASE_TABLES_MISSING.update(orig_missing)
                server.validate_vault_stock_for_quota = orig_stock
                server._create_supabase_client = orig_sb
                if orig_preview is None:
                    os.environ.pop("ALLOW_TEST_PAPER_PREVIEW", None)
                else:
                    os.environ["ALLOW_TEST_PAPER_PREVIEW"] = orig_preview


if __name__ == "__main__":
    unittest.main(verbosity=2)
