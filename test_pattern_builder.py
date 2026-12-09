"""
End-to-End Acceptance Suite for COE Paper Pattern Builder, Presets,
RAM-Only Header Photo, Watermark Safe Zones, and Downstream Print Paths.
"""

import base64
import copy
import io
import os
import tempfile
import unittest
from PIL import Image
import fitz
from fastapi.testclient import TestClient

import pattern_schema
import job_spec
import server
from encryption_engine import crypto_core
from fingerprinting import fingerprint_registry, pdf_embedder
from edge_node import paper_builder, job_verify


def _make_sample_png_data_uri(width: int = 240, height: int = 44) -> str:
    img = Image.new("RGB", (width, height), color=(25, 55, 109))
    bio = io.BytesIO()
    img.save(bio, format="PNG")
    b64 = base64.b64encode(bio.getvalue()).decode("ascii")
    return f"data:image/png;base64,{b64}"


def _make_oversized_png_data_uri() -> str:
    raw = os.urandom(220 * 1024)
    return "data:image/png;base64," + base64.b64encode(raw).decode("ascii")


class TestPatternBuilderEndToEnd(unittest.TestCase):
    def test_01_system_presets_and_validation(self):
        presets = pattern_schema.get_system_presets()
        self.assertEqual(len(presets), 3)
        for p in presets:
            validated = pattern_schema.PaperPatternBlueprint.model_validate(p)
            q_cnt = pattern_schema.total_subquestions(validated)
            quota = pattern_schema.derive_difficulty_quota(validated)
            self.assertEqual(sum(quota.values()), q_cnt)
            self.assertGreater(len(pattern_schema.canonical_pattern_hash(validated)), 32)

        # Reject > 200 KB header photo
        bad = copy.deepcopy(presets[0])
        bad["header_photo_base64"] = _make_oversized_png_data_uri()
        with self.assertRaises(Exception):
            pattern_schema.PaperPatternBlueprint.model_validate(bad)

        # Reject difficulty distribution != 100%
        bad_pct = copy.deepcopy(presets[0])
        bad_pct["difficulty_distribution"] = {"easy_pct": 50, "medium_pct": 50, "hard_pct": 10}
        with self.assertRaises(Exception):
            pattern_schema.PaperPatternBlueprint.model_validate(bad_pct)

        # Legacy blueprint conversion
        legacy = {
            "subject": "Network Security",
            "difficulty_mix": {"Easy": 1, "Medium": 2, "Hard": 1},
            "sections": [
                {"section_id": "s1", "name": "Q.1", "has_subparts": True, "subparts": [{"label": "a", "marks": 5}]},
                {"section_id": "s2", "name": "Q.2", "total_questions": 3, "attempt_questions": 2, "marks_per_question": 5},
            ],
        }
        norm = pattern_schema.normalize_blueprint_payload(legacy, subject="Network Security")
        self.assertEqual(pattern_schema.total_subquestions(norm), 4)
        self.assertEqual(sum(norm["difficulty_distribution"].values()), 100)

    def test_02_ram_pdf_watermark_safe_zones_and_layout_modes(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmpdir:
            db_path = os.path.join(tmpdir, "test_fp.db")
            photo_uri = _make_sample_png_data_uri()

            for border_style, show_co, show_blooms in [
                ("TABLE_GRID", True, True),
                ("TABLE_GRID", True, False),
                ("TABLE_GRID", False, True),
                ("NO_BORDER", False, False),
            ]:
                bp = copy.deepcopy(pattern_schema.get_system_presets()[0])  # 7 sub-questions
                bp["header_photo_base64"] = photo_uri
                bp["layout_options"] = {
                    "border_style": border_style,
                    "show_co_column": show_co,
                    "show_blooms_column": show_blooms,
                }

                bundle = fingerprint_registry.get_or_create_batch_for_print(
                    job_id=f"JOB-FP-{border_style}-{int(show_co)}{int(show_blooms)}",
                    copies_requested=1,
                    printer_id="TEST-PRN",
                    operator_id="op_test",
                    db_path=db_path,
                )
                questions = [
                    {
                        "qid": f"Q-{i + 1}",
                        "text": f"Explain architectural principle #{i + 1} in distributed post-quantum security.",
                        "difficulty": "medium",
                        "marks": 5,
                        "co_mapping": f"CO{(i % 4) + 1}",
                        "bloom_level": f"L{(i % 6) + 1}",
                    }
                    for i in range(8)
                ]
                job_payload = {
                    "job_id": f"JOB-FP-{border_style}-{int(show_co)}{int(show_blooms)}",
                    "copies": 1,
                    "blueprint": bp,
                    "layout_options": bp["layout_options"],
                    "header_photo_base64": photo_uri,
                    "sections": bp["sections"],
                }
                pdf_buf, pdf_sha, report = pdf_embedder.build_and_embed_exam_pdf_in_memory(
                    job_payload,
                    questions,
                    canonical_payload=bundle["fingerprint"]["canonical_payload"],
                    hmac_hex=bundle["hmac"],
                    enable_text_watermark=False,
                    validate_extraction=True,
                )
                self.assertTrue(report.get("valid"), f"Fingerprint validation failed for {border_style}: {report}")
                self.assertEqual(len(pdf_sha), 64)

                # Inspect rendered PDF geometry & text
                doc = fitz.open(stream=bytes(pdf_buf), filetype="pdf")
                try:
                    page0 = doc[0]
                    text_all = page0.get_text("text")
                    if show_blooms:
                        if border_style == "TABLE_GRID":
                            self.assertIn("BL", text_all)
                        self.assertTrue("L1" in text_all or "L2" in text_all)
                    else:
                        self.assertNotIn("L1", text_all)
                    if show_co and border_style == "TABLE_GRID":
                        self.assertIn("CO1", text_all)
                    if not show_co:
                        self.assertNotIn("CO1", text_all)

                    # Verify header photo image rect does NOT overlap top-right QR zone (x: 171..192mm, y: 3..24mm)
                    mm_per_pt = 25.4 / 72.0
                    imgs = page0.get_images(full=True)
                    self.assertGreaterEqual(len(imgs), 2, "Expected both header photo and top-right QR image")
                    rects_mm = []
                    for info in imgs:
                        for r in page0.get_image_rects(info[0]):
                            rects_mm.append((r.x0 * mm_per_pt, r.y0 * mm_per_pt, r.x1 * mm_per_pt, r.y1 * mm_per_pt))
                    # Header photo is placed side-by-side in [15..168mm x, 3..24.5mm y] left of QR box (171..192mm)
                    header_rects = [
                        rc for rc in rects_mm
                        if rc[0] >= 14.5 and rc[2] <= 168.5 and rc[1] >= 2.8 and rc[3] <= 24.5
                    ]
                    self.assertTrue(header_rects, f"Header photo must sit side-by-side left of QR zone, got {rects_mm}")
                finally:
                    doc.close()
                pdf_buf[:] = b"\x00" * len(pdf_buf)

    def test_03_api_presets_provision_print_and_preview_gate(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmpdir:
            orig_db = server.VAULT_DB_PATH
            orig_missing = dict(server._RBAC_SUPABASE_TABLES_MISSING)
            orig_fetch = server._fetch_vault_ciphertext_rows_in_ram
            orig_stock = server.validate_vault_stock_for_quota
            orig_print = paper_builder.print_pdf_ram_silently
            orig_sb = server._create_supabase_client
            orig_preview = os.environ.get("ALLOW_TEST_PAPER_PREVIEW")

            server.VAULT_DB_PATH = os.path.join(tmpdir, "vault_test.db")
            server._RBAC_SUPABASE_TABLES_MISSING["print_operators"] = True
            server._RBAC_SUPABASE_TABLES_MISSING["print_jobs"] = True
            server._create_supabase_client = lambda: None
            server.validate_vault_stock_for_quota = lambda quota, topics=None: None
            os.environ["ALLOW_TEST_PAPER_PREVIEW"] = "0"

            # Generate ephemeral ML-KEM-768 keys & mock encrypted ciphertexts matching 7-question IA preset
            from kyber_py.ml_kem import ML_KEM_768
            pk, sk = ML_KEM_768.keygen()
            sk_buf = bytearray(sk)
            sample_rows = []
            for idx in range(10):
                tier = "easy" if idx < 3 else ("medium" if idx < 8 else "hard")
                enc = crypto_core.encrypt_question(
                    {
                        "qid": idx + 1,
                        "topic": "PatternTest",
                        "difficulty": tier,
                        "text": f"Describe cryptographic mechanism #{idx + 1}.",
                    },
                    pk,
                )
                sample_rows.append(enc)

            captured_prints = []
            server._fetch_vault_ciphertext_rows_in_ram = lambda: list(sample_rows)
            paper_builder.print_pdf_ram_silently = lambda buf, copies, printer_name=None: (
                captured_prints.append({"len": len(buf), "buf": buf, "copies": copies})
                or {"method": "mock_gdi", "copies": copies}
            )

            try:
                client = TestClient(server.app)
                admin_pwd = os.environ.get("ADMIN_PASSWORD", "1234")
                coe_hdr = {"X-Admin-Password": admin_pwd}

                # Create operator & login
                r_op = client.post("/admin/operators", headers=coe_hdr, json={"username": "op_pat", "full_name": "Op Pat", "password": "pw123"})
                self.assertEqual(r_op.status_code, 200)
                wrapped = crypto_core.wrap_private_key(sk_buf, "pw123")
                # Update wrapped SK in SQLite matching our ephemeral pk
                import sqlite3
                conn = sqlite3.connect(server.VAULT_DB_PATH)
                conn.execute(
                    "UPDATE print_operators SET encrypted_sk = ?, kdf_salt = ?, kdf_nonce = ? WHERE username = 'op_pat'",
                    (wrapped["encrypted_sk"], wrapped["kdf_salt"], wrapped["kdf_nonce"]),
                )
                conn.commit()
                conn.close()

                r_login = client.post("/api/v1/operator/login", json={"username": "op_pat", "password": "pw123"})
                self.assertEqual(r_login.status_code, 200)
                op_hdr = {"Authorization": f"Bearer {r_login.json()['access_token']}"}

                # Preset CRUD + RBAC (/api/v1/patterns & /api/v1/blueprints/presets)
                r_presets = client.get("/api/v1/patterns", headers=coe_hdr)
                self.assertEqual(r_presets.status_code, 200)
                preset_ids = {p["pattern_id"] for p in r_presets.json()["presets"]}
                self.assertTrue({"pat_ia_20m", "pat_midterm_30m", "pat_endsem_80m"}.issubset(preset_ids))

                custom_bp = copy.deepcopy(pattern_schema.get_system_presets()[0])
                custom_bp["pattern_id"] = "pat_custom_unit_test"
                custom_bp["name"] = "Unit Test Preset"
                custom_bp["is_system_preset"] = False
                custom_bp["header_photo_base64"] = _make_sample_png_data_uri()

                self.assertEqual(
                    client.post("/api/v1/blueprints/presets", headers=op_hdr, json={"subject": "PatternTest", "blueprint": custom_bp}).status_code,
                    403,
                )
                r_save_preset = client.post("/api/v1/blueprints/presets", headers=coe_hdr, json={"subject": "PatternTest", "blueprint": custom_bp})
                self.assertEqual(r_save_preset.status_code, 200, r_save_preset.text)

                # Cannot delete built-in preset
                self.assertEqual(client.delete("/api/v1/blueprints/presets/pat_ia_20m", headers=coe_hdr).status_code, 400)

                # Provision / Queue job using custom blueprint
                r_prov = client.post(
                    "/admin/provision/provision",
                    headers=coe_hdr,
                    json={
                        "assigned_operator": "op_pat",
                        "exam_title": "CUSTOM PATTERN TEST EXAM",
                        "topics": ["PatternTest"],
                        "copies": 2,
                        "blueprint": custom_bp,
                    },
                )
                self.assertEqual(r_prov.status_code, 200, r_prov.text)
                job_id = r_prov.json()["job_id"]
                self.assertEqual(r_prov.json()["job"]["total_questions"], 8)

                # Preview gate stays strictly locked when ALLOW_TEST_PAPER_PREVIEW=0
                self.assertFalse(client.get("/api/v1/papers/preview-status", headers=coe_hdr).json()["enabled"])
                self.assertEqual(client.get(f"/api/v1/papers/{job_id}/pdf", headers=coe_hdr).status_code, 403)

                # Execute Operator Print
                r_print = client.post(
                    f"/api/v1/operator/jobs/{job_id}/print",
                    headers=op_hdr,
                    json={"password": "pw123"},
                )
                self.assertEqual(r_print.status_code, 200, r_print.text)
                self.assertEqual(len(captured_prints), 1)
                self.assertGreater(captured_prints[0]["len"], 1000)
                self.assertEqual(captured_prints[0]["buf"], bytearray(captured_prints[0]["len"]))

                # Verify USB print_job verification accepts blueprint
                usb_job = job_spec.create_signed_job(
                    {
                        "subject": "PatternTest",
                        "blueprint": custom_bp,
                        "sections": pattern_schema.pattern_to_job_sections(custom_bp, "PatternTest"),
                        "difficulty_quota": {"easy": 2, "medium": 4, "hard": 1},
                        "total_questions": 7,
                    },
                    signing_key=os.environ.get("JOB_SIGNING_KEY", "test-key"),
                )
                usb_dir = os.path.join(tmpdir, "usb")
                os.makedirs(usb_dir, exist_ok=True)
                import json
                with open(os.path.join(usb_dir, "print_job.json"), "w", encoding="utf-8") as jf:
                    json.dump(usb_job, jf)
                os.environ.setdefault("JOB_SIGNING_KEY", "test-key")
                verified = job_verify.load_and_verify_job(usb_dir)
                self.assertIn("blueprint", verified)

                # Cleanup custom preset
                self.assertEqual(client.delete("/api/v1/blueprints/presets/pat_custom_unit_test", headers=coe_hdr).status_code, 200)
            finally:
                sk_buf[:] = b"\x00" * len(sk_buf)
                server.VAULT_DB_PATH = orig_db
                server._RBAC_SUPABASE_TABLES_MISSING.update(orig_missing)
                server._fetch_vault_ciphertext_rows_in_ram = orig_fetch
                server.validate_vault_stock_for_quota = orig_stock
                paper_builder.print_pdf_ram_silently = orig_print
                server._create_supabase_client = orig_sb
                if orig_preview is None:
                    os.environ.pop("ALLOW_TEST_PAPER_PREVIEW", None)
                else:
                    os.environ["ALLOW_TEST_PAPER_PREVIEW"] = orig_preview


if __name__ == "__main__":
    unittest.main(verbosity=2)
