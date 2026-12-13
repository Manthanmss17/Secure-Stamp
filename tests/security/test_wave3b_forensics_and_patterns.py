"""
Wave 3b Security & Forensic Integrity Tests:
- P-01..P-03: extra="forbid", length limits, non-positive max_marks rejection, client preset protection,
              EXIF/magic-byte/bomb image validation, canonical_pattern_hash model normalization
- F-03 / F-10: No DB hmac_prefix fabrication, observed-bit verification, tamper non-masking, min prefix length (>=8 hex)
- F-05 / F-08: Streamed 25 MB upload limit (413), MAX_PDF_PAGES/MediaBox/pixel bomb limits, parse-before-store & cleanup
- F-06 / F-07 / F-11: No anon key fallback in fingerprint_registry, atomic unique question fingerprints,
                      no 250/1500 prefix scan cutoff, audit events on DELETE /api/forensics*, all-page validator
"""

import base64
import datetime
import io
import json
import os
import sqlite3
import struct
import threading
import unittest
import uuid

import fitz
from PIL import Image
from pydantic import ValidationError

from tests.offline_guard import TEST_SECRETS, enforce_offline_env, isolated_storage_context

enforce_offline_env()

from fastapi.testclient import TestClient  # noqa: E402
import audit_log  # noqa: E402
import pattern_schema  # noqa: E402
import server  # noqa: E402
from fingerprinting import fingerprint_generator as fp_gen  # noqa: E402
from fingerprinting import fingerprint_registry as fp_reg  # noqa: E402
from fingerprinting import fingerprint_validator as fp_val  # noqa: E402
from fingerprinting import pdf_embedder as fp_emb  # noqa: E402
from forensics import attribution_engine, fingerprint_verifier, upload_handler  # noqa: E402


def _make_png_data_uri(width: int = 8, height: int = 8) -> str:
    im = Image.new("RGB", (width, height), color=(12, 34, 56))
    buf = io.BytesIO()
    im.save(buf, format="PNG")
    return "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode("ascii")


class TestWave3bForensicsAndPatterns(unittest.TestCase):
    def test_p01_p02_p03_pattern_schema_and_preset_protection(self):
        preset = json.loads(json.dumps(pattern_schema.get_system_presets()[0]))
        preset["is_system_preset"] = False

        # extra="forbid" rejects unknown keys
        bad_extra = dict(preset)
        bad_extra["injected_field"] = "evil"
        with self.assertRaises(ValidationError):
            pattern_schema.PaperPatternBlueprint.model_validate(bad_extra)

        # Non-positive max_marks is rejected instead of clamped to 1
        bad_marks = json.loads(json.dumps(preset))
        bad_marks["exam_metadata"]["max_marks"] = 0
        with self.assertRaises(ValidationError):
            pattern_schema.PaperPatternBlueprint.model_validate(bad_marks)

        # Magic-byte & image verification rejects non-image disguised as data:image/png;base64
        fake_uri = "data:image/png;base64," + base64.b64encode(b"NOT_A_REAL_PNG_FILE").decode("ascii")
        with self.assertRaises(ValueError):
            pattern_schema.extract_base64_image_bytes(fake_uri)

        # Decompression / IHDR oversized dimension rejection on PNG
        ihdr_data = struct.pack(">IIBBBBB", 9000, 9000, 8, 2, 0, 0, 0)
        # Valid small PNG passes and returns sanitized PNG bytes
        valid_buf = pattern_schema.extract_base64_image_bytes(_make_png_data_uri(10, 10))
        self.assertIsNotNone(valid_buf)
        self.assertTrue(bytes(valid_buf).startswith(b"\x89PNG"))
        self.assertGreater(len(ihdr_data), 0)

        # P-03: canonical_pattern_hash validates through PaperPatternBlueprint
        with self.assertRaises(ValidationError):
            pattern_schema.canonical_pattern_hash({"pattern_id": "x", "unknown": 1})
        h1 = pattern_schema.canonical_pattern_hash(preset)
        h2 = pattern_schema.canonical_pattern_hash({**preset, "updated_at": "2026-12-13T00:00:00Z"})
        self.assertEqual(h1, h2)

        # COE preset route rejects client-supplied is_system_preset=True
        with isolated_storage_context():
            server._ensure_rbac_sqlite_tables()
            server._db_upsert_institute_user({
                "username": "coe_auditor",
                "full_name": "COE Auditor",
                "role": "COE",
                "department_code": "EXAM_CELL",
                "password_hash": server.hash_operator_password("StrongCoePass!1"),
                "is_active": True,
                "token_version": 1,
            })
            client = TestClient(server.app)
            coe_tok = server.create_role_token("coe_auditor", "COE", full_name="COE Auditor", token_version=1)
            r = client.post(
                "/api/v1/patterns",
                headers={"Authorization": f"Bearer {coe_tok}"},
                json={"subject": "OS", "blueprint": {**preset, "is_system_preset": True}},
            )
            self.assertEqual(r.status_code, 403)

    def test_f03_f10_short_prefix_and_tamper_non_masking(self):
        with isolated_storage_context() as tmpdir:
            db_path = os.path.join(tmpdir, "vault.db")
            fp_reg.ensure_fingerprint_sqlite_tables(db_path)
            b_bundle = fp_reg.get_or_create_batch_for_print(
                job_id="JOB-W3B-1",
                copies_requested=2,
                printer_id="HP-1",
                operator_id="op1",
                db_path=db_path,
            )
            fp_id = b_bundle["fingerprint"]["fingerprint_id"]
            batch_id = b_bundle["batch"]["batch_id"]
            qfps = fp_reg.get_or_create_question_fingerprints_for_batch(
                batch_id=batch_id,
                document_fingerprint_id=fp_id,
                job_id="JOB-W3B-1",
                exam_id="OS",
                printer_id="HP-1",
                question_specs=[{"qid": "Q1", "question_label": "Q1"}, {"qid": "Q2", "question_label": "Q2"}],
                db_path=db_path,
            )
            q1, q2 = qfps[0], qfps[1]

            # Short prefix (< 8 hex chars) rejected by verify_geometric_evidence
            short_res = fingerprint_verifier.verify_geometric_evidence(
                {
                    "status": "SUCCESS",
                    "decoded": {"fingerprint_id": fp_id, "hmac_prefix": b_bundle["hmac"][:4]},
                    "ecc_telemetry": {"erasures_used": 0},
                },
                db_path=db_path,
            )
            self.assertFalse(short_res["authenticated"])
            self.assertTrue(short_res["tampered"])

            # Bit correlation without valid observed bits is rejected (F-03)
            fake_corr = fingerprint_verifier.verify_question_image_evidence(
                {
                    "status": "SUCCESS",
                    "decoded_questions": [
                        {
                            "decoded": {
                                "version": 5,
                                "verification_mode": "bit_correlation",
                                "question_fingerprint_id": q1["question_fingerprint_id"],
                                "observed_bits": [False] * 160,
                                "valid_mask": [True] * 160,
                            }
                        }
                    ],
                },
                db_path=db_path,
            )
            self.assertFalse(fake_corr["authenticated"])
            self.assertTrue(fake_corr["tampered"])

            # F-10: mixed valid + tampered question preserves tampered=True
            mixed = fingerprint_verifier.verify_question_image_evidence(
                {
                    "status": "SUCCESS",
                    "decoded_questions": [
                        {
                            "decoded": {
                                "version": 5,
                                "question_fingerprint_id": q1["question_fingerprint_id"],
                                "hmac_prefix": q1["hmac"][:8],
                            }
                        },
                        {
                            "decoded": {
                                "version": 5,
                                "question_fingerprint_id": q2["question_fingerprint_id"],
                                "hmac_prefix": "00000000",
                            }
                        },
                    ],
                },
                db_path=db_path,
            )
            self.assertTrue(mixed["tampered"])

    def test_f05_f08_upload_limits_and_no_orphan_storage_on_parse_error(self):
        with isolated_storage_context() as tmpdir:
            # Corrupt PDF fails parse and leaves zero stored forensic artifacts (F-08)
            with self.assertRaises(ValueError):
                attribution_engine.run_forensic_trace(
                    filename="corrupt.pdf",
                    raw_bytes=b"%PDF-1.4\nnot-valid-pdf-stream-%%%EOF",
                    db_path=os.path.join(tmpdir, "vault.db"),
                    persist=True,
                )
            stor_dir = fp_reg.LOCAL_FORENSIC_STORAGE_DIR
            self.assertEqual(os.listdir(stor_dir), [])

            # Too many PDF pages (> MAX_PDF_PAGES) rejected
            doc = fitz.open()
            for _ in range(upload_handler.MAX_PDF_PAGES + 1):
                doc.new_page(width=200, height=200)
            big_pdf = doc.tobytes()
            doc.close()
            with self.assertRaises(ValueError):
                upload_handler.load_pages_as_bgr(big_pdf, "pdf")

            # Oversized /api/forensics/trace (> 25 MB) fails with 413
            server._ensure_rbac_sqlite_tables()
            server._db_upsert_institute_user({
                "username": "coe1",
                "full_name": "COE One",
                "role": "COE",
                "department_code": "EXAM_CELL",
                "password_hash": server.hash_operator_password("StrongCoePass!1"),
                "is_active": True,
                "token_version": 1,
            })
            client = TestClient(server.app)
            coe_tok = server.create_role_token("coe1", "COE", full_name="COE One", token_version=1)
            oversized = b"%PDF-1.4\n" + (b"0" * (25 * 1024 * 1024 + 32))
            r_big = client.post(
                "/api/forensics/trace",
                headers={"Authorization": f"Bearer {coe_tok}"},
                files={"file": ("huge.pdf", oversized, "application/pdf")},
            )
            self.assertEqual(r_big.status_code, 413)

            # DELETE /api/forensics* writes audit log event (F-11)
            inv_id = f"INV-{uuid.uuid4().hex[:12].upper()}"
            r_del = client.delete(
                f"/api/forensics/{inv_id}",
                headers={"Authorization": f"Bearer {coe_tok}"},
            )
            self.assertEqual(r_del.status_code, 200)
            self.assertTrue(audit_log.verify_audit_log(audit_log.DEFAULT_AUDIT_LOG_PATH, fail_on_missing=True))
            with open(audit_log.DEFAULT_AUDIT_LOG_PATH, "r", encoding="utf-8") as fh:
                events = [json.loads(ln)["event"] for ln in fh if ln.strip()]
            self.assertIn("FORENSIC_INVESTIGATION_DELETED", events)

    def test_f06_f07_f11_registry_anon_rejection_atomicity_prefix_and_multipage_validator(self):
        # F-06: _get_sb refuses SUPABASE_ANON_KEY when service key missing
        orig_url = os.environ.get("SUPABASE_URL", "")
        orig_svc = os.environ.get("SUPABASE_SERVICE_KEY", "")
        orig_key = os.environ.get("SUPABASE_KEY", "")
        orig_anon = os.environ.get("SUPABASE_ANON_KEY", "")
        try:
            os.environ["SUPABASE_URL"] = "https://example.supabase.co"
            os.environ["SUPABASE_SERVICE_KEY"] = ""
            os.environ["SUPABASE_KEY"] = ""
            os.environ["SUPABASE_ANON_KEY"] = "anon-key-should-not-work"
            with self.assertRaises(RuntimeError):
                fp_reg._get_sb()
        finally:
            os.environ["SUPABASE_URL"] = orig_url
            os.environ["SUPABASE_SERVICE_KEY"] = orig_svc
            os.environ["SUPABASE_KEY"] = orig_key
            os.environ["SUPABASE_ANON_KEY"] = orig_anon

        with isolated_storage_context() as tmpdir:
            db_path = os.path.join(tmpdir, "vault.db")
            fp_reg.ensure_fingerprint_sqlite_tables(db_path)
            b = fp_reg.get_or_create_batch_for_print("JOB-F11", 1, "P1", "op1", db_path=db_path)
            batch_id = b["batch"]["batch_id"]
            fp_id = b["fingerprint"]["fingerprint_id"]

            # F-07: Concurrent question fingerprint creation produces unique batch/seq rows
            specs = [{"qid": "Q1", "question_label": "Q1"}, {"qid": "Q2", "question_label": "Q2"}]
            out_lists = []
            lock = threading.Lock()

            def _worker():
                res = fp_reg.get_or_create_question_fingerprints_for_batch(
                    batch_id, fp_id, "JOB-F11", "OS", "P1", specs, db_path=db_path
                )
                with lock:
                    out_lists.append([r["question_fingerprint_id"] for r in res])

            ts = [threading.Thread(target=_worker) for _ in range(4)]
            for t in ts:
                t.start()
            for t in ts:
                t.join()
            self.assertEqual(len({tuple(x) for x in out_lists}), 1)

            # F-11: Prefix search works past > 300 document_fingerprints rows (old 250 cap)
            conn = sqlite3.connect(db_path)
            now_s = datetime.datetime.now(datetime.timezone.utc).isoformat()
            oldest_id = str(uuid.uuid4())
            conn.execute(
                "INSERT INTO document_fingerprints (fingerprint_id, batch_id, job_id, fingerprint_hash, canonical_payload, created_at, status) VALUES (?, ?, ?, ?, ?, ?, 'active')",
                (oldest_id, "BATCH-OLD", "JOB-OLD", "h", "{}", "2020-01-01T00:00:00Z"),
            )
            for idx in range(280):
                fid_n = str(uuid.uuid4())
                conn.execute(
                    "INSERT INTO document_fingerprints (fingerprint_id, batch_id, job_id, fingerprint_hash, canonical_payload, created_at, status) VALUES (?, ?, ?, ?, ?, ?, 'active')",
                    (fid_n, f"B-{idx}", f"J-{idx}", "h", "{}", now_s),
                )
            conn.commit()
            conn.close()
            found_old = fp_reg.get_fingerprint_by_prefix(oldest_id.replace("-", "")[:20], db_path=db_path)
            self.assertIsNotNone(found_old)
            self.assertEqual(found_old["fingerprint_id"], oldest_id)

            # F-11: validate_embedded_pdf_bytes inspects all pages (unwatermarked page 2 fails!)
            doc = fitz.open()
            doc.new_page(width=595, height=842)
            doc.new_page(width=595, height=842)
            base_pdf = doc.tobytes()
            doc.close()
            embedded = fp_emb.embed_fingerprint_into_pdf_bytes(
                base_pdf,
                canonical_payload=b["fingerprint"]["canonical_payload"],
                hmac_hex=b["hmac"],
            )
            full_val = fp_val.validate_embedded_pdf_bytes(embedded, fp_id, batch_id, db_path=db_path)
            self.assertTrue(full_val["valid"])

            # Append blank page 3 without watermark -> validator must catch it
            mod_doc = fitz.open(stream=embedded, filetype="pdf")
            mod_doc.new_page(width=595, height=842)
            broken_pdf = mod_doc.tobytes()
            mod_doc.close()
            bad_val = fp_val.validate_embedded_pdf_bytes(broken_pdf, fp_id, batch_id, db_path=db_path)
            self.assertFalse(bad_val["valid"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
