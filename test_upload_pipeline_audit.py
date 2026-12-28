"""
Regression tests for Document Upload, Raw OCR Review Fallback, Temp Cleanup,
Subject Preservation, and Confirm-Vault Error/Cloud-Sync Reporting.
"""

import glob
import os
import tempfile
import unittest
from unittest.mock import patch

from tests.offline_guard import enforce_offline_env, isolated_storage_context
enforce_offline_env()

from fastapi.testclient import TestClient

import ingestion
import server


class TestUploadPipelineAuditFixes(unittest.TestCase):
    def setUp(self):
        self._iso_ctx = isolated_storage_context()
        self._iso_ctx.__enter__()
        server._ensure_rbac_sqlite_tables()
        import base64
        from encryption_engine import crypto_core as _cc
        pk_bytes, sk_bytes = _cc.mlkem_keygen()
        _cc.scrub_bytearray(sk_bytes)
        server._db_enroll_station_pubkey(
            station_id="sta-upload-test",
            operator_username="op_upload",
            mlkem_public_key_b64=base64.b64encode(pk_bytes).decode("ascii"),
            enrolled_by="coe_test",
            status="ACTIVE",
        )
        server._db_upsert_institute_user({
            "username": "teacher_upload",
            "full_name": "Upload Teacher",
            "role": "TEACHER",
            "department_code": "IT",
            "password_hash": server.hash_operator_password("StrongTeacherPass!2026"),
            "is_active": True,
            "token_version": 1,
        })
        tok = server.create_role_token("teacher_upload", "TEACHER", full_name="Upload Teacher", token_version=1)
        self.teacher_headers = {"Authorization": f"Bearer {tok}"}
        self.client = TestClient(server.app)

    def tearDown(self):
        self._iso_ctx.__exit__(None, None, None)

    def test_01_no_prefed_questions_on_empty_or_unsupported_upload(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            empty_txt = os.path.join(tmpdir, "empty.txt")
            with open(empty_txt, "wb") as f:
                f.write(b"   \n  ")
            extracted = ingestion.extract_text_from_file(empty_txt)
            self.assertEqual(extracted, "")
            self.assertNotIn("Q-CS-101", extracted)
            self.assertNotIn("Zero-Trust Ephemeral Exam Printing", extracted)

        # Unsupported .doc upload via /api/v1/preview-upload -> must fail 422 with clear reason, never prefed bank
        r_doc = self.client.post(
            "/api/v1/preview-upload",
            headers=self.teacher_headers,
            files={"files": ("legacy_paper.doc", b"dummy binary doc bytes", "application/msword")},
            data={"subject": "Data Structures"},
        )
        self.assertEqual(r_doc.status_code, 422, r_doc.text)
        self.assertIn("Legacy binary .doc", r_doc.json()["detail"])

        # Empty image / unreadable bytes -> 422, never prefed CS questions
        r_bad_img = self.client.post(
            "/api/v1/preview-upload",
            headers=self.teacher_headers,
            files={"files": ("corrupt.png", b"not-a-real-png", "image/png")},
            data={"subject": "Data Structures"},
        )
        self.assertEqual(r_bad_img.status_code, 422, r_bad_img.text)

    def test_02_unnumbered_text_returns_actual_content_for_manual_edit(self):
        raw_bytes = (
            b"Course Outcomes CO1 and Bloom level L2 apply across this assessment.\n\n"
            b"Discuss distributed consensus algorithms and compare Raft leader election against Paxos in detail."
        )
        r = self.client.post(
            "/api/v1/preview-upload",
            headers=self.teacher_headers,
            files={"files": ("custom_notes.txt", raw_bytes, "text/plain")},
            data={"subject": "Distributed Computing"},
        )
        self.assertEqual(r.status_code, 200, r.text)
        data = r.json()
        self.assertEqual(data["subject"], "Distributed Computing")
        self.assertGreaterEqual(len(data["questions"]), 1)
        joined = " ".join(q.get("content", "") for q in data["questions"])
        self.assertIn("distributed consensus", joined.lower())
        self.assertNotIn("Ephemeral Exam Printing", joined)
        self.assertIn("raw_extracted_text", data)
        self.assertIn("Raft leader election", data["raw_extracted_text"])

    def test_03_no_leaked_temp_files_in_repo_root(self):
        before = set(glob.glob(os.path.join(".", "uploaded_preview_*")))
        r = self.client.post(
            "/api/v1/preview-upload",
            headers=self.teacher_headers,
            files={"files": ("clean_upload.txt", b"1. Explain binary search tree balancing rotations. [5 Marks]\n", "text/plain")},
            data={"subject": "Data Structures"},
        )
        self.assertEqual(r.status_code, 200, r.text)
        after = set(glob.glob(os.path.join(".", "uploaded_preview_*")))
        self.assertEqual(after - before, set())

    def test_04_confirm_vault_returns_500_on_error_and_reports_sync_warning(self):
        sample_qs = [{
            "question_id": "Q-101",
            "content": "1. Explain B-Tree indexing for disk-backed storage systems.",
            "topic": "DBMS",
            "difficulty": "Medium",
            "marks": 5,
            "is_duplicate": False,
        }]

        with patch.object(ingestion, "vault_confirmed_questions", side_effect=RuntimeError("Disk write failure")):
            r_err = self.client.post(
                "/api/v1/confirm-vault",
                headers=self.teacher_headers,
                json={"questions": sample_qs, "subject": "DBMS", "verified": True},
            )
            self.assertEqual(r_err.status_code, 500, r_err.text)

        with patch.object(
            ingestion,
            "vault_confirmed_questions",
            return_value={
                "status": "SUCCESS",
                "subject": "DBMS",
                "author_id": "teacher_upload",
                "author_name": "Upload Teacher",
                "questions_count": 1,
                "total_marks": 5,
                "supabase_synced": 0,
                "supabase_sync_error": "Supabase cloud sync failed: offline",
            },
        ), patch("os.path.exists", return_value=True):
            r_warn = self.client.post(
                "/api/v1/confirm-vault",
                headers=self.teacher_headers,
                json={"questions": sample_qs, "subject": "DBMS", "pin": "test-ephemeral-pin", "verified": True},
            )
            self.assertEqual(r_warn.status_code, 200, r_warn.text)
            self.assertEqual(r_warn.json()["supabase_synced"], 0)
            self.assertIn("offline", r_warn.json()["supabase_sync_error"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
