"""
Unit & Integration Test Suite for Post-OCR Duplicate Question Detection & Removal Engine
(test_dedup_engine.py)
"""

import unittest
from unittest.mock import patch

from tests.offline_guard import enforce_offline_env, isolated_storage_context
enforce_offline_env()

from fastapi.testclient import TestClient

import dedup_engine
import ingestion
import server


class TestDedupNormalizationAndSimilarity(unittest.TestCase):
    def test_normalize_question_strips_casing_numbering_marks_punctuation_whitespace(self):
        cases = [
            ("Q1. Explain Zero-Trust Ephemeral Printing! [5M]", "explain zero trust ephemeral printing"),
            ("Q.2) (a) What is AES-256-GCM encryption?\n\n(10 Marks)", "what is aes 256 gcm encryption"),
            ("1)   Define   RSA-OAEP   key wrapping. [2m]", "define rsa oaep key wrapping"),
            ("a. Describe OS paging and virtual memory;", "describe os paging and virtual memory"),
            ("(b) Compare TCP and UDP protocols. (5 marks)", "compare tcp and udp protocols"),
            (None, ""),
            ("   ", ""),
        ]
        for raw, expected in cases:
            with self.subTest(raw=raw):
                self.assertEqual(dedup_engine.normalize_question(raw), expected)

    def test_exact_normalized_sha256_match_returns_100(self):
        q1 = "Q1. Explain how Zero-Trust Ephemeral Exam Printing prevents paper leaks. [5M]"
        q2 = "  1) explain how zero-trust ephemeral exam printing prevents paper leaks? (10 Marks) "
        score = dedup_engine.compute_similarity(q1, q2)
        self.assertEqual(score, 100.0)

    def test_fuzzy_and_token_overlap_catch_ocr_typos_and_rewording(self):
        # OCR typo variant
        orig = "Explain how Zero-Trust Ephemeral Exam Printing prevents paper leaks."
        ocr_typo = "Explain how Zero-Trust Ephemerel Exam Printng prevents paper leaks."
        typo_score = dedup_engine.compute_similarity(orig, ocr_typo)
        self.assertGreaterEqual(typo_score, 85.0)
        self.assertLess(typo_score, 100.0)

        # Reworded / reordered variant
        reordered = "Explain virtual memory and paging in operating systems"
        variant = "Explain paging and virtual memory in operating systems"
        reorder_score = dedup_engine.compute_similarity(reordered, variant)
        self.assertGreaterEqual(reorder_score, 85.0)
        self.assertLess(reorder_score, 100.0)

        # Distinct questions stay well below threshold
        distinct_a = "What is TCP?"
        distinct_b = "What is UDP?"
        self.assertLess(dedup_engine.compute_similarity(distinct_a, distinct_b), 70.0)


class TestBatchScanRemovalAndGate(unittest.TestCase):
    def setUp(self):
        self.sample_questions = [
            {
                "question_id": "Q-1",
                "content": "Explain how Zero-Trust Ephemeral Exam Printing prevents paper leaks.",
                "marks": 5,
            },
            {
                "question_id": "Q-2",
                "content": "Describe how os.urandom memory shredding prevents forensic recovery.",
                "marks": 5,
            },
            {
                "question_id": "Q-3",
                "content": "Q3. Explain how Zero-Trust Ephemeral Exam Printing prevents paper leaks! [5M]",
                "marks": 5,
            },
            {
                "question_id": "Q-4",
                "content": "Explain how Zero-Trust Ephemerel Exam Printng prevents paper leaks.",
                "marks": 5,
            },
            {
                "question_id": "Q-5",
                "content": "In operating systems explain virtual memory and paging mechanisms.",
                "marks": 5,
            },
            {
                "question_id": "Q-6",
                "content": "Explain paging mechanisms and virtual memory in operating systems.",
                "marks": 5,
            },
        ]

    def test_scan_preserves_primary_and_annotates_duplicates(self):
        res = dedup_engine.scan_duplicates(self.sample_questions, threshold=85.0)
        qs = res["questions"]
        summary = res["summary"]

        # Primary occurrences remain untouched
        self.assertFalse(qs[0]["is_duplicate"])
        self.assertFalse(qs[1]["is_duplicate"])
        self.assertFalse(qs[4]["is_duplicate"])

        # Exact normalized duplicate (index 2 -> primary 0)
        self.assertTrue(qs[2]["is_duplicate"])
        self.assertEqual(qs[2]["duplicate_of_index"], 0)
        self.assertEqual(qs[2]["matched_question_text"], self.sample_questions[0]["content"])
        self.assertEqual(qs[2]["similarity_score"], 100.0)
        self.assertFalse(qs[2]["keep_duplicate"])

        # OCR typo duplicate (index 3 -> primary 0)
        self.assertTrue(qs[3]["is_duplicate"])
        self.assertEqual(qs[3]["duplicate_of_index"], 0)
        self.assertGreaterEqual(qs[3]["similarity_score"], 85.0)

        self.assertEqual(summary["total"], 6)
        self.assertEqual(summary["threshold"], 85.0)
        self.assertGreaterEqual(summary["duplicate_count"], 2)
        self.assertEqual(summary["unresolved_count"], summary["duplicate_count"])

    def test_threshold_sensitivity(self):
        # At 100%, only exact normalized duplicate (Q-3) is flagged, not OCR typo (Q-4)
        res_100 = dedup_engine.scan_duplicates(self.sample_questions, threshold=100.0)
        qs_100 = res_100["questions"]
        self.assertTrue(qs_100[2]["is_duplicate"])
        self.assertFalse(qs_100[3]["is_duplicate"])

        # At 70%, reordered variant (Q-6 -> Q-5) is also caught
        res_70 = dedup_engine.scan_duplicates(self.sample_questions, threshold=70.0)
        qs_70 = res_70["questions"]
        self.assertTrue(qs_70[2]["is_duplicate"])
        self.assertTrue(qs_70[3]["is_duplicate"])
        self.assertTrue(qs_70[5]["is_duplicate"])
        self.assertEqual(qs_70[5]["duplicate_of_index"], 4)

    def test_keep_duplicate_override_and_gate(self):
        scanned = dedup_engine.scan_duplicates(self.sample_questions[:4], threshold=85.0)["questions"]
        self.assertEqual(dedup_engine.has_unresolved_duplicates(scanned), [2, 3])

        # Mark index 2 as keep_duplicate
        scanned[2]["keep_duplicate"] = True
        self.assertEqual(dedup_engine.has_unresolved_duplicates(scanned), [3])

        # Rescanning preserves keep_duplicate=True
        rescanned = dedup_engine.scan_duplicates(scanned, threshold=85.0)
        self.assertTrue(rescanned["questions"][2]["keep_duplicate"])
        self.assertEqual(rescanned["summary"]["unresolved_count"], 1)

        # Mark index 3 as keep_duplicate too -> gate passes
        scanned[3]["keep_duplicate"] = True
        self.assertEqual(dedup_engine.has_unresolved_duplicates(scanned), [])

    def test_single_and_bulk_removal_reindexes_cleanly(self):
        scanned = dedup_engine.scan_duplicates(self.sample_questions[:4], threshold=85.0)["questions"]

        # Single removal of index 2 leaves index 3 (now index 2) still pointing to primary 0
        after_single = dedup_engine.remove_duplicates(scanned, indices_to_remove=[2], threshold=85.0)
        self.assertEqual(after_single["removed_count"], 1)
        self.assertEqual(len(after_single["questions"]), 3)
        self.assertTrue(after_single["questions"][2]["is_duplicate"])
        self.assertEqual(after_single["questions"][2]["duplicate_of_index"], 0)

        # Bulk removal removes remaining unresolved duplicate
        after_bulk = dedup_engine.remove_duplicates(after_single["questions"], indices_to_remove=None, threshold=85.0)
        self.assertEqual(after_bulk["removed_count"], 1)
        self.assertEqual(len(after_bulk["questions"]), 2)
        self.assertEqual(after_bulk["summary"]["unresolved_count"], 0)
        self.assertEqual(dedup_engine.has_unresolved_duplicates(after_bulk["questions"]), [])


class TestBackendHooksAndEndpoints(unittest.TestCase):
    def setUp(self):
        self._iso_ctx = isolated_storage_context()
        self._iso_ctx.__enter__()
        server._ensure_rbac_sqlite_tables()
        import base64
        from encryption_engine import crypto_core as _cc
        pk_bytes, sk_bytes = _cc.mlkem_keygen()
        _cc.scrub_bytearray(sk_bytes)
        server._db_enroll_station_pubkey(
            station_id="sta-dedup-test",
            operator_username="op_dedup",
            mlkem_public_key_b64=base64.b64encode(pk_bytes).decode("ascii"),
            enrolled_by="coe_test",
            status="ACTIVE",
        )
        server._db_upsert_institute_user({
            "username": "teacher_dedup",
            "full_name": "Dedup Teacher",
            "role": "TEACHER",
            "department_code": "IT",
            "password_hash": server.hash_operator_password("StrongTeacherPass!2026"),
            "is_active": True,
            "token_version": 1,
        })
        tok = server.create_role_token("teacher_dedup", "TEACHER", full_name="Dedup Teacher", token_version=1)
        self.teacher_headers = {"Authorization": f"Bearer {tok}"}
        self.client = TestClient(server.app)
        self.dup_questions = [
            {"question_id": "Q-1", "content": "Explain AES-256-GCM authenticated encryption.", "marks": 5},
            {"question_id": "Q-2", "content": "1) Explain AES-256-GCM authenticated encryption! [5M]", "marks": 5},
            {"question_id": "Q-3", "content": "What is RSA-OAEP key encapsulation?", "marks": 5},
        ]

    def tearDown(self):
        self._iso_ctx.__exit__(None, None, None)

    def test_preview_questions_pipeline_returns_dedup_summary(self):
        raw_text = (
            "1. Explain AES-256-GCM authenticated encryption in zero-trust systems.\n"
            "2. Explain AES-256-GCM authenticated encryption in zero-trust systems.\n"
            "3. Describe RSA-OAEP key wrapping and memory shredding.\n"
        )
        res = ingestion.preview_questions_pipeline(raw_text=raw_text, subject_override="Security")
        self.assertIn("dedup_summary", res)
        self.assertEqual(res["dedup_summary"]["duplicate_count"], 1)
        self.assertEqual(res["dedup_summary"]["unresolved_count"], 1)
        self.assertTrue(res["questions"][1]["is_duplicate"])

    def test_preview_questions_endpoint_includes_dedup_summary(self):
        resp = self.client.post(
            "/api/v1/preview-questions",
            headers=self.teacher_headers,
            json={
                "content": (
                    "1. Explain AES-256-GCM authenticated encryption in zero-trust systems.\n"
                    "2. Explain AES-256-GCM authenticated encryption in zero-trust systems.\n"
                ),
                "subject": "Security",
            },
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertIn("dedup_summary", data)
        self.assertGreaterEqual(data["dedup_summary"]["duplicate_count"], 1)

    def test_preview_upload_endpoint_includes_dedup_summary(self):
        txt_bytes = (
            b"1. Explain AES-256-GCM authenticated encryption in zero-trust systems.\n"
            b"2. Explain AES-256-GCM authenticated encryption in zero-trust systems.\n"
        )
        resp = self.client.post(
            "/api/v1/preview-upload",
            headers=self.teacher_headers,
            files={"files": ("test_paper.txt", txt_bytes, "text/plain")},
            data={"subject": "Security"},
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertIn("dedup_summary", data)
        self.assertGreaterEqual(data["dedup_summary"]["duplicate_count"], 1)

    def test_dedup_scan_and_remove_endpoints(self):
        scan_resp = self.client.post(
            "/api/v1/dedup/scan",
            headers=self.teacher_headers,
            json={"questions": self.dup_questions, "threshold": 85.0},
        )
        self.assertEqual(scan_resp.status_code, 200)
        scan_data = scan_resp.json()
        self.assertEqual(scan_data["summary"]["duplicate_count"], 1)
        self.assertTrue(scan_data["questions"][1]["is_duplicate"])

        rem_resp = self.client.post(
            "/api/v1/dedup/remove",
            headers=self.teacher_headers,
            json={"questions": scan_data["questions"], "threshold": 85.0},
        )
        self.assertEqual(rem_resp.status_code, 200)
        rem_data = rem_resp.json()
        self.assertEqual(rem_data["removed_count"], 1)
        self.assertEqual(len(rem_data["questions"]), 2)
        self.assertEqual(rem_data["summary"]["unresolved_count"], 0)

    def test_dedup_routes_block_print_operator_with_403(self):
        op_token = server.create_operator_token("op_test", "Test Operator")
        headers = {"Authorization": f"Bearer {op_token}"}

        r_scan = self.client.post(
            "/api/v1/dedup/scan",
            json={"questions": self.dup_questions, "threshold": 85.0},
            headers=headers,
        )
        self.assertEqual(r_scan.status_code, 403)

        r_rem = self.client.post(
            "/api/v1/dedup/remove",
            json={"questions": self.dup_questions, "threshold": 85.0},
            headers=headers,
        )
        self.assertEqual(r_rem.status_code, 403)

    def test_confirm_vault_blocks_unresolved_duplicates_with_409(self):
        # Even without pre-existing dedup metadata, fallback scan catches duplicate and returns 409
        resp = self.client.post(
            "/api/v1/confirm-vault",
            headers=self.teacher_headers,
            json={
                "questions": self.dup_questions,
                "subject": "Security",
                "pin": "test-ephemeral-pin",
                "verified": True,
            },
        )
        self.assertEqual(resp.status_code, 409)
        body = resp.json()
        self.assertEqual(body["unresolved_indices"], [1])

    def test_confirm_vault_allows_when_keep_duplicate_is_true(self):
        scanned = dedup_engine.scan_duplicates(self.dup_questions, threshold=85.0)["questions"]
        scanned[1]["keep_duplicate"] = True

        with patch.object(ingestion, "vault_confirmed_questions") as mock_vault, \
             patch("os.path.exists", return_value=True):
            mock_vault.return_value = {
                "subject": "Security",
                "author_id": "teacher_dedup",
                "author_name": "Dedup Teacher",
                "questions_count": 3,
                "total_marks": 15,
                "supabase_synced": 0,
            }
            resp = self.client.post(
                "/api/v1/confirm-vault",
                headers=self.teacher_headers,
                json={
                    "questions": scanned,
                    "subject": "Security",
                    "pin": "test-ephemeral-pin",
                    "verified": True,
                },
            )
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(resp.json()["status"], "SUCCESS")
            mock_vault.assert_called_once()


if __name__ == "__main__":
    unittest.main()
