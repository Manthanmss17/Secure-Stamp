"""Security tests for F-09/F-02 (Layer 3 off by default) and F-04 (thresholds & truthful status)."""

import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from fingerprinting import text_watermark
from forensics import attribution_engine, report_generator


class TestForensicThresholdsAndDefaults(unittest.TestCase):
    def test_experimental_text_watermark_disabled_by_default(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertFalse(text_watermark.is_experimental_text_watermark_enabled())
        with patch.dict(os.environ, {"ENABLE_EXPERIMENTAL_TEXT_WATERMARK": "0"}, clear=True):
            self.assertFalse(text_watermark.is_experimental_text_watermark_enabled())
        with patch.dict(os.environ, {"ENABLE_EXPERIMENTAL_TEXT_WATERMARK": "1"}, clear=True):
            self.assertTrue(text_watermark.is_experimental_text_watermark_enabled())

    def test_thresholds_and_pdf_hash_mismatch_downgrade(self):
        qr_ok = {"authenticated": True, "tampered": False, "revoked": False}
        geo_ok = {"authenticated": True, "tampered": False, "revoked": False}
        empty_auth = {"authenticated": False, "tampered": False, "revoked": False}
        batch_match = {"matched": True, "agreement": True, "conflict": False, "matched_questions": []}

        # Text-only (0.48 < 0.60) -> INCONCLUSIVE, never VERIFIED or PROBABLE_MATCH
        status, score, _ = attribution_engine._compute_status_and_score(
            qr_auth=empty_auth,
            geo_auth=empty_auth,
            q_geo_auth=empty_auth,
            batch_match={"matched": True, "agreement": False, "conflict": False},
            pdf_hash_match=None,
            page_geo_res={},
            q_geo_res={},
            text_verified=True,
        )
        self.assertEqual(status, "INCONCLUSIVE")
        self.assertLess(score, 0.60)

        # Geometric only (0.62 >= 0.60, < 0.80) -> PROBABLE_MATCH
        status2, score2, _ = attribution_engine._compute_status_and_score(
            qr_auth=empty_auth,
            geo_auth=geo_ok,
            q_geo_auth=empty_auth,
            batch_match={"matched": True, "agreement": False, "conflict": False},
            pdf_hash_match=None,
            page_geo_res={},
            q_geo_res={},
            text_verified=False,
        )
        self.assertEqual(status2, "PROBABLE_MATCH")
        self.assertGreaterEqual(score2, 0.60)
        self.assertLess(score2, 0.80)

        # QR + Geometric + agreement (0.55 + 0.35 + 0.05 = 0.95) with pdf_hash_match=False -> downgraded to PROBABLE_MATCH
        status3, score3, _ = attribution_engine._compute_status_and_score(
            qr_auth=qr_ok,
            geo_auth=geo_ok,
            q_geo_auth=empty_auth,
            batch_match=batch_match,
            pdf_hash_match=False,
            page_geo_res={},
            q_geo_res={},
            text_verified=False,
        )
        self.assertEqual(status3, "PROBABLE_MATCH")
        self.assertGreaterEqual(score3, 0.80)

        # QR + Geometric + agreement with pdf_hash_match=True -> VERIFIED
        status4, score4, _ = attribution_engine._compute_status_and_score(
            qr_auth=qr_ok,
            geo_auth=geo_ok,
            q_geo_auth=empty_auth,
            batch_match=batch_match,
            pdf_hash_match=True,
            page_geo_res={},
            q_geo_res={},
            text_verified=False,
        )
        self.assertEqual(status4, "VERIFIED")
        self.assertGreaterEqual(score4, 0.80)

    def test_report_generator_preserves_probable_match_and_adds_human_review_notice(self):
        rep = report_generator.build_investigation_report(
            investigation_id="INV-AABBCC112233",
            created_at="2026-12-12T00:00:00Z",
            upload_info={"safe_filename": "leak.png", "file_type": "png", "size_bytes": 100, "sha256": "a" * 64},
            storage_reference="local://forensic_storage/INV-AABBCC112233/leak.png",
            page_count=1,
            quality_summary=[],
            qr_res={"status": "FAILED"},
            geo_res={"status": "SUCCESS"},
            text_res={"status": "DISABLED", "enabled": False},
            qr_auth={"authenticated": False, "tampered": False, "revoked": False},
            geo_auth={"authenticated": True, "tampered": False, "revoked": False},
            batch_match={
                "primary_match": {
                    "fingerprint": {"fingerprint_id": "fp-1", "batch_id": "b-1", "job_id": "JOB-1"},
                    "batch": {"batch_id": "b-1", "job_id": "JOB-1"},
                    "job": {"job_id": "JOB-1", "exam_title": "Exam", "topics": ["CS"]},
                    "attempts": [],
                },
                "conflict": False,
                "agreement": False,
                "matched_questions": [],
            },
            verification_status="PROBABLE_MATCH",
            confidence_score=0.62,
            score_breakdown=[],
            investigator_id="coe_1",
        )
        self.assertEqual(rep["verification_status"], "PROBABLE_MATCH")
        self.assertEqual(rep["final_attribution"]["status"], "PROBABLE_MATCH")
        self.assertTrue(rep["human_review_required"])
        self.assertIn("HUMAN REVIEW REQUIRED", rep["notice"])
        html_out = report_generator.render_report_html(rep)
        self.assertIn("HUMAN REVIEW REQUIRED", html_out)


if __name__ == "__main__":
    unittest.main()
