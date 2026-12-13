"""Core unit tests for backend crypto, pattern schema, and station WAL helpers."""

import json
import unittest

from tests.offline_guard import TEST_SECRETS, enforce_offline_env

enforce_offline_env()

import job_spec  # noqa: E402
import pattern_schema  # noqa: E402
from backend.crypto import crypto_core  # noqa: E402


class TestCoreUnits(unittest.TestCase):
    def test_mlkem_keygen_and_job_signature_unit(self):
        pk, sk = crypto_core.mlkem_keygen()
        self.assertEqual(len(pk), 1184)
        self.assertEqual(len(sk), 2400)
        bp = json.loads(json.dumps(pattern_schema.get_system_presets()[0]))
        bp["name"] = "Unit Blueprint"
        bp["is_system_preset"] = False
        job = job_spec.create_signed_queue_job(
            {
                "exam_title": "Unit Test Exam",
                "topics": ["Algorithms"],
                "total_questions": 2,
                "difficulty_quota": {"easy": 1, "medium": 1, "hard": 0},
                "copies": 1,
                "assigned_operator": "op_unit",
                "blueprint": bp,
            },
            signing_key=TEST_SECRETS["JOB_SIGNING_KEY"],
            user_id="coe_unit",
        )
        self.assertTrue(job_spec.verify_job_hmac(job, TEST_SECRETS["JOB_SIGNING_KEY"]))


if __name__ == "__main__":
    unittest.main()
