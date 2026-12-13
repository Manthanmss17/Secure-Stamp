"""Offline E2E workflow test: COE provisions blueprint + signed job, station operator verifies and locks once."""

import json
import unittest

from tests.offline_guard import TEST_SECRETS, enforce_offline_env, isolated_storage_context

enforce_offline_env()

import job_spec  # noqa: E402
import pattern_schema  # noqa: E402
import server  # noqa: E402
from backend.crypto import crypto_core  # noqa: E402
from station_agent import job_verify  # noqa: E402


class TestOfflineE2E(unittest.TestCase):
    def test_station_enrollment_job_provision_and_single_use_lock(self):
        with isolated_storage_context():
            server._ensure_rbac_sqlite_tables()
            pk, sk = crypto_core.mlkem_keygen()
            bundle = crypto_core.wrap_private_key(sk, "StrongOpPass!2026", username="op_e2e")
            server._db_create_operator("op_e2e", "Operator E2E", server.hash_operator_password("StrongOpPass!2026"), bundle)

            bp = json.loads(json.dumps(pattern_schema.get_system_presets()[0]))
            bp["name"] = "E2E Blueprint"
            bp["is_system_preset"] = False
            bp = pattern_schema.normalize_blueprint_payload(bp, subject="OS")

            job = job_spec.create_signed_queue_job(
                {
                    "job_id": "JOB-E2E-1",
                    "exam_title": "OS Endsem",
                    "topics": ["OS"],
                    "total_questions": 2,
                    "difficulty_quota": {"easy": 1, "medium": 1, "hard": 0},
                    "copies": 10,
                    "assigned_operator": "op_e2e",
                    "blueprint": bp,
                },
                signing_key=TEST_SECRETS["JOB_SIGNING_KEY"],
                user_id="coe_e2e",
            )
            server._db_insert_print_job(job)
            verified = job_verify.verify_job_dict(dict(job), TEST_SECRETS["JOB_SIGNING_KEY"])
            self.assertEqual(verified["job_id"], "JOB-E2E-1")

            server._db_lock_job_for_printing("JOB-E2E-1", {"qids": ["Q1", "Q2"]}, "BATCH-E2E-1", idempotency_key="IDEM-E2E")
            loaded = server._db_get_print_job("JOB-E2E-1")
            self.assertEqual(loaded["status"], "PRINTING_IN_PROGRESS")
            self.assertTrue(job_spec.verify_job_hmac(loaded, TEST_SECRETS["JOB_SIGNING_KEY"]))


if __name__ == "__main__":
    unittest.main()
