"""Security & functional regression tests preserved from test_provision_suite after USB/RSA retirement."""

import base64
import json
import os
import sqlite3
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tests.offline_guard import TEST_SECRETS, isolated_storage_context, make_coe_headers  # noqa: E402
from encryption_engine import crypto_core  # noqa: E402
import server  # noqa: E402


class TestVaultQuotaAndStats(unittest.TestCase):
    def setUp(self):
        self.env_patch = patch.dict(os.environ, TEST_SECRETS, clear=False)
        self.env_patch.start()

    def tearDown(self):
        self.env_patch.stop()

    def test_difficulty_rounding_and_vault_topics_stock_check(self):
        with isolated_storage_context() as tmpdir:
            server._ensure_rbac_sqlite_tables()
            conn = sqlite3.connect(server.VAULT_DB_PATH)
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS encrypted_questions (
                    question_id TEXT PRIMARY KEY,
                    subject TEXT,
                    topic TEXT,
                    difficulty TEXT,
                    bloom_level TEXT,
                    co_mapping TEXT,
                    source_lang TEXT,
                    marks INTEGER,
                    valid_from TEXT,
                    valid_until TEXT,
                    enc_key_blob BLOB,
                    ciphertext_blob BLOB,
                    created_at TEXT
                )
                """
            )
            seed_rows = [
                ("Q-OS-E1", "Operating Systems", "Operating Systems", "easy", 2),
                ("Q-OS-E2", "Operating Systems", "Operating Systems", "Easy", 2),
                ("Q-OS-M1", "Operating Systems", "Operating Systems", "medium", 5),
                ("Q-OS-M2", "Operating Systems", "Operating Systems", "Moderate", 5),
                ("Q-OS-H1", "Operating Systems", "Operating Systems", "hard", 10),
            ]
            for qid, subj, top, diff, marks in seed_rows:
                conn.execute(
                    "INSERT INTO encrypted_questions VALUES (?, ?, ?, ?, 'L2-Understand', 'CO1', 'English', ?, '2026-01-01T00:00:00Z', '2030-01-01T00:00:00Z', ?, ?, '2026-10-07T00:00:00Z')",
                    (qid, subj, top, diff, marks, b"MLKEM768", b""),
                )
            conn.commit()
            conn.close()

            client = TestClient(server.app)
            coe_hdr = make_coe_headers(server)
            client.post(
                "/admin/operators",
                headers=coe_hdr,
                json={"username": "op_quota_1", "full_name": "Op Quota", "password": "StrongOpPassword!1"},
            )

            stats_res = client.get("/api/v1/vault-stats", headers=coe_hdr)
            self.assertEqual(stats_res.status_code, 200)
            os_stats = stats_res.json()["by_topic_difficulty"]["Operating Systems"]
            self.assertEqual(os_stats, {"easy": 2, "medium": 2, "hard": 1, "total": 5})

            topics_res = client.get("/admin/vault-topics", headers=coe_hdr)
            self.assertEqual(topics_res.status_code, 200)
            self.assertEqual(topics_res.json()["topic_inventory"]["Operating Systems"], {"easy": 2, "medium": 2, "hard": 1, "total": 5})

            # Retired USB endpoints must return 404
            self.assertEqual(client.get("/admin/provision/drives", headers=coe_hdr).status_code, 404)
            self.assertEqual(client.post("/api/v1/simulate-edge-print", headers=coe_hdr, json={}).status_code, 404)
            self.assertEqual(client.post("/api/v1/ingest", headers=coe_hdr, json={}).status_code, 404)

            # Insufficient stock rejection on /admin/print-jobs & /api/v1/fetch-paper
            fail_res = client.post(
                "/admin/print-jobs",
                headers=coe_hdr,
                json={
                    "assigned_operator": "op_quota_1",
                    "total_questions": 10,
                    "easy_pct": 30,
                    "medium_pct": 50,
                    "hard_pct": 20,
                    "topics": ["Operating Systems"],
                },
            )
            self.assertEqual(fail_res.status_code, 400)

            fetch_fail = client.post(
                "/api/v1/fetch-paper",
                headers=coe_hdr,
                json={"subject": "Operating Systems", "total_questions": 10, "easy_pct": 30, "medium_pct": 50, "hard_pct": 20},
            )
            self.assertEqual(fetch_fail.status_code, 400)

            ok_res = client.post(
                "/admin/print-jobs",
                headers=coe_hdr,
                json={
                    "assigned_operator": "op_quota_1",
                    "total_questions": 4,
                    "easy_pct": 50,
                    "medium_pct": 25,
                    "hard_pct": 25,
                    "topics": ["Operating Systems"],
                    "exam_title": "Operating Systems Unit Test",
                    "copies": 1,
                },
            )
            self.assertEqual(ok_res.status_code, 200, ok_res.text)
            self.assertEqual(ok_res.json()["job"]["difficulty_quota"], {"easy": 2, "medium": 1, "hard": 1})


if __name__ == "__main__":
    unittest.main()
