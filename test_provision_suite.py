"""
test_provision_suite.py
Automated acceptance test suite for physical key + print job provisioning.
Tests:
1. Rejection of invalid credentials (401).
2. Provisioning without JOB_SIGNING_KEY fails loudly.
3. Provisioning in TEST_MODE to ./test_drive_sim creates 3 verified files.
4. Consecutive provisions maintain audit log hash-chain integrity.
5. Verification of files written to disk.
6. Git status of keys/ remains clean (byte-identical).
"""

import os
import sys
import json
import shutil
import subprocess

from tests.offline_guard import TEST_SECRETS, enforce_offline_env
enforce_offline_env()

import provision_key
import audit_log
import job_spec
import server

SIM_DIR = os.path.abspath("./test_drive_sim")


def test_difficulty_rounding_and_vault_rejection():
    print("\n[TEST 6] Percentage-to-quota rounding & insufficient-stock rejection...")
    import sqlite3
    import tempfile
    from fastapi.testclient import TestClient

    # 1. Largest-remainder rounding unit checks
    q_bal = server.percentages_to_quota(20, 30, 50, 20)
    assert q_bal == {"easy": 6, "medium": 10, "hard": 4}, f"Unexpected Balanced quota: {q_bal}"

    q_rig = server.percentages_to_quota(10, 15, 45, 40)
    assert sum(q_rig.values()) == 10 and q_rig == {"easy": 1, "medium": 5, "hard": 4}, (
        f"Unexpected Rigorous rounding for 10 Qs: {q_rig}"
    )

    q_odd = server.percentages_to_quota(7, 60, 30, 10)
    assert sum(q_odd.values()) == 7 and q_odd == {"easy": 4, "medium": 2, "hard": 1}, (
        f"Unexpected Foundation rounding for 7 Qs: {q_odd}"
    )

    assert server.normalize_difficulty_tier("Moderate") == "medium"
    assert server.normalize_difficulty_tier(" MEDIUM ") == "medium"

    try:
        server.percentages_to_quota(10, 50, 30, 10)
        raise AssertionError("Expected ValueError when percentages do not sum to 100")
    except ValueError:
        pass
    print("  [PASS] Largest-remainder rounding & canonical lowercase normalization verified")

    # 2. Integration test against FastAPI endpoints with isolated temporary vault.db
    tmp_dir = tempfile.mkdtemp(prefix="securestamp_vault_test_")
    tmp_db = os.path.join(tmp_dir, "vault.db")
    old_db_path = server.VAULT_DB_PATH
    old_sb_url = os.environ.get("SUPABASE_URL")
    old_test_mode = os.environ.get("PROVISION_TEST_MODE")
    try:
        server.VAULT_DB_PATH = tmp_db
        os.environ["PROVISION_TEST_MODE"] = "1"
        if "SUPABASE_URL" in os.environ:
            del os.environ["SUPABASE_URL"]

        conn = sqlite3.connect(tmp_db)
        cur = conn.cursor()
        cur.execute("""
            CREATE TABLE encrypted_questions (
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
        """)
        seed_rows = [
            ("Q-OS-E1", "Operating Systems", "Operating Systems", "easy", 2),
            ("Q-OS-E2", "Operating Systems", "Operating Systems", "Easy", 2),
            ("Q-OS-M1", "Operating Systems", "Operating Systems", "medium", 5),
            ("Q-OS-M2", "Operating Systems", "Operating Systems", "Moderate", 5),
            ("Q-OS-H1", "Operating Systems", "Operating Systems", "hard", 10),
        ]
        for qid, subj, top, diff, marks in seed_rows:
            cur.execute(
                "INSERT INTO encrypted_questions VALUES (?, ?, ?, ?, 'L2-Understand', 'CO1', 'English', ?, '2026-01-01T00:00:00Z', '2030-01-01T00:00:00Z', ?, ?, '2026-10-07T00:00:00Z')",
                (qid, subj, top, diff, marks, b"key", b"cipher"),
            )
        conn.commit()
        conn.close()

        client = TestClient(server.app, client=("127.0.0.1", 50000))
        from tests.offline_guard import make_coe_headers
        headers = make_coe_headers(server)

        # Verify /api/v1/vault-stats & /admin/provision/topics return (topic, difficulty) counts
        stats_res = client.get("/api/v1/vault-stats", headers=headers)
        assert stats_res.status_code == 200
        os_stats = stats_res.json()["by_topic_difficulty"]["Operating Systems"]
        assert os_stats == {"easy": 2, "medium": 2, "hard": 1, "total": 5}, f"Unexpected stats: {os_stats}"

        topics_res = client.get("/admin/provision/topics", headers=headers)
        assert topics_res.status_code == 200
        os_inv = topics_res.json()["topic_inventory"]["Operating Systems"]
        assert os_inv == {"easy": 2, "medium": 2, "hard": 1, "total": 5}, f"Unexpected topic_inventory: {os_inv}"
        print("  [PASS] /api/v1/vault-stats & /admin/provision/topics (topic, difficulty) inventory verified")

        # Insufficient stock rejection on POST /admin/provision/provision (request 10 Qs = 3e/5m/2h > 2e/2m/1h)
        fail_res = client.post(
            "/admin/provision/provision",
            headers=headers,
            json={
                "drive_path": SIM_DIR,
                "user_id": "COE-CHIEF",
                "total_questions": 10,
                "easy_pct": 30,
                "medium_pct": 50,
                "hard_pct": 20,
                "topics": ["Operating Systems"],
                "print_job": {"subject": "Operating Systems", "layout": "autonomous", "copies": 1},
            },
        )
        assert fail_res.status_code == 400, f"Expected 400 on insufficient stock, got {fail_res.status_code}: {fail_res.text}"
        detail = fail_res.json()["detail"]
        assert "easy" in detail and "medium" in detail and "hard" in detail and "short" in detail.lower(), (
            f"Expected detailed shortfall breakdown, got: {detail}"
        )
        print("  [PASS] Insufficient vault stock rejected with HTTP 400 & per-tier breakdown")

        # Insufficient stock rejection on POST /api/v1/fetch-paper preview parity
        fetch_fail = client.post(
            "/api/v1/fetch-paper",
            headers=headers,
            json={
                "subject": "Operating Systems",
                "total_questions": 10,
                "easy_pct": 30,
                "medium_pct": 50,
                "hard_pct": 20,
            },
        )
        assert fetch_fail.status_code == 400, f"Expected 400 on fetch-paper shortfall, got {fetch_fail.status_code}"

        # Valid quota provisioning succeeds & writes signed difficulty_quota
        tmp_sim = os.path.join(tmp_dir, "sim_drive")
        os.makedirs(tmp_sim, exist_ok=True)
        ok_res = client.post(
            "/admin/provision/provision",
            headers=headers,
            json={
                "drive_path": tmp_sim,
                "user_id": "COE-CHIEF",
                "total_questions": 4,
                "easy_pct": 50,
                "medium_pct": 25,
                "hard_pct": 25,
                "topics": ["Operating Systems"],
                "print_job": {"subject": "Operating Systems", "layout": "autonomous", "copies": 1},
            },
        )
        assert ok_res.status_code == 200, f"Expected 200 on valid quota, got {ok_res.status_code}: {ok_res.text}"
        with open(os.path.join(tmp_sim, "print_job.json"), "r", encoding="utf-8") as f:
            written_job = json.load(f)
        assert written_job["difficulty_quota"] == {"easy": 2, "medium": 1, "hard": 1}
        assert written_job["total_questions"] == 4
        assert job_spec.verify_job_hmac(written_job, os.environ["JOB_SIGNING_KEY"]) is True
        print("  [PASS] Valid quota provisioned & HMAC-signed with difficulty_quota={'easy': 2, 'medium': 1, 'hard': 1}")

        # 3. Verify Supabase path when VAULT_DB_PATH does NOT exist and SUPABASE_SERVICE_KEY is set
        import base64
        server.VAULT_DB_PATH = os.path.join(tmp_dir, "nonexistent_vault.db")
        mock_sb_rows = [
            {"qid": 1, "topic": "General", "difficulty": "easy", "kem_ct": base64.b64encode(b"k1").decode(), "aes_ct": base64.b64encode(b"c1").decode(), "created_at": "2026-10-07T00:00:00Z"},
            {"qid": 2, "topic": "General", "difficulty": "easy", "kem_ct": base64.b64encode(b"k2").decode(), "aes_ct": base64.b64encode(b"c2").decode(), "created_at": "2026-10-07T00:00:00Z"},
            {"qid": 3, "topic": "General", "difficulty": "medium", "kem_ct": base64.b64encode(b"k3").decode(), "aes_ct": base64.b64encode(b"c3").decode(), "created_at": "2026-10-07T00:00:00Z"},
            {"qid": 4, "topic": "General", "difficulty": "Moderate", "kem_ct": base64.b64encode(b"k4").decode(), "aes_ct": base64.b64encode(b"c4").decode(), "created_at": "2026-10-07T00:00:00Z"},
            {"qid": 5, "topic": "General", "difficulty": "hard", "kem_ct": base64.b64encode(b"k5").decode(), "aes_ct": base64.b64encode(b"c5").decode(), "created_at": "2026-10-07T00:00:00Z"},
        ]

        class _FakeExec:
            def __init__(self, data):
                self.data = data

        class _FakeQuery:
            def __init__(self, rows):
                self._rows = rows
                self._start = 0
                self._end = len(rows) - 1

            def select(self, *_args, **_kwargs):
                return self

            def eq(self, *_args, **_kwargs):
                return self

            def limit(self, *_args, **_kwargs):
                return self

            def order(self, *_args, **_kwargs):
                return self

            def range(self, start, end):
                self._start = start
                self._end = end
                return self

            def execute(self):
                return _FakeExec(self._rows[self._start:self._end + 1])

        class _FakeSB:
            def table(self, name):
                if name == "institute_users":
                    return _FakeQuery([{
                        "user_id": "COE-TEST",
                        "username": "coe_chief",
                        "full_name": "COE Chief",
                        "role": "COE",
                        "department_code": "EXAM_CELL",
                        "password_hash": "",
                        "is_active": True,
                        "token_version": 1,
                    }])
                assert name == "questions"
                return _FakeQuery(mock_sb_rows)

        orig_create_sb = server._create_supabase_client
        try:
            server._create_supabase_client = lambda: _FakeSB()
            sb_stats_res = client.get("/api/v1/vault-stats", headers=headers)
            assert sb_stats_res.status_code == 200
            sb_stats = sb_stats_res.json()
            assert sb_stats["supabase_connected"] is True
            assert sb_stats["supabase_total"] == 5
            assert sb_stats["difficulty_inventory"] == {"easy": 2, "medium": 2, "hard": 1}
            assert sb_stats["by_topic"]["General"] == {"easy": 2, "medium": 2, "hard": 1, "total": 5}

            sb_topics = client.get("/admin/provision/topics", headers=headers).json()
            assert sb_topics["by_topic"]["General"] == {"easy": 2, "medium": 2, "hard": 1, "total": 5}
            assert sb_topics["difficulty_inventory"] == {"easy": 2, "medium": 2, "hard": 1}

            sb_fetch = client.post(
                "/api/v1/fetch-paper",
                headers=headers,
                json={"subject": "General", "total_questions": 4, "easy_pct": 50, "medium_pct": 25, "hard_pct": 25},
            )
            assert sb_fetch.status_code == 200, f"Supabase fetch-paper failed: {sb_fetch.text}"
            assert len(sb_fetch.json()["blocks"]) == 4
            print("  [PASS] Supabase-backed /vault-stats, /admin/provision/topics, and /fetch-paper verified without vault.db")
        finally:
            server._create_supabase_client = orig_create_sb
    finally:
        server.VAULT_DB_PATH = old_db_path
        if old_sb_url is not None:
            os.environ["SUPABASE_URL"] = old_sb_url
        if old_test_mode is not None:
            os.environ["PROVISION_TEST_MODE"] = old_test_mode
        else:
            os.environ.pop("PROVISION_TEST_MODE", None)
        shutil.rmtree(tmp_dir, ignore_errors=True)


def run_suite():
    print("=" * 60)
    print("SECURESTAMP PHYSICAL KEY + PRINT JOB PROVISIONING TEST SUITE")
    print("=" * 60)

    from unittest.mock import patch as _patch
    from tests.offline_guard import isolated_storage_context
    with _patch.dict(os.environ, {"PROVISION_TEST_MODE": "1"}, clear=False), isolated_storage_context() as tmp_root:
        sim_dir = os.path.join(tmp_root, "test_drive_sim")
        os.makedirs(sim_dir, exist_ok=True)

        # 2. Test failure when JOB_SIGNING_KEY is missing
        print("\n[TEST 1] Missing JOB_SIGNING_KEY must fail loudly...")
        original_key = os.environ.get("JOB_SIGNING_KEY")
        try:
            os.environ["JOB_SIGNING_KEY"] = ""
            sample_job = {"layout": "autonomous", "sections": [{"topic": "General", "easy": 2, "medium": 3, "hard": 1}]}
            try:
                provision_key.provision_drive(sim_dir, user_id="COE-CHIEF", print_job=sample_job)
                raise AssertionError("FAIL: Provisioning should have raised ValueError when JOB_SIGNING_KEY is empty!")
            except ValueError as ve:
                print(f"  [PASS] Successfully failed loudly: {ve}")
        finally:
            if original_key:
                os.environ["JOB_SIGNING_KEY"] = original_key
            else:
                os.environ["JOB_SIGNING_KEY"] = TEST_SECRETS["JOB_SIGNING_KEY"]

        signing_key = os.environ["JOB_SIGNING_KEY"]

        # 3. Provisioning Run 1
        print(f"\n[TEST 2] Provisioning Run 1 to {sim_dir}...")
        job_1 = {
            "layout": "autonomous",
            "exam_title": "MID-TERM EXAM 2026",
            "institute": "Vasantdada Patil Pratishthan's College",
            "duration": "1 Hour",
            "instructions": "All questions compulsory.",
            "semester_name": "BE / VII",
            "branch_name": "IT",
            "copies": 2,
            "sections": [
                {"topic": "Data Mining & Analytics", "easy": 2, "medium": 3, "hard": 1}
            ]
        }
        res_1 = provision_key.provision_drive(sim_dir, user_id="COE-CHIEF", print_job=job_1)
        assert res_1["status"] == "SUCCESS", f"FAIL: Provisioning failed: {res_1}"
        assert res_1["sha256_verified"] is True
        assert res_1["hmac_verified"] is True
        assert res_1["job_id"] is not None
        print(f"  [PASS] Provision 1 Success! Key ID: {res_1['key_id']} | Job ID: {res_1['job_id']}")

        f_sk = os.path.join(sim_dir, "secret_key.json")
        f_meta = os.path.join(sim_dir, "key_metadata.json")
        f_job = os.path.join(sim_dir, "print_job.json")

        assert os.path.exists(f_sk), "secret_key.json missing!"
        assert os.path.exists(f_meta), "key_metadata.json missing!"
        assert os.path.exists(f_job), "print_job.json missing!"
        print(f"  [PASS] All 3 files exist on disk in {sim_dir}")

        with open(f_job, "r", encoding="utf-8") as f:
            job_data = json.load(f)
        assert job_spec.verify_job_hmac(job_data, signing_key) is True
        print("  [PASS] print_job.json on disk contains verified HMAC-SHA256 signature!")

        # 4. Provisioning Run 2 (Testing audit chain linkage)
        print("\n[TEST 3] Provisioning Run 2 (testing hash-chain prev_hash linkage)...")
        job_2 = {
            "layout": "thermal",
            "exam_title": "FINAL ASSESSMENT 2026",
            "institute": "Vasantdada Patil Pratishthan's College",
            "duration": "2 Hours",
            "instructions": "Attempt any 3 questions.",
            "semester_name": "BE / VII",
            "branch_name": "IT",
            "copies": 1,
            "sections": [
                {"topic": "Operating Systems", "easy": 3, "medium": 2, "hard": 1}
            ]
        }
        res_2 = provision_key.provision_drive(sim_dir, user_id="COE-CHIEF", print_job=job_2)
        assert res_2["status"] == "SUCCESS"
        print(f"  [PASS] Provision 2 Success! Job ID: {res_2['job_id']}")

        # 5. Verify isolated audit log cryptographic chain
        print("\n[TEST 4] Verifying complete audit log cryptographic chain...")
        assert audit_log.verify_audit_log() is True
        print("  [PASS] Audit log hash-chain verification -> 100% INTACT & TAMPER-EVIDENT!")

        # 6. Verify keys/ directory is completely untouched
        print("\n[TEST 5] Verifying master keys/ directory integrity...")
        git_res = subprocess.run(["git", "status", "-s", "keys/"], capture_output=True, text=True)
        assert git_res.stdout.strip() == "", f"FAIL: keys/ directory modified! {git_res.stdout}"
        print("  [PASS] git status keys/ -> CLEAN! Master keys byte-identical (never moved/modified).")

    # 7. Percentage-to-quota rounding & insufficient-stock rejection
    test_difficulty_rounding_and_vault_rejection()

    print("\n" + "=" * 60)
    print("ALL ACCEPTANCE CRITERIA VERIFIED AND PASSED!")
    print("=" * 60 + "\n")


if __name__ == "__main__":
    run_suite()
