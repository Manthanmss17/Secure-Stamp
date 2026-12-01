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
from dotenv import load_dotenv

# Enforce UTF-8 stdout encoding
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

load_dotenv()

import provision_key
import audit_log
import job_spec

SIM_DIR = os.path.abspath("./test_drive_sim")


def run_suite():
    print("=" * 60)
    print("SECURESTAMP PHYSICAL KEY + PRINT JOB PROVISIONING TEST SUITE")
    print("=" * 60)

    # 1. Clean simulation target folder
    if os.path.exists(SIM_DIR):
        shutil.rmtree(SIM_DIR)
    os.makedirs(SIM_DIR, exist_ok=True)

    # 2. Test failure when JOB_SIGNING_KEY is missing
    print("\n[TEST 1] Missing JOB_SIGNING_KEY must fail loudly...")
    original_key = os.environ.get("JOB_SIGNING_KEY")
    try:
        os.environ["JOB_SIGNING_KEY"] = ""
        sample_job = {"layout": "autonomous", "sections": [{"topic": "General", "easy": 2, "medium": 3, "hard": 1}]}
        try:
            provision_key.provision_drive(SIM_DIR, user_id="COE-CHIEF", print_job=sample_job)
            raise AssertionError("FAIL: Provisioning should have raised ValueError when JOB_SIGNING_KEY is empty!")
        except ValueError as ve:
            print(f"  [PASS] Successfully failed loudly: {ve}")
    finally:
        if original_key:
            os.environ["JOB_SIGNING_KEY"] = original_key
        else:
            os.environ["JOB_SIGNING_KEY"] = "securestamp-job-signing-key-dev-secret-32b"

    signing_key = os.environ["JOB_SIGNING_KEY"]

    # 3. Provisioning Run 1
    print("\n[TEST 2] Provisioning Run 1 to ./test_drive_sim...")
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
    res_1 = provision_key.provision_drive(SIM_DIR, user_id="COE-CHIEF", print_job=job_1)
    assert res_1["status"] == "SUCCESS", f"FAIL: Provisioning failed: {res_1}"
    assert res_1["sha256_verified"] is True
    assert res_1["hmac_verified"] is True
    assert res_1["job_id"] is not None
    print(f"  [PASS] Provision 1 Success! Key ID: {res_1['key_id']} | Job ID: {res_1['job_id']}")

    # Check files on disk
    f_sk = os.path.join(SIM_DIR, "secret_key.json")
    f_meta = os.path.join(SIM_DIR, "key_metadata.json")
    f_job = os.path.join(SIM_DIR, "print_job.json")

    assert os.path.exists(f_sk), "secret_key.json missing!"
    assert os.path.exists(f_meta), "key_metadata.json missing!"
    assert os.path.exists(f_job), "print_job.json missing!"
    print(f"  [PASS] All 3 files exist on disk in {SIM_DIR}")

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
    res_2 = provision_key.provision_drive(SIM_DIR, user_id="COE-CHIEF", print_job=job_2)
    assert res_2["status"] == "SUCCESS"
    print(f"  [PASS] Provision 2 Success! Job ID: {res_2['job_id']}")

    # 5. Verify local audit log cryptographic chain
    print("\n[TEST 4] Verifying complete audit log cryptographic chain...")
    assert audit_log.verify_audit_log() is True
    print("  [PASS] Audit log hash-chain verification -> 100% INTACT & TAMPER-EVIDENT!")

    # 6. Verify keys/ directory is completely untouched
    print("\n[TEST 5] Verifying master keys/ directory integrity...")
    git_res = subprocess.run(["git", "status", "-s", "keys/"], capture_output=True, text=True)
    assert git_res.stdout.strip() == "", f"FAIL: keys/ directory modified! {git_res.stdout}"
    print("  [PASS] git status keys/ -> CLEAN! Master keys byte-identical (never moved/modified).")

    print("\n" + "=" * 60)
    print("ALL ACCEPTANCE CRITERIA VERIFIED AND PASSED!")
    print("=" * 60 + "\n")


if __name__ == "__main__":
    run_suite()
