"""
test_job_tamper.py
Verifies print_job.json HMAC-SHA256 tamper-evident integrity.
1. Tests that valid print_job passes verification.
2. Flips one count (or field) and asserts verification MUST fail.
3. Tests that missing or incorrect HMAC fails.
"""

import os
import sys
import json
import copy
from dotenv import load_dotenv

# Enforce UTF-8 stdout encoding
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

load_dotenv()

import job_spec
from edge_node import job_verify

SIGNING_KEY = os.environ.get("JOB_SIGNING_KEY", "securestamp-job-signing-key-dev-secret-32b")


def test_hmac_tamper_detection():
    print("[*] Running HMAC-SHA256 Tamper Detection Tests...")

    sample_job_params = {
        "layout": "autonomous",
        "exam_title": "INTERNAL ASSESSMENT - I",
        "institute": "Vasantdada Patil Pratishthan College of Engineering",
        "duration": "1 Hour",
        "instructions": "1. Q.1 is compulsory. 2. Attempt any 3.",
        "semester_name": "Class / Sem: BE / VII",
        "branch_name": "Information Technology",
        "copies": 1,
        "sections": [
            {"topic": "Data Mining & Analytics", "easy": 2, "medium": 3, "hard": 1},
            {"topic": "Operating Systems", "easy": 1, "medium": 2, "hard": 1}
        ]
    }

    # 1. Create valid signed job
    job = job_spec.create_signed_job(sample_job_params, SIGNING_KEY, user_id="COE-CHIEF")
    assert job["difficulty_quota"] == {"easy": 3, "medium": 5, "hard": 2}, (
        f"Unexpected difficulty_quota: {job.get('difficulty_quota')}"
    )
    assert job["total_questions"] == 10
    print(f"  [+] Created signed job: {job['job_id']} | difficulty_quota={job['difficulty_quota']}")
    print(f"  [+] HMAC Signature: {job['hmac']}")

    # 2. Verify unmodified job passes HMAC & quota validation
    assert job_spec.verify_job_hmac(job, SIGNING_KEY) is True, "FAIL: Unmodified job should pass HMAC verification!"
    job_verify.validate_difficulty_quota(job)
    print("  [PASS] Unmodified print_job.json HMAC + difficulty_quota verification -> PASSED")

    # 3. Tamper test: Flip one count in sections (easy: 2 -> 3)
    tampered_job = copy.deepcopy(job)
    tampered_job["sections"][0]["easy"] = 3
    assert job_spec.verify_job_hmac(tampered_job, SIGNING_KEY) is False, "FAIL: Tampered section count should be detected!"
    print("  [PASS] Tampered section count ('easy': 2 -> 3) -> REJECTED (HMAC Mismatch)")

    # 3b. Tamper test: Modify difficulty_quota values directly (easy, medium, hard)
    for tier, new_val in (("easy", 4), ("medium", 2), ("hard", 0)):
        tampered_quota = copy.deepcopy(job)
        tampered_quota["difficulty_quota"][tier] = new_val
        assert job_spec.verify_job_hmac(tampered_quota, SIGNING_KEY) is False, (
            f"FAIL: Tampered difficulty_quota['{tier}'] should be rejected by HMAC!"
        )
        print(f"  [PASS] Tampered difficulty_quota['{tier}'] -> REJECTED (HMAC Mismatch)")

    # 3c. Structural validation of difficulty_quota in job_verify (and legacy compatibility)
    legacy_job = copy.deepcopy(job)
    legacy_job.pop("difficulty_quota", None)
    legacy_job.pop("total_questions", None)
    job_verify.validate_difficulty_quota(legacy_job)
    print("  [PASS] Legacy job omitting difficulty_quota -> ACCEPTED (Backwards Compatible)")

    for bad_label, mutator in (
        ("missing hard key", lambda j: j["difficulty_quota"].pop("hard")),
        ("negative count", lambda j: j["difficulty_quota"].update({"easy": -1})),
        ("boolean count", lambda j: j["difficulty_quota"].update({"medium": True})),
        ("sum mismatch vs total_questions", lambda j: j["difficulty_quota"].update({"hard": 99})),
    ):
        bad_job = copy.deepcopy(job)
        mutator(bad_job)
        try:
            job_verify.validate_difficulty_quota(bad_job)
            raise AssertionError(f"FAIL: {bad_label} should raise JobVerificationError!")
        except job_verify.JobVerificationError:
            print(f"  [PASS] Invalid difficulty_quota ({bad_label}) -> REJECTED (JobVerificationError)")

    # 4. Tamper test: Flip copies count
    tampered_job_copies = copy.deepcopy(job)
    tampered_job_copies["copies"] = 5
    assert job_spec.verify_job_hmac(tampered_job_copies, SIGNING_KEY) is False, "FAIL: Tampered copies should be detected!"
    print("  [PASS] Tampered copies count ('copies': 1 -> 5) -> REJECTED (HMAC Mismatch)")

    # 5. Tamper test: Alter layout
    tampered_job_layout = copy.deepcopy(job)
    tampered_job_layout["layout"] = "thermal"
    assert job_spec.verify_job_hmac(tampered_job_layout, SIGNING_KEY) is False, "FAIL: Tampered layout should be detected!"
    print("  [PASS] Tampered layout ('autonomous' -> 'thermal') -> REJECTED (HMAC Mismatch)")

    # 6. Tamper test: Wrong signing key
    assert job_spec.verify_job_hmac(job, "wrong-key-12345") is False, "FAIL: Wrong key should fail verification!"
    print("  [PASS] Verification with incorrect signing key -> REJECTED")

    # 7. Test file on disk if test_drive_sim has a print_job.json
    sim_job_path = os.path.join(".", "test_drive_sim", "print_job.json")
    if os.path.exists(sim_job_path):
        with open(sim_job_path, "r", encoding="utf-8") as f:
            disk_job = json.load(f)
        assert job_spec.verify_job_hmac(disk_job, SIGNING_KEY) is True, f"FAIL: {sim_job_path} failed verification!"
        job_verify.validate_difficulty_quota(disk_job)
        print(f"  [PASS] Verified existing disk file at {sim_job_path} -> PASSED")

    print("\n[SUCCESS] ALL TAMPER TESTS PASSED PERFECTLY!\n")


if __name__ == "__main__":
    test_hmac_tamper_detection()
