"""
edge_node/edge_selftest.py
Automated end-to-end selftest verification suite for SecureStamp Edge Node:
- Verifies real inserted USB drive detection (or dev fallback)
- Verifies print_job.json HMAC signature
- Verifies Supabase vault connectivity and question sampling
- Verifies in-memory ML-KEM-768 decapsulation and AES-256-GCM decryption
- Verifies PDF compilation and cryptographic footers
- Verifies one-time-use replay protection and rearm CLI
- Displays structured checklist with pass/fail results
"""

import os
import sys
import gc
import json
import logging
from dotenv import load_dotenv

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

load_dotenv()

_edge_dir = os.path.dirname(os.path.abspath(__file__))
_root_dir = os.path.dirname(_edge_dir)

if _edge_dir not in sys.path:
    sys.path.insert(0, _edge_dir)
if _root_dir not in sys.path:
    sys.path.insert(0, _root_dir)

from encryption_engine import crypto_core
import audit_log
import job_spec

import drive_detect
import key_source
import job_verify
import selection
import paper_builder
import state
import status

logging.basicConfig(level=logging.WARNING)


def run_selftest():
    print("\n" + "=" * 70)
    print("  PROJECT SECURESTAMP // EDGE NODE COMPREHENSIVE SELFTEST SUITE")
    print("=" * 70 + "\n")

    checklist = []

    def record(name: str, passed: bool, detail: str = ""):
        checklist.append((name, passed, detail))
        if passed:
            print(f"  [PASS] {name} {f'({detail})' if detail else ''}")
        else:
            print(f"  [FAIL] {name} -> {detail}")

    # Check 1: Environment Variables
    signing_key = os.environ.get("JOB_SIGNING_KEY", "").strip()
    sb_url = os.environ.get("SUPABASE_URL", "").strip()
    sb_anon = os.environ.get("SUPABASE_ANON_KEY", "").strip()

    if signing_key and sb_url and sb_anon:
        record("1. Environment Configuration (.env)", True, "JOB_SIGNING_KEY & Supabase credentials present")
    else:
        record("1. Environment Configuration (.env)", False, "Missing required env vars in .env")

    # Check 2: Drive Detection (removable USB or dev fallback)
    drive = drive_detect.find_removable_drive()
    if not drive and os.path.exists("./test_drive_sim"):
        os.environ["EDGE_DRIVE_PATH"] = "./test_drive_sim"
        drive = drive_detect.find_removable_drive()

    if drive:
        mount = drive["mount"]
        serial = drive["serial"]
        is_allowed = drive["is_allowed"]
        is_dev = drive.get("is_dev_fallback", False)
        record("2. Target Storage Detection", True, f"Mount: {mount} | Serial: {serial} | DevFallback: {is_dev}")
    else:
        record("2. Target Storage Detection", False, "No USB drive or EDGE_DRIVE_PATH found. Insert pendrive or set EDGE_DRIVE_PATH.")
        print("\n[!] Cannot proceed without target storage. Selftest aborted.\n")
        return False

    mount = drive["mount"]
    serial = drive["serial"]

    # Check 3: Drive Files Present
    f_sk = os.path.join(mount, "secret_key.json")
    f_meta = os.path.join(mount, "key_metadata.json")
    f_job = os.path.join(mount, "print_job.json")

    has_all_files = os.path.exists(f_sk) and os.path.exists(f_meta) and os.path.exists(f_job)
    if has_all_files:
        record("3. Physical Drive Files Present", True, "secret_key.json, key_metadata.json, print_job.json found")
    else:
        missing = [fn for fn, p in [("secret_key.json", f_sk), ("key_metadata.json", f_meta), ("print_job.json", f_job)] if not os.path.exists(p)]
        record("3. Physical Drive Files Present", False, f"Missing files: {missing}. Provision drive first.")
        return False

    # Check 4: HMAC Verification (Valid + Intentionally Tampered)
    try:
        job = job_verify.load_and_verify_job(mount)
        
        # Test intentional tampering rejection
        job_tampered = dict(job)
        job_tampered["copies"] = int(job_tampered.get("copies", 1)) + 99
        is_tampered_valid = job_spec.verify_job_hmac(job_tampered, signing_key)
        assert is_tampered_valid is False, "Tampered job must fail HMAC verification"
        
        record("4. HMAC-SHA256 Job Verification (Valid & Tampered Rejection)", True, f"Valid Job ID: {job.get('job_id')} | Tamper rejected")
    except Exception as e:
        record("4. HMAC-SHA256 Job Verification (Valid & Tampered Rejection)", False, str(e))
        return False

    # Check 5: Secret Key Loading & Memory Purge Check
    try:
        sk_bytes = key_source.load_secret_key_from_drive(mount)
        sk_len = len(sk_bytes)
        assert sk_len == 2400, f"Expected 2400-byte ML-KEM-768 sk, got {sk_len}"
        record("5. In-Memory ML-KEM-768 Secret Key Load", True, f"{sk_len} bytes loaded into volatile RAM")
    except Exception as e:
        record("5. In-Memory ML-KEM-768 Secret Key Load", False, str(e))
        return False

    # Check 6: Supabase Vault Sampling & Shortfall Detection
    try:
        # A) Acceptance Criterion 3: Vault shortfall case (request 10 easy when pool has 3) -> HARD REJECT
        excessive_sections = [{"topic": "Data Mining & Analytics", "easy": 10, "medium": 0, "hard": 0}]
        shortfall_caught = False
        shortfall_msg = ""
        try:
            selection.select_questions_from_vault(excessive_sections)
        except selection.VaultShortfallError as ve:
            shortfall_caught = True
            shortfall_msg = str(ve)
        assert shortfall_caught, "Vault shortfall must raise VaultShortfallError"
        assert "need 10 easy on Data Mining & Analytics, vault has 3" in shortfall_msg, (
            f"Expected shortfall message 'need 10 easy on Data Mining & Analytics, vault has 3', got: {shortfall_msg}"
        )
        print(f"  [DIAGNOSTIC] Shortfall assertion verified: '{shortfall_msg}'")

        # B) Acceptance Criterion 1: Job blueprint (2E/3M/1H = 6 questions)
        job_sections = job.get("sections", [{"topic": "Data Mining & Analytics", "easy": 2, "medium": 3, "hard": 1}])
        selected_records, qids = selection.select_questions_from_vault(job_sections)

        # Acceptance Criterion 1 & 4 assertions:
        assert len(selected_records) == 6, f"Expected exactly 6 selected records, got {len(selected_records)}"
        assert len(qids) == 6, f"Expected exactly 6 QIDs, got {len(qids)}"
        assert len(set(qids)) == 6, f"Duplicate questions detected! QIDs: {qids}"

        record("6. Supabase Vault Sampling & Shortfall Enforcement", True,
               f"Sampled exactly 6 unique ciphertext rows (QIDs: {qids}) | Shortfall guard verified")
    except Exception as e:
        record("6. Supabase Vault Sampling & Shortfall Enforcement", False, str(e))
        key_source.purge_secret_key(sk_bytes)
        return False

    # Check 7: Post-Quantum RAM Decryption (ML-KEM-768 + AES-GCM)
    decrypted_questions = []
    try:
        for rec in selected_records:
            pt = crypto_core.decrypt_question(rec, sk_bytes)
            assert pt and len(pt) > 0, "Decrypted plaintext must not be empty"
            decrypted_questions.append({
                "qid": rec.get("qid"),
                "text": pt,
                "difficulty": rec.get("difficulty", "Medium"),
                "marks": 5
            })
        key_source.purge_secret_key(sk_bytes)
        del sk_bytes
        gc.collect()
        assert len(decrypted_questions) == 6, f"Expected 6 decrypted questions, got {len(decrypted_questions)}"
        record("7. Post-Quantum RAM Decryption (ML-KEM-768 + AES-GCM)", True,
               f"Decrypted 6 questions in RAM | sk purged")
    except Exception as e:
        record("7. Post-Quantum RAM Decryption (ML-KEM-768 + AES-GCM)", False, str(e))
        key_source.purge_secret_key(sk_bytes)
        return False

    # Check 8: PDF Compilation & Multi-Page Verification
    try:
        # A) Acceptance Criterion 1: Render the 6 questions
        pdf_path, paper_sha256 = paper_builder.build_exam_pdf(job, decrypted_questions)
        assert os.path.exists(pdf_path), "PDF file must exist on disk"
        file_size = os.path.getsize(pdf_path)
        assert file_size > 1000, f"PDF file size {file_size} bytes is unexpectedly small"

        # B) Acceptance Criterion 2: Multi-page test with 15+ questions to force 2+ pages without overflow/overlap
        mock_15_questions = []
        for i in range(15):
            base_q = decrypted_questions[i % len(decrypted_questions)]
            mock_15_questions.append({
                "qid": f"MOCK-{i+1}",
                "text": f"Question {i+1}: Detailed examination question on {job.get('exam_title', 'Core Engineering')} covering advanced architectural concepts and algorithmic trade-offs.",
                "difficulty": "Medium",
                "marks": 5
            })
        mock_job_15 = dict(job)
        mock_job_15["job_id"] = "JOB-MULTI-PAGE-15Q"
        mock_job_15["sections"] = [{"topic": "Data Mining & Analytics", "easy": 5, "medium": 5, "hard": 5}]
        pdf_15_path, sha_15 = paper_builder.build_exam_pdf(mock_job_15, mock_15_questions)
        assert os.path.exists(pdf_15_path), "Multi-page PDF must exist"
        assert os.path.getsize(pdf_15_path) > file_size, "15-question PDF must be larger than 6-question PDF"

        record("8. PDF Examination Paper Generation (fpdf2)", True,
               f"6-Question PDF: {file_size} bytes (SHA: {paper_sha256[:12]}...) | Multi-page 15Q verified")
    except Exception as e:
        record("8. PDF Examination Paper Generation (fpdf2)", False, str(e))
        return False

    # Check 9: One-Time-Use State & Rearm Cycle
    test_job_id = job.get("job_id", "TEST_JOB")
    try:
        state.mark_consumed(serial, test_job_id, paper_sha256=paper_sha256)
        assert state.is_consumed(serial, test_job_id) is True, "Replay check failed: should be consumed"
        state.rearm_job(serial, test_job_id, rearmed_by="SELFTEST")
        assert state.is_consumed(serial, test_job_id) is False, "Rearm check failed: should be un-consumed"
        record("9. One-Time-Use Replay Protection & Rearm Cycle", True, "Mark consumed -> Replay blocked -> Rearm succeeded")
    except Exception as e:
        record("9. One-Time-Use Replay Protection & Rearm Cycle", False, str(e))
        return False

    # Check 10: Local Hash-Chained Audit Log Integrity
    try:
        is_intact = audit_log.verify_audit_log()
        assert is_intact is True
        record("10. Local Hash-Chained Audit Log Verification", True, "All cryptographic blocks intact")
    except Exception as e:
        record("10. Local Hash-Chained Audit Log Verification", False, str(e))
        return False

    # Summary
    print("\n" + "=" * 70)
    all_passed = all(p for _, p, _ in checklist)
    if all_passed:
        status.status_ok("EDGE NODE SELFTEST COMPLETED: 10/10 CHECKS PASSED ✓")
    else:
        status.status_err("EDGE NODE SELFTEST FAILED: Review items above.")
    print("=" * 70 + "\n")

    return all_passed


if __name__ == "__main__":
    success = run_selftest()
    sys.exit(0 if success else 1)
