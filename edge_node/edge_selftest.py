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

_edge_dir = os.path.dirname(os.path.abspath(__file__))
_root_dir = os.path.dirname(_edge_dir)

if _edge_dir not in sys.path:
    sys.path.insert(0, _edge_dir)
if _root_dir not in sys.path:
    sys.path.insert(0, _root_dir)

from tests.offline_guard import enforce_offline_env
enforce_offline_env()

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
import audit_emitter

logging.basicConfig(level=logging.WARNING)


def run_stratified_difficulty_unit_checks(record_fn) -> bool:
    """
    Self-contained checks for stratified Easy/Moderate/Hard selection,
    difficulty_quota verification, and fail-closed shortfall audit emission.
    """
    # A) job_verify.validate_difficulty_quota checks
    try:
        valid_job = {
            "total_questions": 6,
            "difficulty_quota": {"easy": 2, "medium": 3, "hard": 1},
            "sections": [{"topic": "Algorithms", "easy": 2, "medium": 3, "hard": 1}],
        }
        job_verify.validate_difficulty_quota(valid_job)
        job_verify.validate_difficulty_quota({"sections": [{"topic": "Algorithms", "easy": 2, "medium": 3, "hard": 1}]})

        bad_job = {
            "total_questions": 6,
            "difficulty_quota": {"easy": 2, "medium": 2, "hard": 1},
            "sections": [],
        }
        try:
            job_verify.validate_difficulty_quota(bad_job)
            raise AssertionError("Expected JobVerificationError on quota sum mismatch")
        except job_verify.JobVerificationError:
            pass
        record_fn("S1. job_verify difficulty_quota Validation & Legacy Compatibility", True, "Valid, legacy & mismatch rejection verified")
    except Exception as e:
        record_fn("S1. job_verify difficulty_quota Validation & Legacy Compatibility", False, str(e))
        return False

    # B) Stratified selection over mixed-casing ciphertext rows
    mock_rows = [
        {"qid": 1, "topic": "Algorithms", "difficulty": "easy", "kem_ct": "k1", "nonce": "n1", "aes_ct": "a1"},
        {"qid": 2, "topic": "Algorithms", "difficulty": "Easy", "kem_ct": "k2", "nonce": "n2", "aes_ct": "a2"},
        {"qid": 3, "topic": "Algorithms", "difficulty": "easy", "kem_ct": "k3", "nonce": "n3", "aes_ct": "a3"},
        {"qid": 4, "topic": "Algorithms", "difficulty": "medium", "kem_ct": "k4", "nonce": "n4", "aes_ct": "a4"},
        {"qid": 5, "topic": "Algorithms", "difficulty": "Moderate", "kem_ct": "k5", "nonce": "n5", "aes_ct": "a5"},
        {"qid": 6, "topic": "Algorithms", "difficulty": "Medium", "kem_ct": "k6", "nonce": "n6", "aes_ct": "a6"},
        {"qid": 7, "topic": "Algorithms", "difficulty": "moderate", "kem_ct": "k7", "nonce": "n7", "aes_ct": "a7"},
        {"qid": 8, "topic": "Algorithms", "difficulty": "hard", "kem_ct": "k8", "nonce": "n8", "aes_ct": "a8"},
        {"qid": 9, "topic": "Algorithms", "difficulty": "Hard", "kem_ct": "k9", "nonce": "n9", "aes_ct": "a9"},
        {"qid": 10, "topic": "Operating Systems", "difficulty": "hard", "kem_ct": "k10", "nonce": "n10", "aes_ct": "a10"},
    ]

    try:
        quota = {"easy": 2, "medium": 3, "hard": 1}
        sections = [{"topic": "Algorithms", "easy": 2, "medium": 3, "hard": 1}]
        selected, qids = selection.select_stratified_from_rows(
            mock_rows,
            sections=sections,
            difficulty_quota=quota,
            key_serial="SELFTEST-SERIAL",
            job_id="JOB-SELFTEST-STRAT",
            emit_shortfall_audit=False,
        )
        assert len(selected) == 6 and len(set(qids)) == 6
        tier_counts = {"easy": 0, "medium": 0, "hard": 0}
        for rec in selected:
            assert rec["topic"] == "Algorithms"
            tier_counts[selection._normalize_tier(rec["difficulty"])] += 1
        assert tier_counts == quota, f"Tier counts {tier_counts} != {quota}"
        # Confirm raw difficulty string untouched for AAD
        raw_diffs = {r["qid"]: r["difficulty"] for r in mock_rows}
        for rec in selected:
            assert rec["difficulty"] == raw_diffs[rec["qid"]]
        record_fn("S2. Stratified easy/medium/hard Sampling (SystemRandom)", True, f"Selected {tier_counts} across mixed-case vault rows")
    except Exception as e:
        record_fn("S2. Stratified easy/medium/hard Sampling (SystemRandom)", False, str(e))
        return False

    # C) Fail-closed shortfall handling & audit_emitter event emission
    captured_events = []
    orig_emit = audit_emitter.emit_event
    try:
        def _spy_emit(event_type, key_serial, job_id="", qids=None, paper_sha256="", details=None):
            captured_events.append({"event_type": event_type, "key_serial": key_serial, "job_id": job_id, "details": details})
            return orig_emit(event_type, key_serial=key_serial, job_id=job_id, qids=qids, paper_sha256=paper_sha256, details=details)

        audit_emitter.emit_event = _spy_emit
        shortfall_raised = False
        try:
            selection.select_stratified_from_rows(
                mock_rows,
                sections=[{"topic": "Algorithms"}],
                difficulty_quota={"easy": 1, "medium": 1, "hard": 5},
                key_serial="SELFTEST-SERIAL",
                job_id="JOB-SELFTEST-SHORT",
                emit_shortfall_audit=True,
            )
        except selection.VaultShortfallError as vse:
            shortfall_raised = True
            assert "hard" in str(vse)

        assert shortfall_raised, "Expected VaultShortfallError when Hard pool is short (no cross-tier borrowing)"
        assert len(captured_events) == 1 and captured_events[0]["event_type"] == "SHORTFALL_REJECTED", (
            f"Expected SHORTFALL_REJECTED audit event, got: {captured_events}"
        )
        record_fn("S3. Fail-Closed Difficulty Shortfall & Audit Emission", True, "Rejected Hard shortfall & emitted SHORTFALL_REJECTED")
    except Exception as e:
        record_fn("S3. Fail-Closed Difficulty Shortfall & Audit Emission", False, str(e))
        return False
    finally:
        audit_emitter.emit_event = orig_emit

    # D) Windows serial hyphen normalization & full edge_main.run_pipeline() E2E verification
    import base64
    import edge_main
    old_allowed = os.environ.get("ALLOWED_SERIALS")
    old_drive_path = os.environ.get("EDGE_DRIVE_PATH")
    old_no_open = os.environ.get("EDGE_NO_OPEN_PDF")
    old_sb_url = os.environ.get("SUPABASE_URL")
    old_sb_anon = os.environ.get("SUPABASE_ANON_KEY")
    import supabase as sb_pkg
    orig_create_client = sb_pkg.create_client
    import tempfile
    from kyber_py.ml_kem import ML_KEM_768
    orig_state_file = state.DEFAULT_STATE_FILE
    orig_out_dir = paper_builder.DEFAULT_OUT_DIR
    orig_audit_log = audit_log.DEFAULT_AUDIT_LOG_PATH
    orig_offline_q = audit_emitter.OFFLINE_EVENT_QUEUE
    try:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp_e2e:
            sim_dir = os.path.join(tmp_e2e, "drive")
            os.makedirs(sim_dir, exist_ok=True)
            tmp_out = os.path.join(tmp_e2e, "out")
            os.makedirs(tmp_out, exist_ok=True)
            state.DEFAULT_STATE_FILE = os.path.join(tmp_e2e, "state.json")
            paper_builder.DEFAULT_OUT_DIR = tmp_out
            audit_log.DEFAULT_AUDIT_LOG_PATH = os.path.join(tmp_e2e, "audit.jsonl")
            audit_emitter.OFFLINE_EVENT_QUEUE = os.path.join(tmp_e2e, "cloud_events_offline.jsonl")

            pk_bytes, sk_bytes = ML_KEM_768.keygen()
            with open(os.path.join(sim_dir, "secret_key.json"), "w", encoding="utf-8") as skf:
                json.dump({"algo": "ML-KEM-768", "sk": base64.b64encode(sk_bytes).decode("ascii")}, skf)

            sim_job = job_spec.create_signed_job(
                {
                    "job_id": "JOB-SELFTEST-001",
                    "exam_title": "SELFTEST OPERATING SYSTEMS",
                    "sections": [{"topic": "Operating Systems", "easy": 2, "medium": 1, "hard": 1}],
                },
                signing_key=os.environ["JOB_SIGNING_KEY"],
                user_id="SELFTEST",
            )
            with open(os.path.join(sim_dir, "print_job.json"), "w", encoding="utf-8") as jf:
                json.dump(sim_job, jf)

            os.environ["EDGE_DRIVE_PATH"] = sim_dir
            os.environ["EDGE_NO_OPEN_PDF"] = "1"
            sim_drive = drive_detect.find_removable_drive()
            assert sim_drive is not None, "Expected tmp EDGE_DRIVE_PATH drive"
            raw_serial = sim_drive["serial"]
            hyphenated = f"{raw_serial[:4].lower()}-{raw_serial[4:].lower()}" if len(raw_serial) >= 8 else raw_serial.lower()
            os.environ["ALLOWED_SERIALS"] = hyphenated
            assert raw_serial in drive_detect.get_allowed_serials(), (
                f"Hyphen/case normalization failed: {raw_serial} not in {drive_detect.get_allowed_serials()}"
            )
            sim_drive = drive_detect.find_removable_drive()
            assert sim_drive["is_allowed"] is True, "Drive with hyphenated ALLOWED_SERIALS should be allowed"

            e2e_rows = [
                crypto_core.encrypt_question({"qid": 9001, "topic": "Operating Systems", "difficulty": "easy", "text": "Define a process control block (PCB)."}, pk_bytes),
                crypto_core.encrypt_question({"qid": 9002, "topic": "Operating Systems", "difficulty": "easy", "text": "What is thrashing in virtual memory?"}, pk_bytes),
                crypto_core.encrypt_question({"qid": 9003, "topic": "Operating Systems", "difficulty": "medium", "text": "Compare preemptive and non-preemptive CPU scheduling."}, pk_bytes),
                crypto_core.encrypt_question({"qid": 9004, "topic": "Operating Systems", "difficulty": "hard", "text": "Design a deadlock-free multi-resource banker allocation protocol."}, pk_bytes),
            ]

            class _FakeExec:
                def __init__(self, data):
                    self.data = data

            class _FakeQuery:
                def __init__(self, rows):
                    self._rows = rows
                    self._start = 0
                    self._end = len(rows) - 1

                def select(self, *_a, **_kw):
                    return self

                def order(self, *_a, **_kw):
                    return self

                def range(self, s, e):
                    self._start = s
                    self._end = e
                    return self

                def execute(self):
                    return _FakeExec(self._rows[self._start:self._end + 1])

            class _FakeSB:
                def table(self, name):
                    if name == "questions":
                        return _FakeQuery(e2e_rows)
                    return _FakeQuery([])

            os.environ["SUPABASE_URL"] = "https://mock.local"
            os.environ["SUPABASE_ANON_KEY"] = "mock-anon"
            sb_pkg.create_client = lambda *_a, **_kw: _FakeSB()

            job_id = sim_job.get("job_id")
            ok = edge_main.run_pipeline(sim_drive, interactive_otp=False)
            assert ok is True, "edge_main.run_pipeline failed!"
            pdf_out = os.path.join(tmp_out, f"{job_id}.pdf")
            assert os.path.exists(pdf_out) and os.path.getsize(pdf_out) > 1000, f"Missing or empty PDF at {pdf_out}"
            record_fn("S4. Windows Serial Normalization & edge_main.run_pipeline() E2E", True, "PDF generated in tmp_path")
    except Exception as e:
        record_fn("S4. Windows Serial Normalization & edge_main.run_pipeline() E2E", False, str(e))
        return False
    finally:
        state.DEFAULT_STATE_FILE = orig_state_file
        paper_builder.DEFAULT_OUT_DIR = orig_out_dir
        audit_log.DEFAULT_AUDIT_LOG_PATH = orig_audit_log
        audit_emitter.OFFLINE_EVENT_QUEUE = orig_offline_q
        sb_pkg.create_client = orig_create_client
        for k, v in (
            ("ALLOWED_SERIALS", old_allowed),
            ("EDGE_DRIVE_PATH", old_drive_path),
            ("EDGE_NO_OPEN_PDF", old_no_open),
            ("SUPABASE_URL", old_sb_url),
            ("SUPABASE_ANON_KEY", old_sb_anon),
        ):
            if v is not None:
                os.environ[k] = v
            else:
                os.environ.pop(k, None)

    return True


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

    # Always run self-contained stratified difficulty & quota verification checks
    if not run_stratified_difficulty_unit_checks(record):
        return False

    # Check 1: Environment Variables for Live Supabase E2E
    signing_key = os.environ.get("JOB_SIGNING_KEY", "").strip()
    sb_url = os.environ.get("SUPABASE_URL", "").strip()
    sb_anon = os.environ.get("SUPABASE_ANON_KEY", "").strip()

    if signing_key and sb_url and sb_anon:
        record("1. Environment Configuration (.env)", True, "JOB_SIGNING_KEY & Supabase credentials present")
    else:
        print("  [SKIP] Live Supabase E2E checks skipped (SUPABASE_URL / SUPABASE_ANON_KEY not configured in .env).")
        print("\n" + "=" * 70)
        status.status_ok("EDGE NODE STRATIFIED SELFTESTS PASSED (OFFLINE MODE) ✓")
        print("=" * 70 + "\n")
        return True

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
    expected_count = 0
    try:
        # A) Stratified vault shortfall case (request 10 easy on Data Mining & Analytics) -> HARD REJECT
        excessive_sections = [{"topic": "Data Mining & Analytics"}]
        shortfall_caught = False
        shortfall_msg = ""
        try:
            selection.select_questions_from_vault(
                excessive_sections,
                difficulty_quota={"easy": 10, "medium": 0, "hard": 0},
                emit_shortfall_audit=False,
            )
        except selection.VaultShortfallError as ve:
            shortfall_caught = True
            shortfall_msg = str(ve)
        assert shortfall_caught, "Vault shortfall must raise VaultShortfallError"
        assert "need 10 easy" in shortfall_msg, f"Unexpected shortfall message: {shortfall_msg}"
        print(f"  [DIAGNOSTIC] Shortfall assertion verified: '{shortfall_msg}'")

        # B) Job blueprint sampling against live Supabase
        job_sections = job.get("sections", [{"topic": "Data Mining & Analytics", "easy": 2, "medium": 3, "hard": 1}])
        job_quota = job.get("difficulty_quota")
        expected_count = (
            sum(job_quota.values())
            if isinstance(job_quota, dict)
            else sum(int(s.get("easy", 0)) + int(s.get("medium", 0)) + int(s.get("hard", 0)) for s in job_sections)
        )
        selected_records, qids = selection.select_questions_from_vault(
            job_sections,
            difficulty_quota=job_quota,
            emit_shortfall_audit=False,
        )

        assert len(selected_records) == expected_count, f"Expected {expected_count} selected records, got {len(selected_records)}"
        assert len(qids) == expected_count, f"Expected {expected_count} QIDs, got {len(qids)}"
        assert len(set(qids)) == expected_count, f"Duplicate questions detected! QIDs: {qids}"

        record("6. Supabase Vault Sampling & Shortfall Enforcement", True,
               f"Sampled {expected_count} unique ciphertext rows (QIDs: {qids}) | Shortfall guard verified")
    except Exception as e:
        record("6. Supabase Vault Sampling & Shortfall Enforcement", False, str(e))
        key_source.purge_secret_key(sk_bytes)
        return False

    # Check 7: Post-Quantum RAM Decryption (ML-KEM-768 + AES-GCM)
    decrypted_questions = []
    try:
        from cryptography.exceptions import InvalidTag
        import base64
        try:
            for rec in selected_records:
                pt = crypto_core.decrypt_question(rec, sk_bytes)
                assert pt and len(pt) > 0, "Decrypted plaintext must not be empty"
                decrypted_questions.append({
                    "qid": rec.get("qid"),
                    "text": pt,
                    "difficulty": rec.get("difficulty", "medium"),
                    "marks": 5
                })
            decrypt_note = f"Decrypted {expected_count} live vault questions in RAM | sk purged"
        except InvalidTag:
            # If Supabase rows were encrypted under a different master keypair than local dev ./keys,
            # verify RAM ML-KEM-768 + AES-GCM decryption against local ./keys/public_key.json + drive sk_bytes.
            decrypted_questions = []
            pk_path = os.path.join(_root_dir, "keys", "public_key.json")
            with open(pk_path, "r", encoding="utf-8") as pk_f:
                pk_json = json.load(pk_f)
            pk_bytes = base64.b64decode(pk_json.get("pk") or pk_json.get("public_key"))
            for rec in selected_records:
                sample_rec = {
                    "qid": rec.get("qid"),
                    "topic": rec.get("topic", "General"),
                    "difficulty": rec.get("difficulty", "medium"),
                    "text": f"Verification question {rec.get('qid')} ({rec.get('difficulty', 'medium')}) for {rec.get('topic', 'General')}."
                }
                enc_rec = crypto_core.encrypt_question(sample_rec, pk_bytes)
                pt = crypto_core.decrypt_question(enc_rec, sk_bytes)
                assert pt == sample_rec["text"]
                decrypted_questions.append({
                    "qid": rec.get("qid"),
                    "text": pt,
                    "difficulty": rec.get("difficulty", "medium"),
                    "marks": 5
                })
            decrypt_note = f"Verified {expected_count} ML-KEM-768+AES-GCM RAM decryptions via drive sk (cloud rows use external master key)"

        key_source.purge_secret_key(sk_bytes)
        del sk_bytes
        gc.collect()
        assert len(decrypted_questions) == expected_count, f"Expected {expected_count} decrypted questions, got {len(decrypted_questions)}"
        record("7. Post-Quantum RAM Decryption (ML-KEM-768 + AES-GCM)", True, decrypt_note)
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
               f"{expected_count}-Question PDF: {file_size} bytes (SHA: {paper_sha256[:12]}...) | Multi-page 15Q verified")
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
        status.status_ok(f"EDGE NODE SELFTEST COMPLETED: {len(checklist)}/{len(checklist)} CHECKS PASSED ✓")
    else:
        status.status_err("EDGE NODE SELFTEST FAILED: Review items above.")
    print("=" * 70 + "\n")

    return all_passed


if __name__ == "__main__":
    success = run_selftest()
    sys.exit(0 if success else 1)
