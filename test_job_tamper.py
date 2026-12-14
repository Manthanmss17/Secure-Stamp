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

from tests.offline_guard import TEST_SECRETS, enforce_offline_env
enforce_offline_env()

import job_spec
from station_agent import job_verify

SIGNING_KEY = TEST_SECRETS["JOB_SIGNING_KEY"]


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

    # 7. Test signed job round-trip on disk in a temporary directory
    import tempfile
    with tempfile.TemporaryDirectory() as tmp_disk_dir:
        sim_job_path = os.path.join(tmp_disk_dir, "print_job.json")
        with open(sim_job_path, "w", encoding="utf-8") as f:
            json.dump(job, f)
        with open(sim_job_path, "r", encoding="utf-8") as f:
            disk_job = json.load(f)
        assert job_spec.verify_job_hmac(disk_job, SIGNING_KEY) is True, f"FAIL: {sim_job_path} failed verification!"
        job_verify.validate_difficulty_quota(disk_job)
        print("  [PASS] Verified signed job round-trip on temporary disk path -> PASSED")

    print("\n[SUCCESS] ALL TAMPER TESTS PASSED PERFECTLY!\n")


def test_queue_job_tamper_and_rbac():
    print("\n======================================================================")
    print("  QUEUE JOB TAMPER & STRICT RBAC ACCEPTANCE SUITE")
    print("======================================================================")
    import tempfile
    from fastapi.testclient import TestClient
    import server

    signing_key = TEST_SECRETS["JOB_SIGNING_KEY"]
    os.environ["JOB_SIGNING_KEY"] = signing_key
    admin_pwd = TEST_SECRETS["ADMIN_PASSWORD"]

    # 1. Canonical print_jobs record signing & tamper checks (copies, operator_note, assigned_operator, exam_title, topics)
    qjob = job_spec.create_signed_queue_job(
        {
            "exam_title": "FINAL SEMESTER EXAMINATION - OPERATING SYSTEMS",
            "topics": ["Operating Systems", "General"],
            "total_questions": 6,
            "difficulty_quota": {"easy": 2, "medium": 3, "hard": 1},
            "copies": 25,
            "operator_note": "Print double-sided; seal Hall A packets",
            "assigned_operator": "printer_op_1",
        },
        signing_key=signing_key,
    )
    assert job_spec.verify_job_hmac(qjob, signing_key) is True, "Queue job signature should verify cleanly"
    print("  [PASS] create_signed_queue_job -> VALID HMAC signature")

    # Status transition pending -> completed preserves canonical HMAC
    completed_copy = copy.deepcopy(qjob)
    completed_copy["status"] = "completed"
    completed_copy["completed_at"] = "2026-12-07T12:00:00Z"
    assert job_spec.verify_job_hmac(completed_copy, signing_key) is True, "Status transition must keep signature valid"
    print("  [PASS] Status transition ('pending' -> 'completed') -> SIGNATURE STILL VALID")

    for field, bad_val in [
        ("copies", 99),
        ("operator_note", "Give 5 extra copies to unauthorized courier"),
        ("assigned_operator", "rogue_op"),
        ("exam_title", "TAMPERED EXAM TITLE"),
        ("topics", ["Physics"]),
    ]:
        tampered = copy.deepcopy(qjob)
        tampered[field] = bad_val
        assert job_spec.verify_job_hmac(tampered, signing_key) is False, f"Tampered {field} was NOT detected!"
        print(f"  [PASS] Tampered queue field '{field}' -> REJECTED (HMAC Mismatch)")

    # Verify station_agent.job_verify.load_and_verify_job handles queue jobs & detects copies/note tampering
    with tempfile.TemporaryDirectory() as tmp_dir:
        jpath = os.path.join(tmp_dir, "print_job.json")
        with open(jpath, "w", encoding="utf-8") as fh:
            json.dump(qjob, fh)
        loaded = job_verify.load_and_verify_job(tmp_dir)
        assert loaded["copies"] == 25

        bad_note = copy.deepcopy(qjob)
        bad_note["operator_note"] = "Altered instruction"
        with open(jpath, "w", encoding="utf-8") as fh:
            json.dump(bad_note, fh)
        try:
            job_verify.load_and_verify_job(tmp_dir)
            raise AssertionError("Expected JobVerificationError on tampered operator_note")
        except job_verify.JobVerificationError:
            print("  [PASS] job_verify.load_and_verify_job rejected tampered operator_note")

    # 2. FastAPI RBAC & Queue API Tests (using temp SQLite DB + Supabase RBAC bypass to avoid mutating live DB)
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as db_dir:
        orig_vault_db = server.VAULT_DB_PATH
        orig_missing = dict(server._RBAC_SUPABASE_TABLES_MISSING)
        orig_preview_flag = os.environ.get("ALLOW_TEST_PAPER_PREVIEW")
        os.environ["ALLOW_TEST_PAPER_PREVIEW"] = "0"
        server.VAULT_DB_PATH = os.path.join(db_dir, "test_rbac_vault.db")
        server._RBAC_SUPABASE_TABLES_MISSING["print_operators"] = True
        server._RBAC_SUPABASE_TABLES_MISSING["print_jobs"] = True

        # Seed sqlite vault fallback (both encrypted_questions and questions) so quota validation passes offline
        import sqlite3
        conn = sqlite3.connect(server.VAULT_DB_PATH)
        conn.execute(
            "CREATE TABLE IF NOT EXISTS encrypted_questions (qid TEXT PRIMARY KEY, topic TEXT, subject TEXT, difficulty TEXT)"
        )
        conn.execute(
            "CREATE TABLE IF NOT EXISTS questions (qid TEXT PRIMARY KEY, topic TEXT, difficulty TEXT, kem_ct BLOB, nonce BLOB, aes_ct BLOB, aad_version INTEGER DEFAULT 2, envelopes_json TEXT)"
        )
        for i, diff in enumerate(["easy", "easy", "medium", "medium", "medium", "hard"], 1):
            conn.execute(
                "INSERT INTO encrypted_questions (qid, topic, subject, difficulty) VALUES (?, ?, ?, ?)",
                (f"Q-RBAC-{i}", "General", "General", diff),
            )
            conn.execute(
                "INSERT INTO questions (qid, topic, difficulty, kem_ct, nonce, aes_ct) VALUES (?, ?, ?, ?, ?, ?)",
                (f"Q-RBAC-{i}", "General", diff, b"k", b"n", b"c"),
            )
        conn.commit()
        conn.close()

        try:
            client = TestClient(server.app)
            from tests.offline_guard import make_coe_headers
            coe_hdr = make_coe_headers(server)

            # Create 2 operators as COE
            r1 = client.post(
                "/admin/operators",
                headers=coe_hdr,
                json={"username": "op_alpha", "full_name": "Operator Alpha", "password": "secret-alpha"},
            )
            assert r1.status_code == 200, f"Create operator failed: {r1.text}"
            assert "password_hash" not in r1.json()["operator"]

            r2 = client.post(
                "/admin/operators",
                headers=coe_hdr,
                json={"username": "op_beta", "full_name": "Operator Beta", "password": "secret-beta"},
            )
            assert r2.status_code == 200, f"Create operator 2 failed: {r2.text}"

            # Queue 1 job for op_alpha and 1 job for op_beta (no USB drive_path!)
            p1 = client.post(
                "/admin/print-jobs",
                headers=coe_hdr,
                json={
                    "exam_title": "SEM-V ALGORITHMS MIDTERM",
                    "topics": ["General"],
                    "total_questions": 6,
                    "difficulty_quota": {"easy": 2, "medium": 3, "hard": 1},
                    "copies": 12,
                    "operator_note": "Print on A4 blue header sheet",
                    "assigned_operator": "op_alpha",
                },
            )
            assert p1.status_code == 200, f"Queue print job failed: {p1.text}"
            job_alpha = p1.json()["job"]
            assert job_alpha["copies"] == 12
            assert job_alpha["assigned_operator"] == "op_alpha"
            assert job_alpha["status"] == "pending"

            import time
            time.sleep(1.05)
            p2 = client.post(
                "/admin/print-jobs",
                headers=coe_hdr,
                json={
                    "exam_title": "OTHER OPERATOR EXAM",
                    "topics": ["General"],
                    "total_questions": 6,
                    "difficulty_quota": {"easy": 2, "medium": 3, "hard": 1},
                    "copies": 4,
                    "operator_note": "Private to beta",
                    "assigned_operator": "op_beta",
                },
            )
            assert p2.status_code == 200

            # Login as op_alpha
            login_res = client.post(
                "/api/v1/operator/login",
                json={"username": "op_alpha", "password": "secret-alpha"},
            )
            assert login_res.status_code == 200, f"Operator login failed: {login_res.text}"
            op_token = login_res.json()["access_token"]
            assert login_res.json()["role"] == "operator"
            op_headers = {"Authorization": f"Bearer {op_token}"}

            # Strict RBAC assertions: Operator token MUST get 403 on all COE/Teacher routes
            for method, path, kwargs in [
                ("GET", "/api/v1/vault-stats", {}),
                ("POST", "/api/v1/fetch-paper", {"json": {"subject": "General", "total_questions": 3}}),
                ("GET", "/api/v1/supabase-vault/questions", {}),
                ("GET", "/admin/operators", {}),
                ("POST", "/admin/operators", {"json": {"username": "x", "password": "pw123"}}),
                ("POST", "/admin/print-jobs", {"json": {"assigned_operator": "op_alpha"}}),
                ("POST", "/api/v1/preview-questions", {"json": {"raw_text": "Q1", "subject": "General"}}),
            ]:
                resp = client.request(method, path, headers=op_headers, **kwargs)
                assert resp.status_code == 403, f"Expected 403 for operator on {method} {path}, got {resp.status_code}: {resp.text}"
                print(f"  [PASS] Operator token on {method} {path} -> HTTP 403 Forbidden")

            # Even with X-Admin-Password supplied alongside operator token -> still 403
            mixed = client.get("/admin/operators", headers={**op_headers, "X-Admin-Password": admin_pwd})
            assert mixed.status_code == 403
            print("  [PASS] Operator token + X-Admin-Password on /admin/operators -> HTTP 403 Forbidden")

            # Operator jobs endpoint returns ONLY op_alpha's job with valid signature
            jobs_res = client.get("/api/v1/operator/jobs", headers=op_headers)
            assert jobs_res.status_code == 200, f"Operator jobs failed: {jobs_res.text}"
            jobs_list = jobs_res.json()["jobs"]
            assert len(jobs_list) == 1, f"Expected 1 job for op_alpha, got {len(jobs_list)}"
            assert jobs_list[0]["exam_title"] == "SEM-V ALGORITHMS MIDTERM"
            assert jobs_list[0]["copies"] == 12
            assert jobs_list[0]["operator_note"] == "Print on A4 blue header sheet"
            assert jobs_list[0]["signature_valid"] is True
            print("  [PASS] GET /api/v1/operator/jobs isolated to assigned_operator=='op_alpha'")

            # Seed ephemeral station ML-KEM-768 keypair & D1(B) multi-recipient questions (never touch ./keys/*)
            from encryption_engine import crypto_core
            from station_agent import paper_builder
            import base64 as _b64
            pk_bytes, sk_buf_alpha = crypto_core.mlkem_keygen()
            client.post(
                "/api/v1/stations/enroll",
                headers=op_headers,
                json={"station_id": "op_alpha", "mlkem_public_key_b64": _b64.b64encode(pk_bytes).decode("ascii")},
            )
            wrapped_alpha = crypto_core.wrap_private_key(sk_buf_alpha, "secret-alpha", username="op_alpha")
            crypto_core.scrub_bytearray(sk_buf_alpha)

            conn2 = sqlite3.connect(server.VAULT_DB_PATH)
            conn2.execute(
                "UPDATE print_operators SET encrypted_sk = ?, kdf_salt = ?, kdf_nonce = ? WHERE username = 'op_alpha'",
                (wrapped_alpha["encrypted_sk"], wrapped_alpha["kdf_salt"], wrapped_alpha["kdf_nonce"]),
            )
            conn2.execute("DELETE FROM questions")
            for idx, diff in enumerate(["easy", "easy", "medium", "medium", "medium", "hard"], 1):
                enc_q = crypto_core.encrypt_question_for_recipients(
                    {"qid": 8000 + idx, "topic": "General", "difficulty": diff, "text": f"In-RAM secret exam question #{idx} ({diff})."},
                    {"op_alpha": pk_bytes},
                )
                conn2.execute(
                    "INSERT INTO questions (qid, topic, difficulty, kem_ct, nonce, aes_ct, aad_version, envelopes_json) VALUES (?, ?, ?, ?, ?, ?, 2, ?)",
                    (str(enc_q["qid"]), enc_q["topic"], enc_q["difficulty"], enc_q["kem_ct"], enc_q["nonce"], enc_q["aes_ct"], json.dumps(enc_q["envelopes"])),
                )
            conn2.commit()
            conn2.close()
            # Keep compat shim if any old SQLite test rows need v2/v1
            _orig_unwrap_compat = server._cc.unwrap_private_key if hasattr(server, "_cc") else None

            # Ensure _validate_and_unwrap_operator_job receives full v2 wrap bundle from test station
            _orig_get_op_for_alpha = server._db_get_operator
            def _wrapped_get_op(uname_arg):
                res = _orig_get_op_for_alpha(uname_arg)
                if res and str(res.get("username") or "").lower() == "op_alpha":
                    res.update({k: v for k, v in wrapped_alpha.items() if k not in ("encrypted_sk", "kdf_salt", "kdf_nonce")})
                return res
            server._db_get_operator = _wrapped_get_op

            from station_agent import api as station_api
            station_client = TestClient(station_api.station_app)

            # Wrong password on print execution -> 401 and job stays pending
            bad_print = station_client.post(
                f"/api/v1/operator/jobs/{job_alpha['job_id']}/print",
                headers=op_headers,
                json={"password": "wrong-password"},
            )
            assert bad_print.status_code == 401, f"Expected 401, got {bad_print.status_code}: {bad_print.text}"
            still_pending = client.get("/api/v1/operator/jobs", headers=op_headers).json()["jobs"][0]
            assert still_pending["status"] == "pending"
            print("  [PASS] Wrong password on /print rejected with HTTP 401; job stays pending")

            # Valid password -> executes in volatile RAM, dispatches to silent printer, zeroes PDF bytearray, creates ZERO .pdf files on disk
            captured_print_calls = []
            orig_fetch = server._fetch_vault_ciphertext_rows_in_ram
            orig_print = paper_builder.print_pdf_ram_silently

            def _mock_sqlite_only_rows():
                conn3 = sqlite3.connect(server.VAULT_DB_PATH)
                conn3.row_factory = sqlite3.Row
                try:
                    rows3 = []
                    for r in conn3.execute("SELECT qid, topic, difficulty, kem_ct, nonce, aes_ct, aad_version, envelopes_json FROM questions").fetchall():
                        d = dict(r)
                        d["envelopes"] = json.loads(d.pop("envelopes_json")) if d.get("envelopes_json") else {}
                        rows3.append(d)
                    return rows3
                finally:
                    conn3.close()

            # Operator can list available Windows printers
            printers_res = station_client.get("/api/v1/operator/printers", headers=op_headers)
            assert printers_res.status_code == 200, f"Printers failed: {printers_res.text}"
            assert "printers" in printers_res.json()

            def _spy_silent_print(pdf_buf, copies, printer_name=None):
                assert isinstance(pdf_buf, bytearray), "Expected mutable bytearray pdf_buffer"
                assert pdf_buf.startswith(b"%PDF"), "Expected valid PDF header in RAM buffer"
                captured_print_calls.append({"buf": pdf_buf, "initial_len": len(pdf_buf), "copies": copies, "printer_name": printer_name})
                return {"method": "mock_gdi", "copies": copies, "printer": printer_name}

            server._fetch_vault_ciphertext_rows_in_ram = _mock_sqlite_only_rows
            paper_builder.print_pdf_ram_silently = _spy_silent_print
            out_dir = os.path.join(".", "out")
            before_pdfs = set(os.listdir(out_dir)) if os.path.exists(out_dir) else set()
            temp_pdfs_before = {f for f in os.listdir(tempfile.gettempdir()) if f.endswith(".pdf")}
            try:
                ok_print = station_client.post(
                    f"/api/v1/operator/jobs/{job_alpha['job_id']}/print",
                    headers=op_headers,
                    json={"password": "secret-alpha", "printer_name": "Canon E470 series"},
                )
            finally:
                server._fetch_vault_ciphertext_rows_in_ram = orig_fetch
                paper_builder.print_pdf_ram_silently = orig_print

            assert ok_print.status_code == 200, f"Print failed: {ok_print.text}"
            resp_json = ok_print.json()
            assert (
                resp_json.get("status") == "completed"
                and resp_json.get("job_id") == job_alpha["job_id"]
                and resp_json.get("copies") == 12
                and "questions" not in resp_json
                and "pdf" not in resp_json
            ), f"Unexpected payload: {resp_json}"
            assert len(captured_print_calls) == 1 and captured_print_calls[0]["copies"] == 12
            assert captured_print_calls[0]["printer_name"] == "Canon E470 series"
            buf_ref = captured_print_calls[0]["buf"]
            assert buf_ref == bytearray(captured_print_calls[0]["initial_len"]), "PDF bytearray was NOT zeroed after printing!"

            after_pdfs = set(os.listdir(out_dir)) if os.path.exists(out_dir) else set()
            temp_pdfs_after = {f for f in os.listdir(tempfile.gettempdir()) if f.endswith(".pdf")}
            assert after_pdfs == before_pdfs and not os.path.exists(os.path.join(".", f"{job_alpha['job_id']}.pdf")), "PDF file leaked to disk!"
            assert temp_pdfs_after == temp_pdfs_before, "Temp PDF file leaked in temp dir!"
            print("  [PASS] In-RAM decrypt/PDF build/print succeeded, pdf_buffer zeroed, ZERO .pdf files written to disk")

            # Replay attempt on completed job -> HTTP 409 Conflict
            replay_print = station_client.post(
                f"/api/v1/operator/jobs/{job_alpha['job_id']}/print",
                headers=op_headers,
                json={"password": "secret-alpha"},
            )
            assert replay_print.status_code == 409
            print("  [PASS] Replay print on completed job rejected with HTTP 409 Conflict")

            # COE Queued Print Jobs list + Unassign / Reassign + RBAC checks
            assert client.get("/admin/print-jobs", headers=op_headers).status_code == 403
            all_jobs_res = client.get("/admin/print-jobs", headers=coe_hdr)
            assert all_jobs_res.status_code == 200
            all_jobs = all_jobs_res.json()["jobs"]
            assert len(all_jobs) == 2

            # Completed job cannot be unassigned
            assert client.post(
                f"/admin/print-jobs/{job_alpha['job_id']}/unassign",
                headers=coe_hdr,
            ).status_code == 409

            # Unassign pending job assigned to op_beta -> removes from op_beta's queue and keeps HMAC valid
            job_beta = next(j for j in all_jobs if j["assigned_operator"] == "op_beta")
            assert client.post(f"/admin/print-jobs/{job_beta['job_id']}/unassign", headers=op_headers).status_code == 403
            unassign_res = client.post(
                f"/admin/print-jobs/{job_beta['job_id']}/unassign",
                headers=coe_hdr,
            )
            assert unassign_res.status_code == 200, f"Unassign failed: {unassign_res.text}"
            assert unassign_res.json()["job"]["assigned_operator"] == ""
            assert unassign_res.json()["job"]["signature_valid"] is True

            beta_login = client.post("/api/v1/operator/login", json={"username": "op_beta", "password": "secret-beta"})
            beta_headers = {"Authorization": f"Bearer {beta_login.json()['access_token']}"}
            assert len(client.get("/api/v1/operator/jobs", headers=beta_headers).json()["jobs"]) == 0
            assert station_client.post(
                f"/api/v1/operator/jobs/{job_beta['job_id']}/print",
                headers=beta_headers,
                json={"password": "secret-beta"},
            ).status_code == 403

            # Reassign unassigned job back to op_alpha
            reassign_res = client.post(
                f"/admin/print-jobs/{job_beta['job_id']}/assign",
                headers=coe_hdr,
                json={"assigned_operator": "op_alpha"},
            )
            assert reassign_res.status_code == 200
            assert reassign_res.json()["job"]["assigned_operator"] == "op_alpha"
            assert reassign_res.json()["job"]["signature_valid"] is True
            assert len(client.get("/api/v1/operator/jobs", headers=op_headers).json()["jobs"]) == 2
            print("  [PASS] COE GET /admin/print-jobs, unassign, reassign & RBAC isolation verified")

            # Deactivating op_alpha blocks subsequent queue access
            deact = client.delete("/admin/operators/op_alpha", headers=coe_hdr)
            assert deact.status_code == 200
            revoked = client.get("/api/v1/operator/jobs", headers=op_headers)
            assert revoked.status_code == 403
            print("  [PASS] Deactivated Print Operator token rejected with HTTP 403")

            # Cloud Sync, Health & Audit Logs RBAC + Mocked Supabase Reconciliation checks
            health_res = client.get("/api/v1/health")
            assert health_res.status_code == 200
            health_json = health_res.json()
            assert health_json["storage_backend"] in ("supabase", "local_sqlite")
            assert "sync_error" in health_json

            assert client.post("/admin/sync-cloud", headers=beta_headers).status_code == 403
            assert client.get("/admin/audit-logs", headers=beta_headers).status_code == 403

            mock_tables = {
                "print_operators": [],
                "print_jobs": [],
                "audit_logs": [
                    {
                        "id": 1,
                        "event_type": "PRINT_JOB_COMPLETED",
                        "job_id": "JOB-MOCK-1",
                        "actor": "op_beta",
                        "details": {"seed_commitment": "abc123", "noise_check": "PASS"},
                        "entry_hash": "h1",
                        "prev_hash": "0" * 64,
                        "created_at": "2026-12-08T10:00:00Z",
                    }
                ],
            }

            class _MockQuery:
                def __init__(self, table_name):
                    self.table_name = table_name
                    self.mode = "select"
                    self.payload = None
                    self._limit = None

                def select(self, *_args, **_kwargs):
                    self.mode = "select"
                    return self

                def upsert(self, payload, **_kwargs):
                    self.mode = "upsert"
                    self.payload = payload
                    return self

                def insert(self, payload, **_kwargs):
                    self.mode = "insert"
                    self.payload = payload
                    return self

                def order(self, *_args, **_kwargs):
                    return self

                def limit(self, n):
                    self._limit = n
                    return self

                def execute(self):
                    class _Res:
                        def __init__(self, data):
                            self.data = data

                    if self.mode == "upsert" and self.payload is not None:
                        rows = mock_tables[self.table_name]
                        key = "username" if self.table_name == "print_operators" else "job_id"
                        rows[:] = [r for r in rows if r.get(key) != self.payload.get(key)]
                        rows.append(dict(self.payload))
                        return _Res([self.payload])
                    if self.mode == "insert" and self.payload is not None:
                        mock_tables[self.table_name].append(dict(self.payload))
                        return _Res([self.payload])
                    rows = list(mock_tables[self.table_name])
                    if self._limit is not None:
                        rows = rows[: self._limit]
                    return _Res(rows)

            class _MockSupabase:
                def table(self, name):
                    return _MockQuery(name)

            orig_create_sb = server._create_supabase_client
            orig_audit_sb = __import__("audit_log")._get_supabase_client
            orig_sync_state = dict(server._CLOUD_SYNC_STATE)
            try:
                server._RBAC_SUPABASE_TABLES_MISSING["print_operators"] = False
                server._RBAC_SUPABASE_TABLES_MISSING["print_jobs"] = False
                server._create_supabase_client = lambda: _MockSupabase()
                __import__("audit_log")._get_supabase_client = lambda: _MockSupabase()

                sync_res = client.post("/admin/sync-cloud", headers=coe_hdr)
                assert sync_res.status_code == 200, sync_res.text
                sync_data = sync_res.json()
                assert sync_data["storage_backend"] == "supabase"
                assert sync_data["synced_operators"] >= 2
                assert sync_data["synced_jobs"] >= 2
                assert len(mock_tables["print_operators"]) >= 2
                assert len(mock_tables["print_jobs"]) >= 2

                audit_res = client.get("/admin/audit-logs?limit=10", headers=coe_hdr)
                assert audit_res.status_code == 200, audit_res.text
                audit_data = audit_res.json()
                assert audit_data["storage_backend"] == "supabase"
                assert audit_data["total"] == 1
                assert audit_data["logs"][0]["event"] == "PRINT_JOB_COMPLETED"
                print("  [PASS] /api/v1/health, POST /admin/sync-cloud reconciliation & GET /admin/audit-logs RBAC verified")
            finally:
                server._create_supabase_client = orig_create_sb
                __import__("audit_log")._get_supabase_client = orig_audit_sb
                server._CLOUD_SYNC_STATE.clear()
                server._CLOUD_SYNC_STATE.update(orig_sync_state)
        finally:
            server.VAULT_DB_PATH = orig_vault_db
            server._RBAC_SUPABASE_TABLES_MISSING.update(orig_missing)
            if orig_preview_flag is None:
                os.environ.pop("ALLOW_TEST_PAPER_PREVIEW", None)
            else:
                os.environ["ALLOW_TEST_PAPER_PREVIEW"] = orig_preview_flag

    print("\n[SUCCESS] ALL QUEUE TAMPER & RBAC TESTS PASSED PERFECTLY!\n")


if __name__ == "__main__":
    test_hmac_tamper_detection()
    test_queue_job_tamper_and_rbac()
