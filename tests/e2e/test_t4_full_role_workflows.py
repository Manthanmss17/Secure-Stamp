"""
T4 Offline End-to-End Functional Regression Suite (All 4 Roles):
  1. Institute Admin provisioning (Teacher + second COE) & governance watchtower + Emergency Freeze (423)
  2. Station enrollment proposal + two-person out-of-band SHA-256 fingerprint approval + Ed25519 identity
  3. Teacher login -> upload PDF/OCR -> preview -> vault confirmation (D1(B) multi-recipient ciphertext, RAM scrub)
  4. COE login -> save blueprint -> create Ed25519-signed print job (pattern_hash + selected_qids_lock + exp)
  5. Print Operator login -> readiness checks -> station preflight -> RAM-only decrypt & GDI mock print -> job DONE (zero PDFs on disk)
  6. Forensic trace on generated leaked page -> truthful VERIFIED attribution -> report download -> COE re-auth bulk purge
"""

import base64
import hashlib
import io
import json
import os
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import fitz
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient

from tests.offline_guard import TEST_SECRETS, enforce_offline_env, isolated_storage_context

enforce_offline_env()

import audit_log  # noqa: E402
import backend.app.main as cloud_main  # noqa: E402
from fingerprinting import fingerprint_registry, pdf_embedder  # noqa: E402
from station_agent import api as station_api  # noqa: E402
from station_agent import paper_builder, printer_health, station_keystore  # noqa: E402


def _make_sample_exam_pdf_bytes() -> bytes:
    doc = fitz.open()
    page = doc.new_page()
    lines = [
        "VPPCOE Autonomous Exam Cell - Cryptography Question Pool",
        "1. Explain AES-256-GCM authenticated encryption with associated data. (5 Marks)",
        "2. Derive how ML-KEM-768 provides post-quantum key encapsulation. (5 Marks)",
        "3. Define cryptographic salt and why Argon2id resists GPU brute force. (2 Marks)",
        "4. Compare Ed25519 signatures against RSA-PSS verification. (5 Marks)",
    ]
    y = 72
    for ln in lines:
        page.insert_text((50, y), ln, fontsize=11)
        y += 22
    raw = doc.tobytes()
    doc.close()
    return raw


def _csrf_headers(client: TestClient, extra: dict | None = None) -> dict:
    hdrs = {"Origin": "http://localhost:5173"}
    csrf = client.cookies.get("ss_csrf_token")
    if csrf:
        hdrs["X-CSRF-Token"] = csrf
    if extra:
        hdrs.update(extra)
    return hdrs


def _build_blueprint(subject: str = "Network Cryptography") -> dict:
    return {
        "pattern_id": "pat_t4_e2e_test",
        "name": "T4 E2E Exam Pattern (10M)",
        "exam_type": "INTERNAL_ASSESSMENT",
        "exam_metadata": {
            "paper_layout_standard": "Official Autonomous Paper (A4 Standard)",
            "duplex_mode": "simplex",
            "subject": subject,
            "exam_title": "INTERNAL ASSESSMENT E2E TEST",
            "duration": "1 Hour",
            "max_marks": 10,
        },
        "difficulty_distribution": {"easy_pct": 0, "medium_pct": 100, "hard_pct": 0},
        "sections": [
            {
                "id": "sec_1",
                "question_no": "Q.1",
                "title": "Section I",
                "block_type": "SUB_QUESTIONS",
                "attempt_count": 2,
                "allocated_marks": 10,
                "topic": subject,
                "sub_questions": [
                    {"label": "a", "marks": 5},
                    {"label": "b", "marks": 5},
                ],
            }
        ],
    }


class TestT4FullRoleWorkflows(unittest.TestCase):
    def test_end_to_end_all_four_roles_and_forensics(self):
        with isolated_storage_context() as tmpdir:
            cloud_client = TestClient(cloud_main.app)
            station_client = TestClient(station_api.station_app)

            admin_pw = TEST_SECRETS["ADMIN_PASSWORD"]
            inst_pw = TEST_SECRETS["INSTITUTE_ADMIN_PASSWORD"]
            coe2_pw = "CoeSecond-Strong!91"
            teacher_pw = "TeacherFlow-Strong!91"
            op_pw = "OperatorFlow-Strong!91"
            subject = "Network Cryptography"

            # ── 1. Institute Admin login + provision Teacher & second COE approver ──
            r_inst = cloud_client.post(
                "/api/v1/auth/institute-admin/login",
                json={"username": "institute_admin", "password": inst_pw},
                headers=_csrf_headers(cloud_client),
            )
            self.assertEqual(r_inst.status_code, 200, r_inst.text)

            r_u_teacher = cloud_client.post(
                "/api/v1/institute-admin/users",
                json={
                    "username": "prof_e2e",
                    "full_name": "Prof. E2E Tester",
                    "role": "TEACHER",
                    "department_code": "IT",
                    "password": teacher_pw,
                },
                headers=_csrf_headers(cloud_client),
            )
            self.assertEqual(r_u_teacher.status_code, 200, r_u_teacher.text)

            coe1_pw = "CoeChief-Strong!91"
            r_u_coe1 = cloud_client.post(
                "/api/v1/institute-admin/users",
                json={
                    "username": "coe_chief",
                    "full_name": "Dr. COE Chief",
                    "role": "COE",
                    "department_code": "EXAM",
                    "password": coe1_pw,
                },
                headers=_csrf_headers(cloud_client),
            )
            self.assertEqual(r_u_coe1.status_code, 200, r_u_coe1.text)

            r_u_coe2 = cloud_client.post(
                "/api/v1/institute-admin/users",
                json={
                    "username": "coe_reviewer",
                    "full_name": "Dr. COE Reviewer",
                    "role": "COE",
                    "department_code": "EXAM",
                    "password": coe2_pw,
                },
                headers=_csrf_headers(cloud_client),
            )
            self.assertEqual(r_u_coe2.status_code, 200, r_u_coe2.text)

            r_assign = cloud_client.post(
                "/api/v1/institute-admin/subject-assignments",
                json={"username": "prof_e2e", "dept_code": "IT", "subject_name": subject, "semester": "Sem VII"},
                headers=_csrf_headers(cloud_client),
            )
            self.assertEqual(r_assign.status_code, 200, r_assign.text)

            # ── 2. COE creates Print Operator + Station Keypair generated locally + Two-Person Approval ──
            def _rotate_first_login(cli, login_url, uname, old_pw, new_pw, expected_role=None):
                payload = {"username": uname, "password": old_pw}
                if expected_role:
                    payload["expected_role"] = expected_role
                r_l1 = cli.post(login_url, json=payload, headers=_csrf_headers(cli))
                self.assertEqual(r_l1.status_code, 200, r_l1.text)
                self.assertTrue(r_l1.json().get("must_change_password"), r_l1.json())
                r_cp = cli.post(
                    "/api/v1/auth/change-password",
                    json={"current_password": old_pw, "new_password": new_pw},
                    headers=_csrf_headers(cli),
                )
                self.assertEqual(r_cp.status_code, 200, r_cp.text)
                payload2 = {"username": uname, "password": new_pw}
                if expected_role:
                    payload2["expected_role"] = expected_role
                r_l2 = cli.post(login_url, json=payload2, headers=_csrf_headers(cli))
                self.assertEqual(r_l2.status_code, 200, r_l2.text)
                self.assertFalse(r_l2.json().get("must_change_password"), r_l2.json())
                return r_l2

            coe1_client = TestClient(cloud_main.app)
            coe1_new_pw = "CoeChief-Rotated!91"
            _rotate_first_login(coe1_client, "/api/v1/auth/login", "coe_chief", coe1_pw, coe1_new_pw, expected_role="COE")

            r_op_create = coe1_client.post(
                "/admin/operators",
                json={"username": "op_e2e", "full_name": "E2E Print Operator", "password": op_pw},
                headers=_csrf_headers(coe1_client),
            )
            self.assertEqual(r_op_create.status_code, 200, r_op_create.text)
            self.assertEqual(r_op_create.json()["operator"].get("encrypted_sk", ""), "")

            op_new_pw = "OpStation-Rotated!94"
            # Generate D1(B) ML-KEM-768 keypair on station + Ed25519 hardware assertion key
            keystore_path = os.path.join(tmpdir, "station_e2e_keystore.json")
            station_id = "STA-E2E-01"
            pub_rec = station_keystore.enroll_local_station_keypair(
                keystore_path=keystore_path,
                username="op_e2e",
                passphrase=op_new_pw,
                station_id=station_id,
            )
            st_ed_priv = Ed25519PrivateKey.generate()
            st_ed_pub_b64 = base64.b64encode(
                st_ed_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
            ).decode("ascii")

            r_enroll = coe1_client.post(
                "/api/v1/admin/stations/enroll",
                json={
                    "station_id": station_id,
                    "mlkem_public_key_b64": pub_rec["mlkem_public_key_b64"],
                    "station_auth_pubkey_b64": st_ed_pub_b64,
                    "operator_username": "op_e2e",
                },
                headers=_csrf_headers(coe1_client, {"X-Client-Target": "desktop"}),
            )
            self.assertEqual(r_enroll.status_code, 200, r_enroll.text)
            self.assertEqual(r_enroll.json()["status"], "PENDING_APPROVAL")
            fp_sha256 = r_enroll.json()["station"]["fingerprint_sha256"]

            # Second-person COE reviewer approves station using out-of-band SHA-256 fingerprint
            coe2_client = TestClient(cloud_main.app)
            _rotate_first_login(coe2_client, "/api/v1/auth/login", "coe_reviewer", coe2_pw, "CoeReviewer-Rot!92", expected_role="COE")
            r_approve = coe2_client.post(
                f"/api/v1/admin/stations/{station_id}/approve",
                json={"fingerprint_sha256": fp_sha256, "password": "CoeReviewer-Rot!92"},
                headers=_csrf_headers(coe2_client),
            )
            self.assertEqual(r_approve.status_code, 200, r_approve.text)
            self.assertEqual(r_approve.json()["station"]["status"], "ACTIVE")

            # ── 3. Teacher login -> Upload/Preview PDF -> Confirm to D1(B) Vault ──
            t_client = TestClient(cloud_main.app)
            _rotate_first_login(t_client, "/api/v1/auth/login", "prof_e2e", teacher_pw, "Teacher-Rotated!93", expected_role="TEACHER")

            exam_pdf_bytes = _make_sample_exam_pdf_bytes()
            deterministic_segments = [
                {
                    "question_number": "1",
                    "section": None,
                    "page": 1,
                    "raw_text": "Explain AES-256-GCM authenticated encryption with associated data.",
                    "marks": 5,
                    "subquestions": [],
                    "options": [],
                },
                {
                    "question_number": "2",
                    "section": None,
                    "page": 1,
                    "raw_text": "Derive how ML-KEM-768 provides post-quantum key encapsulation.",
                    "marks": 5,
                    "subquestions": [],
                    "options": [],
                },
                {
                    "question_number": "3",
                    "section": None,
                    "page": 1,
                    "raw_text": "Define cryptographic salt and why Argon2id resists GPU brute force.",
                    "marks": 2,
                    "subquestions": [],
                    "options": [],
                },
                {
                    "question_number": "4",
                    "section": None,
                    "page": 1,
                    "raw_text": "Compare Ed25519 signatures against RSA-PSS verification.",
                    "marks": 5,
                    "subquestions": [],
                    "options": [],
                },
            ]
            with patch("ingestion.segment_question_paper", return_value=deterministic_segments), \
                 patch("question_segmenter.segment_question_paper", return_value=deterministic_segments):
                r_prev = t_client.post(
                    "/api/v1/preview-upload",
                    files={"file": ("e2e_crypto.pdf", io.BytesIO(exam_pdf_bytes), "application/pdf")},
                    data={"subject": subject, "teacher_username": "prof_e2e"},
                    headers=_csrf_headers(t_client),
                )
            self.assertEqual(r_prev.status_code, 200, r_prev.text)
            parsed_qs = r_prev.json().get("questions") or []
            self.assertGreaterEqual(len(parsed_qs), 2)

            canary_phrase = "E2E-CANARY-TOKEN-9941-AES-GCM"
            vault_qs = []
            for idx, q in enumerate(parsed_qs[:4]):
                qc = dict(q)
                if idx == 0:
                    qc["content"] = f"{canary_phrase}: {qc.get('content') or qc.get('question') or 'Derive AES-256-GCM AEAD.'}"
                qc["difficulty"] = "Medium"
                qc["marks"] = 5
                qc["topic"] = subject
                qc["is_duplicate"] = False
                vault_qs.append(qc)
            r_confirm = t_client.post(
                "/api/v1/confirm-vault",
                json={
                    "questions": vault_qs,
                    "subject": subject,
                    "verified": True,
                    "department": "IT",
                    "class_year": "BE",
                    "semester": "Sem VII",
                },
                headers=_csrf_headers(t_client),
            )
            self.assertEqual(r_confirm.status_code, 200, r_confirm.text)
            self.assertEqual(r_confirm.json()["questions_count"], 4)

            # Verify canary plaintext is NOT in vault.db or logs, and D1(B) envelope targets STA-E2E-01
            vault_db_path = r_confirm.json()["vault_db"]
            conn = sqlite3.connect(vault_db_path)
            try:
                rows = conn.execute("SELECT envelopes_json, aes_ct FROM questions").fetchall()
                self.assertGreaterEqual(len(rows), 2)
                for env_json, aes_ct in rows:
                    envs = json.loads(env_json)
                    self.assertIn(station_id.lower(), envs)
                    self.assertNotIn(canary_phrase.encode(), str(aes_ct).encode())
            finally:
                conn.close()

            # ── 4. COE login -> Save Blueprint -> Create Signed Print Job ──
            bp = _build_blueprint(subject)
            r_bp = coe1_client.post(
                "/api/v1/save-blueprint",
                json={"subject": subject, "blueprint": bp},
                headers=_csrf_headers(coe1_client),
            )
            self.assertEqual(r_bp.status_code, 200, r_bp.text)

            r_job = coe1_client.post(
                "/admin/print-jobs",
                json={
                    "exam_title": "T4 E2E Midsem Examination",
                    "subject": subject,
                    "copies": 1,
                    "assigned_operator": "op_e2e",
                    "pattern_blueprint": bp,
                    "total_questions": 2,
                    "difficulty_quota": {"easy": 0, "medium": 2, "hard": 0},
                },
                headers=_csrf_headers(coe1_client),
            )
            self.assertEqual(r_job.status_code, 200, r_job.text)
            job_id = r_job.json()["job_id"]
            self.assertIn("signature", r_job.json()["job"])
            self.assertEqual(r_job.json()["job"].get("signature_alg"), "Ed25519")

            # ── 5. Operator login + Ed25519 challenge-response -> Readiness -> Preflight -> RAM Print -> DONE ──
            op_client = TestClient(cloud_main.app)
            r_oplog = _rotate_first_login(op_client, "/api/v1/operator/login", "op_e2e", op_pw, "OpStation-Rotated!94")
            op_token = r_oplog.json()["access_token"]

            def _fresh_station_headers():
                r_ch = op_client.post(
                    "/api/v1/operator/station-challenge",
                    json={"station_id": station_id},
                    headers=_csrf_headers(op_client, {"X-Client-Target": "desktop"}),
                )
                self.assertEqual(r_ch.status_code, 200, r_ch.text)
                ch_data = r_ch.json()
                sid = ch_data["station_id"]
                nonce = ch_data["nonce"]
                sig_hex = st_ed_priv.sign(f"{sid}|{nonce}|op_e2e".encode("utf-8")).hex()
                hdrs = {
                    "Authorization": f"Bearer {op_token}",
                    "X-Client-Target": "desktop",
                    "X-Station-Assertion": json.dumps({"station_id": sid, "nonce": nonce, "sig_hex": sig_hex}),
                    "Origin": "http://localhost:5173",
                }
                for k, v in op_client.cookies.items():
                    station_client.cookies.set(k, v)
                if op_client.cookies.get("ss_csrf_token"):
                    hdrs["X-CSRF-Token"] = op_client.cookies.get("ss_csrf_token")
                return hdrs

            # Station readiness check (clean host mocks)
            with patch.object(printer_health, "evaluate_station_readiness", return_value={
                "overall_ready": True,
                "requires_operator_confirm": False,
                "checks": [],
                "printer": {"transport": {"kind": "USB", "requires_coe_approval": False}},
            }):
                r_ready = station_client.get(
                    "/api/v1/operator/readiness?printer_name=PhysicalExamPrinter",
                    headers=_fresh_station_headers(),
                )
                self.assertEqual(r_ready.status_code, 200, r_ready.text)
                self.assertTrue(r_ready.json()["overall_ready"])

            captured_pdf_pages = []

            def _mock_silent_print(pdf_buf, copies_to_print=1, **kwargs):
                # Copy rendered page 0 in RAM BEFORE buffer zero-scrub so Workflow 6 can trace it!
                doc = fitz.open(stream=bytes(pdf_buf), filetype="pdf")
                try:
                    pix = doc[0].get_pixmap(dpi=160, colorspace=fitz.csRGB, alpha=False)
                    captured_pdf_pages.append(pix.tobytes("png"))
                finally:
                    doc.close()
                if kwargs.get("on_copy_complete"):
                    for c in range(1, int(copies_to_print) + 1):
                        kwargs["on_copy_complete"](c, int(copies_to_print))
                return {"status": "SUCCESS", "copies": int(copies_to_print), "method": "MOCK_GDI", "pages_printed": 1}

            pdf_before = set(fn for fn in os.listdir(tmpdir) if fn.lower().endswith(".pdf"))
            out_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__))), "out")
            out_pdfs_before = set(os.listdir(out_dir)) if os.path.isdir(out_dir) else set()

            with patch.dict(os.environ, {"SECURESTAMP_STATION_KEYSTORE": keystore_path}), \
                 patch.object(paper_builder, "print_pdf_ram_silently", side_effect=_mock_silent_print), \
                 patch.object(printer_health, "purge_printer_spooler", return_value=0), \
                 patch.object(printer_health, "check_ram_availability", return_value={"status": "PASS", "available_mb": 4096.0, "total_mb": 8192.0, "message": "OK"}):

                # Station preflight dry-run
                r_pre = station_client.post(
                    f"/api/v1/operator/jobs/{job_id}/preflight",
                    json={"password": op_new_pw, "station_id": station_id},
                    headers=_fresh_station_headers(),
                )
                self.assertEqual(r_pre.status_code, 200, r_pre.text)
                self.assertGreaterEqual(r_pre.json()["pages_per_copy"], 1)

                # Institute Admin Emergency Freeze test BEFORE printing -> 423 BLOCKED!
                r_freeze_on = cloud_client.post(
                    "/api/v1/institute-admin/emergency-freeze",
                    json={"enabled": True, "password": inst_pw, "reason": "E2E Drill Freeze"},
                    headers=_csrf_headers(cloud_client),
                )
                self.assertEqual(r_freeze_on.status_code, 200, r_freeze_on.text)

                r_blocked_print = station_client.post(
                    f"/api/v1/operator/jobs/{job_id}/print",
                    json={"password": op_new_pw, "printer_name": "PhysicalExamPrinter", "station_id": station_id},
                    headers=_fresh_station_headers(),
                )
                self.assertEqual(r_blocked_print.status_code, 423, r_blocked_print.text)

                # Unfreeze -> Print proceeds cleanly in RAM -> Job DONE
                r_freeze_off = cloud_client.post(
                    "/api/v1/institute-admin/emergency-freeze",
                    json={"enabled": False, "password": inst_pw, "reason": "E2E Drill Clear"},
                    headers=_csrf_headers(cloud_client),
                )
                self.assertEqual(r_freeze_off.status_code, 200, r_freeze_off.text)

                r_print = station_client.post(
                    f"/api/v1/operator/jobs/{job_id}/print",
                    json={"password": op_new_pw, "printer_name": "PhysicalExamPrinter", "station_id": station_id},
                    headers=_fresh_station_headers(),
                )
                self.assertEqual(r_print.status_code, 200, r_print.text)
                self.assertEqual(r_print.json()["status"], "completed")

            pdf_after = set(fn for fn in os.listdir(tmpdir) if fn.lower().endswith(".pdf"))
            out_pdfs_after = set(os.listdir(out_dir)) if os.path.isdir(out_dir) else set()
            self.assertEqual(pdf_after, pdf_before, "Zero PDF files allowed on temp disk after RAM print")
            self.assertEqual(out_pdfs_after, out_pdfs_before, "Zero PDF files allowed in out/ after RAM print")
            self.assertEqual(len(captured_pdf_pages), 1)

            # Confirm job is marked completed server-side (cannot reprint!)
            r_reprint_attempt = station_client.post(
                f"/api/v1/operator/jobs/{job_id}/print",
                json={"password": op_new_pw, "printer_name": "PhysicalExamPrinter", "station_id": station_id},
                headers=_fresh_station_headers(),
            )
            self.assertEqual(r_reprint_attempt.status_code, 409)

            # ── 6. Forensic trace -> VERIFIED -> Report download -> COE Re-Auth Bulk Purge ──
            leaked_png = captured_pdf_pages[0]
            r_trace = coe1_client.post(
                "/api/forensics/trace",
                files={"file": ("leaked_page1.png", io.BytesIO(leaked_png), "image/png")},
                data={"enable_experimental_text": "false", "persist": "true"},
                headers=_csrf_headers(coe1_client),
            )
            self.assertEqual(r_trace.status_code, 200, r_trace.text)
            report = r_trace.json()["report"]
            self.assertEqual(report["verification_status"], "VERIFIED", report)
            inv_id = report["investigation_id"]

            r_rep = coe1_client.get(f"/api/forensics/{inv_id}/report?format=html")
            self.assertEqual(r_rep.status_code, 200, r_rep.text)
            self.assertIn(inv_id, r_rep.text)

            r_ch_purge = coe1_client.post(
                "/api/v1/forensics/purge-challenge",
                json={"password": coe1_new_pw, "verification_status": ""},
                headers=_csrf_headers(coe1_client, {"X-Client-Target": "desktop"}),
            )
            self.assertEqual(r_ch_purge.status_code, 200, r_ch_purge.text)
            ch_tok = r_ch_purge.json()["confirmation_token"]

            r_purge = coe1_client.request(
                "DELETE",
                "/api/v1/forensics",
                json={"password": coe1_new_pw, "confirmation_token": ch_tok},
                headers=_csrf_headers(coe1_client, {"X-Client-Target": "desktop"}),
            )
            self.assertEqual(r_purge.status_code, 200, r_purge.text)
            self.assertGreaterEqual(r_purge.json()["deleted"], 1)

            # Verify audit chain integrity holds across the entire lifecycle
            self.assertTrue(audit_log.verify_audit_log(audit_log.DEFAULT_AUDIT_LOG_PATH, fail_on_missing=True))


if __name__ == "__main__":
    unittest.main()
