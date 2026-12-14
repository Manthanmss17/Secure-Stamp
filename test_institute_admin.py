"""
Verification Suite for Project SecureStamp Institute Admin Portal:
1. Cryptographic Blindness Invariant (HTTP 403 across all vault, upload, dedup, preview, and print routes)
2. Exclusive Operator Reactivation Rule (COE -> 403; INSTITUTE_ADMIN with audit reason -> 200 + strikes reset)
3. Emergency Institute Print Freeze (password verification, HTTP 423 Locked on /print, /resume, /reprint-jammed)
4. Time-Bound Access Windows, Separation of Duties (HTTP 409), Force Logout (token_version), Teacher Subject Scope
5. Audit Hash-Chain Verifier (valid=True intact; valid=False + exact broken_index on tamper) & Watchtower/CSV export.
"""

import datetime
import json
import os
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

# Isolate from remote Supabase
from tests.offline_guard import TEST_SECRETS, enforce_offline_env
enforce_offline_env()

from fastapi.testclient import TestClient
from kyber_py.ml_kem import ML_KEM_768

import audit_log
import pattern_schema
import server
from station_agent import paper_builder
from encryption_engine import crypto_core


class TestInstituteAdminGovernance(unittest.TestCase):
    def _setup_isolated_env(self, tmpdir: str):
        state = {
            "orig_db": server.VAULT_DB_PATH,
            "orig_audit": audit_log.DEFAULT_AUDIT_LOG_PATH,
            "orig_missing": dict(server._RBAC_SUPABASE_TABLES_MISSING),
            "orig_fetch": server._fetch_vault_ciphertext_rows_in_ram,
            "orig_stock": server.validate_vault_stock_for_quota,
            "orig_sb": server._create_supabase_client,
            "orig_preview": os.environ.get("ALLOW_TEST_PAPER_PREVIEW"),
        }
        server.VAULT_DB_PATH = os.path.join(tmpdir, "vault_ia.db")
        audit_log.DEFAULT_AUDIT_LOG_PATH = os.path.join(tmpdir, "audit_ia.jsonl")
        server._RBAC_SUPABASE_TABLES_MISSING["print_operators"] = True
        server._RBAC_SUPABASE_TABLES_MISSING["print_jobs"] = True
        server._RBAC_SUPABASE_TABLES_MISSING["institute_users"] = True
        server._RBAC_SUPABASE_TABLES_MISSING["departments"] = True
        server._RBAC_SUPABASE_TABLES_MISSING["teacher_subject_assignments"] = True
        server._RBAC_SUPABASE_TABLES_MISSING["department_subjects"] = True
        server._RBAC_SUPABASE_TABLES_MISSING["system_controls"] = True
        server._create_supabase_client = lambda: None
        server.validate_vault_stock_for_quota = lambda quota, topics=None: None
        server._ensure_rbac_sqlite_tables()
        return state

    def _teardown_isolated_env(self, state):
        server.VAULT_DB_PATH = state["orig_db"]
        audit_log.DEFAULT_AUDIT_LOG_PATH = state["orig_audit"]
        server._RBAC_SUPABASE_TABLES_MISSING.clear()
        server._RBAC_SUPABASE_TABLES_MISSING.update(state["orig_missing"])
        server._fetch_vault_ciphertext_rows_in_ram = state["orig_fetch"]
        server.validate_vault_stock_for_quota = state["orig_stock"]
        server._create_supabase_client = state["orig_sb"]
        if state["orig_preview"] is None:
            os.environ.pop("ALLOW_TEST_PAPER_PREVIEW", None)
        else:
            os.environ["ALLOW_TEST_PAPER_PREVIEW"] = state["orig_preview"]

    def _login_ia(self, client: TestClient) -> dict:
        r = client.post(
            "/api/v1/auth/institute-admin/login",
            json={
                "username": os.environ.get("INSTITUTE_ADMIN_USER", "institute_admin"),
                "password": TEST_SECRETS["INSTITUTE_ADMIN_PASSWORD"],
            },
        )
        self.assertEqual(r.status_code, 200, r.text)
        return {"Authorization": f"Bearer {r.json()['access_token']}"}

    def test_01_cryptographic_blindness_invariant(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmpdir:
            st = self._setup_isolated_env(tmpdir)
            os.environ["ALLOW_TEST_PAPER_PREVIEW"] = "1"
            try:
                client = TestClient(server.app)
                from station_agent import api as station_api
                station_client = TestClient(station_api.station_app)
                ia_hdr = self._login_ia(client)

                blocked_calls = [
                    ("POST", "/api/v1/preview-questions", {"json": {"content": "Q1. Explain OS", "subject": "General"}}),
                    ("POST", "/api/v1/preview-upload", {"data": {"subject": "General"}}),
                    ("POST", "/api/v1/dedup/scan", {"json": {"questions": []}}),
                    ("POST", "/api/v1/confirm-vault", {"json": {"questions": [{"content": "Q1"}], "subject": "General", "verified": True}}),
                    ("POST", "/api/v1/fetch-paper", {"json": {"subject": "General", "total_questions": 2}}),
                    ("GET", "/api/v1/supabase-vault/questions", {}),
                    ("POST", "/admin/print-jobs", {"json": {"assigned_operator": "op_x", "subject": "General", "total_questions": 2}}),
                    ("GET", "/api/v1/papers/preview-status", {}),
                    ("GET", "/api/v1/papers/JOB-FAKE-1/pdf", {}),
                    ("GET", "/api/v1/edge/latest-paper/JOB-FAKE-1", {}),
                ]
                for method, path, kwargs in blocked_calls:
                    res = client.request(method, path, headers=ia_hdr, **kwargs)
                    self.assertEqual(res.status_code, 403, f"Expected 403 for INSTITUTE_ADMIN on {method} {path}, got {res.status_code}: {res.text}")
                for method, path, kwargs in [
                    ("POST", "/api/v1/operator/jobs/JOB-FAKE-1/preflight", {"json": {"password": "pw"}}),
                    ("POST", "/api/v1/operator/jobs/JOB-FAKE-1/print", {"json": {"password": "pw"}}),
                ]:
                    res_st = station_client.request(method, path, headers=ia_hdr, **kwargs)
                    self.assertEqual(res_st.status_code, 403, f"Expected 403 on station for {method} {path}, got {res_st.status_code}")
            finally:
                self._teardown_isolated_env(st)

    def test_02_exclusive_operator_reactivation_and_coe_block(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmpdir:
            st = self._setup_isolated_env(tmpdir)
            try:
                client = TestClient(server.app)
                from tests.offline_guard import make_coe_headers
                coe_hdr = make_coe_headers(server)
                ia_hdr = self._login_ia(client)

                r_op = client.post(
                    "/admin/operators",
                    headers=coe_hdr,
                    json={"username": "op_ia_lock", "full_name": "Locked Op", "password": "pw123"},
                )
                self.assertEqual(r_op.status_code, 200, r_op.text)
                op_tok = client.post("/api/v1/operator/login", json={"username": "op_ia_lock", "password": "pw123"}).json()["access_token"]
                op_hdr = {"Authorization": f"Bearer {op_tok}"}

                # Exceed 3 strikes -> account auto-disabled
                for idx in range(4):
                    rv = client.post(
                        "/api/v1/operator/security-violation",
                        headers=op_hdr,
                        json={"violation_type": "WINDOW_FOCUS_LOST", "job_id": "JOB-LOCK-1", "detail": f"Strike {idx + 1}"},
                    )
                    self.assertEqual(rv.status_code, 200)
                self.assertEqual(client.get("/api/v1/operator/jobs", headers=op_hdr).status_code, 403)

                # COE calling /reactivate MUST receive HTTP 403
                r_coe_block = client.post(
                    "/admin/operators/op_ia_lock/reactivate",
                    headers=coe_hdr,
                    json={"reason": "COE attempting unauthorized reactivation"},
                )
                self.assertEqual(r_coe_block.status_code, 403)
                self.assertIn("Only the Institute Admin", r_coe_block.text)

                # Missing / short reason rejected with 400
                self.assertEqual(
                    client.post("/api/v1/institute-admin/operators/op_ia_lock/reactivate", headers=ia_hdr, json={"reason": "ok"}).status_code,
                    400,
                )

                # Institute Admin reactivates with valid audit reason -> 200 & strikes reset
                r_ok = client.post(
                    "/api/v1/institute-admin/operators/op_ia_lock/reactivate",
                    headers=ia_hdr,
                    json={"reason": "Verified supervisor inspection in Exam Print Room A"},
                )
                self.assertEqual(r_ok.status_code, 200, r_ok.text)
                self.assertEqual(r_ok.json()["security_violations"], 0)
                self.assertTrue(r_ok.json()["active"])

                # Operator access restored
                self.assertEqual(client.get("/api/v1/operator/jobs", headers=op_hdr).status_code, 200)
                r_relogin = client.post("/api/v1/operator/login", json={"username": "op_ia_lock", "password": "pw123"})
                self.assertEqual(r_relogin.status_code, 200)

                with open(audit_log.DEFAULT_AUDIT_LOG_PATH, "r", encoding="utf-8") as fh:
                    self.assertIn("OPERATOR_REACTIVATED_BY_INSTITUTE_ADMIN", fh.read())
            finally:
                self._teardown_isolated_env(st)

    def test_03_emergency_print_freeze_blocks_with_423_and_lifts(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmpdir:
            st = self._setup_isolated_env(tmpdir)
            pk, sk = ML_KEM_768.keygen()
            sk_buf = bytearray(sk)
            rows = [
                crypto_core.encrypt_question(
                    {"qid": i + 1, "topic": "FreezeSubj", "difficulty": "medium", "text": f"Write a short note on Freeze {i + 1}."},
                    pk,
                )
                for i in range(6)
            ]
            server._fetch_vault_ciphertext_rows_in_ram = lambda: list(rows)
            try:
                client = TestClient(server.app)
                from tests.offline_guard import make_coe_headers
                coe_hdr = make_coe_headers(server)
                ia_hdr = self._login_ia(client)

                client.post("/admin/operators", headers=coe_hdr, json={"username": "op_frz", "full_name": "Freeze Op", "password": "pw123"})
                from tests.offline_guard import store_test_operator_wrapped_key
                store_test_operator_wrapped_key(server.VAULT_DB_PATH, "op_frz", sk_buf, "pw123")
                op_hdr = {"Authorization": f"Bearer {client.post('/api/v1/operator/login', json={'username': 'op_frz', 'password': 'pw123'}).json()['access_token']}"}

                bp = pattern_schema.PaperPatternBlueprint.model_validate(
                    {p["pattern_id"]: p for p in pattern_schema.get_system_presets()}["pat_ia_20m"]
                ).model_dump()
                bp["sections"] = bp["sections"][:1]
                bp["sections"][0]["sub_questions"] = bp["sections"][0]["sub_questions"][:2]
                jid = client.post(
                    "/admin/print-jobs",
                    headers=coe_hdr,
                    json={
                        "subject": "FreezeSubj",
                        "pattern_id": bp["pattern_id"],
                        "blueprint_json": bp,
                        "copies": 1,
                        "operator_id": "op_frz",
                        "total_questions": 2,
                        "difficulty_quota": {"easy": 0, "medium": 2, "hard": 0},
                        "topics": ["FreezeSubj"],
                    },
                ).json()["job_id"]

                # Wrong password on freeze -> 403
                r_bad = client.post(
                    "/api/v1/institute-admin/emergency-freeze",
                    headers=ia_hdr,
                    json={"enabled": True, "password": "wrong-password", "reason": "Suspected leak"},
                )
                self.assertEqual(r_bad.status_code, 403)

                # Enable Emergency Print Freeze -> /print, /resume, /reprint-jammed return 423 Locked
                ia_pwd = TEST_SECRETS["INSTITUTE_ADMIN_PASSWORD"]
                r_frz = client.post(
                    "/api/v1/institute-admin/emergency-freeze",
                    headers=ia_hdr,
                    json={"enabled": True, "password": ia_pwd, "reason": "Exam center security audit"},
                )
                self.assertEqual(r_frz.status_code, 200)
                self.assertTrue(r_frz.json()["emergency_print_freeze"]["enabled"])

                from station_agent import api as station_api
                station_client = TestClient(station_api.station_app)
                self.assertEqual(station_client.post(f"/api/v1/operator/jobs/{jid}/print", headers=op_hdr, json={"password": "pw123"}).status_code, 423)
                self.assertEqual(station_client.post(f"/api/v1/operator/jobs/{jid}/resume", headers=op_hdr, json={"password": "pw123", "copies_already_printed": 0}).status_code, 423)
                self.assertEqual(station_client.post(f"/api/v1/operator/jobs/{jid}/reprint-jammed", headers=op_hdr, json={"password": "pw123", "count": 1}).status_code, 423)

                # Lift freeze -> normal print resumes
                r_lift = client.post(
                    "/api/v1/institute-admin/emergency-freeze",
                    headers=ia_hdr,
                    json={"enabled": False, "password": ia_pwd, "reason": "Audit cleared"},
                )
                self.assertEqual(r_lift.status_code, 200)
                self.assertFalse(r_lift.json()["emergency_print_freeze"]["enabled"])

                with patch.object(paper_builder, "print_pdf_ram_silently", return_value={"copies": 1, "aborted": False}):
                    r_ok = station_client.post(
                        f"/api/v1/operator/jobs/{jid}/print",
                        headers=op_hdr,
                        json={"password": "pw123", "printer_name": "Canon FreezeTest"},
                    )
                    self.assertEqual(r_ok.status_code, 200, r_ok.text)
            finally:
                sk_buf[:] = b"\x00" * len(sk_buf)
                self._teardown_isolated_env(st)

    def test_04_time_window_sod_force_logout_and_teacher_scope(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmpdir:
            st = self._setup_isolated_env(tmpdir)
            try:
                client = TestClient(server.app)
                ia_hdr = self._login_ia(client)

                # Provision Teacher
                r_t = client.post(
                    "/api/v1/institute-admin/users",
                    headers=ia_hdr,
                    json={"username": "prof_alice", "full_name": "Prof Alice", "role": "TEACHER", "department_code": "IT", "password": "pw123"},
                )
                self.assertEqual(r_t.status_code, 200, r_t.text)

                # Conflict SoD: same username cannot also be provisioned as COE
                r_sod = client.post(
                    "/api/v1/institute-admin/users",
                    headers=ia_hdr,
                    json={"username": "prof_alice", "full_name": "Prof Alice", "role": "COE", "department_code": "EXAM_CELL", "password": "pw123"},
                )
                self.assertEqual(r_sod.status_code, 409)

                # Login Teacher and verify Force Logout invalidates active token immediately
                t_login = client.post("/api/v1/auth/login", json={"username": "prof_alice", "password": "pw123"})
                self.assertEqual(t_login.status_code, 200)
                t_hdr = {"Authorization": f"Bearer {t_login.json()['access_token']}"}
                self.assertEqual(client.get("/api/v1/controller/all-submissions", headers=t_hdr).status_code, 200)

                r_fl = client.post("/api/v1/institute-admin/users/prof_alice/force-logout", headers=ia_hdr)
                self.assertEqual(r_fl.status_code, 200)
                self.assertEqual(client.get("/api/v1/controller/all-submissions", headers=t_hdr).status_code, 401)

                # Re-login and test Teacher Subject Scope restriction (assigned Data Mining only)
                t_hdr2 = {"Authorization": f"Bearer {client.post('/api/v1/auth/login', json={'username': 'prof_alice', 'password': 'pw123'}).json()['access_token']}"}
                r_assign = client.post(
                    "/api/v1/institute-admin/subject-assignments",
                    headers=ia_hdr,
                    json={"username": "prof_alice", "dept_code": "IT", "subject_name": "Data Mining", "semester": "Semester VII"},
                )
                self.assertEqual(r_assign.status_code, 200)

                r_unassigned = client.post(
                    "/api/v1/preview-questions",
                    headers=t_hdr2,
                    json={"content": "Q1. Explain TCP handshake.", "subject": "Computer Networks"},
                )
                self.assertEqual(r_unassigned.status_code, 403)

                # Expired access window rejects login & requests
                past_iso = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=1)).isoformat()
                r_exp = client.patch(
                    "/api/v1/institute-admin/users/prof_alice",
                    headers=ia_hdr,
                    json={"access_valid_until": past_iso},
                )
                self.assertEqual(r_exp.status_code, 200)
                self.assertEqual(client.post("/api/v1/auth/login", json={"username": "prof_alice", "password": "pw123"}).status_code, 403)
                self.assertEqual(client.get("/api/v1/controller/all-submissions", headers=t_hdr2).status_code, 403)
            finally:
                self._teardown_isolated_env(st)

    def test_05_audit_hash_chain_verifier_watchtower_and_export(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmpdir:
            st = self._setup_isolated_env(tmpdir)
            try:
                client = TestClient(server.app)
                ia_hdr = self._login_ia(client)

                # Exercise watchtower, departments, stations-forensics & CSV export
                r_wt = client.get("/api/v1/institute-admin/watchtower", headers=ia_hdr)
                self.assertEqual(r_wt.status_code, 200)
                self.assertIn("role_counts", r_wt.json())
                self.assertIn("vault_stock", r_wt.json())

                r_depts = client.get("/api/v1/institute-admin/departments", headers=ia_hdr)
                self.assertEqual(r_depts.status_code, 200)
                dept_codes = {d["dept_code"] for d in r_depts.json()["departments"]}
                self.assertTrue({"FE", "IT", "COMPS", "AIDS", "EXTC"}.issubset(dept_codes))

                r_sf = client.get("/api/v1/institute-admin/stations-forensics", headers=ia_hdr)
                self.assertEqual(r_sf.status_code, 200)
                self.assertIn("station_jobs", r_sf.json())
                self.assertIn("investigations", r_sf.json())

                r_csv = client.get("/api/v1/institute-admin/audit-logs/export", headers=ia_hdr)
                self.assertEqual(r_csv.status_code, 200)
                self.assertIn("timestamp,event_type,role,actor", r_csv.text)

                # Verify intact hash chain
                audit_log.append_audit_event("UNIT_TEST_EVENT_1", {"actor": "institute_admin"})
                audit_log.append_audit_event("UNIT_TEST_EVENT_2", {"actor": "institute_admin"})
                r_ver1 = client.get("/api/v1/institute-admin/audit-logs/verify", headers=ia_hdr)
                self.assertEqual(r_ver1.status_code, 200)
                self.assertTrue(r_ver1.json()["valid"])
                self.assertIsNone(r_ver1.json()["broken_index"])

                # Tamper entry 2 directly in the audit file -> verifier must flag valid=False with broken_index
                with open(audit_log.DEFAULT_AUDIT_LOG_PATH, "r", encoding="utf-8") as fh:
                    lines = fh.readlines()
                rec = json.loads(lines[-1])
                rec["details"]["actor"] = "tampered_actor"
                lines[-1] = json.dumps(rec) + "\n"
                with open(audit_log.DEFAULT_AUDIT_LOG_PATH, "w", encoding="utf-8") as fh:
                    fh.writelines(lines)

                r_ver2 = client.get("/api/v1/institute-admin/audit-logs/verify", headers=ia_hdr)
                self.assertEqual(r_ver2.status_code, 200)
                self.assertFalse(r_ver2.json()["valid"])
                self.assertEqual(r_ver2.json()["broken_index"], len(lines))
            finally:
                self._teardown_isolated_env(st)

    def test_06_curriculum_catalog_and_multi_dept_teacher_bulk_scope(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmpdir:
            st = self._setup_isolated_env(tmpdir)
            try:
                client = TestClient(server.app)
                ia_hdr = self._login_ia(client)

                # 1. Seeded catalog check & comma-separated multi-filter query
                r_all = client.get("/api/v1/institute-admin/catalog-subjects", headers=ia_hdr)
                self.assertEqual(r_all.status_code, 200)
                self.assertGreaterEqual(r_all.json()["count"], 45)

                r_filt = client.get(
                    "/api/v1/institute-admin/catalog-subjects?dept_codes=IT,COMPS&semesters=Sem%20III,Sem%20VII",
                    headers=ia_hdr,
                )
                self.assertEqual(r_filt.status_code, 200)
                filt_subjects = r_filt.json()["subjects"]
                self.assertTrue(len(filt_subjects) >= 4)
                for s in filt_subjects:
                    self.assertIn(s["dept_code"], ("IT", "COMPS"))
                    self.assertIn(s["semester"], ("Sem III", "Sem VII"))

                # 2. Custom catalog add + 409 duplicate check + delete
                r_add = client.post(
                    "/api/v1/institute-admin/catalog-subjects",
                    headers=ia_hdr,
                    json={
                        "dept_code": "IT",
                        "semester": "Sem VII",
                        "subject_code": "ITDO709",
                        "subject_name": "Quantum Computing",
                    },
                )
                self.assertEqual(r_add.status_code, 200, r_add.text)
                created_sid = r_add.json()["subject"]["id"]

                r_dup = client.post(
                    "/api/v1/institute-admin/catalog-subjects",
                    headers=ia_hdr,
                    json={
                        "dept_code": "IT",
                        "semester": "Sem VII",
                        "subject_name": "Quantum Computing",
                    },
                )
                self.assertEqual(r_dup.status_code, 409)

                r_del = client.delete(f"/api/v1/institute-admin/catalog-subjects/{created_sid}", headers=ia_hdr)
                self.assertEqual(r_del.status_code, 200)

                # 3. Provision Teacher + assign multi-dept & multi-year bulk scope
                r_t = client.post(
                    "/api/v1/institute-admin/users",
                    headers=ia_hdr,
                    json={
                        "username": "prof_sharma",
                        "full_name": "Prof Sharma",
                        "role": "TEACHER",
                        "department_code": "IT",
                        "password": "pw123",
                    },
                )
                self.assertEqual(r_t.status_code, 200, r_t.text)

                r_bulk = client.post(
                    "/api/v1/institute-admin/subject-assignments/bulk",
                    headers=ia_hdr,
                    json={
                        "username": "prof_sharma",
                        "assignments": [
                            {"dept_code": "IT", "semester": "Sem VII", "subject_name": "Big Data Analytics"},
                            {"dept_code": "COMPS", "semester": "Sem III", "subject_name": "Data Structures"},
                            {"dept_code": "FE", "semester": "Sem I", "subject_name": "Engineering Mathematics I"},
                        ],
                        "replace_for_selected_scopes": True,
                        "selected_scopes": [
                            {"dept_code": "IT", "semester": "Sem VII"},
                            {"dept_code": "COMPS", "semester": "Sem III"},
                            {"dept_code": "FE", "semester": "Sem I"},
                        ],
                    },
                )
                self.assertEqual(r_bulk.status_code, 200, r_bulk.text)
                self.assertEqual(r_bulk.json()["created_count"], 3)
                self.assertEqual(r_bulk.json()["total_active_assignments"], 3)

                # 4. Login Teacher -> verify /teacher/my-subjects and cross-dept upload scope enforcement
                t_tok = client.post("/api/v1/auth/login", json={"username": "prof_sharma", "password": "pw123"}).json()["access_token"]
                t_hdr = {"Authorization": f"Bearer {t_tok}"}

                r_mine = client.get("/api/v1/teacher/my-subjects", headers=t_hdr)
                self.assertEqual(r_mine.status_code, 200, r_mine.text)
                self.assertEqual(
                    set(r_mine.json()["subject_names"]),
                    {"Big Data Analytics", "Data Structures", "Engineering Mathematics I"},
                )

                r_ok1 = client.post(
                    "/api/v1/preview-questions",
                    headers=t_hdr,
                    json={"content": "Q1. Explain MapReduce architecture.", "subject": "Big Data Analytics"},
                )
                self.assertEqual(r_ok1.status_code, 200, r_ok1.text)

                r_ok2 = client.post(
                    "/api/v1/preview-questions",
                    headers=t_hdr,
                    json={"content": "Q1. Explain AVL tree rotations.", "subject": "Data Structures"},
                )
                self.assertEqual(r_ok2.status_code, 200, r_ok2.text)

                r_deny = client.post(
                    "/api/v1/preview-questions",
                    headers=t_hdr,
                    json={"content": "Q1. Design a CMOS inverter.", "subject": "VLSI Design"},
                )
                self.assertEqual(r_deny.status_code, 403)

                # 5. Scoped replacement safety: updating IT Sem VII must NOT wipe COMPS Sem III or FE Sem I
                r_bulk2 = client.post(
                    "/api/v1/institute-admin/subject-assignments/bulk",
                    headers=ia_hdr,
                    json={
                        "username": "prof_sharma",
                        "assignments": [
                            {"dept_code": "IT", "semester": "Sem VII", "subject_name": "Cyber Security"},
                        ],
                        "replace_for_selected_scopes": True,
                        "selected_scopes": [
                            {"dept_code": "IT", "semester": "Sem VII"},
                        ],
                    },
                )
                self.assertEqual(r_bulk2.status_code, 200, r_bulk2.text)
                final_subjects = {
                    (a["dept_code"], a["semester"], a["subject_name"])
                    for a in r_bulk2.json()["assignments"]
                }
                self.assertEqual(
                    final_subjects,
                    {
                        ("IT", "Sem VII", "Cyber Security"),
                        ("COMPS", "Sem III", "Data Structures"),
                        ("FE", "Sem I", "Engineering Mathematics I"),
                    },
                )
            finally:
                self._teardown_isolated_env(st)

    def test_07_teacher_my_subjects_contract_and_isolation(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmpdir:
            st = self._setup_isolated_env(tmpdir)
            try:
                client = TestClient(server.app)
                ia_hdr = self._login_ia(client)

                # Unauthenticated rejected with 401 (use fresh client without login cookies)
                r_unauth = TestClient(server.app).get("/api/v1/teacher/my-subjects")
                self.assertEqual(r_unauth.status_code, 401)

                # INSTITUTE_ADMIN rejected with 403
                r_ia = client.get("/api/v1/teacher/my-subjects", headers=ia_hdr)
                self.assertEqual(r_ia.status_code, 403)

                # PRINT_OPERATOR rejected with 403
                from tests.offline_guard import make_coe_headers
                coe_hdr_sc = make_coe_headers(server)
                client.post(
                    "/admin/operators",
                    headers=coe_hdr_sc,
                    json={"username": "op_scope_chk", "full_name": "Op Scope", "password": "pw123"},
                )
                op_tok = client.post(
                    "/api/v1/operator/login",
                    json={"username": "op_scope_chk", "password": "pw123"},
                ).json()["access_token"]
                r_op = client.get("/api/v1/teacher/my-subjects", headers={"Authorization": f"Bearer {op_tok}"})
                self.assertEqual(r_op.status_code, 403)

                # Provision teacher with no assignments -> restricted=False
                client.post(
                    "/api/v1/institute-admin/users",
                    headers=ia_hdr,
                    json={
                        "username": "prof_verma",
                        "full_name": "Prof. Verma",
                        "role": "TEACHER",
                        "department_code": "COMPS",
                        "password": "pw123",
                    },
                )
                t_tok = client.post(
                    "/api/v1/auth/login",
                    json={"username": "prof_verma", "password": "pw123", "expected_role": "TEACHER"},
                ).json()["access_token"]
                t_hdr = {"Authorization": f"Bearer {t_tok}"}

                r_empty = client.get("/api/v1/teacher/my-subjects", headers=t_hdr)
                self.assertEqual(r_empty.status_code, 200)
                self.assertEqual(r_empty.json()["username"], "prof_verma")
                self.assertEqual(r_empty.json()["full_name"], "Prof. Verma")
                self.assertFalse(r_empty.json()["restricted"])
                self.assertEqual(r_empty.json()["assignments"], [])

                # Assign multi-dept subjects -> verify sorted response, labels, departments, semesters
                client.post(
                    "/api/v1/institute-admin/subject-assignments/bulk",
                    headers=ia_hdr,
                    json={
                        "username": "prof_verma",
                        "assignments": [
                            {"dept_code": "IT", "semester": "Sem VII", "subject_name": "Big Data Analytics"},
                            {"dept_code": "COMPS", "semester": "Sem III", "subject_name": "Data Structures"},
                        ],
                        "replace_for_selected_scopes": True,
                        "selected_scopes": [
                            {"dept_code": "IT", "semester": "Sem VII"},
                            {"dept_code": "COMPS", "semester": "Sem III"},
                        ],
                    },
                )

                r_scoped = client.get("/api/v1/teacher/my-subjects", headers=t_hdr)
                self.assertEqual(r_scoped.status_code, 200, r_scoped.text)
                body = r_scoped.json()
                self.assertEqual(body["username"], "prof_verma")
                self.assertEqual(body["full_name"], "Prof. Verma")
                self.assertTrue(body["restricted"])
                self.assertEqual(body["departments"], ["COMPS", "IT"])
                self.assertEqual(body["semesters"], ["Sem III", "Sem VII"])
                self.assertEqual(
                    [a["label"] for a in body["assignments"]],
                    [
                        "COMPS • Sem III • Data Structures",
                        "IT • Sem VII • Big Data Analytics",
                    ],
                )
            finally:
                self._teardown_isolated_env(st)


if __name__ == "__main__":
    unittest.main(verbosity=2)
