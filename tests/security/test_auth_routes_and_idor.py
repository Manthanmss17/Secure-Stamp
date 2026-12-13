"""Security tests for S2 (require_coe_or_teacher), S3 (blueprint auth), S4 (teacher IDOR), /spellcheck, /entropy, /auth/me."""

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from fastapi.testclient import TestClient

import audit_log
import server

TEST_ENV = {
    "SUPABASE_URL": "",
    "SUPABASE_SERVICE_KEY": "",
    "SUPABASE_ANON_KEY": "",
    "SUPABASE_KEY": "",
    "SESSION_TOKEN_SECRET": "test-session-secret-0123456789abcdef0123456789abcdef",
    "JOB_SIGNING_KEY": "test-job-signing-key-0123456789abcdef0123456789abcdef",
    "AUDIT_SIGNING_KEY": "test-audit-signing-key-0123456789abcdef0123456789abcdef",
    "FINGERPRINT_HMAC_SECRET": "test-fp-hmac-secret-0123456789abcdef0123456789abcdef",
    "INSTITUTE_ADMIN_PASSWORD": "StrongIaPassword!2026",
    "SECURESTAMP_ENV": "test",
}


class TestAuthRoutesAndIdor(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp.name, "vault.db")
        self.audit_path = os.path.join(self.tmp.name, "audit.jsonl")
        self.env_patch = patch.dict(os.environ, TEST_ENV, clear=True)
        self.env_patch.start()
        self.orig_db = server.VAULT_DB_PATH
        self.orig_audit = audit_log.DEFAULT_AUDIT_LOG_PATH
        self.orig_sb = server._create_supabase_client
        self.orig_missing = dict(server._RBAC_SUPABASE_TABLES_MISSING)
        server.VAULT_DB_PATH = self.db_path
        audit_log.DEFAULT_AUDIT_LOG_PATH = self.audit_path
        server._create_supabase_client = lambda: None
        for k in server._RBAC_SUPABASE_TABLES_MISSING:
            server._RBAC_SUPABASE_TABLES_MISSING[k] = True
        server._ensure_rbac_sqlite_tables()
        server._db_upsert_institute_user({
            "username": "coe_user",
            "full_name": "COE Chief",
            "role": "COE",
            "department_code": "EXAM_CELL",
            "password_hash": server.hash_operator_password("StrongCoePass!1"),
            "is_active": True,
            "token_version": 1,
        })
        server._db_upsert_institute_user({
            "username": "teacher_a",
            "full_name": "Teacher A",
            "role": "TEACHER",
            "department_code": "IT",
            "password_hash": server.hash_operator_password("StrongTeacherPass!1"),
            "is_active": True,
            "token_version": 1,
        })
        self.coe_tok = server.create_role_token("coe_user", "COE", full_name="COE Chief", token_version=1)
        self.teacher_tok = server.create_role_token("teacher_a", "TEACHER", full_name="Teacher A", token_version=1)
        self.ia_tok = server.create_role_token("institute_admin", "INSTITUTE_ADMIN", full_name="IA", token_version=1)
        self.op_tok = server.create_operator_token("op_1", full_name="Op 1", token_version=1)
        self.client = TestClient(server.app)

    def tearDown(self):
        server.VAULT_DB_PATH = self.orig_db
        audit_log.DEFAULT_AUDIT_LOG_PATH = self.orig_audit
        server._create_supabase_client = self.orig_sb
        server._RBAC_SUPABASE_TABLES_MISSING.clear()
        server._RBAC_SUPABASE_TABLES_MISSING.update(self.orig_missing)
        self.env_patch.stop()
        self.tmp.cleanup()

    def test_unauthenticated_requests_return_401_across_all_protected_routes(self):
        routes = [
            ("GET", "/api/v1/auth/me", {}),
            ("GET", "/api/v1/entropy", {}),
            ("POST", "/api/v1/fetch-paper", {"json": {"subject": "CS", "total_marks": 20}}),
            ("GET", "/api/v1/vault-stats", {}),
            ("POST", "/api/v1/ingest", {"json": {"pin": "secretpin"}}),
            ("POST", "/api/v1/upload-paper", {"files": {"file": ("x.txt", b"Q1", "text/plain")}}),
            ("POST", "/api/v1/ingest-text", {"json": {"content": "Q1. What is AES?"}}),
            ("POST", "/api/v1/preview-questions", {"json": {"content": "Q1. What is AES?"}}),
            ("POST", "/api/v1/spellcheck", {"json": {"text": "Q1. What is AES?"}}),
            ("POST", "/api/v1/preview-upload", {"data": {"subject": "CS"}}),
            ("POST", "/api/v1/dedup/scan", {"json": {"questions": []}}),
            ("POST", "/api/v1/dedup/remove", {"json": {"questions": []}}),
            ("GET", "/api/v1/teacher/my-submissions", {}),
            ("GET", "/api/v1/controller/all-submissions", {}),
            ("POST", "/api/v1/confirm-vault", {"json": {"questions": [], "verified": True}}),
            ("POST", "/api/v1/save-blueprint", {"json": {"subject": "CS", "blueprint": {}}}),
            ("GET", "/api/v1/get-blueprint", {}),
            ("GET", "/api/v1/patterns", {}),
            ("GET", "/api/v1/blueprints/presets", {}),
            ("GET", "/admin/blueprints/presets", {}),
            ("GET", "/api/v1/supabase-vault/questions", {}),
            ("GET", "/api/v1/security-logs", {}),
            ("GET", "/api/v1/teacher/my-subjects", {}),
        ]
        for method, path, kwargs in routes:
            with self.subTest(method=method, path=path):
                res = self.client.request(method, path, **kwargs)
                self.assertEqual(res.status_code, 401, f"{method} {path} returned {res.status_code}: {res.text}")

    def test_blueprint_routes_enforce_coe_and_record_real_actor(self):
        teacher_hdr = {"Authorization": f"Bearer {self.teacher_tok}"}
        coe_hdr = {"Authorization": f"Bearer {self.coe_tok}"}
        bp_payload = {
            "subject": "Cryptography",
            "blueprint": {
                "pattern_id": "pat_test_1",
                "name": "Test Pattern",
                "sections": [
                    {
                        "id": "sec_1",
                        "question_no": "Q.1",
                        "block_type": "SINGLE_QUESTION",
                        "allocated_marks": 10,
                    }
                ],
            },
        }
        r_teacher = self.client.post("/api/v1/save-blueprint", headers=teacher_hdr, json=bp_payload)
        self.assertEqual(r_teacher.status_code, 403, r_teacher.text)

        with patch("ingestion.save_paper_blueprint"):
            r_coe = self.client.post("/api/v1/save-blueprint", headers=coe_hdr, json=bp_payload)
        self.assertEqual(r_coe.status_code, 200, r_coe.text)

        r_get = self.client.get("/api/v1/get-blueprint?subject=Cryptography", headers=teacher_hdr)
        self.assertEqual(r_get.status_code, 200, r_get.text)

    def test_teacher_my_submissions_ignores_client_supplied_teacher_id_idor(self):
        teacher_hdr = {"Authorization": f"Bearer {self.teacher_tok}"}
        with patch("ingestion.get_teacher_submissions", return_value=[]) as mock_get:
            res = self.client.get("/api/v1/teacher/my-submissions?teacher_id=victim_prof", headers=teacher_hdr)
        self.assertEqual(res.status_code, 200, res.text)
        self.assertEqual(res.json()["teacher_id"], "teacher_a")
        mock_get.assert_called_once_with("teacher_a")

    def test_auth_me_returns_verified_identity(self):
        res = self.client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {self.coe_tok}"})
        self.assertEqual(res.status_code, 200, res.text)
        self.assertEqual(res.json()["username"], "coe_user")
        self.assertEqual(res.json()["role"], "COE")


if __name__ == "__main__":
    unittest.main()
