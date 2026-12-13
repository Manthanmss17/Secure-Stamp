"""Security tests for Wave 1c (S7 localhost/proxy, S8 X-Admin-Password removal, S9 Argon2id + backoff, S11 role guard)."""

import hashlib
import os
import secrets
import sqlite3
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from fastapi import HTTPException
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tests.offline_guard import TEST_SECRETS, isolated_storage_context, make_coe_headers  # noqa: E402
import server  # noqa: E402


class TestWave1cAuthHardening(unittest.TestCase):
    def setUp(self):
        self.env_patch = patch.dict(os.environ, TEST_SECRETS, clear=False)
        self.env_patch.start()

    def tearDown(self):
        self.env_patch.stop()

    def test_s9_argon2id_hashing_and_transparent_rehash(self):
        pwd = "StrongArgon2TestPassword!99"
        h = server.hash_operator_password(pwd)
        self.assertTrue(h.startswith("argon2id$m=65536,t=3,p=1$"))
        self.assertFalse(server.needs_password_rehash(h))
        self.assertTrue(server.verify_operator_password(pwd, h))
        self.assertFalse(server.verify_operator_password("wrong", h))

        # Legacy PBKDF2 hash still verifies once and upgrades to Argon2id on login
        salt = secrets.token_bytes(16)
        dk_hex = hashlib.pbkdf2_hmac("sha256", pwd.encode("utf-8"), salt, 120000).hex()
        legacy_hash = f"pbkdf2_sha256${salt.hex()}${dk_hex}"
        self.assertTrue(server.needs_password_rehash(legacy_hash))
        self.assertTrue(server.verify_operator_password(pwd, legacy_hash))

        with isolated_storage_context():
            server._ensure_rbac_sqlite_tables()
            server._db_upsert_institute_user({
                "username": "coe_rehash",
                "full_name": "COE Rehash",
                "role": "COE",
                "department_code": "EXAM_CELL",
                "password_hash": legacy_hash,
                "is_active": True,
                "token_version": 1,
            })
            client = TestClient(server.app)
            r = client.post("/api/v1/auth/login", json={"username": "coe_rehash", "password": pwd})
            self.assertEqual(r.status_code, 200, r.text)
            updated = server._db_get_institute_user("coe_rehash")
            self.assertTrue(updated["password_hash"].startswith("argon2id$m=65536,t=3,p=1$"))

            # Operator transparent rehash on /api/v1/operator/login
            server._db_create_operator("op_rehash", "Op Rehash", legacy_hash)
            r_op = client.post("/api/v1/operator/login", json={"username": "op_rehash", "password": pwd})
            self.assertEqual(r_op.status_code, 200, r_op.text)
            updated_op = server._db_get_operator("op_rehash")
            self.assertTrue(updated_op["password_hash"].startswith("argon2id$m=65536,t=3,p=1$"))

    def test_s9_login_rate_limit_and_backoff(self):
        with isolated_storage_context():
            server._ensure_rbac_sqlite_tables()
            server._db_upsert_institute_user({
                "username": "coe_ratelim",
                "full_name": "COE RL",
                "role": "COE",
                "department_code": "EXAM_CELL",
                "password_hash": server.hash_operator_password("CorrectHorseBattery!1"),
                "is_active": True,
                "token_version": 1,
            })
            client = TestClient(server.app)
            for _ in range(5):
                res = client.post("/api/v1/auth/login", json={"username": "coe_ratelim", "password": "wrong"})
                self.assertEqual(res.status_code, 401)
            locked = client.post("/api/v1/auth/login", json={"username": "coe_ratelim", "password": "CorrectHorseBattery!1"})
            self.assertEqual(locked.status_code, 429)
            self.assertIn("Retry-After", locked.headers)

            # Same limit enforced on operator login
            server._db_create_operator("op_ratelim", "Op RL", server.hash_operator_password("OpCorrect!2026"))
            for _ in range(5):
                r2 = client.post("/api/v1/operator/login", json={"username": "op_ratelim", "password": "wrong"})
                self.assertEqual(r2.status_code, 401)
            r2_lock = client.post("/api/v1/operator/login", json={"username": "op_ratelim", "password": "OpCorrect!2026"})
            self.assertEqual(r2_lock.status_code, 429)

    def test_s7_localhost_gate_rejects_testclient_and_spoofed_xff(self):
        with isolated_storage_context():
            hdrs = make_coe_headers(server, "coe_local")
            auth_val = hdrs["Authorization"]

            # "testclient" must be rejected by verify_admin_localhost
            req_testclient = SimpleNamespace(client=SimpleNamespace(host="testclient"), headers={})
            with self.assertRaises(HTTPException) as ctx:
                server.verify_admin_localhost(req_testclient, authorization=auth_val)
            self.assertEqual(ctx.exception.status_code, 403)

            # Untrusted X-Forwarded-For spoofing 127.0.0.1 must be rejected
            req_spoof = SimpleNamespace(
                client=SimpleNamespace(host="198.51.100.10"),
                headers={"X-Forwarded-For": "127.0.0.1"},
            )
            with self.assertRaises(HTTPException) as ctx_spoof:
                server.verify_admin_localhost(req_spoof, authorization=auth_val)
            self.assertEqual(ctx_spoof.exception.status_code, 403)

            # Real 127.0.0.1 + valid COE JWT passes
            req_local = SimpleNamespace(client=SimpleNamespace(host="127.0.0.1"), headers={})
            actor = server.verify_admin_localhost(req_local, authorization=auth_val)
            self.assertEqual(actor["role"], "COE")

            # Configured TRUSTED_PROXY_IPS allows forwarded 127.0.0.1 from that proxy only
            with patch.dict(os.environ, {"TRUSTED_PROXY_IPS": "10.0.0.5"}, clear=False):
                req_proxied = SimpleNamespace(
                    client=SimpleNamespace(host="10.0.0.5"),
                    headers={"X-Forwarded-For": "127.0.0.1"},
                )
                self.assertEqual(server.verify_admin_localhost(req_proxied, authorization=auth_val)["role"], "COE")

    def test_s8_x_admin_password_removed_and_s11_no_silent_invalid_token(self):
        with isolated_storage_context():
            client = TestClient(server.app)
            coe_hdr = make_coe_headers(server, "coe_main")
            ia_tok = server.create_role_token("ia_user", "INSTITUTE_ADMIN", token_version=1)
            server._db_upsert_institute_user({
                "username": "ia_user",
                "full_name": "IA",
                "role": "INSTITUTE_ADMIN",
                "department_code": "INSTITUTE",
                "password_hash": server.hash_operator_password("StrongIaPass!123"),
                "is_active": True,
                "token_version": 1,
            })

            # Legacy static X-Admin-Password header fails with 401 across endpoints
            legacy_hdr = {"X-Admin-Password": TEST_SECRETS["ADMIN_PASSWORD"]}
            for method, path in (
                ("GET", "/admin/operators"),
                ("GET", "/admin/print-jobs"),
                ("GET", "/api/v1/vault-stats"),
                ("GET", "/api/v1/teacher/my-subjects"),
                ("GET", "/api/v1/get-blueprint?subject=General"),
            ):
                r = client.request(method, path, headers=legacy_hdr)
                self.assertEqual(r.status_code, 401, f"Expected 401 for legacy X-Admin-Password on {path}, got {r.status_code}")

            # Valid per-user COE JWT succeeds
            self.assertEqual(client.get("/admin/operators", headers=coe_hdr).status_code, 200)

            # S11: invalid/forged token on guarded preview/vault route raises 401 (never silent pass)
            with patch.dict(os.environ, {"ALLOW_TEST_PAPER_PREVIEW": "1"}, clear=False):
                r_bad = client.get("/api/v1/papers/JOB-1/pdf", headers={"Authorization": "Bearer forged.jwt.token"})
                self.assertEqual(r_bad.status_code, 401)
                r_ia = client.get("/api/v1/papers/JOB-1/pdf", headers={"Authorization": f"Bearer {ia_tok}"})
                self.assertEqual(r_ia.status_code, 403)


if __name__ == "__main__":
    unittest.main()
