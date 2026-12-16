"""
Security, Red-Team & Governance Regression Tests for D6 Additions (Items 1-5):
1. POST /api/v1/auth/change-password: policy, rate limiting, CSRF, JTI/family revocation, Argon2id, generic errors, no secret in audit.
2. must_change_password: server-side 403 across ALL authenticated routes (cloud, operator, station) except /change-password, /logout, /me.
3. GET /api/v1/institute-admin/accounts-report & scripts/list_accounts_report.py: INSTITUTE_ADMIN-only, no secret/hash fields, anti-evasion pilot detection.
4. Single-shot fail-closed bootstrap: cannot create a second INSTITUTE_ADMIN or COE once one exists; defaults must_change_password=1 in production.
5. Route-auth gate verification for new routes.
"""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import jwt
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tests.offline_guard import TEST_SECRETS, enforce_offline_env  # noqa: E402

enforce_offline_env()

import audit_log  # noqa: E402
import backend.app.core.runtime as rt  # noqa: E402
from backend.app.core.auth import (  # noqa: E402
    create_operator_token,
    create_role_token,
    hash_operator_password,
    require_authenticated_actor,
)
from backend.app.core.schema import _ensure_rbac_sqlite_tables  # noqa: E402
from backend.app.main import app  # noqa: E402
from backend.app.repositories.users_db import (  # noqa: E402
    _db_create_operator,
    _db_get_institute_user,
    _db_upsert_institute_user,
)
from scripts.list_accounts_report import collect_accounts_report  # noqa: E402
from station_agent import api as station_api  # noqa: E402

FORBIDDEN_REPORT_KEYS = frozenset({
    "password_hash",
    "encrypted_sk",
    "kdf_salt",
    "kdf_nonce",
    "kdf_meta",
    "token",
    "access_token",
    "refresh_token",
})


class TestD6AuthBootstrapAndRedteam(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp.name, "vault.db")
        self.audit_path = os.path.join(self.tmp.name, "audit.jsonl")
        self.env = {
            **TEST_SECRETS,
            "SECURESTAMP_ENV": "test",
            "SECURESTAMP_DEPLOYMENT_MODE": "station",
            "REQUIRE_STATION_IDENTITY": "0",
            "INSTITUTE_ADMIN_USER": "bootstrap_ia_1",
            "INSTITUTE_ADMIN_PASSWORD": "StrongAdminInit!20269",
            "COE_BOOTSTRAP_USER": "bootstrap_coe_1",
            "COE_BOOTSTRAP_PASSWORD": "StrongCoeInit!20269",
            "VAULT_DB_PATH": self.db_path,
            "DEFAULT_AUDIT_LOG_PATH": self.audit_path,
            "SUPABASE_URL": "",
            "SUPABASE_KEY": "",
            "SUPABASE_SERVICE_KEY": "",
            "DATABASE_URL": "",
        }
        self.env_patch = patch.dict(os.environ, self.env, clear=True)
        self.env_patch.start()
        self.orig_db = rt.VAULT_DB_PATH
        self.orig_audit = audit_log.DEFAULT_AUDIT_LOG_PATH
        self.orig_sb = rt._default_create_supabase_client
        rt.VAULT_DB_PATH = self.db_path
        audit_log.DEFAULT_AUDIT_LOG_PATH = self.audit_path
        rt._default_create_supabase_client = lambda: None
        _ensure_rbac_sqlite_tables()
        self.client = TestClient(app)
        self.station_client = TestClient(station_api.station_app)

    def tearDown(self):
        rt.VAULT_DB_PATH = self.orig_db
        audit_log.DEFAULT_AUDIT_LOG_PATH = self.orig_audit
        rt._default_create_supabase_client = self.orig_sb
        self.env_patch.stop()
        self.tmp.cleanup()

    def test_change_password_policy_csrf_rate_limit_revocation_and_generic_errors(self):
        _db_upsert_institute_user({
            "username": "prof_alice",
            "full_name": "Prof Alice",
            "role": "TEACHER",
            "department_code": "IT",
            "password_hash": hash_operator_password("InitialTeacher!202699"),
            "is_active": True,
            "token_version": 1,
        })
        r_login = self.client.post(
            "/api/v1/auth/login",
            json={"username": "prof_alice", "password": "InitialTeacher!202699"},
        )
        self.assertEqual(r_login.status_code, 200)
        tok1 = r_login.json()["access_token"]
        csrf_val = r_login.cookies.get("ss_csrf_token")
        sess_ck = r_login.cookies.get("ss_session")
        self.assertTrue(csrf_val and sess_ck)

        # Mint a second session + refresh session in same family
        r_ref = self.client.post(
            "/api/v1/auth/refresh",
            headers={"Authorization": f"Bearer {tok1}"},
        )
        self.assertEqual(r_ref.status_code, 200)
        tok2_refreshed = r_ref.json()["access_token"]

        # 1. Cookie auth without X-CSRF-Token or foreign Origin rejected (403)
        c_cookie = TestClient(app)
        c_cookie.cookies.set("ss_session", tok2_refreshed)
        c_cookie.cookies.set("ss_csrf_token", csrf_val)
        r_nocsrf = c_cookie.post(
            "/api/v1/auth/change-password",
            json={"current_password": "InitialTeacher!202699", "new_password": "ValidNewStrongPass!99"},
        )
        self.assertEqual(r_nocsrf.status_code, 403)

        r_foreign = c_cookie.post(
            "/api/v1/auth/change-password",
            headers={"X-CSRF-Token": csrf_val, "Origin": "https://attacker.invalid"},
            json={"current_password": "InitialTeacher!202699", "new_password": "ValidNewStrongPass!99"},
        )
        self.assertEqual(r_foreign.status_code, 403)

        # 2. Password policy rejections: whitespace-padded, username substring, known weak, PILOT pattern, reuse
        bad_passwords = [
            "            ",
            "short12",
            "prof_alice",
            "My_prof_alice_Pass!99",
            "admin@2026",
            "PilotExamPass!20269",
            "my_PILOT_secret_99",
            "InitialTeacher!202699",
        ]
        for bad_pw in bad_passwords:
            r_bad = self.client.post(
                "/api/v1/auth/change-password",
                headers={"Authorization": f"Bearer {tok2_refreshed}"},
                json={"current_password": "InitialTeacher!202699", "new_password": bad_pw},
            )
            self.assertIn(r_bad.status_code, (400, 422), f"Expected 400/422 for weak/policy pw {bad_pw!r}, got {r_bad.status_code}")

        # 3. Wrong current password -> generic 401 + per-account/IP rate limit ignoring spoofed XFF -> 429
        wrong_codes = []
        wrong_details = set()
        for i in range(6):
            rw = self.client.post(
                "/api/v1/auth/change-password",
                headers={
                    "Authorization": f"Bearer {tok2_refreshed}",
                    "X-Forwarded-For": f"198.51.100.{50 + i}",
                },
                json={"current_password": f"WrongCurrent!{i}", "new_password": "ValidNewStrongPass!99"},
            )
            wrong_codes.append(rw.status_code)
            if rw.status_code == 401:
                wrong_details.add(rw.json().get("detail"))
        self.assertIn(429, wrong_codes, f"Expected 429 lockout on change-password brute force, got {wrong_codes}")

        # Verify unknown/deleted user returns the same generic 401 detail if invoked directly
        from fastapi import HTTPException
        with self.assertRaises(HTTPException) as ctx_unknown:
            from backend.app.api.v1.auth import change_authenticated_password
            from backend.app.schemas.requests import ChangePasswordRequest
            from starlette.requests import Request
            from starlette.responses import Response
            scope = {"type": "http", "method": "POST", "path": "/api/v1/auth/change-password", "headers": [], "client": ("127.0.0.1", 12345)}
            change_authenticated_password(
                ChangePasswordRequest(current_password="DoesNotMatter!12", new_password="ValidNewStrongPass!99"),
                Request(scope),
                Response(),
                actor={"username": "nonexistent_ghost_user"},
            )
        self.assertEqual(ctx_unknown.exception.status_code, 401)
        self.assertEqual(wrong_details, {ctx_unknown.exception.detail})

        # Fresh user not rate-locked succeeds, Argon2id stored, revokes old tokens + refresh family, clean audit log
        _db_upsert_institute_user({
            "username": "prof_bob",
            "full_name": "Prof Bob",
            "role": "TEACHER",
            "department_code": "IT",
            "password_hash": hash_operator_password("InitBobPass!202699"),
            "is_active": True,
            "token_version": 1,
        })
        rb_login = self.client.post("/api/v1/auth/login", json={"username": "prof_bob", "password": "InitBobPass!202699"})
        bob_t1 = rb_login.json()["access_token"]
        rb_ref = self.client.post("/api/v1/auth/refresh", headers={"Authorization": f"Bearer {bob_t1}"})
        self.assertEqual(rb_ref.status_code, 200)
        bob_t2 = rb_ref.json()["access_token"]

        rb_cp = self.client.post(
            "/api/v1/auth/change-password",
            headers={"Authorization": f"Bearer {bob_t2}"},
            json={"current_password": "InitBobPass!202699", "new_password": "RotatedBobSecret!2026"},
        )
        self.assertEqual(rb_cp.status_code, 200, rb_cp.text)
        self.assertEqual(rb_cp.json()["token_version"], 2)

        # Both bob_t2 and refresh fail (revoked family + bumped token_version)
        self.assertEqual(self.client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {bob_t2}"}).status_code, 401)
        self.assertEqual(self.client.post("/api/v1/auth/refresh", headers={"Authorization": f"Bearer {bob_t2}"}).status_code, 401)

        bob_row = _db_get_institute_user("prof_bob")
        self.assertTrue(
            str(bob_row["password_hash"]).startswith("argon2id$"),
            f"Unexpected password hash scheme: {str(bob_row['password_hash'])[:20]}",
        )

        audit_txt = Path(self.audit_path).read_text(encoding="utf-8")
        self.assertIn("USER_PASSWORD_CHANGED", audit_txt)
        self.assertNotIn("InitBobPass!202699", audit_txt)
        self.assertNotIn("RotatedBobSecret!2026", audit_txt)

        # Pure per-IP lockout across distinct usernames from the same IP
        ip_codes = []
        for idx in range(6):
            u_ip = f"ip_spray_{idx}"
            _db_upsert_institute_user({
                "username": u_ip,
                "full_name": f"Spray {idx}",
                "role": "TEACHER",
                "department_code": "IT",
                "password_hash": hash_operator_password("InitSprayPass!2026"),
                "is_active": True,
                "token_version": 1,
            })
            rl = self.client.post("/api/v1/auth/login", json={"username": u_ip, "password": "InitSprayPass!2026"})
            tok_u = rl.json()["access_token"]
            rcp = self.client.post(
                "/api/v1/auth/change-password",
                headers={"Authorization": f"Bearer {tok_u}"},
                json={"current_password": "WrongSprayPassword!9", "new_password": "ValidNewStrongPass!99"},
            )
            ip_codes.append(rcp.status_code)
        self.assertIn(429, ip_codes, f"Expected per-IP 429 lockout across distinct accounts, got {ip_codes}")

    def test_must_change_password_enforced_on_all_routes_except_exempt(self):
        # Flagged COE, Teacher, Institute Admin, and legacy Print Operator
        _db_upsert_institute_user({
            "username": "forced_coe",
            "full_name": "Forced COE",
            "role": "COE",
            "department_code": "EXAM_CELL",
            "password_hash": hash_operator_password("ForcedCoe!202699"),
            "is_active": True,
            "token_version": 1,
            "must_change_password": 1,
        })
        _db_upsert_institute_user({
            "username": "forced_teacher",
            "full_name": "Forced Teacher",
            "role": "TEACHER",
            "department_code": "IT",
            "password_hash": hash_operator_password("ForcedTeach!202699"),
            "is_active": True,
            "token_version": 1,
            "must_change_password": 1,
        })
        _db_create_operator("forced_op", "Forced Operator", hash_operator_password("ForcedOp!202699"))
        # Flag legacy print_operators row directly (even with no institute_users row)
        from backend.app.core.database import connect_sqlite
        conn = connect_sqlite(self.db_path)
        try:
            conn.execute("UPDATE print_operators SET must_change_password = 1 WHERE username = 'forced_op'")
            conn.commit()
        finally:
            conn.close()

        coe_tok = self.client.post("/api/v1/auth/login", json={"username": "forced_coe", "password": "ForcedCoe!202699"}).json()["access_token"]
        teach_tok = self.client.post("/api/v1/auth/login", json={"username": "forced_teacher", "password": "ForcedTeach!202699"}).json()["access_token"]
        op_tok = self.client.post("/api/v1/operator/login", json={"username": "forced_op", "password": "ForcedOp!202699"}).json()["access_token"]

        # Exempt routes MUST succeed (/me, /logout; and /change-password tested below)
        self.assertEqual(self.client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {coe_tok}"}).status_code, 200)
        self.assertTrue(self.client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {coe_tok}"}).json()["must_change_password"])
        self.assertEqual(self.client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {op_tok}"}).status_code, 200)

        # All other routes MUST return 403 (cloud, operator, station, refresh)
        blocked_calls = [
            (self.client, "GET", "/api/v1/vault-stats", coe_tok),
            (self.client, "GET", "/api/v1/teacher/my-submissions", teach_tok),
            (self.client, "GET", "/api/v1/auth/refresh", coe_tok),
            (self.client, "POST", "/api/v1/auth/refresh", coe_tok),
            (self.client, "GET", "/api/v1/operator/jobs", op_tok),
            (self.station_client, "GET", "/api/v1/operator/printers", op_tok),
            (self.station_client, "GET", "/api/v1/operator/readiness", op_tok),
        ]
        for cl, method, path, tok in blocked_calls:
            if path == "/api/v1/auth/refresh" and method == "GET":
                continue
            r = cl.request(method, path, headers={"Authorization": f"Bearer {tok}"})
            self.assertEqual(r.status_code, 403, f"Expected 403 for must_change_password on {method} {path}, got {r.status_code}: {r.text}")

        # Rotating operator password unlocks station & operator routes; old op_tok stays dead (401)
        r_op_cp = self.client.post(
            "/api/v1/auth/change-password",
            headers={"Authorization": f"Bearer {op_tok}"},
            json={"current_password": "ForcedOp!202699", "new_password": "NewOperatorStrong!2026"},
        )
        self.assertEqual(r_op_cp.status_code, 200, r_op_cp.text)
        self.assertEqual(self.station_client.get("/api/v1/operator/printers", headers={"Authorization": f"Bearer {op_tok}"}).status_code, 401)
        op_tok2 = self.client.post("/api/v1/operator/login", json={"username": "forced_op", "password": "NewOperatorStrong!2026"}).json()["access_token"]
        self.assertNotEqual(self.station_client.get("/api/v1/operator/printers", headers={"Authorization": f"Bearer {op_tok2}"}).status_code, 403)

    def test_accounts_report_security_and_pilot_evasion_resistance(self):
        # Create accounts attempting pilot-flag evasion
        _db_upsert_institute_user({
            "username": "pilot1",
            "full_name": "Normal Name",
            "role": "TEACHER",
            "department_code": "IT",
            "password_hash": hash_operator_password("StrongEvasionTest!1"),
            "is_active": True,
        })
        _db_upsert_institute_user({
            "username": "test_pilot_acc",
            "full_name": "Normal Name Two",
            "role": "COE",
            "department_code": "EXAM_CELL",
            "password_hash": hash_operator_password("StrongEvasionTest!2"),
            "is_active": True,
        })
        _db_upsert_institute_user({
            "username": "innocent_looking_name",
            "full_name": "Pilot Reviewer Account",
            "role": "TEACHER",
            "department_code": "IT",
            "password_hash": hash_operator_password("StrongEvasionTest!3"),
            "is_active": True,
        })
        _db_upsert_institute_user({
            "username": "renamed_db_pilot",
            "full_name": "Renamed Account",
            "role": "TEACHER",
            "department_code": "PILOT",
            "password_hash": hash_operator_password("StrongEvasionTest!4"),
            "is_active": True,
            "is_pilot": 1,
        })
        _db_upsert_institute_user({
            "username": "prof_narayanan",
            "full_name": "Dr. Narayanan",
            "role": "TEACHER",
            "department_code": "COMPS",
            "password_hash": hash_operator_password("StrongRealFaculty!1"),
            "is_active": True,
        })

        # Unauthenticated, forged alg=none, COE, Teacher -> denied
        self.assertEqual(self.client.get("/api/v1/institute-admin/accounts-report").status_code, 401)
        alg_none = jwt.encode({"username": "bootstrap_ia_1", "role": "INSTITUTE_ADMIN"}, "", algorithm="none")
        self.assertEqual(self.client.get("/api/v1/institute-admin/accounts-report", headers={"Authorization": f"Bearer {alg_none}"}).status_code, 401)

        coe_tok = self.client.post("/api/v1/auth/login", json={"username": "bootstrap_coe_1", "password": "StrongCoeInit!20269"}).json()["access_token"]
        self.assertEqual(self.client.get("/api/v1/institute-admin/accounts-report", headers={"Authorization": f"Bearer {coe_tok}"}).status_code, 403)

        ia_tok = self.client.post("/api/v1/auth/institute-admin/login", json={"username": "bootstrap_ia_1", "password": "StrongAdminInit!20269"}).json()["access_token"]
        r = self.client.get("/api/v1/institute-admin/accounts-report", headers={"Authorization": f"Bearer {ia_tok}"})
        self.assertEqual(r.status_code, 200, r.text)
        data = r.json()
        by_u = {row["username"]: row for row in data["accounts"]}
        self.assertTrue(by_u["pilot1"]["is_pilot"])
        self.assertTrue(by_u["test_pilot_acc"]["is_pilot"])
        self.assertTrue(by_u["innocent_looking_name"]["is_pilot"])
        self.assertTrue(by_u["renamed_db_pilot"]["is_pilot"])
        self.assertFalse(by_u["prof_narayanan"]["is_pilot"])

        serialized = json.dumps(data).lower()
        for fk in FORBIDDEN_REPORT_KEYS:
            self.assertNotIn(fk, serialized)
        self.assertNotIn("$argon2", serialized)

        cli_rep = collect_accounts_report(db_path=self.db_path)
        self.assertGreaterEqual(cli_rep["pilot_count"], 4)

    def test_bootstrap_fails_closed_and_cannot_create_second_admin_or_coe(self):
        # 1. Attempting to re-run bootstrap with a DIFFERENT admin/COE username MUST NOT create a second admin/COE
        with patch.dict(
            os.environ,
            {
                "INSTITUTE_ADMIN_USER": "rogue_second_admin",
                "INSTITUTE_ADMIN_PASSWORD": "RogueSecondAdmin!2026",
                "COE_BOOTSTRAP_USER": "rogue_second_coe",
                "COE_BOOTSTRAP_PASSWORD": "RogueSecondCoe!2026",
            },
            clear=False,
        ):
            _ensure_rbac_sqlite_tables()
            self.assertIsNone(_db_get_institute_user("rogue_second_admin"))
            self.assertIsNone(_db_get_institute_user("rogue_second_coe"))

        # 2. Fresh DB without passwords fails closed cleanly (0 admin / 0 COE)
        db2 = os.path.join(self.tmp.name, "empty_vault.db")
        with patch.dict(
            os.environ,
            {
                **TEST_SECRETS,
                "SECURESTAMP_ENV": "production",
                "INSTITUTE_ADMIN_USER": "institute_admin",
                "INSTITUTE_ADMIN_PASSWORD": "",
                "COE_BOOTSTRAP_USER": "coe_chief",
                "COE_BOOTSTRAP_PASSWORD": "changeme",
                "VAULT_DB_PATH": db2,
            },
            clear=True,
        ):
            orig = rt.VAULT_DB_PATH
            rt.VAULT_DB_PATH = db2
            try:
                _ensure_rbac_sqlite_tables()
                self.assertIsNone(_db_get_institute_user("institute_admin"))
                self.assertIsNone(_db_get_institute_user("coe_chief"))
            finally:
                rt.VAULT_DB_PATH = orig

        # 3. Fresh DB in production mode sets must_change_password=1 automatically on initial bootstrap
        db3 = os.path.join(self.tmp.name, "prod_vault.db")
        with patch.dict(
            os.environ,
            {
                **TEST_SECRETS,
                "SECURESTAMP_ENV": "production",
                "INSTITUTE_ADMIN_USER": "prod_ia_first",
                "INSTITUTE_ADMIN_PASSWORD": "StrongProdInitAdmin!2026",
                "COE_BOOTSTRAP_USER": "prod_coe_first",
                "COE_BOOTSTRAP_PASSWORD": "StrongProdInitCoe!2026",
                "VAULT_DB_PATH": db3,
            },
            clear=True,
        ):
            orig = rt.VAULT_DB_PATH
            rt.VAULT_DB_PATH = db3
            try:
                _ensure_rbac_sqlite_tables()
                ia_row = _db_get_institute_user("prod_ia_first")
                coe_row = _db_get_institute_user("prod_coe_first")
                self.assertTrue(bool(ia_row["must_change_password"]))
                self.assertTrue(bool(coe_row["must_change_password"]))
            finally:
                rt.VAULT_DB_PATH = orig

    def test_route_auth_gate_includes_new_routes(self):
        import scripts.verify_route_auth as vra

        self.assertNotIn(("POST", "/api/v1/auth/change-password"), vra.PUBLIC_ROUTE_ALLOWLIST)
        self.assertNotIn(("GET", "/api/v1/institute-admin/accounts-report"), vra.PUBLIC_ROUTE_ALLOWLIST)
        self.assertEqual(vra.check_all_routes(), 0)


if __name__ == "__main__":
    unittest.main()
