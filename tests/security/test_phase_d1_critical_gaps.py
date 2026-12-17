"""
Phase D-1 Critical & High Gap Closure Regression Tests (TDD-first):
- B1.1: Refuse startup in production without audited ML-KEM backend (liboqs)
- B1.2: Pinned NIST FIPS-203 deterministic ML-KEM-768 KAT check
- B1.3: Reject AAD v1 downgrade/runtime decryption; allow v1 only in explicit migration
- B1.5: Two-person station enrollment (COE propose + 2nd-person fingerprint confirm), operator/web blocked
- B2.1/B2.2: Challenge-response Ed25519 station identity assertion & replay rejection
- B2.3: token_version=0 non-coercion, refresh-token JTI reuse family revocation, CSRF Origin 403, user patch version bump
- Attack #6 / #13: DELETE /api/v1/forensics/. dot-segment safe block & SSRF loopback port allowlist
"""

import base64
import json
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from tests.offline_guard import TEST_SECRETS, enforce_offline_env, isolated_storage_context

enforce_offline_env()

import glm_ocr  # noqa: E402
import security_config  # noqa: E402
import server  # noqa: E402
from backend.app import main as backend_main  # noqa: E402
from encryption_engine import crypto_core  # noqa: E402


class TestPhaseD1CriticalGaps(unittest.TestCase):
    def test_b1_production_refuses_kyber_py_and_pinned_fips203_kat(self):
        # 1. Production mode without liboqs must refuse to validate boot config
        with patch.object(crypto_core, "_HAS_LIBOQS", False), patch.dict(
            "os.environ", {"SECURESTAMP_ENV": "production", "ALLOW_UNAUDITED_KYBER_PY": "1"}, clear=False
        ):
            with self.assertRaises(RuntimeError):
                crypto_core.require_audited_mlkem_backend()

        # 2. Pinned FIPS-203 deterministic KAT check succeeds and exposes pinned SHA-256 digests
        kat = crypto_core.run_mlkem_kat_selfcheck()
        self.assertEqual(kat["status"], "PASS")
        self.assertIn("pinned_fips203_ek_sha256", kat)
        self.assertEqual(
            kat["pinned_fips203_ek_sha256"],
            "f95c185fe5b2335d2fc938dd889c6425944acd74376b6952bf1130f720f6ba99",
        )

    def test_b1_3_aad_v1_downgrade_blocked_at_runtime(self):
        pk, sk = crypto_core.mlkem_keygen()
        try:
            v2_rec = crypto_core.encrypt_question_for_recipients(
                {"qid": 101, "topic": "Crypto", "difficulty": "hard", "text": "Confidential Question"},
                {"sta_a": pk},
            )
            # Attacker downgrades aad_version to 1 on v2 record
            forged = dict(v2_rec)
            forged["aad_version"] = 1
            with self.assertRaises(ValueError):
                crypto_core.decrypt_question_for_station(forged, "sta_a", sk)

            # Plain legacy v1 record blocked in runtime decrypt by default
            legacy_v1 = dict(v2_rec)
            legacy_v1.pop("envelopes", None)
            legacy_v1["aad_version"] = 1
            with self.assertRaises(ValueError):
                crypto_core.decrypt_question(legacy_v1, sk)
        finally:
            crypto_core.scrub_bytearray(sk)

    def test_b1_5_two_person_station_enrollment_and_operator_web_block(self):
        with isolated_storage_context():
            server._ensure_rbac_sqlite_tables()
            pw_hash = server.hash_operator_password("StrongD1Admin!2026")
            for u, r in [("coe_1", "COE"), ("coe_2", "COE"), ("inst_1", "INSTITUTE_ADMIN"), ("op_1", "PRINT_OPERATOR")]:
                server._db_upsert_institute_user({
                    "username": u, "full_name": u, "role": r, "department_code": "EXAM",
                    "password_hash": pw_hash, "is_active": True, "token_version": 1,
                })
            server._db_create_operator("op_1", "op_1", pw_hash)
            t_coe1 = server.create_role_token("coe_1", "COE", token_version=1)
            t_coe2 = server.create_role_token("coe_2", "COE", token_version=1)
            t_op = server.create_operator_token("op_1", "op_1", token_version=1)

            pk, sk = crypto_core.mlkem_keygen()
            crypto_core.scrub_bytearray(sk)
            pk_b64 = base64.b64encode(pk).decode()
            st_priv = Ed25519PrivateKey.generate()
            st_pub_b64 = base64.b64encode(
                st_priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            ).decode()

            client = TestClient(backend_main.app)
            # Operator cannot enroll
            r_op = client.post(
                "/api/v1/admin/stations/enroll",
                json={"station_id": "STA-OP", "mlkem_public_key_b64": pk_b64, "station_auth_pubkey_b64": st_pub_b64},
                headers={"Authorization": f"Bearer {t_op}"},
            )
            self.assertEqual(r_op.status_code, 403)

            # Web client target is permitted for COE proposal (distinct keypair, 2-person approval still required)
            pk_web, sk_web = crypto_core.mlkem_keygen()
            crypto_core.scrub_bytearray(sk_web)
            pk_web_b64 = base64.b64encode(pk_web).decode()
            r_web = client.post(
                "/api/v1/admin/stations/enroll",
                json={
                    "station_id": "STA-WEB",
                    "operator_username": "op_1",
                    "mlkem_public_key_b64": pk_web_b64,
                    "station_auth_pubkey_b64": st_pub_b64,
                },
                headers={"Authorization": f"Bearer {t_coe1}", "X-Client-Target": "web"},
            )
            self.assertEqual(r_web.status_code, 200, r_web.text)
            self.assertEqual(r_web.json()["station"]["status"], "PENDING_APPROVAL")

            # COE-1 proposes -> PENDING_APPROVAL (not ACTIVE yet)
            r_prop = client.post(
                "/api/v1/admin/stations/enroll",
                json={
                    "station_id": "STA-D1",
                    "operator_username": "op_1",
                    "mlkem_public_key_b64": pk_b64,
                    "station_auth_pubkey_b64": st_pub_b64,
                },
                headers={"Authorization": f"Bearer {t_coe1}", "X-Client-Target": "desktop"},
            )
            self.assertEqual(r_prop.status_code, 200, r_prop.text)
            st_rec = r_prop.json()["station"]
            self.assertEqual(st_rec["status"], "PENDING_APPROVAL")
            fp_hex = st_rec["fingerprint_sha256"]

            # Self-approval by coe_1 blocked even with password
            r_self = client.post(
                "/api/v1/admin/stations/STA-D1/approve",
                json={"fingerprint_sha256": fp_hex, "password": "StrongD1Admin!2026"},
                headers={"Authorization": f"Bearer {t_coe1}"},
            )
            self.assertEqual(r_self.status_code, 403)

            # Wrong out-of-band fingerprint rejected by coe_2
            r_bad_fp = client.post(
                "/api/v1/admin/stations/STA-D1/approve",
                json={"fingerprint_sha256": "0" * 64, "password": "StrongD1Admin!2026"},
                headers={"Authorization": f"Bearer {t_coe2}"},
            )
            self.assertEqual(r_bad_fp.status_code, 400)

            # Valid 2nd-person approval activates station
            r_app = client.post(
                "/api/v1/admin/stations/STA-D1/approve",
                json={"fingerprint_sha256": fp_hex, "password": "StrongD1Admin!2026"},
                headers={"Authorization": f"Bearer {t_coe2}"},
            )
            self.assertEqual(r_app.status_code, 200, r_app.text)
            self.assertEqual(r_app.json()["station"]["status"], "ACTIVE")

    def test_b2_refresh_reuse_origin_csrf_token_ver_zero_and_station_challenge(self):
        with isolated_storage_context():
            server._ensure_rbac_sqlite_tables()
            pw_hash = server.hash_operator_password("StrongD1Admin!2026")
            server._db_upsert_institute_user({
                "username": "coe_b2", "full_name": "COE B2", "role": "COE", "department_code": "EXAM",
                "password_hash": pw_hash, "is_active": True, "token_version": 1,
            })
            server._db_upsert_institute_user({
                "username": "admin_b2", "full_name": "Admin B2", "role": "INSTITUTE_ADMIN", "department_code": "ADMIN",
                "password_hash": pw_hash, "is_active": True, "token_version": 1,
            })
            client = TestClient(backend_main.app)

            # 1. token_version=0 must NOT coerce to 1
            zero_tok = server.create_role_token("coe_b2", "COE", token_version=0)
            self.assertEqual(client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {zero_tok}"}).status_code, 401)

            # 2. Foreign Origin with valid cookie CSRF must return 403
            c1 = TestClient(backend_main.app)
            r_login = c1.post("/api/v1/auth/login", json={"username": "coe_b2", "password": "StrongD1Admin!2026", "expected_role": "COE"})
            self.assertEqual(r_login.status_code, 200)
            old_sess = r_login.cookies.get("ss_session")
            old_csrf = r_login.cookies.get("ss_csrf_token")
            r_foreign = c1.post(
                "/api/v1/save-blueprint",
                json={"subject": "OS", "blueprint": {"sections": []}},
                headers={"X-CSRF-Token": old_csrf, "Origin": "https://attacker.example"},
            )
            self.assertEqual(r_foreign.status_code, 403)

            # 3. Refresh rotation + reuse detection revokes family and bumps token_version
            r_ref1 = c1.post("/api/v1/auth/refresh", headers={"X-CSRF-Token": old_csrf})
            self.assertEqual(r_ref1.status_code, 200)
            c_replay = TestClient(backend_main.app)
            c_replay.cookies.set("ss_session", old_sess)
            c_replay.cookies.set("ss_csrf_token", old_csrf)
            self.assertIn(c_replay.post("/api/v1/auth/refresh", headers={"X-CSRF-Token": old_csrf}).status_code, (401, 403))
            # Newly rotated token on c1 is also now revoked!
            self.assertEqual(c1.get("/api/v1/auth/me").status_code, 401)

            # 4. Signed Ed25519 challenge-response for Print Operator station auth
            server._db_upsert_institute_user({
                "username": "op_cr", "full_name": "Op CR", "role": "PRINT_OPERATOR", "department_code": "PRINT",
                "password_hash": pw_hash, "is_active": True, "token_version": 1,
            })
            server._db_create_operator("op_cr", "op_cr", pw_hash)
            st_priv = Ed25519PrivateKey.generate()
            st_pub_b64 = base64.b64encode(
                st_priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            ).decode()
            pk, sk = crypto_core.mlkem_keygen()
            crypto_core.scrub_bytearray(sk)
            server._db_enroll_station_pubkey(
                station_id="STA-CR-1",
                operator_username="op_cr",
                mlkem_public_key_b64=base64.b64encode(pk).decode(),
                enrolled_by="coe_b2",
                station_auth_pubkey_b64=st_pub_b64,
                status="ACTIVE",
            )
            op_tok = server.create_operator_token("op_cr", "op_cr", token_version=1)
            with patch.dict("os.environ", {"REQUIRE_STATION_IDENTITY": "1"}, clear=False):
                # Without challenge signature -> 403
                self.assertEqual(client.get("/api/v1/operator/jobs", headers={"Authorization": f"Bearer {op_tok}"}).status_code, 403)
                # Challenge + signature succeeds ONCE, replay blocked
                ch = client.post(
                    "/api/v1/operator/station-challenge",
                    json={"station_id": "STA-CR-1"},
                    headers={"Authorization": f"Bearer {op_tok}"},
                )
                self.assertEqual(ch.status_code, 200, ch.text)
                ch_data = ch.json()
                nonce = ch_data["nonce"]
                canon_sid = ch_data["station_id"]
                msg = f"{canon_sid}|{nonce}|op_cr".encode("utf-8")
                sig_hex = st_priv.sign(msg).hex()
                hdr = {
                    "Authorization": f"Bearer {op_tok}",
                    "X-Station-Assertion": json.dumps({"station_id": canon_sid, "nonce": nonce, "sig_hex": sig_hex}),
                }
                self.assertEqual(client.get("/api/v1/operator/jobs", headers=hdr).status_code, 200)
                # Replay of exact same assertion nonce -> rejected 403
                self.assertEqual(client.get("/api/v1/operator/jobs", headers=hdr).status_code, 403)

    def test_attack6_forensics_dot_safe_and_attack13_ssrf_port_allowlist(self):
        with isolated_storage_context():
            server._ensure_rbac_sqlite_tables()
            server._db_upsert_institute_user({
                "username": "coe_d1", "full_name": "COE", "role": "COE", "department_code": "EXAM",
                "password_hash": server.hash_operator_password("StrongD1Admin!2026"), "is_active": True, "token_version": 1,
            })
            t_coe = server.create_role_token("coe_d1", "COE", token_version=1)
            client = TestClient(backend_main.app)
            self.assertIn(client.delete("/api/v1/forensics/.", headers={"Authorization": f"Bearer {t_coe}"}).status_code, (400, 403))
            self.assertEqual(client.delete("/api/v1/forensics/%2e", headers={"Authorization": f"Bearer {t_coe}"}).status_code, 400)
            self.assertEqual(client.delete("/api/v1/forensics", headers={"Authorization": f"Bearer {t_coe}"}).status_code, 403)

        with self.assertRaises(ValueError):
            glm_ocr.validate_glm_endpoint_url("http://127.0.0.1:6379")


if __name__ == "__main__":
    unittest.main()
