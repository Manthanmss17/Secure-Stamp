"""
P2.6 Regression Tests (TDD-first):
- Station setup / local-info / unlock / lock / sign-assertion are loopback-only + require_operator_auth_only + non-web.
- Private keys are stored ONLY outside the repo, never returned in any response, and never hold passphrase in responses.
- Unlocked keys stay in RAM only, scrub to 0x00 on /lock and on idle timeout (STATION_UNLOCK_IDLE_SECONDS), and refuse cross-operator use.
"""

import base64
import hashlib
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi.testclient import TestClient

from tests.offline_guard import enforce_offline_env, isolated_storage_context

enforce_offline_env()

import server  # noqa: E402
from station_agent import api as station_api  # noqa: E402


class TestP26StationSetupAndSession(unittest.TestCase):
    def _seed_users(self):
        server._ensure_rbac_sqlite_tables()
        pw = "StrongOpP26!2026#9"
        for uname, role in [("op_p26", "PRINT_OPERATOR"), ("op_other", "PRINT_OPERATOR"), ("coe_p26", "COE")]:
            server._db_upsert_institute_user({
                "username": uname,
                "full_name": uname,
                "role": role,
                "department_code": "PRINT_ROOM" if role == "PRINT_OPERATOR" else "EXAM",
                "password_hash": server.hash_operator_password(pw),
                "is_active": True,
                "token_version": 1,
                "must_change_password": False,
            })
            if role == "PRINT_OPERATOR":
                server._db_create_operator(uname, uname, server.hash_operator_password(pw))
        return {
            "op": server.create_operator_token("op_p26", "op_p26", token_version=1),
            "op_other": server.create_operator_token("op_other", "op_other", token_version=1),
            "coe": server.create_role_token("coe_p26", "COE", token_version=1),
        }

    def test_loopback_and_role_guards_enforced_across_all_station_setup_routes(self):
        with isolated_storage_context(), tempfile.TemporaryDirectory() as key_dir:
            toks = self._seed_users()
            with patch.dict(os.environ, {"SECURESTAMP_STATION_KEY_DIR": key_dir}):
                remote_client = TestClient(station_api.station_app, client=("10.20.30.40", 50000))
                local_client = TestClient(station_api.station_app, client=("127.0.0.1", 50000))

                endpoints = [
                    ("GET", "/api/v1/operator/station/local-info", None),
                    ("POST", "/api/v1/operator/station/setup", {"station_id": "sta-p26-1", "passphrase": "StationPass!2026"}),
                    ("POST", "/api/v1/operator/station/unlock", {"passphrase": "StationPass!2026"}),
                    ("POST", "/api/v1/operator/station/lock", {}),
                    ("POST", "/api/v1/operator/station/sign-assertion", {"station_id": "sta-p26-1", "nonce": "abc123"}),
                ]
                op_hdr = {"Authorization": f"Bearer {toks['op']}"}
                coe_hdr = {"Authorization": f"Bearer {toks['coe']}"}
                web_hdr = {"Authorization": f"Bearer {toks['op']}", "X-Client-Target": "web"}

                for method, path, body in endpoints:
                    # Non-loopback IP rejected 403
                    r_rem = remote_client.request(method, path, headers=op_hdr, json=body)
                    self.assertEqual(r_rem.status_code, 403, f"Expected 403 remote on {path}, got {r_rem.status_code}: {r_rem.text}")

                    # Unauthenticated rejected 401/403
                    r_anon = local_client.request(method, path, json=body)
                    self.assertIn(r_anon.status_code, (401, 403), f"Expected 401/403 anon on {path}, got {r_anon.status_code}")

                    # Non-operator (COE) rejected 403
                    r_coe = local_client.request(method, path, headers=coe_hdr, json=body)
                    self.assertEqual(r_coe.status_code, 403, f"Expected 403 COE on {path}, got {r_coe.status_code}")

                    # Web client target rejected 403
                    r_web = local_client.request(method, path, headers=web_hdr, json=body)
                    self.assertEqual(r_web.status_code, 403, f"Expected 403 web on {path}, got {r_web.status_code}")

                    # Forwarded/proxied local request rejected 403
                    r_xff = local_client.request(
                        method,
                        path,
                        headers={**op_hdr, "X-Forwarded-For": "203.0.113.5"},
                        json=body,
                    )
                    self.assertEqual(r_xff.status_code, 403, f"Expected 403 XFF on {path}, got {r_xff.status_code}")

    def test_station_setup_unlock_sign_lock_and_idle_timeout_scrubs_ram(self):
        with isolated_storage_context(), tempfile.TemporaryDirectory() as key_dir:
            toks = self._seed_users()
            local_client = TestClient(station_api.station_app, client=("127.0.0.1", 50000))
            op_hdr = {"Authorization": f"Bearer {toks['op']}"}
            other_hdr = {"Authorization": f"Bearer {toks['op_other']}"}
            station_pass = "CanaryStationPass#9988"

            with patch.dict(os.environ, {"SECURESTAMP_STATION_KEY_DIR": key_dir, "STATION_UNLOCK_IDLE_SECONDS": "15"}):
                # Ensure locked before start
                local_client.post("/api/v1/operator/station/lock", headers=op_hdr, json={})

                r_init = local_client.get("/api/v1/operator/station/local-info", headers=op_hdr)
                self.assertEqual(r_init.status_code, 200, r_init.text)
                self.assertFalse(r_init.json()["station_configured"])
                self.assertFalse(r_init.json()["unlocked"])

                # Cross-operator setup attempt rejected 403
                r_cross = local_client.post(
                    "/api/v1/operator/station/setup",
                    headers=op_hdr,
                    json={"station_id": "sta-p26-1", "operator_username": "op_other", "passphrase": station_pass},
                )
                self.assertEqual(r_cross.status_code, 403)

                # Weak/short passphrase rejected 400
                r_short = local_client.post(
                    "/api/v1/operator/station/setup",
                    headers=op_hdr,
                    json={"station_id": "sta-p26-1", "passphrase": "short"},
                )
                self.assertEqual(r_short.status_code, 400)

                # Valid local station setup generates ML-KEM-768 + Ed25519 outside repo
                r_setup = local_client.post(
                    "/api/v1/operator/station/setup",
                    headers=op_hdr,
                    json={"station_id": "sta-p26-1", "passphrase": station_pass},
                )
                self.assertEqual(r_setup.status_code, 200, r_setup.text)
                raw_text = r_setup.text
                for secret_word in (station_pass, "wrapped_sk", "PRIVATE KEY", "secret_key"):
                    self.assertNotIn(secret_word, raw_text)
                res_obj = r_setup.json()
                fp = res_obj["fingerprint_sha256"]
                self.assertEqual(len(fp), 64)
                pk_bytes = base64.b64decode(res_obj["mlkem_public_key_b64"])
                self.assertEqual(fp, hashlib.sha256(pk_bytes).hexdigest())

                # Key files exist only inside external key_dir
                self.assertTrue((Path(key_dir) / "sta-p26-1_mlkem_keystore.json").is_file())
                self.assertTrue((Path(key_dir) / "sta-p26-1_ed25519.pem").is_file())
                self.assertTrue((Path(key_dir) / "sta-p26-1_public.json").is_file())

                # Locked before unlock -> sign-assertion refuses 423
                r_sign_locked = local_client.post(
                    "/api/v1/operator/station/sign-assertion",
                    headers=op_hdr,
                    json={"station_id": "sta-p26-1", "nonce": "nonce-001"},
                )
                self.assertEqual(r_sign_locked.status_code, 423)

                # Wrong passphrase unlock -> 401
                r_bad_unlock = local_client.post(
                    "/api/v1/operator/station/unlock",
                    headers=op_hdr,
                    json={"passphrase": "WrongPassphrase!123"},
                )
                self.assertEqual(r_bad_unlock.status_code, 401)

                # Valid passphrase unlock -> 200 UNLOCKED
                r_unlock = local_client.post(
                    "/api/v1/operator/station/unlock",
                    headers=op_hdr,
                    json={"passphrase": station_pass},
                )
                self.assertEqual(r_unlock.status_code, 200, r_unlock.text)
                self.assertEqual(r_unlock.json()["status"], "UNLOCKED")
                self.assertNotIn(station_pass, r_unlock.text)

                # sign-assertion succeeds and signature verifies cleanly
                r_sign = local_client.post(
                    "/api/v1/operator/station/sign-assertion",
                    headers=op_hdr,
                    json={"station_id": "sta-p26-1", "nonce": "nonce-xyz-123"},
                )
                self.assertEqual(r_sign.status_code, 200, r_sign.text)
                hdr_obj = json.loads(r_sign.json()["assertion_header"])
                ed_pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(res_obj["station_auth_pubkey_b64"]))
                ed_pub.verify(bytes.fromhex(hdr_obj["sig_hex"]), b"sta-p26-1|nonce-xyz-123|op_p26")

                # Different operator cannot sign using op_p26's unlocked RAM session -> 423/403
                r_other_sign = local_client.post(
                    "/api/v1/operator/station/sign-assertion",
                    headers=other_hdr,
                    json={"station_id": "sta-p26-1", "nonce": "nonce-xyz-124"},
                )
                self.assertIn(r_other_sign.status_code, (403, 423))

                # Explicit /lock zeroes RAM and blocks sign-assertion (423)
                r_lock = local_client.post("/api/v1/operator/station/lock", headers=op_hdr, json={})
                self.assertEqual(r_lock.status_code, 200)
                self.assertEqual(r_lock.json()["status"], "LOCKED")
                r_after_lock = local_client.post(
                    "/api/v1/operator/station/sign-assertion",
                    headers=op_hdr,
                    json={"station_id": "sta-p26-1", "nonce": "nonce-xyz-125"},
                )
                self.assertEqual(r_after_lock.status_code, 423)

                # Idle timeout auto-locks and scrubs RAM
                with patch.dict(os.environ, {"STATION_UNLOCK_IDLE_SECONDS": "1"}):
                    r_u2 = local_client.post(
                        "/api/v1/operator/station/unlock",
                        headers=op_hdr,
                        json={"passphrase": station_pass},
                    )
                    self.assertEqual(r_u2.status_code, 200)
                    time.sleep(1.15)
                    r_sign_exp = local_client.post(
                        "/api/v1/operator/station/sign-assertion",
                        headers=op_hdr,
                        json={"station_id": "sta-p26-1", "nonce": "nonce-xyz-126"},
                    )
                    self.assertEqual(r_sign_exp.status_code, 423)
                    r_info_exp = local_client.get("/api/v1/operator/station/local-info", headers=op_hdr)
                    self.assertEqual(r_info_exp.status_code, 200)
                    self.assertFalse(r_info_exp.json()["unlocked"])


if __name__ == "__main__":
    unittest.main()
