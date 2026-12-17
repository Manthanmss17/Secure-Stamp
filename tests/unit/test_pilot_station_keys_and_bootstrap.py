"""Tests for pilot_station_keys.py and pilot_bootstrap_accounts.py (TDD first)."""

import base64
import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi.testclient import TestClient

os.environ.setdefault("SECURESTAMP_ENV", "test")
os.environ.setdefault("SESSION_TOKEN_SECRET", "v10_gap_test_session_secret_32bytes_min!!")

import server
from backend.app import main as backend_main
from backend.app.core import runtime as rt


def _make_testclient_requester(client: TestClient):
    """Adapter with the same signature as urllib JSON caller used by pilot helper scripts."""

    def _call(url: str, method: str = "GET", body=None, token: str = "", extra_headers=None):
        from urllib.parse import urlparse

        parsed = urlparse(url)
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"
        headers = {}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        if extra_headers:
            headers.update(extra_headers)
        client.cookies.clear()
        resp = client.request(method, path, json=body, headers=headers)
        try:
            payload = resp.json()
        except Exception:
            payload = {"detail": resp.text}
        return resp.status_code, payload

    return _call


class TestPilotStationKeysAndBootstrap(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="ss_gaps_")
        self.root = Path(self._tmp.name)
        self.db_path = self.root / "vault.db"
        self.old_db = rt.VAULT_DB_PATH
        rt.VAULT_DB_PATH = str(self.db_path)
        server.VAULT_DB_PATH = str(self.db_path)
        server._ensure_rbac_sqlite_tables()

        self.init_ia_pass = "InitAdmin#Pass2026!"
        server._db_upsert_institute_user(
            {
                "username": "pilot-ia",
                "full_name": "Pilot Institute Admin",
                "role": "INSTITUTE_ADMIN",
                "department_code": "ADMIN",
                "password_hash": server.hash_operator_password(self.init_ia_pass),
                "is_active": True,
                "must_change_password": True,
                "token_version": 1,
                "is_pilot": True,
            }
        )
        self.client = TestClient(backend_main.app, raise_server_exceptions=False)
        self.requester = _make_testclient_requester(self.client)

    def tearDown(self):
        rt.VAULT_DB_PATH = self.old_db
        server.VAULT_DB_PATH = self.old_db
        self._tmp.cleanup()

    def test_bootstrap_accounts_and_station_keygen_end_to_end(self):
        from scripts.pilot_bootstrap_accounts import bootstrap_pilot_accounts
        from scripts.pilot_station_keys import (
            approve_station_enrollment,
            generate_station_identity_bundle,
            propose_station_enrollment,
            sign_station_challenge,
        )

        # 1. Bootstrap accounts (creating all 5 accounts + department + subject assignment + activating cleanly)
        res = bootstrap_pilot_accounts(
            api_url="https://localhost",
            ia_username="pilot-ia",
            ia_bootstrap_password=self.init_ia_pass,
            activate_all=True,
            rate_delay_s=0.0,
            requester=self.requester,
        )
        self.assertEqual(res["ia_username"], "pilot-ia")
        self.assertEqual(set(res["created"].keys()), {
            "pilot-coe",
            "pilot-approver-1",
            "pilot-approver-2",
            "pilot-teacher-1",
            "pilot-operator-1",
        })
        # Ensure passwords satisfy shared policy (not empty, >=12 chars, no 'pilot')
        for uname, info in res["created"].items():
            self.assertGreaterEqual(len(info["password"]), 12)
            self.assertNotIn("pilot", info["password"].lower())
            self.assertTrue(info["activated"])

        # Teacher can verify their assigned subject exists
        st_l, b_l = self.requester(
            "https://localhost/api/v1/auth/login",
            method="POST",
            body={"username": "pilot-teacher-1", "password": res["created"]["pilot-teacher-1"]["password"]},
        )
        self.assertEqual(st_l, 200, b_l)
        self.assertIn("access_token", b_l)
        self.assertFalse(b_l["must_change_password"])

        # 2. Generate station Ed25519 + ML-KEM-768 keypairs outside repo
        st_dir = self.root / "station_keys"
        station_pass = "StationKey#Pass2026!"
        bundle = generate_station_identity_bundle(
            station_id="STA-PILOT-01",
            operator_username="pilot-operator-1",
            out_dir=st_dir,
            passphrase=station_pass,
        )
        self.assertTrue(Path(bundle["mlkem_keystore_path"]).is_file())
        self.assertTrue(Path(bundle["ed25519_key_path"]).is_file())
        self.assertTrue(Path(bundle["public_bundle_path"]).is_file())

        # Wrapped ML-KEM & encrypted Ed25519 on disk must not expose raw plaintext PEM header without passphrase
        ed_raw = Path(bundle["ed25519_key_path"]).read_text(encoding="utf-8")
        self.assertIn("ENCRYPTED PRIVATE KEY", ed_raw)
        ml_doc = json.loads(Path(bundle["mlkem_keystore_path"]).read_text(encoding="utf-8"))
        self.assertIn("wrapped_sk", ml_doc)
        self.assertNotIn("secret_key_b64", ml_doc)

        # Fingerprint must equal SHA-256 of ML-KEM public key bytes
        pk_bytes = base64.b64decode(bundle["mlkem_public_key_b64"])
        self.assertEqual(bundle["fingerprint_sha256"], hashlib.sha256(pk_bytes).hexdigest())

        # Refuses overwrite without force=True
        with self.assertRaises(FileExistsError):
            generate_station_identity_bundle(
                station_id="STA-PILOT-01",
                operator_username="pilot-operator-1",
                out_dir=st_dir,
                passphrase=station_pass,
                force=False,
            )

        # 3. Propose as pilot-approver-1, approve as pilot-approver-2 (different human), then sign challenge
        prop_res = propose_station_enrollment(
            api_url="https://localhost",
            public_bundle_path=bundle["public_bundle_path"],
            proposer_username="pilot-approver-1",
            proposer_password=res["created"]["pilot-approver-1"]["password"],
            requester=self.requester,
        )
        self.assertEqual(prop_res["station"]["status"], "PENDING_APPROVAL")

        appr_res = approve_station_enrollment(
            api_url="https://localhost",
            station_id="STA-PILOT-01",
            expected_fingerprint_sha256=bundle["fingerprint_sha256"],
            approver_username="pilot-approver-2",
            approver_password=res["created"]["pilot-approver-2"]["password"],
            requester=self.requester,
        )
        self.assertEqual(appr_res["station"]["status"], "ACTIVE")

        # Sign a real operator challenge with the passphrase-protected Ed25519 key
        assertion_hdr = sign_station_challenge(
            ed25519_key_path=bundle["ed25519_key_path"],
            passphrase=station_pass,
            station_id="STA-PILOT-01",
            nonce="nonce_test_1234",
            operator_username="pilot-operator-1",
        )
        parsed = json.loads(assertion_hdr)
        pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(bundle["station_auth_pubkey_b64"]))
        pub.verify(bytes.fromhex(parsed["sig_hex"]), b"sta-pilot-01|nonce_test_1234|pilot-operator-1")


if __name__ == "__main__":
    unittest.main()
