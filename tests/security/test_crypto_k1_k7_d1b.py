"""Security tests for Wave 2a (K1-K7 crypto hardening + D1(B) multi-recipient station envelopes)."""

import base64
import json
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.exceptions import InvalidTag
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tests.offline_guard import TEST_SECRETS, isolated_storage_context, make_coe_headers  # noqa: E402
from encryption_engine import crypto_core  # noqa: E402
from station_agent import station_keystore  # noqa: E402
from scripts import rotate_and_migrate_d1b  # noqa: E402
import server  # noqa: E402


class TestCryptoK1K7AndD1B(unittest.TestCase):
    def setUp(self):
        self.env_patch = patch.dict(os.environ, TEST_SECRETS, clear=False)
        self.env_patch.start()

    def tearDown(self):
        self.env_patch.stop()

    def test_k1_kat_and_k6_strict_length_validation(self):
        kat = crypto_core.run_mlkem_kat_selfcheck()
        self.assertEqual(kat["status"], "PASS")
        self.assertEqual(kat["pk_len"], 1184)
        self.assertEqual(kat["sk_len"], 2400)
        self.assertEqual(kat["ct_len"], 1088)
        self.assertFalse(hasattr(crypto_core, "generate_dek"))  # K7 dead helper removed

        pk, sk = crypto_core.mlkem_keygen()
        try:
            with self.assertRaises(ValueError):
                crypto_core.encrypt_question_for_recipients({"qid": 1, "topic": "OS", "difficulty": "easy", "text": "x"}, {"s1": b"short"})
            enc = crypto_core.encrypt_question({"qid": 1, "topic": "OS", "difficulty": "easy", "text": "x"}, pk)
            bad_b64 = dict(enc, nonce="!!not-base64!!")
            with self.assertRaises(ValueError):
                crypto_core.decrypt_question(bad_b64, sk)
            bad_nonce_len = dict(enc, nonce=base64.b64encode(b"1234").decode())
            with self.assertRaises(ValueError):
                crypto_core.decrypt_question(bad_nonce_len, sk)
        finally:
            crypto_core.scrub_bytearray(sk)

    def test_k3_canonical_aad_v2_blocks_delimiter_ambiguity_and_supports_v1_compat(self):
        pk, sk = crypto_core.mlkem_keygen()
        try:
            rec_a = {"qid": 10, "topic": "Net|Sec", "difficulty": "easy", "text": "Question A"}
            enc = crypto_core.encrypt_question(rec_a, pk)
            self.assertEqual(enc["aad_version"], 2)
            # Repositioning '|' between topic and qid fails with InvalidTag under AAD v2
            forged = dict(enc, qid="10|Net", topic="Sec")
            with self.assertRaises(InvalidTag):
                crypto_core.decrypt_question(forged, sk)
            self.assertEqual(crypto_core.decrypt_question(enc, sk), "Question A")
        finally:
            crypto_core.scrub_bytearray(sk)

    def test_k4_wrap_bound_to_username_and_key_id_with_argon2id(self):
        pk, sk = crypto_core.mlkem_keygen()
        kid = crypto_core.compute_station_key_id(pk)
        try:
            bundle = crypto_core.wrap_private_key(sk, "StrongStationPass!1", username="op_station_a", key_id=kid)
            self.assertEqual(bundle["version"], 2)
            self.assertEqual(bundle["kdf"], "argon2id")
            unwrapped = crypto_core.unwrap_private_key(bundle, "StrongStationPass!1", username="op_station_a", key_id=kid)
            try:
                self.assertEqual(bytes(unwrapped), bytes(sk))
            finally:
                crypto_core.scrub_bytearray(unwrapped)

            with self.assertRaises(ValueError):
                crypto_core.unwrap_private_key(bundle, "StrongStationPass!1", username="attacker_op", key_id=kid)
        finally:
            crypto_core.scrub_bytearray(sk)

    def test_d1b_multi_recipient_envelope_rewrap_and_station_api(self):
        pk_a, sk_a = crypto_core.mlkem_keygen()
        pk_b, sk_b = crypto_core.mlkem_keygen()
        pk_c, sk_c = crypto_core.mlkem_keygen()
        try:
            enc = crypto_core.encrypt_question_for_recipients(
                {"qid": 42, "topic": "Crypto", "difficulty": "hard", "text": "Prove IND-CCA2 security of FO transform."},
                {"station_a": pk_a, "station_b": pk_b},
            )
            self.assertEqual(
                crypto_core.decrypt_question_for_station(enc, "station_a", sk_a),
                "Prove IND-CCA2 security of FO transform.",
            )
            self.assertEqual(
                crypto_core.decrypt_question_for_station(enc, "station_b", sk_b),
                "Prove IND-CCA2 security of FO transform.",
            )
            with self.assertRaises(PermissionError):
                crypto_core.decrypt_question_for_station(enc, "station_c", sk_c)

            # Re-wrap ceremony: station_a adds station_c and removes station_b without master key
            rewrapped = crypto_core.rewrap_question_envelopes(
                enc, "station_a", sk_a, {"station_a": pk_a, "station_c": pk_c}, rotate_dek=True
            )
            self.assertEqual(
                crypto_core.decrypt_question_for_station(rewrapped, "station_c", sk_c),
                "Prove IND-CCA2 security of FO transform.",
            )
            with self.assertRaises(PermissionError):
                crypto_core.decrypt_question_for_station(rewrapped, "station_b", sk_b)
        finally:
            for buf in (sk_a, sk_b, sk_c):
                crypto_core.scrub_bytearray(buf)

        # Station API rejects secret key uploads and stores only public keys
        with isolated_storage_context() as tmpdir:
            ks_path = os.path.join(tmpdir, "station_keystore.json")
            pub_rec = station_keystore.enroll_local_station_keypair(ks_path, "op_sta_1", "StationPass!2026", station_id="sta_1")
            client = TestClient(server.app)
            coe_hdr = make_coe_headers(server)

            r_bad = client.post(
                "/api/v1/stations/enroll",
                headers=coe_hdr,
                json={
                    "station_id": "sta_1",
                    "mlkem_public_key_b64": pub_rec["mlkem_public_key_b64"],
                    "secret_key": "never-allowed",
                },
            )
            self.assertEqual(r_bad.status_code, 400)

            r_ok = client.post(
                "/api/v1/admin/stations/enroll",
                headers=coe_hdr,
                json={
                    "station_id": "sta_1",
                    "operator_username": "op_sta_1",
                    "mlkem_public_key_b64": pub_rec["mlkem_public_key_b64"],
                },
            )
            self.assertEqual(r_ok.status_code, 200, r_ok.text)
            self.assertEqual(r_ok.json()["station"]["status"], "PENDING_APPROVAL")
            fp_hex = r_ok.json()["station"]["fingerprint_sha256"]

            # Second approver (Institute Admin) confirms out-of-band SHA-256 fingerprint to activate
            server._db_upsert_institute_user({
                "username": "inst_approver",
                "full_name": "Inst Approver",
                "role": "INSTITUTE_ADMIN",
                "department_code": "ADMIN",
                "password_hash": server.hash_operator_password("StrongInstPass!2026"),
                "is_active": True,
                "token_version": 1,
            })
            adm_tok = server.create_role_token("inst_approver", "INSTITUTE_ADMIN", token_version=1)
            r_app = client.post(
                "/api/v1/admin/stations/sta_1/approve",
                headers={"Authorization": f"Bearer {adm_tok}"},
                json={"fingerprint_sha256": fp_hex, "password": "StrongInstPass!2026"},
            )
            self.assertEqual(r_app.status_code, 200, r_app.text)
            self.assertEqual(r_app.json()["station"]["status"], "ACTIVE")

            r_list = client.get("/api/v1/admin/stations", headers=coe_hdr)
            self.assertEqual(r_list.status_code, 200)
            self.assertEqual(r_list.json()["count"], 1)

            # Ensure server create_print_operator never touches ./keys/secret_key.json
            with patch.object(crypto_core, "wrap_private_key", side_effect=AssertionError("Server must not wrap master SK!")):
                r_op = client.post(
                    "/admin/operators",
                    headers=coe_hdr,
                    json={"username": "op_no_master", "full_name": "No Master SK", "password": "StrongOpPassword!1"},
                )
                self.assertEqual(r_op.status_code, 200, r_op.text)

    def test_rotate_and_migrate_d1b_script_offline(self):
        legacy_pk, legacy_sk = crypto_core.mlkem_keygen()
        st1_pk, st1_sk = crypto_core.mlkem_keygen()
        st2_pk, st2_sk = crypto_core.mlkem_keygen()
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                db_path = os.path.join(tmpdir, "legacy_vault.db")
                ckpt_path = os.path.join(tmpdir, "mig_ckpt.json")
                conn = sqlite3.connect(db_path)
                conn.execute("CREATE TABLE questions (qid INTEGER PRIMARY KEY, topic TEXT, difficulty TEXT, kem_ct TEXT, nonce TEXT, aes_ct TEXT)")
                for i in range(3):
                    r = crypto_core.encrypt_question(
                        {"qid": i + 1, "topic": "OS", "difficulty": "medium", "text": f"Legacy Q{i+1}"},
                        legacy_pk,
                    )
                    conn.execute(
                        "INSERT INTO questions (qid, topic, difficulty, kem_ct, nonce, aes_ct) VALUES (?, ?, ?, ?, ?, ?)",
                        (r["qid"], r["topic"], r["difficulty"], r["kem_ct"], r["nonce"], r["aes_ct"]),
                    )
                conn.commit()
                conn.close()

                dry = rotate_and_migrate_d1b.migrate_sqlite_vault_to_d1b(
                    db_path,
                    {"sta_1": st1_pk, "sta_2": st2_pk},
                    retiring_sk=legacy_sk,
                    dry_run=True,
                )
                self.assertEqual(dry["status"], "DRY_RUN")
                self.assertEqual(dry["migrated"], 3)

                res = rotate_and_migrate_d1b.migrate_sqlite_vault_to_d1b(
                    db_path,
                    {"sta_1": st1_pk, "sta_2": st2_pk},
                    retiring_sk=legacy_sk,
                    checkpoint_path=ckpt_path,
                    verify_sample_fn=lambda sid, _kid: st1_sk if sid == "sta_1" else st2_sk,
                )
                self.assertEqual(res["status"], "SUCCESS")
                self.assertEqual(res["migrated"], 3)
                self.assertEqual(res["verified"], 3)

                # Legacy retiring SK can no longer decrypt rotated multi-recipient records
                conn2 = sqlite3.connect(db_path)
                conn2.row_factory = sqlite3.Row
                row = dict(conn2.execute("SELECT * FROM questions WHERE qid = 1").fetchone())
                row["envelopes"] = json.loads(row["envelopes_json"])
                conn2.close()
                with self.assertRaises(PermissionError):
                    crypto_core.decrypt_question_for_station(row, "legacy", legacy_sk)
                self.assertEqual(crypto_core.decrypt_question_for_station(row, "sta_2", st2_sk), "Legacy Q1")
        finally:
            for buf in (legacy_sk, st1_sk, st2_sk):
                crypto_core.scrub_bytearray(buf)


if __name__ == "__main__":
    unittest.main()
