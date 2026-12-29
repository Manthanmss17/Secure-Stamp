"""
P2.4 Regression Tests (TDD-first):
- COE web session (X-Client-Target: web) permitted to propose station keys (still COE role & two-person).
- Station pending proposals expire after 24 hours (STATION_PENDING_TTL_HOURS) -> HTTP 410 + EXPIRED status + audit.
- Password re-entry enforced on approve, reject, and revoke; all three write audit events.
- POST /api/v1/stations/{id}/reject requires approver role + reason >= 5 chars + password.
- CreatePrintJobRequest expires_in_minutes / not_before validation + signed Ed25519 exp/not_before binding.
- deploy/nginx.conf rate-limits approve, reject, revoke.
"""

import base64
import datetime
import json
import os
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from tests.offline_guard import TEST_SECRETS, enforce_offline_env, isolated_storage_context

enforce_offline_env()

import audit_log  # noqa: E402
import job_spec  # noqa: E402
import server  # noqa: E402
from backend.app import main as backend_main  # noqa: E402
from backend.app.core import runtime as rt  # noqa: E402
from backend.app.core.database import connect_sqlite  # noqa: E402
from encryption_engine import crypto_core  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[2]


def _seed_p2_4_actors():
    server._ensure_rbac_sqlite_tables()
    pw_coe1 = "StrongCoe1!2026#9"
    pw_coe2 = "StrongCoe2!2026#9"
    pw_ia = "StrongInstAdm!2026#9"
    pw_op = "StrongOpPass!2026#9"
    pw_tch = "StrongTchPass!2026#9"

    for u, r, pw in [
        ("coe_p24_1", "COE", pw_coe1),
        ("coe_p24_2", "COE", pw_coe2),
        ("ia_p24", "INSTITUTE_ADMIN", pw_ia),
        ("op_p24", "PRINT_OPERATOR", pw_op),
        ("tch_p24", "TEACHER", pw_tch),
    ]:
        server._db_upsert_institute_user({
            "username": u,
            "full_name": u,
            "role": r,
            "department_code": "COMPS",
            "password_hash": server.hash_operator_password(pw),
            "is_active": True,
            "token_version": 1,
            "must_change_password": False,
        })
    server._db_create_operator("op_p24", "op_p24", server.hash_operator_password(pw_op))
    return {
        "pw": {
            "coe_p24_1": pw_coe1,
            "coe_p24_2": pw_coe2,
            "ia_p24": pw_ia,
            "op_p24": pw_op,
            "tch_p24": pw_tch,
        },
        "tok": {
            "coe_p24_1": server.create_role_token("coe_p24_1", "COE", token_version=1),
            "coe_p24_2": server.create_role_token("coe_p24_2", "COE", token_version=1),
            "ia_p24": server.create_role_token("ia_p24", "INSTITUTE_ADMIN", token_version=1),
            "op_p24": server.create_operator_token("op_p24", "op_p24", token_version=1),
            "tch_p24": server.create_role_token("tch_p24", "TEACHER", token_version=1),
        },
    }


def _gen_station_pub():
    pk, sk = crypto_core.mlkem_keygen()
    crypto_core.scrub_bytearray(sk)
    st_priv = Ed25519PrivateKey.generate()
    return {
        "mlkem_public_key_b64": base64.b64encode(pk).decode("ascii"),
        "station_auth_pubkey_b64": base64.b64encode(
            st_priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        ).decode("ascii"),
    }


class TestP24StationsAndJobs(unittest.TestCase):
    def test_web_coe_enroll_and_password_reentry_on_approve_and_revoke(self):
        with isolated_storage_context():
            actors = _seed_p2_4_actors()
            pub = _gen_station_pub()
            client = TestClient(backend_main.app)

            # COE from web target is permitted to propose (controls remain: role, 2nd approver, fp, password, audit)
            r_prop = client.post(
                "/api/v1/stations/enroll",
                headers={"Authorization": f"Bearer {actors['tok']['coe_p24_1']}", "X-Client-Target": "web"},
                json={
                    "station_id": "sta-p24-1",
                    "operator_username": "op_p24",
                    "mlkem_public_key_b64": pub["mlkem_public_key_b64"],
                    "station_auth_pubkey_b64": pub["station_auth_pubkey_b64"],
                },
            )
            self.assertEqual(r_prop.status_code, 200, r_prop.text)
            st = r_prop.json()["station"]
            self.assertEqual(st["status"], "PENDING_APPROVAL")
            self.assertTrue(st.get("expires_at"))
            fp = st["fingerprint_sha256"]

            # Approve without password fails closed (422 or 401)
            r_no_pw = client.post(
                "/api/v1/stations/sta-p24-1/approve",
                headers={"Authorization": f"Bearer {actors['tok']['coe_p24_2']}"},
                json={"fingerprint_sha256": fp},
            )
            self.assertIn(r_no_pw.status_code, (400, 401, 422), r_no_pw.text)

            # Approve with wrong password -> 401
            r_bad_pw = client.post(
                "/api/v1/stations/sta-p24-1/approve",
                headers={"Authorization": f"Bearer {actors['tok']['coe_p24_2']}"},
                json={"fingerprint_sha256": fp, "password": "WrongPassword!999"},
            )
            self.assertEqual(r_bad_pw.status_code, 401, r_bad_pw.text)

            # Proposer cannot self-approve even with valid password -> 403
            r_self = client.post(
                "/api/v1/stations/sta-p24-1/approve",
                headers={"Authorization": f"Bearer {actors['tok']['coe_p24_1']}"},
                json={"fingerprint_sha256": fp, "password": actors["pw"]["coe_p24_1"]},
            )
            self.assertEqual(r_self.status_code, 403, r_self.text)

            # Valid second approver + fingerprint + password -> ACTIVE + audit
            r_ok = client.post(
                "/api/v1/stations/sta-p24-1/approve",
                headers={"Authorization": f"Bearer {actors['tok']['ia_p24']}"},
                json={"fingerprint_sha256": fp, "password": actors["pw"]["ia_p24"]},
            )
            self.assertEqual(r_ok.status_code, 200, r_ok.text)
            self.assertEqual(r_ok.json()["station"]["status"], "ACTIVE")

            # Revoke without password or wrong password rejected
            r_rev_bad = client.post(
                "/api/v1/stations/sta-p24-1/revoke",
                headers={"Authorization": f"Bearer {actors['tok']['coe_p24_1']}"},
                json={"reason": "Lost hardware", "password": "WrongPassword!999"},
            )
            self.assertEqual(r_rev_bad.status_code, 401, r_rev_bad.text)

            # Revoke with valid password succeeds & records reason + audit
            r_rev_ok = client.post(
                "/api/v1/stations/sta-p24-1/revoke",
                headers={"Authorization": f"Bearer {actors['tok']['ia_p24']}"},
                json={"reason": "Hardware decommissioned", "password": actors["pw"]["ia_p24"]},
            )
            self.assertEqual(r_rev_ok.status_code, 200, r_rev_ok.text)
            self.assertEqual(r_rev_ok.json()["station"]["status"], "REVOKED")
            self.assertEqual(r_rev_ok.json()["station"]["revoke_reason"], "Hardware decommissioned")

            events = [e.get("event") for e in audit_log._read_existing_entries(audit_log.DEFAULT_AUDIT_LOG_PATH)]
            self.assertIn("STATION_ENROLLMENT_PROPOSED", events)
            self.assertIn("STATION_PUBLIC_KEY_APPROVED", events)
            self.assertIn("STATION_PUBLIC_KEY_REVOKED", events)

    def test_pending_station_expires_after_24h_and_reject_requires_reason_role_and_password(self):
        with isolated_storage_context():
            actors = _seed_p2_4_actors()
            pub_exp = _gen_station_pub()
            pub_rej = _gen_station_pub()
            client = TestClient(backend_main.app)

            r_prop = client.post(
                "/api/v1/stations/enroll",
                headers={"Authorization": f"Bearer {actors['tok']['coe_p24_1']}"},
                json={
                    "station_id": "sta-p24-exp",
                    "operator_username": "op_p24",
                    "mlkem_public_key_b64": pub_exp["mlkem_public_key_b64"],
                    "station_auth_pubkey_b64": pub_exp["station_auth_pubkey_b64"],
                },
            )
            self.assertEqual(r_prop.status_code, 200, r_prop.text)
            fp = r_prop.json()["station"]["fingerprint_sha256"]

            # Backdate enrolled_at by 25 hours directly in vault DB
            old_ts = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=25)).isoformat()
            conn = connect_sqlite(rt.VAULT_DB_PATH)
            try:
                conn.execute("UPDATE print_stations SET enrolled_at = ? WHERE station_id = ?", (old_ts, "sta-p24-exp"))
                conn.commit()
            finally:
                conn.close()

            r_exp = client.post(
                "/api/v1/stations/sta-p24-exp/approve",
                headers={"Authorization": f"Bearer {actors['tok']['coe_p24_2']}"},
                json={"fingerprint_sha256": fp, "password": actors["pw"]["coe_p24_2"]},
            )
            self.assertEqual(r_exp.status_code, 410, r_exp.text)

            # Re-propose fresh with distinct keypair and test /reject
            r_prop2 = client.post(
                "/api/v1/stations/enroll",
                headers={"Authorization": f"Bearer {actors['tok']['coe_p24_1']}"},
                json={
                    "station_id": "sta-p24-rej",
                    "operator_username": "op_p24",
                    "mlkem_public_key_b64": pub_rej["mlkem_public_key_b64"],
                    "station_auth_pubkey_b64": pub_rej["station_auth_pubkey_b64"],
                },
            )
            self.assertEqual(r_prop2.status_code, 200, r_prop2.text)

            # Operator/Teacher cannot reject -> 403
            for bad_role in ("op_p24", "tch_p24"):
                r_forb = client.post(
                    "/api/v1/stations/sta-p24-rej/reject",
                    headers={"Authorization": f"Bearer {actors['tok'][bad_role]}"},
                    json={"reason": "Unauthorized check", "password": actors["pw"][bad_role]},
                )
                self.assertEqual(r_forb.status_code, 403, r_forb.text)

            # Too-short reason -> 400
            r_short = client.post(
                "/api/v1/stations/sta-p24-rej/reject",
                headers={"Authorization": f"Bearer {actors['tok']['coe_p24_2']}"},
                json={"reason": "no", "password": actors["pw"]["coe_p24_2"]},
            )
            self.assertEqual(r_short.status_code, 400, r_short.text)

            # Wrong password -> 401
            r_bad_pw = client.post(
                "/api/v1/stations/sta-p24-rej/reject",
                headers={"Authorization": f"Bearer {actors['tok']['coe_p24_2']}"},
                json={"reason": "Wrong station ID", "password": "BadPassword!123"},
            )
            self.assertEqual(r_bad_pw.status_code, 401, r_bad_pw.text)

            # Valid reject -> REJECTED + audit
            r_rej = client.post(
                "/api/v1/stations/sta-p24-rej/reject",
                headers={"Authorization": f"Bearer {actors['tok']['coe_p24_2']}"},
                json={"reason": "Fingerprint did not match station console", "password": actors["pw"]["coe_p24_2"]},
            )
            self.assertEqual(r_rej.status_code, 200, r_rej.text)
            self.assertEqual(r_rej.json()["station"]["status"], "REJECTED")
            self.assertEqual(r_rej.json()["station"]["reject_reason"], "Fingerprint did not match station console")

            events = [e.get("event") for e in audit_log._read_existing_entries(audit_log.DEFAULT_AUDIT_LOG_PATH)]
            self.assertIn("STATION_ENROLLMENT_EXPIRED", events)
            self.assertIn("STATION_ENROLLMENT_REJECTED", events)

    def test_create_print_job_expiry_and_not_before_signed(self):
        with isolated_storage_context():
            actors = _seed_p2_4_actors()
            client = TestClient(backend_main.app)

            # Invalid expires_in_minutes (< 15) rejected 400
            r_bad_exp = client.post(
                "/admin/print-jobs",
                headers={"Authorization": f"Bearer {actors['tok']['coe_p24_1']}"},
                json={
                    "exam_title": "Test Expiry Bounds",
                    "copies": 1,
                    "assigned_operator": "op_p24",
                    "expires_in_minutes": 5,
                },
            )
            self.assertEqual(r_bad_exp.status_code, 400, r_bad_exp.text)

            # Valid expires_in_minutes=90 + not_before in past/now creates validly signed job with ~90m expiry
            nb_iso = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=5)).isoformat()
            r_ok = client.post(
                "/admin/print-jobs",
                headers={"Authorization": f"Bearer {actors['tok']['coe_p24_1']}"},
                json={
                    "exam_title": "Test Expiry 90m",
                    "copies": 1,
                    "assigned_operator": "op_p24",
                    "expires_in_minutes": 90,
                    "not_before": nb_iso,
                },
            )
            self.assertEqual(r_ok.status_code, 200, r_ok.text)
            job = r_ok.json()["job"]
            self.assertEqual(job["not_before"], nb_iso)
            pub_b64 = job_spec.get_job_signing_public_key_b64(TEST_SECRETS["JOB_SIGNING_KEY"])
            self.assertTrue(job_spec.verify_job_hmac(job, public_key_b64=pub_b64))
            c_dt = datetime.datetime.fromisoformat(job["created_at"])
            e_dt = datetime.datetime.fromisoformat(job["exp"])
            delta_mins = (e_dt - c_dt).total_seconds() / 60.0
            self.assertAlmostEqual(delta_mins, 90.0, delta=2.0)

    def test_nginx_rate_limits_reject_and_revoke(self):
        nginx_conf = (REPO_ROOT / "deploy" / "nginx.conf").read_text(encoding="utf-8")
        self.assertIn("approve|reject|revoke", nginx_conf)

    def test_verify_job_hmac_handles_postgres_stripped_trailing_zero_timestamp(self):
        signing_key = TEST_SECRETS["JOB_SIGNING_KEY"]
        job = job_spec.create_signed_queue_job(
            {
                "job_id": "JOB-TS-NORM-1",
                "exam_title": "Timestamp Canonicalization Test",
                "topics": ["Crypto"],
                "total_questions": 2,
                "difficulty_quota": {"easy": 1, "medium": 1, "hard": 0},
                "copies": 1,
                "operator_note": "",
                "assigned_operator": "op_ts",
            },
            signing_key=signing_key,
            user_id="coe_ts",
        )
        job["created_at"] = "2026-12-29T08:35:45.317990+00:00"
        job["not_before"] = "2026-12-29T08:35:45.317990+00:00"
        job["exp"] = "2026-12-30T08:35:45.317990+00:00"
        job["signature"] = job_spec.compute_job_hmac(job, signing_key)
        self.assertTrue(job_spec.verify_job_hmac(job, signing_key))

        # Simulate Postgres/Supabase stripping trailing zeros and returning 'Z'
        pg_job = dict(job)
        pg_job["created_at"] = "2026-12-29T08:35:45.31799+00:00"
        pg_job["not_before"] = "2026-12-29T08:35:45.31799Z"
        pg_job["exp"] = "2026-12-30T08:35:45.31799+00:00"
        self.assertTrue(job_spec.verify_job_hmac(pg_job, signing_key))

        # Tampering with even 1 microsecond digit must still fail immediately
        tampered = dict(pg_job)
        tampered["created_at"] = "2026-12-29T08:35:45.317991+00:00"
        self.assertFalse(job_spec.verify_job_hmac(tampered, signing_key))


if __name__ == "__main__":
    unittest.main()
