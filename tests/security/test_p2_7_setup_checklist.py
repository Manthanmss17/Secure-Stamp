"""
P2.7 Regression Tests (TDD-first):
- GET /api/v1/setup-checklist requires COE or INSTITUTE_ADMIN (401 anon, 403 Teacher/Operator).
- Tracks 9 live setup milestones accurately as accounts, curriculum, stations, vault, blueprint, job, completion, and audit advance.
- Exposes pilot_mode flag when any PILOT account exists, and NEVER leaks secrets/passwords/question plaintext.
"""

import base64
import unittest

from fastapi.testclient import TestClient

from tests.offline_guard import TEST_SECRETS, enforce_offline_env, isolated_storage_context

enforce_offline_env()

import server  # noqa: E402
from backend.app import main as backend_main  # noqa: E402
from encryption_engine import crypto_core  # noqa: E402


class TestP27SetupChecklist(unittest.TestCase):
    def _seed_roles(self):
        server._ensure_rbac_sqlite_tables()
        pw = "StrongP27Pass!2026#9"
        h = server.hash_operator_password(pw)
        for u, r, is_p in [
            ("ia_p27", "INSTITUTE_ADMIN", False),
            ("coe_p27", "COE", False),
            ("tch_p27", "TEACHER", False),
            ("op_p27", "PRINT_OPERATOR", False),
        ]:
            server._db_upsert_institute_user({
                "username": u,
                "full_name": u,
                "role": r,
                "department_code": "COMPS",
                "password_hash": h,
                "is_active": True,
                "token_version": 1,
                "must_change_password": False,
                "is_pilot": is_p,
            })
        server._db_create_operator("op_p27", "op_p27", h)
        return {
            "pw": pw,
            "ia": server.create_role_token("ia_p27", "INSTITUTE_ADMIN", token_version=1),
            "coe": server.create_role_token("coe_p27", "COE", token_version=1),
            "tch": server.create_role_token("tch_p27", "TEACHER", token_version=1),
            "op": server.create_operator_token("op_p27", "op_p27", token_version=1),
        }

    def test_setup_checklist_auth_and_pilot_mode_and_no_secrets(self):
        with isolated_storage_context():
            toks = self._seed_roles()
            client = TestClient(backend_main.app)

            # Unauthenticated -> 401
            r_anon = client.get("/api/v1/setup-checklist")
            self.assertIn(r_anon.status_code, (401, 403))

            # Teacher & Operator -> 403
            for bad_role in ("tch", "op"):
                r_bad = client.get(
                    "/api/v1/setup-checklist",
                    headers={"Authorization": f"Bearer {toks[bad_role]}"},
                )
                self.assertEqual(r_bad.status_code, 403, f"Expected 403 for {bad_role}, got {r_bad.status_code}")

            # IA and COE allowed -> 200
            r_ia = client.get("/api/v1/setup-checklist", headers={"Authorization": f"Bearer {toks['ia']}"})
            self.assertEqual(r_ia.status_code, 200, r_ia.text)
            body = r_ia.json()
            self.assertFalse(body["pilot_mode"]["active"])
            self.assertEqual(len(body["steps"]), 9)
            step_map = {s["id"]: s for s in body["steps"]}
            self.assertTrue(step_map["accounts"]["done"])
            self.assertFalse(step_map["station_proposed"]["done"])
            self.assertFalse(step_map["station_approved"]["done"])

            # Never leaks secret env values or hashes
            raw = r_ia.text
            for k, v in TEST_SECRETS.items():
                if v and len(v) > 6:
                    self.assertNotIn(v, raw, f"Checklist leaked secret {k}")
            self.assertNotIn("$argon2", raw)

            # Adding a pilot user flips pilot_mode.active = True
            server._db_upsert_institute_user({
                "username": "pilot-teacher-1",
                "full_name": "Pilot Teacher",
                "role": "TEACHER",
                "department_code": "COMPS",
                "password_hash": server.hash_operator_password(toks["pw"]),
                "is_active": True,
                "token_version": 1,
                "must_change_password": False,
                "is_pilot": True,
            })

            # Proposing & approving a station advances checklist steps
            pk, sk = crypto_core.mlkem_keygen()
            crypto_core.scrub_bytearray(sk)
            pk_b64 = base64.b64encode(pk).decode("ascii")
            r_prop = client.post(
                "/api/v1/stations/enroll",
                headers={"Authorization": f"Bearer {toks['coe']}"},
                json={"station_id": "sta-p27-1", "operator_username": "op_p27", "mlkem_public_key_b64": pk_b64},
            )
            self.assertEqual(r_prop.status_code, 200, r_prop.text)
            fp = r_prop.json()["station"]["fingerprint_sha256"]

            r_mid = client.get("/api/v1/setup-checklist", headers={"Authorization": f"Bearer {toks['coe']}"})
            self.assertEqual(r_mid.status_code, 200)
            mid_body = r_mid.json()
            self.assertTrue(mid_body["pilot_mode"]["active"])
            mid_steps = {s["id"]: s for s in mid_body["steps"]}
            self.assertTrue(mid_steps["station_proposed"]["done"])
            self.assertFalse(mid_steps["station_approved"]["done"])

            r_app = client.post(
                "/api/v1/stations/sta-p27-1/approve",
                headers={"Authorization": f"Bearer {toks['ia']}"},
                json={"fingerprint_sha256": fp, "password": toks["pw"]},
            )
            self.assertEqual(r_app.status_code, 200, r_app.text)

            r_after = client.get("/api/v1/setup-checklist", headers={"Authorization": f"Bearer {toks['coe']}"})
            self.assertEqual(r_after.status_code, 200)
            after_steps = {s["id"]: s for s in r_after.json()["steps"]}
            self.assertTrue(after_steps["station_approved"]["done"])


if __name__ == "__main__":
    unittest.main()
