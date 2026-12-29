"""
Offline security & workflow verification for Option A multi-station lifecycle:
1. 0 active stations -> Teacher readiness returns uploads_allowed=False (no keys/IDs leaked),
   all upload/preview/vault endpoints return HTTP 409, and _load_recipient_public_keys()
   fails closed (never generates throwaway ephemeral keys).
2. 1 active station -> uploads_allowed=True, backup_station_recommended=True, questions sealed
   for sta-room1.
3. Adding sta-room2 after upload -> coverage flags needs_rewrap=True; COE job dispatch to
   op_room2 fails closed with HTTP 409.
4. Option A re-wrap from sta-room1 -> adds sta-room2 envelope with rotated DEK; coverage
   becomes fully covered; COE dispatch to op_room2 succeeds and sta-room2 decrypts cleanly.
5. Revoking sta-room1 + Option A re-wrap from sta-room2 -> removes sta-room1 envelope and
   rotates ciphertext so sta-room1 cannot decrypt new snapshot.
6. Supabase Option A re-wrap (`migrate_supabase_vault_to_d1b`) updates `questions` and
   `question_envelopes` for all ACTIVE stations (excluding REVOKED).
"""

import base64
import json
import sqlite3
import unittest
from types import SimpleNamespace

from tests.offline_guard import enforce_offline_env, isolated_storage_context

enforce_offline_env()

from fastapi.testclient import TestClient  # noqa: E402

import ingestion  # noqa: E402
import server  # noqa: E402
from encryption_engine import crypto_core as cc  # noqa: E402
from scripts import rotate_and_migrate_d1b as migrator  # noqa: E402


class _FakeSupabaseTable:
    def __init__(self, store, name):
        self.store = store
        self.name = name
        self._op = None
        self._payload = None
        self._filters = []
        self._range = None
        self._order = None

    def select(self, _cols="*"):
        self._op = "select"
        return self

    def eq(self, col, val):
        self._filters.append((col, val))
        return self

    def order(self, col, desc=False):
        self._order = (col, desc)
        return self

    def range(self, start, end):
        self._range = (start, end)
        return self

    def update(self, payload):
        self._op = "update"
        self._payload = dict(payload)
        return self

    def delete(self):
        self._op = "delete"
        return self

    def upsert(self, payload):
        self._op = "upsert"
        self._payload = payload if isinstance(payload, list) else [payload]
        return self

    def execute(self):
        rows = self.store.setdefault(self.name, [])

        def _match(r):
            return all(str(r.get(k)) == str(v) for k, v in self._filters)

        if self._op == "select":
            matched = [dict(r) for r in rows if _match(r)]
            if self._order:
                col, desc = self._order
                matched.sort(key=lambda x: x.get(col), reverse=desc)
            if self._range:
                s, e = self._range
                matched = matched[s : e + 1]
            return SimpleNamespace(data=matched)
        if self._op == "update":
            updated = []
            for r in rows:
                if _match(r):
                    r.update(self._payload)
                    updated.append(dict(r))
            return SimpleNamespace(data=updated)
        if self._op == "delete":
            self.store[self.name] = [r for r in rows if not _match(r)]
            return SimpleNamespace(data=[])
        if self._op == "upsert":
            for item in self._payload:
                rows.append(dict(item))
            return SimpleNamespace(data=list(self._payload))
        return SimpleNamespace(data=[])


class _FakeSupabaseClient:
    def __init__(self, initial_data):
        self.store = {k: [dict(r) for r in v] for k, v in initial_data.items()}

    def table(self, name):
        return _FakeSupabaseTable(self.store, name)


class TestOptionAStationLifecycle(unittest.TestCase):
    def setUp(self):
        self._iso_ctx = isolated_storage_context()
        self._iso_ctx.__enter__()
        server._ensure_rbac_sqlite_tables()
        ingestion.VAULT_DB_PATH = server.VAULT_DB_PATH

        for uname, role in (
            ("teacher_a", "TEACHER"),
            ("coe_one", "COE"),
            ("coe_two", "COE"),
        ):
            server._db_upsert_institute_user({
                "username": uname,
                "full_name": uname,
                "role": role,
                "department_code": "CS",
                "password_hash": server.hash_operator_password("StrongTestPass!2026#9"),
                "is_active": True,
                "token_version": 1,
            })

        server._db_create_operator("op_room1", "Operator 1", server.hash_operator_password("StrongOpPass!2026#1"))
        server._db_create_operator("op_room2", "Operator 2", server.hash_operator_password("StrongOpPass!2026#2"))

        self.teacher_hdr = {"Authorization": f"Bearer {server.create_role_token('teacher_a', 'TEACHER', token_version=1)}"}
        self.coe1_hdr = {"Authorization": f"Bearer {server.create_role_token('coe_one', 'COE', token_version=1)}"}
        self.coe2_hdr = {"Authorization": f"Bearer {server.create_role_token('coe_two', 'COE', token_version=1)}"}
        self.client = TestClient(server.app)

        self.pk1, self.sk1 = cc.mlkem_keygen()
        self.pk2, self.sk2 = cc.mlkem_keygen()

    def tearDown(self):
        cc.scrub_bytearray(self.sk1)
        cc.scrub_bytearray(self.sk2)
        self._iso_ctx.__exit__(None, None, None)

    def _enroll_and_activate(self, station_id: str, operator: str, pk: bytes):
        server._db_enroll_station_pubkey(
            station_id=station_id,
            operator_username=operator,
            mlkem_public_key_b64=base64.b64encode(pk).decode("ascii"),
            enrolled_by="coe_one",
            status="ACTIVE",
        )

    def test_01_zero_active_stations_blocks_teacher_and_no_ephemeral_key(self):
        r_ready = self.client.get("/api/v1/teacher/station-readiness", headers=self.teacher_hdr)
        self.assertEqual(r_ready.status_code, 200, r_ready.text)
        body = r_ready.json()
        self.assertEqual(body["active_station_count"], 0)
        self.assertFalse(body["uploads_allowed"])
        self.assertNotIn("mlkem_public_key_b64", body)
        self.assertNotIn("station_id", body)

        # All upload/preview/vault routes must reject with 409
        self.assertEqual(
            self.client.post(
                "/api/v1/preview-questions",
                headers=self.teacher_hdr,
                json={"content": "1. Explain AES-256-GCM encryption.", "subject": "Crypto"},
            ).status_code,
            409,
        )
        self.assertEqual(
            self.client.post(
                "/api/v1/preview-upload",
                headers=self.teacher_hdr,
                files={"files": ("p.txt", b"1. Explain AES-256-GCM encryption.\n", "text/plain")},
                data={"subject": "Crypto"},
            ).status_code,
            409,
        )
        self.assertEqual(
            self.client.post(
                "/api/v1/ingest-text",
                headers=self.teacher_hdr,
                json={"content": "1. Explain AES-256-GCM encryption.", "subject": "Crypto"},
            ).status_code,
            409,
        )
        self.assertEqual(
            self.client.post(
                "/api/v1/confirm-vault",
                headers=self.teacher_hdr,
                json={
                    "subject": "Crypto",
                    "verified": True,
                    "questions": [{"question_id": "Q1", "content": "Explain AES-256-GCM.", "marks": 5}],
                },
            ).status_code,
            409,
        )

        # Direct ingestion helper must raise instead of generating a throwaway keypair
        with self.assertRaises(RuntimeError):
            ingestion._load_recipient_public_keys()

    def test_02_option_a_add_station_coverage_rewrap_and_revoke(self):
        # 1. Activate station 1 only -> backup station recommended
        self._enroll_and_activate("sta-room1", "op_room1", self.pk1)
        r_ready1 = self.client.get("/api/v1/teacher/station-readiness", headers=self.teacher_hdr)
        self.assertEqual(r_ready1.status_code, 200)
        self.assertTrue(r_ready1.json()["uploads_allowed"])
        self.assertTrue(r_ready1.json()["backup_station_recommended"])

        # Teacher vaults 2 questions (encrypted for sta-room1 only)
        r_vault = self.client.post(
            "/api/v1/confirm-vault",
            headers=self.teacher_hdr,
            json={
                "subject": "Crypto",
                "verified": True,
                "questions": [
                    {"question_id": "QC-1", "topic": "Crypto", "content": "Explain ML-KEM-768 key encapsulation.", "difficulty": "Easy", "marks": 5, "is_duplicate": False},
                    {"question_id": "QC-2", "topic": "Crypto", "content": "Compare AES-256-GCM and ChaCha20-Poly1305.", "difficulty": "Medium", "marks": 5, "is_duplicate": False},
                ],
            },
        )
        self.assertEqual(r_vault.status_code, 200, r_vault.text)

        # 2. Add sta-room2 AFTER upload -> coverage flags needs_rewrap=True
        self._enroll_and_activate("sta-room2", "op_room2", self.pk2)
        r_cov = self.client.get("/api/v1/stations/coverage?topics=Crypto", headers=self.coe1_hdr)
        self.assertEqual(r_cov.status_code, 200, r_cov.text)
        cov = r_cov.json()
        self.assertEqual(cov["active_station_count"], 2)
        self.assertFalse(cov["backup_station_recommended"])
        self.assertTrue(cov["needs_rewrap"])

        # Teacher MUST NOT access COE coverage endpoint
        self.assertEqual(self.client.get("/api/v1/stations/coverage", headers=self.teacher_hdr).status_code, 403)

        # Assigning print job to op_room2 BEFORE re-wrap must fail closed with 409
        r_job_blocked = self.client.post(
            "/admin/print-jobs",
            headers=self.coe1_hdr,
            json={
                "assigned_operator": "op_room2",
                "topics": ["Crypto"],
                "difficulty_quota": {"easy": 1, "medium": 1, "hard": 0},
                "total_questions": 2,
                "copies": 1,
            },
        )
        self.assertEqual(r_job_blocked.status_code, 409, r_job_blocked.text)
        self.assertIn("rotate_and_migrate_d1b.py", r_job_blocked.json()["detail"])

        # 3. Run Option A re-wrap from sta-room1 to ALL active stations (sta-room1 + sta-room2)
        active_pks = migrator.load_active_station_pubkeys_sqlite(server.VAULT_DB_PATH)
        self.assertEqual(set(active_pks.keys()), {"sta-room1", "sta-room2"})
        res_rewrap = migrator.migrate_sqlite_vault_to_d1b(
            server.VAULT_DB_PATH,
            active_pks,
            authorizer_station_id="sta-room1",
            authorizer_sk=self.sk1,
            verify_sample_fn=lambda sid, _kid: self.sk1 if sid == "sta-room1" else self.sk2,
        )
        self.assertEqual(res_rewrap["status"], "SUCCESS")
        self.assertEqual(res_rewrap["migrated"], 2)
        self.assertEqual(res_rewrap["verified"], 2)

        # Coverage is now 100% green, and assigning job to op_room2 succeeds!
        cov2 = self.client.get("/api/v1/stations/coverage?topics=Crypto", headers=self.coe1_hdr).json()
        self.assertFalse(cov2["needs_rewrap"])

        r_job_ok = self.client.post(
            "/admin/print-jobs",
            headers=self.coe1_hdr,
            json={
                "assigned_operator": "op_room2",
                "station_id": "sta-room2",
                "topics": ["Crypto"],
                "difficulty_quota": {"easy": 1, "medium": 1, "hard": 0},
                "total_questions": 2,
                "copies": 1,
            },
        )
        self.assertEqual(r_job_ok.status_code, 200, r_job_ok.text)
        self.assertEqual(r_job_ok.json()["station_id"], "sta-room2")

        # 4. Revoke sta-room1 + Option A re-wrap from sta-room2 -> sta-room1 removed & DEK rotated
        r_rev = self.client.post(
            "/api/v1/stations/sta-room1/revoke",
            headers=self.coe2_hdr,
            json={"reason": "Replaced hardware", "password": "StrongTestPass!2026#9"},
        )
        self.assertEqual(r_rev.status_code, 200, r_rev.text)
        self.assertTrue(r_rev.json()["rewrap_required"])
        self.assertTrue(r_rev.json()["backup_station_recommended"])

        remaining_pks = migrator.load_active_station_pubkeys_sqlite(server.VAULT_DB_PATH)
        self.assertEqual(set(remaining_pks.keys()), {"sta-room2"})
        res_rot = migrator.migrate_sqlite_vault_to_d1b(
            server.VAULT_DB_PATH,
            remaining_pks,
            authorizer_station_id="sta-room2",
            authorizer_sk=self.sk2,
        )
        self.assertEqual(res_rot["status"], "SUCCESS")

        conn = sqlite3.connect(server.VAULT_DB_PATH)
        conn.row_factory = sqlite3.Row
        q_row = dict(conn.execute("SELECT * FROM questions ORDER BY qid LIMIT 1").fetchone())
        conn.close()
        q_row["envelopes"] = json.loads(q_row["envelopes_json"])
        self.assertEqual(set(q_row["envelopes"].keys()), {"sta-room2"})
        with self.assertRaises(Exception):
            cc.decrypt_question_for_station(q_row, "sta-room1", self.sk1)
        dec2 = cc.decrypt_question_for_station(q_row, "sta-room2", self.sk2)
        self.assertIn("ML-KEM-768", dec2)

    def test_03_supabase_option_a_rewrap_excludes_revoked_stations(self):
        enc_old = cc.encrypt_question_for_recipients(
            {"qid": 1, "topic": "Crypto", "difficulty": "easy", "text": "Cloud exam question secret"},
            {"sta-room1": self.pk1},
        )
        sb = _FakeSupabaseClient({
            "print_stations": [
                {"station_id": "sta-room1", "mlkem_public_key_b64": base64.b64encode(self.pk1).decode("ascii"), "status": "REVOKED"},
                {"station_id": "sta-room2", "mlkem_public_key_b64": base64.b64encode(self.pk2).decode("ascii"), "status": "ACTIVE"},
            ],
            "questions": [{
                "qid": 1,
                "topic": "Crypto",
                "difficulty": "easy",
                "kem_ct": enc_old["kem_ct"],
                "nonce": enc_old["nonce"],
                "aes_ct": enc_old["aes_ct"],
                "algo": enc_old["algo"],
                "aad_version": 2,
                "envelopes_json": json.dumps(enc_old["envelopes"]),
            }],
            "question_envelopes": [],
        })

        res = migrator.migrate_supabase_vault_to_d1b(
            sb,
            authorizer_station_id="sta-room1",
            authorizer_sk=self.sk1,
            verify_sample_fn=lambda sid, _kid: self.sk2 if sid == "sta-room2" else None,
        )
        self.assertEqual(res["status"], "SUCCESS")
        self.assertEqual(res["recipients"], ["sta-room2"])
        updated = sb.store["questions"][0]
        updated["envelopes"] = json.loads(updated["envelopes_json"])
        self.assertEqual(set(updated["envelopes"].keys()), {"sta-room2"})
        self.assertNotEqual(updated["aes_ct"], enc_old["aes_ct"])
        self.assertEqual(
            cc.decrypt_question_for_station(updated, "sta-room2", self.sk2),
            "Cloud exam question secret",
        )
        self.assertEqual(len(sb.store["question_envelopes"]), 1)
        self.assertEqual(sb.store["question_envelopes"][0]["station_id"], "sta-room2")

    def test_04_operator_station_status_and_duplicate_active_station_blocked(self):
        # 1. Newly created operator has station_status == NONE (not ACTIVE station yet)
        users = {u["username"]: u for u in server._db_list_institute_users()}
        self.assertEqual(users["op_room1"]["role"], "PRINT_OPERATOR")
        self.assertEqual(users["op_room1"]["station_status"], "NONE")
        self.assertTrue(users["op_room1"]["is_active"])  # Can still log in to generate keys

        pk1_b64 = base64.b64encode(self.pk1).decode("ascii")
        # 2. COE 1 proposes -> status becomes PENDING_APPROVAL
        r_prop = self.client.post(
            "/api/v1/stations/enroll",
            headers=self.coe1_hdr,
            json={"station_id": "sta-dup-1", "operator_username": "op_room1", "mlkem_public_key_b64": pk1_b64},
        )
        self.assertEqual(r_prop.status_code, 200, r_prop.text)
        fp = r_prop.json()["station"]["fingerprint_sha256"]
        users = {u["username"]: u for u in server._db_list_institute_users()}
        self.assertEqual(users["op_room1"]["station_status"], "PENDING_APPROVAL")

        # 3. COE 2 approves -> station ACTIVE, operator station_status ACTIVE
        r_app = self.client.post(
            "/api/v1/stations/sta-dup-1/approve",
            headers=self.coe2_hdr,
            json={"fingerprint_sha256": fp, "password": "StrongTestPass!2026#9"},
        )
        self.assertEqual(r_app.status_code, 200, r_app.text)
        users = {u["username"]: u for u in server._db_list_institute_users()}
        self.assertEqual(users["op_room1"]["station_status"], "ACTIVE")

        # 4. Re-uploading same ACTIVE station_id must return 409 (must NOT revert to PENDING_APPROVAL)
        r_reprop_id = self.client.post(
            "/api/v1/stations/enroll",
            headers=self.coe1_hdr,
            json={"station_id": "sta-dup-1", "operator_username": "op_room1", "mlkem_public_key_b64": pk1_b64},
        )
        self.assertEqual(r_reprop_id.status_code, 409, r_reprop_id.text)
        self.assertIn("already ACTIVE", r_reprop_id.json()["detail"])

        # 5. Uploading same pub.json under a DIFFERENT station_id must also return 409
        r_reprop_pk = self.client.post(
            "/api/v1/stations/enroll",
            headers=self.coe1_hdr,
            json={"station_id": "sta-dup-other", "operator_username": "op_room2", "mlkem_public_key_b64": pk1_b64},
        )
        self.assertEqual(r_reprop_pk.status_code, 409, r_reprop_pk.text)
        self.assertIn("already enrolled and ACTIVE", r_reprop_pk.json()["detail"])

        # Confirm sta-dup-1 stayed ACTIVE throughout
        st_check = server._db_get_station_by_id("sta-dup-1")
        self.assertEqual(st_check["status"], "ACTIVE")


if __name__ == "__main__":
    unittest.main(verbosity=2)
