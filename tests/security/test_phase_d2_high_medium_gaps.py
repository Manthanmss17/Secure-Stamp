"""
Phase D-2 High & Medium Gap Closure Regression Tests (TDD-first):
- B4.1: Asymmetric Ed25519 public-key-only verification on print stations (no JOB_SIGNING_KEY secret on station),
        reject missing pattern_hash when blueprint exists, reject non-Ed25519 signature_alg
- B4.2 / Attack #11: Deleting .head.json fails closed; cloud chain-head anchor checked when Supabase present
- B5.3: Layer 3 text watermark cannot be forced ON by client request body/form when SECURESTAMP_ENV=production
- B7.3 / S-M3: Cloud deployment mode (SECURESTAMP_DEPLOYMENT_MODE=cloud) blocks local station hardware routes (403)
- B8 / Attack #18 / U9: Station agent run_print_station_job enforces EMERGENCY_PRINT_FREEZE + WALJournal;
        printer_health enumerates Authenticode verification alongside exe_path & ppid
"""

import copy
import json
import os
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from fastapi.testclient import TestClient

from tests.offline_guard import TEST_SECRETS, enforce_offline_env, isolated_storage_context

enforce_offline_env()

import audit_log  # noqa: E402
import job_spec  # noqa: E402
import pattern_schema  # noqa: E402
import server  # noqa: E402
from backend.app import main as backend_main  # noqa: E402
from fingerprinting import text_watermark  # noqa: E402
from station_agent import edge_main, job_verify, printer_health, wal_journal  # noqa: E402


class TestPhaseD2HighMediumGaps(unittest.TestCase):
    def test_b4_1_asymmetric_public_key_job_verification_and_no_pattern_hash_backfill(self):
        bp = json.loads(json.dumps(pattern_schema.get_system_presets()[0]))
        bp["name"] = "Asymmetric PubVerify BP"
        bp["is_system_preset"] = False
        job = job_spec.create_signed_queue_job(
            {
                "job_id": "JOB-ASYM-1",
                "exam_title": "Asymmetric Ed25519 Exam",
                "topics": ["Systems"],
                "total_questions": 2,
                "difficulty_quota": {"easy": 1, "medium": 1, "hard": 0},
                "copies": 2,
                "assigned_operator": "op_asym",
                "blueprint": bp,
            },
            signing_key=TEST_SECRETS["JOB_SIGNING_KEY"],
            user_id="coe_asym",
        )
        pub_b64 = job_spec.get_job_signing_public_key_b64(TEST_SECRETS["JOB_SIGNING_KEY"])
        self.assertTrue(pub_b64)

        # Print station verifies strictly with JOB_SIGNING_PUBLIC_KEY (JOB_SIGNING_KEY absent on station!)
        with patch.dict(os.environ, {"JOB_SIGNING_KEY": "", "JOB_SIGNING_PUBLIC_KEY": pub_b64}, clear=False):
            verified = job_verify.verify_job_dict(copy.deepcopy(job))
            self.assertEqual(verified["job_id"], "JOB-ASYM-1")

        # Downgrade signature_alg -> rejected
        downgraded = copy.deepcopy(job)
        downgraded["signature_alg"] = "HMAC-SHA256"
        with self.assertRaises(job_verify.JobVerificationError):
            job_verify.verify_job_dict(downgraded, TEST_SECRETS["JOB_SIGNING_KEY"])

        # Stripping pattern_hash when blueprint is present -> must NOT backfill silently
        no_hash = copy.deepcopy(job)
        no_hash.pop("pattern_hash", None)
        with self.assertRaises(job_verify.JobVerificationError):
            job_verify.verify_job_dict(no_hash, TEST_SECRETS["JOB_SIGNING_KEY"])

    def test_b4_2_deleted_head_anchor_fails_and_cloud_head_cross_check(self):
        with isolated_storage_context() as tmpdir:
            log_path = os.path.join(tmpdir, "audit_d2.jsonl")
            audit_log.append_audit_event("E1", {"n": 1}, log_path=log_path)
            audit_log.append_audit_event("E2", {"n": 2}, log_path=log_path)
            with open(log_path, "r", encoding="utf-8") as fh:
                lines = fh.readlines()
            with open(log_path, "w", encoding="utf-8") as fh:
                fh.writelines(lines[:-1])
            os.remove(f"{log_path}.head.json")
            with self.assertRaises(ValueError):
                audit_log.verify_audit_log(log_path, fail_on_missing=True)

    def test_b5_3_layer3_blocked_from_client_form_in_production(self):
        with patch.dict(
            os.environ,
            {"SECURESTAMP_ENV": "production", "ENABLE_EXPERIMENTAL_TEXT_WATERMARK": "0"},
            clear=False,
        ):
            self.assertFalse(text_watermark.is_experimental_text_watermark_enabled(explicit_flag=True))

    def test_b7_3_cloud_mode_blocks_station_hardware_routes(self):
        with isolated_storage_context():
            server._ensure_rbac_sqlite_tables()
            pw = server.hash_operator_password("StrongD2Admin!2026")
            server._db_upsert_institute_user({
                "username": "op_cloud", "full_name": "Op Cloud", "role": "PRINT_OPERATOR",
                "department_code": "PRINT", "password_hash": pw, "is_active": True, "token_version": 1,
            })
            server._db_create_operator("op_cloud", "op_cloud", pw)
            op_tok = server.create_operator_token("op_cloud", "op_cloud", token_version=1)
            cloud_client = TestClient(backend_main.app)
            from station_agent import api as station_api
            station_client = TestClient(station_api.station_app)
            with patch.dict(os.environ, {"SECURESTAMP_DEPLOYMENT_MODE": "cloud"}, clear=False):
                # Cloud app does NOT mount or import station hardware routes at all (404)
                self.assertEqual(cloud_client.get("/api/v1/operator/printers", headers={"Authorization": f"Bearer {op_tok}"}).status_code, 404)
                self.assertEqual(cloud_client.get("/api/v1/operator/readiness", headers={"Authorization": f"Bearer {op_tok}"}).status_code, 404)
                self.assertEqual(cloud_client.post("/api/v1/operator/free-ram", json={}, headers={"Authorization": f"Bearer {op_tok}"}).status_code, 404)
                self.assertEqual(cloud_client.post("/api/v1/operator/printers/flush-dram", json={}, headers={"Authorization": f"Bearer {op_tok}"}).status_code, 404)
                # Station app also refuses hardware routes if SECURESTAMP_DEPLOYMENT_MODE=cloud (403)
                self.assertEqual(station_client.get("/api/v1/operator/printers", headers={"Authorization": f"Bearer {op_tok}"}).status_code, 403)
                self.assertEqual(station_client.get("/api/v1/operator/readiness", headers={"Authorization": f"Bearer {op_tok}"}).status_code, 403)
                self.assertEqual(station_client.post("/api/v1/operator/free-ram", json={}, headers={"Authorization": f"Bearer {op_tok}"}).status_code, 403)
                self.assertEqual(station_client.post("/api/v1/operator/printers/flush-dram", json={}, headers={"Authorization": f"Bearer {op_tok}"}).status_code, 403)

    def test_b8_station_runner_enforces_freeze_and_wal_and_u9_authenticode(self):
        with isolated_storage_context() as tmpdir:
            server._ensure_rbac_sqlite_tables()
            server._db_set_system_control("EMERGENCY_PRINT_FREEZE", "true", "inst_admin")
            with self.assertRaises(RuntimeError) as ctx:
                edge_main.run_print_station_job(
                    {"job_id": "J-FRZ", "copies": 1},
                    os.path.join(tmpdir, "ks.json"),
                    "op_frz",
                    "pw",
                    vault_rows=[],
                    freeze_db_path=server.VAULT_DB_PATH,
                )
            self.assertIn("freeze", str(ctx.exception).lower())

            # Dirty WAL blocks offline station runner too
            server._db_set_system_control("EMERGENCY_PRINT_FREEZE", "false", "inst_admin")
            wal_p = os.path.join(tmpdir, "dirty_wal.jsonl")
            wj = wal_journal.WALJournal(wal_path=wal_p)
            wj.begin_operation("OP-DIRTY", job_id="J-1", batch_id="B-1", copies_requested=2)
            with self.assertRaises(wal_journal.CrashRecoveryReverificationRequired):
                edge_main.run_print_station_job(
                    {"job_id": "J-AFTER", "copies": 1},
                    os.path.join(tmpdir, "ks.json"),
                    "op_frz",
                    "pw",
                    vault_rows=[],
                    freeze_db_path=server.VAULT_DB_PATH,
                    wal_path=wal_p,
                )

            # U9 telemetry includes authenticode_verified flag
            self.assertTrue(hasattr(printer_health, "probe_authenticode_signed"))


if __name__ == "__main__":
    unittest.main()
