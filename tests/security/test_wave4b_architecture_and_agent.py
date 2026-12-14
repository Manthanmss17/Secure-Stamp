"""
Wave 4b Architecture, Station Agent Sidecar & WAL Crash-Recovery Tests:
- Canonical /api/v1/... endpoint mirrors & Deprecation headers on legacy aliases
- backend.crypto & backend.app.ingestion canonical imports
- station_agent.wal_journal fsync'd crash-recovery journal & mandatory operator re-verification
- station_agent.service_runner loopback IPC (127.0.0.1, per-launch secret, Origin check, backoff)
- backend.app.workers.job_queue execution & /api/v1/jobs/{task_id} IDOR enforcement
"""

import json
import os
import threading
import unittest
import urllib.error
import urllib.request

from tests.offline_guard import enforce_offline_env, isolated_storage_context

enforce_offline_env()

from fastapi.testclient import TestClient  # noqa: E402
import server as _srv  # noqa: E402
from backend.app import main as backend_main  # noqa: E402
from backend.app.ingestion import dedup, ocr, vault_writer  # noqa: E402
from backend.app.workers import job_queue  # noqa: E402
from backend.crypto import crypto_core, job_spec  # noqa: E402
from scripts import verify_route_auth  # noqa: E402
from station_agent import service_runner, wal_journal  # noqa: E402


class TestWave4bArchitectureAndAgent(unittest.TestCase):
    def test_canonical_v1_mirrors_and_package_facades(self):
        self.assertTrue(hasattr(crypto_core, "mlkem_keygen"))
        self.assertTrue(hasattr(job_spec, "compute_job_hmac"))
        self.assertTrue(hasattr(ocr, "validate_glm_endpoint_url"))
        self.assertTrue(hasattr(dedup, "scan_duplicates"))
        self.assertTrue(hasattr(vault_writer, "VAULT_DB_PATH"))
        self.assertEqual(verify_route_auth.check_all_routes(), 0)

        with isolated_storage_context():
            _srv._ensure_rbac_sqlite_tables()
            _srv._db_upsert_institute_user({
                "username": "coe_v1",
                "full_name": "COE V1",
                "role": "COE",
                "department_code": "EXAM_CELL",
                "password_hash": _srv.hash_operator_password("StrongCoePass!2026"),
                "is_active": True,
                "token_version": 1,
            })
            coe_tok = _srv.create_role_token("coe_v1", "COE", token_version=1)
            client = TestClient(backend_main.app)

            r_v1 = client.get("/api/v1/admin/operators", headers={"Authorization": f"Bearer {coe_tok}"})
            self.assertEqual(r_v1.status_code, 200)
            self.assertNotIn("Deprecation", r_v1.headers)

            r_legacy = client.get("/admin/operators", headers={"Authorization": f"Bearer {coe_tok}"})
            self.assertEqual(r_legacy.status_code, 200)
            self.assertEqual(r_legacy.headers.get("Deprecation"), "true")

            # Unauthenticated /api/v1/forensics/history still enforces 401
            self.assertEqual(client.get("/api/v1/forensics/history").status_code, 401)

    def test_wal_crash_recovery_journal_and_reverification(self):
        with isolated_storage_context() as tmpdir:
            wal_file = os.path.join(tmpdir, "station_wal.jsonl")
            j1 = wal_journal.WALJournal(wal_path=wal_file)
            j1.begin_operation("OP-1", job_id="JOB-WAL-1", batch_id="B-1", copies_requested=10, station_id="STA-1")
            j1.checkpoint_copy("OP-1", 4)

            # Simulate abnormal process crash -> new instance sees incomplete op
            j2 = wal_journal.WALJournal(wal_path=wal_file)
            incomplete = j2.list_incomplete_operations()
            self.assertEqual(len(incomplete), 1)
            self.assertEqual(incomplete[0]["copies_confirmed"], 4)
            with self.assertRaises(wal_journal.CrashRecoveryReverificationRequired):
                j2.assert_clean_or_reverified(operator_reverified=False)

            j2.mark_operator_reverified("OP-1", "op_alpha")
            j2.assert_clean_or_reverified(operator_reverified=False)
            self.assertEqual(j2.list_incomplete_operations(), [])

    def test_sidecar_ipc_security_and_backoff(self):
        with isolated_storage_context() as tmpdir:
            wal_file = os.path.join(tmpdir, "sidecar_wal.jsonl")
            srv, secret, port = service_runner.create_sidecar_server(port=0, wal_path=wal_file)
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                base = f"http://127.0.0.1:{port}"
                # Bad token -> 401
                req_bad = urllib.request.Request(f"{base}/health", headers={"X-Sidecar-Token": "wrong"})
                with self.assertRaises(urllib.error.HTTPError) as ctx1:
                    urllib.request.urlopen(req_bad, timeout=3)
                self.assertEqual(ctx1.exception.code, 401)

                # Bad Origin -> 403
                req_evil = urllib.request.Request(
                    f"{base}/health",
                    headers={"X-Sidecar-Token": secret, "Origin": "https://evil.example"},
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx2:
                    urllib.request.urlopen(req_evil, timeout=3)
                self.assertEqual(ctx2.exception.code, 403)

                # Valid Tauri origin + token -> 200
                req_ok = urllib.request.Request(
                    f"{base}/health",
                    headers={"X-Sidecar-Token": secret, "Origin": "tauri://localhost"},
                )
                with urllib.request.urlopen(req_ok, timeout=3) as resp:
                    self.assertEqual(resp.status, 200)
                    data = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(data["status"], "ONLINE")
            finally:
                srv.shutdown()
                srv.server_close()

        # Exponential crash-loop backoff supervisor test
        sleeps = []
        attempts = {"n": 0}

        def _flaky():
            attempts["n"] += 1
            if attempts["n"] <= 3:
                raise RuntimeError("boom")

        restarts = service_runner.run_with_crash_backoff(
            _flaky,
            min_backoff=1.0,
            max_backoff=4.0,
            sleep_fn=lambda s: sleeps.append(s),
        )
        self.assertEqual(restarts, 3)
        self.assertEqual(sleeps, [1.0, 2.0, 4.0])

    def test_background_worker_queue_and_idor(self):
        with isolated_storage_context() as tmpdir:
            db_path = os.path.join(tmpdir, "vault.db")
            _srv.VAULT_DB_PATH = db_path
            _srv._ensure_rbac_sqlite_tables()
            _srv._db_upsert_institute_user({
                "username": "t_owner",
                "full_name": "Owner",
                "role": "TEACHER",
                "department_code": "IT",
                "password_hash": _srv.hash_operator_password("StrongTeacherPass!1"),
                "is_active": True,
                "token_version": 1,
            })
            _srv._db_upsert_institute_user({
                "username": "t_other",
                "full_name": "Other",
                "role": "TEACHER",
                "department_code": "IT",
                "password_hash": _srv.hash_operator_password("StrongTeacherPass!1"),
                "is_active": True,
                "token_version": 1,
            })

            done_ev = threading.Event()

            def _job(x: int) -> dict:
                done_ev.set()
                return {"sum": x + 1}

            tid = job_queue.submit_background_task("OCR", _job, 41, owner_username="t_owner", db_path=db_path)
            self.assertTrue(done_ev.wait(timeout=3.0))

            tok_owner = _srv.create_role_token("t_owner", "TEACHER", token_version=1)
            tok_other = _srv.create_role_token("t_other", "TEACHER", token_version=1)
            client = TestClient(backend_main.app)

            self.assertEqual(
                client.get(f"/api/v1/jobs/{tid}", headers={"Authorization": f"Bearer {tok_other}"}).status_code,
                403,
            )
            r_ok = client.get(f"/api/v1/jobs/{tid}", headers={"Authorization": f"Bearer {tok_owner}"})
            self.assertEqual(r_ok.status_code, 200)

    def test_cloud_station_isolation_and_no_hardware_imports(self):
        import ast
        import sys
        from pathlib import Path
        from station_agent import api as station_api

        # 1. Static AST guarantee: NO file inside backend/ imports station_agent or edge_node
        for py_file in Path("backend").rglob("*.py"):
            tree = ast.parse(py_file.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertNotIn(top, ("station_agent", "edge_node"), f"{py_file} imports {alias.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    self.assertNotIn(top, ("station_agent", "edge_node"), f"{py_file} imports from {node.module}")

        # 2. Cloud app returns 404 on every station hardware/printing route; station_app exposes them cleanly
        cloud_client = TestClient(backend_main.app)
        hw_checks = [
            ("GET", "/api/v1/operator/printers"),
            ("GET", "/api/v1/operator/readiness"),
            ("POST", "/api/v1/operator/free-ram"),
            ("POST", "/api/v1/operator/stop-apps"),
            ("POST", "/api/v1/operator/printers/flush-dram"),
            ("POST", "/api/v1/operator/jobs/JOB-X/preflight"),
            ("POST", "/api/v1/operator/jobs/JOB-X/print"),
            ("POST", "/api/v1/operator/jobs/JOB-X/resume"),
            ("POST", "/api/v1/operator/jobs/JOB-X/reprint-jammed"),
            ("POST", "/api/v1/operator/jobs/JOB-X/abort"),
        ]
        for method, path in hw_checks:
            r_cloud = cloud_client.request(method, path)
            self.assertEqual(r_cloud.status_code, 404, f"Expected 404 on cloud for {method} {path}, got {r_cloud.status_code}")

        station_client = TestClient(station_api.station_app)
        for method, path in hw_checks:
            r_st = station_client.request(method, path)
            self.assertEqual(r_st.status_code, 401, f"Expected 401 on station unauth for {method} {path}, got {r_st.status_code}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
