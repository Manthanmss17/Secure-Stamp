"""
F7 Mutation-Survivor Closure & Parameterized Route Traversal Regression Tests.

Closes every previously surviving or un-killed mutation probe:
- S8: Fresh-JTI stale token_version enforcement (role users & operators-only fallback)
- F-01: Unnormalized raw_path dot-segment guard, _INVESTIGATION_ID_RE validation,
  and '.', '..', '%2e%2e', and absolute path checks across every parameterized route
- J-01: Valid Ed25519 signature + mismatched pattern_hash detection in job_verify
- U9: Masquerading system binary blocked purely by _is_trusted_windows_system_path
  even when probe_authenticode_signed returns None or True
"""

import asyncio
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from tests.offline_guard import TEST_SECRETS, enforce_offline_env, isolated_storage_context

enforce_offline_env()

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import backend.app.main as backend_main  # noqa: E402
from backend.app.core import runtime as rt  # noqa: E402
from backend.app.core.database import connect_sqlite  # noqa: E402
import job_spec  # noqa: E402
import pattern_schema  # noqa: E402
import scripts.verify_route_auth as vra  # noqa: E402
import server  # noqa: E402
from fingerprinting import fingerprint_registry  # noqa: E402
from station_agent import api as station_api  # noqa: E402
from station_agent import job_verify  # noqa: E402
from station_agent import printer_health  # noqa: E402


async def _raw_asgi_get_status(app, raw_path: bytes, path: str | None = None, method: str = "GET", headers=None):
    """Invoke an ASGI app directly without httpx URL dot-segment normalization."""
    scope = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.3"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path if path is not None else raw_path.decode("latin-1"),
        "raw_path": raw_path,
        "query_string": b"",
        "root_path": "",
        "headers": [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in (headers or [])],
        "client": ("127.0.0.1", 55000),
        "server": ("testserver", 80),
    }
    sent = []

    async def _receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def _send(msg):
        sent.append(msg)

    await app(scope, _receive, _send)
    start = next(m for m in sent if m["type"] == "http.response.start")
    body = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
    return start["status"], body


class TestF7MutationHardening(unittest.TestCase):
    def test_s8_stale_token_version_with_fresh_jti_rejected_for_users_and_operators(self):
        with isolated_storage_context():
            server._ensure_rbac_sqlite_tables()
            pw = server.hash_operator_password("StrongF7AuthPass!2026")
            server._db_upsert_institute_user(
                {
                    "username": "coe_s8",
                    "full_name": "COE S8",
                    "role": "COE",
                    "department_code": "EXAM",
                    "password_hash": pw,
                    "is_active": True,
                    "token_version": 3,
                }
            )
            server._db_create_operator("op_s8_legacy", "Legacy Op S8", pw)
            # Bump print_operators.token_version directly without an institute_users row
            conn = connect_sqlite(rt.VAULT_DB_PATH)
            try:
                conn.execute("UPDATE print_operators SET token_version = 4 WHERE username = 'op_s8_legacy'")
                conn.commit()
            finally:
                conn.close()

            client = TestClient(backend_main.app)
            # Mint fresh JTIs carrying stale token_version (1 < 3) so only token_version check catches them
            stale_coe = server.create_role_token("coe_s8", "COE", token_version=1)
            r_coe = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {stale_coe}"})
            self.assertEqual(r_coe.status_code, 401, r_coe.text)

            fresh_coe = server.create_role_token("coe_s8", "COE", token_version=3)
            r_ok = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {fresh_coe}"})
            self.assertEqual(r_ok.status_code, 200, r_ok.text)

            stale_op = server.create_operator_token("op_s8_legacy", "Legacy Op S8", token_version=1)
            r_op = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {stale_op}"})
            self.assertEqual(r_op.status_code, 401, r_op.text)

            fresh_op = server.create_operator_token("op_s8_legacy", "Legacy Op S8", token_version=4)
            r_op_ok = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {fresh_op}"})
            self.assertEqual(r_op_ok.status_code, 200, r_op_ok.text)

    def test_f01_middleware_raw_path_and_forensics_regex_reject_traversal(self):
        with isolated_storage_context():
            server._ensure_rbac_sqlite_tables()
            pw = server.hash_operator_password("StrongF7AuthPass!2026")
            server._db_upsert_institute_user(
                {
                    "username": "coe_f01",
                    "full_name": "COE F01",
                    "role": "COE",
                    "department_code": "EXAM",
                    "password_hash": pw,
                    "is_active": True,
                    "token_version": 1,
                }
            )
            coe_tok = server.create_role_token("coe_f01", "COE", token_version=1)

            # 1) Unnormalized raw_path dot-segments must be rejected at middleware layer (400 before auth/routing)
            for raw in (
                b"/api/forensics/.",
                b"/api/forensics/..",
                b"/api/v1/forensics/.",
                b"/api/v1/forensics/..",
                b"/api/v1/forensics/%2e%2e",
                b"/api/forensics/%252e%252e",
            ):
                status, body = asyncio.run(
                    _raw_asgi_get_status(backend_main.app, raw, path=raw.decode("latin-1"), method="DELETE")
                )
                self.assertEqual(status, 400, (raw, status, body))
                self.assertIn(b"Invalid path segment", body)

            # 2) Encoded / non-matching investigation_ids reach _validate_investigation_id_param -> exact 400 (never 500)
            client = TestClient(backend_main.app)
            hdr = {"Authorization": f"Bearer {coe_tok}"}
            with tempfile.TemporaryDirectory() as storage_td:
                outside_canary = Path(storage_td) / "outside.txt"
                outside_canary.write_text("safe", encoding="utf-8")
                inv_dir = Path(storage_td) / "forensics"
                inv_dir.mkdir()
                with patch.object(fingerprint_registry, "LOCAL_FORENSIC_STORAGE_DIR", str(inv_dir)):
                    for bad in ("INV-BAD", "inv-aabbcc112233", "C%3A%5CWindows%5Cwin.ini", "%2e%2e", "%2e"):
                        for prefix in ("/api/forensics/", "/api/v1/forensics/"):
                            r_del = client.delete(f"{prefix}{bad}", headers=hdr)
                            self.assertEqual(r_del.status_code, 400, (prefix, bad, r_del.status_code, r_del.text))
                            r_get = client.get(f"{prefix}{bad}", headers=hdr)
                            self.assertEqual(r_get.status_code, 400, (prefix, bad, r_get.status_code, r_get.text))
                    self.assertTrue(outside_canary.exists())

    def test_f01_all_parameterized_routes_reject_dots_encoded_dots_and_absolute_paths(self):
        """Send '.', '..', '%2e%2e', and absolute paths to every id-taking route in Cloud + Station."""
        with isolated_storage_context():
            server._ensure_rbac_sqlite_tables()
            pw = server.hash_operator_password("StrongF7AuthPass!2026")
            for uname, role, dept in (
                ("ia_routes", "INSTITUTE_ADMIN", "ADM"),
                ("coe_routes", "COE", "EXM"),
                ("op_routes", "PRINT_OPERATOR", "PRINT"),
            ):
                server._db_upsert_institute_user(
                    {
                        "username": uname,
                        "full_name": uname,
                        "role": role,
                        "department_code": dept,
                        "password_hash": pw,
                        "is_active": True,
                        "token_version": 1,
                    }
                )
            server._db_create_operator("op_routes", "Op Routes", pw)
            ia_tok = server.create_role_token("ia_routes", "INSTITUTE_ADMIN", token_version=1)
            coe_tok = server.create_role_token("coe_routes", "COE", token_version=1)
            op_tok = server.create_operator_token("op_routes", "Op Routes", token_version=1)

            cloud_client = TestClient(backend_main.app, raise_server_exceptions=False)
            station_client = TestClient(station_api.station_app, raise_server_exceptions=False)
            payloads = [
                ".",
                "..",
                "%2e%2e",
                "%2Fetc%2Fpasswd",
                "C%3A%5CWindows%5Cwin.ini",
                "/etc/passwd",
                r"C:\Windows\win.ini",
            ]

            cloud_routes = [r for r in vra._iter_api_routes(backend_main.app.routes) if r.param_convertors]
            station_routes = [r for r in vra._iter_api_routes(station_api.station_app.routes) if r.param_convertors]
            self.assertGreaterEqual(len(cloud_routes), 35)
            self.assertGreaterEqual(len(station_routes), 5)

            for rt in cloud_routes:
                meth = sorted(rt.methods - {"HEAD", "OPTIONS"})[0]
                if "institute-admin" in rt.path or "stations" in rt.path:
                    tok = ia_tok
                elif "operator/" in rt.path:
                    tok = op_tok
                else:
                    tok = coe_tok
                hdr = {"Authorization": f"Bearer {tok}"}

                for pay in payloads:
                    # Unencoded '.' at end of GET /api/{,v1/}fingerprints/{id} normalizes to list collection under HTTP client;
                    # verify unnormalized '.' directly via ASGI instead of letting httpx rewrite the path.
                    if pay in (".", "..") and rt.path in (
                        "/api/fingerprints/{fingerprint_id}",
                        "/api/v1/fingerprints/{fingerprint_id}",
                    ):
                        raw_url = re.sub(r"\{[^}]+\}", lambda _m, p=pay: p, rt.path)
                        st, _ = asyncio.run(
                            _raw_asgi_get_status(
                                backend_main.app,
                                raw_url.encode("latin-1"),
                                path=raw_url,
                                method=meth,
                                headers=[("Authorization", f"Bearer {tok}")],
                            )
                        )
                        self.assertIn(st, (400, 403, 404, 422), (meth, rt.path, pay, st))
                        continue

                    url = re.sub(r"\{[^}]+\}", lambda _m, p=pay: p, rt.path)
                    res = cloud_client.request(meth, url, headers=hdr, json={})
                    self.assertLess(res.status_code, 500, (meth, rt.path, pay, res.status_code, res.text))
                    self.assertIn(
                        res.status_code,
                        (400, 403, 404, 405, 422),
                        f"Unexpected {res.status_code} on {meth} {rt.path} with {pay!r}: {res.text[:120]}",
                    )

            for rt in station_routes:
                meth = sorted(rt.methods - {"HEAD", "OPTIONS"})[0]
                hdr = {"Authorization": f"Bearer {op_tok}"}
                for pay in payloads:
                    url = re.sub(r"\{[^}]+\}", lambda _m, p=pay: p, rt.path)
                    res = station_client.request(meth, url, headers=hdr, json={})
                    self.assertLess(res.status_code, 500, (meth, rt.path, pay, res.status_code, res.text))
                    self.assertIn(
                        res.status_code,
                        (400, 403, 404, 405, 422),
                        f"Unexpected {res.status_code} on station {meth} {rt.path} with {pay!r}: {res.text[:120]}",
                    )

    def test_j01_signed_job_with_mismatched_pattern_hash_rejected(self):
        bp = json.loads(json.dumps(pattern_schema.get_system_presets()[0]))
        bp["name"] = "F7 J01 Blueprint"
        bp["is_system_preset"] = False
        bp = pattern_schema.normalize_blueprint_payload(bp, subject="Algorithms")
        job = job_spec.create_signed_queue_job(
            {
                "exam_title": "Algo Finals",
                "topics": ["Algorithms"],
                "total_questions": 2,
                "difficulty_quota": {"easy": 1, "medium": 1, "hard": 0},
                "copies": 2,
                "blueprint": bp,
            },
            signing_key=TEST_SECRETS["JOB_SIGNING_KEY"],
            user_id="coe_j01",
        )
        # Primary J-01 gate (job_spec.verify_job_hmac): even with a matching Ed25519 signature over
        # forged pattern_hash, verify_job_hmac & verify_job_dict must reject pattern_hash mismatch.
        forged_signed = dict(job)
        forged_signed["pattern_hash"] = "0" * 64
        forged_signed["signature"] = job_spec.compute_job_hmac(forged_signed, TEST_SECRETS["JOB_SIGNING_KEY"])
        self.assertFalse(job_spec.verify_job_hmac(forged_signed, TEST_SECRETS["JOB_SIGNING_KEY"]))
        with self.assertRaises(job_verify.JobVerificationError):
            job_verify.verify_job_dict(forged_signed, TEST_SECRETS["JOB_SIGNING_KEY"])

        # Defense-in-depth gate (station_agent.job_verify): even if verify_job_hmac passed,
        # job_verify.verify_job_dict must independently reject mismatched pattern_hash.
        with patch.object(job_spec, "verify_job_hmac", return_value=True):
            with self.assertRaises(job_verify.JobVerificationError) as ctx:
                job_verify.verify_job_dict(forged_signed, TEST_SECRETS["JOB_SIGNING_KEY"])
            self.assertIn("pattern_hash", str(ctx.exception))

    def test_u9_masquerading_system_binary_blocked_by_trusted_path_when_sig_unknown_or_signed(self):
        fake_spoolsv = r"C:\Users\operator\AppData\Local\Temp\spoolsv.exe"
        mock_procs = [
            {
                "pid": 7788,
                "ppid": 4,
                "name": "spoolsv.exe",
                "exe_path": fake_spoolsv,
                "memory_mb": 30.0,
            }
        ]
        for sig_state in (None, True):
            with (
                patch.object(printer_health, "_enumerate_processes", return_value=mock_procs),
                patch.object(printer_health, "_is_remote_desktop_session", return_value=False),
                patch.object(printer_health, "probe_authenticode_signed", return_value=sig_state),
                patch.object(printer_health, "_query_memory_status", return_value=(4096.0, 8192.0, 50.0)),
                patch.object(printer_health, "check_workspace_integrity", return_value={"status": "PASS", "summary": "OK"}),
                patch.object(
                    printer_health,
                    "check_printer_hardware",
                    return_value={
                        "spooler": {"status": "PASS", "summary": "OK"},
                        "paper": {"status": "PASS", "summary": "OK", "mode": "AUTO"},
                        "toner": {"status": "PASS", "summary": "OK", "mode": "AUTO"},
                        "transport": {"kind": "USB"},
                    },
                ),
            ):
                bg = printer_health.scan_background_apps()
                self.assertEqual(bg["status"], "BLOCK")
                self.assertTrue(bg.get("untrusted_processes"))
                self.assertFalse(bg["untrusted_processes"][0]["trusted_path"])
                readiness = printer_health.evaluate_station_readiness(printer_name="ExamPrinter")
                self.assertFalse(readiness["overall_ready"])


if __name__ == "__main__":
    unittest.main()
