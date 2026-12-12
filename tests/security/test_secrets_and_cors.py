"""Security tests for S1 (secret separation + PyJWT), S5 (CORS + error handler), S6 (no weak defaults)."""

import base64
import json
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import jwt
from fastapi.testclient import TestClient

import security_config
import server
from fingerprinting import fingerprint_generator

VALID_ENV = {
    "SUPABASE_URL": "",
    "SUPABASE_SERVICE_KEY": "",
    "SUPABASE_ANON_KEY": "",
    "SUPABASE_KEY": "",
    "SESSION_TOKEN_SECRET": "test-session-secret-0123456789abcdef0123456789abcdef",
    "JOB_SIGNING_KEY": "test-job-signing-key-0123456789abcdef0123456789abcdef",
    "AUDIT_SIGNING_KEY": "test-audit-signing-key-0123456789abcdef0123456789abcdef",
    "FINGERPRINT_HMAC_SECRET": "test-fp-hmac-secret-0123456789abcdef0123456789abcdef",
    "SECURESTAMP_ENV": "test",
}


class TestSecretsAndCors(unittest.TestCase):
    def test_boot_validator_rejects_missing_short_default_and_reused_secrets(self):
        with patch.dict(os.environ, VALID_ENV, clear=True):
            security_config.validate_boot_secrets()

        for key in security_config.REQUIRED_SECRET_NAMES:
            bad = dict(VALID_ENV)
            bad[key] = ""
            with patch.dict(os.environ, bad, clear=True):
                with self.assertRaises(RuntimeError):
                    security_config.validate_boot_secrets()

            short = dict(VALID_ENV)
            short[key] = "short-key-under-32-bytes"
            with patch.dict(os.environ, short, clear=True):
                with self.assertRaises(RuntimeError):
                    security_config.validate_boot_secrets()

        burned = dict(VALID_ENV)
        burned["JOB_SIGNING_KEY"] = "securestamp-job-signing-key-dev-secret-32b"
        with patch.dict(os.environ, burned, clear=True):
            with self.assertRaises(RuntimeError):
                security_config.validate_boot_secrets()

        reused = dict(VALID_ENV)
        reused["SESSION_TOKEN_SECRET"] = reused["JOB_SIGNING_KEY"]
        with patch.dict(os.environ, reused, clear=True):
            with self.assertRaises(RuntimeError):
                security_config.validate_boot_secrets()

        weak_admin = dict(VALID_ENV)
        weak_admin["ADMIN_PASSWORD"] = "1234"
        with patch.dict(os.environ, weak_admin, clear=True):
            with self.assertRaises(RuntimeError):
                security_config.validate_boot_secrets()

    def test_lifespan_refuses_boot_without_secrets(self):
        with patch.dict(os.environ, {"SUPABASE_URL": "", "SUPABASE_KEY": ""}, clear=True):
            with self.assertRaises(RuntimeError):
                with TestClient(server.app):
                    pass

    def test_jwt_rejects_alg_none_and_cross_key_forgery(self):
        with patch.dict(os.environ, VALID_ENV, clear=True):
            tok = server.create_role_token("alice", "COE", full_name="Alice")
            claims = server.decode_role_token(tok, expected_roles=("COE",))
            self.assertEqual(claims["username"], "alice")
            self.assertIn("jti", claims)

            # Reject token signed with JOB_SIGNING_KEY instead of SESSION_TOKEN_SECRET
            wrong_tok = jwt.encode(claims, VALID_ENV["JOB_SIGNING_KEY"], algorithm="HS256")
            with self.assertRaises(server.HTTPException) as ctx:
                server.decode_role_token(wrong_tok)
            self.assertEqual(ctx.exception.status_code, 401)

            # Reject alg=none unsigned JWT
            hdr = base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').decode().rstrip("=")
            body = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
            with self.assertRaises(server.HTTPException) as ctx2:
                server.decode_role_token(f"{hdr}.{body}.")
            self.assertEqual(ctx2.exception.status_code, 401)

    def test_fingerprint_secret_does_not_fallback_to_job_key(self):
        no_fp = dict(VALID_ENV)
        no_fp["FINGERPRINT_HMAC_SECRET"] = ""
        with patch.dict(os.environ, no_fp, clear=True):
            with self.assertRaises(RuntimeError):
                fingerprint_generator.get_fingerprint_hmac_secret()

    def test_cors_and_500_handler_hide_details_and_do_not_reflect_origin(self):
        with patch.dict(os.environ, VALID_ENV, clear=True):
            self.assertNotIn("*", security_config.get_cors_allowed_origins())
            client = TestClient(server.app, raise_server_exceptions=False)
            # Call global_exception_handler directly via simulated unhandled exception on /api/v1/health
            with patch.object(server, "_get_cloud_sync_status", side_effect=RuntimeError("SECRET_DB_DSN_LEAK")):
                res = client.get("/api/v1/health", headers={"Origin": "https://evil.example"})
            self.assertEqual(res.status_code, 500)
            body = res.json()
            self.assertEqual(body["detail"], "Internal server error.")
            self.assertIn("request_id", body)
            self.assertNotIn("SECRET_DB_DSN_LEAK", res.text)
            self.assertNotEqual(res.headers.get("access-control-allow-origin"), "https://evil.example")
            self.assertNotEqual(res.headers.get("access-control-allow-origin"), "*")


if __name__ == "__main__":
    unittest.main()
