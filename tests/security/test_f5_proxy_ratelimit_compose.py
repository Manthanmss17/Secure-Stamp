"""F5 regression tests: CIDR TRUSTED_PROXY_IPS (IPv4/IPv6), Nginx credential-route 429 burst, no worker stub."""

import os
import re
import subprocess
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tests.offline_guard import enforce_offline_env  # noqa: E402

enforce_offline_env()


def _fake_request(peer_host: str, headers: dict, scheme: str = "http"):
    norm_hdrs = {k.lower(): v for k, v in headers.items()}

    class _Hdrs(dict):
        def get(self, key, default=None):
            return super().get(str(key).lower(), default)

    return SimpleNamespace(
        client=SimpleNamespace(host=peer_host),
        headers=_Hdrs(norm_hdrs),
        url=SimpleNamespace(scheme=scheme),
    )


class TestF5ProxyRateLimitCompose(unittest.TestCase):
    def test_trusted_proxy_cidr_ipv4_ipv6_and_fail_closed_when_unset(self):
        from backend.app.core.auth import _is_https_request, _resolve_client_ip

        # Unset -> fail closed: spoofed XFF & XFP ignored
        with patch.dict(os.environ, {"TRUSTED_PROXY_IPS": ""}, clear=False):
            req = _fake_request("172.18.0.5", {"X-Forwarded-For": "127.0.0.1", "X-Forwarded-Proto": "https"})
            self.assertEqual(_resolve_client_ip(req), "172.18.0.5")
            self.assertFalse(_is_https_request(req))

        with patch.dict(os.environ, {"TRUSTED_PROXY_IPS": "172.18.0.0/16, fd00:10::/32"}, clear=False):
            # Inside IPv4 CIDR -> trusts XFF (stripping trusted proxy hops) & XFP
            r_in4 = _fake_request("172.18.0.5", {"X-Forwarded-For": "203.0.113.44, 172.18.0.9", "X-Forwarded-Proto": "https"})
            self.assertEqual(_resolve_client_ip(r_in4), "203.0.113.44")
            self.assertTrue(_is_https_request(r_in4))

            # Outside IPv4 CIDR -> rejects spoofed headers
            r_out4 = _fake_request("198.51.100.7", {"X-Forwarded-For": "127.0.0.1", "X-Forwarded-Proto": "https"})
            self.assertEqual(_resolve_client_ip(r_out4), "198.51.100.7")
            self.assertFalse(_is_https_request(r_out4))

            # Inside IPv6 CIDR -> trusts XFF & XFP
            r_in6 = _fake_request("fd00:10::42", {"X-Forwarded-For": "2001:db8::5, fd00:10::1", "X-Forwarded-Proto": "https"})
            self.assertEqual(_resolve_client_ip(r_in6), "2001:db8::5")
            self.assertTrue(_is_https_request(r_in6))

            # Outside IPv6 CIDR -> rejects spoofed headers
            r_out6 = _fake_request("2001:db8::99", {"X-Forwarded-For": "::1", "X-Forwarded-Proto": "https"})
            self.assertEqual(_resolve_client_ip(r_out6), "2001:db8::99")
            self.assertFalse(_is_https_request(r_out6))

    def test_nginx_conf_covers_all_credential_routes_and_no_sleep_worker(self):
        nginx_text = (ROOT / "deploy" / "nginx.conf").read_text(encoding="utf-8")
        m = re.search(r"location\s+~\s+(\S+)\s*\{\s*limit_req\s+zone=auth_zone", nginx_text)
        self.assertIsNotNone(m, "Missing auth_zone location regex in deploy/nginx.conf")
        pat = re.compile(m.group(1))
        required_routes = [
            "/api/v1/auth/login",
            "/api/v1/auth/institute-admin/login",
            "/api/v1/operator/login",
            "/api/v1/auth/change-password",
            "/api/v1/auth/refresh",
            "/api/v1/operator/station-challenge",
            "/api/v1/admin/stations/enroll",
            "/api/v1/stations/enroll",
            "/api/v1/admin/stations/STA-1/approve",
            "/api/v1/stations/STA-1/approve",
            "/api/v1/admin/stations/STA-1/reject",
            "/api/v1/stations/STA-1/reject",
            "/api/v1/admin/stations/STA-1/revoke",
            "/api/v1/stations/STA-1/revoke",
            "/api/v1/institute-admin/users/alice/reset-password",
        ]
        for route in required_routes:
            self.assertIsNotNone(pat.match(route), f"nginx auth_zone regex {m.group(1)!r} does not cover {route}")

        dc_text = (ROOT / "deploy" / "docker-compose.yml").read_text(encoding="utf-8")
        self.assertNotIn("time.sleep(", dc_text)
        self.assertNotIn("\n  worker:\n", dc_text)

    def test_live_nginx_container_burst_returns_429_on_credential_routes(self):
        if not (os.environ.get("SECURESTAMP_TEST_NGINX") or "").strip():
            self.skipTest("Set SECURESTAMP_TEST_NGINX=1 to verify live nginx 429 rate-limit burst")
        nginx_src = (ROOT / "deploy" / "nginx.conf").read_text(encoding="utf-8")
        # Rewrite proxy_pass to a loopback Nginx upstream so limit_req runs in PREACCESS phase just like prod
        test_conf = re.sub(
            r"proxy_pass\s+http://api:8000;",
            "proxy_pass http://127.0.0.1:8089;",
            nginx_src,
        )
        test_conf = re.sub(r"listen\s+443\s+ssl;\s*http2\s+on;", "listen 8088;", test_conf)
        test_conf = re.sub(r"^\s*ssl_.*$", "", test_conf, flags=re.MULTILINE)
        test_conf += "\nserver {\n    listen 127.0.0.1:8089;\n    location / { return 200 '{\"ok\":true}'; }\n}\n"
        cname = f"ss_f5_nginx_{os.getpid()}"
        with tempfile.TemporaryDirectory() as td:
            conf_path = Path(td) / "default.conf"
            conf_path.write_text(test_conf, encoding="utf-8")
            run_res = subprocess.run(
                [
                    "docker", "run", "-d", "--rm", "--name", cname,
                    "-p", "127.0.0.1:18088:8088",
                    "-v", f"{conf_path}:/etc/nginx/conf.d/default.conf:ro",
                    "nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(run_res.returncode, 0, run_res.stderr)
            try:
                import time
                time.sleep(1.5)
                for route in (
                    "/api/v1/auth/institute-admin/login",
                    "/api/v1/auth/change-password",
                    "/api/v1/auth/refresh",
                    "/api/v1/operator/station-challenge",
                    "/api/v1/admin/stations/enroll",
                    "/api/v1/admin/stations/STA-1/approve",
                ):
                    codes = []
                    for _ in range(10):
                        req = urllib.request.Request(f"http://127.0.0.1:18088{route}", data=b"{}", method="POST")
                        try:
                            with urllib.request.urlopen(req, timeout=3) as resp:
                                codes.append(resp.status)
                        except urllib.error.HTTPError as err:
                            codes.append(err.code)
                    self.assertIn(429, codes, f"Expected 429 burst limit on {route}, got {codes}")
            finally:
                subprocess.run(["docker", "rm", "-f", cname], capture_output=True, check=False)


if __name__ == "__main__":
    unittest.main()
