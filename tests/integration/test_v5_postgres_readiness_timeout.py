"""Integration/unit tests for V5 bounded Postgres timeouts & fast fail-closed readiness (TDD first)."""

import os
import socket
import threading
import time
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

os.environ.setdefault("SECURESTAMP_ENV", "test")
os.environ.setdefault("SESSION_TOKEN_SECRET", "v5_test_session_secret_32_bytes_minimum_value!!")

from backend.app import main as backend_main
from backend.app.core import database as db_mod


class TestV5PostgresReadinessTimeout(unittest.TestCase):
    def tearDown(self):
        # Reset cached pool so subsequent offline SQLite tests remain clean
        if getattr(db_mod, "_PG_POOL", None) is not None:
            try:
                db_mod._PG_POOL.close()
            except Exception:
                pass
            db_mod._PG_POOL = None
            db_mod._PG_POOL_DSN = ""

    def test_postgres_pool_sets_bounded_timeouts_and_tcp_keepalives(self):
        captured = {}

        class FakePool:
            def __init__(self, *args, **kwargs):
                captured["args"] = args
                captured["kwargs"] = kwargs

            def close(self):
                pass

        with (
            patch.dict(
                os.environ,
                {
                    "DATABASE_URL": "postgresql://u:p@127.0.0.1:59999/fake",
                    "PG_CONNECT_TIMEOUT": "3",
                    "PG_POOL_TIMEOUT": "2.5",
                    "PG_KEEPALIVES_IDLE": "5",
                    "PG_KEEPALIVES_INTERVAL": "2",
                    "PG_KEEPALIVES_COUNT": "2",
                },
            ),
            patch("psycopg_pool.ConnectionPool", side_effect=FakePool),
        ):
            pool = db_mod.get_postgres_pool()
            self.assertIsNotNone(pool)

        kw = captured["kwargs"]
        self.assertLessEqual(float(kw["timeout"]), 5.0)
        self.assertLessEqual(float(kw["reconnect_timeout"]), 15.0)
        conn_kw = kw.get("kwargs") or {}
        self.assertEqual(int(conn_kw["connect_timeout"]), 3)
        self.assertEqual(int(conn_kw["keepalives"]), 1)
        self.assertEqual(int(conn_kw["keepalives_idle"]), 5)
        self.assertEqual(int(conn_kw["keepalives_interval"]), 2)
        self.assertEqual(int(conn_kw["keepalives_count"]), 2)

    def test_readiness_fails_closed_within_timeout_on_partitioned_blackhole_postgres(self):
        # Bind a local socket that accepts TCP connections and silently drops/holds
        # responses (simulates a network partition after TCP SYN or stalled DB).
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(4)
        port = srv.getsockname()[1]
        accepted = []
        stop_flag = threading.Event()

        def _blackhole_accept():
            srv.settimeout(0.2)
            while not stop_flag.is_set():
                try:
                    c, _ = srv.accept()
                    accepted.append(c)
                except socket.timeout:
                    continue
                except OSError:
                    break

        t = threading.Thread(target=_blackhole_accept, daemon=True)
        t.start()
        try:
            client = TestClient(backend_main.app, raise_server_exceptions=False)
            with (
                patch.dict(
                    os.environ,
                    {
                        "DATABASE_URL": f"postgresql://u:p@127.0.0.1:{port}/partitioned",
                        "PG_CONNECT_TIMEOUT": "1",
                        "PG_POOL_TIMEOUT": "1.0",
                        "PG_READINESS_TIMEOUT": "1.5",
                    },
                ),
                patch("backend.app.api.v1.health._sec_cfg.validate_boot_secrets", return_value=None),
            ):
                t0 = time.monotonic()
                resp = client.get("/api/v1/health/ready")
                elapsed = time.monotonic() - t0
                self.assertEqual(resp.status_code, 503, resp.text)
                self.assertLess(elapsed, 4.5, f"/health/ready blocked too long ({elapsed:.2f}s)")
        finally:
            stop_flag.set()
            srv.close()
            for c in accepted:
                try:
                    c.close()
                except Exception:
                    pass
            t.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
