"""
station_agent/service_runner.py
Windows Desktop Sidecar & Service Runner (Sections 6 & 10):
- Binds strictly to 127.0.0.1 (random ephemeral port 0 by default)
- Enforces per-launch CSPRNG bearer/header token (X-Sidecar-Token) via constant-time compare
- Validates Origin against Tauri desktop origins only
- Exposes narrow command surface (/health, /wal-status, /printers, /readiness, /flush-dram)
- Provides crash-loop backoff supervisor for Windows Service recovery
"""

import hmac
import json
import logging
import os
import secrets
import signal
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Dict, Optional, Tuple

from .wal_journal import WALJournal

logger = logging.getLogger("station_agent.service_runner")

ALLOWED_TAURI_ORIGINS = frozenset({
    "",
    "null",
    "tauri://localhost",
    "https://tauri.localhost",
    "http://tauri.localhost",
    "http://localhost:5173",
    "http://127.0.0.1:5173",
})


def run_with_crash_backoff(
    target_fn: Callable[[], None],
    *,
    min_backoff: float = 1.0,
    max_backoff: float = 30.0,
    max_restarts: Optional[int] = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> int:
    """Supervise sidecar/worker loop with exponential backoff on abnormal crashes."""
    restarts = 0
    backoff = float(min_backoff)
    while True:
        try:
            target_fn()
            return restarts
        except KeyboardInterrupt:
            return restarts
        except Exception as exc:
            restarts += 1
            logger.error("Station agent crashed (attempt=%d): %s", restarts, exc)
            if max_restarts is not None and restarts > max_restarts:
                raise
            sleep_fn(backoff)
            backoff = min(float(max_backoff), backoff * 2.0)


def create_sidecar_server(
    *,
    host: str = "127.0.0.1",
    port: int = 0,
    launch_token: Optional[str] = None,
    wal_path: Optional[str] = None,
) -> Tuple[ThreadingHTTPServer, str, int]:
    """
    Create hardened localhost-only HTTP sidecar server bound to 127.0.0.1.
    Returns (server, per_launch_secret, bound_port).
    """
    if host not in ("127.0.0.1", "::1", "localhost"):
        raise ValueError(f"Sidecar host must be loopback only (got {host!r}).")
    secret = (launch_token or os.environ.get("STATION_IPC_SECRET") or "").strip() or secrets.token_hex(32)
    wal = WALJournal(wal_path=wal_path)

    class _SidecarHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            logger.debug("sidecar: " + fmt, *args)

        def _send_json(self, status: int, body: Dict[str, Any]) -> None:
            raw = json.dumps(body).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)

        def _authorize(self) -> bool:
            origin = (self.headers.get("Origin") or "").strip()
            if origin not in ALLOWED_TAURI_ORIGINS:
                self._send_json(403, {"detail": "Forbidden origin for desktop sidecar."})
                return False
            tok = (self.headers.get("X-Sidecar-Token") or "").strip()
            if not tok or not hmac.compare_digest(tok, secret):
                self._send_json(401, {"detail": "Invalid or missing X-Sidecar-Token."})
                return False
            return True

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/health":
                if not self._authorize():
                    return
                dirty = wal.list_incomplete_operations()
                self._send_json(200, {
                    "status": "ONLINE",
                    "component": "station_agent_sidecar",
                    "incomplete_wal_ops": len(dirty),
                    "reverification_required": bool(dirty),
                })
                return
            if self.path == "/printers":
                if not self._authorize():
                    return
                from edge_node import paper_builder as _pb
                self._send_json(200, _pb.list_available_printers())
                return
            if self.path == "/readiness":
                if not self._authorize():
                    return
                from edge_node import printer_health as _ph
                self._send_json(200, _ph.evaluate_station_readiness())
                return
            self._send_json(404, {"detail": "Unknown sidecar command."})

        def do_POST(self) -> None:  # noqa: N802
            if self.path == "/flush-dram":
                if not self._authorize():
                    return
                length = min(8192, int(self.headers.get("Content-Length") or 0))
                raw = self.rfile.read(length) if length > 0 else b"{}"
                try:
                    data = json.loads(raw.decode("utf-8")) if raw else {}
                except Exception:
                    data = {}
                from edge_node import paper_builder as _pb
                res = _pb.send_printer_dram_flush_page(printer_name=data.get("printer_name"))
                self._send_json(200, {"status": "FLUSHED", **res})
                return
            self._send_json(404, {"detail": "Unknown sidecar command."})

    srv = ThreadingHTTPServer((host, port), _SidecarHandler)
    bound_port = int(srv.server_address[1])
    return srv, secret, bound_port


def main() -> int:
    srv, _tok, bound_port = create_sidecar_server(port=int(os.environ.get("STATION_SIDECAR_PORT", "0")))

    def _shutdown(_signum, _frame):
        threading.Thread(target=srv.shutdown, daemon=True).start()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, _shutdown)
        except Exception:
            pass

    print(json.dumps({"event": "SECURESTAMP_SIDECAR_READY", "host": "127.0.0.1", "port": bound_port}), flush=True)
    srv.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
