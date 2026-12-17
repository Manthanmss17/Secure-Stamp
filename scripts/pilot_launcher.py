#!/usr/bin/env python3
"""
scripts/pilot_launcher.py
Windows double-click pilot orchestrator for Start-Pilot.cmd / Stop-Pilot.cmd.

Security rules:
- Bootstraps ONLY `pilot-ia` (no weak defaults, no prefilled passwords).
- Prompts ONCE in memory for the bootstrap password, passes it strictly in the
  child Compose process env during first boot, and immediately recreates the
  API container with empty INSTITUTE_ADMIN_PASSWORD once READY so nothing remains
  in `.env.pilot` or `docker inspect`.
- Never writes `.env`, `./keys/`, `./vault.db`, or any password/passphrase to disk.
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import shutil
import signal
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
import webbrowser
from pathlib import Path
from typing import Any, Dict, Optional

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

DEFAULT_RUNTIME_DIR = ROOT_DIR / "pilot_runtime"
COMPOSE_PROJECT = "securestamp-pilot"
BOOTSTRAP_USER = "pilot-ia"


def validate_bootstrap_password(password: str, username: str = BOOTSTRAP_USER) -> Dict[str, Any]:
    """Validate pilot-ia bootstrap password against shared backend password policy."""
    from backend.app.core.auth import validate_account_password

    pw = str(password or "")
    try:
        validate_account_password(pw, username=username)
    except Exception as exc:
        detail = getattr(exc, "detail", None) or str(exc)
        return {"valid": False, "reason": str(detail)}
    return {"valid": True, "reason": ""}


def _parse_env_file(env_path: Path) -> Dict[str, str]:
    out: Dict[str, str] = {}
    if not env_path.is_file():
        return out
    for raw in env_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        out[k.strip()] = v.strip()
    return out


def prepare_pilot_runtime(
    *,
    runtime_dir: Optional[Path] = None,
    cors_origins: str = "https://localhost,http://localhost:5173,http://127.0.0.1:5173,tauri://localhost",
) -> Dict[str, Path]:
    """Ensure gitignored pilot_runtime/.env.pilot, TLS certs, and compose override exist (no passwords written)."""
    from scripts import generate_pilot_env

    rt_dir = Path(runtime_dir or DEFAULT_RUNTIME_DIR).resolve()
    real_env = (ROOT_DIR / ".env").resolve()
    if rt_dir == ROOT_DIR.resolve() or rt_dir == real_env:
        raise ValueError("Refusing protected repo root or .env directory as pilot runtime_dir.")
    rt_dir.mkdir(parents=True, exist_ok=True)

    env_file = rt_dir / ".env.pilot"
    certs_dir = rt_dir / "certs"
    cert_file = certs_dir / "securestamp.crt"
    key_file = certs_dir / "securestamp.key"
    compose_override = rt_dir / "docker-compose.pilot.yml"

    if not env_file.exists():
        argv = [
            "--out", str(env_file),
            "--san", "localhost,127.0.0.1",
            "--cors-origin", cors_origins,
        ]
        if not cert_file.exists() and not key_file.exists():
            argv.extend(["--certs-dir", str(certs_dir)])
        rc = generate_pilot_env.main(argv)
        if rc != 0:
            raise RuntimeError(f"generate_pilot_env failed with exit code {rc}")
    elif not cert_file.exists() or not key_file.exists():
        generate_pilot_env._write_self_signed_tls(certs_dir, ["localhost", "127.0.0.1"])

    override_yaml = "\n".join([
        "services:",
        "  proxy:",
        "    volumes:",
        f"      - {cert_file.as_posix()}:/etc/ssl/certs/securestamp.crt:ro",
        f"      - {key_file.as_posix()}:/etc/ssl/private/securestamp.key:ro",
        "  postgres:",
        "    networks:",
        "      - internal",
        "      - edge",
        "    ports:",
        '      - "127.0.0.1:5432:5432"',
        "  api:",
        "    environment:",
        "      CLOUD_SYNC_MODE: local_postgres",
        "      SECURESTAMP_PILOT_MODE: \"1\"",
        "      ENFORCE_BOOTSTRAP_PASSWORD_CHANGE: \"1\"",
        "",
    ])
    compose_override.write_text(override_yaml, encoding="utf-8")

    return {
        "runtime_dir": rt_dir,
        "env_file": env_file,
        "certs_dir": certs_dir,
        "cert_file": cert_file,
        "key_file": key_file,
        "compose_override": compose_override,
    }


def build_compose_process_env(
    *,
    base_env: Optional[Dict[str, str]] = None,
    bootstrap_user: str = BOOTSTRAP_USER,
    bootstrap_password: str = "",
) -> Dict[str, str]:
    """Return process environment dict passing bootstrap credentials ephemerally (never on disk)."""
    env = dict(os.environ if base_env is None else base_env)
    env["INSTITUTE_ADMIN_USER"] = (bootstrap_user or BOOTSTRAP_USER).strip().lower()
    env["INSTITUTE_ADMIN_PASSWORD"] = bootstrap_password or ""
    env["SECURESTAMP_PILOT_MODE"] = "1"
    env["ENFORCE_BOOTSTRAP_PASSWORD_CHANGE"] = "1"
    return env


def _wait_for_ready(url: str, *, ca_cert: Optional[Path] = None, timeout_secs: int = 90) -> bool:
    ctx = ssl.create_default_context(cafile=str(ca_cert)) if ca_cert and ca_cert.is_file() else ssl._create_unverified_context()
    deadline = time.time() + timeout_secs
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, context=ctx, timeout=4) as resp:
                if resp.status == 200:
                    return True
        except Exception:
            pass
        time.sleep(2.0)
    return False


def _wait_for_http_up(url: str, *, accept_statuses: tuple[int, ...] = (200, 401), timeout_secs: int = 35) -> bool:
    deadline = time.time() + timeout_secs
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=3) as resp:
                if resp.status in accept_statuses:
                    return True
        except urllib.error.HTTPError as err:
            if err.code in accept_statuses:
                return True
        except Exception:
            pass
        time.sleep(1.0)
    return False


def _trust_windows_cert(cert_file: Path) -> None:
    if os.name != "nt" or not shutil.which("certutil"):
        return
    res = subprocess.run(
        ["certutil", "-addstore", "-user", "Root", str(cert_file)],
        capture_output=True,
        text=True,
    )
    if res.returncode == 0:
        print(f"[TLS] Trusted pilot root certificate in Windows CurrentUser store: {cert_file.name}")
    else:
        print(f"[TLS WARN] certutil returned {res.returncode}: {res.stderr.strip()}", file=sys.stderr)


def _postgres_has_pilot_ia(compose_cmd_base: list[str], env: Dict[str, str]) -> bool:
    res = subprocess.run(
        [
            *compose_cmd_base,
            "exec", "-T", "postgres",
            "psql", "-U", "securestamp", "-d", "securestamp",
            "-tAc", f"SELECT COUNT(*) FROM institute_users WHERE username = '{BOOTSTRAP_USER}'",
        ],
        cwd=str(ROOT_DIR),
        env=env,
        capture_output=True,
        text=True,
    )
    if res.returncode != 0:
        return False
    return res.stdout.strip().isdigit() and int(res.stdout.strip()) > 0


def start_pilot(open_browser: bool = True) -> int:
    if not shutil.which("docker"):
        print("[FAIL] Docker CLI not found. Install Docker Desktop (`winget install -e --id Docker.DockerDesktop`).", file=sys.stderr)
        return 1

    paths = prepare_pilot_runtime()
    marker_file = paths["runtime_dir"] / ".pilot_bootstrapped"
    bootstrap_password = ""
    if not marker_file.exists():
        print("=== SecureStamp Internal Pilot Setup (Non-Exam Dummy Papers Only) ===")
        print(f"Bootstrapping ONLY account '{BOOTSTRAP_USER}'. The password is NOT saved to any file.")
        while True:
            pw1 = getpass.getpass(f"Enter temporary bootstrap password for {BOOTSTRAP_USER} (>=12 chars, avoid 'pilot' & username): ")
            chk = validate_bootstrap_password(pw1, BOOTSTRAP_USER)
            if not chk["valid"]:
                print(f"  [Invalid] {chk['reason']}")
                continue
            pw2 = getpass.getpass("Confirm temporary bootstrap password: ")
            if pw1 != pw2:
                print("  [Invalid] Passwords did not match.")
                continue
            bootstrap_password = pw1
            break

    _trust_windows_cert(paths["cert_file"])

    compose_base = [
        "docker", "compose",
        "-p", COMPOSE_PROJECT,
        "--env-file", str(paths["env_file"]),
        "-f", str(ROOT_DIR / "deploy" / "docker-compose.yml"),
        "-f", str(paths["compose_override"]),
    ]

    up_env = build_compose_process_env(bootstrap_user=BOOTSTRAP_USER, bootstrap_password=bootstrap_password)
    print("[1/4] Starting Docker Compose stack (nginx, api, postgres, redis)...")
    res_up = subprocess.run([*compose_base, "up", "-d", "--build"], cwd=str(ROOT_DIR), env=up_env)
    if res_up.returncode != 0:
        print("[FAIL] docker compose up failed. Ensure Docker Desktop engine is running.", file=sys.stderr)
        return res_up.returncode

    print("[2/4] Waiting for API readiness (https://localhost/api/v1/health/ready)...")
    if not _wait_for_ready("https://localhost/api/v1/health/ready", ca_cert=paths["cert_file"], timeout_secs=90):
        print("[FAIL] API did not become READY within 90s. Check `docker compose -p securestamp-pilot logs api`.", file=sys.stderr)
        return 1

    if bootstrap_password:
        # Confirm pilot-ia row is persisted in Postgres, then recreate API without password in process/inspect env
        _postgres_has_pilot_ia(compose_base, up_env)
        marker_file.write_text(f"bootstrapped_user={BOOTSTRAP_USER}\n", encoding="utf-8")
        bootstrap_password = ""
        clean_env = build_compose_process_env(bootstrap_user=BOOTSTRAP_USER, bootstrap_password="")
        subprocess.run([*compose_base, "up", "-d", "--no-deps", "--force-recreate", "api"], cwd=str(ROOT_DIR), env=clean_env, check=False)
        _wait_for_ready("https://localhost/api/v1/health/ready", ca_cert=paths["cert_file"], timeout_secs=45)

    # Start Station Agent + Vite Desktop Frontend
    env_vars = _parse_env_file(paths["env_file"])
    station_env = {
        **os.environ,
        **env_vars,
        "DATABASE_URL": f"postgresql://securestamp:{env_vars.get('POSTGRES_PASSWORD', '')}@127.0.0.1:5432/securestamp",
        "SECURESTAMP_PILOT_MODE": "1",
        "CORS_ALLOWED_ORIGINS": "http://localhost:5173,http://127.0.0.1:5173,https://localhost,tauri://localhost",
        "SSL_CERT_FILE": str(paths["cert_file"]),
        "REQUESTS_CA_BUNDLE": str(paths["cert_file"]),
    }
    if not (os.environ.get("SECURESTAMP_ENV") or "").strip():
        station_env["SECURESTAMP_ENV"] = "test"

    pids: Dict[str, int] = {}
    logs_dir = paths["runtime_dir"] / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    sa_log = open(logs_dir / "station_agent.log", "a", encoding="utf-8")
    fe_log = open(logs_dir / "frontend.log", "a", encoding="utf-8")

    print("[3/4] Starting local Print Station Agent (127.0.0.1:8001)...")
    sa_proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "station_agent.api:station_app", "--host", "127.0.0.1", "--port", "8001"],
        cwd=str(ROOT_DIR),
        env=station_env,
        stdout=sa_log,
        stderr=sa_log,
    )
    pids["station_agent"] = sa_proc.pid
    _wait_for_http_up("http://127.0.0.1:8001/api/v1/operator/printers", accept_statuses=(200, 401), timeout_secs=25)

    npm_cmd = shutil.which("npm.cmd") or shutil.which("npm")
    if npm_cmd:
        print("[4/4] Starting Desktop Frontend UI (http://127.0.0.1:5173)...")
        fe_env = {**os.environ, "VITE_TARGET": "desktop"}
        fe_proc = subprocess.Popen(
            [npm_cmd, "run", "dev", "--", "--host", "127.0.0.1", "--port", "5173"],
            cwd=str(ROOT_DIR / "frontend"),
            env=fe_env,
            stdout=fe_log,
            stderr=fe_log,
        )
        pids["frontend"] = fe_proc.pid
        _wait_for_http_up("http://127.0.0.1:5173", accept_statuses=(200,), timeout_secs=25)
    else:
        print("[WARN] npm not found; install Node.js LTS to serve frontend UI.", file=sys.stderr)

    (paths["runtime_dir"] / "pids.json").write_text(json.dumps(pids, indent=2), encoding="utf-8")

    print("\n=== Pilot Stack Ready ===")
    print("  1. Browser UI: http://127.0.0.1:5173 (Cloud Proxy: https://localhost)")
    print(f"  2. First Login: Role = Institute Admin, Username = {BOOTSTRAP_USER}")
    print("     You will be prompted to set a permanent password on first login.")
    print("  3. Follow the on-screen 'Setup Checklist' tab to create COE, Approver, Teacher, and Operator accounts.")
    print("  4. When finished, double-click Stop-Pilot.cmd.")

    if open_browser:
        try:
            webbrowser.open("http://127.0.0.1:5173")
        except Exception:
            pass
    return 0


def stop_pilot(*, cleanup: bool = False) -> int:
    rt_dir = DEFAULT_RUNTIME_DIR
    pids_file = rt_dir / "pids.json"
    if pids_file.is_file():
        try:
            pids = json.loads(pids_file.read_text(encoding="utf-8"))
        except Exception:
            pids = {}
        for label, pid in pids.items():
            try:
                if os.name == "nt":
                    subprocess.run(["taskkill", "/F", "/T", "/PID", str(pid)], capture_output=True, check=False)
                else:
                    os.kill(int(pid), signal.SIGTERM)
                print(f"[STOP] Stopped {label} (PID {pid})")
            except Exception:
                pass
        pids_file.unlink(missing_ok=True)

    env_file = rt_dir / ".env.pilot"
    compose_override = rt_dir / "docker-compose.pilot.yml"
    if cleanup:
        from scripts import pilot_cleanup

        return pilot_cleanup.main([
            "--compose-project", COMPOSE_PROJECT,
            "--env-file", str(env_file),
            "--runtime-dir", str(rt_dir),
        ])

    if shutil.which("docker") and env_file.is_file() and compose_override.is_file():
        subprocess.run(
            [
                "docker", "compose", "-p", COMPOSE_PROJECT,
                "--env-file", str(env_file),
                "-f", str(ROOT_DIR / "deploy" / "docker-compose.yml"),
                "-f", str(compose_override),
                "stop",
            ],
            cwd=str(ROOT_DIR),
            env=build_compose_process_env(bootstrap_password=""),
            check=False,
        )
        print("[STOP] Paused Docker pilot containers. Run Stop-Pilot.cmd again with CLEANUP to wipe data.")
    return 0


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="SecureStamp double-click pilot launcher.")
    ap.add_argument("action", choices=["start", "stop"])
    ap.add_argument("--no-browser", action="store_true")
    ap.add_argument("--cleanup", action="store_true")
    args = ap.parse_args(argv)
    if args.action == "start":
        return start_pilot(open_browser=not args.no_browser)
    return stop_pilot(cleanup=bool(args.cleanup))


if __name__ == "__main__":
    raise SystemExit(main())
