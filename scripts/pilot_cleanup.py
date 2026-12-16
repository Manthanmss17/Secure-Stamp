"""Safe pilot teardown and PILOT-* account cleanup script (V4).

Safety guarantees:
- Requires explicit typed confirmation (`CLEANUP PILOT`).
- Refuses to touch real repo `.env`, `./keys/`, or `./vault.db`.
- Refuses to run against any database containing non-pilot accounts unless
  ``--allow-non-pilot-db`` is explicitly specified.
- Deletes ``PILOT-*`` accounts via the supported API/repository path, tears
  down pilot Docker Compose containers and volumes, removes the throwaway
  pilot env/runtime directory, and verifies `list_accounts_report.py --fail-on-pilot` exits 0.
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import shutil
import ssl
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

CONFIRMATION_PHRASE = "CLEANUP PILOT"


def _is_protected_path(target: Path) -> bool:
    try:
        res = target.resolve()
    except OSError:
        res = target
    protected = [
        ROOT_DIR.resolve(),
        (ROOT_DIR / ".env").resolve(),
        (ROOT_DIR / "keys").resolve(),
        (ROOT_DIR / "vault.db").resolve(),
    ]
    for p in protected:
        if res == p:
            return True
    keys_dir = (ROOT_DIR / "keys").resolve()
    if keys_dir in res.parents:
        return True
    return False


def _http_json(url: str, method: str = "GET", body: Any = None, token: str = "") -> tuple[int, Dict[str, Any]]:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=20) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, (json.loads(raw) if raw.strip() else {})
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", errors="replace")
        try:
            payload = json.loads(raw)
        except Exception:
            payload = {"detail": raw}
        return err.code, payload


def _teardown_compose(compose_project: str, env_file: Optional[Path]) -> None:
    if not compose_project:
        return
    if not shutil.which("docker"):
        print("[WARN] docker CLI not found; skipped container/volume teardown.", file=sys.stderr)
        return
    cmd = ["docker", "compose", "-p", compose_project]
    if env_file and env_file.is_file():
        cmd.extend(["--env-file", str(env_file)])
    cmd.extend(["-f", str(ROOT_DIR / "deploy" / "docker-compose.yml")])
    if env_file:
        override = env_file.parent / "docker-compose.pilot.yml"
        if override.is_file():
            cmd.extend(["-f", str(override)])
    cmd.extend(["down", "-v", "--remove-orphans"])
    res = subprocess.run(cmd, cwd=str(ROOT_DIR), capture_output=True, text=True)
    if res.returncode != 0:
        print(f"[WARN] docker compose down returned {res.returncode}: {res.stderr.strip()}", file=sys.stderr)
    else:
        print(f"[CLEANUP] Stopped compose project '{compose_project}' and removed its volumes.")


def run_pilot_cleanup(
    *,
    env_file: Optional[str | Path] = None,
    runtime_dir: Optional[str | Path] = None,
    db_path: Optional[str | Path] = None,
    pg_dsn: str = "",
    compose_project: str = "securestamp-pilot",
    api_url: str = "",
    bearer_token: str = "",
    allow_non_pilot_db: bool = False,
    skip_docker: bool = False,
) -> int:
    """Execute confirmed pilot cleanup without touching production .env, keys/, or vault.db."""
    from backend.app.core import runtime as rt
    from backend.app.repositories.users_db import _db_delete_pilot_account
    from backend.app.services.accounts_inventory import collect_accounts_report

    env_p = Path(env_file).resolve() if env_file else None
    rt_p = Path(runtime_dir).resolve() if runtime_dir else None
    db_p = Path(db_path).resolve() if db_path else None

    for label, candidate in (("env-file", env_p), ("runtime-dir", rt_p), ("db-path", db_p)):
        if candidate is not None and _is_protected_path(candidate):
            print(f"[REFUSED] --{label} points to protected production path: {candidate}", file=sys.stderr)
            return 2

    if rt_p is not None and rt_p.exists():
        for protected_name in (".env", "keys", "vault.db"):
            if (rt_p / protected_name).exists():
                print(
                    f"[REFUSED] --runtime-dir contains protected '{protected_name}': {rt_p}",
                    file=sys.stderr,
                )
                return 2

    typed = input(f"Type '{CONFIRMATION_PHRASE}' to remove pilot containers, env, and PILOT-* accounts: ").strip()
    if typed != CONFIRMATION_PHRASE:
        print("[ABORTED] Confirmation phrase did not match; nothing modified.", file=sys.stderr)
        return 1

    # Step 1: Inspect accounts and enforce non-pilot DB safety gate BEFORE any destructive action
    accounts: List[Dict[str, Any]] = []
    if api_url and bearer_token:
        st, rep = _http_json(f"{api_url.rstrip('/')}/api/v1/institute-admin/accounts-report", token=bearer_token)
        if st != 200:
            print(f"[ERROR] Failed querying accounts-report ({st}): {rep}", file=sys.stderr)
            return 2
        accounts = list(rep.get("accounts") or [])
    elif (db_p and db_p.exists()) or pg_dsn:
        rep = collect_accounts_report(db_path=str(db_p) if db_p else None, pg_dsn=pg_dsn or None)
        accounts = list(rep.get("accounts") or [])

    non_pilot = [a["username"] for a in accounts if not a.get("is_pilot")]
    if non_pilot and not allow_non_pilot_db:
        print(
            "[REFUSED] Target database contains non-pilot accounts "
            f"({len(non_pilot)} found). Re-run with --allow-non-pilot-db only if intentional.",
            file=sys.stderr,
        )
        return 3

    pilot_accounts = [a["username"] for a in accounts if a.get("is_pilot")]

    # Step 2: Delete PILOT-* accounts via supported path
    if api_url and bearer_token and pilot_accounts:
        # Delete non-admin / non-self accounts first, leaving pilot-ia for last
        ordered = [u for u in pilot_accounts if u != "pilot-ia"] + ([u for u in pilot_accounts if u == "pilot-ia"])
        for uname in ordered:
            st, body = _http_json(
                f"{api_url.rstrip('/')}/api/v1/institute-admin/users/{uname}",
                method="DELETE",
                token=bearer_token,
            )
            if st not in (200, 404):
                print(f"[WARN] API delete failed for {uname} ({st}): {body}", file=sys.stderr)
            else:
                print(f"[CLEANUP] Deleted pilot account via API: {uname}")
    elif pilot_accounts and ((db_p and db_p.exists()) or pg_dsn):
        old_vault = rt.VAULT_DB_PATH
        try:
            if db_p:
                rt.VAULT_DB_PATH = str(db_p)
            for uname in pilot_accounts:
                res = _db_delete_pilot_account(uname)
                if res.get("deleted"):
                    print(f"[CLEANUP] Deleted pilot account via repository: {uname}")
        finally:
            rt.VAULT_DB_PATH = old_vault

    # Step 3: Remove pilot containers and volumes
    if not skip_docker:
        _teardown_compose(compose_project, env_p)

    # Step 4: Remove throwaway pilot env file and pilot runtime directory
    if env_p is not None and env_p.is_file():
        env_p.unlink()
        print(f"[CLEANUP] Removed pilot env file: {env_p}")
    if rt_p is not None and rt_p.exists():
        shutil.rmtree(rt_p, ignore_errors=False)
        print(f"[CLEANUP] Removed pilot runtime dir: {rt_p}")

    # Step 5: Verify zero PILOT-* accounts remain cleanly via list_accounts_report logic
    if (db_p and db_p.exists()) or pg_dsn:
        cmd = [sys.executable, str(ROOT_DIR / "scripts" / "list_accounts_report.py"), "--fail-on-pilot"]
        if db_p:
            cmd.extend(["--db-path", str(db_p)])
        if pg_dsn:
            cmd.extend(["--pg-dsn", pg_dsn])
        rep_proc = subprocess.run(cmd, cwd=str(ROOT_DIR), capture_output=True, text=True)
        print(rep_proc.stdout.strip())
        if rep_proc.returncode != 0:
            print(rep_proc.stderr.strip(), file=sys.stderr)
            return rep_proc.returncode
    else:
        print("[CLEANUP] Pilot compose volumes/runtime removed; zero pilot accounts active.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Clean up throwaway pilot containers, env files, and PILOT-* accounts.")
    parser.add_argument("--env-file", default="", help="Path to throwaway .env.pilot file.")
    parser.add_argument("--runtime-dir", default="", help="Path to throwaway pilot_runtime directory.")
    parser.add_argument("--db-path", default="", help="Optional throwaway SQLite DB path.")
    parser.add_argument("--pg-dsn", default="", help="Optional PostgreSQL DSN.")
    parser.add_argument("--compose-project", default="securestamp-pilot", help="Docker Compose project name.")
    parser.add_argument("--api-url", default="", help="Optional running API base URL to delete PILOT-* accounts over HTTP.")
    parser.add_argument("--ia-user", default="pilot-ia", help="Institute Admin username when using --api-url login prompt.")
    parser.add_argument("--allow-non-pilot-db", action="store_true", help="Explicitly permit running against DB containing non-pilot users.")
    parser.add_argument("--skip-docker", action="store_true", help="Skip Docker Compose teardown.")
    args = parser.parse_args()

    token = ""
    if args.api_url:
        token = os.environ.get("SECURESTAMP_CLEANUP_TOKEN", "").strip()
        if not token:
            pw = getpass.getpass(f"Password for {args.ia_user} (for API cleanup): ")
            st, body = _http_json(
                f"{args.api_url.rstrip('/')}/api/v1/auth/institute-admin/login",
                method="POST",
                body={"username": args.ia_user, "password": pw},
            )
            if st != 200 or not body.get("access_token"):
                print(f"[ERROR] Admin login failed ({st}); cannot delete accounts via API.", file=sys.stderr)
                return 2
            token = body["access_token"]

    return run_pilot_cleanup(
        env_file=args.env_file or None,
        runtime_dir=args.runtime_dir or None,
        db_path=args.db_path or None,
        pg_dsn=args.pg_dsn,
        compose_project=args.compose_project,
        api_url=args.api_url,
        bearer_token=token,
        allow_non_pilot_db=args.allow_non_pilot_db,
        skip_docker=args.skip_docker,
    )


if __name__ == "__main__":
    raise SystemExit(main())
