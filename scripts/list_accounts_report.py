"""
Read-only account inventory & pilot-account gate script (D6).
Lists all accounts across institute_users and print_operators with role,
creation timestamp, last_login, is_active, and explicit `is_pilot` /
`is_bootstrap_default_name` flags (never reads or prints password hashes or keys).
"""

import argparse
import json
import os
import sqlite3
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def is_pilot_username(username: str) -> bool:
    u = str(username or "").strip().lower()
    return u.startswith(("pilot-", "pilot_"))


def is_default_bootstrap_name(username: str) -> bool:
    u = str(username or "").strip().lower()
    return u in {"institute_admin", "coe_chief"}


def _read_rows_from_sqlite(db_path: str) -> List[Dict[str, Any]]:
    if not db_path or not os.path.exists(db_path):
        return []
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        tbls = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        by_user: Dict[str, Dict[str, Any]] = {}
        if "institute_users" in tbls:
            cols = {r[1] for r in conn.execute("PRAGMA table_info(institute_users)").fetchall()}
            ll_col = "last_login" if "last_login" in cols else "NULL AS last_login"
            mcp_col = "must_change_password" if "must_change_password" in cols else "0 AS must_change_password"
            for r in conn.execute(
                f"SELECT username, role, is_active, created_at, {ll_col}, {mcp_col} FROM institute_users ORDER BY created_at ASC"
            ).fetchall():
                u = str(r["username"] or "").strip().lower()
                if not u:
                    continue
                by_user[u] = {
                    "username": u,
                    "role": str(r["role"] or "").upper(),
                    "is_active": bool(r["is_active"]),
                    "must_change_password": bool(r["must_change_password"]),
                    "created_at": r["created_at"],
                    "last_login": r["last_login"],
                    "is_pilot": is_pilot_username(u),
                    "is_bootstrap_default_name": is_default_bootstrap_name(u),
                }
        if "print_operators" in tbls:
            op_cols = {r[1] for r in conn.execute("PRAGMA table_info(print_operators)").fetchall()}
            op_ll = "last_login" if "last_login" in op_cols else "NULL AS last_login"
            for r in conn.execute(
                f"SELECT username, active, created_at, {op_ll} FROM print_operators ORDER BY created_at ASC"
            ).fetchall():
                u = str(r["username"] or "").strip().lower()
                if not u or u in by_user:
                    continue
                by_user[u] = {
                    "username": u,
                    "role": "PRINT_OPERATOR",
                    "is_active": bool(r["active"]),
                    "must_change_password": False,
                    "created_at": r["created_at"],
                    "last_login": r["last_login"],
                    "is_pilot": is_pilot_username(u),
                    "is_bootstrap_default_name": is_default_bootstrap_name(u),
                }
        return sorted(by_user.values(), key=lambda item: (str(item.get("created_at") or ""), item["username"]))
    finally:
        conn.close()


def _read_rows_from_postgres(pg_dsn: str) -> List[Dict[str, Any]]:
    import psycopg  # type: ignore

    by_user: Dict[str, Dict[str, Any]] = {}
    with psycopg.connect(pg_dsn) as conn:
        tbls = {
            r[0]
            for r in conn.execute(
                "SELECT table_name FROM information_schema.tables WHERE table_schema = current_schema()"
            ).fetchall()
        }
        if "institute_users" in tbls:
            cols = {
                r[0]
                for r in conn.execute(
                    "SELECT column_name FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'institute_users'"
                ).fetchall()
            }
            ll_col = "last_login" if "last_login" in cols else "NULL AS last_login"
            mcp_col = "must_change_password" if "must_change_password" in cols else "0 AS must_change_password"
            for u_raw, role_raw, act, c_at, l_at, mcp in conn.execute(
                f"SELECT username, role, is_active, created_at, {ll_col}, {mcp_col} FROM institute_users ORDER BY created_at ASC"
            ).fetchall():
                u = str(u_raw or "").strip().lower()
                if u:
                    by_user[u] = {
                        "username": u,
                        "role": str(role_raw or "").upper(),
                        "is_active": bool(act),
                        "must_change_password": bool(mcp),
                        "created_at": c_at,
                        "last_login": l_at,
                        "is_pilot": is_pilot_username(u),
                        "is_bootstrap_default_name": is_default_bootstrap_name(u),
                    }
        if "print_operators" in tbls:
            op_cols = {
                r[0]
                for r in conn.execute(
                    "SELECT column_name FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'print_operators'"
                ).fetchall()
            }
            op_ll = "last_login" if "last_login" in op_cols else "NULL AS last_login"
            for u_raw, act, c_at, l_at in conn.execute(
                f"SELECT username, active, created_at, {op_ll} FROM print_operators ORDER BY created_at ASC"
            ).fetchall():
                u = str(u_raw or "").strip().lower()
                if u and u not in by_user:
                    by_user[u] = {
                        "username": u,
                        "role": "PRINT_OPERATOR",
                        "is_active": bool(act),
                        "must_change_password": False,
                        "created_at": c_at,
                        "last_login": l_at,
                        "is_pilot": is_pilot_username(u),
                        "is_bootstrap_default_name": is_default_bootstrap_name(u),
                    }
    return sorted(by_user.values(), key=lambda item: (str(item.get("created_at") or ""), item["username"]))


def collect_accounts_report(
    *,
    db_path: Optional[str] = None,
    pg_dsn: Optional[str] = None,
) -> Dict[str, Any]:
    dsn = (pg_dsn or "").strip() or (os.environ.get("DATABASE_URL") or "").strip()
    if dsn.startswith(("postgres://", "postgresql://")):
        accounts = _read_rows_from_postgres(dsn)
        source = "postgresql"
    else:
        path = (db_path or "").strip() or (os.environ.get("VAULT_DB_PATH") or "./vault.db").strip()
        accounts = _read_rows_from_sqlite(path)
        source = "sqlite"

    pilot_accounts = [a["username"] for a in accounts if a["is_pilot"]]
    bootstrap_defaults = [a["username"] for a in accounts if a["is_bootstrap_default_name"]]
    return {
        "source": source,
        "total": len(accounts),
        "pilot_count": len(pilot_accounts),
        "pilot_usernames": pilot_accounts,
        "bootstrap_default_count": len(bootstrap_defaults),
        "bootstrap_default_usernames": bootstrap_defaults,
        "accounts": accounts,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Read-only SecureStamp account inventory and pilot-account check")
    ap.add_argument("--db-path", default="", help="Path to SQLite vault DB (when not using DATABASE_URL)")
    ap.add_argument("--pg-dsn", default="", help="Optional PostgreSQL DSN")
    ap.add_argument("--json", action="store_true", help="Output JSON report")
    ap.add_argument("--fail-on-pilot", action="store_true", help="Exit 2 if any PILOT-* account remains")
    args = ap.parse_args()

    rep = collect_accounts_report(db_path=args.db_path or None, pg_dsn=args.pg_dsn or None)
    if args.json:
        print(json.dumps(rep, indent=2))
    else:
        print(f"SecureStamp Accounts Report (source={rep['source']}, total={rep['total']}, pilot={rep['pilot_count']})")
        for a in rep["accounts"]:
            print(
                f"  - {a['username']} | role={a['role']} | active={a['is_active']} "
                f"| created={a['created_at']} | last_login={a['last_login']} "
                f"| pilot={a['is_pilot']} | default_name={a['is_bootstrap_default_name']}"
            )
    if args.fail_on_pilot and rep["pilot_count"] > 0:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
