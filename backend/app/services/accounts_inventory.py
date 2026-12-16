"""Shared read-only account inventory and pilot/bootstrap detection service (D6 / F1)."""

import os
import re
import sqlite3
from typing import Any, Dict, Iterable, List, Optional

from backend.app.repositories.users_db import detect_pilot_reasons


def is_pilot_username(username: str) -> bool:
    return bool(re.search(r"pilot", str(username or ""), re.IGNORECASE))


def is_default_bootstrap_name(username: str) -> bool:
    u = str(username or "").strip().lower()
    return u in {"institute_admin", "coe_chief"}


def build_safe_account_entry(
    *,
    username: str,
    role: str,
    is_active: bool,
    must_change_password: bool,
    created_at: Any,
    last_login: Any,
    full_name: str = "",
    department_code: str = "",
    created_by: str = "",
    db_is_pilot: bool = False,
) -> Dict[str, Any]:
    reasons = detect_pilot_reasons(
        username,
        full_name=full_name,
        department_code=department_code,
        created_by=created_by,
        db_is_pilot=db_is_pilot,
    )
    return {
        "username": username,
        "role": str(role or "").upper(),
        "is_active": bool(is_active),
        "must_change_password": bool(must_change_password),
        "created_at": created_at,
        "last_login": last_login,
        "is_pilot": bool(reasons),
        "pilot_reasons": reasons,
        "is_bootstrap_default_name": is_default_bootstrap_name(username),
    }


def summarize_accounts_report(users: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    rows: List[Dict[str, Any]] = []
    pilot_count = 0
    bootstrap_default_count = 0
    for u in users:
        uname = str(u.get("username") or "").strip().lower()
        entry = build_safe_account_entry(
            username=uname,
            role=str(u.get("role") or ""),
            is_active=bool(u.get("is_active", True)),
            must_change_password=bool(u.get("must_change_password", False)),
            created_at=u.get("created_at"),
            last_login=u.get("last_login"),
            full_name=str(u.get("full_name") or ""),
            department_code=str(u.get("department_code") or ""),
            created_by=str(u.get("created_by") or ""),
            db_is_pilot=bool(u.get("is_pilot", False)),
        )
        if entry["is_pilot"]:
            pilot_count += 1
        if entry["is_bootstrap_default_name"]:
            bootstrap_default_count += 1
        rows.append(entry)
    return {
        "status": "SUCCESS",
        "total": len(rows),
        "pilot_count": pilot_count,
        "bootstrap_default_count": bootstrap_default_count,
        "accounts": rows,
    }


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
            fn_col = "full_name" if "full_name" in cols else "'' AS full_name"
            dept_col = "department_code" if "department_code" in cols else "'' AS department_code"
            cb_col = "created_by" if "created_by" in cols else "'' AS created_by"
            pilot_col = "is_pilot" if "is_pilot" in cols else "0 AS is_pilot"
            for r in conn.execute(
                f"""
                SELECT username, role, is_active, created_at, {ll_col}, {mcp_col},
                       {fn_col}, {dept_col}, {cb_col}, {pilot_col}
                FROM institute_users ORDER BY created_at ASC
                """
            ).fetchall():
                u = str(r["username"] or "").strip().lower()
                if not u:
                    continue
                by_user[u] = build_safe_account_entry(
                    username=u,
                    role=str(r["role"] or ""),
                    is_active=bool(r["is_active"]),
                    must_change_password=bool(r["must_change_password"]),
                    created_at=r["created_at"],
                    last_login=r["last_login"],
                    full_name=str(r["full_name"] or ""),
                    department_code=str(r["department_code"] or ""),
                    created_by=str(r["created_by"] or ""),
                    db_is_pilot=bool(r["is_pilot"]),
                )
        if "print_operators" in tbls:
            op_cols = {r[1] for r in conn.execute("PRAGMA table_info(print_operators)").fetchall()}
            op_ll = "last_login" if "last_login" in op_cols else "NULL AS last_login"
            op_fn = "full_name" if "full_name" in op_cols else "'' AS full_name"
            op_mcp = "must_change_password" if "must_change_password" in op_cols else "0 AS must_change_password"
            op_pilot = "is_pilot" if "is_pilot" in op_cols else "0 AS is_pilot"
            for r in conn.execute(
                f"""
                SELECT username, active, created_at, {op_ll}, {op_fn}, {op_mcp}, {op_pilot}
                FROM print_operators ORDER BY created_at ASC
                """
            ).fetchall():
                u = str(r["username"] or "").strip().lower()
                if not u:
                    continue
                if u in by_user:
                    op_reasons = detect_pilot_reasons(
                        u,
                        full_name=str(r["full_name"] or ""),
                        db_is_pilot=bool(r["is_pilot"]),
                    )
                    merged_reasons = sorted(set(by_user[u]["pilot_reasons"]) | set(op_reasons))
                    by_user[u]["pilot_reasons"] = merged_reasons
                    by_user[u]["is_pilot"] = bool(merged_reasons)
                    by_user[u]["must_change_password"] = by_user[u]["must_change_password"] or bool(r["must_change_password"])
                    if not by_user[u]["last_login"] and r["last_login"]:
                        by_user[u]["last_login"] = r["last_login"]
                    continue
                by_user[u] = build_safe_account_entry(
                    username=u,
                    role="PRINT_OPERATOR",
                    is_active=bool(r["active"]),
                    must_change_password=bool(r["must_change_password"]),
                    created_at=r["created_at"],
                    last_login=r["last_login"],
                    full_name=str(r["full_name"] or ""),
                    db_is_pilot=bool(r["is_pilot"]),
                )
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
            fn_col = "full_name" if "full_name" in cols else "'' AS full_name"
            dept_col = "department_code" if "department_code" in cols else "'' AS department_code"
            cb_col = "created_by" if "created_by" in cols else "'' AS created_by"
            pilot_col = "is_pilot" if "is_pilot" in cols else "0 AS is_pilot"
            for u_raw, role_raw, act, c_at, l_at, mcp, fn_raw, dept_raw, cb_raw, is_p in conn.execute(
                f"""
                SELECT username, role, is_active, created_at, {ll_col}, {mcp_col},
                       {fn_col}, {dept_col}, {cb_col}, {pilot_col}
                FROM institute_users ORDER BY created_at ASC
                """
            ).fetchall():
                u = str(u_raw or "").strip().lower()
                if u:
                    by_user[u] = build_safe_account_entry(
                        username=u,
                        role=str(role_raw or ""),
                        is_active=bool(act),
                        must_change_password=bool(mcp),
                        created_at=c_at,
                        last_login=l_at,
                        full_name=str(fn_raw or ""),
                        department_code=str(dept_raw or ""),
                        created_by=str(cb_raw or ""),
                        db_is_pilot=bool(is_p),
                    )
        if "print_operators" in tbls:
            op_cols = {
                r[0]
                for r in conn.execute(
                    "SELECT column_name FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'print_operators'"
                ).fetchall()
            }
            op_ll = "last_login" if "last_login" in op_cols else "NULL AS last_login"
            op_fn = "full_name" if "full_name" in op_cols else "'' AS full_name"
            op_mcp = "must_change_password" if "must_change_password" in op_cols else "0 AS must_change_password"
            op_pilot = "is_pilot" if "is_pilot" in op_cols else "0 AS is_pilot"
            for u_raw, act, c_at, l_at, fn_raw, mcp, is_p in conn.execute(
                f"""
                SELECT username, active, created_at, {op_ll}, {op_fn}, {op_mcp}, {op_pilot}
                FROM print_operators ORDER BY created_at ASC
                """
            ).fetchall():
                u = str(u_raw or "").strip().lower()
                if not u:
                    continue
                if u in by_user:
                    op_reasons = detect_pilot_reasons(u, full_name=str(fn_raw or ""), db_is_pilot=bool(is_p))
                    merged_reasons = sorted(set(by_user[u]["pilot_reasons"]) | set(op_reasons))
                    by_user[u]["pilot_reasons"] = merged_reasons
                    by_user[u]["is_pilot"] = bool(merged_reasons)
                    by_user[u]["must_change_password"] = by_user[u]["must_change_password"] or bool(mcp)
                    if not by_user[u]["last_login"] and l_at:
                        by_user[u]["last_login"] = l_at
                    continue
                by_user[u] = build_safe_account_entry(
                    username=u,
                    role="PRINT_OPERATOR",
                    is_active=bool(act),
                    must_change_password=bool(mcp),
                    created_at=c_at,
                    last_login=l_at,
                    full_name=str(fn_raw or ""),
                    db_is_pilot=bool(is_p),
                )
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
