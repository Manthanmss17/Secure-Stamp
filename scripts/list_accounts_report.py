"""
Read-only account inventory & pilot-account gate script (D6).
Lists all accounts across institute_users and print_operators with role,
creation timestamp, last_login, is_active, and explicit `is_pilot` /
`is_bootstrap_default_name` flags (never reads or prints password hashes or keys).
"""

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.app.services.accounts_inventory import (  # noqa: E402,F401
    build_safe_account_entry as _build_safe_account_entry,
    collect_accounts_report,
    is_default_bootstrap_name,
    is_pilot_username,
)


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
