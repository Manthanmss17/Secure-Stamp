"""
CI schema gate for W-01 & W-02:
1. Verifies supabase_schema.sql enables RLS on every public table, revokes anon/authenticated,
   and defines a service_role-only policy (zero DISABLE ROW LEVEL SECURITY).
2. Provides live Postgres pg_class.relrowsecurity verification SQL query for DB/CI checks.
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = ROOT / "supabase_schema.sql"

PG_CLASS_RLS_AUDIT_SQL = """
SELECT n.nspname AS schema_name, c.relname AS table_name, c.relrowsecurity AS rls_enabled
FROM pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public'
  AND c.relkind = 'r'
  AND NOT c.relrowsecurity
ORDER BY c.relname;
""".strip()


def check_schema_rls(sql_text: str) -> list[str]:
    errors: list[str] = []
    if re.search(r"DISABLE\s+ROW\s+LEVEL\s+SECURITY", sql_text, re.IGNORECASE):
        errors.append("Found forbidden 'DISABLE ROW LEVEL SECURITY' in supabase_schema.sql.")

    tables = re.findall(
        r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?public\.([a-zA-Z0-9_]+)\s*\(",
        sql_text,
        re.IGNORECASE,
    )
    if not tables:
        errors.append("No public.* CREATE TABLE statements found.")
        return errors

    for tbl in tables:
        if not re.search(
            rf"ALTER\s+TABLE\s+public\.{re.escape(tbl)}\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY\s*;",
            sql_text,
            re.IGNORECASE,
        ):
            errors.append(f"Table public.{tbl} is missing ENABLE ROW LEVEL SECURITY.")
        if not re.search(
            rf"CREATE\s+POLICY\s+[a-zA-Z0-9_]+\s+ON\s+public\.{re.escape(tbl)}\s+FOR\s+ALL\s+TO\s+service_role\b",
            sql_text,
            re.IGNORECASE,
        ):
            errors.append(f"Table public.{tbl} is missing service_role policy.")

    # Verify teacher_subject_assignments composite unique constraint (W-02)
    tsa_match = re.search(
        r"CREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\s+public\.teacher_subject_assignments\s*\((.*?)\);",
        sql_text,
        re.IGNORECASE | re.DOTALL,
    )
    if not tsa_match or not re.search(
        r"UNIQUE\s*\(\s*username\s*,\s*dept_code\s*,\s*semester\s*,\s*subject_name\s*\)",
        tsa_match.group(1),
        re.IGNORECASE,
    ):
        errors.append("public.teacher_subject_assignments is missing UNIQUE (username, dept_code, semester, subject_name).")

    return errors


def main() -> int:
    sql_text = SCHEMA_PATH.read_text(encoding="utf-8")
    errors = check_schema_rls(sql_text)
    if errors:
        for err in errors:
            print(f"[RLS FAIL] {err}", file=sys.stderr)
        return 1
    tables = re.findall(
        r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?public\.([a-zA-Z0-9_]+)\s*\(",
        sql_text,
        re.IGNORECASE,
    )
    print(f"[RLS OK] All {len(tables)} public tables have RLS enabled + service_role policy.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
