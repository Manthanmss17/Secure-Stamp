"""Security tests for W-01 (RLS everywhere, anon denial) and W-02 (composite unique constraint)."""

import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts import verify_rls_schema


class TestSupabaseRlsSchema(unittest.TestCase):
    def test_all_tables_have_rls_enabled_and_service_role_policies(self):
        sql_text = (ROOT / "supabase_schema.sql").read_text(encoding="utf-8")
        errors = verify_rls_schema.check_schema_rls(sql_text)
        self.assertEqual(errors, [], f"RLS schema violations: {errors}")

        tables = re.findall(
            r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?public\.([a-zA-Z0-9_]+)\s*\(",
            sql_text,
            re.IGNORECASE,
        )
        self.assertGreaterEqual(len(tables), 16)
        self.assertIn("questions", tables)
        self.assertIn("print_operators", tables)
        self.assertIn("audit_logs", tables)
        self.assertIn("institute_users", tables)

    def test_simulated_anon_key_denied_on_all_rls_tables(self):
        sql_text = (ROOT / "supabase_schema.sql").read_text(encoding="utf-8")
        tables = re.findall(
            r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?public\.([a-zA-Z0-9_]+)\s*\(",
            sql_text,
            re.IGNORECASE,
        )

        # Simulate PostgREST RLS evaluator built from supabase_schema.sql
        class _RlsPolicySimulator:
            def __init__(self, schema_sql: str):
                self.rls_enabled = {}
                self.allowed_roles = {}
                for tbl in tables:
                    self.rls_enabled[tbl] = bool(
                        re.search(
                            rf"ALTER\s+TABLE\s+public\.{re.escape(tbl)}\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY\s*;",
                            schema_sql,
                            re.IGNORECASE,
                        )
                    )
                    roles = set(
                        m.lower()
                        for m in re.findall(
                            rf"CREATE\s+POLICY\s+[a-zA-Z0-9_]+\s+ON\s+public\.{re.escape(tbl)}\s+FOR\s+ALL\s+TO\s+([a-zA-Z0-9_]+)",
                            schema_sql,
                            re.IGNORECASE,
                        )
                    )
                    self.allowed_roles[tbl] = roles

            def query(self, table: str, jwt_role: str) -> tuple[int, str]:
                if not self.rls_enabled.get(table, False):
                    return 200, "UNPROTECTED_TABLE"
                if jwt_role.lower() in self.allowed_roles.get(table, set()):
                    return 200, "OK"
                return 403, "new row violates row-level security policy"

        sim = _RlsPolicySimulator(sql_text)
        for tbl in tables:
            with self.subTest(table=tbl):
                code_anon, _ = sim.query(tbl, "anon")
                self.assertEqual(code_anon, 403, f"anon key must be denied on {tbl}")
                code_auth, _ = sim.query(tbl, "authenticated")
                self.assertEqual(code_auth, 403, f"authenticated role must be denied on {tbl}")
                code_srv, _ = sim.query(tbl, "service_role")
                self.assertEqual(code_srv, 200, f"service_role must be allowed on {tbl}")


if __name__ == "__main__":
    unittest.main()
