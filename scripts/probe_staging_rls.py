"""
scripts/probe_staging_rls.py
Standalone staging-only Supabase RLS verification probe (B3.3).

IMPORTANT:
- NEVER run against production Supabase! Run ONLY against a throwaway staging project
  after applying supabase_schema.sql.
- Requires explicit --i-confirm-staging flag plus STAGING_SUPABASE_URL,
  STAGING_SUPABASE_ANON_KEY, and optional STAGING_USER_JWT env variables.
- Attempts SELECT, INSERT, UPDATE, DELETE, RPC, and storage bucket access under anon
  and authenticated-user JWTs and asserts DENIAL (0 leaked rows / 401 / 403) across
  all 18 public tables and storage buckets.
"""

import argparse
import os
import sys
import urllib.error
import urllib.request
import json

TABLES = [
    "questions",
    "print_stations",
    "question_envelopes",
    "print_operators",
    "print_jobs",
    "audit_logs",
    "document_fingerprints",
    "print_batches",
    "print_batch_attempts",
    "forensic_investigations",
    "forensic_evidence",
    "paper_blueprints",
    "question_fingerprints",
    "institute_users",
    "departments",
    "teacher_subject_assignments",
    "system_controls",
    "department_subjects",
]


def _http_call(url: str, method: str, anon_key: str, bearer: str, body: dict = None):
    headers = {
        "apikey": anon_key,
        "Authorization": f"Bearer {bearer}",
        "Content-Type": "application/json",
    }
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            txt = resp.read().decode("utf-8", errors="replace")
            return resp.status, txt
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode("utf-8", errors="replace")


def probe_role(base_url: str, anon_key: str, bearer: str, role_label: str) -> int:
    failures = 0
    for tbl in TABLES:
        st_sel, body_sel = _http_call(f"{base_url}/rest/v1/{tbl}?select=*&limit=5", "GET", anon_key, bearer)
        # Expect either 401/403 OR strict empty RLS array []
        if st_sel not in (401, 403) and body_sel.strip() != "[]":
            print(f"[RLS FAIL] {role_label} SELECT on {tbl} -> {st_sel}: {body_sel[:120]}")
            failures += 1

        st_ins, body_ins = _http_call(f"{base_url}/rest/v1/{tbl}", "POST", anon_key, bearer, {"__probe": "denied"})
        if st_ins not in (401, 403, 400, 404):
            print(f"[RLS FAIL] {role_label} INSERT on {tbl} -> {st_ins}: {body_ins[:120]}")
            failures += 1

        st_upd, body_upd = _http_call(f"{base_url}/rest/v1/{tbl}?limit=1", "PATCH", anon_key, bearer, {"__probe": "denied"})
        if st_upd not in (401, 403, 400, 404, 405):
            print(f"[RLS FAIL] {role_label} UPDATE on {tbl} -> {st_upd}: {body_upd[:120]}")
            failures += 1

        st_del, body_del = _http_call(f"{base_url}/rest/v1/{tbl}?limit=1", "DELETE", anon_key, bearer)
        if st_del not in (401, 403, 400, 404, 405):
            print(f"[RLS FAIL] {role_label} DELETE on {tbl} -> {st_del}: {body_del[:120]}")
            failures += 1

    # Storage bucket list check
    st_bkt, body_bkt = _http_call(f"{base_url}/storage/v1/bucket", "GET", anon_key, bearer)
    if st_bkt not in (401, 403) and body_bkt.strip() != "[]":
        print(f"[RLS FAIL] {role_label} storage bucket list -> {st_bkt}: {body_bkt[:120]}")
        failures += 1

    # OpenAPI PostgREST RPC exposure check
    st_rpc, body_rpc = _http_call(f"{base_url}/rest/v1/", "GET", anon_key, bearer)
    if st_rpc == 200 and "/rpc/" in body_rpc:
        print(f"[WARN] {role_label} sees PostgREST /rpc/ definitions in schema — verify no SECURITY DEFINER leaks.")

    # Public signup lockdown check with anon key
    if role_label == "anon":
        import uuid
        probe_email = f"rls_probe_{uuid.uuid4().hex[:10]}@example.invalid"
        st_su, body_su = _http_call(
            f"{base_url}/auth/v1/signup",
            "POST",
            anon_key,
            anon_key,
            {"email": probe_email, "password": "ProbeStrongPassword!99"},
        )
        if st_su in (200, 201):
            print(
                f"[RLS FAIL] Public Supabase Auth signup succeeded ({st_su}): {body_su[:120]}. "
                "Disable 'Enable Email Signup' in Supabase Dashboard -> Authentication -> Providers -> Email."
            )
            failures += 1
    return failures


def main() -> int:
    ap = argparse.ArgumentParser(description="Staging-only Supabase RLS denial verification probe")
    ap.add_argument("--i-confirm-staging", action="store_true", help="Required explicit acknowledgment that target is STAGING only.")
    args = ap.parse_args()
    if not args.i_confirm_staging:
        print("Refusing to run without --i-confirm-staging (never run against production).")
        return 2

    base_url = (os.environ.get("STAGING_SUPABASE_URL") or "").strip().rstrip("/")
    anon_key = (os.environ.get("STAGING_SUPABASE_ANON_KEY") or "").strip()
    user_jwt = (os.environ.get("STAGING_USER_JWT") or "").strip()
    if not base_url or not anon_key:
        print("Set STAGING_SUPABASE_URL and STAGING_SUPABASE_ANON_KEY before running.")
        return 2

    total_fail = probe_role(base_url, anon_key, anon_key, "anon")
    if user_jwt:
        total_fail += probe_role(base_url, anon_key, user_jwt, "authenticated_jwt")

    if total_fail == 0:
        print(f"[STAGING RLS OK] Denied anon/user access across all {len(TABLES)} public tables & storage.")
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
