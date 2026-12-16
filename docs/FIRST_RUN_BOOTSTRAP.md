# First-Run Bootstrap & Pilot-to-Production Account Plan (`docs/FIRST_RUN_BOOTSTRAP.md`)

**Source verification:** All behaviors, environment variables, database columns, and routes below were verified directly against [`backend/app/core/schema.py`](../backend/app/core/schema.py), [`backend/app/api/v1/auth.py`](../backend/app/api/v1/auth.py), [`backend/app/api/v1/institute_admin.py`](../backend/app/api/v1/institute_admin.py), [`backend/app/api/v1/coe_admin.py`](../backend/app/api/v1/coe_admin.py), [`backend/app/api/v1/stations.py`](../backend/app/api/v1/stations.py), and [`scripts/list_accounts_report.py`](../scripts/list_accounts_report.py).

---

## 1. Initial Account Creation (Zero Default Credentials)

All hard-coded default passwords (`"1234"`, `"admin@2026"`, seeded `.env.example` credentials) have been removed. On database initialization (`_ensure_rbac_sqlite_tables()` in `backend/app/core/schema.py`), initial administrative accounts are created **only** when explicit, strong (`>= 12` characters, non-placeholder) environment variables are present:

| Account Role | Username Env Var (Default Username) | Password Env Var (Required) | Where Created |
|---|---|---|---|
| **Institute Admin** (`INSTITUTE_ADMIN`) | `INSTITUTE_ADMIN_USER` (`institute_admin`) | `INSTITUTE_ADMIN_PASSWORD` (>=12 chars, non-weak) | `schema.py` -> `institute_users` (`created_by='SYSTEM'`) |
| **Controller of Examinations** (`COE`) | `COE_BOOTSTRAP_USER` (`coe_chief`) | `COE_BOOTSTRAP_PASSWORD` (>=12 chars, non-weak) | `schema.py` -> `institute_users` (`created_by='SYSTEM'`) |

- **Fail-closed & single-shot bootstrap:** If `INSTITUTE_ADMIN_PASSWORD` or `COE_BOOTSTRAP_PASSWORD` is unset, shorter than `12` characters, contains the username, or matches a weak/placeholder value (`_sec_cfg.is_weak_or_placeholder()`), `schema.py` refuses to seed the account and logs a warning instead. Once at least one `INSTITUTE_ADMIN` (or `COE`) row exists in `institute_users`, subsequent restarts will **not** bootstrap another `INSTITUTE_ADMIN` (or `COE`) even if `INSTITUTE_ADMIN_USER` / `COE_BOOTSTRAP_USER` is changed.
- **Bootstrap command (one-time startup):** Start the API (`uvicorn backend.app.main:app ...` or Compose `api` service) with explicit environment variables, then immediately remove/unset bootstrap passwords from deployment templates once accounts exist in `institute_users`.
- **First-Login Forced Password Change (Server-Side):**
  - `ENFORCE_BOOTSTRAP_PASSWORD_CHANGE` defaults to enabled (`1`) whenever `SECURESTAMP_ENV` is unset or `production`, flagging seeded accounts `must_change_password = 1`.
  - While `must_change_password` is set, `_enforce_role_guard` rejects **every** authenticated cloud, operator, and station route with HTTP `403` except `POST /api/v1/auth/change-password`, `POST /api/v1/auth/logout`, and `GET /api/v1/auth/me`.
  - After signing in (`POST /api/v1/auth/institute-admin/login` or `POST /api/v1/auth/login`), rotate the password immediately via `POST /api/v1/auth/change-password` (`current_password`, `new_password >= 12` non-whitespace chars, must not contain/equal `username` or `"pilot"` patterns, must not use placeholders or reuse `current_password`): this applies per-account & per-IP rate limiting + CSRF protection, stores a fresh Argon2id hash (`64 MiB`, `t=3`), clears `must_change_password = 0`, bumps `token_version` and revokes active JTIs/refresh families, clears auth cookies, and logs `USER_PASSWORD_CHANGED` without passwords.

---

## 2. Provisioning Teachers, Operators & Second Approvers

Never create accounts directly by editing SQL tables or seeding static passwords in source/config files.

| Target Role | Who Creates It | Screen / API Path | Notes |
|---|---|---|---|
| **Teachers (`TEACHER`)** | `INSTITUTE_ADMIN` | UI: **Institute Admin Portal -> People & Access** (`frontend/src/components/institute_admin/PeopleAccessTab.jsx`) -> API: `POST /api/v1/institute-admin/users` | Bind `department_code` + optional `access_valid_from` / `access_valid_until` access window; assign allowed subjects in **Departments & Subject Assignments**. |
| **Print Operators (`PRINT_OPERATOR`)** | `INSTITUTE_ADMIN` **or** `COE` | UI: **Institute Admin Portal -> People & Access** (`POST /api/v1/institute-admin/users`, `role='PRINT_OPERATOR'`) **or** COE API `POST /admin/operators` | Server creates login record only; operator generates ML-KEM-768 + Ed25519 keys locally on the print station (`station_agent/station_keystore.py`). |
| **Additional COE / Second Approvers (`COE` or `INSTITUTE_ADMIN`)** | `INSTITUTE_ADMIN` (or runtime bootstrap for additional `INSTITUTE_ADMIN`) | UI/API: `POST /api/v1/institute-admin/users` (for `COE`) or `POST /api/v1/auth/change-password` after controlled `INSTITUTE_ADMIN` provisioning | **`require_station_approver` accepts distinct `COE` or `INSTITUTE_ADMIN` accounts** (`users_db.py:_db_approve_station` forbids `approver == proposer` with `403`). **Production rule:** Two different humans must hold the proposer and approver accounts. |

---

## 3. Pilot Mode Plan (`PILOT-*` Accounts) vs. Live Exams

For pre-production rehearsals before permanent staff appointments are finalized (`[OWNER DECISION NEEDED]` for real appointees):

1. **Pilot Accounts (Test Only):** Create runtime-only pilot accounts prefixed cleanly with `pilot-`:
   - `pilot-coe` (dummy COE proposer)
   - `pilot-approver-1` and `pilot-approver-2` (dummy second-approver accounts; even during pilot drills, test two-person enforcement between distinct accounts — never collapse both roles onto one permanent production credential)
   - Optional `pilot-teacher-*` / `pilot-operator-*` accounts for functional rehearsals.
   - **Strict rule:** Pilot passwords are generated at runtime (`secrets`) or interactively during the bootstrap step and **never** written into code, tests, `.env.example`, or seed scripts.
2. **Pre-Go-Live Decommissioning & Rotation Checklist (Mandatory Before Any Real Exam):**
   - Run the read-only inventory report (Section 4) and list every `pilot-*` and default-named (`institute_admin`, `coe_chief`) account.
   - Deactivate (`PATCH /api/v1/institute-admin/users/{username}` with `is_active: false`) and force-logout (`POST .../force-logout`), then remove all `pilot-*` test rows from `institute_users` / `print_operators` / `print_stations` and clear pilot test jobs.
   - Replace `pilot-coe`, `pilot-approver-1`, `pilot-approver-2` with named individual accounts (`[OWNER DECISION NEEDED]`), disabling generic usernames (`institute_admin` / `coe_chief`) once named admin accounts are active.
   - Rotate **all** runtime cryptographic secrets (`SESSION_TOKEN_SECRET`, `JOB_SIGNING_KEY`, `AUDIT_SIGNING_KEY`, `FINGERPRINT_HMAC_SECRET`, `POSTGRES_PASSWORD`, `SUPABASE_SERVICE_KEY`) and dry-run + execute station D1(B) re-encryption onto production-enrolled print stations.

---

## 4. Verifying Zero Pilot or Default Accounts Remain

Two built-in read-only mechanisms verify account hygiene (output excludes password hashes and key material):

1. **Institute Admin API Endpoint (Online):**
   ```http
   GET /api/v1/institute-admin/accounts-report
   ```
   Returns `total`, `pilot_count`, `bootstrap_default_count`, and per-account `{username, role, is_active, must_change_password, created_at, last_login, is_pilot, pilot_reasons, is_bootstrap_default_name}`. `detect_pilot_reasons` flags accounts based on persistent DB `is_pilot` markers, `SECURESTAMP_PILOT_MODE`, or case-insensitive `"pilot"` matches across `username`, `full_name`, `department_code`, or `created_by`.
2. **Standalone Read-Only CLI Check (SQLite or `DATABASE_URL` PostgreSQL):**
   ```powershell
   # Fail with exit code 2 if any pilot-* account remains:
   .\.venv\Scripts\python.exe scripts/list_accounts_report.py --fail-on-pilot
   # Or against PostgreSQL with JSON output:
   .\.venv\Scripts\python.exe scripts/list_accounts_report.py --pg-dsn "$env:DATABASE_URL" --json --fail-on-pilot
   ```
   Do **not** authorize live exam ingestion or printing until `pilot_count == 0` (`exit 0`) and every remaining account maps to an authorized staff member.
