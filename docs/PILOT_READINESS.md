# SecureStamp Pilot & Go-Live Readiness Checklist (`docs/PILOT_READINESS.md`)

> **CURRENT VERDICT: NO-GO FOR LIVE UNIVERSITY EXAMS**
>
> Engineering controls, container hardening, PostgreSQL multi-worker verification, and Windows `liboqs 0.12.0` builds are verified on `pre-pilot` using throwaway test data. Live examination deployment remains **NO-GO** until **every** open human prerequisite, owner decision, secret rotation, hardware printer rehearsal, and independent sign-off below is completed and evidenced.

---

## 1. Engineering Controls Verified by Agent (`pre-pilot`)

| Check | Evidence & Scope | Status |
|---|---|---|
| Container build, `liboqs 0.12.0`, non-root, read-only | `deploy/Dockerfile` (`python:3.12-slim@sha256:...`), `uid=10001(securestamp)`, `--read-only`, `SECURESTAMP_ENV` unset boots with `[BOOT] ML-KEM-768 self-test PASS backend=liboqs constant_time=True kat=PASS`, `hadolint` exit `0`, `0` secrets in layers/inspect ([`docs/CONTAINER_SCAN_REPORT.md`](CONTAINER_SCAN_REPORT.md)) | **VERIFIED** |
| Trivy HIGH/CRITICAL & CycloneDX SBOM | `trivy 0.77.0` on `securestamp-api:v8`: Python `0` CVEs, Secrets `0`, fixable Debian CVEs `0` (`--ignore-unfixed --exit-code 1` exit `0`; `78` unfixed upstream Debian 13.8 items documented; `257` SBOM components) | **VERIFIED** |
| HTTPS Proxy & Network Isolation | `deploy/nginx.conf` + `deploy/docker-compose.yml`: `TLSv1.3`, HTTP->HTTPS `301`, HSTS/CSP `frame-ancestors 'none'`/`nosniff`/`DENY`, `HttpOnly+Secure+SameSite=strict` cookies, CSRF `403`, spoofed `X-Forwarded-For` ignored (`429`), `>26 MiB` -> `413`, Postgres/Redis/API ports closed on host ([`docs/POSTGRES_VERIFICATION.md`](POSTGRES_VERIFICATION.md)) | **VERIFIED** |
| Live PostgreSQL 16 Concurrency & Schema | `11/11` `tests/integration/test_postgres_compatibility.py` passing against `postgres:16-alpine`: single-winner `print_jobs` lock under 20 racing threads, nonce replay rejection, zero-fork multi-worker `pg_advisory_xact_lock` audit chain, two-person station approval (`403` self-approve), idempotent DDL | **VERIFIED** |
| 5-Minute Live Multi-Worker HTTP Load Test | `30,178` requests (`100.24 RPS`), `100` teachers + `20` challenge-signed operators + COE/admin, `0.0%` error rate, `p50=467.02 ms`, `p95=1941.22 ms` (meets `<2000 ms` budget), `0` DB locks/tracebacks | **VERIFIED** |
| Compose Chaos & Canary Plaintext Scan | `SIGKILL` API recovery, `409` job-lock persistence, Postgres restart, DB partition `503` fail-closed recovery, encrypted `pg_dump`/`pg_restore` parity across `28` tables + `AUDIT_CHAIN_HEAD`, `0` canary matches in Postgres/logs/`/tmp` | **VERIFIED** |
| Windows `liboqs 0.12.0` Native Build | MSVC `19.44.35230.0` + CMake `4.4.4` + `liboqs 0.12.0` -> `oqs.dll` (`2,613,248` B) + `liboqs-python 0.12.0` passed `mlkem_boot_self_test()` with `SECURESTAMP_ENV` unset ([`docs/RUNBOOK.md`](RUNBOOK.md) Section 7) | **VERIFIED** |
| Offline Suite, Route Auth, RLS & Frontend | `unittest discover -s tests`, `verify_route_auth.py` (`135` routes), `verify_rls_schema.py` (`18` tables), Vite `web` & `desktop` builds pass; clean `git clone` green | **VERIFIED** |

---

## 2. Human Sign-Off & Operational Gates Required Before Pilot / Go-Live

| # | Gate Item | Owner | Evidence Required | `HUMAN_TODO` Link | Status |
|---|---|---|---|---|---|
| **G1** | Baseline tag, encrypted offline backup of real `.env`/`keys/`/`vault.db`, confirm repo remote is private-only | Owner / IT Head | Offline archive SHA-256 + `git remote -v` + tag | Step 1 | **OPEN (Human)** |
| **G2** | Rotate all secrets & passwords (`SESSION_TOKEN_SECRET`, `JOB_SIGNING_KEY`, `AUDIT_SIGNING_KEY`, `FINGERPRINT_HMAC_SECRET`, `SUPABASE_SERVICE_KEY`, staff passwords); decide on `git filter-repo` history cleanup | Owner / Ops | Rotation log + `gitleaks` re-run | Step 2 | **OPEN (Human)** |
| **G3** | Appoint real named COE, second approvers (3 total), Institute Admin, and 2-of-3 Shamir custodians (`OWNER DECISION NEEDED`) | University Leadership | Signed appointments in [`KEY_CUSTODY_AND_RECOVERY.md`](KEY_CUSTODY_AND_RECOVERY.md) | Step 10 | **OPEN (Decision)** |
| **G4** | Choose production Postgres host & audit retention policy (`OWNER DECISION NEEDED`); eliminate ephemeral disk dependency | Owner / IT Head | Completed [`HOSTING_AND_BACKUPS.md`](HOSTING_AND_BACKUPS.md) | Step 10 | **OPEN (Decision)** |
| **G5** | Staging Supabase provisioning, disable public email/anon signups, run `scripts/probe_staging_rls.py --i-confirm-staging` | Ops / DB Admin | Clean exit `0` transcript | Step 6 | **OPEN (Human)** |
| **G6** | Two-person real station enrollment, D1(B) `--execute` migration after `--dry-run` on vault copy, `inventory_legacy_keys.py` clean (`0`) & physical USB destruction | COE + Second Approver | Migration log + exit `0` inventory scan | Step 7 | **OPEN (Human)** |
| **G7** | Real USB & network printer test print, `System32\spool\PRINTERS` empty check, `w32tm` NTP sync (`<=120s`), BitLocker, power-cut WAL test, Wireshark capture | Exam Cell + IT | Spool/Wireshark/WAL sign-off sheet | Step 8 | **OPEN (Hardware)** |
| **G8** | Authenticode signing cert, offline Minisign updater keypair, `cargo tauri build`, signed install & rollback rehearsal | Release Engineer | Signed installer + rollback log | Step 9 | **OPEN (Human)** |
| **G9** | Backup/restore drill on target production DB, SIEM alerting live, incident tabletop & role training | COE + IT + Admin | Drill transcript & attendance | Step 10 | **OPEN (Human)** |
| **G10** | Fresh-model re-verification (`docs/REVERIFY_PROMPT.md`), external pentest, clean `list_accounts_report.py --fail-on-pilot` (`exit 0` before live exams), dummy-paper pilot | Independent Reviewer + Owner | Reverify report + pentest sign-off | Step 11 | **OPEN (Final)** |

---

## 3. Pilot-to-Production Account Cutover & Host Separation Rule

- **Subdomain / Host Split Decision (One-PC Pilot):** Owner approved **skipping separate `admin.` / `coe.` subdomains for the one-PC pilot** (single host). Before any multi-host live university exam deployment, deploy `admin.` and `coe.` on separate hosts/subdomains with distinct TLS + CSP/origin rules.

Before moving from non-exam pilot rehearsals (`pilot-coe`, `pilot-approver-1`, `pilot-approver-2`, `pilot-*`) to **any real examination paper**:
1. Run `python scripts/list_accounts_report.py --fail-on-pilot` (and check `GET /api/v1/institute-admin/accounts-report`).
2. Delete/deactivate all `pilot-*` test accounts and purge pilot test batches/questions.
3. Rotate all cryptographic signing/session secrets and confirm `--fail-on-pilot` exits `0`.
