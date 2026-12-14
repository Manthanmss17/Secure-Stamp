# SecureStamp Pre-Production Human Checklist (`docs/HUMAN_TODO.md`)

Tasks below require live internet access, production secrets, external infrastructure, physical printers, code-signing certificates, or legal/governance sign-off that cannot be verified in an offline workstation sandbox.

---

## 1. Online CI Security Scanners & Supply-Chain Pinning (`G-02`, `B9`)

1. Run `.github/workflows/ci.yml` on GitHub Actions (or an online workstation with scanner tools installed) and remediate any findings before deployment:
   ```powershell
   .\.venv\Scripts\pip install pip-audit bandit semgrep ruff
   .\.venv\Scripts\ruff check .
   .\.venv\Scripts\bandit -r server.py audit_log.py job_spec.py pattern_schema.py encryption_engine fingerprinting forensics station_agent backend -ll
   .\.venv\Scripts\semgrep --config p/python --config p/javascript --error .
   .\.venv\Scripts\pip-audit -r requirements.txt
   cd frontend; npm audit --audit-level=high
   ```
2. Run secret history scanning across the full git repository:
   ```powershell
   gitleaks detect --source . --verbose
   trufflehog git file://. --only-verified
   ```
3. Build and scan the cloud API Docker image on an online Docker host (no Docker daemon in offline sandbox):
   ```bash
   # Resolve exact immutable base digest first, e.g. docker pull python:3.12-slim
   docker build --build-arg PYTHON_BASE_IMAGE=python:3.12-slim@sha256:<DIGEST> -f deploy/Dockerfile -t securestamp-api:release .
   trivy image --severity HIGH,CRITICAL --exit-code 1 securestamp-api:release
   trivy image --format cyclonedx --output securestamp-api-sbom.cdx.json securestamp-api:release
   ```
4. **Pin External CI & Supply-Chain Hashes:** Replace tag references in `.github/workflows/ci.yml` (`actions/checkout`, `actions/setup-python`, `actions/setup-node`, `aquasecurity/trivy-action`, `gitleaks/gitleaks-action`) with verified commit SHAs, pin `deploy/Dockerfile` `PYTHON_BASE_IMAGE` by `@sha256:...` digest, generate full multi-platform PyPI SHA-256 hashes (`pip-compile --generate-hashes --output-file=requirements.lock.txt requirements.txt` — also capturing `python-docx==1.1.2` and `psycopg[binary,pool]` for Postgres), and install **`liboqs==0.12.0` + `liboqs-python==0.12.0`** per [`docs/RUNBOOK.md`](RUNBOOK.md) Section 7 after recording & verifying the `0.12.0.tar.gz` SHA-256 checksum (`SECURESTAMP_ENV` unset or `production` fails closed without `liboqs`).

---

## 2. Secret Rotation & Git History Decision (`S1`, `S6`)

1. **Rotate immediately** all production credentials and secrets that ever used defaults or dev strings:
   - `SESSION_TOKEN_SECRET`, `JOB_SIGNING_KEY`, `AUDIT_SIGNING_KEY`, `FINGERPRINT_HMAC_SECRET` (>=32 bytes random hex/base64 each, all distinct).
   - `SUPABASE_SERVICE_KEY` (and ensure `SUPABASE_ANON_KEY` is never deployed to backend or print stations).
   - All COE, Teacher, Print Operator, and `INSTITUTE_ADMIN` passwords that ever used `"1234"` or `"admin@2026"`.
2. **Git History Decision (`4` historical commits touched old dev signing constant):**
   ```powershell
   # Optional: inspect affected commit SHAs without printing secret values:
   git log --oneline -S "securestamp-job-signing-key-dev-secret-32b"
   ```
   Decide whether to scrub repository git history with `git filter-repo` (coordinating force-push across all collaborators) or rely solely on rotated secrets in private repository settings.

---

## 3. Vault Migration to D1(B) Multi-Recipient Envelopes (`D1=B`)

> **CRITICAL SAFETY RULE:** Never run `--execute` directly on the live `vault.db` without verified backups and a copy dry-run first.

1. Back up the real `./vault.db` and `./keys/` to encrypted offline storage.
2. Create a throwaway copy and run a **dry-run** first:
   ```powershell
   Copy-Item .\vault.db .\vault_backup_copy.db
   .\.venv\Scripts\python.exe scripts/rotate_and_migrate_d1b.py --vault-db .\vault_backup_copy.db --dry-run
   ```
3. Enroll each print station's ML-KEM-768 + Ed25519 identity keys using two-person COE + second-approver out-of-band SHA-256 fingerprint confirmation (`/api/v1/admin/stations/enroll` -> `/api/v1/admin/stations/{station_id}/approve`).
4. Verify migrated decryption counts and AAD v2 roundtrips on the copy, complete a full dry print rehearsal, and **keep the original backup** before running `--execute` against the production vault with a documented rollback plan.
5. **Pre-existing local file note:** Review your local uncommitted diff on `question_segmenter.py` (`test_ocr_evaluation.py` Format C subquestion segmentation currently extracts `0` instead of `1` question due to that local diff; security tests leave `question_segmenter.py` untouched).

---

## 4. Staging Supabase RLS & PostgreSQL Integration Verification (`B3.3`, `B7.4`)

1. Create a **dedicated staging Supabase project** (never test against production!) and apply [`supabase_schema.sql`](../supabase_schema.sql).
2. Run the automated staging RLS denial probe against staging using the **anon key** and a test **authenticated user JWT**:
   ```powershell
   $env:STAGING_SUPABASE_URL="https://<staging-ref>.supabase.co"
   $env:STAGING_SUPABASE_ANON_KEY="<staging-anon-key>"
   $env:STAGING_USER_JWT="<staging-user-jwt>"   # optional
   .\.venv\Scripts\python.exe scripts/probe_staging_rls.py --i-confirm-staging
   ```
   Verify all 18 `public.*` tables and Storage buckets deny access (`401`/`403` or empty `[]`), and verify no `SECURITY DEFINER` PostgREST `/rpc/` functions leak rows.
3. Run backend integration tests against a live PostgreSQL container (`deploy/docker-compose.yml` postgres service) to verify `get_postgres_pool()` under multi-worker load (`DATABASE_URL=postgresql://...`).

---

## 5. Real Physical Printer & Print-Station Rehearsal (`B8`, `docs/PRINTER_SECURITY.md`)

1. Test on both a **USB-connected printer** and an **isolated-VLAN network printer** (prefer IPPS port `631`; disable HTTP admin, FTP, Telnet, SNMPv1/v2c, walk-up USB print, and scan-to-USB; disable job retention/mailbox; enable printer disk encryption + image overwrite).
2. Enable **BitLocker** on every Windows Print Station.
3. Run a full mock print, inspect `C:\Windows\System32\spool\PRINTERS\` afterward to confirm zero residual `.SPL`/`.SHD` job files, and search station disk + logs for any question canary strings.
4. Perform an intentional **power-cut / process kill (`taskkill /F`) mid-print** and verify `station_wal.jsonl` halts restart cleanly until the Print Operator verifies physical page tally and reconciles without duplicate printed pages.

---

## 6. Windows Desktop Build, Code Signing & Auto-Update (`B9`, `docs/DESKTOP.md`)

1. Obtain an EV / institutional **Windows Authenticode code-signing certificate** and a **Tauri Minisign updater keypair**; replace `REPLACE_WITH_MINISIGN_PUBLIC_KEY_IN_RELEASE_CI` in [`desktop/src-tauri/tauri.conf.json`](../desktop/src-tauri/tauri.conf.json).
2. On a clean Windows build machine with Rust + MSVC + Node installed, verify:
   ```powershell
   cd frontend; $env:VITE_TARGET="desktop"; npm run build
   cd ..\desktop\src-tauri; cargo tauri build
   ```
3. Bundle the frozen `station-agent.exe` sidecar under `binaries/station-agent.exe`, sign both the sidecar and installer with `signtool`, and rehearse signed auto-update **and** rollback on an offline test station.

---

## 7. Governance, Monitoring & Operational Readiness

1. Complete a full **Backup & Restore Drill** (`vault.db` / Postgres + station keystores + audit logs).
2. Configure alerting for: `LOGIN_RATE_LIMIT` / repeated `401` failures, `EMERGENCY_FREEZE_ENABLED`, `audit-logs/verify` mismatches, and `PRINT_OPERATOR` strike lockouts.
3. Execute an **incident-response tabletop** (Freeze activation -> Station revocation -> D1(B) re-wrap -> Lost printer procedure per [`docs/RUNBOOK.md`](RUNBOOK.md)).
4. Train COE, Print Operators, and Institute Admins on two-person station approval and forensic human-review policy (`PROBABLE_MATCH` / `"indicative, not proof"`).
5. Run a **pilot exam with non-sensitive dummy/non-exam papers**, commission an **independent external penetration test** prior to live university exams, and verify compliance with applicable institutional/regional data-protection regulations for faculty/staff identifiers.
