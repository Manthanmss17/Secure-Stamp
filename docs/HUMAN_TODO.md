# SecureStamp Pre-Pilot & Pre-Production Human Runbook (`docs/HUMAN_TODO.md`)

Strict dependency-ordered checklist. Do **not** skip steps out of order. Items marked `[OWNER DECISION NEEDED]` require explicit sign-off in `docs/KEY_CUSTODY_AND_RECOVERY.md` / `docs/HOSTING_AND_BACKUPS.md`.

---

## Ordered Execution Runbook

### Step 1 — Branch, Tag, Offline Backup & Private Remote Verification
- **Prerequisite:** Local repository at validated release commit (`pre-pilot` branch / tagged baseline).
- **Actions:**
  1. Create an annotated baseline tag before any credential or vault operation (`git tag -a pre-pilot-baseline -m "Pre-pilot baseline"`).
  2. Back up real `.env`, `./keys/`, and `./vault.db` offline to an encrypted archive (`7z`/BitLocker-encrypted removable vault stored physically with the COE). Never commit or push these files.
  3. Confirm **every git remote is private** (`git remote -v`). Because 4 historical commits contain the retired development signing string, **if this repository was ever public, treat every historical secret as permanently compromised**.
- **Done when:** Offline encrypted backup hash is recorded and verified, git tag exists, and private-only remote custody is confirmed.

### Step 2 — Secret & Credential Rotation (Before Any Remote Push)
- **Prerequisite:** Step 1 complete.
- **Actions:**
  1. Generate distinct >=32-byte CSPRNG values for `SESSION_TOKEN_SECRET`, `JOB_SIGNING_KEY`, `AUDIT_SIGNING_KEY`, and `FINGERPRINT_HMAC_SECRET`.
  2. Rotate `SUPABASE_SERVICE_KEY` (never deploy `SUPABASE_ANON_KEY` to backend services or print stations).
  3. Reset every COE, Teacher, Print Operator, and `INSTITUTE_ADMIN` password that ever used `"1234"`, `"admin@2026"`, or any seeded dev value.
  4. Decide whether to scrub the 4 historical commits with `git filter-repo` (`git log --oneline -S "securestamp-job-signing-key-dev-secret-32b"`).
  5. **Production Secret Placement:** Store cloud secrets in your host secret manager / container runtime environment; store station secrets in **Windows Credential Manager / DPAPI** (via `station_agent.secret_loader`) — **never deploy plaintext `.env` files onto Windows print stations**.
- **Done when:** Zero historical/default secrets exist in any active secret store or station configuration, and `.env` is absent from all print stations.

### Step 3 — Clean-Room Fresh-Install Test (**DONE FOR `pre-pilot` DEPENDENCY BASELINE — RE-RUN AFTER FINAL ROTATION/LIBOQS**)
- **Prerequisite:** Step 2 complete (or offline throwaway test env variables only).
- **Evidence recorded on `pre-pilot`:** Clean `git clone --branch pre-pilot` installed cleanly with `pip install --require-hashes -r requirements.lock.txt` and `frontend` `npm ci`; `verify_route_auth.py`, `verify_rls_schema.py`, Vite `web`/`desktop` builds, and the full test suite (`tests/e2e/test_t4_full_role_workflows.py` fixed in `3579f7e`) passed with exit code `0`. Re-run after applying Steps 1–2 and Step 5 on the target host.
- **Actions:**
  1. Clone the release commit into a brand-new folder outside the dev workspace (`git clone <repo> clean_check`).
  2. Create a clean Python 3.12 virtualenv, run `pip install --require-hashes -r requirements.lock.txt`, and run `cd frontend && npm ci`.
  3. Run `python -m unittest discover -s tests`, `scripts/verify_route_auth.py`, `scripts/verify_rls_schema.py`, and both `VITE_TARGET=web` and `VITE_TARGET=desktop` builds.
- **Done when:** Clean clone on the final release tag installs from hashed lockfiles and passes every suite with exit code `0`.

### Step 4 — Online Security Scanners, Digest Pinning & Hashed Lockfiles (**SCANNERS, PINS & LOCKFILES DONE IN `3393c40`/`b173ea6`/`11cb280`; DOCKER BUILD + TRIVY STILL NEEDED**)
- **Prerequisite:** Step 3 passes; online CI runner or clean workstation with Docker/Trivy available.
- **Evidence recorded on `pre-pilot`:**
  - `pip-audit 2.10.1` (`0` vulns), `npm audit` (`0` vulns after `vite@8.4.0` + `source-map-js@1.3.0`), `bandit 1.9.4` (`0` High after MD5->SHA256 fix), `semgrep 1.189.0` (`0` Error after Sumatra printer validation), `ruff 0.17.7` (real `datetime` `F821` fixed), `gitleaks v8.30.1` (`6` retired test literals in history, `0` in `HEAD`), `trufflehog 3.100.1` (`0` verified secrets). Full report: [`docs/ONLINE_SCAN_REPORT.md`](ONLINE_SCAN_REPORT.md).
  - `.github/workflows/ci.yml` Actions pinned by verified 40-char commit SHAs (`b173ea6`); `deploy/Dockerfile` & `deploy/docker-compose.yml` base images pinned by Registry v2 `@sha256:` digests; `requirements.lock.txt` (`68` packages) verified with `--require-hashes` on Windows and `67/67` non-Windows `manylinux_2_28_x86_64` wheels on Linux.
- **Remaining Actions (Owner / CI Runner with Docker):**
  1. Trigger `.github/workflows/ci.yml` on GitHub Actions (or run locally on Linux with Docker + Trivy installed) to execute `docker build -f deploy/Dockerfile -t securestamp-api:ci .`, verify non-root/read-only/healthcheck runtime behavior, and confirm `trivy image --severity HIGH,CRITICAL --exit-code 1` + CycloneDX SBOM generation pass with `0` High/Critical OS or package CVEs.
  2. Re-run `gitleaks` / `trufflehog` after any Step 2 secret rotation or optional history rewrite.
- **Done when:** CI pipeline (including `container-supply-chain` Docker build + `trivy` HIGH/CRITICAL gate + SBOM) completes green with exit code `0`.

### Step 5 — Audited `liboqs` Native C Library + `liboqs-python` Wrapper Build
- **Prerequisite:** Step 4 complete; MSVC + CMake (Windows) or GCC + CMake (Debian container).
- **Important Note:** **`liboqs` is a native C cryptographic library — NOT a plain `pip install liboqs==...` package.** You must compile `liboqs` from pinned source (`0.12.0`) or install a verified, checksummed prebuilt `oqs.dll` (`liboqs.so`) AND install the matching **`liboqs-python==0.12.0`** Python wrapper, following [`docs/RUNBOOK.md`](RUNBOOK.md) Section 7 step-by-step.
- **Actions:**
  1. Build/install `liboqs` `0.12.0` + `liboqs-python==0.12.0` after verifying archive SHA-256 checksums on one Windows print station PC and inside the cloud Docker image.
  2. Boot both `backend.app.main:app` and `station_agent.api:station_app` with `SECURESTAMP_ENV=production` (and with `SECURESTAMP_ENV` unset) and verify startup log emits `[BOOT] ML-KEM-768 self-test PASS backend=liboqs constant_time=True kat=PASS`.
- **Done when:** Both cloud API and Windows station boot cleanly in production mode using constant-time `liboqs` (no `kyber_py` fallback).

### Step 6 — Staging Supabase Provisioning, RLS & Public-Signup Lockdown
- **Prerequisite:** Step 5 verified; dedicated **staging** Supabase project (never run against production).
- **Actions:**
  1. Apply [`supabase_schema.sql`](../supabase_schema.sql) to staging.
  2. In Supabase Dashboard -> **Authentication -> Providers / Settings**: disable **Enable new user signups** (`disable_signup = true`) and disable **Anonymous sign-ins** (`allow_anonymous_sign_ins = false`).
  3. Run the staging RLS + signup probe (`STAGING_SUPABASE_URL` + `STAGING_SUPABASE_ANON_KEY`):
     ```powershell
     .\.venv\Scripts\python.exe scripts/probe_staging_rls.py --i-confirm-staging
     ```
     Confirm zero accessible rows/buckets across all 18 tables, storage, and `/auth/v1/signup` refusal.
- **Done when:** `probe_staging_rls.py` exits `0` with public signup confirmed disabled.

### Step 7 — Station Enrollment, D1(B) Migration & Legacy Key Media Destruction
- **Prerequisite:** Steps 1, 2, 5, and 6 complete.
- **Actions:**
  1. Generate per-station ML-KEM-768 + Ed25519 keys locally on each print station via `station_agent/station_keystore.py` (never export private keys).
  2. Propose enrollment (`POST /api/v1/admin/stations/enroll`) and have a **second authorized approver** confirm the out-of-band SHA-256 public-key fingerprint (`POST /api/v1/admin/stations/{station_id}/approve`).
  3. Dry-run vault migration against a **copy** of `vault.db` first:
     ```powershell
     Copy-Item .\vault.db .\vault_copy.db
     .\.venv\Scripts\python.exe scripts/rotate_and_migrate_d1b.py --vault-db .\vault_copy.db --dry-run
     ```
  4. Verify encrypted row counts and AAD v2 decryption roundtrips on the copy, keep offline backups intact, and only then run `--execute` on the production vault.
  5. **Legacy Key Inventory & Physical Media Destruction:** Run `.\.venv\Scripts\python.exe scripts/inventory_legacy_keys.py <paths-and-drives>` across every workstation, backup folder, and retired USB pendrive until zero legacy files (`secret_key.json`, `usb_hardware.key`, `station_public.key`, `key_metadata.json`, `print_job.json`) remain. **Hardware caveat:** overwriting files on USB flash drives or SSDs does **not** guarantee erasure due to wear-leveling; physically crush/shred retired USB pendrives or full-disk encrypt + repartition + overwrite whole media before disposal.
- **Done when:** All exam rows are wrapped under D1(B) active station envelopes and `inventory_legacy_keys.py` returns exit `0` across all stations and retired media.

### Step 8 — Physical Printer, BitLocker, Clock Sync & Network Capture Rehearsal
- **Prerequisite:** Step 7 complete; physical exam printers ready.
- **Actions:**
  1. Configure **NTP / Windows Time (`w32tm`)** on every print station and verify station-vs-server clock skew stays within the configured readiness gate (`120 s` max tolerance in `station_agent.printer_health`).
  2. Enable **BitLocker** with TPM PIN on every Windows print station and harden printers per [`docs/PRINTER_SECURITY.md`](PRINTER_SECURITY.md) (disable walk-up USB print/scan, disable disk/job retention, enable disk encryption + overwrite, disable FTP/Telnet/SNMPv1-v2, restrict to USB or isolated print VLAN + IPPS `631`).
  3. Run test prints over both **USB** and **network** printers: inspect `C:\Windows\System32\spool\PRINTERS\` afterward (confirm 0 residual `.SPL`/`.SHD` files), run an intentional `taskkill /F` mid-print power-cut rehearsal verifying `station_wal.jsonl` blocks reprint until operator tally verification, and inspect Wireshark/tcpdump packet capture to verify encrypted TLS/IPPS traffic and zero unexpected outbound traffic or plaintext leaks.
- **Done when:** USB + network print rehearsals, power-cut recovery, spool check, clock-sync check, and packet capture all pass with canary strings absent from disk and network traces.

### Step 9 — Authenticode Signing, Tauri Updater Custody & Rollback Drill
- **Prerequisite:** Step 8 complete; clean Windows build host with Rust, MSVC, EV/institutional Authenticode certificate, and offline Minisign keypair.
- **Actions:**
  1. Generate Tauri updater Minisign keys; store the **Minisign private key offline** (HSM / air-gapped vault) and place only the public key into [`desktop/src-tauri/tauri.conf.json`](../desktop/src-tauri/tauri.conf.json).
  2. Build frontend (`VITE_TARGET=desktop npm run build`), bundle frozen `binaries/station-agent.exe`, run `cargo tauri build`, and Authenticode-sign (`signtool`) both binary and NSIS/MSI installer.
  3. Test auto-update **and rollback** on a dedicated non-production test station.
- **Done when:** Signed installer installs cleanly, SmartScreen/Authenticode validates, signed update succeeds, and rollback restores prior version cleanly.

### Step 10 — Hosting, TLS/Proxy, Persistent Postgres, Backups & Governance Readiness
- **Prerequisite:** Steps 4–9 complete; owner answers resolved in [`docs/KEY_CUSTODY_AND_RECOVERY.md`](KEY_CUSTODY_AND_RECOVERY.md) and [`docs/HOSTING_AND_BACKUPS.md`](HOSTING_AND_BACKUPS.md).
- **Actions:**
  1. Provision **persistent managed PostgreSQL** (Render's container disk is ephemeral — `vault.db`, local logs, and keys are wiped on redeploy if not on persistent Postgres + cloud storage). Configure automated encrypted backups and run [`scripts/backup_vault.py`](../scripts/backup_vault.py) + [`scripts/restore_vault_check.py`](../scripts/restore_vault_check.py) end-to-end.
  2. Configure TLS 1.2+ edge termination (`deploy/Caddyfile` or `deploy/nginx.conf` with HSTS + request size limits + rate limits) and run uvicorn with `--proxy-headers --forwarded-allow-ips=<PROXY_INTERNAL_IP_ONLY>` (and matching `TRUSTED_PROXY_IPS`). Verify untrusted spoofed `X-Forwarded-For` / `X-Forwarded-Proto` headers are ignored.
  3. **[OWNER DECISION NEEDED]** Finalize **key custody & recovery plan** (COE succession/lockout, second approver quorum, optional Shamir 2-of-3 recovery, station loss rotation cadence) in [`docs/KEY_CUSTODY_AND_RECOVERY.md`](KEY_CUSTODY_AND_RECOVERY.md).
  4. **[OWNER DECISION NEEDED]** Finalize **audit-log retention period and read/export access policy** (personal data fields: operator/faculty usernames, full names, IP/rate-limit records; restricted export to `COE` / `INSTITUTE_ADMIN`) and wire SIEM alerts (`429` bursts, `EMERGENCY_FREEZE_ENABLED`, `audit-logs/verify` mismatches, operator lockouts).
  5. Complete an **incident-response tabletop** (Freeze -> Station revocation -> D1(B) re-wrap -> Lost printer) and train COE, Faculty, Operators, and Institute Admins (including mandatory human review for `PROBABLE_MATCH` forensics).
- **Done when:** Restore drill verifies row counts & hash-chain heads, trusted-proxy TLS passes live header checks, monitoring alerts fire, and governance owners sign off.

### Step 11 — Independent Re-Verification, External Pentest & Non-Exam Pilot
- **Prerequisite:** Steps 1–10 complete (`Go` prerequisites met in [`docs/PILOT_READINESS.md`](PILOT_READINESS.md)).
- **Actions:**
  1. Run [`docs/REVERIFY_PROMPT.md`](REVERIFY_PROMPT.md) in a **fresh session using a different model** and verify `>= 15` mutation probes + full route-auth/redteam pass cleanly.
  2. Commission an **independent external penetration test** covering API auth, station pairing, D1(B) key custody, and forensic bounds; verify data-protection compliance for staff identifiers in your jurisdiction.
  3. Execute a monitored **pilot rehearsal using non-exam / dummy question papers** end-to-end before authorizing any real university examination paper.
- **Done when:** External pentest findings are closed, re-verification passes, and the dummy-paper pilot concludes with zero plaintext residue or integrity anomalies.

---

## Standalone OCR Code Note (Out of Security Scope)
- **Pre-existing local diff on `question_segmenter.py`:** Working tree carries an uncommitted local edit to `question_segmenter.py` (untouched by security commits). Verified in scratch copy: `HEAD:question_segmenter.py` fails `test_ocr_evaluation.py` Format A (`0/3`), whereas the uncommitted diff passes Formats A & B (`3/3`) and fails Format C subquestion segmentation (`0/1`). Review, complete, or stash/revert that OCR edit independently before tagging Step 1.
