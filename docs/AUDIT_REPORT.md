# SecureStamp (`secure-stamp2`) Consolidated Security & Architecture Audit Report

**Repository:** `D:\secure-stamp2`  
**Audit Date:** 2026-12-12  
**Remediation Completed:** 2026-12-14 (Waves 0–5 + v5 Hardening `T1`–`T6`)  
**Scope:** Audit 1 (`server.py`, `crypto_core.py`, `ingestion.py`, `provision_key.py`, `edge_node/*`) and Audit 2 (`docs/SCAN_REPORT_PART2.md` covering `job_spec.py`, `audit_log.py`, `pattern_schema.py`, `fingerprinting/*`, `forensics/*`, `encryption_engine/*`, `frontend/**`, `supabase_schema.sql`, deploy configs, tests, and docs).

---

## 1. Executive Summary & Outcomes

- **Phase 1 Audit Result:** All **63/63** registry findings (plus K1–K7 sub-findings) were **CONFIRMED** in the pre-remediation codebase (`0 ALREADY FIXED`, `0 NOT REPRODUCED`).
- **Owner Decisions Executed:**
  - **D1 = Option (B):** Multi-recipient ML-KEM-768 station envelope (`backend/` / cloud holds only station public keys; private keys remain Argon2id-wrapped locally on stations via `station_agent/station_keystore.py`; re-wrap migration via `scripts/rotate_and_migrate_d1b.py`).
  - **D2 = Yes:** Retired and deleted legacy RSA-2048 & USB demo code (`provision_key.py`, `edge_node.py`, `run_securestamp.py`, `/api/v1/simulate-edge-print`, `PhysicalKeyProvisioningCard`, `simulated_usb/`, and duplicate `edge_node/` folder).
  - **D3 = Yes:** Migrated to server-issued `HttpOnly; SameSite=Strict` cookies + CSRF token (`ss_csrf_token`), `/api/v1/auth/me`, token revocation (`token_version`), and strict `service_role`-only RLS across all 18 `public.*` Supabase tables.
  - **D4 = Yes:** Executed Section 7 dead-file cleanup, archived Phase-0 planning docs into `docs/archive/`, and synchronized Section 8 documentation.
- **Automated Verification Gates:**
  - Route authorization gate (`scripts/verify_route_auth.py`): **136/136** routes verified with explicit auth/role dependencies (`cloud=126`, `station=10`).
  - Supabase RLS schema gate (`scripts/verify_rls_schema.py`): **18/18** `public.*` tables verified with `ENABLE ROW LEVEL SECURITY` + `service_role` policy.
  - Offline security, E2E, and chaos suite (`python -m unittest discover -s tests`): **146** discovered (**134** executed offline, **12** env-gated skips for live Postgres `DATABASE_URL` / live Docker / live Nginx when unset; `tests/offline_guard.py` blocks outbound sockets, redirects `VAULT_DB_PATH`/`ingestion.VAULT_DB_PATH`/audit/forensics to `tmp_path`, forces `ALLOW_TEST_PAPER_PREVIEW=0` by default).
  - Independent adversarial harness (`phase_c_redteam.py` / `reverify_auth_and_redteam.py`): **20/20** scenarios rejected/contained safely across both cloud and station apps.
  - Frontend builds & lint (`frontend/`): `VITE_TARGET=web` and `VITE_TARGET=desktop` production builds exit 0 (`PrintOperatorPortal` and `LivePrintConsole` compiled out of `web` build via `__ENABLE_DESKTOP_OPERATOR__`); `oxlint` reports `0` errors (`80` non-security compiler/hook/style warnings down from `114`, zero `[INEFFECTIVE_DYNAMIC_IMPORT]` warnings).
<!-- BEGIN:report_metrics -->
- **Generated Metrics (`scripts/report_metrics.py`):**
  - **Routes (`verify_route_auth.py`):** `145` total (`cloud=130`, `station=15`).
  - **Offline Test Suite (`tests/`):** `166` discovered (`154` executed offline, `12` env-gated skips: 9 Postgres `DATABASE_URL`, 2 Docker `SECURESTAMP_CONTAINER_IMAGE`, 1 Nginx `SECURESTAMP_TEST_NGINX`).
  - **Dependencies & Lockfiles:** `requirements.txt` `25/25` pinned (`==`); `requirements.lock.txt` `72` packages / `1903` `--hash=sha256:` entries; `frontend/package-lock.json` `71/71` packages with `integrity`.
  - **Largest Runtime Modules (LOC):** `station_agent/paper_builder.py` (2508), `ingestion.py` (1988), `forensics/geometric_extractor.py` (1849), `station_agent/printer_health.py` (1589), `fingerprinting/fingerprint_registry.py` (1527).
  - **Largest `backend/` Modules (LOC):** max `backend/app/repositories/users_db.py` (`1477` lines); top 5: `backend/app/repositories/users_db.py` (1477), `backend/app/repositories/jobs_blueprints_db.py` (1237), `backend/app/api/v1/institute_admin.py` (1101), `backend/app/core/auth.py` (1076), `backend/app/api/v1/coe.py` (1015).
<!-- END:report_metrics -->

---

## 2. Attack Chains Closure Summary

| Chain | Pre-Fix Issue | Current Disposition |
| :--- | :--- | :--- |
| **CH1** Vault Takeover | Plaintext server master SK + wrapped copies in RLS-disabled `print_operators` + default passwords + anon key exposure | **FIXED (`51876c4`, `2c4de8a`, `46e3a49`)**: RLS `service_role`-only on all 18 tables; no default passwords; D1(B) station public-key enrollment with Argon2id key wrapping. |
| **CH2** Login Theater | Open `require_coe_or_teacher` fallback, unauthenticated blueprint/teacher routes, client-side `'1234'` COE gate | **FIXED (`bf10f78`, `f26702a`)**: Every route verified by `verify_route_auth.py`; server `/api/v1/auth/me` + `HttpOnly` cookie session + CSRF; UI gate is presentation-only. |
| **CH3** Repo Wipe | Spoofable `testclient` localhost gate + default `'1234'` + path traversal into `shutil.rmtree` | **FIXED (`5dee5ab`, `46e3a49`, `7dccdb0`)**: Strict `^INV-[A-F0-9]{12}$` regex + `commonpath` containment + negative traversal tests + real session auth. |
| **CH4** Empty Cloud Edge Trail | `edge_node/audit_emitter.py` wrote to non-existent `public.events` and swallowed offline failures | **FIXED (`93519c1`)**: Standardized on `public.audit_logs` + persistent offline retry queue (`flush_offline_queue`). |

---

## 3. Complete Findings Registry & Remediation Matrix

### 3.1 Critical Findings

| ID | Phase 1 Status | Post-Fix Status | Key Fix Commit(s) & Evidence |
| :--- | :--- | :--- | :--- |
| **F-01** | **CONFIRMED** | **FIXED** | `5dee5ab`: Strict `^INV-[A-F0-9]{12}$` validation in route + `fingerprint_registry.py`, `commonpath` containment, traversal tests (`test_forensic_path_traversal.py`). |
| **S1** | **CONFIRMED** | **FIXED** | `46e3a49`: Separate `SESSION_TOKEN_SECRET`, `JOB_SIGNING_KEY`, `AUDIT_SIGNING_KEY`, `FINGERPRINT_HMAC_SECRET`; fail-closed boot validator (>=32B, no known defaults); PyJWT HS256 w/ `exp`/`iat`/`jti`. **Operator action:** rotate any historical env keys and consider git history scrub (`4` commits touched old dev fallback string). |
| **S2** | **CONFIRMED** | **FIXED** | `bf10f78`, `1839f09`: Replaced open `require_coe_or_teacher` with strict `require_role(...)`; 401 when unauthenticated; verified across all 98 routes by `scripts/verify_route_auth.py`. |
| **S3** | **CONFIRMED** | **FIXED** | `bf10f78`: `/save-blueprint` requires COE, `/get-blueprint` requires authenticated role, real actor `username` recorded. |
| **S4** | **CONFIRMED** | **FIXED** | `bf10f78`: `GET /api/v1/teacher/my-submissions` derives `teacher_id` from verified JWT/cookie identity (IDOR eliminated). |
| **S5** | **CONFIRMED** | **FIXED** | `46e3a49`: Explicit `CORS_ALLOWED_ORIGINS` allowlist; generic error responses with request ID; stack traces server-side only. |
| **S6** | **CONFIRMED** | **FIXED** | `46e3a49`, `ae363a4`, `172f6d1`: Removed `"1234"`, `"admin@2026"`, and `.env.example` default credentials; fail closed on unset bootstrap credentials. |
| **X-01 / D1** | **CONFIRMED** | **FIXED (D1-B)** | `2c4de8a`, `172f6d1`: Implemented multi-recipient ML-KEM-768 station envelopes (`encrypt_question_for_stations`, `/api/v1/admin/stations*`, `scripts/rotate_and_migrate_d1b.py`) and updated docs honestly. |
| **U1** | **CONFIRMED** | **FIXED** | `90bd624`, `172f6d1`: Retired and removed `provision_key.py`, `edge_node/key_source.py`, `edge_node/drive_detect.py`, and all USB provisioning routes; rotation script provided in `scripts/rotate_and_migrate_d1b.py`. |
| **U2** | **CONFIRMED** | **FIXED** | `90bd624`, `172f6d1`: Removed `build_exam_pdf` / `./out/<job_id>.pdf` / `os.startfile` disk path; RAM-to-GDI streaming only (`station_agent/paper_builder.py`). |

### 3.2 High Findings

| ID | Phase 1 Status | Post-Fix Status | Key Fix Commit(s) & Evidence |
| :--- | :--- | :--- | :--- |
| **S7** | **CONFIRMED** | **FIXED** | `7dccdb0`: Removed `"testclient"` whitelist and spoofable client-host trust; configured `TRUSTED_PROXY_IPS` + strict RBAC tokens. |
| **S8** | **CONFIRMED** | **FIXED** | `7dccdb0`, `f26702a`: Removed `X-Admin-Password` header bypass from `server.py` and `frontend/src/lib/api.js`; migrated COE to per-user accounts. |
| **S9** | **CONFIRMED** | **FIXED** | `7dccdb0`: Upgraded account password hashing to Argon2id (64 MiB, `t=3`, `p=2`, transparent rehash from legacy PBKDF2 on login) + login rate limiting & exponential backoff. |
| **S11** | **CONFIRMED** | **FIXED** | `7dccdb0`, `2c4de8a`: Unified strict `_enforce_role_guard` / `require_role` (401/403); D1(B) provides key custody isolation once existing vault rows are migrated via `rotate_and_migrate_d1b.py`. |
| **R-01** | **CONFIRMED** | **FIXED** | `bf10f78`, `f26702a`: Removed client-side `'1234'` / `'admin'` gate; auth restored via server `/api/v1/auth/me`; UI gating is presentation-only. |
| **R-02** | **CONFIRMED** | **FIXED** | `1839f09`, `f26702a`: Migrated browser auth to `HttpOnly; SameSite=Strict` cookie (`ss_session`) + `X-CSRF-Token`, `/api/v1/auth/refresh`, `/api/v1/auth/logout` (`token_version` bump); removed `localStorage` tokens. |
| **W-01** | **CONFIRMED** | **FIXED** | `51876c4`: Enabled RLS with `service_role`-only policies across all 18 `public.*` tables in `supabase_schema.sql` (`anon` & `authenticated` revoked), verified by `scripts/verify_rls_schema.py`. |
| **J-01** | **CONFIRMED** | **FIXED** | `93519c1`: Canonical `pattern_hash`, `pattern_id`, `paper_size`, and `selected_qids_lock_digest` bound into Ed25519 job payload; verifier recomputes `pattern_hash` and rejects mismatch. |
| **A-01** | **CONFIRMED** | **FIXED** | `93519c1`: Keyed HMAC (`AUDIT_SIGNING_KEY`) + SHA-256 chain + `.head.json` truncation anchor; fail-closed on missing/corrupted/truncated logs; `/api/v1/institute-admin/audit-logs/verify` checks both local and `public.audit_logs`. |
| **F-02** | **CONFIRMED** | **FIXED** | `546beab`: Layer 3 keys derive from `FINGERPRINT_HMAC_SECRET`; Layer 3 disabled by default (`F-09`). |
| **F-03** | **CONFIRMED** | **FIXED** | `73fd707`: Removed fabricated DB-copied `hmac_prefix`; added Bonferroni z-score + runner-up margin gate on QGEO v4; `_verify_observed_correlation_bits` verifies observed extracted bits. |
| **F-04** | **CONFIRMED** | **FIXED** | `546beab`: Added confidence gates (`>=0.80` VERIFIED, `>=0.60` PROBABLE_MATCH, else INCONCLUSIVE); stopped promoting `PROBABLE_MATCH` to `VERIFIED`; downgraded when `pdf_hash_match=False`; added mandatory *"indicative, not proof — human review required"* warning. |
| **F-05** | **CONFIRMED** | **FIXED** | `73fd707`: Streamed <=25 MB limit (`_read_upload_with_limit` -> 413), `MAX_PDF_PAGES=50`, 3000pt MediaBox cap, `Image.MAX_IMAGE_PIXELS` bomb guard, parse-error handling, thread/worker offloading with 90s timeout. |
| **E-01** | **CONFIRMED** | **FIXED** | `ae363a4`: `keygen.py` refuses overwrite unless `--force`, restricts file ACLs, and passphrase-wraps `secret_key.json` at rest. |
| **E-02** | **CONFIRMED** | **FIXED** | `ae363a4`: Paginated `.range()` QID lookup past 1,000 rows; insert-only by default (`skip_existing`) rather than blind overwrite. |
| **D-01** | **CONFIRMED** | **FIXED** | `90bd624`, `172f6d1`: Deleted `edge_node.py`, `run_securestamp.py`, `./tmpfs_sandbox`, and `./simulated_printer_spool.txt` paths. |
| **S10** | **CONFIRMED** | **FIXED** | `90bd624`, `172f6d1`: Removed `/api/v1/simulate-edge-print` and legacy RSA PIN ingestion flows. |
| **I1** | **CONFIRMED** | **FIXED** | `90bd624`: Removed legacy RSA-2048 SQLite `encrypted_questions` dual-vault; ML-KEM insert-only path retained. |
| **K1–K7** | **CONFIRMED** | **FIXED / DOCUMENTED** | `2c4de8a`: Added ML-KEM-768 KAT vectors (`liboqs` optional runtime backend + ACVP-validated deterministic fallback, K1), accurate algo labeling (`ML-KEM-768+AES-256-GCM`, K2), canonical JSON length-prefixed AAD v2 + v1 compat (K3), Argon2id wrap bound to `username`+`key_id` + stored params (K4), minimized SK copies & documented Python immutable bytes reality (K5/E-04), strict key/ciphertext/nonce lengths & `b64decode(validate=True)` (K6), removed dead `generate_dek()` (K7). |
| **U3, U4** | **CONFIRMED** | **FIXED** | `90bd624`: Removed `edge_node/drive_detect.py`, `ALLOWED_SERIALS`, and `EDGE_DRIVE_PATH`. |
| **U5** | **CONFIRMED** | **FIXED** | `90bd624`, `93519c1`: Removed `state.py` / `rearm.py`; implemented atomic server-side job state machine (`BEGIN IMMEDIATE` -> `PRINTING_IN_PROGRESS`) + unique idempotency constraint. |
| **U6** | **CONFIRMED** | **FIXED** | `90bd624`: Removed static `EDGE_OTP=1234` and unsafe comparison. |
| **U7** | **CONFIRMED** | **FIXED** | `51876c4`, `1839f09`: Removed station `SUPABASE_ANON_KEY` reliance; backend enforces `SUPABASE_SERVICE_KEY`; RLS blocks anon; desktop uses authenticated `X-Station-Token` gateway. |
| **U8** | **CONFIRMED** | **FIXED** | `90bd624`: Removed import-time `purge_printer_spooler()` side effect; spool purge now targets explicitly selected printer on operator action only. |
| **U9** | **CONFIRMED** | **ENFORCED IN CHECK / HARDWARE ADVISORY (`ed20b10`..`f9c0fb3`, `docs/PRINTER_SECURITY.md`)** | `station_agent/printer_health.py`: Masquerading OS binary names outside SystemRoot/Program Files or failing `probe_authenticode_signed` and unsigned executables running out of Temp/Downloads now force `BLOCK` (`overall_ready=False`) alongside active remote-desktop/remote-tool blocks; USB/network transport gating applied. **Boundary note:** host enforcement remains advisory against an operator holding local Windows Administrator privileges. |
| **U10** | **CONFIRMED** | **FIXED** | `93519c1`: Standardized station emitter on `public.audit_logs`, added persistent retry/flush (`flush_offline_queue`), warning logs, and removed repo self-test queue artifact. |
| **T-01** | **CONFIRMED** | **FIXED** | `fbdaa1c`, `8b954c0`, `db8aacf`: Added `tests/offline_guard.py` + `tests/conftest.py` blocking outbound non-loopback sockets, clearing `SUPABASE_*`, mocking cloud clients, pinning `ALLOW_TEST_PAPER_PREVIEW=0`, and redirecting `VAULT_DB_PATH` + `ingestion.VAULT_DB_PATH` + audit/forensic paths to `tmp_path`. |
| **X-02** | **CONFIRMED** | **FIXED** | Wave 5b: Synchronized `README.md`, `encryption_engine/README.md`, `edge_node/README.md`, `station_agent/README.md`, and archived Phase-0 docs into `docs/archive/`. |

### 3.3 Medium, Low & Info Findings

| ID(s) | Phase 1 Status | Post-Fix Status | Summary of Fix / Disposition |
| :--- | :--- | :--- | :--- |
| **S-M1** | **CONFIRMED** | **FIXED (`1839f09`)** | Strikes (`operator_violation_state`), live progress (`print_job_progress`), and consumed previews (`consumed_test_previews`) persisted in DB across restarts. |
| **S-M2, F-06** | **CONFIRMED** | **FIXED (`73fd707`, `1839f09`)** | Removed `SUPABASE_ANON_KEY` fallback in `server.py` & `fingerprint_registry.py`; cloud config mismatches fail loudly and log role (never keys). |
| **S-M3** | **CONFIRMED** | **FIXED (`bfbe6c9`, `ed20b10`)** | Split monolith `server.py` (now `199`-line facade) into `backend/app/` (`126` cloud routes across `v1` + legacy aliases, non-importable from `station_agent` — AST-verified) and `station_agent/api.py` (`10` hardware/GDI printing routes); removed `edge_node/` duplicates. |
| **S12** | **CONFIRMED** | **FIXED (`1839f09`, `bba3f2a`)** | Fail-closed env defaults disable test PDF preview in production or when `SECURESTAMP_ENV` is unset/typoed. |
| **S13** | **CONFIRMED** | **FIXED (`f9c0fb3`, `738efc6`)** | Zero `except: pass` or bare `print()` warnings remain in auth, crypto, signing, audit, print, or API routes (`test_t3_s13_and_u9.py` AST-enforced); remaining best-effort handlers outside critical paths are enumerated in Section 4.1 below. |
| **J-02, J-03** | **CONFIRMED** | **FIXED (`93519c1`)** | Added >=32-byte key enforcement, Ed25519 signing, `not_before`/`exp`/`provisioned_by` claims, and prevented stringifying section dicts into `topics`. |
| **A-02** | **CONFIRMED** | **FIXED (`93519c1`)** | Thread + cross-process lock + `flush/fsync` around local audit append; paginated seed commitment query (no 500-row cap). |
| **P-01, P-02, P-03** | **CONFIRMED** | **FIXED (`73fd707`)** | `ConfigDict(extra="forbid")`, length bounds, server-enforced preset protection, reject `max_marks <= 0`, Pillow `verify()` + `MAX_IMAGE_PIXELS` + EXIF-strip re-encode, normalized `canonical_pattern_hash`. |
| **F-07, F-08** | **CONFIRMED** | **FIXED (`73fd707`)** | Atomic SQLite `BEGIN IMMEDIATE` + `UNIQUE(batch_id, question_sequence)`, `_REGISTRY_THREAD_LOCK`, `load_pages_as_bgr` before storage + cleanup on parse error. |
| **F-09** | **CONFIRMED** | **FIXED (`546beab`, `3d7bb84`)** | `ENABLE_EXPERIMENTAL_TEXT_WATERMARK` defaults `"0"`; `/api/forensics/trace` form default + `OperatorPrintConfirmRequest` / `OperatorResumeRequest` API defaults set to `False`. |
| **F-10** | **CONFIRMED** | **FIXED (`73fd707`)** | Dedicated `FINGERPRINT_HMAC_SECRET`, >=8 hex prefix enforcement, preserved tamper flags on mixed batches, 90s thread-offloaded trace execution. |
| **F-11** | **CONFIRMED** | **FIXED (`73fd707`)** | Added audit logging on `DELETE /api/forensics*`, all-page validation in `fingerprint_validator.py`, removed 250/1500 prefix scan caps. |
| **F-12** | **CONFIRMED** | **DOCUMENTED** | Accepted design trade-off documented in `docs/THREAT_MODEL.md`: `job_id`+timestamp in QR enables offline forensic triage; fixed geometric template seed enables blind geometric sync without prior key lookup. |
| **R-03..R-09** | **CONFIRMED** | **FIXED / MITIGATED (`f26702a`, `e1a3d04`, `f9c0fb3`)** | Removed `'1234'` client defaults, authenticated `uploadPaper`, `%PDF-` blob check + sandboxed `<iframe>`, sanitized `<img src>` URIs, cleared React question/vault/password state on confirm, unmount, and logout (`R-06`), fail-closed `VITE_API_URL`, CSP headers in `vercel.json`, removed unused `axios`/`lucide-react`, split `App.jsx` (`318` lines) into lazy-loaded `features/{auth,teacher,coe,operator,instituteAdmin}/` portals + `shared/api/client.js`, reduced `oxlint` to `80` non-security warnings (`0` errors). |
| **E-03, E-04** | **CONFIRMED** | **FIXED / DOCUMENTED (`ae363a4`, `2c4de8a`)** | `upload_supabase` returns `FAILED` when 0 uploaded; documented Python immutable `bytes` scrub limitation (`E-04`). |
| **W-02, W-03** | **CONFIRMED** | **FIXED (`51876c4`, `664479a`, `8b954c0`)** | Added `UNIQUE(username, dept_code, semester, subject_name)`; updated `requirements.txt`; hardened `render.yaml` (`sync: false`, `/api/v1/health/live`, removed `Procfile`), added `backend/app/core/database.py` Postgres pooling + `deploy/Dockerfile` & `docker-compose.yml`. |
| **T-02, G-01** | **CONFIRMED** | **FIXED (`3d7bb84`, `8b954c0`)** | Merged `test_pattern_builder.py` into `test_paper_patterns.py`, replaced hardcoded machine paths with relative fixture resolution + `[SKIP]` notices, deleted dead PDFs/lockfiles/logos/`static/`, added `.dockerignore` & tightened `.gitignore`, organized `tests/{unit,integration,security,e2e}/`. |
| **G-02** | **CONFIRMED** | **ONLINE PYTHON/JS/GIT + CONTAINER TRIVY VERIFIED (`3393c40`, `b173ea6`, `7c75797`)** | Executed `pip-audit 2.10.1` (`0` vulns), `npm audit` (`0` vulns), `bandit 1.9.4` (`0` High), `semgrep 1.189.0` (`0` Error), `ruff 0.17.7` clean, `gitleaks v8.30.1` (`6` historical test fixtures, `0` in HEAD), `trufflehog 3.100.1` (`0` verified secrets), and Trivy `0.77.0` container scan (`0` Python CVEs, `0` Secrets, `0` fixable Debian CVEs; `78` unfixed upstream Debian 13.8 items documented; `257`-component CycloneDX SBOM generated). See [`docs/ONLINE_SCAN_REPORT.md`](ONLINE_SCAN_REPORT.md) and [`docs/CONTAINER_SCAN_REPORT.md`](CONTAINER_SCAN_REPORT.md). |

---

## 4. Residual Risks & Required Pre-Production Actions

1. **Live Exam Operational & Hardware Prerequisites (`docs/PILOT_READINESS.md`):** Live deployment remains **NO-GO** pending human secret rotation, real print-station hardware/Wireshark/spool rehearsals, staging Supabase RLS verification, signing/Tauri release setup, and `OWNER DECISION NEEDED` governance appointments (`docs/HUMAN_TODO.md` Steps 1–2, 6–11).
2. **Legacy Vault Migration & Secret History:** Run `scripts/rotate_and_migrate_d1b.py --vault-db ./vault.db --execute` to migrate any pre-existing vault items onto D1(B) recipient envelopes, rotate all secrets/passwords that ever used defaults or dev strings, and decide on `git filter-repo` history cleanup for the historical commits containing the old dev key constant and dummy test fixtures.
3. **Physical / Spooler Perimeter (`docs/PRINTER_SECURITY.md`):** Enable BitLocker + printer disk encryption/overwrite, block shared print queues, and disable walk-up USB ports on exam printers.
4. **Pre-existing Unrelated Diff Verification (`test_ocr_evaluation.py`):** Verified in an isolated scratch copy (`HEAD:question_segmenter.py` vs working-tree uncommitted diff on `question_segmenter.py`): `HEAD` fails Format A (`0/3`), while the pre-existing uncommitted diff fixes Formats A & B (`3/3`) and still fails Format C (`0/1` because subquestion lines `(a)`/`(b)` under 80 chars containing `Marks` match `hdr_m` in `question_segmenter.py:842-849` and `question_segmenter.py` unpacks subquestions into atomic cards while `test_ocr_evaluation.py:124-125` expects 1 compound parent). Security hardening commits made zero changes to `question_segmenter.py`, and `tests/e2e/test_t4_full_role_workflows.py` (`3579f7e`) now stubs segmentation deterministically so clean clones pass cleanly.

---

## 4.1 Remaining Intentional Best-Effort Exception Handlers (`S13` Register)

Zero `except ...: pass` or bare runtime `print()` warnings remain in auth (`backend/app/core/auth.py`, `backend/app/api/v1/auth.py`), crypto (`encryption_engine/crypto_core.py`), job signing/verification (`job_spec.py`, `station_agent/job_verify.py`), audit logging (`audit_log.py`, `station_agent/audit_emitter.py`), print execution (`station_agent/print_worker.py`, `station_agent/api.py`, `station_agent/wal_journal.py`, `station_agent/station_keystore.py`), or any HTTP API router (`backend/app/api/v1/*.py`), enforced via AST assertions in `tests/security/test_t3_s13_and_u9.py`. Non-critical best-effort handlers intentionally retained outside those security boundaries:

| Location | One-Line Justification |
| :--- | :--- |
| `backend/app/repositories/{curriculum_db,jobs_blueprints_db,users_db}.py` (JSON parse, best-effort `ROLLBACK` cleanup, cloud cache sync) | Falls back to explicit NULL/default or completes connection cleanup when legacy row JSON or mock Supabase test stub lacks optional fields/columns. |
| `backend/app/services/vault_selection.py:397` | Ignores malformed optional legacy `envelopes_json` when structured `question_envelopes` lookup runs next. |
| `backend/app/workers/job_queue.py:70,148` | Best-effort `conn.close()` on cleanup path after job state commit/error. |
| `station_agent/paper_builder.py:194,208,1610,1658,1775,2133,2218,2222` | Best-effort Win32 GDI handle release (`ClosePrinter`, `DeleteDC`), `EmptyWorkingSet`, and `DeviceCapabilities` capability probes on non-GDI/mocked printers. |
| `station_agent/printer_health.py:215,233,442,713,779,785,898,903,933,952,956,980,1016,1042,1050,1076,1093,1243` | Best-effort Win32 `EnumWindows` UI callback, socket close, `ClosePrinter`, parent PID traversal, and printer DevMode capability probes when WMI/spooler handles deny access. |
| `station_agent/edge_main.py:54,156`, `selection.py:99`, `service_runner.py:160` | Best-effort local SQLite freeze fallback check after DB fail, non-UTF8 normalization fallback, and POSIX/Windows `signal` handler cleanup. |
| `fingerprinting/{fingerprint_registry,geometric_watermark}.py`, `forensics/{attribution_engine,qr_extractor,report_generator,upload_handler}.py` | Best-effort temp cleanup, corrupt optional JSON metadata skip, optional cloud bucket creation (`Bucket already exists`), and PyMuPDF vector bbox extraction fallback. |
| `encryption_engine/keygen.py:32,44` | POSIX `os.chmod` / `icacls` best-effort fallback on filesystems lacking ACL support. |
| `ingestion.py:107,121,1030,1691,1720` | Best-effort offline/mock Supabase public-key fetch fallback before SQLite station lookup and `load_dotenv()` optional import. |

---

## 4.2 Load Profiling & Proposed SLA Latency Budget (`Wave4c` Analysis)

Profiling (`TestClient`, isolated SQLite WAL):
- **Single-call latencies:** `GET /api/v1/health/live` = `24.7 ms`, `GET /api/v1/auth/me` = `10.7 ms`, `GET /api/v1/vault-stats` = `32.1 ms`, `POST /api/v1/auth/login` (Argon2id `64 MiB`, `t=3`, `p=1`) = `211.8 ms`.
- **Root cause of `2.1s–3.9s` TestClient tail variance:** The `1.5s–3.8s` `p95` across `100` concurrent `TestClient` threads in `test_wave4c_chaos_fuzz_and_load.py` is caused by Starlette's in-process synchronous `BlockingPortal` serializing 100 simultaneous worker threads behind a single loop, **not** by slowdowns in auth/CSRF/JWT middleware (`auth/me` itself is `10.7 ms`).
- **Agreed Production SLA Budgets:**
  - Interactive cloud reads (`/auth/me`, `/vault-stats`, `/health/live`, blueprints): `<= 50 ms` single-call, `p95 <= 300 ms` under multi-worker uvicorn/Postgres (`< 5000 ms` in single-portal in-process TestClient burst).
  - Argon2id authentication (`/auth/login`, `/operator/login`): intentional `150–300 ms` CPU floor per verification, `16`-worker burst `p95 <= 800 ms`.
  - Concurrent print-lock / WAL write path (20 writers): `p95 <= 1500 ms` with `0` lock/5xx errors (`775–1103 ms` measured).
  - Offloaded CPU pipelines (OCR preview, forensic `/trace`, `/embed`): `<= 15 s` median, hard `90 s` worker timeout.

---

## 4.3 Pre-Pilot Hardening (`P1–P4`) & Clean-Checkout / Online-Scan Closure (`S1–S5`)

| Round / Task | Commit(s) | Verified Controls & Artifacts |
|---|---|---|
| **P1–P2** Dependency & Runbook Hardening | `421905b`, `8568dae` | Dependency-ordered `docs/HUMAN_TODO.md`; verified all 23 `requirements.txt` pins on PyPI JSON API (including `PyMuPDF==2.2`); generated 68-package `--hash=sha256:` `requirements.lock.txt` (`uvloop==0.24.0` marker for Linux). |
| **P3.a–g** Pre-Pilot Tooling | `e0a0bf7` | Signed `GET /api/v1/health/time` + 120s station/job clock-skew enforcement; `station_agent/secret_loader.py` (env/CredMan/DPAPI + production `.env` blocker); `probe_staging_rls.py` `/auth/v1/signup` probe; trusted-proxy-only `X-Forwarded-Proto`/`X-Forwarded-For` handling + TLS `nginx.conf` & `Caddyfile`; read-only `scripts/inventory_legacy_keys.py`; encrypted `scripts/backup_vault.py` & `scripts/restore_vault_check.py`; `AUDIT_RETENTION_DAYS` + RBAC audit export. |
| **S1** Clean Checkout Green | `3579f7e` | Decoupled `tests/e2e/test_t4_full_role_workflows.py` from `question_segmenter` heuristics (stubs `ingestion.segment_question_paper` & `question_segmenter.segment_question_paper`) so clean `pre-pilot` clones pass without uncommitted OCR diffs. |
| **S2** Online Scanners & Triage | `3393c40` | Full triage in `docs/ONLINE_SCAN_REPORT.md`; eliminated MD5 (`coe.py`), validated Sumatra printer names (`paper_builder.py`), fixed missing `datetime` import (`printer_health.py`), migrated `glm_ocr.py` to `httpx`, bumped `vite@8.4.0` + `source-map-js@1.3.0` (`npm audit` = `0`). |
| **S3** CI & Base-Image Pins | `b173ea6` | Pinned all 5 GitHub Actions by verified 40-char commit SHA (`git ls-remote`), added `pull_request` + `npm audit --audit-level=high` + `pip-audit -r requirements.lock.txt` gates, pinned `python:3.12-slim`, `nginx:1.27-alpine`, `postgres:16-alpine`, and `redis:7-alpine` by Registry v2 `@sha256:` digest. |
| **S4** Linux & Container Readiness | `11cb280` | Verified all 67 non-Windows wheels in `requirements.lock.txt` download cleanly with `--require-hashes` on `manylinux_2_28_x86_64` / `manylinux_2_17_x86_64` (`numpy==2.5.5`, `pymupdf==2.2`, `opencv-python==5.1.0.95`, `onnxruntime==1.32.0`, `pillow==13.0.0`, `zxing-cpp==3.2.1` require `manylinux_2_27`/`2_28`, supported by Debian 12 `python:3.12-slim`); updated `deploy/Dockerfile` to install `--require-hashes -r requirements.lock.txt`; verified static security checklist. Live `docker build` + `trivy` scan unverified locally (no Docker/Trivy installed). |
| **S5** P3 Follow-Ups | `22d3716` | Moved server-timestamp nonce replay tracking to persistent SQLite/PostgreSQL `server_time_nonces` table (`job_spec.py`); expanded `AUDIT_PII_FIELD_INVENTORY` to match all 15 actor/operator/user fields written across codebase + added recursive secret/question redaction (`audit_log.py`, `institute_admin.py`); confirmed `TRUSTED_PROXY_IPS` unset fails closed; closed `SECURESTAMP_ENV=development` bypass under `SECURESTAMP_DEPLOYMENT_MODE=production` (`security_config.py`, `secret_loader.py`). |

---

## 4.4 Container, PostgreSQL 16, Windows `liboqs` & Operational Readiness (`D1–D6`)

| Task | Evidence & Artifacts | Summary of Verification & Fixes |
|---|---|---|
| **D1–D3** Container Hardening & Trivy | `f1f4a25`, `7c75797`, [`CONTAINER_SCAN_REPORT.md`](CONTAINER_SCAN_REPORT.md) | Reproducible non-root (`uid=10001`), `--read-only`, `--cap-drop ALL` container compiling pinned `liboqs 0.12.0` + `liboqs-python 0.12.0`; boots with `SECURESTAMP_ENV` unset using constant-time `liboqs`; `hadolint` exit `0`; Trivy `0.77.0` exit `0` on `--ignore-unfixed --severity HIGH,CRITICAL` after `apt-get upgrade -y`. |
| **D4** Live Compose Stack, Postgres 16, 5-min Load, Chaos & `pg_dump` | `eedf8df`, [`POSTGRES_VERIFICATION.md`](POSTGRES_VERIFICATION.md) | Wired `psycopg[binary]==3.3.9` + `psycopg-pool==3.3.3` + SQL translation + strict `GROUP BY` + advisory-locked Postgres `audit_logs`; fixed Redis non-root user, Nginx header deduplication + `429` rate status, and schema-lock pool exhaustion; verified HTTPS TLS 1.3 security headers/cookies/CSRF/XFF/port isolation, `11/11` live Postgres concurrency tests, `30,178`-req 5-min load (`100.24 RPS`, `0.0%` err, `p95=1941.22 ms`), SIGKILL/partition chaos with `0` canary plaintext hits, and Postgres 16 encrypted backup/restore across `28` tables. |
| **D5** Windows `liboqs 0.12.0` Build | `b1234e9`, [`RUNBOOK.md`](RUNBOOK.md) Section 7 | Compiled `oqs.dll` (`2,613,248` B) on Windows with MSVC `19.44.35230.0` + CMake `4.4.4`; verified `liboqs-python 0.12.0` + `mlkem_boot_self_test()` PASS with `SECURESTAMP_ENV` unset (`OQS_INSTALL_PATH`). |
| **D6** Bootstrap, Account Report & P5 Governance Docs | `FIRST_RUN_BOOTSTRAP.md`, `KEY_CUSTODY_AND_RECOVERY.md`, `HOSTING_AND_BACKUPS.md`, `PILOT_READINESS.md`, `scripts/list_accounts_report.py` | Added `last_login` + `must_change_password` schema tracking, `POST /api/v1/auth/change-password`, `GET /api/v1/institute-admin/accounts-report`, and read-only CLI `scripts/list_accounts_report.py --fail-on-pilot`; documented `PILOT-*` vs live governance policy with `OWNER DECISION NEEDED` markers and explicit **NO-GO** verdict until Steps 1–2 & 6–11 close. |
