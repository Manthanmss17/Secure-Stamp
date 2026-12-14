# SecureStamp Independent Verification, Red-Team & Gap Closure Report

**Baseline Evaluated:** Commit `709b94e` (Phase 5b self-assessment baseline)  
**Current Verified Commit:** `583a3c3` (after Phase D-1 `cdde400`, Phase D-2 `c9c9dfa`, Phase D-3 `583a3c3`)  
**Verification Mode:** Offline loopback-only adversarial verification (`tests/offline_guard.py`, throwaway keys/DBs; real `.env`, `./keys/`, `./vault.db` untouched)

> **Security Posture Statement:** This verification confirms behavior **only** for what was directly tested offline on commit `583a3c3`. Live online scanners, production `liboqs` installation, real Supabase staging RLS probing, Docker daemon builds, Postgres integration runs, and Windows Tauri/printer hardware tests were **not executed in this offline environment** and remain open pre-production blockers in [`docs/HUMAN_TODO.md`](HUMAN_TODO.md).

---

## 1. Claims From the `709b94e` Self-Assessment That Were Wrong or Overstated

| Claim in `709b94e` Report | Empirical Reality Found During Independent Audit (`709b94e`) | Phase D Resolution (`cdde400`–`583a3c3`) |
| :--- | :--- | :--- |
| **"Audited ML-KEM fallback"** | `encryption_engine/crypto_core.py:34-59` silently fell back to non-constant-time `kyber_py` even in `SECURESTAMP_ENV=production`; `run_mlkem_kat_selfcheck()` ran self-generated roundtrips rather than pinned FIPS-203 checksums. | Added fail-closed `require_audited_mlkem_backend()` in `security_config.validate_boot_secrets()` (`production` refuses boot without `liboqs`), plus pinned deterministic FIPS-203 SHA-256 KAT vectors (`cdde400`). |
| **"AAD v2 + migration"** | `_extract_aad_for_record()` permitted `aad_version=1` during normal runtime decryption (`crypto_core.py:166-175`). | Blocked runtime `aad_version=1` unless `allow_legacy_v1=True` (migration script only, sunset `2027-06-30`) and blocked downgrade when `envelopes` exist (`cdde400`). |
| **"Station enrollment protected / D1(B)"** | `POST /api/v1/stations/enroll` allowed `PRINT_OPERATOR` self-enrollment (`200`), had no second-person approval or out-of-band fingerprint check, had no rate limit, and accepted plain web sessions (`server.py:5663-5696`). | Locked `/api/v1/admin/stations/enroll` & `/api/v1/stations/enroll` to COE desktop only, enforcing `PENDING_APPROVAL` + second-approver out-of-band SHA-256 fingerprint confirmation + rate limit + audit log (`cdde400`). |
| **"Desktop-only operator enforcement (`X-Client-Target`)"** | `X-Client-Target=web` was client-controlled; omitting headers bypassed station checks in non-prod; `X-Station-Token` was a static 30-day JWT bearer (`server.py:690-724,4080-4104`). | Added `/api/v1/operator/station-challenge` + single-use Ed25519 challenge-response `X-Station-Assertion` and rejected static bearer tokens when device auth keys exist (`cdde400`). |
| **"Refresh rotation & token_version revocation"** | `create_role_token(..., token_version=0)` coerced `0` to `1` (`server.py:600`); `/api/v1/auth/refresh` did not consume `jti` or revoke families on reuse; foreign `Origin` bypassed server 403 (`400` CORS only). | Fixed `token_version=0` coercion, added consumed `jti` + family revocation (`_revoke_refresh_family_on_reuse`), enforced `Origin`/`Referer` 403 check (`cdde400`), and preserved `403` precedence for expired windows (`583a3c3`). |
| **"Path traversal closed (`F-01`)"** | `DELETE /api/v1/forensics/.` normalized at Starlette HTTP routing into `DELETE /api/v1/forensics`, executing `api_clear_forensic_history` with HTTP `200` and wiping all investigations! | Blocked dot-segments in ASGI `raw_path` (`400`) and gated bulk clear behind `X-Confirm-Purge-All: CONFIRM_PURGE_ALL` (`cdde400`). |
| **"SSRF allowlist on `GLM_OCR_ENDPOINT`"** | `glm_ocr.py:57` allowed arbitrary loopback ports (e.g., `http://127.0.0.1:6379`). | Restricted loopback ports to allowlisted OCR ports (`11434,8080,8000,8001,443,80` / `GLM_OCR_ALLOWED_PORTS`, `cdde400`). |
| **"Route CI gate checks all routes (`B3`)"** | `scripts/verify_route_auth.py` and `mount_canonical_v1_mirrors()` only checked top-level `APIRoute` objects, skipping 24 `_IncludedRouter` mirror routes. | Updated both to walk nested `_IncludedRouter` / sub-routes recursively (`104` unique routes checked, `cdde400`). |
| **"Ed25519 job verification on stations"** | `job_verify.py` required the symmetric `JOB_SIGNING_KEY` secret and silently backfilled missing `pattern_hash` (`job_verify.py:133-134`). | Added `JOB_SIGNING_PUBLIC_KEY` Ed25519 public-only verification, enforced `signature_alg == "Ed25519"`, and rejected missing `pattern_hash` (`c9c9dfa`). |
| **"Local audit truncation & cloud anchor"** | Deleting `.head.json` bypassed truncation detection (`audit_log.py:368`), and offline `edge_main.run_print_station_job` ignored `EMERGENCY_PRINT_FREEZE` & `WALJournal`. | Failed closed on deleted `.head.json`, added Supabase `AUDIT_CHAIN_HEAD` anchor sync/check, enforced freeze + WAL inside `edge_main.py`, and blocked client Layer-3 flags in production (`c9c9dfa`). |
| **"Frontend free of `1234` and `localStorage` auth"** | `App.jsx`, `EdgePrintDispatch.jsx`, `PrintOperatorsTab.jsx` still held `'1234'` props/placeholders and `localStorage` `securestamp_auth_user`. | Purged all `'1234'` and `localStorage` auth usage; rebuilt `web` and `desktop` bundles cleanly (`c9c9dfa`). |
| **"Modular backend package & pinned deps"** | `server.py` remained `9,005` lines (now `9,433` lines); `backend/app/services/`, `repositories/`, `schemas/` remain thin stubs; `requirements.txt:9` had `python-docx>=1.1.0`; `deploy/Dockerfile` still bundled `station_agent/` and `edge_node/`. | Removed `station_agent/`/`edge_node/` from `deploy/Dockerfile`, enforced `SECURESTAMP_DEPLOYMENT_MODE=cloud` 403 block on hardware routes, pinned `python-docx==1.1.2` (`c9c9dfa`). Remaining monolith split is **honestly marked PARTIAL**. |

---

## 2. Phase A Closure Matrix (Every Registry ID)

Statuses: **FIXED-VERIFIED**, **PARTIAL**, **NOT-DONE**, **REGRESSED**, **ACCEPTED-RISK (owner sign-off needed)**.

### 2.1 Audit Focus IDs Highlighted in Prompt v4 Section 1

| ID | Status | Verification Evidence & Notes |
| :--- | :--- | :--- |
| **S7** | **FIXED-VERIFIED** | `server.py:_resolve_client_ip` (`L752-775`) ignores `X-Forwarded-For` unless peer is in `TRUSTED_PROXY_IPS`; no `"testclient"` trust. `test_auth_hardening_wave1c.py`, Attack #7 (`403` on spoofed XFF). |
| **S12** | **FIXED-VERIFIED** | `server.py:_is_test_paper_preview_enabled()` rejects test preview endpoints in `production`; `test_wave4a_sessions_state_and_hardening.py`. |
| **S13** | **PARTIAL** | Core exception handler logs structured `request_id` (`server.py:130`). However, scan still shows `70` `except: pass` & `20` `print()` in `server.py`, `23` `except: pass` in `fingerprint_registry.py`, `18` in `printer_health.py` (non-auth optional telemetry fallback paths). |
| **S-M1** | **FIXED-VERIFIED** | `operator_violation_state`, `print_job_progress`, `consumed_test_previews` persisted in SQLite/DB (`server.py:1237-1263`); `test_wave4a` verifies strike & progress survival after RAM cache clear. |
| **S-M2 / F-06** | **FIXED-VERIFIED** | `server.py:_create_supabase_client` (`L139-160`) & `fingerprint_registry.py` refuse `SUPABASE_ANON_KEY`; `test_wave4a`, `test_wave3b`. |
| **S-M3** | **PARTIAL** | `station_agent/` + Tauri loopback sidecar (`service_runner.py`) extracted; `SECURESTAMP_DEPLOYMENT_MODE=cloud` blocks operator hardware routes `403` (`c9c9dfa`, `test_phase_d2`); `deploy/Dockerfile` drops `station_agent/`. However, `server.py` remains `9,433` lines with inline handlers rather than complete router/service extraction (`B7`). |
| **U6** | **FIXED-VERIFIED** | `EDGE_OTP=1234` and static comparison removed cleanly (`edge_node` retired to proxies; `station_agent/edge_main.py` has 0 OTP defaults). |
| **U8** | **FIXED-VERIFIED** | Removed import-time `purge_printer_spooler()` and startup `_app_lifespan` wildcard purge (`server.py:69-85`, `cdde400`). Purge runs explicitly on targeted printer errors only. |
| **U9** | **FIXED-VERIFIED** | `station_agent/printer_health.py:308-355` records `exe_path`, `ppid`, and `probe_authenticode_signed()` telemetry (`c9c9dfa`, `test_phase_d2`). |
| **A-02** | **FIXED-VERIFIED** | `audit_log.py:82-118` fixes Windows `msvcrt.locking` (`lf.seek(0)`), fsyncs entries & `.head.json`, syncs cloud `AUDIT_CHAIN_HEAD` (`c9c9dfa`); concurrent 20-writer load test verifies intact `20/20` chain. |
| **F-03** | **FIXED-VERIFIED** | Removed fabricated DB `hmac_prefix` copying (`forensics/geometric_extractor.py`, `attribution_engine.py`); added Bonferroni z-score + runner-up margin (`test_wave3b`). |
| **F-07** | **FIXED-VERIFIED** | `_REGISTRY_THREAD_LOCK` + SQLite `BEGIN IMMEDIATE` + `UNIQUE(batch_id, question_sequence)` (`fingerprint_registry.py:1221-1275`); 20-thread concurrency test passes with `0` lock errors. |
| **F-08** | **FIXED-VERIFIED** | `forensics/attribution_engine.py` validates `load_pages_as_bgr` before `store_forensic_upload` and cleans storage on parse error (`test_wave3b`). |
| **F-10** | **FIXED-VERIFIED** | Dedicated `FINGERPRINT_HMAC_SECRET`, >=8 hex prefix gate, tamper preservation, `asyncio.to_thread` trace with 90s timeout (`server.py:7975`, `test_wave3b`). |
| **F-11** | **FIXED-VERIFIED** | Audit events written on `DELETE /api/forensics*` (`server.py:8075,8110`), all-page validation in `fingerprint_validator.py`, unbounded lookup (`test_wave3b`). |
| **P-01** | **FIXED-VERIFIED** | `ConfigDict(extra="forbid")`, bounds, `max_marks <= 0` rejected (`pattern_schema.py:240-285`), preset protection `403`. **Mutation check:** clamping `max_marks <= 0` killed by `test_wave3b` (`exit=1`). |
| **P-02** | **FIXED-VERIFIED** | `extract_base64_image_bytes` runs Pillow `verify()`, `MAX_IMAGE_PIXELS` bomb checks, EXIF-stripping re-encode (`pattern_schema.py`, `test_wave3b`). |
| **P-03** | **FIXED-VERIFIED** | `canonical_pattern_hash` normalizes through `PaperPatternBlueprint` (`test_wave3b`). |
| **R-03** | **FIXED-VERIFIED** | Removed `'1234'` props/placeholders (`App.jsx`, `EdgePrintDispatch.jsx`, `PrintOperatorsTab.jsx`, `c9c9dfa`); verified 0 `'1234'` credential strings in `src/` & `dist/`. |
| **R-04** | **FIXED-VERIFIED** | `api.js:assertValidPdfBlob` checks `application/pdf` & `%PDF-` magic header; preview `<iframe>` sandboxed in `App.jsx`. |
| **R-05** | **FIXED-VERIFIED** | `frontend/src/shared/security/sanitize.js` (`sanitizeDataImageUrl`) enforces `data:image/(png|jpeg|jpg|webp);base64,` on `<img src>` (`App.jsx`, `LivePaperPreview.jsx`, `CoePatternBuilder.jsx`). |
| **R-06** | **FIXED-VERIFIED** | Plaintext question state cleared in `App.jsx` upon vault confirmation and logout. |
| **R-08** | **FIXED-VERIFIED** | Strict CSP (`frame-ancestors 'none'`), `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy`, HSTS configured in `vercel.json` & `server.py:108-123` (`test_wave4a`). |
| **R-09** | **PARTIAL** | Removed unused `axios` & `lucide-react` (`frontend/package.json`); `oxlint` reports `0` errors (`102` pre-existing React hook/regex warnings); `App.jsx` still `10,029` lines. |
| **W-02** | **FIXED-VERIFIED** | `UNIQUE(username, dept_code, semester, subject_name)` enforced in `supabase_schema.sql:402` (`verify_rls_schema.py` exit `0`). |
| **W-03** | **PARTIAL** | Pinned all 23 packages in `requirements.txt` (`python-docx==1.1.2`, `c9c9dfa`); hardened `render.yaml` & `deploy/Dockerfile`. Docker build, `pip-audit`, and live Postgres pool test require online CI (`docs/HUMAN_TODO.md`). |
| **E-04** | **ACCEPTED-RISK (owner sign-off needed)** | Immutable Python `bytes`/`str` heap copies cannot be zeroed deterministically in pure Python (`crypto_core.py:7-10`). Documented; mitigate operationally with BitLocker + OS hardening. |
| **T-02** | **FIXED-VERIFIED** | Merged `test_pattern_builder.py` into `test_paper_patterns.py`, removed hardcoded `d:\secure-stamp2` paths, replaced silent missing-fixture PASS with `[SKIP]`, cleared `out/visual_samples/`. Note: `test_ocr_evaluation.py` Format C fails on pre-existing uncommitted `question_segmenter.py` diff (untouched). |
| **G-01** | **FIXED-VERIFIED** | Deleted root bloat (`Procfile`, root `package-lock.json`, duplicate logos, `static/`, `laptop_e2e_test.py`, temp PDFs, `3d7bb84`); archived Phase-0 docs to `docs/archive/`. |
| **J-03** | **FIXED-VERIFIED** | `job_spec.py` extracts string topic names rather than stringifying section dicts (`test_wave3a`). |
| **I1** | **PARTIAL** | Legacy RSA-2048 encryption/USB code removed; D1(B) stores encrypted envelopes. Legacy SQLite metadata table `encrypted_questions` still populated as a non-plaintext metadata index (`ingestion.py:1449`, `b"MLKEM768-D1B"` placeholder). |

### 2.2 Remaining Critical, High & Medium Registry IDs

| ID | Status | Evidence / Notes |
| :--- | :--- | :--- |
| **F-01** | **FIXED-VERIFIED** | Strict `^INV-[A-F0-9]{12}$` validation, `commonpath` containment, ASGI raw-path dot-segment block (`400` on `/.`, `/%2e`), `X-Confirm-Purge-All` guard (`cdde400`). **Mutation probe:** KILLED by `test_forensic_path_traversal` (`exit=1`). |
| **S1** | **FIXED-VERIFIED** | Separated 32B+ secrets, PyJWT pinned HS256, boot validator (`security_config.py`). **Mutation probe:** KILLED by `test_secrets_and_cors` (`exit=1`). Historical commits require owner rotation/scrub (`docs/HUMAN_TODO.md`). |
| **S2, S3, S4** | **FIXED-VERIFIED** | `verify_route_auth.py` checks `104` routes recursively (`exit=0`); OpenAPI matrix shows `0` unauthenticated bypasses; IDOR isolated to verified token (`test_auth_routes_and_idor.py`). |
| **S5** | **FIXED-VERIFIED** | Explicit `CORS_ALLOWED_ORIGINS`, generic `500` error + `request_id` (`server.py:98-133`, `test_secrets_and_cors.py`). |
| **S6** | **FIXED-VERIFIED** | Default credentials removed across backend, `.env.example`, frontend `src/` and `dist/` (`c9c9dfa`). |
| **S8** | **FIXED-VERIFIED** | Removed shared `X-Admin-Password` header bypass (`test_auth_hardening_wave1c.py`). |
| **S9** | **FIXED-VERIFIED** | Argon2id password hashing + login rate-limit/backoff ignoring spoofed `XFF` (`test_auth_hardening_wave1c`, Attack #19). |
| **S10, D-01** | **FIXED-VERIFIED** | Legacy RSA-2048 & `simulate-edge-print` deleted (`90bd624`, `172f6d1`). |
| **S11** | **FIXED-VERIFIED** | Unified `_enforce_role_guard` + D1(B) envelope isolation (`test_crypto_k1_k7_d1b`). |
| **X-01 / D1** | **FIXED-VERIFIED** | D1(B) multi-recipient envelope model implemented (`crypto_core.py`, `rotate_and_migrate_d1b.py`); legacy DB migration runbook in `docs/HUMAN_TODO.md`. |
| **U1, U2, U3, U4** | **FIXED-VERIFIED** | USB provisioning (`provision_key.py`, `drive_detect.py`, `key_source.py`) & disk `./out/*.pdf` / `os.startfile` removed; RAM->GDI only (`station_agent/paper_builder.py`, `edge_selftest.py`). |
| **U5** | **FIXED-VERIFIED** | Server-side `BEGIN IMMEDIATE` single-use lock (`_db_lock_job_for_printing`), idempotency key; 20-thread race yields `1 win, 19 conflicts` (Attack #10). Note: unused `station_agent/state.py` file kept only for `edge_selftest.py` test assertion. |
| **U7** | **FIXED-VERIFIED** | Stations never receive `SUPABASE_ANON_KEY` (`verify_rls_schema.py`, `require_operator` challenge-response `X-Station-Assertion`). |
| **U10** | **FIXED-VERIFIED** | Standardized on `public.audit_logs` + offline queue flush (`station_agent/audit_emitter.py`, `test_wave3a`, `test_wave4c`). |
| **J-01, J-02** | **FIXED-VERIFIED** | Ed25519 signing over `pattern_hash`, `paper_size`, `selected_qids_lock_digest`, `not_before`, `exp`, `provisioned_by`; stations verify via `JOB_SIGNING_PUBLIC_KEY` only (`c9c9dfa`, `test_phase_d2`). |
| **A-01** | **FIXED-VERIFIED** | Keyed HMAC + `.head.json` + cloud `AUDIT_CHAIN_HEAD` anchor; fails closed when `.head.json` deleted (`c9c9dfa`, Attack #11). |
| **F-02, F-04, F-09** | **FIXED-VERIFIED** | Layer 3 server-locked OFF in `production` (`test_phase_d2`), keyed via `FINGERPRINT_HMAC_SECRET`; thresholds & human-review notice enforced (`test_forensic_thresholds_and_defaults`). **Mutation probe (`F-09`):** KILLED (`exit=1`). |
| **F-05** | **FIXED-VERIFIED** | Streamed 25 MB limit (`413`), 50-page & MediaBox/pixel caps (`test_wave3b`, Attack #12). |
| **F-12** | **ACCEPTED-RISK (owner sign-off needed)** | Cleartext `job_id`/timestamp in QR enables offline forensic triage; fixed geometric template seed enables blind geometric alignment (`docs/THREAT_MODEL.md`). |
| **W-01** | **PARTIAL** | Offline schema verifier confirms RLS on all 18 `public.*` tables (`scripts/verify_rls_schema.py`); live **staging** probe script ready (`scripts/probe_staging_rls.py`) — must be run against staging by human (`docs/HUMAN_TODO.md`). |
| **R-01, R-02** | **FIXED-VERIFIED** | Removed `'1234'` client gate & `localStorage` user state (`c9c9dfa`); `HttpOnly; SameSite=Strict` cookies (`Secure` honored behind `X-Forwarded-Proto: https`) + CSRF `Origin` + JTI reuse revocation (`cdde400`). |
| **E-01, E-02, E-03** | **FIXED-VERIFIED** | `keygen.py` overwrite protection + Argon2id wrap; paginated QID fetch; insert-only; accurate failure reporting (`test_encryption_engine_ops.py`). |
| **K1–K7** | **FIXED-VERIFIED** | `production` refuses boot without `liboqs`; pinned FIPS-203 deterministic KAT checks (`ek_sha256=f95c185f...`); runtime AAD v1 blocked except migration; envelope wrap binds `sid`+`key_id` (`cdde400`). **Mutation probe (`K3`):** KILLED (`exit=1`). Production runtime still requires `python-oqs` installed on deploy host (`docs/HUMAN_TODO.md`). |
| **T-01** | **FIXED-VERIFIED** | `tests/offline_guard.py` blocks non-loopback sockets and redirects storage to `tmp_path` (`63/63` offline tests pass). |
| **X-02 & Section 8 Docs** | **FIXED-VERIFIED** | `README.md`, `encryption_engine/README.md`, `edge_node/README.md`, `station_agent/README.md`, `docs/*.md` aligned cleanly; stale Phase-0 docs moved to `docs/archive/` (`709b94e`). |

---

## 3. Phase C Red-Team Attack Matrix (20 Scenarios on `583a3c3`)

Executed offline against `backend.app.main:app` & `station_agent.edge_main` (`phase_c_redteam.py`): **11/20 passed on initial `709b94e` baseline (exposing 9 gaps)** -> **20/20 PASSED on `583a3c3`**.

| # | Attack Scenario | Expected | Baseline (`709b94e`) | Verified (`583a3c3`) |
| :--- | :--- | :--- | :--- | :--- |
| 1 | Forge tokens (`securestamp-op-1234`, dev key, `alg=none`, expired, `token_version=0`, wrong role) | `401` forged + `403` role | **FAIL** (`token_version=0` -> `200`) | **PASS** (`401` all 5, `403` wrong role) |
| 2 | OpenAPI route matrix (`104` ops unauthenticated) | `401`/`403` all non-public | PASS (`0` bypasses) | **PASS** (`0` bypasses) |
| 3 | CSRF (missing `X-CSRF-Token` + foreign `Origin`) | `403` & `403` | **FAIL** (`foreign_origin=400`) | **PASS** (`403` & `403`) |
| 4 | Refresh token reuse after rotation | Replay `401` + family revoked | **FAIL** (`replay=200, after=200`) | **PASS** (`replay=401, active_after=401`) |
| 5 | IDOR (teacher A reads teacher B submissions / forensics) | Caller isolated / `403` | PASS (`sub=200, forensics=403`) | **PASS** (`sub=200, forensics=403`) |
| 6 | Path traversal (`DELETE /api/v1/forensics/{.,..,%2e%2e,...}`) | All `4xx`, sentinel kept | **FAIL** (`/api/v1/forensics/.` -> **`200`**) | **PASS** (`[400,404,400,400,404,400,400,404]`) |
| 7 | Spoof `XFF` / omit `X-Client-Target` & `X-Station-Assertion` | `403` on operator/localhost | **FAIL** (`op_no_station=200`) | **PASS** (`403` & `403`) |
| 8 | Enroll station key as anon / teacher / operator | `401`, `403`, `403` | **FAIL** (`operator=200`) | **PASS** (`401`, `403`, `403`) |
| 9 | Clone/tamper signed job (`paper_size`, `pattern_hash`, `lock_digest`, `exp`) | All `REJECTED` | PASS | **PASS** (all 4 `REJECTED`) |
| 10 | Race single-use job lock across `20` threads | `1` win, `19` conflicts | PASS | **PASS** (`1` win, `19` conflicts) |
| 11 | Truncate audit log AND delete `.head.json` | `ValueError` detected | **FAIL** (`False`) | **PASS** (`True`) |
| 12 | Upload bombs (9000pt PDF, bad magic, 5MB DOCX XML bomb) | Fast `400`/`413`/`422` | PASS | **PASS** (`400`, `400`, `422`) |
| 13 | SSRF (`169.254.169.254`, `10.0.0.1`, `file://`, `127.0.0.1:6379`) | All blocked | **FAIL** (`127.0.0.1:6379` `ALLOWED`) | **PASS** (all 4 `BLOCKED`) |
| 14 | SQLi fuzz query params | Parameterized, zero `500` | PASS | **PASS** (`200`) |
| 15 | Mass assignment (`is_system_preset=True`, role override) | `403` & `403` | PASS | **PASS** (`403` & `403`) |
| 16 | Malformed JSON/unicode exception | `4xx`, no traceback | PASS (`400`) | **PASS** (`400`) |
| 17 | Kill/crash mid-print WAL recovery | `CrashRecoveryReverificationRequired` | PASS | **PASS** (`True`) |
| 18 | Emergency Freeze (`423`) on API + offline station runner | API `423` + offline blocked | **FAIL** (`offline_runner=False`) | **PASS** (`423` + `True`) |
| 19 | Login brute force rotating `X-Forwarded-For` | `429` triggered | PASS | **PASS** (`[401x5, 429x3]`) |
| 20 | Canary plaintext leaked in ciphertext/audit logs | Absent (`False`) | PASS | **PASS** (`False`, `False`) |

---

## 4. Residual Risks (Owner & Target Date)

| Risk | Severity | Owner | Target Date | Mitigation Status |
| :--- | :--- | :--- | :--- | :--- |
| Online scanners (`pip-audit`, `npm audit`, `gitleaks`, `bandit`, `semgrep`, `trivy`) not executed offline | **High** | Security / DevOps Lead | Prior to Release | CI workflow configured; human action in [`HUMAN_TODO.md`](HUMAN_TODO.md). |
| Production `liboqs` (`python-oqs`) installation & Dockerfile/Action `@sha256` digest pinning | **High** | Platform / Infra Lead | Prior to Deploy | Production boot refuses to run without `liboqs`; digest/SHA pinning in CI checklist. |
| Staging Supabase live RLS test & PostgreSQL integration load run | **High** | Backend Lead | Prior to Multi-PC | `scripts/probe_staging_rls.py` ready; requires staging credentials. |
| Rotation of previously exposed dev secrets/defaults & legacy vault D1(B) migration | **Critical (Ops)** | COE / Vault Owner | Before Exam Cycle | `scripts/rotate_and_migrate_d1b.py` + `4` historical commits noted in `HUMAN_TODO.md`. |
| Windows physical print-room spooler (`System32\spool\PRINTERS`) & SSD retention | **Medium** | Exam Cell Admin | Station Provisioning | Direct-print flags + [`PRINTER_SECURITY.md`](PRINTER_SECURITY.md) + BitLocker requirement. |
| Incomplete `server.py` (`9,433` lines) & `App.jsx` (`10,029` lines) monolith extraction | **Medium** | Architecture Lead | Next Sprint | Cloud hardware routes disabled `403` via env; functional parity intact cleanly. |
| Pre-existing local uncommitted `question_segmenter.py` diff breaks Format C in `test_ocr_evaluation.py` | **Low (Scope)** | Repo Owner | Immediate | Left untouched per scope rules; verified Format C fails (`0 != 1`). |

---

## 5. Go / No-Go Checklist for First Real Exam Use

**CURRENT RECOMMENDATION: `NO-GO FOR PRODUCTION` until human-dependent checks 1–7 below are signed off.**

| Gate | Status | Evidence |
| :--- | :--- | :--- |
| 1. Offline auth, crypto D1(B), Ed25519 challenge, audit & forensics tests pass | **GO** | `tests/` (`63/63` OK, `88.6s`), `phase_c_redteam.py` (`20/20` PASS), `verify_route_auth.py` (`104/104`), `verify_rls_schema.py` (`18/18`), `frontend` `web`/`desktop` + `oxlint` (`0` errors). |
| 2. Audited `liboqs` (`python-oqs`) installed in production host/container | **NO-GO (Human)** | `liboqs` not in offline `.venv`; prod refuses boot without it. |
| 3. Online CI scanners (`gitleaks`, `trivy`, `pip-audit`, `npm audit`, `semgrep`) clean + Actions/base image SHA-pinned | **NO-GO (Human)** | Offline sandbox lacks internet/Docker daemon (`HUMAN_TODO.md` §1). |
| 4. Secret rotation, `git filter-repo` decision, & legacy vault `rotate_and_migrate_d1b.py` executed after copy dry-run | **NO-GO (Human)** | Real `.env`, `./keys/`, `./vault.db` preserved untouched (`HUMAN_TODO.md` §2–3). |
| 5. Staging Supabase RLS (`probe_staging_rls.py`) & live Postgres integration test verified | **NO-GO (Human)** | Staging project required (`HUMAN_TODO.md` §4). |
| 6. Physical USB/network printer, spooler audit, BitLocker & power-cut WAL rehearsal | **NO-GO (Human)** | Physical exam-cell hardware required (`HUMAN_TODO.md` §5). |
| 7. Windows code-signed Tauri installer (`cargo tauri build`) & auto-update rollback test | **NO-GO (Human)** | Rust/Minisign/EV cert required (`HUMAN_TODO.md` §6). |
