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

---

## 6. Independent Fresh-Model Re-Verification Addendum (`1951c90` + Extra Scope)

- **Re-Verified Commit:** `1951c90` (`pre-pilot` + `docs/REVERIFY_PROMPT.md` extra-scope update)
- **Mode:** Offline loopback-only (`tests/offline_guard.py`; real `.env`, `./keys/`, `./vault.db`, `docs/SCAN_REPORT_PART2.md` untouched)
- **Live Services Not Run Here:** No Docker daemon, no live PostgreSQL 16 instance (`DATABASE_URL` unset -> 5 live PG tests skipped), and no staging Supabase project (`scripts/probe_staging_rls.py --i-confirm-staging` requires human staging credentials).

### 6.1 Verification Results Summary

| Item | Result | Observed Evidence |
|---|---|---|
| **1. Boundary & Fail-Closed Env Audit (`T1`–`T5`)** | **PASS** | `edge_node/` absent (`False`); AST scan of all `.py` files under `backend/` found `0` imports of `station_agent` or `edge_node`; `backend.app.main:app` OpenAPI (`90` paths) contains `0` hardware routes (`/printers`, `/print`, `/flush-dram`, `/stop-apps`); `server.py` (`199` lines) is a facade with `0` route definitions. `SECURESTAMP_ENV` unset, `""`, `"PROD"`, `"production"`, `"staging"` all set `is_production_mode()=True`, refuse boot without `liboqs` (`FATAL (B1.1)`), and force `_is_test_paper_preview_enabled()=False`. |
| **2. Route-Auth Gate & Independent 20-Attack Red-Team** | **PASS** | `scripts/verify_route_auth.py`: `[AUTH CI OK] 135 routes (cloud=125, station=10)`. Independent scratch matrix across all `135` routes (`unauth`, `alg=none`, `expired`, and cross-role `TEACHER`/`PRINT_OPERATOR`/`INSTITUTE_ADMIN` probes) returned `0` unexpected `2xx`/`5xx` responses. Independent 20-attack harness passed **`20/20`** (`#01`–`#20`). |
| **3. Offline Full Test Suite & `out/` Check** | **PASS** | `python -m unittest discover -s tests`: `Ran 119 tests in 111.857s — OK (skipped=5)` (the 5 skips are `TestLivePostgresConcurrency` when `DATABASE_URL` is unset). `out/` file count remained `128 -> 128` (`0` PDFs created). |
| **4. Frontend Lint, Builds & Secret Grep** | **PASS (with note)** | `npx oxlint src`: `0 errors`, `80 warnings` (`37` files). `VITE_API_URL=https://api.example.test VITE_TARGET=web npm run build` and `VITE_TARGET=desktop npm run build` both exited `0`. Grep of `dist/` for `localhost:8000`, `supabase.co`, `service_role`, `1234` returned only hex alphabet `"0123456789abcdef"` in `TeacherPortal-*.js` (`0` credential leaks). Note: `web` build still emits `PrintOperatorPortal-*.js` (`26.65 kB`), gated at runtime. |
| **5. Dependency & Lockfile Integrity** | **PASS** | `requirements.txt`: `25/25` pinned (`==`). `requirements.lock.txt`: `72/72` packages carry `--hash=sha256:`. `frontend/package-lock.json`: `72/72` entries carry `integrity`. |
| **6. Extra Scope Code Scrutiny** | **ISSUES FOUND** | See §6.3 below (Dockerfile missing `scripts/`, `/tmp/securestamp` dir creation missing for `--read-only --tmpfs /tmp`, Postgres audit verification `limit=1000` & `/audit-logs/verify` path check, D6 Supabase schema drift & 4-char admin user create, Compose `worker` sleep stub & Nginx login regex). |

### 6.2 Mutation Probes (`17` Killed in Isolated `%TEMP%` Copy)

All probes ran in an isolated `%TEMP%` copy of `D:\secure-stamp2` (working repo never mutated):

| Probe ID | Target File & Mutated Control | Test Executed | Outcome & Observed Failure |
|---|---|---|---|
| **S1** | `security_config.py`: allow `""` in `is_non_production_env()` | `tests.security.test_t1_fail_closed_env_and_purge` | **KILLED** (`rc=1`, `AssertionError: 'Secure' not found in 'ss_session=...'`) |
| **S2** | `backend/app/api/v1/coe.py`: remove `require_coe_or_teacher` on `/api/v1/vault-stats` | `scripts/verify_route_auth.py` | **KILLED** (`rc=1`, `[AUTH CI FAIL] Found 1 unguarded routes: cloud:GET /api/v1/vault-stats`) |
| **S3** | `backend/app/api/v1/coe.py`: downgrade `/api/v1/save-blueprint` to `require_coe_or_teacher` | `tests.security.test_auth_routes_and_idor` | **KILLED** (`rc=1`, `AssertionError: 200 != 403`) |
| **S4** | `backend/app/api/v1/teacher.py`: bypass `TEACHER` `eff_teacher_id` isolation | `tests.security.test_auth_routes_and_idor` | **KILLED** (`rc=1`, `FAILED (failures=1): + teacher_a`) |
| **S5** | `backend/app/core/middleware.py`: return `str(exc)` in `global_exception_handler` | `tests.security.test_secrets_and_cors` | **KILLED** (`rc=1`, `FAILED (failures=1): + Internal server error.`) |
| **S7** | `backend/app/core/auth.py`: trust `X-Forwarded-For` unconditionally | `tests.security.test_auth_hardening_wave1c` | **KILLED** (`rc=1`, `AssertionError: HTTPException not raised`) |
| **S9** | `backend/app/core/auth.py`: disable `_check_login_rate_limit` `429` raise | `tests.security.test_auth_hardening_wave1c` | **KILLED** (`rc=1`, `AssertionError: 200 != 429`) |
| **F-04** | `forensics/attribution_engine.py`: skip `pdf_hash_match is False` downgrade | `tests.security.test_forensic_thresholds_and_defaults` | **KILLED** (`rc=1`, `FAILED (failures=1): + PROBABLE_MATCH`) |
| **A-01** | `audit_log.py`: `return True` when `.head.json` missing | `tests.security.test_phase_d2_high_medium_gaps` | **KILLED** (`rc=1`, `AssertionError: ValueError not raised`) |
| **U5** | `backend/app/repositories/jobs_blueprints_db.py`: remove `pending` check + `WHERE status = 'pending'` | `tests.security.test_wave3a_job_and_audit_integrity` | **KILLED** (`rc=1`, `AssertionError: HTTPException not raised`) |
| **D1(B)** | `encryption_engine/crypto_core.py`: bypass `allow_legacy_v1` block | `tests.security.test_phase_d1_critical_gaps` | **KILLED** (`rc=1`, `cryptography.exceptions.InvalidTag` on AAD v2 record) |
| **EXTRA-PG-1** | `backend/app/core/database.py`: stop translating `?` -> `%s` outside literals | `tests.integration.test_postgres_compatibility` | **KILLED** (`rc=1`, `FAILED (failures=1, skipped=5)`) |
| **EXTRA-PG-2** | `backend/app/core/database.py`: emit `ON CONFLICT DO NOTHING` instead of `DO UPDATE` | `tests.integration.test_postgres_compatibility` | **KILLED** (`rc=1`, `AssertionError: 'ON CONFLICT (control_key) DO UPDATE SET' not found`) |
| **EXTRA-D6-1** | `backend/app/core/auth.py`: bypass `_assert_password_change_satisfied` | `tests.security.test_d6_auth_bootstrap_and_redteam` | **KILLED** (`rc=1`, `AssertionError: 200 != 403`) |
| **EXTRA-D6-2** | `backend/app/core/schema.py`: remove `existing_coe_count == 0` single-shot guard | `tests.security.test_d6_auth_bootstrap_and_redteam` | **KILLED** (`rc=1`, `sqlite3.IntegrityError: UNIQUE constraint failed`) |
| **EXTRA-DOCKER** | `deploy/Dockerfile`: change `USER 10001:10001` to `USER root` | `tests.security.test_s4_container_readiness` | **KILLED** (`rc=1`, `AssertionError: Regex didn't match: '(?m)^USER\\s+10001:10001\\s*$'`) |
| **EXTRA-NGINX-COMPOSE** | `deploy/docker-compose.yml`: change `internal: true` to `internal: false` | `tests.security.test_s4_container_readiness` | **KILLED** (`rc=1`, `AssertionError: 'internal: true' not found`) |

### 6.3 Claims Wrong / Overstated & Extra-Scope Findings

1. **`GET /api/v1/institute-admin/accounts-report` crashes in Docker container (`deploy/Dockerfile`):** `backend/app/api/v1/institute_admin.py:295` imports `from scripts.list_accounts_report import is_default_bootstrap_name`, but `deploy/Dockerfile:64-70` does **not** `COPY scripts/ ./scripts/` into `/app` -> HTTP 500 `ModuleNotFoundError` in container deployments.
2. **Standalone `--read-only --tmpfs /tmp` fails with Dockerfile default paths (`deploy/Dockerfile`, `CONTAINER_SCAN_REPORT.md`):** `deploy/Dockerfile:48-49,72` sets `VAULT_DB_PATH=/tmp/securestamp/vault.db` and `DEFAULT_AUDIT_LOG_PATH=/tmp/securestamp/audit_log.jsonl`, creating `/tmp/securestamp` at build time. Mounting an empty `--tmpfs /tmp` shadows `/tmp/securestamp/`, and `backend/app/core/database.py:393` does not `os.makedirs` the parent directory (Compose happens to mask this by overriding `VAULT_DB_PATH=/tmp/vault.db`).
3. **PostgreSQL audit verification false-fails past 1,000 rows & on `/audit-logs/verify`:**
   - `backend/app/api/v1/institute_admin.py:742` calls `verify_cloud_audit_logs()` with default `limit=1000` (`audit_log.py:598-645`), comparing `anchor["last_seq"] != len(rows)` — guaranteeing false `"truncation/fork detected"` once `audit_logs` exceeds `1,000` rows (`10,000` in `audit_log.py:140,504`).
   - `institute_admin.py:741` passes `log_path=_al.DEFAULT_AUDIT_LOG_PATH` (not `None`), bypassing `if pool is not None and log_path is None:` (`audit_log.py:503`). In ephemeral `/tmp` Postgres containers or multi-worker deployments, `/tmp/audit_log.jsonl` is absent or starts mid-chain (`prev_hash != GENESIS_HASH`), failing `/audit-logs/verify` (`POSTGRES_VERIFICATION.md:73` called `verify_cloud_audit_logs()` directly, missing this).
   - `audit_log.py:139-144` (`get_last_entry_hash`) returns `True` (bool) instead of a hash string when Postgres is active and `target_path` is absent.
4. **D6 Supabase schema & admin user provisioning gaps:** `supabase_schema.sql` lacks `last_login`, `must_change_password`, and `is_pilot` columns; `_db_change_user_password` (`users_db.py:831-852`) and `_db_record_user_login` (`users_db.py:814-828`) do not sync to Supabase. Additionally, `POST /api/v1/institute-admin/users` (`institute_admin.py:347-348`) permits 4-character passwords without enforcing `must_change_password=1`.
5. **Compose `worker` stub & Nginx/trusted-proxy gaps:** `deploy/docker-compose.yml:80` runs a 24h `time.sleep(86400)` placeholder instead of an active worker loop; `deploy/nginx.conf:38` (`^/api/v1/(auth|operator)/login$`) excludes `/api/v1/auth/institute-admin/login` and `/api/v1/auth/change-password` from the strict `auth_zone` (`10r/m`) rate limit; and `TRUSTED_PROXY_IPS` defaults empty while `auth.py:247,362` checks exact IPs (not CIDR ranges).
6. **Stale documentation metrics (`AUDIT_REPORT.md`, `ARCHITECTURE.md`, `HUMAN_TODO.md`):**
   - `AUDIT_REPORT.md:19,94` & `ARCHITECTURE.md:59` cite `131` routes (`cloud=121`); actual verified count is `135` (`cloud=125, station=10`).
   - `AUDIT_REPORT.md:21` cites `80/80` tests; actual suite is `119` tests (`114` passed, `5` skipped without `DATABASE_URL`).
   - `AUDIT_REPORT.md:157` & `HUMAN_TODO.md:40` cite `23` `requirements.txt` pins and `68`/`71` lockfile packages; actual counts are `25` pins and `72` lockfile packages.
   - `ARCHITECTURE.md:60` cites `database.py (81)` and claims every `backend/` file is `<= 1,232` lines; `database.py` is `459` lines and `users_db.py` is `1,236` lines.
   - `ARCHITECTURE.md:14` claims Print Operator UI is `"compiled/gated OUT of web builds"`; `VITE_TARGET=web` still emits `dist/assets/PrintOperatorPortal-*.js` (`26.65 kB`), gated at runtime.

### 6.4 Updated Go / No-Go Verdict

**REMAINS `NO-GO FOR PRODUCTION` (and `NO-GO` for container/PostgreSQL deployment until §6.3 items #1–#4 are fixed alongside open `docs/HUMAN_TODO.md` gates G1–G10, including staging Supabase RLS verification via `scripts/probe_staging_rls.py --i-confirm-staging`).**

---

## 7. v9 Remediation & Re-Check Verification (`F1`–`F8`)

### 7.1 Live Script-Generated Repository Metrics

<!-- BEGIN:report_metrics -->
- **Generated Metrics (`scripts/report_metrics.py`):**
  - **Routes (`verify_route_auth.py`):** `145` total (`cloud=130`, `station=15`).
  - **Offline Test Suite (`tests/`):** `164` discovered (`152` executed offline, `12` env-gated skips: 9 Postgres `DATABASE_URL`, 2 Docker `SECURESTAMP_CONTAINER_IMAGE`, 1 Nginx `SECURESTAMP_TEST_NGINX`).
  - **Dependencies & Lockfiles:** `requirements.txt` `25/25` pinned (`==`); `requirements.lock.txt` `72` packages / `1903` `--hash=sha256:` entries; `frontend/package-lock.json` `71/71` packages with `integrity`.
  - **Largest Runtime Modules (LOC):** `station_agent/paper_builder.py` (2508), `ingestion.py` (1988), `forensics/geometric_extractor.py` (1849), `station_agent/printer_health.py` (1589), `fingerprinting/fingerprint_registry.py` (1527).
  - **Largest `backend/` Modules (LOC):** max `backend/app/repositories/users_db.py` (`1477` lines); top 5: `backend/app/repositories/users_db.py` (1477), `backend/app/repositories/jobs_blueprints_db.py` (1237), `backend/app/api/v1/institute_admin.py` (1101), `backend/app/core/auth.py` (1076), `backend/app/api/v1/coe.py` (1015).
<!-- END:report_metrics -->

### 7.2 Before / After Defect Closure Matrix (`F1`–`F8`)

| ID | Original Claim | What Was Wrong | Fix & Commit | Regression Test | Mutation Result |
|---|---|---|---|---|---|
| **F1** | Container image serves all Institute Admin routes | `institute_admin.py` imported `scripts.list_accounts_report`, which `deploy/Dockerfile` omitted -> HTTP 500 `ModuleNotFoundError` | `116bfef`: Extracted shared logic into `backend/app/services/accounts_inventory.py`; CLI delegates; zero `scripts` imports under `backend/` | `tests.security.test_f1_accounts_report_isolation` (incl. live container `/accounts-report` call) | **KILLED** (`F1-NO-SCRIPTS-IMPORT`, `rc=1`) |
| **F2** | Container boots with `--read-only --tmpfs /tmp` cleanly | `Dockerfile` used `/tmp/securestamp/` created at build time; `--tmpfs /tmp` hid it and `connect_sqlite` did not create parent dirs | `8e31bb7`: Runtime `os.makedirs(parent, exist_ok=True)` in `database.py` & fallback SQLite; `Dockerfile` defaults `/tmp/vault.db`, `/tmp/audit_log.jsonl` | `tests.security.test_f2_readonly_tmpfs_paths` (incl. plain `docker run --read-only --tmpfs /tmp --cap-drop ALL`) | **KILLED** (`F2-SQLITE-MKDIR`, `rc=1`) |
| **F3** | Postgres `audit_logs` chain & `/audit-logs/verify` verified | `verify_cloud_audit_logs(limit=1000)` false-failed >1,000 rows; `/audit-logs/verify` passed local path; `get_last_entry_hash()` returned `True` | `0bffde0`: Paginated `(seq, id)` cursor + true DB `COUNT(*)/MAX(seq)` comparison; string tail hash; Postgres-authoritative verify when pool active | `tests.integration.test_f3_postgres_audit_chain` (1,505+ rows, tamper/truncate/reorder, 2-worker Postgres, empty file) | **KILLED** (`F3-LAST-HASH-TYPE`, `F3-EMPTY-FAILOPEN`, `rc=1`) |
| **F4** | D6 account security, password rotation & Supabase parity complete | `supabase_schema.sql` missed D6 columns; login/password change desynced; admin user creation allowed 4-char passwords without `must_change_password` | `19b7857`: Shared `validate_account_password()` (>=12 chars, deny-list/pattern check) on create/reset/change; admin-created/reset forced `must_change_password=1`; D6 schema + sync aligned with authoritative API DB in `ARCHITECTURE.md` | `tests.security.test_f4_d6_account_gaps` (incl. 403 enforcement across operator & station routes) | **KILLED** (`F4-PW-POLICY-LEN`, `EXTRA-D6-1`, `EXTRA-D6-2`, `rc=1`) |
| **F5** | Nginx auth rate-limit, trusted proxy & Compose production-ready | `auth_zone` regex missed `institute-admin/login`, `change-password`, `refresh`, `station-*`; `TRUSTED_PROXY_IPS` only matched exact strings; Compose `worker` slept 24h | `6539b5a`: Expanded `nginx.conf` `auth_zone` regex; `ipaddress` CIDR IPv4/IPv6 matching fail-closed when unset; removed `worker` stub service; clarified in-process worker pool | `tests.security.test_f5_proxy_ratelimit_compose` (incl. live `nginx:1.27-alpine` `429` burst) | **KILLED** (`F5-CIDR-MATCH`, `S7`, `EXTRA-NGINX-COMPOSE`, `rc=1`) |
| **F6** | Print Operator UI compiled out of `VITE_TARGET=web` builds | `PrintOperatorPortal-*.js` (~26 kB) still emitted in `web` bundle, gated only at runtime | `8d38726`: Compile-time `__ENABLE_DESKTOP_OPERATOR__` tree-shaken drop in `vite.config.js`, `lazyPortals.js`, `App.jsx`, `client.js` + `REQUIRE_STATION_IDENTITY` server boundary | `tests.security.test_f6_web_build_excludes_operator` (`web` vs `desktop` `dist/` audit) | **KILLED** (`F6-WEB-BUILD-EXCL`, `rc=1`) |
| **F7** | Mutation probes validate core & new controls | Prior re-check left `S8`, `F-01`, `J-01`, and `U9` un-killed or pattern-mismatched | `69f293b`: Added `tests.security.test_f7_mutation_hardening` covering fresh-JTI `token_version`, raw ASGI `raw_path` + all 42 parameterized routes (`.`, `..`, `%2e%2e`, abs paths), Ed25519-signed `pattern_hash` mismatch, and `probe_authenticode_signed=None/True` OS path spoofing + 7 new F1–F6 probes | `tests.security.test_f7_mutation_hardening` (30/30 isolated `%TEMP%` mutation suite) | **30/30 KILLED, 0 SURVIVED** (see §7.3) |
| **F8** | Reports match live routes, tests, pins, lockfiles & LOC | Docs still cited stale `131` routes, `80/80` tests, `<= 1,232` lines, and old line counts | Added `scripts/report_metrics.py --check`, `test_f8_doc_metrics_sync.py`, CI drift gate, and synchronized `AUDIT_REPORT.md`, `ARCHITECTURE.md`, `VERIFICATION_REPORT.md` | `tests.unit.test_f8_doc_metrics_sync` & `python scripts/report_metrics.py --check` | CI & unittest fail on any drift |

### 7.3 Complete F7 Mutation Probe Outcome Table (`30/30` Killed in Isolated `%TEMP%` Copy)

| Probe ID | File & Mutated Line / Control | Test Executed | Final Outcome |
|---|---|---|---|
| **S1** | `security_config.py`: allow `""` in `is_non_production_env()` | `tests.security.test_t1_fail_closed_env_and_purge` | **KILLED** (`rc=1`, `FAILED (failures=11)`) |
| **S2** | `backend/app/api/v1/coe.py`: remove `require_coe_or_teacher` on `/api/v1/vault-stats` | `scripts/verify_route_auth.py` | **KILLED** (`rc=1`, `cloud:GET /api/v1/vault-stats (deps=[])`) |
| **S3** | `backend/app/api/v1/coe.py`: downgrade `save_blueprint_endpoint` to `require_coe_or_teacher` | `tests.security.test_auth_routes_and_idor` | **KILLED** (`rc=1`, `FAILED (failures=1)`) |
| **S4** | `backend/app/api/v1/teacher.py`: bypass `TEACHER` `eff_teacher_id` isolation | `tests.security.test_auth_routes_and_idor` | **KILLED** (`rc=1`, `FAILED (failures=1)`) |
| **S5** | `backend/app/core/middleware.py`: return `str(exc)` in `global_exception_handler` | `tests.security.test_secrets_and_cors` | **KILLED** (`rc=1`, `FAILED (failures=1)`) |
| **S7** | `backend/app/core/auth.py`: bypass `_is_ip_in_trusted_proxies(...)` check | `tests.security.test_auth_hardening_wave1c` | **KILLED** (`rc=1`, `FAILED (failures=1)`) |
| **S8** | `backend/app/core/auth.py`: disable `claim_ver != expected_ver` & `expected_op_ver` | `tests.security.test_f7_mutation_hardening` | **KILLED** (`rc=1`, `FAILED (failures=1)`) |
| **S9** | `backend/app/core/auth.py`: disable `_check_login_rate_limit` `429` raise | `tests.security.test_auth_hardening_wave1c` | **KILLED** (`rc=1`, `FAILED (failures=1)`) |
| **F-01-MW** | `backend/app/core/middleware.py`: disable `raw_path` dot-segment check (`tail in ...`) | `tests.security.test_f7_mutation_hardening` | **KILLED** (`rc=1`, `FAILED (failures=1)`) |
| **F-01-ID** | `backend/app/api/v1/fingerprints_forensics.py`: disable `_INVESTIGATION_ID_RE.fullmatch` | `tests.security.test_f7_mutation_hardening` | **KILLED** (`rc=1`, `FAILED (failures=1, errors=1)`) |
| **F-04** | `forensics/attribution_engine.py`: skip `pdf_hash_match is False` downgrade | `tests.security.test_forensic_thresholds_and_defaults` | **KILLED** (`rc=1`, `FAILED (failures=1)`) |
| **J-01-SPEC** | `job_spec.py`: disable `pattern_hash` `hmac.compare_digest` in `verify_job_hmac` | `tests.security.test_f7_mutation_hardening` | **KILLED** (`rc=1`, `FAILED (failures=1)`) |
| **J-01-VERIFY** | `station_agent/job_verify.py`: disable `pattern_hash` `hmac.compare_digest` check | `tests.security.test_f7_mutation_hardening` | **KILLED** (`rc=1`, `FAILED (failures=1)`) |
| **A-01** | `audit_log.py`: `return True` when `.head.json` missing | `tests.security.test_phase_d2_high_medium_gaps` | **KILLED** (`rc=1`, `FAILED (failures=1)`) |
| **U5** | `backend/app/repositories/jobs_blueprints_db.py`: drop `pending` guard + `WHERE` predicate | `tests.security.test_wave3a_job_and_audit_integrity` | **KILLED** (`rc=1`, `FAILED (failures=1)`) |
| **U9** | `station_agent/printer_health.py`: `_is_trusted_windows_system_path` returns `True` | `tests.security.test_f7_mutation_hardening` | **KILLED** (`rc=1`, `FAILED (failures=1)`) |
| **D1(B)** | `encryption_engine/crypto_core.py`: bypass `allow_legacy_v1` block | `tests.security.test_phase_d1_critical_gaps` | **KILLED** (`rc=1`, `FAILED (errors=1)`) |
| **EXTRA-PG-1** | `backend/app/core/database.py`: stop translating `?` -> `%s` outside literals | `tests.integration.test_postgres_compatibility` | **KILLED** (`rc=1`, `FAILED (failures=1, skipped=5)`) |
| **EXTRA-PG-2** | `backend/app/core/database.py`: emit `ON CONFLICT DO NOTHING` on `INSERT OR REPLACE` | `tests.integration.test_postgres_compatibility` | **KILLED** (`rc=1`, `FAILED (failures=1, skipped=5)`) |
| **EXTRA-D6-1** | `backend/app/core/auth.py`: bypass `_assert_password_change_satisfied` | `tests.security.test_d6_auth_bootstrap_and_redteam` | **KILLED** (`rc=1`, `FAILED (failures=1)`) |
| **EXTRA-D6-2** | `backend/app/core/schema.py`: remove `existing_coe_count == 0` bootstrap guard | `tests.security.test_d6_auth_bootstrap_and_redteam` | **KILLED** (`rc=1`, `FAILED (errors=4)`) |
| **EXTRA-DOCKER** | `deploy/Dockerfile`: change `USER 10001:10001` to `USER root` | `tests.security.test_s4_container_readiness` | **KILLED** (`rc=1`, `FAILED (failures=1)`) |
| **EXTRA-NGINX-COMPOSE** | `deploy/docker-compose.yml`: change `internal: true` to `internal: false` | `tests.security.test_s4_container_readiness` | **KILLED** (`rc=1`, `FAILED (failures=1)`) |
| **F1-NO-SCRIPTS-IMPORT** | `backend/app/api/v1/institute_admin.py`: import from `scripts.list_accounts_report` | `tests.security.test_f1_accounts_report_isolation` | **KILLED** (`rc=1`, `FAILED (failures=2, skipped=1)`) |
| **F2-SQLITE-MKDIR** | `backend/app/core/database.py`: disable runtime `os.makedirs(parent)` | `tests.security.test_f2_readonly_tmpfs_paths` | **KILLED** (`rc=1`, `FAILED (errors=1, skipped=1)`) |
| **F3-LAST-HASH-TYPE** | `audit_log.py`: `get_last_entry_hash()` returns `True` bool instead of hash string | `tests.integration.test_f3_postgres_audit_chain` | **KILLED** (`rc=1`, `FAILED (failures=1, skipped=4)`) |
| **F3-EMPTY-FAILOPEN** | `audit_log.py`: return `True` when audit file is empty | `tests.integration.test_f3_postgres_audit_chain` | **KILLED** (`rc=1`, `FAILED (failures=1, skipped=4)`) |
| **F4-PW-POLICY-LEN** | `backend/app/core/auth.py`: weaken `validate_account_password` `< 12` to `< 4` | `tests.security.test_f4_d6_account_gaps` | **KILLED** (`rc=1`, `FAILED (failures=1)`) |
| **F5-CIDR-MATCH** | `backend/app/core/auth.py`: replace `addr in net` with exact network address check | `tests.security.test_f5_proxy_ratelimit_compose` | **KILLED** (`rc=1`, `FAILED (failures=1, skipped=1)`) |
| **F6-WEB-BUILD-EXCL** | `frontend/vite.config.js`: hardcode `__ENABLE_DESKTOP_OPERATOR__: true` | `tests.security.test_f6_web_build_excludes_operator` | **KILLED** (`rc=1`, `FAILED (failures=1)`) |

### 7.4 F8 / F9 Verdict

- **`NO-GO FOR PRODUCTION`** remains unchanged pending human pre-pilot gates in `docs/HUMAN_TODO.md`:
  1. Staging Supabase live RLS probe (`scripts/probe_staging_rls.py --i-confirm-staging` against a separate Supabase project with signups disabled).
  2. Real-environment secret/key rotation, `scripts/rotate_and_migrate_d1b.py` legacy vault migration, and owner/admin role governance appointments (`PILOT_READINESS.md` / `HUMAN_TODO.md` Steps 1–2).
  3. Target Windows print-station `oqs.dll` build validation (`RUNBOOK.md` §7), physical USB/network printer + spooler + BitLocker + power-cut WAL rehearsals, and code-signed Tauri installer (`HUMAN_TODO.md` Steps 5–6).

---

## 8. `F9` Real-Stack, Live PostgreSQL, Load/Chaos & Clean-Clone Verification (`2026-12-16`)

Executed on `Docker Engine 29.10.1` (`Docker Desktop 4.102.0`, `MemTotal=6216536064`, `4` vCPUs, `C:` `34.37–34.44 GB` free) with throwaway secrets/certs only:

1. **Container Build, Plain `--read-only --tmpfs /tmp` & Trivy (`Stages 3a–3b`, [`CONTAINER_SCAN_REPORT.md`](CONTAINER_SCAN_REPORT.md)):**
   - Built `securestamp-api:v9` (`liboqs 0.12.0` + `liboqs-python 0.12.0` + hashed `requirements.lock.txt`).
   - `tests.security.test_f1_accounts_report_isolation` & `test_f2_readonly_tmpfs_paths`: `7/7 OK` against `securestamp-api:v9`.
   - Plain `docker run --read-only --tmpfs /tmp:size=128m,noexec,nosuid --cap-drop ALL --security-opt no-new-privileges:true` with `SECURESTAMP_ENV` unset: `id`=`uid=10001(securestamp)`, `[BOOT] ML-KEM-768 self-test PASS backend=liboqs constant_time=True`, `/api/v1/institute-admin/accounts-report` (`200 OK`), `/api/v1/institute-admin/audit-logs/verify` (`200 OK`, `valid=True`).
   - `trivy 0.77.0 --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 securestamp-api:v9`: exit **`0`** (`0` fixable HIGH/CRITICAL CVEs, `0` secrets) + CycloneDX SBOM generated.
2. **Compose Production Stack, HTTPS Proxy & Live PostgreSQL 16 Suite (`Stage 3c`, [`POSTGRES_VERIFICATION.md`](POSTGRES_VERIFICATION.md)):**
   - Compose `ss_f9_test` (`proxy`, 3-worker `api` with `ro=true 10001:10001`, `postgres:16-alpine`, `redis:7-alpine`): HTTPS `/accounts-report` (`200`), `/audit-logs/verify` (`200`, `valid=True`), HSTS header present, Nginx `/api/v1/auth/change-password` burst `429` (`[401, 401, 401, 429, 429, 429, 429, 429]`).
   - Full `unittest discover -s tests` with live `DATABASE_URL` set: **`Ran 146 tests in 174.981s — OK (skipped=3)`** (`0` Postgres skips; all 9 live PostgreSQL compatibility + F3 >1,500-row audit tests ran & passed; remaining 3 skips are opt-in Docker/Nginx env vars).
3. **3-Minute Multi-Worker HTTP Load & Chaos Suite (`Stage 3d`):**
   - `22,032` requests in `180.38s` (`122.14 RPS`, `0.0%` error rate): `mean = 627.03 ms`, `p50 = 573.98 ms`, `p95 = 1059.81 ms`, `p99 = 1797.21 ms` (vs. earlier D4 `p50=467.02 ms`, `p95=1941.22 ms`, `p99=3365.78 ms`).
   - Canary plaintext sweep across `21` Postgres tables, logs, `/tmp`, and `pgdata`: `0` hits; `JOB-F9-CHAOS-01` lock persisted across `SIGKILL` + restart (`audit_valid=True`); Postgres restart (`200`) & network partition fail-closed (`503`) -> reconnect (`200`) verified.
4. **Clean `git clone` Verification (`Stage 3e`):**
   - Fresh `git clone --branch pre-pilot` in `%TEMP%`: clean venv `pip install --require-hashes -r requirements.lock.txt`, `cd frontend && npm ci`, `VITE_TARGET=web` build (zero `PrintOperatorPortal`/`LivePrintConsole` chunks) + `VITE_TARGET=desktop` build (`PrintOperatorPortal` present), `verify_route_auth.py` (`136/136`), `verify_rls_schema.py` (`18/18`), `report_metrics.py --check` (`OK`), and `unittest discover -s tests` (`146` run, `OK (skipped=12)`) all passed.
5. **Cleanup:** Torn down all throwaway Compose stacks (`down -v`), containers, temporary directories/certs, builder cache, and `securestamp-api:v9` image.

### 8.1 Not Verified Locally (Explicit Gaps)

- **Live Staging Supabase RLS (`scripts/probe_staging_rls.py --i-confirm-staging`):** Requires an external staging Supabase project with email signup disabled and staging credentials (`docs/HUMAN_TODO.md` §4).
- **Physical Station Hardware, Windows Code Signing & Secrets Rotation:** Requires physical exam-cell printer/spooler/BitLocker hardware and owner-held production keys (`docs/HUMAN_TODO.md` Steps 1–2, 5–6).
