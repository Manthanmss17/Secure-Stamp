# SecureStamp (`secure-stamp2`) Consolidated Security & Architecture Audit Report (Phase 1)

**Repository:** `D:\secure-stamp2`  
**Audit Date:** 2026-12-12  
**Scope:** Full verification of Audit 1 (`server.py`, `crypto_core.py`, `ingestion.py`, `provision_key.py`, `edge_node/*`) and Audit 2 (`docs/SCAN_REPORT_PART2.md` covering `job_spec.py`, `audit_log.py`, `pattern_schema.py`, `fingerprinting/*`, `forensics/*`, `encryption_engine/*`, `frontend/**`, `supabase_schema.sql`, deploy configs, tests, and docs).  
**Mode:** Read-only verification. No existing source, config, SQL, or test files were modified.

---

## 1. Executive Summary

- **Total Registry Entries Re-verified:** 63 findings across Critical, High, Medium, Low, and Info (plus K1–K7 sub-findings).
- **Verification Outcomes:** All **63/63** findings are **CONFIRMED** in the current codebase (zero `ALREADY FIXED`, zero `NOT REPRODUCED`).
- **Route Auth Audit (`server.py`):** 94 FastAPI route decorator entries inspected:
  - **15 route handlers (17 URL paths)** use `Depends(require_coe_or_teacher)` (`S2`), which returns `{"role": "teacher_or_coe"}` with **no token check** when `X-Admin-Password` is omitted.
  - **6 non-login / non-health routes** lack `Depends(...)` auth entirely (`POST /api/v1/spellcheck` at `server.py:4169`, `GET /api/v1/entropy` at `server.py:3714`, `GET /api/v1/teacher/my-submissions` at `server.py:4423` [`S4`], `POST /api/v1/save-blueprint` at `server.py:4536` [`S3`], `GET /api/v1/get-blueprint` at `server.py:4558` [`S3`], `POST /api/v1/simulate-edge-print` at `server.py:4655` [`S10`]).
  - **2 testing preview routes** (`/api/v1/papers/{job_id}/pdf` at `server.py:7410` and `/api/v1/edge/latest-paper/{job_id}` at `server.py:7425`) use manual `_authorize_test_paper_preview` gated by `ALLOW_TEST_PAPER_PREVIEW=1` (`S12`).
  - Confirmed safe: all 10 `/api/fingerprints*` and `/api/forensics*` routes enforce `Depends(require_coe)`, and `/api/v1/institute-admin/*` routes enforce `Depends(require_institute_admin)`.

---

## 2. Attack Chains Verified

| Chain | Component Findings | Verified Impact |
| :--- | :--- | :--- |
| **CH1** Vault Takeover | `D1`/`X-01` + `W-01` + `S6` + `U7` | Master `keys/secret_key.json` sits on `server.py` (`server.py:3112-3133`), password-wrapped copies are stored in `public.print_operators` (`server.py:4920-4929,8346-8354`) with RLS disabled (`supabase_schema.sql:53`), and `.env.example:14` permits the Supabase anon key. Anyone with the anon key can fetch wrapped master keys and brute-force operator passwords offline. |
| **CH2** Login Theater | `S2` + `S3` + `S4` + `R-01` | `require_coe_or_teacher` (`server.py:3202-3218`) trusts unauthenticated requests, `/save-blueprint` & `/get-blueprint` (`server.py:4536,4558`) and `/teacher/my-submissions` (`server.py:4423`) have no auth dependency, and the UI COE gate checks `'1234'` / `'admin'` client-side (`frontend/src/App.jsx:1339`). |
| **CH3** Repo Wipe | `S7` + `S6` + `F-01` | `require_coe` / `verify_admin_localhost` (`server.py:3191,4775,4781`) trust `request.client.host` (including `"testclient"`) and default `ADMIN_PASSWORD="1234"`, reaching `DELETE /api/forensics/{investigation_id}` (`server.py:7199-7208`) which passes an unvalidated ID to `shutil.rmtree` (`fingerprinting/fingerprint_registry.py:956-959`). |
| **CH4** Empty Cloud Edge Trail | `X-02` + `U10` | `edge_node/audit_emitter.py:75` inserts into `public.events` (absent from `supabase_schema.sql`), swallows exceptions at `logger.warning` / `logger.debug`, and appends to `edge_state/cloud_events_offline.jsonl` with no replay/flush worker. |

---

## 3. Complete Findings Verification Registry

### 3.1 Critical Findings

| ID | Status | Verified Location(s) | Current Code Evidence | Required Remediation |
| :--- | :--- | :--- | :--- | :--- |
| **F-01** | **CONFIRMED** | `server.py:7199-7208`, `fingerprinting/fingerprint_registry.py:952-979` | `clean_id = (investigation_id or "").strip()` passed unvalidated into `os.path.join(os.path.abspath("./forensic_storage"), investigation_id)` + `shutil.rmtree(local_dir, ignore_errors=True)`. | Validate `^INV-[A-F0-9]{12}$` in both route & registry; check `os.path.commonpath` containment; reject `.`, `..`, `%2e%2e`, absolute paths, symlinks; add negative security tests. |
| **S1** | **CONFIRMED** | `server.py:426-431,477-495`, `test_job_tamper.py:24` | `_get_operator_token_secret()` falls back to `JOB_SIGNING_KEY` or `f"securestamp-op-{os.environ.get('ADMIN_PASSWORD', '1234')}"`. Single secret signs sessions and jobs. Dev secret `securestamp-job-signing-key-dev-secret-32b` is in `test_job_tamper.py:24`. | Separate `SESSION_TOKEN_SECRET`, `JOB_SIGNING_KEY` (migrate jobs to Ed25519), `AUDIT_SIGNING_KEY`, `FINGERPRINT_HMAC_SECRET`; fail-closed boot validator (>=32B, reject defaults/dev strings); use vetted JWT/PASETO library with pinned `alg`, `exp`, `iat`, `jti`; rotate burned dev secret. |
| **S2** | **CONFIRMED** | `server.py:3202-3218` + 15 handlers (`L3300,3753,4001,4022,4081,4129,4227,4385,4396,4436,4447,4583-4585,7440,7857,8719`) | When `X-Admin-Password` is omitted and token is not operator/institute_admin, `require_coe_or_teacher` returns `{"role": "teacher_or_coe"}` with zero auth. | Replace with real `require_role(...)` dependency decoding session token, loading DB user, checking `is_active`, `token_version`, and access window; return 401 when unauthenticated; add per-route auth tests. |
| **S3** | **CONFIRMED** | `server.py:4536-4575` | `POST /api/v1/save-blueprint` and `GET /api/v1/get-blueprint` have no `Depends(...)`; `created_by="COE-CHIEF"` is hard-coded at `L4542`. | Require authenticated COE (`save-blueprint`) / authorized role (`get-blueprint`); record real `username` actor. |
| **S4** | **CONFIRMED** | `server.py:4423-4433`, `ingestion.py:1802-1830` | `GET /api/v1/teacher/my-submissions` accepts unauthenticated `teacher_id` query param (`TR-101` default) with only `_ensure_not_operator_token` (IDOR). | Require authenticated `TEACHER` (or `COE` scoped) and derive `teacher_id` from verified session identity. |
| **S5** | **CONFIRMED** | `server.py:70-93` | `CORSMiddleware` sets `allow_origins=["*"]` with `allow_credentials=True`; `global_exception_handler` reflects `request.headers.get("origin", "*")` and returns `f"Server Error: {str(exc)}"` + `traceback.print_exc()`. | Explicit `CORS_ALLOWED_ORIGINS` allowlist; generic error response + request ID; log exception details server-side only. |
| **S6** | **CONFIRMED** | `server.py:430,810-811,3211,3998,4025,4077,4416,4636,4781`, `ingestion.py:94`, `edge_node/rearm.py:30`, `.env.example:24` | `ADMIN_PASSWORD` defaults to `"1234"`; `INSTITUTE_ADMIN_PASSWORD` defaults to `"admin@2026"` (`L811`); legacy PIN defaults to `"1234"`; `.env.example:24` sets `ADMIN_PASSWORD=1234`. | Remove all default passwords/PINs; require explicit bootstrap credentials + forced password change; fail closed if unset. |
| **X-01 / D1** | **CONFIRMED** | `server.py:3112-3133,4920-4929,8346-8354`, `encryption_engine/README.md:63,73-75,111`, `.env.example:7` | Docs claim `secret_key.json` stays air-gapped off server, while `server.py` reads `./keys/secret_key.json` directly and wraps copies into `print_operators`. | Pending Owner Decision **D1** (Option A: honest docs + KMS/OS-protected store + key rotation; Option B: station-generated keypairs + multi-recipient ML-KEM envelope). |
| **U1** | **CONFIRMED** | `provision_key.py:298`, `edge_node/key_source.py:19-54` | `provision_drive` copies plaintext `./keys/secret_key.json` to USB (`shutil.copyfile`); `load_secret_key_from_drive` loads it with zero PIN/unwrap. | Retire USB provisioning (`section 3`); treat previously provisioned drives as compromised; rotate master ML-KEM keypair and re-encrypt vault. |
| **U2** | **CONFIRMED** | `edge_node/edge_main.py:228-261`, `edge_node/paper_builder.py:1559-1580` | `edge_main` calls `paper_builder.build_exam_pdf`, writing plaintext `./out/<job_id>.pdf` and opening it via `os.startfile`. (`server.py:6232` uses RAM->GDI except when `ALLOW_TEST_PAPER_PREVIEW=1` at `L6280-6290`). | Retire `edge_main` disk PDF output; enforce RAM-only GDI streaming path with zero plaintext PDF on disk. |

### 3.2 High Findings

| ID | Status | Verified Location(s) | Current Code Evidence | Required Remediation |
| :--- | :--- | :--- | :--- | :--- |
| **S7** | **CONFIRMED** | `server.py:3190-3192,4774-4779` | `require_coe` and `verify_admin_localhost` check `request.client.host` directly and whitelist `"testclient"`. | Remove `"testclient"` whitelist; enforce real session auth and `TrustedHost` / trusted-proxy configuration. |
| **S8** | **CONFIRMED** | `server.py:3179-3199,4764-4786`, `frontend/src/lib/api.js:81` | Shared static `X-Admin-Password` header compared with `!=` at `L4782`; bypasses Bearer token check in `api.js:81`. | Migrate COE to per-user accounts + session auth; remove `X-Admin-Password` header path. |
| **S9** | **CONFIRMED** | `server.py:434-454,5130,8112-8113` | `hash_operator_password` / `verify_operator_password` hardcode PBKDF2-HMAC-SHA256 at `120000` iterations without params stored in hash; no login rate limiting/backoff. | Upgrade to Argon2id (or PBKDF2 >=600k with stored params + transparent login rehash) and add per-account/IP rate limiting + exponential backoff on all login routes. |
| **S11** | **CONFIRMED** | `server.py:543-558` | `_ensure_not_institute_admin_token` silently returns if token is missing or fails `decode_role_token` (401/403); isolation is HTTP 403 only. | Replace with unified strict `require_role(...)` dependency; align docs with D1(A) or achieve cryptographic separation under D1(B). |
| **R-01** | **CONFIRMED** | `frontend/src/App.jsx:1337-1353,1984-1991,2118-2128` | `handleAdminSubmit` validates `adminKey !== '1234' && adminKey.toLowerCase() !== 'admin'` client-side; `App` restores role from `localStorage.securestamp_auth_user`. | Authenticate COE via server `/api/v1/auth/login`, restore state from server `/api/v1/auth/me`, treat UI role gating as presentation-only. |
| **R-02** | **CONFIRMED** | `frontend/src/lib/api.js:6-58` | `OPERATOR_TOKEN_KEY`, `INSTITUTE_TOKEN_KEY`, `TEACHER_TOKEN_KEY` stored in `localStorage`. | Migrate to `HttpOnly; Secure; SameSite=Strict` cookies with CSRF protection (or in-memory short-lived access tokens). |
| **W-01** | **CONFIRMED** | `supabase_schema.sql:53-55,210,319-322,339`, `.env.example:14`, `README.md:218-228` | 9 tables run `DISABLE ROW LEVEL SECURITY`; `public.questions` snippet in `README.md` has no RLS; `public.events` missing; `.env.example:14` allows anon key. | Enable RLS + `service_role`-only policies on all tables (incl. `questions`); revoke anon grants; add CI RLS check (`pg_class.relrowsecurity`). |
| **J-01** | **CONFIRMED** | `job_spec.py:28-35`, `edge_node/job_verify.py:177-189` | `compute_job_hmac` excludes `pattern_blueprint`, `pattern_id`, `pattern_hash`, `selected_qids_lock`, `locked_batch_id`, `copies_confirmed`, `paper_size`; `job_verify.py` validates schema if present without checking HMAC-bound `pattern_hash`. | Bind canonical `pattern_hash`, `pattern_id`, `paper_size`, and digest of `selected_qids_lock` into signed payload; assert recomputed `pattern_hash` match in verifier. |
| **A-01** | **CONFIRMED** | `audit_log.py:72,101-102,146-147`, `server.py:8896-8924` | Unkeyed SHA-256 chain; `verify_audit_log` returns `True` if file missing; `get_last_entry_hash` resets to `GENESIS_HASH` on exception; `/audit-logs/verify` checks local JSONL only, ignoring `public.audit_logs`. | Sign entries with `AUDIT_SIGNING_KEY` (HMAC/Ed25519); fail closed on missing/corrupted/truncated log; verify both local and `public.audit_logs` chains; enable RLS on `audit_logs`. |
| **F-02** | **CONFIRMED** | `fingerprinting/text_watermark.py:168,186,211`, `fingerprinting/pdf_embedder.py:124` | `compute_word_spacing_bits` and `compute_line_spacing_bits` derive HMAC key from QR-public `hmac_hex[:32]` or static `"ss-text-ws"` / `"ss-text-ls"`. | Derive Layer 3 keys exclusively from server-side `FINGERPRINT_HMAC_SECRET`; disable Layer 3 by default (`F-09`) until fixed. |
| **F-03** | **CONFIRMED** | `forensics/geometric_extractor.py:975-1004`, `forensics/image_watermark_extractor.py:173-193`, `forensics/attribution_engine.py:295-298` | QGEO v4 correlation fallback emits `"hmac_prefix": q_hmac[:8]` from DB without runner-up margin gate; `attribution_engine.py:296-297` computes `hm_t = compute_payload_hmac(cp_t)` from DB and verifies against itself. | Remove fabricated DB-copied `hmac_prefix` claims; enforce z-score/Bonferroni + runner-up margin gates; verify only extracted bits. |
| **F-04** | **CONFIRMED** | `forensics/attribution_engine.py:150-152`, `forensics/report_generator.py:263-268,310-313` | `if qr_ok or pdf_hash_match is True: return "VERIFIED"` with no confidence threshold; `report_generator.py` overwrites `PROBABLE_MATCH` to `"status": "VERIFIED"`; `pdf_hash_match=False` still returns `"VERIFIED"` when QR is copied. | Require threshold (`>=0.80` VERIFIED, `>=0.60` PROBABLE_MATCH, else INCONCLUSIVE); preserve `PROBABLE_MATCH`; downgrade on `pdf_hash_match is False`; add mandatory human-review / "indicative, not proof" warning. |
| **F-05** | **CONFIRMED** | `forensics/upload_handler.py:118-137`, `server.py:7069,7114` | `await file.read()` reads full upload into RAM before size check (`L7114`) or with no size limit (`L7069`); `load_pages_as_bgr` has no `MAX_PAGES`, max MediaBox/pixel cap, or `Image.MAX_IMAGE_PIXELS` guard. | Stream upload with <=25 MB cap on `/embed` and `/trace`; enforce `MAX_PAGES`, pixel/dimension caps, `Image.MAX_IMAGE_PIXELS`, parse exception handling, and worker-process execution. |
| **E-01** | **CONFIRMED** | `encryption_engine/keygen.py:45-61` | Writes plaintext `secret_key.json` with default ACLs and silently overwrites existing keys. | Refuse overwrite without `--force`; restrict ACLs (`0o600` / Windows ACL); passphrase-wrap secret key at rest. |
| **E-02** | **CONFIRMED** | `encryption_engine/ingest.py:168-171`, `encryption_engine/upload_supabase.py:55,117` | `--qid-start 1` default + unpaginated `select("qid")` (1,000-row Supabase default cap) + `upsert(..., on_conflict="qid")` silently overwrites existing QIDs >=1001. | Paginate via `.range()`; use UUIDv7/ULID or DB-assigned IDs; insert-only by default. |
| **D-01** | **CONFIRMED** | `edge_node.py:39-41,189-191,595,632`, `run_securestamp.py:95,106` | Legacy RSA-2048 path writes plaintext `./tmpfs_sandbox/question_*.tmp` and `./simulated_printer_spool.txt`, using PIN `"1234"`. | Pending **D2**: Remove `edge_node.py`, `run_securestamp.py`, and legacy RSA path (or isolate under `demo/`). |
| **S10** | **CONFIRMED** | `server.py:4001-4116,4414,4655-4759` | `/api/v1/ingest`, `/api/v1/simulate-edge-print` (incl. simulated "GPIO Pin 17 Key Switch" at `L4675`), and PIN defaults (`"1234"`) remain live. | Remove legacy RSA + PIN endpoints per **D2**. |
| **I1** | **CONFIRMED** | `ingestion.py:94,152-171,1738-1772` | `vault_confirmed_questions` still runs dual-vault: RSA-2048 + AES-GCM without AAD into SQLite `encrypted_questions` (`INSERT OR REPLACE` / silent overwrite) + ML-KEM sync to Supabase `questions`. | Delete legacy RSA path after verifying ML-KEM-only vaulting; make ML-KEM vault insert-only with unique constraints. |
| **K1–K7** | **CONFIRMED** | `encryption_engine/crypto_core.py:18,22-31,62,120-128,177,206-215` | (K1) `kyber_py` educational/non-constant-time (`L18`); (K2) "Hybrid" label is inaccurate (`ALGO_IDENTIFIER = "ML-KEM-768+AES-256-GCM"`); (K3) `f"{qid}\|{topic}\|{difficulty}"` delimiter ambiguity; (K4) constant wrap AAD `b"securestamp-mlkem768-wrap-v1"`, no KDF metadata in bundle; (K5) `decaps(bytes(sk), ...)` copies `sk` immutably (`L128`); (K6) no length checks on `pk`/`sk`/`kem_ct`/`nonce` and no `validate=True` on `b64decode`; (K7) unused `generate_dek()` (`L26`). | Adopt audited ML-KEM (e.g. `liboqs`) + KAT/ACVP tests; rename or add X25519 hybrid; length-prefixed/JSON AAD v2 + v1 migration; bind wrap AAD to `username`/`key_id` + store KDF params; enforce exact byte lengths & `validate=True`; remove dead `generate_dek()`. |
| **U3** | **CONFIRMED** | `edge_node/drive_detect.py:134,159` | Volume serial check fails open (`is_allowed = (serial in allowed_serials) if allowed_serials else True`) and relies on spoofable volume serials. | Remove with USB retirement (`section 3`). |
| **U4** | **CONFIRMED** | `edge_node/drive_detect.py:152-170` | `EDGE_DRIVE_PATH` accepts any local directory as a fallback "drive". | Remove with USB retirement (`section 3`). |
| **U5** | **CONFIRMED** | `edge_node/state.py:29-135`, `edge_node/edge_main.py:108,241`, `edge_node/rearm.py:28-43` | Replay protection uses unlocked local `edge_state/state.json`, marks consumed after PDF build (before print), and `rearm.py` uses `ADMIN_PASSWORD` default `"1234"` + `--password` CLI flag. | Replace with server-side job state machine (`QUEUED -> RUNNING -> PAUSED -> DONE | FAILED | ABORTED`), unique constraints, and audited per-user re-authorization. |
| **U6** | **CONFIRMED** | `edge_node/edge_main.py:142-143` | Static `EDGE_OTP` defaults to `"1234"` and compares via `!=`. | Remove static OTP; use real per-operator TOTP if 2FA is desired. |
| **U7** | **CONFIRMED** | `edge_node/audit_emitter.py:60,74`, `laptop_e2e_test.py:18`, `.env.example:14` | Stations rely on `SUPABASE_ANON_KEY`; anon key exposure enables `CH1`. | Issue per-station credentials / station gateway; deny anon in Supabase RLS. |
| **U8** | **CONFIRMED** | `edge_node/edge_main.py:61-64`, `edge_node/printer_health.py:881-948` | `printer_health.purge_printer_spooler()` executes at **import time** of `edge_main.py` and purges jobs across all non-virtual printers. | Remove import-time side effect; purge only the explicitly targeted printer on explicit operator action. |
| **U9** | **CONFIRMED** | `edge_node/printer_health.py:76-135,465-530` | Process protection and overlay/remote-tool scanning rely on executable filename matching only. | Verify executable full path, Authenticode signature, and parent process; document that operator controls the local PC (hardening check, not absolute enforcement). |
| **U10** | **CONFIRMED** | `edge_node/audit_emitter.py:75-97`, `edge_node/edge_state/cloud_events_offline.jsonl` | Inserts to non-existent `public.events`; errors logged at `warning`/`debug` (`L79,97`); offline queue never flushed; repo file contains self-test events. | Standardize on `public.audit_logs`, implement signed retry/flush worker, keep test runs out of prod queue, delete tracked/repo queue artifact. |
| **T-01** | **CONFIRMED** | `laptop_e2e_test.py:17-19`, `test_provision_suite.py:24`, `test_provisioning_suite.py:24`, `test_job_tamper.py:19` | Tests call `load_dotenv()` without isolating `SUPABASE_*`, hitting live Supabase or writing to repo `./local_audit_log.jsonl` / `./test_drive_sim`. | Add pytest `autouse` fixture clearing `SUPABASE_*`, mocking cloud clients, redirecting `VAULT_DB_PATH` & audit logs to `tmp_path`, and blocking outbound sockets in CI. |
| **X-02** | **CONFIRMED** | `edge_node/README.md:9,30,41-43,81`, `README.md:16,46,323,335`, `DATA_CONTRACT.md`, `PROVISIONING_PLAN.md`, `JOB_PROVISION_PLAN.md` | Multiple doc claims contradict live code (zero disk footprint vs `./out/*.pdf`, `public.events` vs `public.audit_logs`, anon key sufficiency, cryptographic vs HTTP-403 blindness, RSA-2048 "replaced", test table drift). | Update active docs per Section 8 and archive Phase-0 `*_PLAN.md` / `DATA_CONTRACT.md` to `docs/archive/`. |

### 3.3 Medium Findings

| ID | Status | Verified Location(s) | Current Code Evidence |
| :--- | :--- | :--- | :--- |
| **S-M1** | **CONFIRMED** | `server.py:1155,3750,5304,5617-5619,7255` | Process-memory globals (`_OPERATOR_VIOLATION_CACHE`, `_LIVE_PRINT_PROGRESS`, `_LIVE_ABORT_EVENTS`, `_PRINT_JOB_WORKERS`, `_EXACT_JOB_PAGES_CACHE`, `_SUPABASE_SHORT_NOTE_CACHE`, `_TEST_PREVIEW_CONSUMED`) reset on restart and do not share across workers. |
| **S-M2** | **CONFIRMED** | `server.py:105-110`, `fingerprinting/fingerprint_registry.py:36-41` | `_create_supabase_client` and `_get_sb` fall back `SERVICE_KEY -> KEY -> ANON_KEY`; `fingerprint_registry.py` swallows cloud errors silently, causing SQLite/Supabase split-brain (`F-06`). |
| **S-M3** | **CONFIRMED** | `server.py:5157-5236,6147-6960` | Local station operations (`readiness`, `free-ram`, `printers`, `flush-dram`, GDI print) run inside the same FastAPI process as cloud routes. |
| **S12** | **CONFIRMED** | `server.py:7410-7437` | Testing preview routes (`/api/v1/papers/{job_id}/pdf`, `/api/v1/edge/latest-paper/{job_id}`) exist in production `server.py` (gated only by env flag). |
| **S13** | **CONFIRMED** | `server.py:4547-4548,849,3109,3148`, etc. | Silent `except Exception: pass` (e.g., `L4547-4548`) and `print()` warning statements instead of structured logging. |
| **J-02** | **CONFIRMED** | `job_spec.py:24-25,317-327,356-383` | `compute_job_hmac` accepts any 1-char non-whitespace key; no `exp` or `not_before` claims; `create_signed_queue_job` accepts `user_id` parameter (`L320`) and ignores it. |
| **J-03** | **CONFIRMED** | `job_spec.py:287` | `topics` falls back to `[str(t).strip() for t in (job_params.get("topics") or cleaned_sections)]`, stringifying section dicts into `topics`. |
| **A-02** | **CONFIRMED** | `audit_log.py:90,108-109,200` | Read-hash-append has no file lock (concurrent writes fork hash chain); no `flush()`/`fsync()`; unbounded JSONL; `has_seed_commitment` checks only newest 500 Supabase rows. |
| **P-01** | **CONFIRMED** | `pattern_schema.py:230-235,312-324` | Models lack `ConfigDict(extra="forbid")` and string/list bounds; `is_system_preset` exists on schema; `max_marks` validator clamps non-positive values silently to `1`. |
| **P-02** | **CONFIRMED** | `pattern_schema.py:94-123` | `extract_base64_image_bytes` checks regex prefix + byte cap only; no magic-byte check, `Image.verify()`, decompression-bomb pixel limit, or EXIF-stripping re-encode. |
| **F-06** | **CONFIRMED** | `fingerprinting/fingerprint_registry.py:36-48,544-545` | `SUPABASE_ANON_KEY` fallback fails `service_role` RLS and errors are swallowed (`except Exception: pass`). |
| **F-07** | **CONFIRMED** | `fingerprinting/fingerprint_registry.py:475-557` (+ question FP creation) | Read-then-update/insert without SQLite `BEGIN IMMEDIATE` or unique constraints on `(batch_id, question_sequence)`. |
| **F-08** | **CONFIRMED** | `forensics/attribution_engine.py:175`, `server.py:7127-7134` | `store_forensic_upload` runs before `load_pages_as_bgr`; no `finally:` cleanup or Supabase storage cleanup when `persist=False` or parsing throws. |
| **F-09** | **CONFIRMED** | `fingerprinting/text_watermark.py:52-59`, `server.py:7105` | `ENABLE_EXPERIMENTAL_TEXT_WATERMARK` defaults to `"1"`, and `/api/forensics/trace` `enable_experimental_text` Form defaults to `True`. |
| **F-10** | **CONFIRMED** | `fingerprinting/fingerprint_generator.py:30-33`, `payload_encoder.py:240,270`, `fingerprint_verifier.py:174,268,338`, `server.py:7103` | Falls back to `JOB_SIGNING_KEY`; truncates question HMACs to 32 bits (`[:4]`); `compare_digest(expected[:len(clean_prefix)], clean_prefix)` accepts short prefixes; `verified_list` masks tampered questions if >=1 succeeds; `async def api_forensics_trace` blocks event loop. |
| **R-03** | **CONFIRMED** | `frontend/src/lib/api.js:81,111-126`, `PrintOperatorsTab.jsx:8`, `EdgePrintDispatch.jsx:36` | `api.uploadPaper` sends no Bearer token; `'1234'` default `adminPassword`/`pin` appears across `api.js` and components. |
| **R-04** | **CONFIRMED** | `frontend/src/App.jsx:9297`, `frontend/src/lib/api.js:599-627` | Unsandboxed `<iframe src={pdfUrl}>` renders fetched blob without verifying `application/pdf` content-type or `%PDF-` magic header. |
| **R-05** | **CONFIRMED** | `LivePaperPreview.jsx:36,86`, `CoePatternBuilder.jsx:487,1040` | `<img src={...}>` renders `header_photo_base64` / `center_watermark_base64` from imported JSON without restricting to `^data:image/(png\|jpeg\|jpg\|webp);base64,`. |
| **R-06** | **CONFIRMED** | `frontend/src/App.jsx:4040-4057` | After Step 3 vault confirmation (`setWizardStep(3)`), `reviewedQuestions` and related plaintext buffers remain in React component state. |
| **W-03** | **CONFIRMED** | `requirements.txt:1-18`, `render.yaml:1-9`, `Procfile:1`, `frontend/vercel.json:1-5` | Unpinned `requirements.txt` omits imported packages (`psutil`, `PyJWT`, `python-docx`, `httpx`, `python-multipart`); `render.yaml` lacks `sync: false` secrets, health check, and relies on ephemeral disk. |

### 3.4 Low & Info Findings

| ID | Status | Verified Location(s) | Summary |
| :--- | :--- | :--- | :--- |
| **F-11** | **CONFIRMED** | `server.py:7185-7208`, `fingerprint_validator.py:36,82`, `fingerprint_registry.py` | Missing audit logs on `DELETE /api/forensics*`; validator checks page 1 only (`doc[0]`) and ignores `q_geo_ok`; low row caps on prefix lookup. |
| **P-03** | **CONFIRMED** | `pattern_schema.py:437-442` | `canonical_pattern_hash` dumps raw dicts without normalizing via `PaperPatternBlueprint` first. |
| **E-03** | **CONFIRMED** | `encryption_engine/upload_supabase.py:125-140` | Returns `"status": "SUCCESS"` even when `uploaded == 0` and all individual upserts failed. |
| **W-02** | **CONFIRMED** | `supabase_schema.sql:291-300`, `.env.example:24` | `teacher_subject_assignments` lacks `UNIQUE(username, dept_code, semester, subject_name)`; `.env.example:24` sets `ADMIN_PASSWORD=1234`. |
| **R-07** | **CONFIRMED** | `frontend/src/App.jsx:8360`, `frontend/src/lib/api.js:5,90-95` | Hardcoded Supabase URL (`https://twss...` — `App.jsx:8360`, type: URL/infra ref, prefix `http`, len 40); demo mode & raw backend errors; cleartext `http://localhost:8000` fallback. |
| **R-08** | **CONFIRMED** | `frontend/index.html:1-13`, `frontend/vercel.json:1-5` | Missing CSP, `X-Frame-Options: DENY` / `frame-ancestors 'none'`, `nosniff`, and `Referrer-Policy` headers. |
| **T-02** | **CONFIRMED** | `test_provisioning_suite.py`, `test_pattern_builder.py`, `test_fingerprinting_forensics.py:1120-1126`, `edge_node/edge_selftest.py:241` | Duplicate test suites, hardcoded `d:\secure-stamp2\forensic_storage\...` paths, `PASS` on missing fixtures instead of `SKIP`, sample files written to `./out/`. |
| **G-01** | **CONFIRMED** | Root files, `edge_node.py` vs `edge_node/`, `server.py:37` | Root bloat (unused PDFs/logos/lockfile), `edge_node.py` shadows `edge_node/`, unused `StaticFiles` import (`server.py:37`). |
| **F-12** | **CONFIRMED** | `fingerprinting/payload_encoder.py:35-47`, `fingerprinting/geometric_watermark.py:123` | Unencrypted `job_id`/`timestamp` in `SS1:` QR payload; fixed PCG64 seed `20260410` in geometric template. |
| **R-09** | **CONFIRMED** | `frontend/package.json:13-14`, `frontend/src/App.jsx` | Unused `axios` & `lucide-react` deps; 12,786-line `App.jsx` monolith; `oxlint` warnings reported in Part 2. |
| **E-04** | **CONFIRMED** | `encryption_engine/keygen.py:66-68`, `crypto_core.py:83-86,144-146` | Best-effort `del` + `gc.collect()` cannot zero immutable Python `bytes`/`str` buffers. |
| **G-02** | **CONFIRMED** | Offline environment | `pip-audit`, `npm audit`, `gitleaks`, `trufflehog`, `bandit`, `semgrep`, `ruff`, `vulture` unavailable offline; must run in CI / online workstation. |

---

## 4. Verified-Safe Controls (Must Preserve — Do Not Regress)

Confirmed in current code:
- Constant-time `hmac.compare_digest` across `job_spec.py:56`, `forensics/fingerprint_verifier.py:174,268`, and `fingerprinting/fingerprint_validator.py:59`; missing `hmac`/`signature` cleanly returns `False`.
- JSONL escaping via `json.dumps` (`audit_log.py:109`).
- HTML escaping (`html.escape`) and DB-authoritative `print_timestamp` resolution (`forensics/report_generator.py`).
- Filename sanitization (`forensics/upload_handler.py:24-27`).
- In-RAM PDF watermarking with zero-byte scrub of `raw_pdf_buf` (`fingerprinting/pdf_embedder.py:236`).
- `require_coe` on all 10 `/api/fingerprints*` & `/api/forensics*` routes (`server.py:6965-7250`).
- No `dangerouslySetInnerHTML`/`eval`/`innerHTML` in `frontend/src/**`; blob URL revocation; `pywin32` gated on `sys_platform == "win32"` (`requirements.txt:13`).
- `service_role` RLS on 6 fingerprinting/forensics tables (`supabase_schema.sql:150-174,248-255`).
- `.env`, `keys/`, `vault.db`, `local_audit_log.jsonl` gitignored.

---

## 5. USB & Raspberry Pi Retirement Inventory (Requires Approval Before Execution)

| Component / Symbol | Classification | Notes |
| :--- | :--- | :--- |
| `edge_node/printer_health.py:_probe_usb_printer_present` (`L679-730`), USB/network printer readiness flags | **KEEP** | Printer transport probing (USBPRINT / TCP 9100/631/515 / spooler health). |
| `provision_key.py`, `edge_node/{drive_detect,key_source,rearm}.py`, `edge_node/edge_state/{state.json,cloud_events_offline.jsonl}` | **REMOVE** | Pendrive key copying, serial whitelist, USB key reader, local `state.json` replay tracker. |
| `server.py`: `/admin/provision/{drives,topics,provision,debug}`, `ProvisionRequest`, `/api/v1/simulate-edge-print` | **REMOVE** | USB provisioning APIs and simulated GPIO/RSA demo route. |
| `edge_node.py`, `run_securestamp.py`, `simulated_usb/`, `station_public.key`, `test_drive_sim/`, `test_provision_suite.py`, `test_provisioning_suite.py`, `PhysicalKeyProvisioningCard` (`App.jsx:9315`) | **REMOVE** | Legacy RSA-2048 simulator, hardware artifacts, duplicate USB tests, legacy UI card (per **D2**). |
| Env flags `ALLOWED_SERIALS`, `OTP_REQUIRED`, `EDGE_OTP`, `EDGE_DRIVE_PATH` | **REMOVE** | Retired pendrive/static-OTP flags. |
| `edge_node/edge_main.py`, `edge_node/audit_emitter.py`, `edge_node/job_verify.py`, `edge_node/paper_builder.py`, `edge_node/selection.py` | **MIGRATE** | Extract printer/PDF/selection/audit logic into `station_agent/` (RAM->GDI only, `public.audit_logs`, server-side job state machine, no USB/disk PDF). |
| `DATA_CONTRACT.md`, `PROVISIONING_PLAN.md`, `JOB_PROVISION_PLAN.md` | **MIGRATE (ARCHIVE)** | Move into `docs/archive/` and strip USB/RPi instructions from active docs. |

---

## 6. Cleanup Verification (Section 7)

- **Safe to Delete (0 active code references):**
  - `SecureStamp_Session_Report_2026-12-07.pdf`, `SecureStamp_Daily_Report_2026-12-08.pdf`
  - `uploaded_preview_0.pdf`, `uploaded_preview_0.txt`, `uploaded_preview_1.pdf`, `uploaded_preview_1.txt`
  - Root `package-lock.json` (96 B), root `college_header_logo.png` (duplicate of `frontend/public/college_header_logo.png`)
  - `out/visual_samples/*`, `edge_node/edge_state/cloud_events_offline.jsonl`, `edge_node/edge_state/state.json`, `test_drive_sim/`
- **Needs Owner Confirmation (`D4` / `D2`):**
  - `static/` + unused `StaticFiles` import (`server.py:37`), `uploaded_preview.pdf`, `test_provisioning_suite.py`, `test_pattern_builder.py` (merge unique checks first), `laptop_e2e_test.py`, `run_securestamp.py`, `edge_node.py`, `station_public.key`, `simulated_usb/`, `DATA_CONTRACT.md` / `PROVISIONING_PLAN.md` / `JOB_PROVISION_PLAN.md`, `PhysicalKeyProvisioningCard`, `axios` & `lucide-react`, `text_watermark.py` -> `experimental/`, rename `[check Noise]` -> `"Entropy Health Check"`.
