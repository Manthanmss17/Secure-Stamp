# SecureStamp System Architecture

SecureStamp (`secure-stamp2`) separates cloud-deployable orchestration & forensic services from the Windows Print Station runtime while enforcing Post-Quantum cryptographic isolation under the **D1(B) Multi-Recipient Station Envelope** architecture.

---

## 1. Architectural Topology

```text
+-----------------------------------------------------------------------+
|  1. Authoring & Governance Frontend (Vite + React, VITE_TARGET=web)   |
|     - Lazy-loaded Teacher / COE / Institute Admin portals             |
|     - HttpOnly; SameSite=Strict session cookies + X-CSRF-Token        |
|     - Print Operator UI & station hardware calls compiled OUT of web   |
|       builds (__ENABLE_DESKTOP_OPERATOR__=false); server-side station  |
|       identity (require_operator + X-Station-Assertion) enforces       |
+-----------------------------------+-----------------------------------+
                                    | HTTPS (Strict CORS + CSP + HSTS)
                                    v
+-----------------------------------------------------------------------+
|  2. Cloud Backend API (backend/app/main.py -> FastAPI / uvicorn)      |
|     - Unified /api/v1/* endpoints (+ deprecated root aliases)         |
|     - Stateless auth (JWT HS256 + token_version + Argon2id accounts)  |
|     - Authoritative API DB (PostgreSQL / SQLite vault.db) for         |
|       accounts & auth state; Supabase is a service_role mirror (RLS)  |
|     - In-process worker pool (backend/app/workers/job_queue.py)       |
|     - Ciphertext-only vault: stores NO station private keys           |
+-----------------------------------+-----------------------------------+
                                    | Authenticated Station HTTPS + Ed25519
                                    v
+-----------------------------------------------------------------------+
|  3. Windows Print Station (desktop/ Tauri + station_agent/ Sidecar)   |
|     - Loopback IPC: 127.0.0.1 ephemeral port + X-Sidecar-Token        |
|     - Station-local ML-KEM-768 keypair (SK Argon2id-wrapped on disk)  |
|     - OS CSPRNG + jitter entropy harvest & [check Noise] health check |
|     - Atomic server lock (QUEUED -> PRINTING_IN_PROGRESS -> DONE)     |
|     - Flat-RAM 300 DPI GDI streaming + 3-Layer/QIMG watermarking      |
|     - Fsync'd crash-recovery WAL (station_agent/wal_journal.py)       |
+-----------------------------------+-----------------------------------+
                                    | USBPRINT / IPPS (VLAN) / TCP 9100
                                    v
                         [ Hardened Exam Printer ]
```

---

## 2. Cryptographic Model — D1(B) Multi-Recipient Station Envelope

- **Authoritative Account Store:** The Cloud API's primary database (`DATABASE_URL` PostgreSQL in multi-worker/cloud deployments, or SQLite `vault.db` in single-node mode) is authoritative for accounts (`institute_users`, `print_operators`), password hashes, `must_change_password`, `last_login`, `is_pilot`, and `token_version`. When Supabase is configured, `public.institute_users` and `public.print_operators` act strictly as a synchronized `service_role`-only mirror with RLS enabled.

- **Per-Station ML-KEM-768 Keys:** Each authorized print station generates its own ML-KEM-768 (`1184B` public key, `2400B` secret key) keypair locally via `encryption_engine/keygen.py` or `station_agent/`.
- **Zero Server Custody of Station Private Keys:** Only the station **public key** (`pk`) and key metadata (`key_id`, `username`) are uploaded to the server (`station_keys` table). The station's secret key (`sk`) stays wrapped at rest under the operator password using **Argon2id** (`64 MiB`, `t=3`, `p=2`, with stored KDF parameters) and AES-256-GCM with AAD bound to `username` and `key_id`.
- **Multi-Recipient Envelope Encryption (`encrypt_question_for_stations`):**
  1. A fresh random 256-bit Data Encryption Key (`DEK`) encrypts the question payload using AES-256-GCM with canonical length-prefixed AAD v2 (`algo`, `version=2`, `qid`, `topic`, `difficulty`).
  2. For each active enrolled print station, ML-KEM-768 encapsulates a shared secret to that station's `pk`, derives a Key Encryption Key (`KEK`) via HKDF-SHA256, and wraps `DEK` into `recipient_envelopes[station_id]`.
  3. **Re-Wrap Migration:** Adding or revoking a print station executes `scripts/rotate_and_migrate_d1b.py` to re-wrap DEKs or rotate ciphertext across active stations without exposing question plaintext to cloud admins.

> **Important Honesty Note on Vault Custody:** Questions uploaded via the web backend are encrypted during ingestion before vault persistence; once vaulted under D1(B) recipient keys (`server.py` / `vault.db` / Supabase `questions`), the cloud server itself holds **only recipient public keys** and cannot decrypt D1(B)-migrated rows. Legacy single-key rows must complete `scripts/rotate_and_migrate_d1b.py` before full custody isolation applies.

---

## 3. Repository Layout (`Section 4`)

<!-- BEGIN:report_metrics -->
- **Generated Metrics (`scripts/report_metrics.py`):**
  - **Routes (`verify_route_auth.py`):** `145` total (`cloud=130`, `station=15`).
  - **Offline Test Suite (`tests/`):** `166` discovered (`154` executed offline, `12` env-gated skips: 9 Postgres `DATABASE_URL`, 2 Docker `SECURESTAMP_CONTAINER_IMAGE`, 1 Nginx `SECURESTAMP_TEST_NGINX`).
  - **Dependencies & Lockfiles:** `requirements.txt` `25/25` pinned (`==`); `requirements.lock.txt` `72` packages / `1903` `--hash=sha256:` entries; `frontend/package-lock.json` `71/71` packages with `integrity`.
  - **Largest Runtime Modules (LOC):** `station_agent/paper_builder.py` (2508), `ingestion.py` (1988), `forensics/geometric_extractor.py` (1849), `station_agent/printer_health.py` (1589), `fingerprinting/fingerprint_registry.py` (1527).
  - **Largest `backend/` Modules (LOC):** max `backend/app/repositories/users_db.py` (`1477` lines); top 5: `backend/app/repositories/users_db.py` (1477), `backend/app/repositories/jobs_blueprints_db.py` (1237), `backend/app/api/v1/institute_admin.py` (1101), `backend/app/core/auth.py` (1076), `backend/app/api/v1/coe.py` (1015).
<!-- END:report_metrics -->

- `backend/app/main.py` (`91` lines) & `backend/app/api/v1/`: Canonical Cloud FastAPI entry point (`126` cloud routes, non-importable from `station_agent`, verified by AST test); route handlers decomposed into `auth.py` (`424`), `coe.py` (`1,015`), `coe_admin.py` (`705`), `fingerprints_forensics.py` (`605`), `health.py` (`366`), `institute_admin.py` (`867`), `operator_cloud.py` (`283`), `stations.py` (`281`), `teacher.py` (`708`). Legacy root `server.py` (`199` lines) is a compatibility facade delegating runtime attributes via `backend/app/core/runtime.py` (`87` lines).
- `backend/app/core/`, `repositories/`, `services/`, `schemas/`: `auth.py` (`1,076`), `schema.py` (`608`), `database.py` (`495`, SQLite WAL + `15000ms` busy timeout + PostgreSQL pool readiness + bounded partition timeouts), `curriculum_db.py` (`576`), `jobs_blueprints_db.py` (`1,237`), `users_db.py` (`1,477`), `accounts_inventory.py` (`277`), `vault_selection.py` (`776`), `entropy_selection.py` (`245`), `requests.py` (`322`), `job_queue.py` (`152`).
- `encryption_engine/`: ML-KEM-768 primitives, canonical AAD v2, Argon2id key wrapping, FIPS-203 KAT & boot self-test (`mlkem_boot_self_test()`, fail-closed when `liboqs` is absent in production-safe mode).
- `station_agent/`: Standalone Windows print station sidecar (`api.py` `1,133` lines hosting `10` hardware/GDI routes, `print_worker.py` `944`, `paper_builder.py` `2,508`, `printer_health.py` `1,589`, `selection.py` `923`, `secret_loader.py` `258`, `job_verify.py` `190`, `edge_main.py` `182`, `wal_journal.py` `175`, `service_runner.py` `169`, `audit_emitter.py` `141`, `state.py` `125`, `station_keystore.py` `113`, `edge_selftest.py` `109`). Legacy `edge_node/` folder and `sys.path.insert` hacks removed.
- `frontend/src/`: Thin shell `App.jsx` (`318` lines) + shared API client (`shared/api/client.js` `909`, `shared/patternUtils.js` `658`, `shared/ui/*`) + `React.lazy` per-role portals (`features/auth/LoginPage.jsx`, `features/operator/PrintOperatorPortal.jsx`, `features/teacher/{TeacherPortal,IngestionTab,TeacherSubmissionsTab}.jsx`, `features/coe/*`, `features/instituteAdmin/InstituteAdminPortal.jsx`). Web (`VITE_TARGET=web`) and Desktop (`VITE_TARGET=desktop`) share one codebase via `shared/platform/index.js`.
- `fingerprinting/` & `forensics/`: Batch QR (Layer 1), Page/Question Geometric (Layer 2A), QIMG (Layer 2B), default-disabled Layer 3 text modulation (`ENABLE_EXPERIMENTAL_TEXT_WATERMARK=0`), and bounded upload/attribution trace pipelines.
- `desktop/`: Tauri v2 Windows container bundling frontend + spawning `station_agent/service_runner.py`.
- `deploy/`: Non-root, read-only, capability-dropped Docker stack (`Dockerfile`, `docker-compose.yml`, `nginx.conf`) + locked dependencies (`requirements.txt`, `requirements.lock.txt`, `frontend/package-lock.json`).
- `tests/{unit,integration,security,e2e}/`: Offline-enforced automated tests including 4-role E2E suite (`tests/e2e/test_t4_full_role_workflows.py`).

### Performance & Latency SLA Budgets
- **Interactive Cloud Reads** (`/auth/me` `10.7 ms`, `/health/live` `24.7 ms`, `/vault-stats` `32.1 ms`): target single-call `<= 50 ms`, multi-worker production ASGI `p95 <= 300 ms`.
- **Argon2id Logins** (`/auth/login`, `/operator/login`): intentional `150–300 ms` KDF floor (`211.8 ms` measured), `16`-worker burst `p95 <= 800 ms`.
- **SQLite WAL 20-Writer Lock Burst**: `p95 <= 1500 ms`, `0` lock/5xx errors (`775–1103 ms` measured).
- **CPU Offloaded Work** (OCR preview, `/trace`, `/embed`): `< 15 s` typical, `90 s` hard timeout.

---

## 4. Integrity & Single-Use Lifecycle Guarantees

1. **Ed25519 Signed Print Jobs (`job_spec.py`):** Every job binds `job_id`, canonical `pattern_hash`, `pattern_id`, `paper_size`, `topics`, `difficulty_quota`, `not_before`, `exp`, `provisioned_by`, `locked_batch_id`, and `selected_qids_lock_digest`.
2. **Server-Side Single-Use State Machine:** `_db_lock_job_for_printing` transitions `pending -> PRINTING_IN_PROGRESS` inside SQLite `BEGIN IMMEDIATE` (and DB unique/idempotency constraints), preventing replay even if local files are cloned.
3. **Keyed Tamper-Evident Audit Chain:** Both local JSONL (`AUDIT_SIGNING_KEY` HMAC + SHA-256 chain + `.head.json` truncation anchor) and Supabase `public.audit_logs` are verified end-to-end by `/api/v1/institute-admin/audit-logs/verify`. Station events retry automatically via `station_agent/audit_emitter.py`.
