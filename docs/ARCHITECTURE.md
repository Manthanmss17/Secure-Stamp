# SecureStamp System Architecture

SecureStamp (`secure-stamp2`) separates cloud-deployable orchestration & forensic services from the Windows Print Station runtime while enforcing Post-Quantum cryptographic isolation under the **D1(B) Multi-Recipient Station Envelope** architecture.

---

## 1. Architectural Topology

```text
+-----------------------------------------------------------------------+
|  1. Authoring & Governance Frontend (Vite + React, VITE_TARGET=web)   |
|     - Lazy-loaded Teacher / COE / Institute Admin portals             |
|     - HttpOnly; SameSite=Strict session cookies + X-CSRF-Token        |
|     - Print Operator UI compiled/gated OUT of web builds              |
+-----------------------------------+-----------------------------------+
                                    | HTTPS (Strict CORS + CSP + HSTS)
                                    v
+-----------------------------------------------------------------------+
|  2. Cloud Backend API (backend/app/main.py -> FastAPI / uvicorn)      |
|     - Unified /api/v1/* endpoints (+ deprecated root aliases)         |
|     - Stateless auth (JWT HS256 + token_version + Argon2id accounts)  |
|     - Postgres / Supabase service_role-only RLS (18 public tables)    |
|     - Background worker queue (backend/app/workers/job_queue.py)      |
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

- **Per-Station ML-KEM-768 Keys:** Each authorized print station generates its own ML-KEM-768 (`1184B` public key, `2400B` secret key) keypair locally via `encryption_engine/keygen.py` or `station_agent/`.
- **Zero Server Custody of Station Private Keys:** Only the station **public key** (`pk`) and key metadata (`key_id`, `username`) are uploaded to the server (`station_keys` table). The station's secret key (`sk`) stays wrapped at rest under the operator password using **Argon2id** (`64 MiB`, `t=3`, `p=2`, with stored KDF parameters) and AES-256-GCM with AAD bound to `username` and `key_id`.
- **Multi-Recipient Envelope Encryption (`encrypt_question_for_stations`):**
  1. A fresh random 256-bit Data Encryption Key (`DEK`) encrypts the question payload using AES-256-GCM with canonical length-prefixed AAD v2 (`algo`, `version=2`, `qid`, `topic`, `difficulty`).
  2. For each active enrolled print station, ML-KEM-768 encapsulates a shared secret to that station's `pk`, derives a Key Encryption Key (`KEK`) via HKDF-SHA256, and wraps `DEK` into `recipient_envelopes[station_id]`.
  3. **Re-Wrap Migration:** Adding or revoking a print station executes `scripts/rotate_and_migrate_d1b.py` to re-wrap DEKs or rotate ciphertext across active stations without exposing question plaintext to cloud admins.

> **Important Honesty Note on Vault Custody:** Questions uploaded via the web backend are encrypted during ingestion before vault persistence; once vaulted under D1(B) recipient keys (`server.py` / `vault.db` / Supabase `questions`), the cloud server itself holds **only recipient public keys** and cannot decrypt D1(B)-migrated rows. Legacy single-key rows must complete `scripts/rotate_and_migrate_d1b.py` before full custody isolation applies.

---

## 3. Repository Layout (`Section 4`)

- `backend/app/main.py` & `backend/app/api/v1/`: Canonical FastAPI application entry point, role-guarded routers, `/api/v1/health/{live,ready}`, `/api/v1/jobs/{task_id}`.
- `backend/app/core/database.py`: SQLite WAL + `15000ms` busy timeout + foreign keys (for offline/station cache) and PostgreSQL connection pool readiness (`DATABASE_URL`).
- `backend/app/workers/job_queue.py`: Bounded background worker pool keeping heavy OCR, PDF, and forensic work off the async loop.
- `backend/crypto/` & `encryption_engine/`: ML-KEM-768 primitives, canonical AAD v2, Argon2id key wrapping, KAT verification, and paginated Supabase uploaders.
- `station_agent/`: Standalone Windows print station package (`edge_main.py`, `paper_builder.py`, `printer_health.py`, `selection.py`, `job_verify.py`, `audit_emitter.py`, `wal_journal.py`, `service_runner.py`). `edge_node/*` provides backward-compatible proxy shims.
- `fingerprinting/` & `forensics/`: Batch QR (Layer 1), Page/Question Geometric (Layer 2A), QIMG (Layer 2B), default-disabled Layer 3 text modulation (`ENABLE_EXPERIMENTAL_TEXT_WATERMARK=0`), and bounded upload/attribution trace pipelines.
- `desktop/`: Tauri v2 Windows container bundling frontend + spawning `station_agent/service_runner.py`.
- `deploy/`: Non-root, read-only, capability-dropped Docker stack (`Dockerfile`, `docker-compose.yml`, `nginx.conf`).
- `tests/{unit,integration,security,e2e}/`: Offline-enforced automated tests (`tests/offline_guard.py` blocks outbound non-loopback sockets and Supabase credentials).

---

## 4. Integrity & Single-Use Lifecycle Guarantees

1. **Ed25519 Signed Print Jobs (`job_spec.py`):** Every job binds `job_id`, canonical `pattern_hash`, `pattern_id`, `paper_size`, `topics`, `difficulty_quota`, `not_before`, `exp`, `provisioned_by`, `locked_batch_id`, and `selected_qids_lock_digest`.
2. **Server-Side Single-Use State Machine:** `_db_lock_job_for_printing` transitions `pending -> PRINTING_IN_PROGRESS` inside SQLite `BEGIN IMMEDIATE` (and DB unique/idempotency constraints), preventing replay even if local files are cloned.
3. **Keyed Tamper-Evident Audit Chain:** Both local JSONL (`AUDIT_SIGNING_KEY` HMAC + SHA-256 chain + `.head.json` truncation anchor) and Supabase `public.audit_logs` are verified end-to-end by `/api/v1/institute-admin/audit-logs/verify`. Station events retry automatically via `station_agent/audit_emitter.py`.
