# Project SecureStamp: Post-Quantum Ephemeral Exam Printing, Governance & Forensics Platform

> **ML-KEM-768 Multi-Recipient Envelopes (`D1(B)`) + AES-256-GCM | 4-Role Authenticated Governance (`TEACHER`, `COE`, `PRINT_OPERATOR`, `INSTITUTE_ADMIN`) | `[check Noise]` CSPRNG Selection | Resilient Flat-RAM Windows GDI Streaming | Multi-Layer & Question-Level Forensics**

Project SecureStamp (`secure-stamp2`) is an exam-paper authoring, post-quantum encrypted vaulting, Windows print-station GDI streaming, and forensic leak-attribution platform:

- **Cloud API & Role Governance (`backend/app/main.py` / `server.py`):** Server-issued `HttpOnly; SameSite=Strict` cookie sessions + CSRF, Argon2id accounts, `token_version` revocation, `service_role`-only Supabase RLS across all 18 `public.*` tables, and **D1(B) Multi-Recipient ML-KEM-768 Envelopes** (cloud server stores **station public keys only**; station private keys never leave authorized workstations).
- **Windows Print Station (`station_agent/` + `desktop/` Tauri shell):** Station-local Argon2id-wrapped ML-KEM-768 keys, `[check Noise]` OS CSPRNG + CPU jitter entropy harvesting, server-side single-use job state machine (`BEGIN IMMEDIATE`), fsync'd crash-recovery WAL, and **flat-RAM 300 DPI Windows GDI streaming** with zero plaintext PDF written to disk.
- **USB Pendrives, Raspberry Pi & Legacy RSA-2048 Retired:** Per owner policy, USB key drives and RSA-2048 demos have been permanently removed; the **printer** (USB cable or IPPS/TCP 9100 on an isolated VLAN) is the sole physical hardware dependency.

---

## Documentation Suite

| Document | Purpose |
| :--- | :--- |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | Cloud/station split, D1(B) multi-recipient ML-KEM envelope, single-use job lifecycle & repo map |
| [`docs/PRINTER_SECURITY.md`](docs/PRINTER_SECURITY.md) | USB/IPPS/TCP 9100 transport policy, printer EWS/HDD hardening & Windows spooler residual risk |
| [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) | Protected assets, trust boundaries, mitigated threat scenarios & non-goals |
| [`docs/RUNBOOK.md`](docs/RUNBOOK.md) | Emergency Print Freeze (`423`), D1(B) key rotation (`rotate_and_migrate_d1b.py`), operator lockout recovery, audit verify & lost-printer procedure |
| [`docs/DESKTOP.md`](docs/DESKTOP.md) | `VITE_TARGET=web\|desktop` build model, Tauri container, `127.0.0.1` sidecar IPC (`X-Sidecar-Token`) & signing |
| [`docs/AUDIT_REPORT.md`](docs/AUDIT_REPORT.md) | Consolidated Phase 1 audit evidence & Waves 0–5 remediation matrix |

---

## 4-Role Governance Architecture

| Portal Role | Core Capabilities | Strict Security Boundaries |
| :--- | :--- | :--- |
| **Teacher / Paper Setter** (`TEACHER`) | Provisioned login (`/api/v1/auth/login`); assigned-department/subject dropdown (`/api/v1/teacher/my-subjects`); PDF/DOCX/Image OCR + raw extracted text review; spellcheck & pre-vault dedup gate | Strict per-teacher submissions (`teacher_id` derived from verified token); restricted (`HTTP 403`) to Institute-Admin-assigned subjects & semesters |
| **Controller of Examinations** (`COE`) | Department submissions audit; VPPCOE Paper Pattern & Preview builder (`pattern_schema.py` — IA, End-Sem & custom presets, Paper Size & Duplex lock); Blind Vault inventory; Entropy monitor; Signed Ed25519 Print Queue; Station public-key enrollment; Forensics | Cannot view decrypted questions directly via print routes or unlock struck-out Print Operators (`HTTP 403`) |
| **Print Operator** (`PRINT_OPERATOR`) | **Desktop-only** print room console (`VITE_TARGET=desktop` + `X-Station-Token`, rejected on web builds with `403`); RAM dry-run preflight; hardware/spooler checklist; Live Print Console with RAM watchdog & WAL crash recovery | Zero access to vault ingestion or pattern authoring (`HTTP 403`); cannot override COE-locked paper size/duplex; >3 persistent workspace strikes lock out account |
| **Institute Admin** (`INSTITUTE_ADMIN`) | Governance Watchtower; Emergency Print Freeze (`HTTP 423`); People & Time-Bound Access Control (`token_version` force-logout, dual-role conflict block `409`); Exclusive Print Operator strike reactivation; Curriculum catalog & subject matrix; Audit Chain verifier | RBAC-isolated (`HTTP 403`) from question text, exam PDF previews, and print execution; paired with D1(B) station public-key custody isolation once existing vault items are migrated |

---

## Repository Structure

```text
secure-stamp2/
├── backend/                       # Canonical modular API package
│   ├── app/
│   │   ├── main.py                # FastAPI ASGI entry point mounting /api/v1 & legacy aliases
│   │   ├── api/v1/__init__.py     # Canonical /api/v1 route mirrors + Deprecation headers
│   │   ├── core/database.py       # SQLite WAL (busy_timeout=15000) & Postgres pool readiness
│   │   ├── ingestion/             # OCR, segmenter, classifier, dedup, spell, diagrams, vault writer
│   │   └── workers/job_queue.py   # Background ThreadPool worker + task tracking
│   ├── crypto/                    # crypto_core, keygen, job_spec facades
│   └── pyproject.toml
├── station_agent/                 # Standalone Windows Print Station runtime (replaces edge_node/)
│   ├── edge_main.py               # Station print orchestration (RAM -> GDI only)
│   ├── selection.py               # OS CSPRNG + CPU jitter + [check Noise] validator + Fisher-Yates
│   ├── paper_builder.py           # Volatile-RAM PDF layout + 300 DPI Windows GDI streaming
│   ├── printer_health.py          # USB/network transport probes, spooler & workspace hardening checks
│   ├── job_verify.py              # Ed25519 signature, pattern_hash, expiry & lock digest verifier
│   ├── audit_emitter.py           # public.audit_logs + keyed JSONL emitter with offline flush retry
│   ├── wal_journal.py             # Fsync'd crash-recovery Write-Ahead Journal
│   ├── service_runner.py          # Hardened 127.0.0.1 ephemeral-port sidecar for Tauri IPC
│   └── edge_selftest.py
├── edge_node/                     # Backward-compatible module proxies forwarding to station_agent/
├── encryption_engine/             # ML-KEM-768 multi-recipient envelope, Argon2id keygen, paginated uploader
├── fingerprinting/                # Layer 1 QR, Layer 2A Geo, Layer 2B QIMG, default-OFF Layer 3 text
├── forensics/                     # Bounded upload handler, extractors, attribution engine & IST reports
├── frontend/                      # React + Vite dashboard (VITE_TARGET=web|desktop, lazy role portals)
├── desktop/                       # Tauri v2 Windows container + station_agent sidecar configuration
├── deploy/                        # Non-root, read-only, cap_drop Docker API stack (Dockerfile, compose, nginx)
├── scripts/                       # verify_route_auth.py, verify_rls_schema.py, rotate_and_migrate_d1b.py
├── tests/
│   ├── unit/                      # Core cryptographic & schema unit tests
│   ├── integration/               # API & DB integration tests
│   ├── security/                  # Auth, IDOR, traversal, RLS, crypto D1(B), chaos, fuzz & 100-user load
│   ├── e2e/                       # Offline E2E station enrollment -> signed job -> single-use lock
│   └── fixtures/                  # Sample offline PDF fixtures (tests/fixtures/uploaded_preview.pdf)
├── server.py                      # Core FastAPI app (wrapped by backend/app/main.py)
├── job_spec.py / audit_log.py / pattern_schema.py / security_config.py / supabase_schema.sql
├── render.yaml / vercel.json / requirements.txt / .env.example / .github/workflows/ci.yml
└── docs/                          # AUDIT_REPORT, ARCHITECTURE, THREAT_MODEL, PRINTER_SECURITY, RUNBOOK, DESKTOP & archive/
```

---

## Configuration (`.env` & Secrets)

Copy [`.env.example`](.env.example) to `.env` and populate high-entropy unique secrets (>= 32 bytes / 64 hex characters each). **Never use defaults (`1234`) or expose `SUPABASE_SERVICE_KEY` to browsers or print stations.**

Required environment secrets (backend refuses to start if missing, weak, or matching retired dev defaults):
- `SESSION_TOKEN_SECRET`, `JOB_SIGNING_KEY`, `AUDIT_SIGNING_KEY`, `FINGERPRINT_HMAC_SECRET`
- `SUPABASE_URL`, `SUPABASE_SERVICE_KEY` (all 18 Supabase tables enforce `service_role`-only RLS via [`supabase_schema.sql`](supabase_schema.sql))
- `CORS_ALLOWED_ORIGINS` (explicit comma-separated allowlist, no `*`)
- `INSTITUTE_ADMIN_USER`, `INSTITUTE_ADMIN_PASSWORD` (first-time bootstrap only)

---

## Local Development & Verification

```powershell
# 1. Install backend dependencies (Windows .venv)
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt

# 2. Run API server (canonical modular entrypoint)
.\.venv\Scripts\python.exe -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000

# 3. Build / run Frontend (web or desktop target)
cd frontend
npm install
$env:VITE_TARGET="web"; npm run build
$env:VITE_TARGET="desktop"; npm run build
npm run lint
```

### Offline Security & Functional Test Suites

All tests in `tests/` enforce `tests/offline_guard.py` (outbound non-loopback sockets blocked, `.env` cloud keys cleared, `tmp_path` storage isolation):

| Suite | Command |
| :--- | :--- |
| CI Route Auth Gate (all routes) | `.\.venv\Scripts\python.exe scripts/verify_route_auth.py` |
| CI Supabase RLS Schema Gate (18 tables) | `.\.venv\Scripts\python.exe scripts/verify_rls_schema.py` |
| Security, Unit, Integration, E2E, Chaos/Fuzz & 100-User Load | `.\.venv\Scripts\python.exe -m unittest discover -s tests -v` |
| Station Agent Self-Test | `.\.venv\Scripts\python.exe station_agent/edge_selftest.py` |
| Post-Quantum Crypto Roundtrip & KAT | `.\.venv\Scripts\python.exe encryption_engine/test_roundtrip.py` |
| Institute Admin Governance & RBAC | `.\.venv\Scripts\python.exe test_institute_admin.py` |
| Job Ed25519 Signature & Tamper Suite | `.\.venv\Scripts\python.exe test_job_tamper.py` |
| Operator Checklist & Hardware Guard | `.\.venv\Scripts\python.exe test_operator_checklist.py` |
| Print Resilience, Watchdog & WAL | `.\.venv\Scripts\python.exe test_print_resilience.py` |
| VPPCOE Paper Patterns & Preset Guard | `.\.venv\Scripts\python.exe test_paper_patterns.py` |
| Randomness & `[check Noise]` Health Check | `.\.venv\Scripts\python.exe test_randomness_noise.py` |
| Upload Pipeline Audit Suite | `.\.venv\Scripts\python.exe test_upload_pipeline_audit.py` |
| Deduplication Engine Suite | `.\.venv\Scripts\python.exe test_dedup_engine.py` |
| Multi-Layer Fingerprinting & Forensics | `.\.venv\Scripts\python.exe test_fingerprinting_forensics.py` |

---

## Deployment

- **Cloud Backend (`deploy/Dockerfile`, `deploy/docker-compose.yml`, `render.yaml`):** Deploy `uvicorn backend.app.main:app` behind TLS reverse proxy (`deploy/nginx.conf`). Containers run non-root, `read_only`, `cap_drop: [ALL]`, `no-new-privileges`, with `/api/v1/health/live` healthchecks and `sync: false` secrets.
- **Web Frontend (`vercel.json`):** Builds `frontend/` with `VITE_TARGET=web`, fail-closed `VITE_API_URL`, CSP, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy`, and HSTS.
- **Windows Print Station (`desktop/`):** Tauri v2 Windows application spawning `station_agent/service_runner.py` over authenticated loopback IPC. See [`docs/DESKTOP.md`](docs/DESKTOP.md).
