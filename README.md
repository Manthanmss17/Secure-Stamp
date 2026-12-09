# Project SecureStamp: Zero-Trust Post-Quantum Ephemeral Exam Printing, Fingerprinting & Forensics Ecosystem

> **ML-KEM-768 (Kyber) + AES-256-GCM | Blind Vault & RBAC Print Queue | `[check Noise]` CSPRNG Selection | 3-Layer Document Fingerprinting & Forensic Backtracking**

Project SecureStamp is a zero-trust, blind-vault examination paper ingestion, post-quantum encryption, ephemeral Windows GDI printing, and forensic leak-attribution ecosystem. Questions are extracted via adaptive OCR, scanned for post-OCR duplicates, classified by Bloom's Taxonomy and difficulty (`"easy"`, `"medium"`, `"hard"`), encrypted with hybrid post-quantum cryptography (**ML-KEM-768 + HKDF-SHA256 + AES-256-GCM**), and stored strictly as ciphertexts in Supabase. At print time, question selection passes fail-closed hardware/OS noise health checks (`[check Noise]`), decrypts only inside volatile RAM, embeds 3-layer batch watermarks, prints silently via Windows GDI (`pywin32`), and scrubs sensitive buffers (`0x00`) immediately.

---

## System Architecture

```text
┌───────────────────────────────────────────────────────────────────────────────┐
│ 1. AI OCR, Deduplication & Pedagogical Ingestion Pipeline                     │
│    - Adaptive preprocessing (ocr_preprocessor.py)                             │
│    - Multimodal GLM-OCR + PyMuPDF / EasyOCR fallback (glm_ocr.py)             │
│    - Multi-format boundary segmentation (question_segmenter.py)               │
│    - Diagram extraction & spell repair (diagram_extractor.py, spell_corrector)│
│    - Multi-factor difficulty & Bloom classifier (question_classifier.py)      │
│    - Post-OCR duplicate detection & pre-vault review gate (dedup_engine.py)   │
└───────────────────────────────────────┬───────────────────────────────────────┘
                                        │ Normalized & Deduplicated Records
                                        ▼
┌───────────────────────────────────────────────────────────────────────────────┐
│ 2. Post-Quantum Encryption Engine (encryption_engine/)                        │
│    - ML-KEM-768 encapsulation -> 32B shared secret + 1088B kem_ct             │
│    - HKDF-SHA256(shared_secret, info="exam-vault-dek-v1") -> 32B DEK         │
│    - AES-256-GCM(DEK, nonce, plaintext, AAD="qid|topic|difficulty")           │
│    - Plaintext & DEK scrubbed from RAM immediately                            │
└───────────────────────────────────────┬───────────────────────────────────────┘
                                        │ Ciphertext Only (Zero Plaintext)
                                        ▼
┌───────────────────────────────────────────────────────────────────────────────┐
│ 3. Blind Vault, RBAC & Multi-Machine Cloud Sync (server.py + Supabase/SQLite) │
│    - Cloud-first Supabase tables + SQLite backup & startup/manual sync        │
│    - COE Admin RBAC, Print Operator password-wrapped ML-KEM secret keys       │
│    - HMAC-SHA256 signed print_jobs + USB provisioning (job_spec.py)           │
│    - Cloud & local hash-chained tamper-evident audit log (audit_log.py)       │
└───────────────────────────────────────┬───────────────────────────────────────┘
                                        │ Assigned Operator Job / USB Key
                                        ▼
┌───────────────────────────────────────────────────────────────────────────────┐
│ 4. Entropy Health, Ephemeral Printing & 3-Layer Fingerprinting                │
│    - OS CSPRNG + CPU jitter + [check Noise] health validator & replay guard   │
│    - Unbiased HMAC-SHA256 Fisher-Yates stratified selection (selection.py)     │
│    - 3-layer batch fingerprinting: QR + Geometric + Text + Reed-Solomon ECC   │
│    - RAM-only decryption, Windows GDI printing (paper_builder.py), 0x00 scrub │
└───────────────────────────────────────┬───────────────────────────────────────┘
                                        │ Leaked Scan / Photo / PDF
                                        ▼
┌───────────────────────────────────────────────────────────────────────────────┐
│ 5. Forensic Backtracking Engine (forensics/)                                  │
│    - Image preprocessing, QR/Geometric/Text extraction & RS error correction  │
│    - HMAC payload verification, batch attribution & investigation reports     │
└───────────────────────────────────────────────────────────────────────────────┘
```

---

## Repository Structure

```text
secure-stamp2/
├── server.py                        # FastAPI Blind Vault, RBAC, Sync, Fingerprinting & Forensics API (port 8000)
├── ingestion.py                     # Core OCR, classification, deduplication & ingestion pipeline
├── dedup_engine.py                  # Post-OCR duplicate detection, similarity scoring & pre-vault gate
├── glm_ocr.py                       # Vision-Language GLM-OCR integration with EasyOCR/PyMuPDF fallback
├── ocr_preprocessor.py              # Adaptive image deskewing, denoise, shadow & contrast repair
├── question_segmenter.py            # Multi-format exam question boundary parser & page stitching
├── question_classifier.py           # Calibrated 0-100 multi-factor difficulty & Bloom scorer
├── diagram_extractor.py             # PDF/DOCX/image diagram & schematic extractor
├── spell_corrector.py               # OCR typo correction & text normalization
├── provision_key.py                 # Removable USB drive detector, key writer & SHA-256 verifier
├── job_spec.py                      # Canonical JSON serialization & HMAC-SHA256 job signing
├── audit_log.py                     # Cloud-synced (public.audit_logs) + local hash-chained JSONL audit logger
├── supabase_schema.sql              # Idempotent Supabase DDL (operators, jobs, audit, fingerprinting, forensics)
├── .env.example                     # Team environment variable template & cross-laptop sync checklist
├── edge_node.py                     # Legacy/integrated edge print node module
├── run_securestamp.py               # End-to-end local simulation orchestrator
├── encryption_engine/               # Post-quantum cryptography & Supabase uploader
│   ├── crypto_core.py               # ML-KEM-768 + HKDF-SHA256 + AES-256-GCM + PBKDF2 key wrapping
│   ├── keygen.py                    # ML-KEM-768 keypair generator CLI
│   ├── input_adapter.py             # Normalizes OCR/JSON records for encryption
│   ├── ingest.py                    # Batch encryption & upload CLI (--dry-run, --skip-existing)
│   ├── upload_supabase.py           # Supabase upsert & resume client
│   ├── test_roundtrip.py            # Encrypt/decrypt, bit-flip, AAD & RAM scrub verification
│   ├── requirements.txt             # Crypto engine dependencies
│   └── README.md                    # Encryption engine documentation
├── edge_node/                       # Standalone & Operator Edge Print Engine (Windows / PC)
│   ├── edge_main.py                 # Main watcher / --once print execution engine
│   ├── drive_detect.py              # USB removable drive & volume serial detection
│   ├── key_source.py                # USB secret key loader
│   ├── job_verify.py                # HMAC-SHA256 print_job.json verification
│   ├── selection.py                 # OS CSPRNG + CPU jitter, [check Noise] validator, HMAC Fisher-Yates selection
│   ├── paper_builder.py             # In-RAM PDF builder + Windows GDI (pywin32) silent printing
│   ├── state.py                     # Replay protection state tracker
│   ├── rearm.py                     # Utility to clear consumed test pendrive state
│   ├── status.py                    # Edge station status inspection
│   ├── audit_emitter.py             # Edge audit event emitter
│   ├── edge_selftest.py             # Edge station self-test suite
│   ├── requirements.txt             # Minimal edge node dependencies
│   └── README.md                    # Windows / PC Edge Print Station runbook
├── fingerprinting/                  # 3-Layer Digital Document Fingerprinting Package
│   ├── fingerprint_generator.py     # Canonical batch payload & HMAC signature generator
│   ├── payload_encoder.py           # Binary packet & QR payload codec
│   ├── error_correction.py          # Reed-Solomon ECC encoder/decoder
│   ├── qr_fingerprint.py            # QR watermark layer generator
│   ├── geometric_watermark.py       # Micro-geometric page pattern watermarker
│   ├── text_watermark.py            # Experimental text-layer watermark helper
│   ├── pdf_embedder.py              # In-RAM PDF watermark embedder
│   ├── fingerprint_validator.py     # Pre-release watermark integrity checks
│   └── fingerprint_registry.py      # Supabase / local fingerprint & print batch registry
├── forensics/                       # Leak Attribution & Forensic Backtracking Engine
│   ├── upload_handler.py            # Leaked PDF/image ingestion handler
│   ├── image_preprocessor.py        # Perspective correction, denoise & page normalization
│   ├── qr_extractor.py              # QR watermark extractor
│   ├── geometric_extractor.py       # Geometric watermark recovery & alignment
│   ├── text_extractor.py            # Text watermark extractor
│   ├── error_corrector.py           # Reed-Solomon forensic payload recovery
│   ├── fingerprint_verifier.py      # HMAC payload verification against registry
│   ├── batch_matcher.py             # Registry print-batch attribution matcher
│   ├── attribution_engine.py        # Orchestrator (`run_forensic_trace`)
│   └── report_generator.py          # Structured forensic investigation report builder
├── frontend/                        # React 19 + Vite web dashboard
│   ├── src/
│   │   ├── App.jsx                  # Teacher, COE Admin, Operator Print Queue & Forensics UI
│   │   ├── lib/api.js               # Central API client
│   │   └── ...
│   ├── package.json
│   └── vite.config.js
├── test_randomness_noise.py         # Live [check Noise] telemetry, fail-closed & Fisher-Yates verification
├── test_job_tamper.py               # HMAC tamper, RBAC queue, in-RAM print & cloud sync acceptance suite
├── test_dedup_engine.py             # Post-OCR deduplication & pre-vault gate unit tests
├── test_fingerprinting_forensics.py # 3-layer fingerprinting & forensic attribution test suite
├── test_ocr_evaluation.py           # OCR preprocessing, segmentation & classification test suite
├── test_provision_suite.py          # Key + print job provisioning acceptance suite
├── test_provisioning_suite.py       # API provisioning security gates & key immutability suite
├── laptop_e2e_test.py               # Live Supabase vault decryption smoke test
├── requirements.txt                 # Root Python dependencies (including pywin32 & PyMuPDF)
├── DATA_CONTRACT.md                 # Ingestion-to-crypto schema & data contract
├── PROVISIONING_PLAN.md             # Physical USB key provisioning specification
├── JOB_PROVISION_PLAN.md            # Print job provisioning specification
├── render.yaml                      # Render deployment configuration
├── Procfile                         # Process start command for cloud hosting
└── vercel.json                      # Vercel frontend build & SPA rewrite config
```

---

## Prerequisites

- **Windows 10/11 (x64)** for silent Windows GDI printing (`pywin32`) and USB drive detection
- **Python** 3.10+ (`.venv` recommended)
- **Node.js** 18+ and **npm** (for `frontend/`)
- **Supabase Project** for multi-machine cloud sync (`questions`, RBAC queue, audit logs, fingerprinting, and forensics)

---

## Multi-Machine Configuration (`.env` & `./keys/`)

Copy [`.env.example`](.env.example) to `.env` in the repository root on every workstation:

```ini
# Supabase Cloud Vault & Sync Database (run supabase_schema.sql first)
SUPABASE_URL=https://your-project-id.supabase.co
SUPABASE_KEY=your-supabase-service-or-anon-key
# Optional explicit overrides (recommended: use service key so RLS-protected tables work seamlessly):
# SUPABASE_SERVICE_KEY=your-supabase-service-role-key
# SUPABASE_ANON_KEY=your-supabase-anon-key

# Cryptographic Signing Key for print_jobs HMAC-SHA256 & Operator Tokens
JOB_SIGNING_KEY=replace-with-shared-64-char-hex-secret

# Controller of Examinations (COE) Admin Passcode
ADMIN_PASSWORD=1234

# Optional Edge Hardware & Fallback Print Flags
# ALLOWED_SERIALS=<comma-separated-usb-volume-serials>
# OTP_REQUIRED=0
# SUMATRA_PATH=C:\Program Files\SumatraPDF\SumatraPDF.exe

# Optional GLM-OCR Overrides
# GLM_OCR_MODEL_ID=zai-org/GLM-OCR
# GLM_OCR_ENDPOINT=http://localhost:11434

# Testing-Only Flags (keep disabled / 0 in production)
# ALLOW_TEST_PAPER_PREVIEW=0
# EDGE_NO_OPEN_PDF=0
# ENABLE_EXPERIMENTAL_TEXT_WATERMARK=0
```

> **Team Sync Note:** `SUPABASE_URL`, `SUPABASE_SERVICE_KEY`/`SUPABASE_KEY`, `JOB_SIGNING_KEY`, and the `./keys/` folder (`public_key.json` & `secret_key.json`) **must match across all team laptops** so encrypted vault rows, HMAC print jobs, and wrapped operator keys work interchangeably across machines.

---

## Supabase Schema Setup

1. Ensure `public.questions` exists:

```sql
CREATE TABLE IF NOT EXISTS public.questions (
    qid BIGINT PRIMARY KEY,
    topic TEXT NOT NULL,
    difficulty TEXT NOT NULL,
    kem_ct TEXT NOT NULL,
    nonce TEXT NOT NULL,
    aes_ct TEXT NOT NULL,
    created_at TIMESTAMPTZ DEFAULT NOW()
);
```

2. Run [`supabase_schema.sql`](supabase_schema.sql) in the **Supabase SQL Editor** to create and configure all multi-machine synchronization tables:
   - **Cloud RBAC & Audit:** `public.print_operators`, `public.print_jobs`, `public.audit_logs`
   - **Fingerprinting & Batch Tracking:** `public.document_fingerprints`, `public.print_batches`, `public.print_batch_attempts`
   - **Forensics:** `public.forensic_investigations`, `public.forensic_evidence`

   *(Note: The fingerprinting and forensics tables enable Row Level Security with `service_role` policies, so ensure `SUPABASE_SERVICE_KEY` is configured in `.env` on backend workstations.)*

---

## Local Quickstart

### 1. Install Dependencies

**Backend, OCR, Printing & Fingerprinting (Windows `.venv`):**
```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

**Frontend:**
```powershell
cd frontend
npm install
```

### 2. Run the Backend & Frontend

**Terminal 1 — FastAPI Blind Vault Server (`http://127.0.0.1:8000`):**
```powershell
.\.venv\Scripts\python.exe server.py
```

**Terminal 2 — React Dashboard (`http://localhost:5173`):**
```powershell
cd frontend
npm run dev
```

### 3. Post-Quantum Key Generation & Ingestion CLI

See [`encryption_engine/README.md`](encryption_engine/README.md) for full details.

```powershell
# 1. Generate ML-KEM-768 master keypair in ./keys
.\.venv\Scripts\python.exe encryption_engine/keygen.py --out-keys ./keys

# 2. Verify cryptographic roundtrip & tamper detection
.\.venv\Scripts\python.exe encryption_engine/test_roundtrip.py

# 3. Offline dry-run ingestion (no Supabase credentials needed)
.\.venv\Scripts\python.exe encryption_engine/ingest.py --input uploaded_preview.pdf --keys ./keys --dry-run

# 4. Live upload to Supabase Vault
.\.venv\Scripts\python.exe encryption_engine/ingest.py --input uploaded_preview.pdf --keys ./keys --qid-start 1
```

### 4. Standalone Edge Print Station

See [`edge_node/README.md`](edge_node/README.md) for Windows/PC Edge Print Station setup instructions.

```powershell
# Run edge station self-tests
.\.venv\Scripts\python.exe edge_node/edge_selftest.py

# Execute once against a provisioned USB drive (or EDGE_DRIVE_PATH)
.\.venv\Scripts\python.exe edge_node/edge_main.py --once

# Run continuous USB watch loop
.\.venv\Scripts\python.exe edge_node/edge_main.py

# Reset consumed drive state during testing
.\.venv\Scripts\python.exe edge_node/rearm.py --list
.\.venv\Scripts\python.exe edge_node/rearm.py
```

---

## Verification & Test Suites

| Script | Purpose | Command |
| :--- | :--- | :--- |
| Post-Quantum Crypto Suite | ML-KEM-768 + AES-GCM roundtrip, bit-flip, AAD swap & PBKDF2 wrap checks | `python encryption_engine/test_roundtrip.py` |
| Randomness & `[check Noise]` Suite | Shannon entropy, monobit balance, CPU jitter variance, replay guard & Fisher-Yates | `python test_randomness_noise.py` |
| Queue Tamper, RBAC & Cloud Sync | HMAC `print_job.json` tamper checks, operator RBAC isolation, in-RAM print & cloud sync | `python test_job_tamper.py` |
| Deduplication Engine Suite | Post-OCR duplicate detection, similarity scoring & pre-vault gate checks | `python test_dedup_engine.py` |
| Fingerprinting & Forensics Suite | 3-layer watermarking, Reed-Solomon ECC recovery & forensic batch attribution | `python test_fingerprinting_forensics.py` |
| OCR & Classifier Evaluation | Adaptive preprocessing, multi-format segmentation, Bloom/difficulty scoring | `python test_ocr_evaluation.py` |
| Provisioning Acceptance Suite | Tests `PROVISION_TEST_MODE=1` drive write, audit logs & key immutability | `python test_provision_suite.py` |
| API Provisioning Security Suite | Validates localhost `127.0.0.1` & `X-Admin-Password` gates (requires running `server.py`) | `python test_provisioning_suite.py` |
| Edge Node Self-Test | Verifies edge drive detection, HMAC verification & state handling | `python edge_node/edge_selftest.py` |
| Live Vault E2E Smoke Test | Fetches and decrypts row 0 from live Supabase `questions` table | `python laptop_e2e_test.py` |

---

## Key API Endpoints (`server.py`)

### Health, Entropy & Audit
- `GET /api/v1/health` — Server status plus live `storage_backend` (`"supabase"` vs. `"local_sqlite"`) and `sync_error`
- `GET /api/v1/entropy` — Multi-round CPU jitter + OS CSPRNG `[check Noise]` health telemetry & `seed_commitment`
- `GET /api/v1/security-logs` & `GET /admin/audit-logs` — Tamper-evident hash-chained audit logs (Supabase-first with local fallback)

### OCR, Deduplication & Vault Ingestion
- `POST /api/v1/preview-upload` & `POST /api/v1/preview-questions` — OCR/typed preview extraction, diagram recovery & automatic post-OCR duplicate scan (`dedup_summary`)
- `POST /api/v1/spellcheck` — OCR spell correction
- `POST /api/v1/dedup/scan` & `POST /api/v1/dedup/remove` — Post-OCR duplicate scan & removal gate
- `POST /api/v1/upload-paper`, `POST /api/v1/ingest`, `POST /api/v1/ingest-text` — Document/text ingestion
- `POST /api/v1/confirm-vault` — Enforces pre-vault duplicate gate, encrypts, and commits curated questions to the vault
- `GET /api/v1/vault-stats` & `GET /api/v1/supabase-vault/questions` — Ciphertext vault statistics
- `GET /api/v1/teacher/my-submissions` & `GET /api/v1/controller/all-submissions` — Submission tracking

### COE Admin, Cloud Sync, Operators & Provisioning
- `GET/POST/DELETE /admin/operators` — Manage Print Operators with password-wrapped ML-KEM-768 keys
- `POST /admin/sync-cloud` — Reconcile local `vault.db` operators and print jobs up to Supabase
- `GET /admin/print-jobs`, `POST /admin/print-jobs/{job_id}/assign`, `POST /admin/print-jobs/{job_id}/unassign` — Queue visibility & operator assignment
- `GET /admin/provision/drives`, `GET /admin/provision/topics`, `POST /admin/provision/provision` — Localhost-gated (`127.0.0.1`) USB key & signed print-job provisioning
- `POST /api/v1/save-blueprint`, `GET /api/v1/get-blueprint`, `POST /api/v1/fetch-paper`, `POST /api/v1/simulate-edge-print` — Exam blueprint management & paper generation

### Print Operator Queue & Silent Printing
- `POST /api/v1/operator/login` — Print Operator authentication
- `GET /api/v1/operator/printers` — Enumerate available Windows printers
- `GET /api/v1/operator/jobs` — Operator-isolated queued print jobs
- `POST /api/v1/operator/jobs/{job_id}/print` — Unwraps ML-KEM SK in RAM, runs `[check Noise]` selection, builds fingerprinted PDF in memory, prints silently via Windows GDI, and zeroes RAM buffers
- `GET /api/v1/papers/preview-status`, `GET /api/v1/papers/{job_id}/pdf`, `GET /api/v1/edge/latest-paper/{job_id}` — Testing-only generated PDF inspection (requires `ALLOW_TEST_PAPER_PREVIEW=1`)

### Document Fingerprinting & Forensic Backtracking
- `POST /api/fingerprints/generate`, `GET /api/fingerprints`, `GET /api/fingerprints/{fingerprint_id}`, `POST /api/fingerprints/{fingerprint_id}/embed` — Batch fingerprint generation, lookup & PDF embedding
- `POST /api/forensics/trace` — Run forensic leak attribution trace on an uploaded scan/photo/PDF
- `GET /api/forensics/history`, `GET /api/forensics/{investigation_id}`, `GET /api/forensics/{investigation_id}/report`, `DELETE /api/forensics`, `DELETE /api/forensics/{investigation_id}` — Forensic investigation history, reports & cleanup

---

## Deployment

### Frontend (Vercel)
Configured via `vercel.json` (`frontend/` build output `frontend/dist`):
1. Import the GitHub repository into Vercel (Root Directory: `frontend`, Framework Preset: `Vite`, or use root `vercel.json`).
2. Set environment variable `VITE_API_URL` to your deployed backend URL.

### Backend (Render)
Configured via `render.yaml` and `Procfile`:
- **Build Command:** `pip install -r requirements.txt`
- **Start Command:** `uvicorn server:app --host 0.0.0.0 --port $PORT`
