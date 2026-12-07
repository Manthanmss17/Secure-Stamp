# Project SecureStamp: Zero-Trust Post-Quantum Ephemeral Exam Printing Ecosystem

> **ML-KEM-768 (Kyber) + AES-256-GCM | Blind Vault Architecture | Hardware-Bound Edge Print Station**

Project SecureStamp is a zero-trust, blind-vault examination paper ingestion, post-quantum encryption, and ephemeral edge printing ecosystem. Exam questions are extracted via adaptive OCR, classified by Bloom's Taxonomy and difficulty, encrypted with hybrid post-quantum cryptography (**ML-KEM-768 + HKDF-SHA256 + AES-256-GCM**), stored strictly as ciphertexts in the vault, and decrypted only inside volatile RAM at an authorized edge print station upon physical USB key provisioning.

---

## System Architecture

```text
┌─────────────────────────────────────────────────────────────────────────┐
│ 1. AI OCR & Pedagogical Ingestion Pipeline                              │
│    - Adaptive preprocessing (ocr_preprocessor.py)                       │
│    - Multimodal GLM-OCR + PyMuPDF / EasyOCR fallback (glm_ocr.py)       │
│    - Multi-format boundary segmentation (question_segmenter.py)         │
│    - Diagram extraction & spell repair (diagram_extractor.py,           │
│      spell_corrector.py)                                                │
│    - Multi-factor difficulty & Bloom classifier (question_classifier.py)│
└──────────────────────────────────┬──────────────────────────────────────┘
                                   │ Normalized Records
                                   ▼
┌─────────────────────────────────────────────────────────────────────────┐
│ 2. Post-Quantum Encryption Engine (encryption_engine/)                  │
│    - ML-KEM-768 encapsulation -> 32B shared secret + 1088B kem_ct       │
│    - HKDF-SHA256(shared_secret, info="exam-vault-dek-v1") -> 256B DEK   │
│    - AES-256-GCM(DEK, nonce, plaintext, AAD="qid|topic|difficulty")     │
│    - Plaintext & DEK purged from RAM immediately                        │
└──────────────────────────────────┬──────────────────────────────────────┘
                                   │ Ciphertext Only (No Secret Keys)
                                   ▼
┌─────────────────────────────────────────────────────────────────────────┐
│ 3. Blind Central Vault & FastAPI Server (server.py + Supabase / SQLite) │
│    - Stores and serves encrypted payloads only                          │
│    - Localhost-gated physical USB key + HMAC-SHA256 job provisioning    │
│    - Hash-chained tamper-evident audit log (local_audit_log.jsonl)      │
└──────────────────────────────────┬──────────────────────────────────────┘
                                   │ USB Pendrive (secret_key.json +
                                   │ signed print_job.json)
                                   ▼
┌─────────────────────────────────────────────────────────────────────────┐
│ 4. Edge Print Station (edge_node/)                                      │
│    - Hardware volume serial whitelist check (ALLOWED_SERIALS)           │
│    - Replay protection per (drive_serial, job_id) in edge_state/        │
│    - HMAC-SHA256 verification of print_job.json (job_spec.py)           │
│    - RAM-only ML-KEM-768 + AES-GCM decryption & Windows/PC PDF printing│
└─────────────────────────────────────────────────────────────────────────┘
```

---

## Repository Structure

```text
secure-stamp2/
├── server.py                  # FastAPI Blind Vault Server & Provisioning API (port 8000)
├── ingestion.py               # Core OCR, classification, and ingestion pipeline
├── glm_ocr.py                 # Vision-Language GLM-OCR integration with EasyOCR/PyMuPDF fallback
├── ocr_preprocessor.py        # Adaptive image deskewing, denoise, shadow & contrast repair
├── question_segmenter.py      # Multi-format exam question boundary parser & page stitching
├── question_classifier.py     # Calibrated 0-100 multi-factor difficulty & Bloom scorer
├── diagram_extractor.py       # PDF/DOCX/image diagram & schematic extractor
├── spell_corrector.py         # OCR typo correction & text normalization
├── provision_key.py           # Removable USB drive detector, key writer & SHA-256 verifier
├── job_spec.py                # Canonical JSON serialization & HMAC-SHA256 job signing
├── audit_log.py               # Hash-chained local JSONL audit logger
├── edge_node.py               # Legacy/integrated edge print node module
├── run_securestamp.py         # End-to-end local simulation orchestrator
├── encryption_engine/         # Post-quantum cryptography & Supabase uploader
│   ├── crypto_core.py         # ML-KEM-768 + HKDF-SHA256 + AES-256-GCM primitives
│   ├── keygen.py              # ML-KEM-768 keypair generator CLI
│   ├── input_adapter.py       # Normalizes OCR/JSON records for encryption
│   ├── ingest.py              # Batch encryption & upload CLI (--dry-run, --skip-existing)
│   ├── upload_supabase.py     # Supabase upsert & resume client
│   ├── test_roundtrip.py      # Encrypt/decrypt, bit-flip & AAD tamper verification
│   ├── requirements.txt       # Crypto engine dependencies
│   └── README.md              # Encryption engine documentation
├── edge_node/                 # Standalone Edge Print Station (Windows / PC)
│   ├── edge_main.py           # Main watcher / --once print execution engine
│   ├── drive_detect.py        # USB removable drive & volume serial detection
│   ├── key_source.py          # USB secret key loader
│   ├── job_verify.py          # HMAC-SHA256 print_job.json verification
│   ├── selection.py           # Non-deterministic vault question selection
│   ├── paper_builder.py       # Exam paper PDF builder (fpdf2)
│   ├── state.py               # Replay protection state tracker
│   ├── rearm.py               # Utility to clear consumed test pendrive state
│   ├── status.py              # Edge station status inspection
│   ├── audit_emitter.py       # Edge audit event emitter
│   ├── edge_selftest.py       # Edge station self-test suite
│   ├── requirements.txt       # Minimal edge node dependencies
│   └── README.md              # Windows / PC Edge Print Station runbook
├── frontend/                  # React 19 + Vite web dashboard
│   ├── src/
│   │   ├── App.jsx            # Teacher & COE Admin dashboard (Ingestion, Vault, Edge Node)
│   │   ├── lib/api.js         # Central API client
│   │   └── ...
│   ├── package.json
│   └── vite.config.js
├── test_ocr_evaluation.py     # OCR preprocessing, segmentation & classification test suite
├── test_job_tamper.py         # HMAC-SHA256 print_job.json tamper detection tests
├── test_provision_suite.py    # Key + print job provisioning acceptance suite
├── test_provisioning_suite.py # API provisioning security gates & key immutability suite
├── laptop_e2e_test.py         # Live Supabase vault decryption smoke test
├── requirements.txt           # Root Python dependencies
├── DATA_CONTRACT.md           # Ingestion-to-crypto schema & data contract
├── PROVISIONING_PLAN.md       # Physical USB key provisioning specification
├── JOB_PROVISION_PLAN.md      # Print job provisioning specification
├── render.yaml                # Render deployment configuration
├── Procfile                   # Process start command for cloud hosting
└── vercel.json                # Vercel frontend build & SPA rewrite config
```

---

## Prerequisites

- **Python** 3.10+
- **Node.js** 18+ and **npm** (for `frontend/`)
- **Supabase Project** (optional for `--dry-run` and local SQLite simulation; required for cloud vault storage)

---

## Configuration (`.env`)

Create a `.env` file in the repository root based on the features you are running:

```ini
# Supabase Vault
SUPABASE_URL=https://<your-project>.supabase.co
SUPABASE_ANON_KEY=<your-anon-key>
SUPABASE_SERVICE_KEY=<your-service-role-key>

# Admin & Job Signing Security
ADMIN_PASSWORD=1234
JOB_SIGNING_KEY=<32-character-or-longer-secret-key>

# Edge Node Hardware Security
ALLOWED_SERIALS=<comma-separated-usb-volume-serials>
OTP_REQUIRED=0

# Optional Testing / Simulation Flags
# PROVISION_TEST_MODE=1
# EDGE_DRIVE_PATH=./test_drive_sim

# Optional GLM-OCR Overrides
# GLM_OCR_MODEL_ID=zai-org/GLM-OCR
# GLM_OCR_ENDPOINT=http://localhost:11434
```

### Supabase `questions` Table Schema

```sql
CREATE TABLE IF NOT EXISTS questions (
    qid BIGINT PRIMARY KEY,
    topic TEXT NOT NULL,
    difficulty TEXT NOT NULL,
    kem_ct TEXT NOT NULL,
    nonce TEXT NOT NULL,
    aes_ct TEXT NOT NULL,
    created_at TIMESTAMPTZ DEFAULT NOW()
);
```

---

## Local Quickstart

### 1. Install Dependencies

**Backend & OCR:**
```bash
pip install -r requirements.txt
```

**Frontend:**
```bash
cd frontend
npm install
```

### 2. Run the Backend & Frontend

**Terminal 1 — FastAPI Blind Vault Server (`http://localhost:8000`):**
```bash
python server.py
```

**Terminal 2 — React Dashboard (`http://localhost:5173`):**
```bash
cd frontend
npm run dev
```

### 3. Post-Quantum Key Generation & Ingestion CLI

See [`encryption_engine/README.md`](encryption_engine/README.md) for full details.

```bash
# 1. Generate ML-KEM-768 master keypair in ./keys
python encryption_engine/keygen.py --out-keys ./keys

# 2. Verify cryptographic roundtrip & tamper detection
python encryption_engine/test_roundtrip.py

# 3. Offline dry-run ingestion (no Supabase credentials needed)
python encryption_engine/ingest.py --input uploaded_preview.pdf --keys ./keys --dry-run

# 4. Live upload to Supabase Vault
python encryption_engine/ingest.py --input uploaded_preview.pdf --keys ./keys --qid-start 1
```

### 4. Standalone Edge Print Station

See [`edge_node/README.md`](edge_node/README.md) for Windows/PC Edge Print Station setup instructions.

```bash
# Run edge station self-tests
python edge_node/edge_selftest.py

# Execute once against a provisioned USB drive (or EDGE_DRIVE_PATH)
python edge_node/edge_main.py --once

# Run continuous USB watch loop
python edge_node/edge_main.py

# Reset consumed drive state during testing
python edge_node/rearm.py --list
python edge_node/rearm.py
```

### 5. Legacy Local Simulation Demo

To run the local SQLite + simulated hardware pipeline demo:
```bash
python run_securestamp.py
```

---

## Verification & Test Suites

| Script | Purpose | Command |
| :--- | :--- | :--- |
| Post-Quantum Crypto Suite | ML-KEM-768 + AES-GCM roundtrip, bit-flip & AAD swap checks | `python encryption_engine/test_roundtrip.py` |
| OCR & Classifier Evaluation | Adaptive preprocessing, multi-format segmentation, Bloom/difficulty scoring | `python test_ocr_evaluation.py` |
| Job Tamper Detection | Verifies HMAC-SHA256 integrity of `print_job.json` | `python test_job_tamper.py` |
| Provisioning Acceptance Suite | Tests `PROVISION_TEST_MODE=1` drive write, hash-chained audit logs & key immutability | `python test_provision_suite.py` |
| API Provisioning Security Suite | Validates localhost `127.0.0.1` & `X-Admin-Password` gates (requires running `server.py`) | `python test_provisioning_suite.py` |
| Edge Node Self-Test | Verifies edge drive detection, HMAC verification, and state handling | `python edge_node/edge_selftest.py` |
| Live Vault E2E Smoke Test | Fetches and decrypts row 0 from live Supabase `questions` table | `python laptop_e2e_test.py` |

---

## Key API Endpoints (`server.py`)

- `POST /api/v1/preview-upload` & `POST /api/v1/preview-questions` — OCR extraction, spell repair, and question preview
- `POST /api/v1/upload-paper`, `POST /api/v1/ingest`, `POST /api/v1/ingest-text` — Document/text ingestion
- `POST /api/v1/confirm-vault` — Encrypts and commits curated questions to the vault
- `POST /api/v1/fetch-paper` — Blind non-deterministic paper block assembly
- `GET /api/v1/vault-stats` & `GET /api/v1/supabase-vault/questions` — Ciphertext vault statistics
- `GET /api/v1/entropy` — Physical jitter + CSPRNG SHA-256 entropy seed
- `GET /admin/provision/drives`, `GET /admin/provision/topics`, `POST /admin/provision/provision` — Localhost-only (`127.0.0.1`) USB key & signed print-job provisioning (requires `X-Admin-Password`)
- `GET /api/v1/security-logs` — Reads tamper-evident audit events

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
