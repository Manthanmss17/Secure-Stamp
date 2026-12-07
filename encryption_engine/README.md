# SecureStamp Post-Quantum Encryption Engine

Production-grade Hybrid Post-Quantum Key Encapsulation (**ML-KEM-768 / Kyber**) and Symmetric Authenticated Encryption (**AES-256-GCM**) engine for Project SecureStamp.

---

## 1. Architectural Overview

```text
[ Scanned Exam Paper / PDF / Image ]
                 │
                 ▼
      ingestion.py (OCR & Classifier)
                 │
                 ▼
    input_adapter.load_questions()  ──> List[{"topic", "difficulty", "text"}]
                 │
                 ▼
       crypto_core.encrypt_question()
        ├── ML_KEM_768.encaps(pk) ──> shared_secret (32 B) + kem_ct (1088 B)
        ├── HKDF-SHA256(shared_secret, info=b"exam-vault-dek-v1") ──> 256-bit DEK
        ├── Nonce = os.urandom(12)
        ├── AAD = f"{qid}|{topic}|{difficulty}"
        └── AESGCM(DEK).encrypt(nonce, text, AAD) ──> aes_ct
                 │
                 ▼
       upload_supabase.upload_records()
                 │
                 ▼
   [ Supabase Cloud Vault ("questions" table) ]
        (Ciphertext only: qid, topic, difficulty, kem_ct, nonce, aes_ct)
```

---

## 2. Environment Variables

Create a `.env` file in the project root or configure the following system environment variables:

| Variable | Description | Required | Example |
| :--- | :--- | :--- | :--- |
| `SUPABASE_URL` | Your Supabase Project REST URL | Yes (for live upload) | `https://xyzproject.supabase.co` |
| `SUPABASE_SERVICE_KEY` | Supabase Service Role Key (Admin write) | Yes (for live upload) | `eyJhbGciOi...` |

> **Note:** For offline verification or pipeline staging, use the `--dry-run` flag with `ingest.py` which requires zero network access and does not require Supabase credentials.

---

## 3. Installation & Run Order

### Step 1: Install Dependencies
```bash
pip install -r encryption_engine/requirements.txt
```

### Step 2: Generate Post-Quantum Keypair
Generate the ML-KEM-768 public and secret keys:
```bash
python encryption_engine/keygen.py --out-keys ./keys
```
* **Output:**
  * `./keys/public_key.json` (Used by the ingestion workstation)
  * `./keys/secret_key.json` (Move to an air-gapped USB pendrive for Windows/PC Edge Print Station decryption, then delete from workstation)

### Step 3: Run Standalone Cryptographic Verification Suite
Verify roundtrip decryption, bit-flip tamper resistance, and AAD metadata swap detection:
```bash
python encryption_engine/test_roundtrip.py
```

### Step 4: Run Ingestion Engine

#### Option A: Offline Dry-Run (Local verification, no Supabase upload)
```bash
python encryption_engine/ingest.py --input uploaded_preview.pdf --keys ./keys --dry-run
```

#### Option B: Live Supabase Vault Upload
```bash
python encryption_engine/ingest.py --input uploaded_preview.pdf --keys ./keys --qid-start 1
```

#### Option C: Crash Resumption
To resume an interrupted upload without re-uploading existing questions:
```bash
python encryption_engine/ingest.py --input uploaded_preview.pdf --keys ./keys --skip-existing
```

---

## 4. Supabase Database Schema

Create the `questions` table in your Supabase SQL editor if not already present:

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

## 5. Security & Zero-Knowledge Guarantees
- **No Plaintext on Disk:** Plaintext question statements and raw DEKs reside strictly within ephemeral Python process memory and are purged immediately with `del` and `gc.collect()`.
- **Zero Key Leakage:** The secret key (`sk`) is never uploaded or transmitted. It is only accessible to the edge printing hardware node via physical USB.
- **Cryptographic Binding (AAD):** `qid`, `topic`, and `difficulty` are bound directly into the AES-GCM authentication tag. Any tampering with question metadata causes instant decryption rejection.
