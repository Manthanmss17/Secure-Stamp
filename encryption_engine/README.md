# SecureStamp Post-Quantum Encryption Engine

Post-Quantum Key Encapsulation (**ML-KEM-768**) and Symmetric Authenticated Encryption (**AES-256-GCM**) engine for Project SecureStamp (`D1(B)` Multi-Recipient Station Envelope).

---

## 1. Architectural Overview (`D1(B)` Multi-Recipient Model)

```text
[ Scanned Exam Paper / PDF / Image ]
                 |
                 v
      ingestion.py (OCR & Classifier)
                 |
                 v
    input_adapter.load_questions()  ──> List[{"topic", "difficulty", "text"}]
                 |
                 v
  crypto_core.encrypt_question_for_stations()
   ├── Generate 256-bit DEK
   ├── AAD v2 (length-prefixed canonical JSON: algo, version=2, qid, topic, difficulty)
   ├── AESGCM(DEK).encrypt(nonce, text, AAD_v2) ──> aes_ct
   └── Per enrolled station public key (pk_i):
         ML_KEM_768.encaps(pk_i) ──> KEK_i ──> AESGCM(KEK_i).encrypt(DEK)
                 |
                 v
       upload_supabase.upload_records()  (service_role RLS required)
                 |
                 v
   [ Supabase Cloud Vault ("questions" table) ]
        (Ciphertext + recipient_envelopes only; server holds ONLY station public keys)
```

---

## 2. Environment Variables

Create a `.env` file in the project root (`cp .env.example .env`) and provide:

| Variable | Description | Required |
| :--- | :--- | :--- |
| `SUPABASE_URL` | Your Supabase Project REST URL | Yes (for live upload) |
| `SUPABASE_SERVICE_KEY` | Supabase Service Role Key (`anon` key is rejected by RLS) | Yes (for live upload) |

> **Note:** For offline verification or local staging, pass `--dry-run` to `ingest.py` (no Supabase network calls).

---

## 3. Installation & Run Order

### Step 1: Generate Print-Station ML-KEM-768 Keypair (On Print Station Only)
Each print station generates its own ML-KEM-768 keypair locally. The private key (`secret_key.json`) is wrapped at rest under the operator password with **Argon2id + AES-256-GCM** (AAD bound to `username` and `key_id`), ACL-restricted, and **never uploaded to the cloud server** or written to removable USB drives.
```powershell
.\.venv\Scripts\python.exe encryption_engine/keygen.py --out-keys ./keys
```
* **Output:**
  * `./keys/public_key.json` (Enrolled on server for station targeting)
  * `./keys/secret_key.json` (Password-wrapped local station key; refuses overwrite unless `--force`)

### Step 2: Verify ML-KEM-768 KAT, Canonical AAD v2 & D1(B) Envelope Roundtrip
```powershell
.\.venv\Scripts\python.exe encryption_engine/test_roundtrip.py
```

### Step 3: Run Ingestion Engine
```powershell
# Offline Dry-Run
.\.venv\Scripts\python.exe encryption_engine/ingest.py --input tests/fixtures/uploaded_preview.pdf --keys ./keys --dry-run

# Paginated Upload to Supabase (service_role only, insert-only by default)
.\.venv\Scripts\python.exe encryption_engine/ingest.py --input tests/fixtures/uploaded_preview.pdf --keys ./keys --skip-existing
```

---

## 4. Supabase Database Schema & Security Guarantees
- **`public.questions`** uses `service_role`-only RLS (`supabase_schema.sql`) and UUID/DB-safe identifiers rather than unpaginated `--qid-start 1` overwrites.
- **No Plaintext Question Storage at Rest:** DEKs and plaintext question text exist only in volatile RAM (`bytearray` zero-scrubbed on exit where mutable).
- **Cryptographic Binding (AAD v2):** Length-prefixed canonical JSON AAD (`algo`, `version`, `qid`, `topic`, `difficulty`) prevents delimiter-ambiguity tampering while retaining read compatibility for v1 migration (`scripts/rotate_and_migrate_d1b.py`).
