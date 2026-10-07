# DATA CONTRACT & DISCOVERY REPORT: PROJECT SECURESTAMP

**Author:** Senior Applied Cryptographer & Python Engineer  
**Date:** 2026-10-07  
**Status:** PHASE 0 DISCOVERY COMPLETED  
**Target:** ML-KEM-768 (Kyber) + AES-256-GCM Real Post-Quantum Encryption Engine Replacement  

---

## 1. Repository Mapping & Component Architecture

### 1.1 Directory Tree (2 Levels Deep)
```text
securestamp/
├── .gitignore
├── college_header_logo.png
├── DATA_CONTRACT.md                     <-- This specification
├── edge_node.py                         <-- Edge Print Node & RAM Decryption Engine
├── frontend/                            <-- React + Vite Web Client
│   ├── index.html
│   ├── package.json
│   ├── src/
│   │   ├── App.jsx
│   │   ├── main.jsx
│   │   └── index.css
│   └── vite.config.js
├── ingestion.py                         <-- REAL OCR & REAL Bloom/Topic Classifier
├── package-lock.json
├── Procfile
├── README.md
├── render.yaml
├── requirements.txt                     <-- Root dependencies
├── run_securestamp.py                   <-- Master Orchestrator (Demo & Ingestion)
├── sample_exam.png                      <-- Benchmark OCR input image
├── server.py                            <-- FastAPI Zero-Trust Vault Server
├── simulated_printer_spool.txt          <-- Output thermal spool log
├── simulated_usb/                       <-- Simulated Hardware Token directory
│   └── usb_hardware.key                <-- RSA-2048 private key (PIN encrypted)
├── spell_corrector.py                   <-- OCR Spell Corrector & Normalizer
├── static/                              <-- Web assets
│   ├── college_header_logo.png
│   └── styles.css
├── station_public.key                   <-- RSA-2048 Public Key
├── uploaded_preview.pdf                 <-- Benchmark multi-question PDF
├── vault.db                             <-- SQLite ciphertext vault database
└── vercel.json
```

### 1.2 Module Identification & Entry Points
1. **OCR Module (REAL & DONE — Do Not Touch):**
   - **File:** `ingestion.py`
   - **Core Text Extraction Entry Point:** [`extract_text_from_file(file_path: str) -> str`](file:///c:/Users/Sakshi/Downloads/securestamp/securestamp/ingestion.py#L473-L589)
     - PDF: Direct text via PyMuPDF (`fitz`), automatic fallback to neural `EasyOCR` (`easyocr.Reader(['en'], gpu=False)`) for scanned/corrupted pages (lines 495–524).
     - Images (`.png`, `.jpg`, `.jpeg`): Automatic downscaling + `EasyOCR` with 2D bounding-box line clustering (`cluster_easyocr_boxes_to_lines`, lines 279–312, 526–545).
     - DOCX: Native paragraph & table parser (`extract_docx_lines`, lines 342–362).
   - **High-Level Pipelines:**
     - [`process_document_ocr(file_path: str, clear_vault: bool = True) -> Dict[str, Any]`](file:///c:/Users/Sakshi/Downloads/securestamp/securestamp/ingestion.py#L1241-L1279)
     - [`preview_questions_pipeline(file_path=None, raw_text=None, ...) -> Dict[str, Any]`](file:///c:/Users/Sakshi/Downloads/securestamp/securestamp/ingestion.py#L1318-L1370)
   - **CLI Entry Point:** `python ingestion.py` (lines 1475–1478).

2. **Classifier Module (REAL & DONE — Do Not Touch):**
   - **File:** `ingestion.py` (co-working with `spell_corrector.py`)
   - **Classification Functions:**
     - [`analyze_nlp_difficulty(text: str) -> Tuple[str, str, int, str]`](file:///c:/Users/Sakshi/Downloads/securestamp/securestamp/ingestion.py#L620-L659): Evaluates Bloom's Taxonomy keyword intersection against `BLOOM_LEVELS` (L1-Remember through L6-Create). Infers difficulty (`"Easy"`, `"Medium"`, `"Hard"`), marks (2, 5, 10), and topic (`"Cryptography"`, `"Operating Systems"`, `"Data Mining & Analytics"`, `"Network Security"`, `"Algorithms"`, `"Database Systems"`, `"General"`).
     - [`extract_co_and_bloom(...)`](file:///c:/Users/Sakshi/Downloads/securestamp/securestamp/ingestion.py#L661-L734): Extracts Course Outcome (`CO1`–`CO6`), Bloom Level, applies [`autocorrect_text`](file:///c:/Users/Sakshi/Downloads/securestamp/securestamp/spell_corrector.py).
   - **Main Classification Entry Point:**
     - [`parse_and_classify_questions(raw_text: str, custom_cos=None, subject_override=None) -> Tuple[str, List[Dict[str, Any]]]`](file:///c:/Users/Sakshi/Downloads/securestamp/securestamp/ingestion.py#L791-L1160): Handles 3 document layouts (Question Bank syntax, Autonomous Table columns, and unstructured university examination papers with question segmentation).

3. **Current SIMULATED Encryption Engine (Being Replaced):**
   - **Files:** `ingestion.py` (encryption) & `edge_node.py` (decryption)
   - **Key Generation:** [`generate_keypair(pin="1234")`](file:///c:/Users/Sakshi/Downloads/securestamp/securestamp/ingestion.py#L83-L118): Generates standard RSA-2048 keypair, saving encrypted private key to `./simulated_usb/usb_hardware.key` and public key to `./station_public.key`.
   - **Question Encryption:** [`encrypt_and_vault_question(public_key, q_data, ...)`](file:///c:/Users/Sakshi/Downloads/securestamp/securestamp/ingestion.py#L1163-L1239):
     - Encrypts payload dictionary JSON with AES-256-GCM using `iv = os.urandom(12)`.
     - Wraps 256-bit AES key with RSA Station Public Key via `RSA-OAEP(SHA-256)`.
     - Writes into local SQLite table `encrypted_questions` in `vault.db`.
   - **Shortcomings of Simulated Engine:**
     - Classical RSA-2048 (vulnerable to Shor's algorithm / quantum cryptanalysis).
     - Hardcoded local SQLite file `vault.db` instead of remote Supabase Vault.
     - Does not bind question metadata to ciphertext via Authenticated Associated Data (AAD).

4. **Orchestrator / Main Execution Script:**
   - **File:** [`run_securestamp.py`](file:///c:/Users/Sakshi/Downloads/securestamp/securestamp/run_securestamp.py)
   - Coordinates end-to-end pipeline: OCR document generation -> key provisioning -> ingestion -> FastAPI vault server -> Edge print node.

---

## 2. Data Seam & Information Flow

### 2.1 Where OCR & Classifier Data Flows
The data transition happens entirely **in-memory** across function calls in `ingestion.py`:
1. `raw_text = extract_text_from_file(file_path)` returns extracted document text as `str` (`ingestion.py:1247`).
2. `subject, questions = parse_and_classify_questions(raw_text)` returns `(str, List[Dict[str, Any]])` in memory (`ingestion.py:1250`).
3. In `preview_questions_pipeline`:
   - Returns dictionary:
     ```python
     {
         "status": "SUCCESS",
         "subject": subject,
         "questions": questions,         # List[Dict[str, Any]]
         "questions_count": len(questions),
         "total_marks": total_marks,
         "spelling_corrections": all_corrections,
         "by_level": by_level,
         "by_co": by_co,
         "by_bloom": by_bloom
     }
     ```
4. In `process_document_ocr`:
   - Iterates through `for q in questions: encrypt_and_vault_question(public_key, q)`.
   - Then explicitly executes Zero-Knowledge RAM purge: `del questions; del raw_text; gc.collect()`.

---

## 3. Grounded Schema Specification

### 3.1 Field-by-Field Breakdown
Every classified question produced by `ingestion.parse_and_classify_questions` adheres to the following record schema:

| Field Name | Type | Description | Observed Example Value |
| :--- | :--- | :--- | :--- |
| `question_id` | `str` | Pre-assigned sequential string identifier | `"Q-PAPER-101"` or `"Q-CS-101"` |
| `subject` | `str` | Detected academic subject | `"Data Mining & Business Intelligence"` |
| `topic` | `str` | Classified pedagogical topic | `"Data Mining & Analytics"` |
| `difficulty` | `str` | Capitalized difficulty string | `"Easy"`, `"Medium"`, or `"Hard"` |
| `bloom_level` | `str` | Cognitive Bloom's Taxonomy level | `"L2-Understand"` |
| `co_mapping` | `str` | Course outcome mapping | `"CO2"` |
| `source_lang` | `str` | Source language of text | `"English"` |
| `marks` | `int` | Point weight allocated | `5` or `10` |
| `valid_from` | `str` | ISO-8601 UTC timestamp string | `"2026-10-07T14:32:22.629404+00:00"` |
| `valid_until` | `str` | ISO-8601 UTC timestamp string | `"2026-10-08T15:32:22.629404+00:00"` |
| `content` | `str` | **The raw question statement text** | `"Explain bagging and boosting in classifiers in brief..."` |
| `spelling_corrections` | `list[dict]`| List of OCR typo repairs applied | `[{"original": "Netwvork", "corrected": "Network"}]` |

### 3.2 Real Runtime Output Sample (Captured Live)
Captured from live execution of `extract_text_from_file('uploaded_preview.pdf')` $\rightarrow$ `parse_and_classify_questions()`:

```json
{
  "question_id": "Q-PAPER-101",
  "subject": "Data Mining & Business Intelligence",
  "topic": "Data Mining & Analytics",
  "difficulty": "Medium",
  "bloom_level": "L2-Understand",
  "co_mapping": "CO2",
  "source_lang": "English",
  "marks": 5,
  "valid_from": "2026-10-07T14:32:22.629404+00:00",
  "valid_until": "2026-10-08T15:32:22.629404+00:00",
  "content": "Explain bagging and boosting in classifiers in brief.n Using Hierarchical cluste...",
  "spelling_corrections": []
}
```

Captured from live execution of `extract_text_from_file('sample_exam.png')`:

```json
{
  "question_id": "Q-PAPER-101",
  "subject": "Cryptography & Network Security",
  "topic": "Cryptography",
  "difficulty": "Medium",
  "bloom_level": "L2-Understand",
  "co_mapping": "CO2",
  "source_lang": "English",
  "marks": 10,
  "valid_from": "2026-10-07T14:31:54.363003+00:00",
  "valid_until": "2026-10-08T15:31:54.363003+00:00",
  "content": "PROJECT SECURESTAMP OFFICIAL QUESTION BANK\nSUBJECT: Computer Sclence VALID_WINDO...",
  "spelling_corrections": [
    {
      "original": "Netwvork",
      "corrected": "Network"
    }
  ]
}
```

---

## 4. Input Adapter Requirements (`input_adapter.py`)

To feed Phase 1's post-quantum engine without modifying the OCR or classifier:
1. `load_questions(path_or_data)` accepts:
   - A file path to an exam document (`.pdf`, `.png`, `.jpg`, `.docx`, `.txt`) -> invokes `ingestion.extract_text_from_file` and `ingestion.parse_and_classify_questions`.
   - A file path to an exported JSON file -> reads and extracts question list.
   - An in-memory `list` of dicts or a `dict` (e.g. preview response `{"questions": [...]}`).
2. Field extraction:
   - `text`: mapped from `record["content"]` (fallback to `record["text"]` or `record["question"]`).
   - `topic`: mapped from `record["topic"]` (defaulting to `"General"` if empty).
   - `difficulty`: mapped and normalized to lowercase `{ "easy", "medium", "hard" }` (e.g. `"Easy"` -> `"easy"`, `"Mod"` / `"Medium"` -> `"medium"`, `"Hard"` -> `"hard"`).
3. Output format:
   ```python
   List[Dict[str, str]] = [
       {
           "topic": "Cryptography",
           "difficulty": "medium",
           "text": "Explain how Zero-Trust Ephemeral Exam Printing prevents paper leaks."
       },
       ...
   ]
   ```

---

## 5. Replacement & Cryptographic Architecture Plan

### 5.1 Simulated vs Real Post-Quantum Architecture

| Dimension | Simulated Engine (Legacy) | Real Engine (`encryption_engine/`) |
| :--- | :--- | :--- |
| **KEM Algorithm** | Classical RSA-2048 OAEP | **ML-KEM-768 (Kyber)** (`kyber-py`) |
| **Bulk Cipher** | AES-256-GCM | **AES-256-GCM** with 32-byte fresh DEK |
| **AAD Binding** | None (`None`) | `f"{qid}\|{topic}\|{difficulty}".encode("utf-8")` |
| **Key Derivation** | Direct RSA decryption | **HKDF-SHA256**(`shared_secret`, `info=b"exam-vault-dek-v1"`) |
| **Storage Target** | Local SQLite `vault.db` | **Supabase Remote Cloud Vault** (table `questions`) |
| **Secret Key Lifecycle** | Written to local disk in simulated USB | Written to `./keys/secret_key.json` once for physical USB transfer; NEVER transmitted |

### 5.2 Files to be Created in `encryption_engine/`
1. `encryption_engine/input_adapter.py`: Grounded in this data contract.
2. `encryption_engine/crypto_core.py`: Pure cryptographic functions (`ML_KEM_768` + `AESGCM` + `HKDF`).
3. `encryption_engine/keygen.py`: Standalone CLI for ML-KEM-768 key generation.
4. `encryption_engine/ingest.py`: Sequential pipeline CLI (`--input`, `--keys`, `--dry-run`, `--qid-start`).
5. `encryption_engine/upload_supabase.py`: Supabase client with upsert & crash resume.
6. `encryption_engine/test_roundtrip.py`: Verification harness for encrypt/decrypt, bit-flip tamper detection, and AAD swap detection.
7. `encryption_engine/requirements.txt`: Specific dependency declarations.
8. `encryption_engine/README.md`: Execution workflow and configuration instructions.

---

## 6. Flagged Assumptions
- **Assumption 1:** The question statement text in `ingestion.py` records is always named `"content"`. The adapter explicitly checks `record.get("content") or record.get("text") or record.get("question")` to ensure 100% backward/forward resilience.
- **Assumption 2:** `qid` in the classified output is currently string formatted (e.g. `"Q-PAPER-101"`). The new engine requires sequential `int` `qid` (`1, 2, ...` or via `--qid-start`), so `input_adapter.py` outputs unindexed dictionaries and `ingest.py` assigns integer `qid`s sequentially during batch ingestion.
- **Assumption 3:** Supabase access requires valid `SUPABASE_URL` and `SUPABASE_SERVICE_KEY` environment variables. `--dry-run` allows full offline validation without network access.
