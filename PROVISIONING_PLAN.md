# PHASE 0 DISCOVERY REPORT: PHYSICAL KEY PROVISIONING PLAN

**Project:** SecureStamp — Zero-Trust Post-Quantum Ephemeral Exam Printing Ecosystem  
**Target Feature:** Physical Key Provisioning (USB Pendrive Writer with Read-Back SHA-256 Verification & Tamper-Evident Audit Logging)  
**Date:** 2026-10-07  
**Author:** Senior Full-Stack Engineer & Applied Cryptographer  

---

## 1. Repository Mapping & Component Architecture

### 1.1 Directory Tree (2 Levels Deep)
```text
securestamp/
├── .env                              <-- Supabase credentials & config
├── .gitignore                        <-- Ignores keys/, node_modules/, etc.
├── audit_log.py                      <-- (To be created) Hash-chained audit logger
├── DATA_CONTRACT.md                  <-- Phase 0 data contract for ingestion
├── edge_node.py                      <-- Edge Print Node & RAM Decryption Engine
├── encryption_engine/                <-- Real Post-Quantum Crypto Modules
│   ├── crypto_core.py                <-- ML-KEM-768 + AES-256-GCM primitives
│   ├── ingest.py                     <-- Ingestion CLI
│   ├── input_adapter.py              <-- Canonical format normalizer
│   ├── keygen.py                     <-- Key generator
│   ├── requirements.txt              <-- Crypto requirements
│   ├── test_roundtrip.py             <-- Verification test suite
│   └── upload_supabase.py            <-- Supabase Vault uploader
├── frontend/                         <-- React 18 SPA (Vite + Bento/Glassmorphism)
│   ├── src/
│   │   ├── App.jsx                   <-- Single-file master dashboard & tabs
│   │   ├── main.jsx                  <-- Root mounting
│   │   ├── index.css                 <-- Design system & theme CSS variables
│   │   └── lib/
│   │       └── api.js                <-- Central API client
│   └── vite.config.js                <-- Dev server configuration
├── ingestion.py                      <-- OCR & Bloom Classifier pipeline
├── keys/                             <-- CANONICAL MASTER KEYPAIR (DO NOT MODIFY)
│   ├── public_key.json               <-- ML-KEM-768 Public Key (SHA256: 1e995933...)
│   └── secret_key.json               <-- ML-KEM-768 Secret Key (SHA256: 24a0fd17...)
├── laptop_e2e_test.py                <-- E2E live vault test
├── provision_key.py                  <-- (To be created) Hardware USB provisioner
├── requirements.txt                  <-- Root requirements
├── run_securestamp.py                <-- Master orchestrator script
├── server.py                         <-- FastAPI Central Vault & Edge Server (Port 8000)
└── vault.db                          <-- Local SQLite vault
```

### 1.2 Canonical Master Keys Integrity Baseline
The keys in `keys/` are the canonical root of trust for the entire system:
* `keys/public_key.json`: SHA-256 = `1e9959337b66e0d882cfb064292a359c52429baf2850dbd6870500b4de8c0842` (1,682 bytes)
* `keys/secret_key.json`: SHA-256 = `24a0fd17de31245c186974b36f4b6dc095fb4b387cb96b5bec56578ed1594265` (6,515 bytes)
* **RULE:** These master files are strictly read-only. Provisioning will ONLY copy `secret_key.json` and will NEVER delete, move, or recreate it.

---

## 2. Admin UI & Paper Creation Flow Analysis

### 2.1 The Admin-Side Paper Creation Page
* **Frontend Component:** `EdgeNodeTab` in [`frontend/src/App.jsx`](file:///c:/Users/Sakshi/Downloads/securestamp/securestamp/frontend/src/App.jsx#L5925-L6800), accessible via the **Controller of Examinations (COE) Master Station** (`role === 'admin'`).
* **Role & Navigation:**
  - Login page [`frontend/src/App.jsx:69-122`](file:///c:/Users/Sakshi/Downloads/securestamp/securestamp/frontend/src/App.jsx#L69-L122) provides a role toggle (`teacher` vs `admin`).
  - Entering Key `1234` logs in the user as `COE-CHIEF` (Dr. Exam Controller, Controller of Examinations).
  - Admin dashboard tabs:
    - `vault`: [`VaultTab`](file:///c:/Users/Sakshi/Downloads/securestamp/securestamp/frontend/src/App.jsx#L5380): Academic Hierarchy Navigator (Dept $\rightarrow$ Year $\rightarrow$ Semester $\rightarrow$ Subject) with a `⚡ Prepare Exam for <Subject>` action button.
    - `edge`: [`EdgeNodeTab`](file:///c:/Users/Sakshi/Downloads/securestamp/securestamp/frontend/src/App.jsx#L5925): **The Admin Exam Paper Configuration and Edge Print Node**. Here the admin:
      1. Selects Exam Paper Layout & Marks (20M IA format, 40M Mid-Sem, 80M University format).
      2. Configures College Header & Instructions (`instituteName`, `examTitle`, `durationStr`, `customInstructions`, `semesterName`, `branchName`).
      3. Simulates hardware readiness (GPIO 17 Key Switch and Physical USB Token with PIN).
      4. Decrypts paper in RAM and spools thermal exam prints.
* **Placement Decision:** The **"Physical Key Provisioning"** section will be placed directly inside `EdgeNodeTab` (adjacent to the USB Token check and Paper Configuration panels) and cross-linked from `VaultTab`, providing a cohesive workflow for the Controller of Examinations.

### 2.2 Serving & Port Architecture
* **Frontend:** React 18 SPA served via Vite on `http://localhost:5173`.
* **Backend:** FastAPI application in [`server.py`](file:///c:/Users/Sakshi/Downloads/securestamp/securestamp/server.py), bound by default to `127.0.0.1:8000` (or `0.0.0.0:8000` via Uvicorn).
* **API Client:** [`frontend/src/lib/api.js`](file:///c:/Users/Sakshi/Downloads/securestamp/securestamp/frontend/src/lib/api.js), pointing to `BASE = import.meta.env.VITE_API_URL || 'http://localhost:8000'`.

### 2.3 Current Admin Authentication Status
* **Frontend:** Key check (`adminKey === '1234' || adminKey.toLowerCase() === 'admin'`) in `LoginPage` (`frontend/src/App.jsx:109`).
* **Backend:** Currently **NO** admin authentication headers or token validations exist on backend routes.
* **Minimal Gate Implementation:**
  - Introduce `ADMIN_PASSWORD` (defaults to `"1234"`, configurable via `.env`).
  - Require `X-Admin-Password` header (or Bearer token) on `/admin/provision/*` routes.
  - Reject unauthenticated requests with `HTTP 401 Unauthorized`.
  - Clearly flag this in code as a minimal security gate placeholder pending enterprise JWT/RBAC.

---

## 3. Data Seam & Provisioning Specifications

### 3.1 Security Boundary (127.0.0.1 Enforced)
* Every `/admin/provision/*` request will be checked for `request.client.host in ("127.0.0.1", "::1", "localhost")`.
* Requests from external LAN/WAN IPs will be immediately rejected with `HTTP 403 Forbidden`.

### 3.2 Cross-Platform Removable Drive Detection
* Python function: `list_removable_drives()` in `provision_key.py`.
* Uses `psutil.disk_partitions(all=True)`.
* **Windows:**
  - Checks `opts` for `'removable'` or queries `ctypes.windll.kernel32.GetDriveTypeW(drive)` for `DRIVE_REMOVABLE (2)`.
  - Serial number query: Best-effort via `ctypes.windll.kernel32.GetVolumeInformationW` or `cmd /c vol X:`. Fallback: `"serial_unavailable"`.
* **Linux:**
  - Checks for mountpoints matching `/media/**`, `/run/media/**`, `/mnt/**`.
  - Serial number query: Best-effort via `lsblk -o NAME,SERIAL`. Fallback: `"serial_unavailable"`.
* **Safety Filter:** Automatically rejects the system drive (`C:\` or `/`) and the volume holding the SecureStamp project/keys folder.
* **Test Mode (`PROVISION_TEST_MODE=1`):** Allows selecting a designated local simulation folder (`./test_drive_sim`), clearly labeled as `[TEST MODE - SIMULATED USB]` in logs and UI.

### 3.3 Provisioning Sequence (`provision_drive`)
1. **Safety Verification:** Validates target path is not system root or current project workspace.
2. **Master Key Existence:** Confirms `keys/secret_key.json` exists.
3. **Copy Secret Key:** Copies `keys/secret_key.json` to `<drive_path>/secret_key.json`.
4. **Generate Metadata:** Writes `<drive_path>/key_metadata.json`:
   ```json
   {
     "key_id": "ML-KEM-768-KEY-1E995933",
     "algo": "ML-KEM-768",
     "provisioned_at": "2026-10-07T17:30:00.000000+00:00",
     "provisioned_by": "COE-CHIEF",
     "volume_serial": "32EACE9F"
   }
   ```
5. **Read-Back SHA-256 Verification:** Reads `<drive_path>/secret_key.json` and computes its SHA-256. Asserts exact match with `keys/secret_key.json`. Fails loudly with `RuntimeError` if mismatch occurs.
6. **Local Hash-Chained Audit Log (`audit_log.py`):** Appends `KEY_PROVISIONED` event to `./local_audit_log.jsonl`:
   ```json
   {
     "prev_hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
     "event": "KEY_PROVISIONED",
     "key_id": "ML-KEM-768-KEY-1E995933",
     "key_serial": "32EACE9F",
     "drive_path": "E:\\",
     "provisioned_by": "COE-CHIEF",
     "timestamp": "2026-10-07T17:30:00.000000+00:00",
     "entry_hash": "..."
   }
   ```
7. **Cloud Audit Log (Supabase `events` table):** Inserts row:
   ```json
   {
     "event": "KEY_PROVISIONED",
     "key_serial": "32EACE9F",
     "qids": "[]",
     "location": "127.0.0.1 (COE-CHIEF)",
     "paper_hash": "ML-KEM-768-KEY-1E995933"
   }
   ```
8. **Response:** Returns sanitized confirmation (NO key bytes, only drive label, serial, and timestamps).
   * **Serial Semantics Amendment:** The Windows/Linux desktop volume serial recorded at provisioning is AUDIT METADATA ONLY. Enforcement happens on the Pi via `lsblk` hardware serial, which is a different value. UI/docs will NOT claim this recorded serial is what the Pi whitelists.
   * **Mandatory Success Instruction:** "Remove pendrive and store physically in high-security examination lockbox. Next step: insert this pendrive into the print node once and register its hardware serial (lsblk -o NAME,SERIAL)."

---

## 4. Proposed Endpoints & UI Pattern

### 4.1 New FastAPI Backend Endpoints
* `GET /admin/provision/drives`:
  - Headers: `X-Admin-Password`
  - Origin check: Client IP must be `127.0.0.1`
  - Returns: `{"status": "SUCCESS", "drives": [...], "test_mode": bool}`
* `POST /admin/provision/provision`:
  - Headers: `X-Admin-Password`
  - Origin check: Client IP must be `127.0.0.1`
  - Body: `{"drive_path": str, "user_id": Optional[str]}`
  - Returns: `{"status": "SUCCESS", "message": "Key provisioned and verified", "event": {...}}`

### 4.2 Frontend Integration
* **File to modify:** [`frontend/src/lib/api.js`](file:///c:/Users/Sakshi/Downloads/securestamp/securestamp/frontend/src/lib/api.js) — Add `listProvisionDrives` and `provisionPhysicalKey`.
* **File to modify:** [`frontend/src/App.jsx`](file:///c:/Users/Sakshi/Downloads/securestamp/securestamp/frontend/src/App.jsx) — In `EdgeNodeTab`:
  - Add "Physical Key Provisioning" card matching existing glassmorphic styling (`glass-card`, `stat-badge`, `btn-gradient`).
  - Scan Drives button $\rightarrow$ Dropdown selector with drive size/label/serial.
  - Pre-provision modal / confirmation dialog ("This writes the secret key to `<drive>`. Continue?").
  - Verification indicator: Green badge with "SHA-256 Verified Match".
  - Warning banner: "Remove pendrive and store physically in high-security lockbox."

---

## 5. Explicitly Flagged Assumptions
1. **Assumption 1 (Admin Password):** Admin password defaults to `"1234"` to match the frontend COE login key, but can be overridden with the `ADMIN_PASSWORD` environment variable.
2. **Assumption 2 (Test Mode):** Setting `PROVISION_TEST_MODE=1` enables testing with a local directory path (`./test_drive_sim`) to enable automated test execution without requiring a physical pendrive.
3. **Assumption 3 (Supabase Schema):** Probing confirmed that the Supabase `events` table schema has columns: `id`, `ts`, `event`, `key_serial`, `qids`, `location`, `paper_hash`.
4. **Assumption 4 (Scope Boundaries):** Neither `ingestion.py`, `encryption_engine/crypto_core.py`, `encryption_engine/keygen.py`, `encryption_engine/ingest.py`, nor the canonical key files `keys/*` will be altered.
