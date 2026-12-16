# SecureStamp Internal Pilot Runbook (Dummy Papers Only)

> **VERDICT: NO-GO FOR LIVE EXAMS.**  
> This runbook is **strictly for an internal pilot using synthetic, non-exam dummy question papers**. Never place real exam papers, production secrets, real `.env`, `./keys/`, or `./vault.db` on pilot machines.

---

## Quick Verification Scope Legend

| Item | Execution Status in This Workspace |
| :--- | :--- |
| `scripts/pilot_preflight.py` (all 11 checks) | **EXECUTED** |
| `scripts/generate_pilot_env.py` + self-signed TLS | **EXECUTED** |
| Docker Compose production-mode HTTPS stack (`nginx` + `api` + `postgres` + `redis`) | **EXECUTED** |
| `PILOT-IA` bootstrap, forced password change, creation of `PILOT-COE`, `PILOT-APPROVER-1`, `PILOT-APPROVER-2`, `PILOT-TEACHER-1`, `PILOT-OPERATOR-1`, `accounts-report` | **EXECUTED** |
| Native Station Agent (`uvicorn station_agent.api:station_app`) + Ed25519 challenge + 2-person station approval (`ACTIVE`) | **EXECUTED** |
| Department/subject assignment, `/api/v1/confirm-vault`, `/api/v1/save-blueprint`, `/api/v1/admin/print-jobs`, `/api/v1/operator/jobs`, `/api/v1/institute-admin/audit-logs/verify` | **EXECUTED** |
| Native Tauri desktop shell (`cargo tauri dev` / `cargo tauri build`) | **NOT EXECUTED (needs Rust / `cargo` toolchain via `winget install Rustlang.Rustup`)**; verified `VITE_TARGET=desktop` frontend build + native `uvicorn station_agent.api:station_app` fallback |
| Physical printer paper output inspection (`DONE` job on Canon/Brother) | **NOT EXECUTED (needs human operator walkthrough with physical printer)** |

---

## 1. Prerequisites Check (Windows Owner PC)

Run the read-only preflight check from `D:\secure-stamp2`:

```powershell
.\.venv\Scripts\python.exe scripts\pilot_preflight.py
```

### Installing Missing Prerequisites (`winget` — run only what preflight marks FAIL)

Do **not** install software into system directories blindly; use exact `winget` packages if `pilot_preflight.py` fails a check:

- **Docker Desktop:** `winget install -e --id Docker.DockerDesktop`
- **Python 3.12:** `winget install -e --id Python.Python.3.12`
- **Node.js LTS:** `winget install -e --id OpenJS.NodeJS.LTS`
- **Rust / Cargo (required for unsigned Tauri desktop build):** `winget install -e --id Rustlang.Rustup` (then restart PowerShell and run `rustup default stable-msvc`)
- **MSVC C++ Build Tools (required for `cargo tauri` and Windows `oqs.dll`):** `winget install -e --id Microsoft.VisualStudio.2022.BuildTools` (select *Desktop development with C++* + CMake)
- **Windows `oqs.dll` (`liboqs 0.12.0`)**:
  - Docker containers already compile and verify `liboqs 0.12.0` (`df999915...`) inside `deploy/Dockerfile`.
  - If running the native Python Station Agent in strict mode on Windows without `oqs.dll`, build `oqs.dll` using the exact SHA-256-verified MSVC steps in [`docs/RUNBOOK.md`](RUNBOOK.md#L82-L130). For an offline internal **dummy-paper** pilot on Windows without MSVC `oqs.dll`, set `$env:SECURESTAMP_ENV = "test"` in the local station shell only (never in production).

---

## 2. Generate Throwaway Pilot Secrets & TLS Certificates

Create an isolated pilot runtime directory inside gitignored `pilot_runtime/` (never touch `.env`, `./keys/`, or `./vault.db`):

```powershell
mkdir pilot_runtime -Force | Out-Null
.\.venv\Scripts\python.exe scripts\generate_pilot_env.py `
  --out pilot_runtime\.env.pilot `
  --certs-dir pilot_runtime\certs `
  --san-dns localhost `
  --san-ip 127.0.0.1
```

`generate_pilot_env.py` creates high-entropy random secrets (`SESSION_TOKEN_SECRET`, `JOB_SIGNING_KEY`, `AUDIT_SIGNING_KEY`, `FINGERPRINT_HMAC_SECRET`, `POSTGRES_PASSWORD`), refuses to overwrite existing files or `.env`, writes **no** user account passwords to disk, and prints **zero** secret values.

Append non-secret Docker Compose variables needed to boot `deploy/docker-compose.yml` for the local pilot:

```powershell
# Prompt once in memory (never write password into git-tracked files)
$IA_PASS = Read-Host "Enter temporary bootstrap password for pilot-ia (min 12 chars, avoid 'pilot' and username)"
@"
DATABASE_URL=postgresql://securestamp:$((Select-String '^POSTGRES_PASSWORD=' pilot_runtime\.env.pilot).Line.Split('=',2)[1])@postgres:5432/securestamp
CORS_ALLOWED_ORIGINS=https://localhost,http://localhost:5173,http://127.0.0.1:5173
TRUSTED_PROXY_IPS=172.16.0.0/12,127.0.0.1/32
SUPABASE_URL=
SUPABASE_SERVICE_KEY=
INSTITUTE_ADMIN_USER=pilot-ia
INSTITUTE_ADMIN_PASSWORD=$IA_PASS
"@ | Add-Content -Path pilot_runtime\.env.pilot -Encoding UTF8
```

Create an untracked Compose override `pilot_runtime/docker-compose.pilot.yml` so `nginx` mounts the throwaway TLS cert/key without modifying git-tracked `deploy/docker-compose.yml`:

```powershell
@"
services:
  proxy:
    volumes:
      - ../deploy/nginx.conf:/etc/nginx/conf.d/default.conf:ro
      - ./certs/securestamp.crt:/etc/ssl/certs/securestamp.crt:ro
      - ./certs/securestamp.key:/etc/ssl/private/securestamp.key:ro
  api:
    environment:
      # Dummy-pilot single/two-PC mode without an external Supabase service key
      CLOUD_SYNC_MODE: local_postgres
"@ | Set-Content -Path pilot_runtime\docker-compose.pilot.yml -Encoding UTF8
```

---

## 3. Start the Local Cloud Stack & Trust the Self-Signed Certificate

1. Trust the throwaway self-signed certificate for the current Windows user (so Edge/WebView2/Tauri accept `https://localhost`):

```powershell
certutil -addstore -user Root pilot_runtime\certs\securestamp.crt
```

2. Build and start the hardened Compose stack (`api`, `proxy`, `postgres`, `redis`):

```powershell
docker compose -p securestamp-pilot --env-file pilot_runtime\.env.pilot `
  -f deploy\docker-compose.yml -f pilot_runtime\docker-compose.pilot.yml `
  up -d --build
```

3. Verify readiness (`200 OK` with `"status": "READY"`):

```powershell
curl.exe --cacert pilot_runtime\certs\securestamp.crt https://localhost/api/v1/health/ready
```

---

## 4. Bootstrap `PILOT-IA` & Provision the 6 Pilot Accounts

### Human Accountability Assignment (Two-Person Control)

Two-person station approval enforces `proposer != approver`. Assign **different people** before starting:

| Account (`username`) | Role | Human Owner | Notes |
| :--- | :--- | :--- | :--- |
| `pilot-ia` | `INSTITUTE_ADMIN` | Admin Lead (Person A) | Bootstrapped via `INSTITUTE_ADMIN_USER`; rotates password on 1st login |
| `pilot-coe` | `COE` | COE Lead (Person B) | Creates blueprints and signed print jobs |
| `pilot-approver-1` | `COE` | Approver 1 (Person B or C) | Proposes station enrollment (`POST /api/v1/stations/enroll`) |
| `pilot-approver-2` | `COE` | Approver 2 (Different Human!) | Confirms SHA-256 fingerprint out-of-band & calls `/approve` |
| `pilot-teacher-1` | `TEACHER` | Faculty Reviewer (Person D) | Uploads dummy paper to encrypted vault |
| `pilot-operator-1` | `PRINT_OPERATOR` | Print Room Operator (Person E) | Runs Desktop App + Station Agent; cannot approve stations |

> **Important Password Rule:** Do **not** include `"pilot"` (case-insensitive) or the account username inside any password — the shared password policy rejects both (`400 Bad Request`). Use passwords such as `Xk9#BlueMtn!2026`.

### Provisioning Steps

1. Log in as `pilot-ia` at `https://localhost/api/v1/auth/institute-admin/login` (or via the Web Admin portal). You will receive `must_change_password: true`; **immediately** call `/api/v1/auth/change-password` with a new password (non-rotated tokens get `403` on all other routes).
2. Create the remaining 5 accounts through `POST /api/v1/institute-admin/users`:
   - `pilot-coe` (`role: "COE"`), `pilot-approver-1` (`role: "COE"`), `pilot-approver-2` (`role: "COE"`), `pilot-teacher-1` (`role: "TEACHER"`), `pilot-operator-1` (`role: "PRINT_OPERATOR"`).
   - **Rate-limit spacing:** Nginx enforces `10r/m` (`burst=5`) on `/login`, `/change-password`, `/reset-password`, `/stations/*/approve`, and `/station-challenge`. Space consecutive auth calls by ~6–7 seconds or retry cleanly on `429`.
3. Every newly created pilot user must log in once and complete `/api/v1/auth/change-password` before using role endpoints.
4. `pilot-ia` creates the pilot department and assigns the dummy subject to `pilot-teacher-1`:
   - `POST /api/v1/institute-admin/departments` (`{"name": "Pilot Department"}`)
   - `POST /api/v1/institute-admin/subject-assignments` (`{"subject": "Pilot Cryptography", "teacher_username": "pilot-teacher-1"}`)
5. Verify account inventory:

```powershell
.\.venv\Scripts\python.exe scripts\list_accounts_report.py --format json
```

---

## 5. Run the Station Agent & Operator Desktop App (Single-PC Mode)

Web builds (`VITE_TARGET=web`) exclude the Print Operator portal chunk at build time. Operators must use the **Tauri Desktop App** backed by the local `station_agent`.

### 5A. Start Native Station Agent (`127.0.0.1:8001`)

```powershell
$env:SECURESTAMP_ENV = "test"   # Use only on non-exam dummy pilot if oqs.dll is absent on Windows
$env:CORS_ALLOWED_ORIGINS = "http://localhost:5173,https://localhost,tauri://localhost"
.\.venv\Scripts\python.exe -m uvicorn station_agent.api:station_app --host 127.0.0.1 --port 8001
```

Liveness check: `Invoke-WebRequest http://127.0.0.1:8001/api/v1/operator/printers` returns `401` (route exists, auth enforced — note `station_app` does not mount `/api/v1/health/live`).

### 5B. Run Desktop App (or Verified Fallback)

- **Standard Tauri Path (`NOT EXECUTED` in this environment — needs Rust/Cargo):**
  ```powershell
  cd frontend
  npm ci
  cd ..\desktop
  npm ci
  npx tauri dev    # or: npx tauri build --no-bundle
  ```
- **Verified Browser Fallback (when Rust/Cargo is absent — dummy papers only):**
  ```powershell
  cd frontend
  $env:VITE_TARGET = "desktop"
  $env:VITE_API_URL = "https://localhost"
  $env:VITE_STATION_AGENT_URL = "http://127.0.0.1:8001"
  npm run build
  npm run preview -- --host 127.0.0.1 --port 5173
  ```

---

## 6. Station Key Generation, Enrollment & Two-Person Approval

1. On the station (`pilot-operator-1`), generate an Ed25519 signing keypair and an ML-KEM-768 encapsulation keypair in memory/keyfile outside repo, compute the SHA-256 fingerprint of the public key, and enroll:
   - `POST https://localhost/api/v1/stations/enroll` (called by `pilot-approver-1` or `pilot-ia`) with `station_id: "STA-PILOT-01"`, `mlkem_public_key_b64`, `station_auth_pubkey_b64`, and `operator_username: "pilot-operator-1"`.
2. Out-of-band check: Person B (`pilot-approver-1`) reads the SHA-256 fingerprint from the station console to Person C (`pilot-approver-2`).
3. Person C (`pilot-approver-2` — must **not** be the proposer!) calls:
   - `POST https://localhost/api/v1/stations/STA-PILOT-01/approve`
4. Verify station reaches `status: "ACTIVE"` via `GET https://localhost/api/v1/stations`.

---

## 7. Generate Dummy Papers, Vault, Blueprint, Print Job & Execute Print

1. Generate the 3 synthetic non-exam pilot papers (unique `CANARY_PILOT_<hex>` tokens embedded in each):

```powershell
.\.venv\Scripts\python.exe scripts\make_pilot_papers.py --out-dir pilot_runtime\papers --verify-ocr
```

#### Expected Dummy Paper Counts & Observed OCR Extraction

| File | Format | Expected Questions | Expected Marks | Observed Host Extraction (`--verify-ocr`) | Status |
| :--- | :--- | :---: | :---: | :---: | :--- |
| `pilot_paper_01_vector.pdf` | Vector PDF | 4 | 20 | 4 / 4 | **MATCH** |
| `pilot_paper_02_structured.docx` | DOCX | 4 | 20 | 4 / 4 | **MATCH** |
| `pilot_paper_03_scanned.pdf` | Image-only PDF (200 DPI raster) | 4 | 20 | 0 / 4 | **MISMATCH** on host Windows venv (`cv2`/EasyOCR absent -> `'NoneType' object has no attribute 'frombuffer'`) |
| **Total Expected Vault Count** | All 3 files | **12** | **60** | **8** on host Windows; use vector PDF + DOCX (or API container with Tesseract) | Documented |

> Note: Per prompt constraints, `question_segmenter.py` is left unmodified; upload vector PDF + DOCX (8 questions) if running extraction on a Windows host missing vision OCR dependencies.

2. **Teacher (`pilot-teacher-1`):** Upload/segment the dummy papers in the Teacher Portal or `POST /api/v1/confirm-vault` with the `Pilot Cryptography` subject.
3. **COE (`pilot-coe`):** Save the matching pattern blueprint (`POST /api/v1/save-blueprint`, `is_system_preset: false`) and create the print job (`POST /api/v1/admin/print-jobs`, `assigned_operator: "pilot-operator-1"`).
4. **Print Operator (`pilot-operator-1`):**
   - Fetch `/api/v1/operator/station-challenge` and sign `{station_id}|{nonce}|pilot-operator-1` using the station Ed25519 private key in `X-Station-Assertion`.
   - Call `GET /api/v1/operator/jobs`, run hardware readiness checks against `127.0.0.1:8001/api/v1/operator/printers`, and print to the selected physical printer. Confirm job transitions to `DONE`. *(Physical paper verification: `NOT EXECUTED (needs human operator check on Canon/Brother printer)`).*
5. **Institute Admin (`pilot-ia`):** Verify hash-chain integrity:
   - `GET https://localhost/api/v1/institute-admin/audit-logs/verify` -> `"valid": true`.

---

## 8. Two-PC Variant (Cloud Host PC + Dedicated Print Station PC)

1. **Cloud PC (PC-1):**
   - Generate TLS cert with PC-1's LAN IP in the SAN:
     `python scripts/generate_pilot_env.py --out pilot_runtime/.env.pilot --certs-dir pilot_runtime/certs --san-dns localhost --san-ip 192.168.1.50` (replace with PC-1 LAN IP).
   - Set `CORS_ALLOWED_ORIGINS=https://192.168.1.50,tauri://localhost,http://localhost:5173` in `pilot_runtime/.env.pilot`.
   - Allow inbound TCP `443` on PC-1 Windows Firewall (`New-NetFirewallRule -DisplayName "SecureStamp Pilot HTTPS" -Direction Inbound -Protocol TCP -LocalPort 443 -Action Allow`).
   - Do **not** expose Postgres `5432`, Redis `6379`, or uvicorn `8000` externally (Compose keeps them on internal Docker networks).
2. **Print Station PC (PC-2):**
   - Copy **only** `pilot_runtime/certs/securestamp.crt` (public cert — **never** `securestamp.key` or `.env.pilot`) to PC-2 and trust it: `certutil -addstore -user Root securestamp.crt`.
   - Run `station_agent.api:station_app` bound strictly to `127.0.0.1:8001` on PC-2.
   - Launch the Desktop App pointing `VITE_API_URL=https://192.168.1.50` and `VITE_STATION_AGENT_URL=http://127.0.0.1:8001`.
   - Run Sections 6–7 from PC-2 and verify Wireshark sees TLS-encrypted traffic to PC-1 `:443` only.

---

## 9. Shutdown, Cleanup & Account Hygiene Verification

When pilot testing finishes, execute the complete teardown:

```powershell
.\.venv\Scripts\python.exe scripts\pilot_cleanup.py `
  --env-file pilot_runtime\.env.pilot `
  --compose-project securestamp-pilot `
  --runtime-dir pilot_runtime
```

Then confirm zero `PILOT-*` accounts remain (exit code `0`):

```powershell
.\.venv\Scripts\python.exe scripts\list_accounts_report.py --fail-on-pilot
```

Remove the temporary trusted root certificate from your Windows user store if no longer testing (`certmgr.msc` -> Trusted Root Certification Authorities -> remove `SecureStamp Pilot Local`).

---

## 10. Troubleshooting Table (Observed Errors & Real Fixes)

| Error Observed | Cause | Verified Fix |
| :--- | :--- | :--- |
| `400 Bad Request` creating `pilot-*` password | Password contained `"pilot"` or matched the username (`validate_account_password`) | Use a 12+ char mixed passphrase with no `"pilot"` and no username substring |
| `400 Bad Request` creating `PILOT-IA` or `PILOT-APPROVER-*` via `/institute-admin/users` | `/institute-admin/users` allows only `COE`, `TEACHER`, `PRINT_OPERATOR` | Bootstrap `PILOT-IA` via `INSTITUTE_ADMIN_USER=pilot-ia`; create approvers with `role: "COE"` |
| `429 Too Many Requests` during setup | Nginx `auth_zone` enforces `10r/m burst=5` across login, password change, challenge, and approve routes | Space consecutive auth calls by ~6–7s or implement exponential retry on `429` |
| `403 Forbidden` on `/api/v1/confirm-vault` | `pilot-teacher-1` lacked an assigned pilot subject | `pilot-ia` must call `POST /institute-admin/departments` then `POST /institute-admin/subject-assignments` |
| `400 Invalid blueprint payload` on `/api/v1/save-blueprint` | Simplified custom JSON did not satisfy `pattern_schema.normalize_blueprint_payload` | Copy a preset structure from `/api/v1/blueprints/presets` (or `pattern_schema.get_system_presets()[0]`) with `is_system_preset: false` |
| `404 Not Found` probing `station_app` `/api/v1/health/live` | `station_agent/api.py` mounts only the 10 `/api/v1/operator/*` routes | Probe `GET http://127.0.0.1:8001/api/v1/operator/printers` (expect `401` unauthenticated) |
| `FATAL (B1.1): liboqs runtime library missing` natively on Windows | `oqs.dll` is not compiled on host Windows | Use Docker image for API (`liboqs` built in); on native dummy-paper pilot only, set `$env:SECURESTAMP_ENV="test"` or build `oqs.dll` per [`docs/RUNBOOK.md`](RUNBOOK.md#L82-L130) |
