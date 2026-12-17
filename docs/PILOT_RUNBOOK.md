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
  --san "localhost,127.0.0.1" `
  --cors-origin "https://localhost,http://localhost:5173,http://127.0.0.1:5173"
```

`generate_pilot_env.py` creates high-entropy random secrets (`SESSION_TOKEN_SECRET`, `JOB_SIGNING_KEY`, `AUDIT_SIGNING_KEY`, `FINGERPRINT_HMAC_SECRET`, `POSTGRES_PASSWORD`), writes `DATABASE_URL`, `SUPABASE_URL=`, `SUPABASE_SERVICE_KEY=`, `CORS_ALLOWED_ORIGINS`, and `TRUSTED_PROXY_IPS`, refuses to overwrite existing files or `.env`, writes **no** user account passwords to disk, and prints **zero** secret values.

Append `INSTITUTE_ADMIN_USER` and `INSTITUTE_ADMIN_PASSWORD` needed to bootstrap `pilot-ia` on first Compose boot (delete the `INSTITUTE_ADMIN_PASSWORD=` line once `pilot_bootstrap_accounts.py` rotates it):

```powershell
# Prompt once in memory (never write password into git-tracked files)
$IA_PASS = Read-Host "Enter temporary bootstrap password for pilot-ia (min 12 chars, avoid 'pilot' and username)"
@"
INSTITUTE_ADMIN_USER=pilot-ia
INSTITUTE_ADMIN_PASSWORD=$IA_PASS
"@ | Add-Content -Path pilot_runtime\.env.pilot -Encoding UTF8
```

Create an untracked Compose override `pilot_runtime/docker-compose.pilot.yml` so:
- `nginx` mounts `../pilot_runtime/certs/...` (relative to `deploy/docker-compose.yml`, the first `-f` file!), and
- in Single-PC pilot mode, `postgres` binds loopback `127.0.0.1:5432` cleanly via `edge` bridge so native Windows `station_agent` shares the live Postgres database (keep `postgres` inaccessible from external LAN!):

```powershell
@"
services:
  proxy:
    volumes:
      - ../pilot_runtime/certs/securestamp.crt:/etc/ssl/certs/securestamp.crt:ro
      - ../pilot_runtime/certs/securestamp.key:/etc/ssl/private/securestamp.key:ro
  postgres:
    networks:
      - internal
      - edge
    ports:
      - "127.0.0.1:5432:5432"
  api:
    environment:
      # Dummy-pilot single-PC mode without an external Supabase service key
      CLOUD_SYNC_MODE: local_postgres
"@ | Set-Content -Path pilot_runtime\docker-compose.pilot.yml -Encoding UTF8
```

Verify the resolved mount paths **before** starting containers:

```powershell
docker compose --env-file pilot_runtime\.env.pilot `
  -f deploy\docker-compose.yml -f pilot_runtime\docker-compose.pilot.yml `
  config | Select-String -Pattern "source:.*securestamp\.(crt|key)|source:.*nginx\.conf"
```
Confirm it prints `...\pilot_runtime\certs\securestamp.crt` and `...\pilot_runtime\certs\securestamp.key` (not `deploy\certs\...`).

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

### Provisioning Steps (Automated Helper — No Manual CSRF/Cookie Calls)

Run `scripts/pilot_bootstrap_accounts.py`, which prompts once for the `pilot-ia` bootstrap password, rotates it, creates all 5 remaining accounts with policy-compliant random passphrases (`>= 16` chars, zero `"pilot"` or username substrings), respects Nginx `auth_zone` rate-limit spacing (`6.5s` / automatic `429` retry), creates the `PILOT` department, and assigns `Pilot Cryptography` to `pilot-teacher-1`. Generated passwords are printed **once to stdout** and **never saved to disk**:

```powershell
.\.venv\Scripts\python.exe scripts\pilot_bootstrap_accounts.py `
  --api-url https://localhost `
  --ca-cert pilot_runtime\certs\securestamp.crt
```

> Add `--activate-all` only in a single-person dry run if you want the helper to clear `must_change_password` for all 5 created accounts immediately; in a real two-person pilot, omit `--activate-all` so each designated human rotates their own temporary password upon first login (`GET /api/v1/auth/me` & `POST /api/v1/auth/change-password`).

Verify the resulting account inventory:

```powershell
.\.venv\Scripts\python.exe scripts\list_accounts_report.py --format json
```

---

## 5. Run the Station Agent & Operator Desktop App (Single-PC Mode)

Web builds (`VITE_TARGET=web`) exclude the Print Operator portal chunk at build time. Operators must use the **Tauri Desktop App** backed by the local `station_agent`.

### 5A. Start Native Station Agent (`127.0.0.1:8001`)

> Note: `station_agent` does not make outbound HTTP requests to the Cloud API — instead, the Desktop frontend passes a cloud-signed UTC timestamp (`GET /api/v1/health/time`) to `station_agent` (`GET /api/v1/operator/readiness`), while `station_agent` itself connects to Postgres (`127.0.0.1:5432`) and shares `SESSION_TOKEN_SECRET`, `JOB_SIGNING_KEY`, `AUDIT_SIGNING_KEY`, and `FINGERPRINT_HMAC_SECRET` from `pilot_runtime/.env.pilot`. Complete Section 6 (`generate`) first or point `SECURESTAMP_STATION_KEYSTORE` at `pilot_runtime\station_STA-PILOT-01\sta-pilot-01_mlkem_keystore.json`.

```powershell
Get-Content pilot_runtime\.env.pilot | ForEach-Object {
  if ($_ -match '^([^#=]+)=(.*)$') { [Environment]::SetEnvironmentVariable($matches[1].Trim(), $matches[2].Trim(), 'Process') }
}
$env:DATABASE_URL = "postgresql://securestamp:$($env:POSTGRES_PASSWORD)@127.0.0.1:5432/securestamp"
$env:SECURESTAMP_ENV = "test"   # Use only on non-exam dummy pilot if oqs.dll is absent on Windows
$env:CORS_ALLOWED_ORIGINS = "http://localhost:5173,http://127.0.0.1:5173,https://localhost,tauri://localhost"
$env:SECURESTAMP_STATION_KEYSTORE = "D:\secure-stamp2\pilot_runtime\station_STA-PILOT-01\sta-pilot-01_mlkem_keystore.json"
$env:SSL_CERT_FILE = "D:\secure-stamp2\pilot_runtime\certs\securestamp.crt"
$env:REQUESTS_CA_BUNDLE = $env:SSL_CERT_FILE
.\.venv\Scripts\python.exe -m uvicorn station_agent.api:station_app --host 127.0.0.1 --port 8001
```

Liveness check: `Invoke-WebRequest http://127.0.0.1:8001/api/v1/operator/printers` returns `401` (route exists, auth enforced — note `station_app` does not mount `/api/v1/health/live`, and authenticated `/operator/printers` takes ~50 s on Windows while enumerating WSD/USB hardware).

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

## 6. Station Key Generation, Enrollment & Two-Person Approval (Run BEFORE Teacher Vaulting)

> **Critical Ordering:** A station must reach `ACTIVE` **before** the teacher calls `/api/v1/confirm-vault` — questions are only encapsulated to stations that are `ACTIVE` at vaulting time.  
> **Passphrase Rule:** When `generate` asks for a key-wrapping passphrase, enter **`pilot-operator-1`'s password**, because `/preflight` and `/print` unlock the local ML-KEM keystore using the Print Operator's confirmed password.

There is **no** browser UI screen for station key generation; run `scripts/pilot_station_keys.py` directly on the station PC. Private keys stay local and encrypted outside the repo (`pilot_runtime/station_STA-PILOT-01/`).

1. **Generate ML-KEM-768 + Ed25519 keypairs on the station PC** (prompts for key-wrapping passphrase):

```powershell
.\.venv\Scripts\python.exe scripts\pilot_station_keys.py generate `
  --station-id STA-PILOT-01 `
  --operator pilot-operator-1 `
  --out-dir pilot_runtime\station_STA-PILOT-01
```
Record the printed **SHA-256 fingerprint** (`sha256` of the ML-KEM-768 public key).

2. **Propose station enrollment** (`pilot-approver-1`, `COE` role — `POST /api/v1/stations/enroll` rejects `INSTITUTE_ADMIN`, `TEACHER`, `PRINT_OPERATOR`, and `X-Client-Target=web`):

```powershell
.\.venv\Scripts\python.exe scripts\pilot_station_keys.py propose `
  --api-url https://localhost `
  --ca-cert pilot_runtime\certs\securestamp.crt `
  --public-bundle pilot_runtime\station_STA-PILOT-01\sta-pilot-01_public.json `
  --proposer pilot-approver-1
```

3. **Out-of-band check & Second-person approval** (`pilot-approver-2` — must be a **different human** than `pilot-approver-1`): Person B reads the SHA-256 fingerprint from the station console to Person C, who approves it:

```powershell
.\.venv\Scripts\python.exe scripts\pilot_station_keys.py approve `
  --api-url https://localhost `
  --ca-cert pilot_runtime\certs\securestamp.crt `
  --station-id STA-PILOT-01 `
  --approver pilot-approver-2 `
  --fingerprint <PASTE_SHA256_FINGERPRINT>
```

4. Confirm station status is `"ACTIVE"` via `GET https://localhost/api/v1/stations` (or the Admin/COE portal).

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
     `python scripts/generate_pilot_env.py --out pilot_runtime/.env.pilot --certs-dir pilot_runtime/certs --san "localhost,192.168.1.50" --cors-origin "https://192.168.1.50,tauri://localhost,http://127.0.0.1:5173"` (replace with PC-1 LAN IP).
   - Set `CORS_ALLOWED_ORIGINS=https://192.168.1.50,tauri://localhost,http://127.0.0.1:5173` in `pilot_runtime/.env.pilot`.
   - Allow inbound TCP `443` on PC-1 Windows Firewall (`New-NetFirewallRule -DisplayName "SecureStamp Pilot HTTPS" -Direction Inbound -Protocol TCP -LocalPort 443 -Action Allow`).
   - Because native `station_agent` reads print jobs and ciphertext rows directly from the DB backend, Two-PC deployments must either point both Cloud API and PC-2's `station_agent` at a shared staging **Supabase/Postgres TLS** endpoint (never expose unencrypted Postgres `5432` directly on an untrusted LAN).
2. **Print Station PC (PC-2):**
   - Copy **only** `pilot_runtime/certs/securestamp.crt` (public cert — **never** `securestamp.key` or `.env.pilot`) to PC-2 and trust it: `certutil -addstore -user Root securestamp.crt`.
   - Run `station_agent.api:station_app` bound strictly to `127.0.0.1:8001` on PC-2 (configured with its local `SECURESTAMP_STATION_KEYSTORE` and shared cloud DB/keys).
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
| `PoolTimeout: couldn't get a connection after 3.00 sec` on native `station_agent` | `deploy/docker-compose.yml` places `postgres` on `internal: true`, blocking host port publishing | Add `networks: [internal, edge]` + `ports: ["127.0.0.1:5432:5432"]` in `pilot_runtime/docker-compose.pilot.yml` and pass matching env secrets to Terminal 2 |
| `GET /api/v1/operator/printers` times out under `< 30s` client timeout | `list_available_printers()` probes each of 6 Windows printers sequentially (~50.5 s measured) | Wait up to 60–90 s on initial `/operator/printers` call |
| `401 Invalid operator password confirmation` on `/preflight` or `/print` | Station keystore passphrase differed from `pilot-operator-1` password | Always wrap station keys with `pilot-operator-1`'s password |
