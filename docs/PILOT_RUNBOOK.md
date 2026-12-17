# SecureStamp Internal Pilot Runbook (Dummy Papers Only)

> **VERDICT: NO-GO FOR LIVE EXAMS.**  
> This runbook is **strictly for an internal pilot using synthetic, non-exam dummy question papers**. Never place real exam papers, production secrets, real `.env`, `./keys/`, or `./vault.db` on pilot machines.
>
> Looking for a button-by-button screen walkthrough? Follow [`docs/PILOT_HANDS_ON_GUIDE.md`](PILOT_HANDS_ON_GUIDE.md). CLI helpers remain below in **Appendix A** for automation.

---

## Quick Verification Scope Legend

| Item | Execution Status in This Workspace |
| :--- | :--- |
| `Start-Pilot.cmd` / `Stop-Pilot.cmd` (`scripts/pilot_launcher.py`) + ephemeral `INSTITUTE_ADMIN_PASSWORD` sanitization | Tested offline (`test_p2_8_launcher_safety.py`); full UI E2E verified in Phase 3 |
| `scripts/pilot_preflight.py` (all 11 checks) | **EXECUTED** |
| `scripts/generate_pilot_env.py` + self-signed TLS | **EXECUTED** |
| Docker Compose production-mode HTTPS stack (`nginx` + `api` + `postgres` + `redis`) | **EXECUTED** |
| Screen UI: `pilot-ia` bootstrap + forced rotation, 5-role creation (`PeopleAccessTab`), 2-person Station PKI (`StationsTab` / `StationSetupWizard`), Setup Checklist (`9/9`), Teacher wizard, COE jobs, Operator unlock/lock & readiness | Verified via automated headless browser E2E (`Phase 3`) |
| Native Tauri desktop shell (`cargo tauri dev` / `cargo tauri build`) | **NOT EXECUTED (needs Rust / `cargo` toolchain via `winget install Rustlang.Rustup`)**; verified `VITE_TARGET=desktop` Vite build + native `uvicorn station_agent.api:station_app` |
| Physical printer paper output inspection (`DONE` job on Canon/Brother) | **NOT EXECUTED (needs human operator walkthrough with physical printer)** |

---

## 1. Prerequisites Check & Missing Tooling (`winget`)

Run the read-only preflight check from `D:\secure-stamp2`:

```powershell
.\.venv\Scripts\python.exe scripts\pilot_preflight.py
```

Install **only** items flagged `FAIL` via exact `winget` commands:
- **Docker Desktop:** `winget install -e --id Docker.DockerDesktop`
- **Python 3.12:** `winget install -e --id Python.Python.3.12`
- **Node.js LTS:** `winget install -e --id OpenJS.NodeJS.LTS`
- **Rust / Cargo (Tauri desktop shell):** `winget install -e --id Rustlang.Rustup` (then `rustup default stable-msvc`)
- **MSVC C++ Build Tools (Tauri + Windows `oqs.dll`):** `winget install -e --id Microsoft.VisualStudio.2022.BuildTools`

> For dummy-paper local pilot runs on Windows where `oqs.dll` is not yet compiled on host, `Start-Pilot.cmd` sets `SECURESTAMP_ENV=test` **strictly on the local `station_agent` process** while Docker `api` continues booting in strict `production` mode with `liboqs 0.12.0`.

---

## 2. One-Click Screen-First Pilot Launch (`Start-Pilot.cmd`)

Double-click **`Start-Pilot.cmd`** in `D:\secure-stamp2` (no manual secret files or CSRF scripts needed):

1. Creates gitignored `pilot_runtime\.env.pilot`, self-signed TLS cert/key under `pilot_runtime\certs\`, and `pilot_runtime\docker-compose.pilot.yml`.
2. Prompts **once** in memory for the `pilot-ia` temporary bootstrap password (**never saved to `.env.pilot` or any file**).
3. Trusts `pilot_runtime\certs\securestamp.crt` in your Windows CurrentUser certificate store (`certutil -addstore -user Root`).
4. Boots Docker Compose (`nginx`, `api`, `postgres`, `redis`), confirms `pilot-ia` exists in Postgres, and immediately recreates the `api` container with empty `INSTITUTE_ADMIN_PASSWORD` so no bootstrap secret lingers in `docker inspect`.
5. Starts native `station_agent` (`127.0.0.1:8001`) and the Desktop-targeted frontend (`http://127.0.0.1:5173`), then opens the browser.

> **Password Rule Reminder:** Every password must be `>= 12` characters, never equal to/containing the username, and never containing `"pilot"`.
> **Web Build Exclusion Reminder:** `VITE_TARGET=web` builds compile out `PrintOperatorPortal`, `StationSetupWizard`, `PrinterSetupHelper`, and all `/operator/station/*` calls; only Desktop sessions can configure or unlock station keys.

---

## 3. End-to-End Flow on Screen (6 Accounts, Two-Person PKI)

Complete every step visually using [`docs/PILOT_HANDS_ON_GUIDE.md`](PILOT_HANDS_ON_GUIDE.md):

| Account | Role | Human Owner | Screen Responsibilities |
|---|---|---|---|
| `pilot-ia` | `INSTITUTE_ADMIN` | Person A | Rotates bootstrap password, creates accounts, sets `PILOT` dept/subject/teacher scope, verifies audit chain |
| `pilot-coe` | `COE` | Person B | Saves examination blueprint, dispatches signed print jobs with expiry |
| `pilot-approver-1` | `COE` | Person B or C | Uploads `.pub.json` in `Print Stations (PKI)` to propose `sta-pilot-01` |
| `pilot-approver-2` | `COE` | **Different Human!** | Reads 64-hex SHA-256 fingerprint off station screen, types it in Pending Approvals, re-enters password to approve (`24h` TTL) |
| `pilot-teacher-1` | `TEACHER` | Person D | Generates/uploads synthetic dummy papers (`make_pilot_papers.py`), resolves duplicates, confirms blind vault |
| `pilot-operator-1` | `PRINT_OPERATOR` | Person E | Generates local ML-KEM-768 + Ed25519 keys in **Set Up & Unlock This Station**, unlocks in RAM, runs **Printer Setup Helper**, prints job |

> **Subdomain & Proxy Hardening Note:** Single-PC Pilot runs on one local origin (`https://localhost` + `http://127.0.0.1:5173`). Before multi-host live exam cutover, split portals onto separate `admin.`, `coe.`, and `teacher.` hosts and **restrict `coe.` and `admin.` hosts to the campus/college LAN subnet at the reverse proxy**.

---

## 4. Two-PC Pilot Variant & Cleanup

- **Two-PC Variant:**
  - **Cloud PC (PC-1):** Generate TLS cert with PC-1's LAN IP (`--san "localhost,192.168.1.50" --cors-origin "https://192.168.1.50,tauri://localhost"`), allow inbound `TCP 443`, and point both PC-1 API and PC-2 `station_agent` at a shared TLS-protected Postgres/Supabase instance (never expose raw port `5432` to an untrusted LAN).
  - **Print Station PC (PC-2):** Trust **only** public `securestamp.crt` (`certutil -addstore -user Root securestamp.crt`), never copy `.env.pilot` or TLS `.key`, run `station_agent.api:station_app` on `127.0.0.1:8001`, and point the Desktop App at `VITE_API_URL=https://192.168.1.50`.
- **Clean Shutdown & Removal:** Double-click **`Stop-Pilot.cmd`**, choose **`2` (Full Destructive Cleanup)**, type `CLEANUP PILOT`, then verify `scripts\list_accounts_report.py --fail-on-pilot` exits `0` and remove the temporary trusted root CA via `certmgr.msc`.

---

## Appendix A: Scripted CLI Reference & Dummy Paper Counts

1. **Generate dummy pilot papers (with unique `CANARY_PILOT_<hex>` tokens):**
   ```powershell
   .\.venv\Scripts\python.exe scripts\make_pilot_papers.py --out-dir pilot_runtime\papers --verify-ocr
   ```
   | File | Format | Expected Questions | Host OCR Result | Notes |
   |---|---|---|---|---|
   | `pilot_paper_01_vector.pdf` | Vector PDF | 4 | **4 / 4** | Ready for blind vaulting |
   | `pilot_paper_02_structured.docx` | DOCX | 4 | **4 / 4** | Ready for blind vaulting |
   | `pilot_paper_03_scanned.pdf` | Image-only PDF | 4 | `0 / 4` without `cv2`/EasyOCR | Left untouched (`question_segmenter.py` locked); Teacher UI surfaces remediation note |

2. **Optional headless CLI bootstrap/keygen/cleanup helpers:**
   - Generate secrets only: `.\.venv\Scripts\python.exe scripts\generate_pilot_env.py --out pilot_runtime\.env.pilot --certs-dir pilot_runtime\certs`
   - Bootstrap 6 CLI accounts: `.\.venv\Scripts\python.exe scripts\pilot_bootstrap_accounts.py --api-url https://localhost --ca-cert pilot_runtime\certs\securestamp.crt`
   - Station key CLI: `.\.venv\Scripts\python.exe scripts\pilot_station_keys.py generate|propose|approve ...`
   - Residue canary sweep: `.\.venv\Scripts\python.exe scripts\pilot_residue_scan.py --out-dir pilot_runtime\papers`
   - Full cleanup + pilot hygiene gate:
     ```powershell
     .\.venv\Scripts\python.exe scripts\pilot_cleanup.py --env-file pilot_runtime\.env.pilot --compose-project securestamp-pilot --runtime-dir pilot_runtime
     .\.venv\Scripts\python.exe scripts\list_accounts_report.py --fail-on-pilot
     ```

---

## Appendix B: Troubleshooting Table (Observed Errors & Real Fixes)

| Error Observed | Cause | Verified Fix |
| :--- | :--- | :--- |
| `400 Bad Request` creating `pilot-*` password | Password contained `"pilot"` or matched the username (`validate_account_password`) | Use a 12+ char mixed passphrase with no `"pilot"` and no username substring |
| `429 Too Many Requests` during login/approval | Nginx `auth_zone` enforces `10r/m burst=5` across login, change-password, refresh, challenge, enroll, approve, reject, revoke, and reset routes | Wait for the UI `RateLimitCountdown` timer (6–10s) to finish before retrying |
| `410 Gone` approving a pending station | Pending station enrollment exceeded `24h` TTL (`STATION_PENDING_TTL_HOURS`) | Ask operator/COE to submit a fresh enrollment proposal |
| `423 Locked` on Operator print / job list | Station keystore is locked or 15-minute idle timer expired (`STATION_UNLOCK_IDLE_SECONDS=900`) | Re-unlock in **Set Up & Unlock This Station** using station passphrase |
| `403 Forbidden` on `/api/v1/confirm-vault` | Teacher lacks subject scope assignment | Have `pilot-ia` assign `PILOT -> Pilot Cryptography` in **Departments & Subjects** |
| `GET /api/v1/operator/printers` takes ~50s | Enumerating offline/WSD Windows print ports | Wait up to 90s (bounded UI timeout) and replace `WSD` ports with `Standard TCP/IP` |
