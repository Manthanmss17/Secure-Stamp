# Pilot 0 Execution Record — Single-PC Mechanical Dry Run (`docs/PILOT_0_RESULTS.md`)

- **Run Date / Window:** 2026-12-17 (`total_s = 275.42 s`, ~4.6 minutes automated execution)
- **Git Baseline:** `pre-pilot` tagged `pilot0-start` (`98621ad`)
- **Mode:** **Single-person mechanical dry run** (`--activate-all`, solo operator across throwaway `PILOT-*` accounts; **not** a valid independent two-human sign-off)
- **Dummy Subject:** `Pilot Cryptography` (`8` non-exam canary questions generated from vector PDF + DOCX)
- **Verdict for Live University Exams:** **NO-GO**

---

## 1. How the Live Flow Worked (Observed End-to-End Architecture)

1. **Bootstrap & Secrets (`scripts/generate_pilot_env.py` + Compose):**
   - Generated throwaway secrets inside `pilot_runtime/.env.pilot` + TLS cert/key in `pilot_runtime/certs/`.
   - Verified Compose mounted `D:\secure-stamp2\deploy\nginx.conf` + `D:\secure-stamp2\pilot_runtime\certs\securestamp.{crt,key}` and bound Postgres to `127.0.0.1:5432` via bridge `edge` so the native Windows `station_agent` shared the same live Postgres instance.
   - `https://localhost/api/v1/health/ready` returned `200 {"status": "ready", "database": "ok"}`.
2. **Account Provisioning (`scripts/pilot_bootstrap_accounts.py`, `87.38 s`):**
   - Rotated `pilot-ia` bootstrap password (`token_version` incremented cleanly, fresh login), created `pilot-coe`, `pilot-approver-1` (`COE`), `pilot-approver-2` (`COE`), `pilot-teacher-1` (`TEACHER`), `pilot-operator-1` (`PRINT_OPERATOR`), rotated all 5 (`--activate-all`), created department `PILOT`, and assigned `Pilot Cryptography` to `pilot-teacher-1`.
   - Confirmed `GET /api/v1/institute-admin/accounts-report` returned `pilot_count = 6`.
3. **Station Key Generation & 2-Person Enrollment BEFORE Vaulting (`scripts/pilot_station_keys.py`, `14.19 s`):**
   - Wrapped local ML-KEM-768 keystore (`sta-pilot-01_mlkem_keystore.json`) under `pilot-operator-1`'s password and generated passphrase-encrypted Ed25519 private key (`sta-pilot-01_ed25519.pem`).
   - Proposed via `pilot-approver-1` (`PENDING_APPROVAL`), verified proposer self-approval returned `403`, verified operator enroll/approve returned `403`, then approved via `pilot-approver-2` with exact SHA-256 fingerprint -> station became `ACTIVE`.
4. **Native Windows Station Agent & Frontend (`station_agent/api.py`, `Vite desktop`, `2.12 s` boot):**
   - `uvicorn station_agent.api:station_app` started natively on `127.0.0.1:8001` (`SECURESTAMP_ENV=test` because host `oqs.dll` is absent), sharing `.env.pilot` keys + `127.0.0.1:5432` Postgres + `SECURESTAMP_STATION_KEYSTORE`.
   - `VITE_TARGET=desktop` preview served cleanly at `http://127.0.0.1:5173` (`200 OK`; exposes all 4 role views in [`frontend/src/App.jsx`](../frontend/src/App.jsx)).
5. **Dummy Papers, Preview & Blind Vaulting (`2.88 s`):**
   - `make_pilot_papers.py --verify-ocr` generated 3 distinct canary papers: vector PDF (`4/4` MATCH), DOCX (`4/4` MATCH), scanned-image PDF (`0/4` MISMATCH due to absent host vision OCR libs).
   - `POST /api/v1/preview-upload` extracted `8` distinct questions (`0` false duplicates after fixing paper text overlap); `POST /api/v1/confirm-vault` with `verified: true` encapsulated all `8` questions to `STA-PILOT-01`.
6. **COE Blueprint & Job (`0.08 s`), Station Readiness, In-RAM Decryption & Safety Drills (`68.16 s`):**
   - COE saved preset blueprint (`POST /api/v1/save-blueprint`) and issued `JOB-20261217070715` (`1` copy, assigned to `pilot-operator-1`).
   - Operator signed server challenge (`POST /api/v1/operator/station-challenge` -> `GET /api/v1/operator/jobs` with Ed25519 `X-Station-Assertion`) and received `JOB-20261217070715`.
   - Cloud issued signed server time (`GET /api/v1/health/time?nonce=...`) -> forwarded into `GET http://127.0.0.1:8001/api/v1/operator/readiness` (`clock_sync: PASS, skew=58s`, and second call with same nonce properly returned `BLOCK: Replayed server timestamp nonce detected`).
   - `POST http://127.0.0.1:8001/api/v1/operator/jobs/JOB-20261217070715/preflight` unwrapped local ML-KEM-768 SK in RAM, fetched ciphertext from Postgres, decrypted & composed PDF in RAM without touching disk (`pages_per_copy=1, paper_size=A4`), and scrubbed buffers.
7. **Post-Run Audit Verify, Residue Sweep & Cleanup (`7.94 s`):**
   - Audit chain verify returned `valid: true` before & after.
   - `pilot_residue_scan.py` scanned `1,918` local/temp files + Docker volume `securestamp-pilot0_pgdata` -> **`0` unexpected canary hits** (`C:\Windows\System32\spool\PRINTERS` returned `WinError 5: Access is denied` under non-elevated shell).
   - `pilot_cleanup.py` with typed `CLEANUP PILOT` deleted all 6 `pilot-*` accounts via `DELETE /api/v1/institute-admin/users/{username}`, removed containers/volumes and `pilot_runtime/`, and `list_accounts_report.py --fail-on-pilot` exited `0`.

---

## 2. Observed Host Printer & Readiness Telemetry

| Printer Tested | Port / Transport (Live `Get-Printer` / `paper_builder`) | `direct_mode` Flag | `keep_printed_jobs_disabled` | Station Readiness Result (`overall_ready`) | Notes / Required Pilot 1 Prep |
| :--- | :--- | :---: | :---: | :--- | :--- |
| **`Brother DCP-L2530DW series Printer`** | `NETWORK: WSD-3fdd8404-629e-4000-aba8-da0b1723e449` (`Shared=False`) | `False` | `True` | **`true`** (`printer_spooler: PASS`, `clock_sync: PASS`, `paper_tray: CONFIRM_NEEDED`, `toner: CONFIRM_NEEDED`, `station_secrets: WARN` due to repo root pre-existing `.env`) | Switch port from WSD to **Standard TCP/IP** + tick **"Print directly to the printer"** (`direct_mode: True`) before physical Pilot 1 |
| **`Canon E470 series`** | `USB001` (`Shared=False`, `Default=True`) | `False` | `True` | **`false`** (`printer_spooler: BLOCK — WORK_OFFLINE, USB_DISCONNECTED`) | Plug USB & power on + disable "Use Printer Offline" + enable direct mode if testing Canon |

- **Timing Note:** `GET http://127.0.0.1:8001/api/v1/operator/printers` measured **`50.53 s`** enumerating all 6 installed printers sequentially (`list_available_printers()`).
- **Virtual Printer Guard:** `POST .../print` targeting `Microsoft Print to PDF` returned **`400`** (`PDF download via virtual printer is disabled`).

---

## 3. Pilot Test Plan Scenario Matrix (Observed Status)

| # | Scenario (`PILOT_TEST_PLAN.md`) | Status | Observed Evidence / Timing |
| :---: | :--- | :---: | :--- |
| 1 | Happy Path Mechanics (through Pre-Print RAM Preflight) | **PASS (Mechanical; Physical Paper Print NOT EXECUTED)** | Preflight `200` (`pages_per_copy=1, paper_size=A4`), `JOB-20261217070715`, `total_s=275.42 s`; physical sheet output deferred to human at printer |
| 2 | Two-Person Approval Mechanics (`proposer != approver`, Role Locks) | **PASS (Same Human Across Accounts)** | Self-approve `403`, operator approve `403`, operator enroll `403`, distinct account approve -> `ACTIVE`; repeat with real 2nd human in Pilot 1 |
| 3 | Unauthenticated & Wrong-Role Rejection | **PASS** | `/api/v1/stations` unauth `401`; teacher -> `/api/v1/admin/print-jobs` `403` |
| 4 | Emergency Freeze Blocking In-Flight Print | **PASS** | `POST /emergency-freeze` `200` -> station `/print` blocked **`423`** -> unfreeze `200` |
| 5 | Virtual PDF Block & Station Assertion Tamper/Clone | **PASS** | `Microsoft Print to PDF` -> **`400`**; invalid/cloned `X-Station-Assertion` (`sta-pilot-02`) -> **`403`** (`DONE` reprint `409` deferred until physical print completes) |
| 6 | Mid-Print Power Cut (`taskkill /F`) | **NOT RUN** | Deferred to physical printer Pilot 1 |
| 7 | Operator Lockout & Reactivation | **NOT RUN** | Deferred to Pilot 1 |
| 8 | Audit Chain Verify Before/After | **PASS** | Before: `valid: true`; After: `valid: true` (backup/restore drill already verified separately in F9) |
| 9 | Post-Run Canary Residue Scan (`pilot_residue_scan.py`) | **PASS (Partial Spool ACL)** | `1,918` files + `securestamp-pilot0_pgdata` volume scanned -> **`0` unexpected hits**; `C:\Windows\System32\spool\PRINTERS` returned `WinError 5 Access is denied` (run elevated for full spool check) |
| 10 | Wireshark Network Capture Checklist | **NOT RUN** | Deferred to Two-PC / Npcap Pilot 1 |
| 11 | Concurrent Operator Login Load Measurement | **NOT RUN (Baseline Ref)** | F9 baseline recorded (`10` simultaneous logins -> `p95=3147.58 ms` on 2 vCPUs) |

---

## 4. Bugs Caught & Fixed During Pilot 0 Execution

1. **`scripts/make_pilot_papers.py` Duplicate Gate Collision (`409`):** Vector PDF and DOCX previously shared identical question sentences, causing `/confirm-vault` Duplicate Gate `409`. Fixed `_build_dummy_questions` to generate distinct fictional questions per format (`8` clean questions extracted).
2. **`docs/PILOT_RUNBOOK.md` CLI & Override Fixes:** Fixed `generate_pilot_env.py` flag (`--san "localhost,127.0.0.1"` instead of `--san-dns`/`--san-ip`), removed duplicate `DATABASE_URL` append lines, documented the `internal: true` Compose network fix (`postgres` + `edge` bridge on `127.0.0.1:5432`) and full Terminal 2 env loading (`SECURESTAMP_STATION_KEYSTORE`, matching `pilot-operator-1` passphrase, `.env.pilot` shared keys).
3. **`station_agent` Troubleshooting Clarifications:** Verified directly from code that `station_agent` makes **zero** outbound HTTP calls to Cloud API (desktop frontend proxies signed `/api/v1/health/time` payload) and that `VITE_TARGET=desktop` serves all 4 role portals in [`frontend/src/App.jsx`](../frontend/src/App.jsx).

---

## 5. Required Actions Before Pilot 1

1. Run Brother DCP-L2530DW on a **Standard TCP/IP** port and tick **Print directly to the printer** (`direct_mode: True`); untick "Keep printed documents".
2. Assign a real **second human** for `pilot-approver-2` (proposer `pilot-approver-1` != approver).
3. Trigger a live 1-copy physical print (`DONE` state), inspect physical watermarked paper, then run elevated Administrator `pilot_residue_scan.py` over `C:\Windows\System32\spool\PRINTERS\`, Scenario 6 (`taskkill /F`), Scenario 10 (Wireshark), and Scenario 11 (`N` simultaneous logins).
4. Install Rust/MSVC (`winget install Rustlang.Rustup`) for unsigned Tauri build and compile native Windows `oqs.dll` when moving beyond dummy papers.
