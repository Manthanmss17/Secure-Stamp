# SecureStamp Internal Pilot Test Plan (Dummy Papers Only)

> **Scope:** Execute against synthetic, non-exam dummy papers (`scripts/make_pilot_papers.py`) and throwaway pilot credentials (`docs/PILOT_RUNBOOK.md`). Do **not** test with real university exam papers. Verdict for live exams remains **NO-GO**.

---

## Scenario Matrix & Capture Protocol

### Scenario 1 — Happy Path End-to-End (Timed per Stage)
- **Steps:**
  1. Run `python scripts/pilot_preflight.py`, `scripts/generate_pilot_env.py`, start Docker Compose HTTPS stack, and verify `/api/v1/health/ready`.
  2. Bootstrap `pilot-ia`, rotate password, create `pilot-coe`, `pilot-approver-1`, `pilot-approver-2`, `pilot-teacher-1`, `pilot-operator-1`.
  3. Assign pilot subject to `pilot-teacher-1`; upload/confirm vector PDF + DOCX dummy papers (`pilot-teacher-1`).
  4. Generate station keys, enroll `STA-PILOT-01` (`pilot-approver-1`), confirm SHA-256 fingerprint out-of-band, approve (`pilot-approver-2`).
  5. Save blueprint + create print job (`pilot-coe`), fetch job with Ed25519 challenge (`pilot-operator-1`), pass readiness check, print 1 dummy copy on physical printer, confirm status `DONE`.
- **Expected Result:** Every stage succeeds without 5xx errors; physical sheet prints clearly with forensic watermark and watermarked page count equals requested copies (`1`).
- **Evidence to Capture:** Stage duration timestamps (`T_boot`, `T_enroll`, `T_vault`, `T_job`, `T_print`), screenshot `s01_done_job.png`, JSON response of `GET /api/v1/stations` (`status="ACTIVE"`) and job `DONE` status line.

### Scenario 2 — Two-Person Approval & Station Access Controls
- **Steps:**
  1. Have `pilot-approver-1` call `POST /api/v1/stations/enroll` for `STA-PILOT-02`.
  2. Attempt `POST /api/v1/stations/STA-PILOT-02/approve` as the **same** proposer (`pilot-approver-1`).
  3. Attempt `POST /api/v1/stations/enroll` and `/approve` using `pilot-operator-1`, `pilot-teacher-1`, and a web/untrusted operator session lacking Desktop/COE approver privileges.
- **Expected Result:** Self-approval fails `403`/`409`; `pilot-operator-1` and `pilot-teacher-1` receive `403 Forbidden`; only a distinct `COE` or `INSTITUTE_ADMIN` approves successfully.
- **Evidence to Capture:** Saved HTTP status/body log lines for each rejected call (`s02_two_person_denials.log`).

### Scenario 3 — Wrong-Role, Unauthenticated & Forced Password Change Enforcement
- **Steps:**
  1. Call protected routes without bearer token (`GET /api/v1/stations`, `GET /api/v1/admin/print-jobs`, `POST /api/v1/confirm-vault`, `GET /api/v1/operator/jobs`, `GET /api/v1/institute-admin/accounts-report`).
  2. Call role-mismatched routes (e.g., `pilot-teacher-1` -> `/api/v1/admin/print-jobs`; `pilot-coe` -> `/api/v1/confirm-vault`; `pilot-operator-1` -> `/api/v1/institute-admin/users`).
  3. Create a fresh test pilot user via `POST /api/v1/institute-admin/users`, log in **without** calling `/change-password`, and call `/api/v1/auth/me`, `/api/v1/operator/jobs`, `/api/v1/confirm-vault`, and `/api/v1/stations` before rotating.
- **Expected Result:** Unauthenticated calls return `401`; wrong-role calls return `403`; unrotated accounts (`must_change_password=1`) succeed on `/api/v1/auth/me`, `/change-password`, `/logout` and return **`403`** on every operational/station route.
- **Evidence to Capture:** Console/HTTP status summary (`s03_rbac_and_forced_pw.log`).

### Scenario 4 — Emergency Freeze (In-Flight Job & Cached Offline Job)
- **Steps:**
  1. Queue a 3-copy dummy job (`STA-PILOT-01`), begin print fetch on the station so a job/lease is cached locally, then trigger Emergency Freeze via `POST /api/v1/emergency-freeze` (`pilot-coe` or `pilot-ia`).
  2. Attempt to claim/decrypt/print the cached or in-flight job on the Station Agent, then unfreeze only after operator verification.
- **Expected Result:** Freeze immediately halts subsequent dispatch/release; cached job refuses to print/continue while frozen (`403`/`423`); audit log records freeze activation & lift.
- **Evidence to Capture:** Freeze API response + station rejection log + screenshot `s04_freeze_blocked.png`.

### Scenario 5 — Anti-Reprint (`409`), Cross-Station Clone, Expired & Tampered Job Rejections
- **Steps:**
  1. Attempt to print/claim a job already in `DONE` state.
  2. Copy/replay the job payload (or DB row / `X-Station-Assertion`) onto a second station ID (`STA-PILOT-02`).
  3. Submit an expired job token (`expires_at` in past) and a 1-byte tampered Ed25519 signature / ciphertext.
- **Expected Result:** Reprint of `DONE` job returns **`409 Conflict`**; station clone mismatch returns `403`/rejection; expired and tampered payloads fail verification without decrypting plaintext.
- **Evidence to Capture:** HTTP `409` / signature rejection logs (`s05_replay_tamper.log`).

### Scenario 6 — Mid-Print Power Cut Simulation (`taskkill /F`)
- **Steps:**
  1. Start a multi-page dummy print job on the native Windows Station Agent (`uvicorn station_agent.api:station_app` or `station-agent.exe`).
  2. Force-kill the Station Agent mid-print via `taskkill /F /IM uvicorn.exe` (or target PID).
  3. Restart Station Agent, re-open Operator Desktop App, and inspect job/lease recovery state before clearing.
- **Expected Result:** Restarted Station Agent does **not** auto-reprint duplicate pages; stale/interrupted state requires explicit audited operator recovery action before issuing new work.
- **Evidence to Capture:** Physical sheet count (no duplicate pages), `taskkill` output + restarted station log (`s06_powercut_recovery.log`).

### Scenario 7 — Operator Lockout & Institute Admin Reactivation
- **Steps:**
  1. Trigger repeated policy/auth violations as `pilot-operator-1` (e.g., invalid assertions / lockout trigger / wrong passwords exceeding threshold).
  2. Confirm `pilot-operator-1` is locked out (`403`/`423`), then have `pilot-ia` reactivate the operator through the Institute Admin endpoint/console.
- **Expected Result:** Lockout blocks further print operations and writes an audit record; reactivation by `pilot-ia` restores access cleanly (and sets forced password reset if credentials rotated).
- **Evidence to Capture:** Lockout error response + reactivation audit entry (`s07_lockout_reactivate.log`).

### Scenario 8 — Audit Chain Verification & Vault Backup/Restore Drill
- **Steps:**
  1. Before Scenario 1 and after Scenario 7, run `GET /api/v1/institute-admin/audit-logs/verify` (`pilot-ia`).
  2. Execute encrypted backup & restore check on throwaway SQLite/vault snapshot:
     ```powershell
     .\.venv\Scripts\python.exe scripts\backup_vault.py --help
     .\.venv\Scripts\python.exe scripts\restore_vault_check.py --help
     ```
     Run `backup_vault.py` to an isolated temp directory inside `pilot_runtime\backup_test\` and verify integrity with `restore_vault_check.py`.
- **Expected Result:** Audit chain `valid: true` before and after; restored vault passes checksum/decryption integrity without touching real `./vault.db`.
- **Evidence to Capture:** Before/after JSON outputs of `/audit-logs/verify` + `backup_vault.py` / `restore_vault_check.py` CLI output (`s08_audit_backup_drill.txt`).

### Scenario 9 — Post-Run Canary Residue Sweep
- **Steps:**
  1. After print job completion and cleanup, run read-only scanner pointing at `pilot_manifest.json`:
     ```powershell
     .\.venv\Scripts\python.exe scripts\pilot_residue_scan.py `
       --manifest pilot_runtime\papers\pilot_manifest.json `
       --format json
     ```
  2. If `C:\Windows\System32\spool\PRINTERS\` returns `permission_denied`, re-run only that spool folder from an elevated Administrator PowerShell prompt.
- **Expected Result:** **`unexpected_hits == 0`** outside the declared input `pilot_runtime/papers/` directory and the encrypted vault/DB. Any plaintext canary hit in temp folders, logs, spool files, or Docker volumes is a **finding**.
- **Evidence to Capture:** JSON output of `pilot_residue_scan.py` (`s09_residue_scan.json`).

### Scenario 10 — Wireshark / Network Capture Checklist
- **Steps:** Start Wireshark capture on loopback (`Npcap Loopback Adapter`) + LAN interface (Two-PC pilot) during Scenario 1.
- **Checklist:**
  - [ ] External API traffic between Station PC and Cloud PC goes exclusively to `<Cloud-PC-IP>:443` via TLS 1.2/1.3 (`ServerHello` confirmed; zero cleartext JSON bodies).
  - [ ] Station Agent listens only on `127.0.0.1:8001` (not `0.0.0.0`); verify via `netstat -ano | findstr 8001`.
  - [ ] Postgres (`5432`), Redis (`6379`), and FastAPI (`8000`) are unreachable from external LAN hosts (`Test-NetConnection <Cloud-PC-IP> -Port 5432` -> `TcpTestSucceeded : False`).
- **Evidence to Capture:** Saved filter summary / screenshot `s10_wireshark_tls_only.png` + `netstat` output.

### Scenario 11 — Concurrent Operator Login Load Note
- **Reference Baseline (F9 2-vCPU Compose Test):** `10` simultaneous Argon2id (`m=65536, t=3`) logins produced **`p95 = 3147.58 ms`** (~3.1 s); steady-state non-login API mix under 40 workers produced `p95 = 1061.63 ms`.
- **Pilot Measurement Steps:**
  1. Have pilot operators (or parallel test script against pilot host with test accounts) submit `N` concurrent logins (`N = 5` and `N = 10` on the actual pilot PC CPU count).
  2. Record CPU core count, HTTP status codes (expect Nginx `auth_zone` `10r/m burst=5` per source IP to return `429` if all requests share one NAT IP, so distribute source IPs or measure backend concurrency behind proxy).
- **Evidence to Capture:** Observed `N`, p50/p95 latency, CPU usage %, and `429` count.
