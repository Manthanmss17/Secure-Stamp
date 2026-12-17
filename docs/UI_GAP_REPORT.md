# SecureStamp UI/UX & API Gap Report (Phase 1 Audit)

> **Branch:** `pre-pilot` (`3d4d91a`) · **Live-Exam Verdict:** **NO-GO**  
> **Security Invariant:** Private keys (`mlkem` secret key, Ed25519 signing key) remain exclusively on the local Print Station filesystem and RAM — they must **never** enter browser JavaScript/React state, WebStorage (`localStorage`/`sessionStorage`), or Cloud API payloads.

---

## 1. UI Inventory by User Task (Audit of Current `frontend/src/`)

| # | User Task | Roles Involved | Current Availability | Current File / Route Evidence | Gaps & Confusion Points |
| :---: | :--- | :--- | :--- | :--- | :--- |
| 1 | **First login & forced password change (`must_change_password`)** | All roles | **API only** | Login in [`LoginPage.jsx`](../frontend/src/features/auth/LoginPage.jsx); `/api/v1/auth/change-password` in `auth.py` | UI ignores `must_change_password: true` on login; no `changePassword()` in `client.js`, no password policy checklist UI; subsequent clicks fail silently/toast `403`. |
| 2 | **Create / Edit / Disable / Reset-Password / Delete Pilot accounts** | Institute Admin | **Partial UI** | [`PeopleAccessTab.jsx`](../frontend/src/components/institute_admin/PeopleAccessTab.jsx) | Missing: password generator + one-time copy modal ("I have stored it"), username/prefix/role capability explainer, full edit (`PATCH`), `reset-password` button, `DELETE /users/{uname}` for `PILOT-*`, re-enable non-operator accounts. |
| 3 | **Accounts Inventory Report & Pilot Mode Banner** | Institute Admin, COE | **API only / Script only** | `GET /api/v1/institute-admin/accounts-report`; `list_accounts_report.py` | Not wired in `client.js` or UI; no visual warning banner when `pilot_count > 0`. |
| 4 | **Departments, Catalog Subjects & Teacher-Subject Assignments** | Institute Admin | **Exists in UI** | [`DepartmentsTab.jsx`](../frontend/src/components/institute_admin/DepartmentsTab.jsx) | Works cleanly, but separate from Setup Checklist; teachers with zero assignments get no guided call-to-action on login. |
| 5 | **Station Key Generation (`ML-KEM-768` + `Ed25519`)** | Print Operator (Desktop only) | **Script only** | [`pilot_station_keys.py`](../scripts/pilot_station_keys.py); zero UI | No `station_agent` HTTP route or Operator desktop wizard; operators must run CLI scripts. Key-wrapping passphrase must match Operator account password cleanly. |
| 6 | **Station Enrollment Proposal (`POST /api/v1/stations/enroll`)** | COE | **API only / Script only** | `stations.py` L157; zero UI & zero `client.js` method | No "Stations" tab in `CoePortal`; cannot paste, upload, or scan QR of public key bundle from UI. |
| 7 | **Pending Station Approvals & Typed Fingerprint Confirmation** | COE / Admin (`!= proposer`) | **API only / Script only** | `stations.py` L212; zero UI | No pending approvals list, no proposer identity/timestamp display, no typed SHA-256 fingerprint match indicator, no disabled Approve state for proposer. |
| 8 | **Station List, Reject & Revoke with Audit Reason** | COE, Institute Admin | **Partial Read-Only / API** | [`StationsForensicsTab.jsx`](../frontend/src/components/institute_admin/StationsForensicsTab.jsx) (jobs only) | `GET /api/v1/stations` and `POST /revoke` have zero UI; no explicit `/reject` endpoint with reason for pending stations. |
| 9 | **Blueprint Builder & Custom Pattern Presets** | COE | **Exists in UI** | [`CoePatternBuilder.jsx`](../frontend/src/components/CoePatternBuilder.jsx), [`BlueprintTab.jsx`](../frontend/src/shared/ui/BlueprintTab.jsx) | Existing editor works, needs clearer distinction between system presets (`is_system_preset: true`, read-only) and editable subject copies, plus explicit "Save Preset for Subject" CTA linking to job dispatch. |
| 10 | **Print Job Creation, Expiry Window & Operator Assignment** | COE | **Partial UI** | [`EdgePrintDispatch.jsx`](../frontend/src/components/coe/EdgePrintDispatch.jsx), [`QueuedPrintJobsTab.jsx`](../frontend/src/features/coe/QueuedPrintJobsTab.jsx) | Form asks for optional/unused `adminPassword` field left over from legacy auth; `CreatePrintJobRequest` lacks explicit UI expiry controls (`expires_minutes` / `not_before`); queue tab lacks step timeline (`QUEUED -> CLAIMED -> PRINTING -> DONE`). |
| 11 | **Teacher Paper Upload, Preview, Dedup & Blind Vaulting** | Teacher | **Exists in UI (Buggy UX)** | [`IngestionTab.jsx`](../frontend/src/features/teacher/IngestionTab.jsx), [`TeacherSubmissionsTab.jsx`](../frontend/src/features/teacher/TeacherSubmissionsTab.jsx) | 179 kB monolithic tab; duplicate gate `409` & scanned-PDF `0`-question failures show raw toast strings rather than guided per-file wizard cards with remediation links. |
| 12 | **Operator Station Identity Challenge (`X-Station-Assertion`) & Readiness** | Print Operator (Desktop) | **Broken in UI** | [`PrintOperatorPortal.jsx`](../frontend/src/features/operator/PrintOperatorPortal.jsx), [`client.js`](../frontend/src/shared/api/client.js#L379-L471) | `getOperatorJobs()` omits `station-challenge` + `X-Station-Assertion`; `getOperatorReadiness()` omits `/api/v1/health/time` payload (causing automatic `clock_sync: BLOCK`); `getOperatorPrinters()` uses default fetch timeout despite ~50 s Windows WSD scan. |
| 13 | **Printer Setup Helper, Print Execution & Crash Recovery** | Print Operator (Desktop) | **Partial UI** | [`LivePrintConsole.jsx`](../frontend/src/components/operator/LivePrintConsole.jsx) | Print progress, `/abort`, `/resume`, and crash-recovery banner already exist in `LivePrintConsole.jsx`; missing guided printer setup helper (showing USB vs WSD/TCP/IP, `Shared`, `direct_mode`, and linking `PRINTER_SECURITY.md`) and station keystore onboarding. |
| 14 | **Emergency Freeze & Operator Strike Reactivation** | Institute Admin | **Exists in UI** | [`WatchtowerTab.jsx`](../frontend/src/components/institute_admin/WatchtowerTab.jsx), `PeopleAccessTab.jsx` | Existing modals work cleanly; need standardized error code microcopy (`423`, `429` countdown). |
| 15 | **Audit Chain Verify & CSV Export** | Institute Admin (COE view) | **Exists in UI** | [`AuditIntegrityTab.jsx`](../frontend/src/components/institute_admin/AuditIntegrityTab.jsx) | Exists for Institute Admin; add direct link from Setup Checklist final step. |
| 16 | **Forensic Trace** | COE, Institute Admin | **Exists in UI (Missing Banner)** | [`ForensicBacktrackingTab.jsx`](../frontend/src/features/coe/ForensicBacktrackingTab.jsx) | Missing prominent **"Indicative / probabilistic telemetry — not standalone cryptographic proof"** banner required by audit controls. |
| 17 | **Pilot Setup Checklist Dashboard** | Institute Admin, COE | **Nothing** | None | Missing live multi-role setup checklist tracking pilot steps 1 -> 9 with "what this does / expect / try to break" panels. |

---

## 2. API Gap List

### A. Existing API Endpoints Missing in `frontend/src/shared/api/client.js`

| Area | Endpoint | Expected Role Dependency |
| :--- | :--- | :--- |
| Auth | `POST /api/v1/auth/change-password` | `require_authenticated_actor` (exempt from forced-change block) |
| Institute Admin | `GET /api/v1/institute-admin/accounts-report` | `require_institute_admin` |
| Institute Admin | `POST /api/v1/institute-admin/users/{username}/reset-password` | `require_institute_admin` |
| Institute Admin | `DELETE /api/v1/institute-admin/users/{username}` | `require_institute_admin` (strictly `PILOT-*` accounts only) |
| Stations (COE / Approver) | `GET /api/v1/stations` | `require_coe_or_institute_admin` (confirm exact dependency on `stations.py` GET) |
| Stations (COE) | `POST /api/v1/stations/enroll` | `require_coe` (rejects `X-Client-Target=web`) |
| Stations (Approver) | `POST /api/v1/stations/{station_id}/approve` | `require_station_approver` (`!= enrolled_by`) |
| Stations (Revoke) | `POST /api/v1/stations/{station_id}/revoke` | `require_station_approver` / `require_institute_admin` |
| Time & Challenge | `GET /api/v1/health/time?nonce=...` | `require_authenticated_actor` |
| Time & Challenge | `POST /api/v1/operator/station-challenge` | `require_operator` |

### B. New Endpoints Required for Zero-CLI Pilot Workflow

| Surface | Proposed Method & Path | Role / Auth Guard | Request / Response Summary & Rate Limit |
| :--- | :--- | :--- | :--- |
| **Station Agent** (`127.0.0.1:8001`, Desktop only) | `POST /api/v1/operator/station/setup` | `Depends(require_operator)` + loopback host check (`127.0.0.1`/`::1`) + optional `X-Sidecar-Token` header | **Req:** `{station_id, passphrase, force}`. Calls `generate_station_identity_bundle` writing wrapped keystore to `LOCALAPPDATA\SecureStamp\station_<id>\`; updates active env/runtime keystore pointer safely; **Resp:** `{station_id, operator_username, key_id, algo, mlkem_public_key_b64, station_auth_pubkey_b64, fingerprint_sha256}` (**zero** private key or passphrase fields). |
| **Station Agent** (`127.0.0.1:8001`) | `GET /api/v1/operator/station/local-info` | `Depends(require_operator)` + loopback check | **Resp:** `{configured, station_id, operator_username, key_id, fingerprint_sha256, public_bundle}` if keystore exists on disk, else `{configured: false}` (never touches private keys). |
| **Station Agent** (`127.0.0.1:8001`) | `POST /api/v1/operator/station/sign-assertion` | `Depends(require_operator)` + loopback check | **Req:** `{station_id, nonce, passphrase}` (or session-cached handle if permitted by owner — see Section 6 Question 2). Loads local Ed25519 private key in station RAM, signs `{station_id}\|{nonce}\|{operator}`, zeroes key, returns **only** `{station_id, nonce, sig_hex}`. |
| **Cloud API** | `POST /api/v1/stations/{station_id}/reject` | `Depends(require_station_approver)` + Nginx `auth_zone` | **Req:** `{reason}` (min 5 chars). Rejects `PENDING_APPROVAL` station -> status `'REJECTED'`, logs `STATION_ENROLLMENT_REJECTED`, refuses rejecting already-revoked or non-pending station cleanly (`409`). |
| **Cloud API** | `GET /api/v1/setup-checklist` | `Depends(require_coe_or_institute_admin)` | **Resp:** `{pilot_mode: bool, pilot_count: int, steps: {accounts_ready, dept_subjects_ready, station_proposed, station_active, questions_vaulted, blueprint_saved, job_created, job_printed, audit_verified}, counts: {...}}`. Zero secrets, zero question plaintext. |
| **Cloud API** | Update `CreatePrintJobRequest` (`POST /api/v1/admin/print-jobs`) | `Depends(require_coe)` | Add optional `expires_in_minutes: Optional[int]` (`5..1440`) & `not_before: Optional[str]` computed into server-signed `job_spec` before HMAC/Ed25519 signing. |

---

## 3. Station Key Flow Design (`Set up this station` -> `Propose` -> `Approve`)

1. **Key Generation (Station-Local Only):**
   - Operator logs in on Desktop target (`VITE_TARGET=desktop`). Because `VITE_TARGET=web` strips `PrintOperatorPortal`, web browsers never bundle key-setup or hardware components.
   - Operator opens **Station Setup** wizard and enters `station_id` (defaulting to sanitized hostname or `STA-PILOT-01`) + key-wrapping passphrase (validated to match Operator account password cleanly, or prompts once).
   - UI calls `POST http://127.0.0.1:8001/api/v1/operator/station/setup` (`require_operator` bearer token + loopback host enforcement + `X-Sidecar-Token` when Tauri sidecar-managed).
   - `station_agent` generates ML-KEM-768 + Ed25519 keys, wraps/encrypts both on local disk outside the repo (`%LOCALAPPDATA%\SecureStamp\station_<id>\`), and responds with **public data only** (`public_bundle` JSON + uppercase hyphen-grouped preview + lowercase hex `fingerprint_sha256`).
2. **Transferring the Public Bundle to the Proposer (Zero Secret Risk):**
   - Operator Desktop displays: (a) **Copy Public Bundle JSON** button, (b) **Download `.pub.json`** file button, (c) **Offline QR Code (SVG)** encoding compact JSON `{v:1, s:station_id, o:operator_username, m:mlkem_public_key_b64, e:station_auth_pubkey_b64, f:fingerprint_sha256}`, plus a **large monospaced SHA-256 Fingerprint** box with 4-char grouping for verbal readback.
3. **Propose in COE Portal (`Stations -> Propose`):**
   - Proposer (`pilot-approver-1` / COE account) opens **Stations -> Propose** on Web or Desktop COE portal (wait: note `stations.py` currently blocks `X-Client-Target: web` on `/stations/enroll` — in Phase 2 confirm whether COE web portal omits `X-Client-Target=web` or if enroll requires Desktop/non-web client header; document clearly!).
   - Accepts paste JSON, `.pub.json` file upload, or camera/file QR decode, validates that payload has **no secret fields**, displays parsed `station_id`, `operator_username`, and **calculated SHA-256 fingerprint**, and submits `POST /api/v1/stations/enroll`.
4. **Two-Person Approve (`Stations -> Pending Approvals`):**
   - Table lists pending stations with `station_id`, `operator_username`, `enrolled_by` (proposer), `enrolled_at`, and eligible approvers note (`Any active COE or Institute Admin EXCEPT @<enrolled_by>`).
   - If the logged-in user matches `enrolled_by`, **Approve** button is visibly disabled with tooltip/caption: `"Separation of Duties: proposer (@...) cannot approve their own enrollment."` (and server enforces `403`).
   - Second human opens Approve modal, reads/types the **64-char SHA-256 fingerprint** supplied verbally/out-of-band by the Station Operator (never pre-filled!). Live comparison shows character progress + clear Match/Mismatch pill (still sent to server `POST /approve` for authoritative check). Reject button opens reason dialog calling `POST /reject`.
5. **Operator Polling & Challenge Assertion:**
   - Station Setup UI polls `GET /api/v1/operator/jobs` only after signing via loopback `POST http://127.0.0.1:8001/api/v1/operator/station/sign-assertion`, displaying `"Waiting for COE enrollment"` -> `"Pending 2nd-person approval (enrolled by @...)"` -> `"ACTIVE — Ready for vaulting & printing"`.

---

## 4. Windows Double-Click Launcher Plan (`Start-Pilot.cmd` / `Stop-Pilot.cmd`)

- **`Start-Pilot.cmd`** (thin `.cmd` wrapper launching PowerShell `-ExecutionPolicy Bypass -File scripts/pilot_launcher.ps1`):
  1. Checks Docker Engine + Python `.venv` + built `frontend/dist` (`VITE_TARGET=desktop`).
  2. On first run (when `pilot_runtime\.env.pilot` is absent): runs `generate_pilot_env.py`, generates self-signed TLS cert (`--san "localhost,127.0.0.1"`), prompts/generates a strong temporary `pilot-ia` bootstrap password shown **once** in the launcher console (and writes the temporary `INSTITUTE_ADMIN_PASSWORD` ONLY into gitignored `pilot_runtime\.env.pilot`, reminding user/cleanup to clear it after rotation), installs user Trusted Root cert if untrusted (`certutil -addstore -user Root`), writes `pilot_runtime\docker-compose.pilot.yml` (cert mounts + loopback `127.0.0.1:5432` bridge).
  3. Starts `docker compose -p securestamp-pilot ... up -d` and polls `https://localhost/api/v1/health/ready` until `200 ready`.
  4. Starts native `uvicorn station_agent.api:station_app --host 127.0.0.1 --port 8001` (`SECURESTAMP_ENV=test` only inside the launcher child process + `.env.pilot` secrets loaded in RAM + auto-detected keystore path in `LOCALAPPDATA\SecureStamp\` or `pilot_runtime\`).
  5. Builds `VITE_TARGET=desktop` if `dist/` missing/stale, starts `vite preview --host 127.0.0.1 --port 5173`, opens Microsoft Edge to `http://127.0.0.1:5173` once healthy, and keeps status window open with clear "Next Steps" instructions (no raw passwords logged).
- **`Stop-Pilot.cmd`:**
  1. Stops the launcher's Station Agent + Vite preview PIDs cleanly.
  2. Prompts user for choice: **Stop containers only (keep pilot data to resume)** vs **Full Pilot Cleanup (`pilot_cleanup.py`)** which requires typing `CLEANUP PILOT`, removes `PILOT-*` accounts, runs `docker compose down -v`, deletes `pilot_runtime/`, and runs `list_accounts_report.py --fail-on-pilot` (`exit 0`).

---

## 5. Numbered Phase 2 Implementation Plan & Effort Estimates

| Step | Work Item | Scope / Files | Effort |
| :---: | :--- | :--- | :---: |
| **P2.1** | **Design System, Error Mapper (`401/403/409/423/429/5xx`), `429` Countdown & Role Shell** | `frontend/src/shared/api/client.js`, new `shared/ui/FeedbackUi.jsx` (ConfirmDialog, Toast/Alert banners, StatusPill, EmptyState, RetryCountdown), `App.jsx` error/session boundaries | **M (1.5–2h)** |
| **P2.2** | **Auth Flows & Forced First-Login Password Change UI** | `LoginPage.jsx`, new `ChangePasswordModal.jsx` (live policy checklist matching `validate_account_password`, strength bar, no password storage), `client.js` (`changePassword`, cookie+CSRF handling, 401 expiry redirect) | **M (1.5h)** |
| **P2.3** | **Institute Admin Full User Lifecycle, Password Copy Modal & Accounts Report** | Update `PeopleAccessTab.jsx`, `AuditIntegrityTab.jsx`; add create/edit/reset-password/delete-pilot flows, username validator (`[a-z0-9._-]`), role capability cards, one-time copy modal (`"I have stored it"` checkbox) | **L (2.5h)** |
| **P2.4** | **COE Stations Tab (Propose, Pending Approvals, Reject/Revoke), Blueprint & Job Expiry + Forensic Banner** | Add `backend/app/api/v1/stations.py` (`/reject`), `CreatePrintJobRequest` expiry fields; new `StationsTab.jsx` (QR/paste/file bundle parser + typed SHA-256 fingerprint checker + proposer self-approve lock), update `QueuedPrintJobsTab.jsx`, `EdgePrintDispatch.jsx`, `ForensicBacktrackingTab.jsx` ("indicative, not proof" banner) | **L (3h)** |
| **P2.5** | **Teacher Guided Wizard & Plain-Language Errors** | Refactor/wrap `IngestionTab.jsx` upload -> preview -> dedup/OCR error card guidance (scanned-PDF warning + next step) -> confirm vault & `TeacherSubmissionsTab.jsx` | **M (2h)** |
| **P2.6** | **Print Operator Station Key Setup Wizard, Challenge Signing, Clock Sync & Printer Helper (`Desktop` only)** | New loopback routes on `station_agent/api.py` (`/station/setup`, `/station/local-info`, `/station/sign-assertion`), new `StationSetupWizard.jsx` (QR + copy bundle + large fingerprint), update `PrintOperatorPortal.jsx` + `client.js` (`station-challenge` + `/health/time` + printer direct/shared helper + `90s` timeout + `PRINTER_SECURITY.md` link); prove `web` build excludes all Operator/keygen chunks | **L (3h)** |
| **P2.7** | **Setup Checklist Dashboard & Pilot Mode Banner** | New `GET /api/v1/setup-checklist`, new `SetupChecklistDashboard.jsx` & persistent `PilotModeBanner.jsx` rendered in IA & COE portals | **M (1.5h)** |
| **P2.8** | **Double-Click Windows Launchers** | New `Start-Pilot.cmd`, `Stop-Pilot.cmd`, `scripts/pilot_launcher.ps1` reusing existing `pilot_preflight.py`, `generate_pilot_env.py`, `pilot_cleanup.py` | **M (1.5h)** |
| **P2.9** | **Screen-Only Runbook & Hands-On Guide Rewrite** | Rewrite `docs/PILOT_RUNBOOK.md`, create `docs/PILOT_HANDS_ON_GUIDE.md` (CLI moved to appendix); update `docs/PILOT_READINESS.md` & `docs/REVERIFY_PROMPT.md` | **M (1.5h)** |
| **P3** | **Full Verification (Component Tests, Playwright Click-Through + Screenshots, A11y, Mutation Probes, Clean Clone)** | `frontend/` tests + Playwright E2E saving to `docs/ui_screens/`, axe checks, `>=2` mutation probes per new route, clean clone verification | **L (3h)** |

---

## 6. Questions Requiring Owner Decisions Before Phase 2

1. **Station Approver Account Model:** Currently `POST /api/v1/stations/enroll` accepts `COE` only (`INSTITUTE_ADMIN` excluded), while `POST /api/v1/stations/{id}/approve` accepts any `COE` **or** `INSTITUTE_ADMIN` other than the proposer. Should "Approver" stay `COE`/`INSTITUTE_ADMIN` accounts (requiring 2 distinct humans), **or** should we introduce an explicit `approver` capability/role flag so non-approver COEs cannot approve stations?
2. **Station Challenge Signing Passphrase UX:** Every `GET /api/v1/operator/jobs` poll requires signing a challenge with the local Ed25519 key. Should the Operator enter their station passphrase once on desktop unlock (held in native `station_agent` process memory for the active session, scrubbed on lock/logout — never in the browser) **or** be prompted for every queue refresh?
3. **One-Click Account Creation vs Role Separation in Setup Checklist:** In Pilot 0, `Start-Pilot.cmd` created secrets and `pilot_bootstrap_accounts.py --activate-all` pre-created the 5 other roles. For the screen-only Pilot 1 UX: should `Start-Pilot.cmd` bootstrap **only `pilot-ia`** (and the user creates all 5 other accounts through the Institute Admin UI "Create Account" form), with an optional "Load Pilot Template Names" preset button inside the Admin UI?
4. **QR Code Decoding vs File/Paste for Station Bundle:** For moving the public bundle from Station Operator (`PrintOperatorPortal`) to COE (`Stations -> Propose`), generating an SVG QR code is lightweight and zero-dependency; for reading on the COE screen (single-PC or two-PC without webcam), is **Copy/Paste JSON + `.pub.json` File Upload + Display QR (with optional image-upload QR decode / webcam `BarcodeDetector`)** sufficient?
5. **COE Enroll Client Target Constraint (`stations.py` L172):** Currently `POST /api/v1/stations/enroll` rejects requests with header `X-Client-Target: web`. In a multi-subdomain split (`coe.example` on browser vs Tauri Desktop), should COE station proposal be allowed from the authenticated COE **web** portal (`https://coe...` with CSRF + MFA/password) **or** stay restricted to the COE desktop client?
