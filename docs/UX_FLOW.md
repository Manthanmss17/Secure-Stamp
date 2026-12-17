# SecureStamp UX System & End-to-End Pilot Flow (`docs/UX_FLOW.md`)

> **Verdict:** **NO-GO FOR LIVE UNIVERSITY EXAMS** — UI/UX workflows and Pilot Setup Checklist support internal pilot execution using dummy non-exam papers and strict Zero-Trust controls.

---

## 1. Personas & Core Tasks

| Persona | Primary Role ID | Environments Used | Core Tasks | Critical Security Boundaries |
| :--- | :--- | :--- | :--- | :--- |
| **Institute Admin** | `INSTITUTE_ADMIN` | Web / Desktop Admin Portal | Provision/edit/reset/delete (`PILOT-*`) accounts, manage departments & teacher-subject scope, view accounts report, monitor Watchtower, Emergency Freeze, reactivate locked operators, verify/export audit chain | Cannot decrypt or vault questions; cannot propose stations unless authorized as approver; forced password rotation on bootstrap |
| **Controller of Examinations (COE)** | `COE` | Web / Desktop COE Portal | Propose new station public keys, review pending stations (when not proposer), design blueprints, issue signed print jobs with expiry, track queue status, run indicative forensic trace | Cannot approve own proposed station (`proposer != approver`); cannot print without an enrolled station + Print Operator |
| **Second Approver** | `COE` or `INSTITUTE_ADMIN` *(Production TODO: split into explicit `STATION_APPROVER` permission)* | Web / Desktop Approvals Panel | Independently verify out-of-band SHA-256 station fingerprint typed from Operator screen + re-enter password; approve or reject with audit reason | Must be a different human identity than the station proposer |
| **Teacher (Faculty)** | `TEACHER` | Web / Desktop Teacher Portal | Upload PDF/DOCX dummy or question files, review OCR segmentation & duplicates, confirm blind ML-KEM vaulting per assigned subject | Subject-scoped by Institute Admin; cannot issue print jobs or view print queues |
| **Print Operator** | `PRINT_OPERATOR` | **Tauri Desktop / Local Station Only** (excluded from `VITE_TARGET=web`) | Run local "Set up this station" keygen, configure printer (`direct_mode`, non-shared TCP/IP/USB), pass readiness & signed clock-sync checks, run RAM preflight & physical print, perform crash recovery | Private ML-KEM + Ed25519 keys never leave local station; cannot approve stations or create print jobs; 3 security strikes -> Admin reactivation required |

---

## 2. Screen Inventory per Role (Subdomain-Independent Lazy Entries)

Each role portal keeps its own lazy module root (`frontend/src/features/lazyPortals.js`) and relative API configuration (`VITE_API_URL`, zero hardcoded path prefixes) so future splits into `admin.`, `coe.`, `teacher.` subdomains require only router/host configuration.

> **Production Proxy & Permission Notes:**
> - Restrict `coe.` and `admin.` subdomains/hosts to the **college internal network / VPN** at the reverse proxy layer when deploying multi-host.
> - **Production TODO:** Split station approval eligibility from general `COE`/`INSTITUTE_ADMIN` accounts into an explicit `STATION_APPROVER` permission flag before live university exams.

| Target | Entry / Screen | Purpose & Tabs |
| :--- | :--- | :--- |
| **Shared** | `LoginPage` + `ChangePasswordScreen` | Role-scoped login (`teacher`, `coe`, `institute_admin`, `operator` [desktop only]), session expiry notice, mandatory forced first-login password rotation with live policy checklist |
| **Institute Admin** | `InstituteAdminLayout` | **Setup Checklist & Overview** · **Watchtower (Emergency Freeze)** · **People & Access (Create/Edit/Reset/Delete/Reactivate/Accounts Report)** · **Departments & Assignments** · **Audit Integrity (Verify & Export)** · **Fleet & Forensics Summary** |
| **COE** | `CoePortal` | **Setup Checklist** · **Stations & Approvals (List, Propose via Paste/File/QR, Pending Approvals with Typed Fingerprint)** · **Department Submissions** · **Pattern & Blueprint Builder** · **Edge Print Dispatch (+ Expiry & Preset Picker)** · **Queued Print Jobs (Timeline & Reassign)** · **Forensic Trace (+ Indicative Banner)** |
| **Teacher** | `TeacherPortal` | **Guided Upload -> Preview -> Dedup/OCR Fix -> Confirm Vault Wizard** · **My Assigned Subjects** · **Submissions History** |
| **Print Operator (`desktop` build only)** | `PrintOperatorPortal` + `StationSetupWizard` + `LivePrintConsole` | **Set Up This Station (Keygen, Large SHA-256 Fingerprint, Bundle Export/QR, Approval Poller)** · **Printer Setup Helper & Readiness Checklist** · **Assigned Print Queue** · **Live Print & Crash-Recovery Console (`/abort`, `/resume`, `/reprint-jammed`)** |

---

## 3. Core End-to-End Flow Diagrams

### 3A. First-Run Setup (`Start-Pilot.cmd` -> Accounts -> Setup Checklist)

```mermaid
flowchart TD
    L["Double-click Start-Pilot.cmd"] --> ENV["Generate pilot_runtime secrets and TLS cert on first run"]
    ENV --> STACK["Start Docker stack (nginx + api + postgres + redis) and wait for /health/ready"]
    STACK --> EDGE["Open Edge to http://127.0.0.1:5173 (Desktop build)"]
    EDGE --> IALOGIN["Log in as pilot-ia with one-time bootstrap password"]
    IALOGIN --> CHGPW["Forced Password Change screen (must_change_password=true -> clear flag)"]
    CHGPW --> CHK["View Setup Checklist and Pilot Mode Banner"]
    CHK --> USERS["People & Access: Create COE, Approver 1, Approver 2, Teacher, Operator (1-time Copy Modal)"]
    USERS --> DEPTS["Departments tab: Create PILOT dept and assign Pilot Cryptography to Teacher"]
    DEPTS --> NEXT["Setup Checklist marks Steps 1-2 Complete -> Prompts Station Enrollment"]
```

### 3B. Two-Person Station Key Generation & Approval Flow

```mermaid
sequenceDiagram
    participant Op as "Print Operator (Desktop UI)"
    participant Agent as "Local Station Agent (127.0.0.1:8001)"
    participant Cloud as "Cloud API (HTTPS)"
    participant Prop as "Proposer (pilot-approver-1)"
    participant Appr as "Second Approver (pilot-approver-2)"

    Op->>Agent: POST /operator/station/setup (station_id, passphrase)
    Agent->>Agent: Generate ML-KEM-768 + Ed25519 keys & wrap on local disk
    Agent-->>Op: Public bundle JSON + SHA-256 fingerprint (zero private keys!)
    Op->>Prop: Transfer public bundle (Copy / .pub.json / QR) + read fingerprint aloud
    Prop->>Cloud: POST /stations/enroll (public keys only -> PENDING_APPROVAL)
    Appr->>Cloud: GET /stations (sees proposer=@pilot-approver-1, Approve blocked for proposer)
    Appr->>Cloud: Type out-of-band SHA-256 fingerprint -> POST /stations/{id}/approve
    Cloud-->>Appr: Station status = ACTIVE
    Op->>Agent: Station Setup Wizard polls status -> READY
```

### 3C. Question Paper Lifecycle (Teacher -> COE -> Operator -> Audit)

```mermaid
flowchart LR
    T1["Teacher Uploads PDF/DOCX"] --> T2["Preview, Fix OCR/Duplicates, Tick Verified"]
    T2 --> T3["Blind Encrypt to ACTIVE Stations (/confirm-vault)"]
    T3 --> C1["COE Saves Subject Blueprint Preset"]
    C1 --> C2["COE Issues Signed Job + Expiry (/admin/print-jobs)"]
    C2 --> O1["Operator Fetches Jobs via Loopback Signed X-Station-Assertion"]
    O1 --> O2["Readiness + Signed Cloud /health/time Check"]
    O2 --> O3["Station RAM Preflight + GDI Physical Print -> Scrub RAM"]
    O3 --> A1["Institute Admin Runs /audit-logs/verify (SHA-256 Chain Valid)"]
```

### 3D. Incident Flow (Emergency Freeze, Operator Lockout & Crash Recovery)

```mermaid
flowchart TD
    I1["Incident Detected"] --> B1{"Incident Type?"}
    B1 -->|"Suspected Leak / Anomaly"| FRZ["Institute Admin: Emergency Freeze (Password + Reason)"]
    FRZ --> BLK["Station /print Blocked 423 + Cached Leases Halted"]
    BLK --> LIFT["Admin Resolves Incident & Lifts Freeze (Audited)"]

    B1 -->|"3 Workstation Violations (Tab Switch / Screen Capture)"| LOCK["Account Auto-Deactivated (active=false, strikes=3)"]
    LOCK --> REACT["Institute Admin: People & Access -> Reactivate (Audit Reason >=5 chars)"]

    B1 -->|"Mid-Print Power Cut / Agent Crash"| CRASH["Restart Station -> Detects Interrupted Journal State"]
    CRASH --> REC["Operator Selects Audited Action: Resume Remaining / Reprint Jammed / Abort"]
```

---

## 4. Navigation Model & Layout Architecture

- **Global Top Bar:** Brand mark + Current Role badge + Environment & **Pilot Mode Banner** (when `pilot_mode === true`) + Server/Station health pill + Logged-in `@username` + **Change Password** & **Sign Out** actions.
- **Role Sidebar Navigation:** Left vertical navigation per role (`240px` desktop, collapsible drawer on narrow viewports), showing completion dot badges on `Setup Checklist` items without crowding forms.
- **Content Workspace (`max-width: 1200px`):** Single clear primary heading per screen, inline contextual help, tables with horizontal scroll wrappers, and modal confirmation dialogs for all destructive or governance actions.

---

## 5. Design Tokens & Core Component System

### Design Tokens (CSS Custom Properties)

| Category | Tokens & Values |
| :--- | :--- |
| **Surface & Text** | `--bg-canvas: #F8FAFC`, `--bg-surface: #FFFFFF`, `--bg-muted: #F1F5F9`, `--border-subtle: #E2E8F0`, `--text-primary: #0F172A`, `--text-secondary: #475569` |
| **Semantic Accents** | `--brand-primary: #1E3A8A`, `--brand-accent: #2563EB`, `--ok-bg: #DCFCE7 / #166534`, `--warn-bg: #FEF3C7 / #92400E`, `--danger-bg: #FEE2E2 / #991B1B`, `--pilot-bg: #FFFBEB / #B45309` |
| **Typography** | UI Sans: `'Inter', system-ui, sans-serif`; Mono (IDs, hashes, fingerprints): `'JetBrains Mono', ui-monospace, monospace`; Scale: `12px` caption, `14px` body, `16px` section, `20px` view title |
| **Spacing & Radii** | Base `4px` grid (`8px`, `12px`, `16px`, `24px`); cards `12px` radius; inputs/buttons `8px`; status pills `999px` |

### Reusable Components (`frontend/src/shared/ui/`)

1. **`ApiErrorAlert` + `RateLimitCountdown`:** Maps HTTP errors cleanly; displays live second-by-second countdown on `429`.
2. **`ConfirmDialog`:** Accessible modal (`role="dialog"`, Escape/Focus trap) for deactivation, deletion, freeze, reject/revoke.
3. **`OneTimeSecretModal`:** Displays generated temporary password once with Copy button, warning text, and mandatory `"I have copied and stored this password"` checkbox before close.
4. **`StatusPill`:** Icon + uppercase label + accessible contrast (never color alone: e.g., `✓ ACTIVE`, `⏳ PENDING_APPROVAL`, `✕ REVOKED`, `🔒 LOCKED`).
5. **`FingerprintDisplay` & `FingerprintCompareInput`:** Groups 64-hex SHA-256 into readable 4-char chunks and highlights exact character match/mismatch as the approver types.
6. **`EmptyState` & `LoadingSkeleton`:** Actionable empty states with CTA button pointing to the prerequisite step.

---

## 6. Standardized Error Microcopy Matrix

| HTTP Status | Plain-Language User Message | Required Next Step / UI Action |
| :---: | :--- | :--- |
| **`401 Unauthorized`** | *"Your session has expired or was signed out."* | Clear in-memory token cleanly, show banner explaining why, redirect to role `LoginPage`. |
| **`403 Forbidden`** (Password Change Flagged) | *"Password update required before accessing governance or exam tools."* | Auto-open `ChangePasswordScreen` blocking other navigation cleanly. |
| **`403 Forbidden`** (Separation of Duties / Wrong Role) | *"Action blocked: @user does not hold permission (or you proposed this station yourself)."* | Explain which role/different person is required; disable conflicting button with explanation. |
| **`409 Conflict`** | *"Conflict: this item already exists, is locked, or contains unresolved duplicates."* | For Teacher duplicates -> highlight unresolved cards with Keep Both / Remove; for `DONE` jobs -> explain single-use lock. |
| **`423 Locked`** (Emergency Freeze) | *"Printing halted — an Emergency Print Freeze is active across the institute."* | Show freeze reason + actor from Watchtower; instruct operator to contact Institute Admin to lift freeze. |
| **`429 Too Many Requests`** | *"Rate limit reached (`auth_zone`). Please wait before trying again."* | Parse `Retry-After` (default `15s`) and render a live `Retry in 14s...` countdown disabling submit until `0s`. |
| **`5xx / Network Down`** | *"Cannot reach Cloud API or Local Station Agent. No exam data was lost."* | Display targeted health check hint (`https://localhost/api/v1/health/ready` or `127.0.0.1:8001` Station Agent) + Retry button. |

---

## 7. Accessibility Rules (`WCAG 2.1 AA`)

1. **Keyboard Navigation:** All tabs, wizard steps, QR/bundle modals, fingerprint inputs, and confirmation dialogs reachable via `Tab` / `Shift+Tab`, `Enter` / `Space` activation, and `Esc` to close modals with focus restored to trigger element.
2. **Visible Focus & Labels:** `2px solid #2563EB` (`outline-offset: 2px`) on every interactive element; explicit `<label htmlFor="...">` bound to every input (never placeholder-only labels).
3. **No Color-Only Status:** Every status badge (`PASS`, `BLOCK`, `WARN`, `ACTIVE`, `PENDING_APPROVAL`, `REVOKED`, `PILOT`) combines text + glyph + `>= 4.5:1` contrast.
4. **Live Regions:** `aria-live="polite"` on `429` countdowns, fingerprint match status, and step checklist progress updates.

---

## 8. Pilot Guidance UI: Setup Checklist Dashboard & Pilot Mode Banner

### Persistent Pilot Mode Banner
- Displayed at the top of Institute Admin and COE headers whenever `/api/v1/setup-checklist` reports `pilot_count > 0`:
  - Amber alert bar (`⚠ PILOT MODE ACTIVE — 6 throwaway pilot account(s) detected. Do not upload real exam papers.`) with direct link button -> **View Accounts Report / Pilot Cleanup**.

### Interactive 9-Step Setup Checklist (`SetupChecklistDashboard.jsx`)

Each step renders a live status pill (`Pending` / `In Progress` / `Complete`) plus three collapsible guidance cards: **What this does**, **What you should see**, and **What to try to break** (safe negative verification!):

1. **Rotate Admin Password & Create 5 Pilot Accounts** -> *What to see:* `pilot_count == 6` in Accounts Report. *Try to break:* Create a password containing `"pilot"` or `< 12` chars -> UI & server reject cleanly.
2. **Create Department & Assign Pilot Subject** -> *What to see:* `"Pilot Cryptography"` linked to `@pilot-teacher-1`. *Try to break:* Upload as `@pilot-teacher-1` to an unassigned subject -> blocked `403`.
3. **Generate Station Keys (Operator Desktop)** -> *What to see:* Public bundle + 64-hex SHA-256 fingerprint (private key stays local). *Try to break:* Confirm browser DevTools/Network carries zero private key bytes.
4. **Propose Station Enrollment (COE)** -> *What to see:* Station in `PENDING_APPROVAL`. *Try to break:* Enroll as Print Operator or Teacher -> blocked `403`.
5. **Second-Person Approval (Distinct Human)** -> *What to see:* Station transitions to `ACTIVE`. *Try to break:* Click Approve as proposer (`403`) or mistype 1 hex character of fingerprint (blocked).
6. **Upload & Vault Dummy Papers (Teacher)** -> *What to see:* `8` clean questions extracted from vector PDF + DOCX and encapsulated to active station. *Try to break:* Confirm without ticking `"Verified"` (`400`).
7. **Save Blueprint Preset & Create Print Job (COE)** -> *What to see:* Signed `JOB-...` assigned to `@pilot-operator-1`. *Try to break:* Exceed vault stock -> blocked `400`.
8. **Run Readiness, Preflight & Print (Operator Desktop)** -> *What to see:* Green readiness, `1`-page preflight, `DONE` job status. *Try to break:* Select `Microsoft Print to PDF` -> blocked `400`; trigger Emergency Freeze -> blocked `423`.
9. **Verify Audit Chain & Clean Up Pilot Accounts** -> *What to see:* SHA-256 audit chain `"VALID"` before/after; after cleanup, Accounts Report shows `0` `PILOT-*` accounts and Pilot Mode Banner disappears.
