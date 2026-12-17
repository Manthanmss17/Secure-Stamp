# SecureStamp Screen-Only Pilot Hands-On Guide (`docs/PILOT_HANDS_ON_GUIDE.md`)

> **VERDICT: NO-GO FOR LIVE EXAMS.**  
> Follow this guide using **synthetic, non-exam dummy papers only**. Every step below is performed through forms and buttons on screen — no CLI typing is needed after double-clicking `Start-Pilot.cmd`.

---

## 0. Start the System (One Double-Click)

- **Do:** Double-click `Start-Pilot.cmd` in `D:\secure-stamp2`. When prompted, enter a strong temporary password (minimum 12 characters, never containing `"pilot"` or `"pilot-ia"`). Wait until your browser opens `http://127.0.0.1:5173`.
- **Expect on screen:** Console reports `API Readiness` -> `Station Agent` -> `Desktop Frontend UI` ready and launches Edge. Your bootstrap password is **not** written to `.env.pilot` or left in container env.
- **Error help:**
  - *Invalid password:* password matched `pilot-ia`, contained `"pilot"`, or had `< 12` chars -> choose a random 3-word passphrase + digits/symbol.
  - *Docker not running:* start Docker Desktop and double-click `Start-Pilot.cmd` again.

---

## 1. Institute Admin First Login & Setup Checklist (`pilot-ia`)

- **Do:** Sign in as `Institute Admin` with username `pilot-ia` and your bootstrap password. Immediately complete the **Mandatory First-Login Password Rotation** form (`>= 12` chars, different from bootstrap password, no `"pilot"`).
- **Expect on screen:** Top **Pilot Mode Banner** (`PILOT MODE ACTIVE`), blocking `ChangePasswordScreen` clears after submit, and the **Setup Checklist** tab opens automatically with live status (`Complete` / `Pending`) for all 9 steps.
- **Safe thing to try to break:** Click `People & Access Control` *before* rotating your password — server enforces HTTP `403` until password rotation completes.

---

## 2. Create Pilot Role Accounts (`People & Access Control`)

- **Do:** Create these accounts one by one (always assigning **different people** to `pilot-approver-1` and `pilot-approver-2`):
  1. `pilot-coe` (`COE`)
  2. `pilot-approver-1` (`COE`)
  3. `pilot-approver-2` (`COE`)
  4. `pilot-teacher-1` (`TEACHER`, department `PILOT` or `COMPS`)
  5. `pilot-operator-1` (`PRINT_OPERATOR`)
  - Use the username preset chips or type usernames cleanly, click **Generate Compliant Password**, submit **Create User**, copy the password from the **One-Time Password Modal**, and tick **I have stored this password securely**.
- **Expect on screen:** The password is displayed **once** and never stored or retrievable later. Created users list with `Active` and `Must Change Password` pills.
- **Error help:** `409 Conflict` means that username already holds another role (Separation of Duties).
- **Safe thing to try to break:** Type a 6-character password or a password containing `pilot` — the inline policy checklist blocks submission cleanly.

---

## 3. Configure Department, Subject & Teacher Scope (`Departments & Subjects`)

- **Do:** Add department code `PILOT` (name `Pilot Test Department`), add subject `Pilot Cryptography` (semester `Sem VII`), and assign `pilot-teacher-1` to `PILOT · Pilot Cryptography`.
- **Expect on screen:** `Setup Checklist` Step 2 flips to **COMPLETE**.
- **Safe thing to try to break:** Have `pilot-teacher-1` sign in *before* assigning the subject — upload to an unassigned subject is denied (`403`).

---

## 4. Print Operator First Login & Station Key Setup (`Set Up & Unlock This Station`)

> **Important Order:** Approve the station **before** the teacher vaults dummy questions so ciphertext envelopes wrap to the station's ML-KEM-768 key.

- **Do:** Sign out, sign in as `Print Operator` (`pilot-operator-1`), rotate first-login password, and open **🔑 Set Up & Unlock This Station**:
  1. Enter Station ID `sta-pilot-01` and an 8+ character **Station Key Wrapping Passphrase** (held only in your head; never leaves this PC). Click **Generate Station Keys on This PC**.
  2. Click **🔓 Unlock Station Session** with your station passphrase so your station can sign challenge nonces in RAM (auto-locks after 15 min idle, explicit Lock, or Logout).
  3. Copy the **64-character SHA-256 Fingerprint**, and click **Download `sta-pilot-01.pub.json`** (or **Copy Public Bundle JSON** / toggle **Show SVG QR**).
- **Expect on screen:** Dark badge card shows the full 64-hex fingerprint; top header changes to **`🔓 sta-pilot-01 Unlocked`** alongside a red **`🔒 Lock`** button. Zero private key material appears in browser network requests or WebStorage.
- **Safe thing to try to break:** Click **🔒 Lock** right after unlocking and observe jobs/printers enforce locked state until re-unlocked.

---

## 5. Two-Person Station Enrollment & Approval (`COE -> Print Stations (PKI)`)

- **Do:**
  1. Sign in as **`pilot-approver-1`** (COE) -> **🛡️ Print Stations (PKI)** -> click **Upload `.pub.json`** (or paste JSON) -> click **📨 Submit Enrollment Proposal**.
  2. Sign out and sign in as a **different person** (**`pilot-approver-2`** or **`pilot-ia`**). In **Pending Approvals**, verify who proposed and when, click **Verify & Approve**, read the 64-hex fingerprint directly from the operator station screen, type it into the confirmation input (`64/64` exact match), re-enter your own account password, and click **🔐 Activate Station**.
- **Expect on screen:** While signed in as `pilot-approver-1`, the Approve button is disabled (`Self-Approval Blocked`). After `pilot-approver-2` confirms fingerprint + password, `sta-pilot-01` shows green **`ACTIVE`**.
- **Error help:** `410 Gone` means the 24-hour pending window expired — ask the station to re-export/re-propose.
- **Safe thing to try to break:** Change 1 hex character in the typed fingerprint or paste JSON containing `"secret_key"` — rejected immediately.

---

## 6. Teacher Dummy Paper Upload (`Teacher Portal`)

- **Do:** Sign in as `pilot-teacher-1` -> rotate password -> open Step 1:
  - Select department `PILOT` / subject `Pilot Cryptography`.
  - Upload non-exam vector PDF + `.docx` (for example from `make_pilot_papers.py --out-dir pilot_runtime\papers`) or paste dummy questions -> click **Preview & Extract**.
  - Review Step 2 per-file status cards, resolve any near-duplicates (`Keep Both` or `Remove`), tick the verification checkbox, and click **Confirm & Vault Questions**.
- **Expect on screen:** Per-file badges show extracted counts (`4 Q(s)` each) plus plain-language remediation if an image-only scanned PDF returns `0 Q(s)` (`cv2`/EasyOCR guidance); Step 3 shows **Vault Locked**.
- **Safe thing to try to break:** Leave a duplicate unresolved and try confirming — banner maps HTTP `409 Duplicate Gate Blocked` cleanly to resolution buttons.

---

## 7. COE Blueprint & Print Job Creation (`COE Portal`)

- **Do:** Sign in as `pilot-coe` -> rotate password:
  1. Open **📐 Paper Pattern & Preview** -> adjust/save a blueprint for `Pilot Cryptography`.
  2. Open **🖨️ Edge Print Node** -> pick subject `Pilot Cryptography`, assign `@pilot-operator-1`, choose a Job Validity Window (default `24 hours`), confirm `100%` difficulty split & copies, and click **Sign & Queue Print Job**.
  3. Inspect **📋 Queued Print Jobs** timeline (`✓ Signed -> ✓ Assigned -> PENDING`) and expiry timestamp.
- **Expect on screen:** Green confirmation card with `JOB-...`, Ed25519 signature status, and expiry time. Note **🔍 Backtracking Engine** displays an amber warning banner: *"Indicative forensic telemetry — not cryptographic proof."*

---

## 8. Print Operator Print Execution & Hardware Readiness (`Print Operator Portal`)

- **Do:** Sign in as `pilot-operator-1` -> verify **Unlock Station Session** is active -> check **🖨️ Printer Setup Helper** for any `WSD` / `Keep printed documents` / `Spooler Direct` fixes -> return to **📋 Assigned Print Jobs** -> open the Print Console for your job, pass the 6 readiness checks (close disallowed background capture apps if prompted), re-enter your operator password, and print to your configured hardware printer.
- **Expect on screen:** Job transitions to `completed / DONE`; attempting a reprint returns HTTP `409`. Click **🔒 Lock** or **Sign Out** immediately afterward.

---

## 9. Institute Admin Audit Chain Verification & Clean Shutdown

- **Do:** Sign in as `pilot-ia` -> **📜 Audit Trail & Integrity** -> click **Verify Hash Chain** (expect `"Chain Verified"` with zero tampered entries) -> check **Setup Checklist** reaches `9/9`.
- When finished, double-click **`Stop-Pilot.cmd`**, select `[2]` for full cleanup, and type `CLEANUP PILOT` when prompted. Remove the temporary self-signed certificate via `certmgr.msc` if done testing.
