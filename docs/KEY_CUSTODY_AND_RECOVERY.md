# Key Custody, Two-Person Approval & Recovery Policy (`docs/KEY_CUSTODY_AND_RECOVERY.md`)

---

## 1. Cryptographic Custody Architecture (D1-B)

- **Multi-Recipient ML-KEM-768 Envelope:** The cloud API / database server stores **only station public keys** (`mlkem_public_key_b64`, SHA-256 `fingerprint_sha256`, and Ed25519 `station_auth_pubkey_b64` in `print_stations`). Each question is encrypted with a fresh AES-256-GCM DEK (`AAD v2`: canonical JSON binding `qid`, `topic`, `difficulty`, `algo`, `version`) and wrapped once per authorized station (`question_envelopes`).
- **Station Private Keys:** Generated locally on each print station via `station_agent/station_keystore.py`, Argon2id-wrapped under the operator passphrase, and never uploaded or stored on the cloud server.

---

## 2. Governance Roles & Authorization Matrix

| Role | Appointment Status | Permitted Actions | Prohibited Actions |
|---|---|---|---|
| **Controller of Examinations (`COE`)** | Pilot: `pilot-coe` (dummy) · Prod: **`[OWNER DECISION NEEDED]`** | Blueprint creation, vault question selection, job creation & Ed25519 signing, station enrollment proposal, audit read/export, forensic tracing | Cannot approve own station enrollment (`403`); cannot print directly on behalf of an operator station |
| **Authorized Station Approvers (3 approvers total)** | Pilot: `pilot-coe`, `pilot-approver-1`, `pilot-approver-2` (dummy) · Prod: **3 named roles** (`COE`, `Registrar/Principal Nominee`, `Institute Admin`) — **`[OWNER DECISION NEEDED]`** | Confirm out-of-band SHA-256 key fingerprint (`POST /api/v1/admin/stations/{id}/approve`) to activate `PENDING_APPROVAL` stations | **Proposer can never self-approve (`403`)**; **Teachers & Print Operators can never approve (`403`)** |
| **Institute Admin (`INSTITUTE_ADMIN`)** | Pilot: runtime bootstrap admin · Prod: **`[OWNER DECISION NEEDED]`** | User/role provisioning, Emergency Print Freeze (`423`), watchtower, force-logout (`token_version` bump), audit verification & export | Blind to plaintext/decrypted questions and paper previews (`403`) |
| **Print Operator (`PRINT_OPERATOR`)** | Pilot: 1 test station PC · Prod: **`[OWNER DECISION NEEDED]`** | Local station unwrap -> RAM-only GDI print stream on dedicated exam-cell PC | Cannot enroll or approve stations; cannot access web-only admin/teacher flows |

> **Two-Person Production Rule:** In production, proposer and approver **must be two distinct human beings** on separate named accounts. Never let one person control two approver credentials in live exams.

---

## 3. Station Enrollment & Key Rotation Cadence

1. **Enrollment Ceremony:** Station generates keypair locally -> COE submits public keys (`POST /api/v1/admin/stations/enroll`) -> Second Approver verifies `fingerprint_sha256` over voice/in-person out-of-band channel from the station screen -> Approver activates station (`POST /api/v1/admin/stations/{id}/approve`), returning signed `station_token`.
2. **Rotation Schedule:** **`[OWNER DECISION NEEDED]`** (Recommended minimum: rotate station keypairs and HMAC/session signing keys every **academic semester / before major exam series**, and immediately upon personnel or hardware change). Run dry-run first via `scripts/rotate_and_migrate_d1b.py`.

---

## 4. Incident & Continuity Playbooks

### 4.1 COE Leaves or Forgets Password
- **Forgot password (COE active elsewhere / recoverable):** `INSTITUTE_ADMIN` deactivates or resets access via People & Access / DB re-provisioning, bumps `token_version`, and forces re-login. Questions in the vault remain decryptable by `ACTIVE` print stations (the COE account holds no vault decryption secret key under D1-B).
- **COE permanently leaves:** `INSTITUTE_ADMIN` deactivates departing COE account immediately (`is_active=false`, `token_version` bump), revokes any station access linked to that officer, provisions successor COE (`[OWNER DECISION NEEDED]`), and rotates `JOB_SIGNING_KEY` if the departing COE had access to server host secrets.

### 4.2 Print Station Lost, Stolen, or Compromised
1. **Immediate containment (<5 minutes):** `INSTITUTE_ADMIN` enables Emergency Print Freeze if needed; `COE`/`INSTITUTE_ADMIN` revokes the station (`POST /api/v1/admin/stations/{station_id}/revoke`), terminating station identity tokens and challenge assertions.
2. **Re-encryption & Residual Risk:** Any question already encapsulated for the compromised station's public key before revocation **remains mathematically decryptable if the thief possesses the station's wrapped private key and brute-forces the operator passphrase**. Therefore, rotate remaining station keys and run `scripts/rotate_and_migrate_d1b.py` (dry-run -> backup -> execute) to re-encrypt exam banks exclusively for healthy stations, and purge/replace the stolen station's operator credentials.

### 4.3 Print Operator Removed
- `INSTITUTE_ADMIN` deactivates the operator account (`is_active=false`, `token_version` bump) and revokes any bound station enrollment. Reassign pending jobs only to active verified stations/operators with re-signed job payloads.

---

## 5. 2-of-3 Split Recovery Design (Shamir Secret Sharing)

Owner decision: **Yes, 2-of-3 split recovery** for master recovery material (encrypted vault backup passphrases, offline Tauri Minisign updater key / host break-glass secrets, and D1(B) recovery escrow if configured).

- **Custodian Roles (3 shares; threshold = 2):**
  - **Share 1 (`CUSTODIAN-A` — Pilot Role):** Designated Controller of Examinations (`[OWNER DECISION NEEDED: named person]`).
  - **Share 2 (`CUSTODIAN-B` — Pilot Role):** Registrar or Senior Academic Officer (`[OWNER DECISION NEEDED: named person]`).
  - **Share 3 (`CUSTODIAN-C` — Pilot Role):** Head of IT / Infrastructure (`[OWNER DECISION NEEDED: named person]`).
- **Offline Storage Rules:** Shares are generated on an offline machine, never stored in cloud storage, email, git, or on the same host, and sealed in tamper-evident numbered envelopes inside separate physical safes. Never place 2 shares in the same safe or under one custodian's physical control.
- **Recovery Ceremony:**
  1. Institute Admin + COE log an incident ticket / audit reason before initiating recovery.
  2. Any **2 of 3** custodians present their sealed envelopes in person and verify envelope seal numbers.
  3. Reconstruct the recovery secret in RAM on a clean offline console, execute restore (`scripts/restore_vault_check.py`) or key re-provisioning, verify integrity & counts, then **immediately rotate the recovered secret and split fresh 2-of-3 shares** so used shares cannot be silently reused later.
