# SecureStamp Incident & Operations Runbook

## 1. Emergency Print Freeze (Immediate Fleet Halting)

**When to use:** Suspected exam leak, compromised print station, stolen printer, or anomaly in forensic trace / watchtower alerts.

1. **Activate Freeze (Institute Admin Portal or API):**
   - Portal: `Institute Admin` -> `Governance Watchtower` -> **Enable Emergency Print Freeze** (requires Institute Admin password re-verification and audit reason).
   - API: `POST /api/v1/institute-admin/emergency-freeze` with `{"enabled": true, "password": "...", "reason": "Incident #..."}`.
2. **Expected System Behavior:**
   - All `/api/v1/operator/jobs/{job_id}/{print,resume,reprint-jammed}` and offline cached station actions fail closed with **HTTP `423 Locked`**.
   - Action is written to both local JSONL and `public.audit_logs` as `EMERGENCY_FREEZE_ENABLED`.
3. **Recovery / Unfreeze:**
   - Only after root cause is resolved and compromised keys/users are rotated, repeat `emergency-freeze` with `enabled: false` and closing incident reference.

---

## 2. Print Operator Lockout & Exclusive Reactivation

- Three workspace violations (`/api/v1/operator/security-violation`, persisted in SQLite/Supabase across restarts) automatically lock the operator (`locked_until` / `is_active` strike lockout).
- **COE accounts are blocked (`HTTP 403`)** from unlocking struck-out Print Operators to preserve separation of duties.
- **To Reactivate:**
  1. Investigate the violation telemetry (`audit_logs` & `operator_violation_state`).
  2. In `Institute Admin` portal -> **Reactivate Operator** (`POST /api/v1/institute-admin/operators/{username}/reactivate`).
  3. Force session logout (`POST /api/v1/institute-admin/users/{username}/force-logout` bumping `token_version`) if credential compromise is suspected.

---

## 3. Master Key Rotation & D1(B) Multi-Recipient Vault Migration

> Perform after retiring any legacy single-key backups, USB drives, or on scheduled key rotation.

1. **Dry-Run Verification (No DB mutations):**
   ```powershell
   .\.venv\Scripts\python.exe scripts/rotate_and_migrate_d1b.py --vault-db ./vault.db --dry-run
   ```
2. **Execute Resumable Migration:**
   ```powershell
   .\.venv\Scripts\python.exe scripts/rotate_and_migrate_d1b.py --vault-db ./vault.db --execute
   ```
   - Wraps existing vault question DEKs per active station public key under D1(B) (`recipient_envelopes`), verifies record counts and canonical AAD v2 decryption roundtrip, and invalidates legacy wrapped master-key bundles.
3. **Burned Dev Secret History Remediation (Manual Owner Action):**
   - Historical commits pre-Wave 0 contain the retired dev fallback string (`4` commits detected via `git log -S`).
   - Rotate `SESSION_TOKEN_SECRET`, `JOB_SIGNING_KEY`, `AUDIT_SIGNING_KEY`, and `FINGERPRINT_HMAC_SECRET` in production secret stores immediately, and coordinate a force-pushed `git filter-repo` history scrub with all collaborators if historical cleanup is desired.

---

## 4. Audit Trail Verification (Local & Cloud)

- **API Verification:**
  ```http
  GET /api/v1/institute-admin/audit-logs/verify
  ```
  Verifies:
  1. Local JSONL sequential `prev_hash`, `entry_hash`, and HMAC signature (`AUDIT_SIGNING_KEY`).
  2. `.head.json` monotonic sequence/hash anchor (detecting silent tail truncation).
  3. Supabase `public.audit_logs` chain continuity.
- **Offline Station Queue Check:**
  Verify `edge_audit_queue.jsonl` (if present under `%LOCALAPPDATA%` or `EDGE_AUDIT_QUEUE_FILE`) is empty once cloud connectivity is restored (`station_agent.audit_emitter.flush_offline_queue()`).

---

## 5. Lost, Stolen, or Compromised Printer / Print Station Procedure

1. **Immediate Halt:** Activate **Emergency Print Freeze** (`Section 1`).
2. **Revoke Identity & Keys:**
   - Deactivate the assigned operator (`is_active = false`) and revoke active tokens (`token_version += 1`).
   - Delete the compromised station's public key record from `station_keys` and re-run `scripts/rotate_and_migrate_d1b.py` so future/re-wrapped ciphertexts exclude the compromised station.
3. **Printer Forensics & Erasure:**
   - If a network printer is retired, stolen, or sent for RMA: perform cryptographic NVRAM/HDD overwrite wipe, inspect EWS job history logs if intact, and rotate any static SNMPv3/TLS device certificates.
4. **Incident Report & Audit Archive:** Export tamper-evident CSV/JSON audit logs via `/api/v1/institute-admin/audit-logs/export` and archive forensic traces.

---

## 6. Abnormal Crash / Power Cut on Print Station

- On restart, `station_agent/wal_journal.py` scans `station_wal.jsonl` for `BEGIN` records lacking `COMMIT` or `ABORT`.
- Any subsequent print attempt raises `CrashRecoveryReverificationRequired` and refuses execution until the Print Operator physically verifies the printed paper stack count, records the reconciliation via `mark_operator_reverified(op_id, operator_username)`, and resumes safely from `copies_confirmed + 1` via server job state.

---

## 7. Production Audited ML-KEM-768 Installation (`liboqs` + `liboqs-python`)

Production mode (`SECURESTAMP_ENV=production` or **unset**) fails closed at startup unless `liboqs` and `liboqs-python` are installed (`encryption_engine/crypto_core.py:mlkem_boot_self_test`).

1. **Debian / Cloud Docker Image (`deploy/Dockerfile`):**
   - Pin Open Quantum Safe `liboqs` release tag **`0.12.0`** and Python wrapper **`liboqs-python==0.12.0`**.
   - Before deploying, download the `0.12.0.tar.gz` release archive online, compute and record its SHA-256 (`sha256sum liboqs-0.12.0.tar.gz`), and verify that digest in your Dockerfile / CI build:
     ```dockerfile
     RUN curl -fsSL -o /tmp/liboqs.tar.gz \
           https://github.com/open-quantum-safe/liboqs/archive/refs/tags/0.12.0.tar.gz \
      && echo "<RECORDED_LIBOQS_0_12_0_SHA256>  /tmp/liboqs.tar.gz" | sha256sum -c - \
      && cmake -S /tmp/liboqs -B /tmp/liboqs-build -DBUILD_SHARED_LIBS=ON -DOQS_DIST_BUILD=ON \
      && cmake --build /tmp/liboqs-build --parallel \
      && cmake --install /tmp/liboqs-build \
      && ldconfig \
      && pip install --no-cache-dir liboqs-python==0.12.0
     ```
2. **Windows Print Station PC (`x64`):**
   - Build `liboqs` tag **`0.12.0`** with MSVC + CMake (`-DBUILD_SHARED_LIBS=ON -DOQS_DIST_BUILD=ON`) after verifying `(Get-FileHash liboqs-0.12.0.tar.gz -Algorithm SHA256).Hash` against your release-pinned digest, install `oqs.dll` into the station `.venv\Scripts` (or add its `bin` folder to `OQS_INSTALL_PATH`), and install `liboqs-python==0.12.0`.
   - Confirm active backend on boot: look for `[BOOT] ML-KEM-768 self-test PASS backend=liboqs constant_time=True kat=PASS` in startup logs.
3. **Full Multi-Platform Hash Lockfile Generation (Online CI / Release Machine):**
   ```bash
   pip install pip-tools
   pip-compile --generate-hashes --output-file=requirements.lock.txt requirements.txt
   pip install --require-hashes -r requirements.lock.txt
   ```
