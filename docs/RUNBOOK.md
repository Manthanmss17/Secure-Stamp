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
2. **Windows Print Station PC (`x64`) — Verified Local Build Procedure (D5):**
   - **Prerequisites & exact verified toolchain versions:**
     - `git` (`2.56.1.windows.2`), `cmake` (`4.4.4`), Visual Studio 2022 Build Tools (`vcvars64.bat`, `MSVC 19.44.35230.0` / `cl.exe 14.44.35207`, Windows SDK `10.0.26100.0`), Python `3.12.5`.
   - **Verified source tarballs & SHA-256 digests:**
     - `liboqs` `0.12.0`: `https://github.com/open-quantum-safe/liboqs/archive/refs/tags/0.12.0.tar.gz` — SHA-256 `df999915204eb1eba311d89e83d1edd3a514d5a07374745d6a9e5b2dd0d59c08`
     - `liboqs-python` `0.12.0`: `https://github.com/open-quantum-safe/liboqs-python/archive/refs/tags/0.12.0.tar.gz` — SHA-256 `9a92e781800a3a3ea83a2ccfb4f81211cacd38f34b98b40df59f2023494102d6`
   - **Build, install, and verify commands:**
     ```powershell
     # 1. Verify tarballs
     (Get-FileHash liboqs-0.12.0.tar.gz -Algorithm SHA256).Hash
     (Get-FileHash liboqs-python-0.12.0.tar.gz -Algorithm SHA256).Hash

     # 2. Extract and compile shared oqs.dll via Visual Studio 2022 x64 Build Tools
     tar -xzf liboqs-0.12.0.tar.gz -C C:\build\liboqs-src --strip-components=1
     cmd /c "`"C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat`" && cmake -S C:\build\liboqs-src -B C:\build\liboqs-build -G `"Visual Studio 17 2022`" -A x64 -DBUILD_SHARED_LIBS=ON -DOQS_DIST_BUILD=ON -DOQS_BUILD_ONLY_LIB=ON -DOQS_USE_OPENSSL=OFF -DCMAKE_WINDOWS_EXPORT_ALL_SYMBOLS=TRUE -DCMAKE_INSTALL_PREFIX=C:\opt\liboqs && cmake --build C:\build\liboqs-build --config Release --parallel && cmake --install C:\build\liboqs-build --config Release --prefix C:\opt\liboqs"

     # 3. Install liboqs-python into station venv (after requirements.lock.txt)
     .venv\Scripts\python.exe -m pip install --no-deps liboqs-python-0.12.0.tar.gz

     # 4. Point station environment at C:\opt\liboqs (loader checks <OQS_INSTALL_PATH>\bin\oqs.dll)
     $env:OQS_INSTALL_PATH = "C:\opt\liboqs"
     # (Optional fallback if not using OQS_INSTALL_PATH: add C:\opt\liboqs\bin to system PATH)

     # 5. Verify production-default boot self-test (with SECURESTAMP_ENV unset)
     .venv\Scripts\python.exe -c "import oqs, encryption_engine.crypto_core as cc; print(oqs.oqs_version()); print(cc.mlkem_boot_self_test())"
     ```
   - **Verified output & harmless build notes:** Produces `C:\opt\liboqs\bin\oqs.dll` (`2,613,248` bytes), `oqs.oqs_version() == '0.12.0'`, and `{'status': 'PASS', 'backend': 'liboqs', 'constant_time': True, 'kat_passed': True, 'env': 'unset', 'pk_len': 1184, 'ct_len': 1088}`. During MSVC compilation, `CMake Warning (policy) CMP0194` and `cl : command line warning D9002: ignoring unknown option '-maes' / '-mssse3'` are expected GCC-flag noise and do not fail the build. Confirm `[BOOT] ML-KEM-768 self-test PASS backend=liboqs constant_time=True kat=PASS` in station startup logs.
3. **Full Multi-Platform Hash Lockfile Generation (Online CI / Release Machine):**
   ```bash
   pip install pip-tools
   pip-compile --generate-hashes --output-file=requirements.lock.txt requirements.txt
   pip install --require-hashes -r requirements.lock.txt
   ```
