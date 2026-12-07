# SecureStamp Edge Node Print Station

Standalone Zero-Trust Ephemeral Exam Decryption & Printing Engine for Windows/PC.

---

## Architecture & Security Model
1. **Compromised Vault Assumption**: The central vault (Supabase `questions` table) contains **ciphertext only**.
2. **Volatile Decryption (Zero Disk Footprint)**: The Post-Quantum **ML-KEM-768** secret key is read directly from the physical USB drive into volatile RAM. Plaintext question text and derived AES keys are never written to disk.
3. **One-Time-Use Replay Protection**: Each `(drive_serial, job_id)` pair is recorded in `edge_state/state.json`. Any attempt to re-print the same pendrive triggers a hard `REJECT_CONSUMED` error.
4. **Tamper-Evident HMAC Verification**: The `print_job.json` on the pendrive is cryptographically signed with HMAC-SHA256 (`JOB_SIGNING_KEY`). Any modification of sections, counts, layout, or metadata halts execution before vault queries occur.

---

## Quickstart Runbook (Windows/PC)

```powershell
# 1. Provision a pendrive in the web UI at http://localhost:5173 (Edge Print Node)
# 2. Insert the provisioned USB pendrive into this machine
# 3. Verify .env contains your JOB_SIGNING_KEY and Supabase credentials
# 4. Run the comprehensive self-test suite:
python edge_node/edge_selftest.py

# 5. Run single execution mode (--once):
python edge_node/edge_main.py --once

# 6. Or run the continuous 2-second watch loop:
python edge_node/edge_main.py

# 7. Generated exam paper PDF will open automatically from ./out/<job_id>.pdf
# 8. To rearm a consumed pendrive for testing:
python edge_node/rearm.py --list
python edge_node/rearm.py
```

---

## Configuration (`.env`)

```ini
# Supabase Vault (Anon key is sufficient — read ciphertext & insert events)
SUPABASE_URL=https://<your-project>.supabase.co
SUPABASE_ANON_KEY=<your-anon-key>

# Shared Cryptographic Secret (Must match Admin Station)
JOB_SIGNING_KEY=<32-character-or-longer-secret-key>

# Hardware Security Whitelist (Comma-separated volume serials)
ALLOWED_SERIALS=32EACE9F,SIM-SERIAL-777

# Optional Security Gates
OTP_REQUIRED=0
ADMIN_PASSWORD=1234

# Dev Fallback (Only used if no physical USB is attached)
# EDGE_DRIVE_PATH=./test_drive_sim
```

---

## First-Time Hardware Registration Flow
1. Insert an unwhitelisted pendrive and run:
   ```powershell
   python edge_node/edge_main.py --once
   ```
2. The terminal displays a prominent alert:
   ```text
   ======================================================================
     🚨 [HARDWARE REGISTRATION REQUIRED] UNRECOGNIZED PENDRIVE DETECTED
   ======================================================================
     Observed Volume Serial:  4A2C9F10
     Drive Mount Point:       E:\
     To authorize: Add '4A2C9F10' to ALLOWED_SERIALS in .env
   ======================================================================
   ```
3. Add the observed Windows volume serial to `ALLOWED_SERIALS` in `.env` (you can also check it with `vol E:` in Command Prompt) to authorize the hardware.

---

## Windows/PC Printing Output
- Decrypted questions reside strictly in volatile process memory and are compiled into an A4 examination PDF at `./out/<job_id>.pdf`.
- On Windows, the compiled PDF opens automatically via `os.startfile` for immediate printing, and sensitive key buffers are purged via `gc.collect()`.
