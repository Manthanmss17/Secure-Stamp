# SecureStamp Edge Node Print Station

Standalone Zero-Trust Ephemeral Exam Decryption & Physical Printing Engine.

---

## Architecture & Security Model
1. **Compromised Vault Assumption**: The central vault (Supabase `questions` table) contains **ciphertext only**.
2. **Volatile Decryption (Zero Disk Footprint)**: The Post-Quantum **ML-KEM-768** secret key is read directly from the physical USB drive into volatile RAM. Plaintext question text and derived AES keys are never written to disk.
3. **One-Time-Use Replay Protection**: Each `(drive_serial, job_id)` pair is recorded in `edge_state/state.json`. Any attempt to re-print the same pendrive triggers a hard `REJECT_CONSUMED` error.
4. **Tamper-Evident HMAC Verification**: The `print_job.json` on the pendrive is cryptographically signed with HMAC-SHA256 (`JOB_SIGNING_KEY`). Any modification of sections, counts, layout, or metadata halts execution before vault queries occur.

---

## 10-Line Quickstart Runbook (Windows Today)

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
EDGE_PLATFORM=pc

# Dev Fallback (Only used if no physical USB is attached)
# EDGE_DRIVE_PATH=./test_drive_sim
```

---

## First-Time Hardware Registration Flow
1. Insert an unwhitelisted pendrive and run:
   ```bash
   python edge_node/edge_main.py --once
   ```
2. The terminal displays a prominent alert:
   ```
   ======================================================================
     🚨 [HARDWARE REGISTRATION REQUIRED] UNRECOGNIZED PENDRIVE DETECTED
   ======================================================================
     Observed Volume Serial:  4A2C-9F10
     Drive Mount Point:       E:\
     To authorize: Add '4A2C-9F10' to ALLOWED_SERIALS in .env
   ======================================================================
   ```
3. Add the observed serial to `ALLOWED_SERIALS` in `.env` to authorize the hardware.

---

## Raspberry Pi Zero 2W / 4 / 5 Deployment (Tomorrow)

### 1. In-Memory tmpfs Sandbox (RAM Disk)
On the Pi, ensure volatile operations occur strictly in RAM:
```bash
sudo mkdir -p /tmp/securestamp_ram
sudo mount -t tmpfs -o size=64M,mode=0700 tmpfs /tmp/securestamp_ram
export EDGE_TMP=/tmp/securestamp_ram
```

### 2. CUPS Thermal Printer Configuration
List and configure the default thermal receipt / A4 printer:
```bash
lpstat -p -d
# Set default printer
sudo lpoptions -d POS58_Thermal_Printer
```
CUPS will print the generated PDF automatically:
```bash
lp -d POS58_Thermal_Printer ./out/<job_id>.pdf
```

### 3. Identify Physical Drive Serial on Linux
```bash
lsblk -o NAME,SERIAL,MOUNTPOINT
# Copy the serial (e.g. 07072E2F) into ALLOWED_SERIALS
```

### 4. udev Automated Execution on Insertion (`/etc/udev/rules.d/99-securestamp.rules`)
```udev
ACTION=="add", SUBSYSTEMS=="usb", KERNEL=="sd[a-z][0-9]", RUN+="/usr/bin/systemctl start securestamp-print.service"
```
