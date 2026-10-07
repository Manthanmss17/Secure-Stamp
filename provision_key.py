"""
Module: provision_key.py
Project: SecureStamp - Zero-Trust Post-Quantum Ephemeral Exam Ecosystem
Role: Physical USB Pendrive Key Provisioning Engine.
      Detects removable storage devices, copies the master ML-KEM-768 secret key
      and metadata, performs read-back SHA-256 verification, and records
      tamper-evident audit events (local hash-chain + Supabase cloud).
"""

import os
import sys
import json
import shutil
import hashlib
import datetime
import subprocess
import logging
from typing import Any, Dict, List, Optional
import psutil
from dotenv import load_dotenv

import audit_log

# Enforce UTF-8 stdout encoding
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

load_dotenv()

logger = logging.getLogger("securestamp.provision_key")
if not logger.handlers:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(logging.Formatter("[%(asctime)s] [%(levelname)s] [PROVISION] %(message)s"))
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)

MASTER_KEYS_DIR = os.path.abspath("./keys")
MASTER_SECRET_KEY_PATH = os.path.join(MASTER_KEYS_DIR, "secret_key.json")
MASTER_PUBLIC_KEY_PATH = os.path.join(MASTER_KEYS_DIR, "public_key.json")


def is_test_mode() -> bool:
    """Returns True if PROVISION_TEST_MODE environment variable is active."""
    val = os.environ.get("PROVISION_TEST_MODE", "").strip().lower()
    return val in ["1", "true", "yes", "on"]


def get_canonical_key_id() -> str:
    """Derives a stable, non-secret key identifier from public_key.json."""
    if os.path.exists(MASTER_PUBLIC_KEY_PATH):
        try:
            with open(MASTER_PUBLIC_KEY_PATH, "rb") as f:
                h = hashlib.sha256(f.read()).hexdigest()
                return f"ML-KEM-768-{h[:12].upper()}"
        except Exception:
            pass
    return "ML-KEM-768-CANONICAL-KEY"


def _get_drive_serial_best_effort(drive_mount: str) -> str:
    """
    Best-effort volume serial extraction across platforms.
    Never raises an exception; returns 'serial_unavailable' if not queryable.
    """
    try:
        if sys.platform.startswith("win"):
            # Normalize drive root e.g. 'E:' -> 'E:\\'
            drive_clean = drive_mount.rstrip("\\/ ") + "\\"
            import ctypes
            kernel32 = ctypes.windll.kernel32
            vol_serial = ctypes.c_ulong()
            res = kernel32.GetVolumeInformationW(
                drive_clean,
                None, 0,
                ctypes.byref(vol_serial),
                None, None,
                None, 0
            )
            if res and vol_serial.value:
                return f"{vol_serial.value:08X}"

            # Subprocess fallback: vol X:
            drive_letter = drive_mount[0].upper()
            cmd = ["cmd", "/c", f"vol {drive_letter}:"]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=2)
            for line in proc.stdout.splitlines():
                if "Serial Number is" in line:
                    return line.split("Serial Number is")[-1].strip().replace("-", "")

        elif sys.platform.startswith("linux"):
            # lsblk -o NAME,SERIAL
            proc = subprocess.run(
                ["lsblk", "-no", "SERIAL", drive_mount],
                capture_output=True, text=True, timeout=2
            )
            if proc.returncode == 0 and proc.stdout.strip():
                return proc.stdout.strip().splitlines()[0]

    except Exception as e:
        logger.debug("Drive serial query note: %s", e)

    return "serial_unavailable"


def list_removable_drives() -> List[Dict[str, Any]]:
    """
    Discovers removable USB drives attached to the local workstation.
    Returns: list of {path, label, fstype, size_gb, serial, is_test_mode}.
    """
    results: List[Dict[str, Any]] = []

    # 1. Check if TEST_MODE is active -> expose simulated drive folder
    if is_test_mode():
        sim_dir = os.path.abspath("./test_drive_sim")
        os.makedirs(sim_dir, exist_ok=True)
        results.append({
            "path": sim_dir,
            "label": "SIMULATED_USB_STORAGE",
            "fstype": "SIM_DIR",
            "size_gb": 32.0,
            "serial": "SIM-SERIAL-777",
            "is_test_mode": True
        })

    # 2. Enumerate physical storage devices via psutil
    try:
        partitions = psutil.disk_partitions(all=True)
    except Exception as e:
        logger.error("Failed to query disk partitions: %s", e)
        return results

    system_drive = os.path.splitdrive(os.path.abspath(os.environ.get("SystemRoot", "C:\\")))[0].upper()
    project_drive = os.path.splitdrive(os.path.abspath("."))[0].upper()

    for p in partitions:
        mount = p.mountpoint
        opts = p.opts.lower()
        device = p.device

        # Skip system or project drive on Windows
        drive_letter = os.path.splitdrive(mount)[0].upper()
        if sys.platform.startswith("win"):
            if drive_letter in [system_drive, project_drive]:
                continue

            # Check removable flag via opts or GetDriveTypeW
            is_removable = "removable" in opts
            if not is_removable:
                try:
                    import ctypes
                    drive_root = mount.rstrip("\\/ ") + "\\"
                    # DRIVE_REMOVABLE = 2
                    is_removable = (ctypes.windll.kernel32.GetDriveTypeW(drive_root) == 2)
                except Exception:
                    pass

            if not is_removable:
                continue

        elif sys.platform.startswith("linux"):
            # Removable mounts typically live under /media or /run/media
            if not any(mount.startswith(m) for m in ["/media", "/run/media", "/mnt"]):
                continue

        # Get size
        size_gb = 0.0
        try:
            usage = psutil.disk_usage(mount)
            size_gb = round(usage.total / (1024 ** 3), 2)
        except Exception:
            pass

        label = os.path.basename(mount.rstrip("\\/")) or mount
        serial = _get_drive_serial_best_effort(mount)

        results.append({
            "path": mount,
            "label": label,
            "fstype": p.fstype or "FAT32",
            "size_gb": size_gb,
            "serial": serial,
            "is_test_mode": False
        })

    return results


def _assert_safe_target_path(target_path: str):
    """
    Safety check: Refuses to provision to the system drive, root mount,
    or the active project codebase directory.
    """
    abs_target = os.path.abspath(target_path).lower()
    abs_project = os.path.abspath(".").lower()
    abs_keys = MASTER_KEYS_DIR.lower()

    # System drive check
    if sys.platform.startswith("win"):
        sys_drive = os.path.splitdrive(os.environ.get("SystemRoot", "C:\\"))[0].lower() + "\\"
        target_drive = os.path.splitdrive(abs_target)[0].lower() + "\\"
        if not is_test_mode() and target_drive == sys_drive:
            raise PermissionError(
                f"SAFETY ABORT: Refusing to provision to primary system volume '{target_path}'!"
            )
    else:
        if not is_test_mode() and abs_target in ["/", "/root", "/home", "/etc"]:
            raise PermissionError(
                f"SAFETY ABORT: Refusing to provision to system directory '{target_path}'!"
            )

    # Refuse writing over current project workspace unless in explicit TEST_MODE sim directory
    if not is_test_mode() and (abs_target == abs_project or abs_target == abs_keys or abs_project.startswith(abs_target)):
        raise PermissionError(
            f"SAFETY ABORT: Refusing to write to the active project workspace directory '{target_path}'!"
        )


def provision_drive(drive_path: str, user_id: str = "COE-CHIEF") -> Dict[str, Any]:
    """
    Provisions a physical USB pendrive with the canonical ML-KEM-768 secret key:
    1. Safety check target path.
    2. Confirm master keys/secret_key.json exists.
    3. Copy keys/secret_key.json to <drive_path>/secret_key.json.
    4. Write <drive_path>/key_metadata.json.
    5. Read-back SHA-256 verification of both files against source data.
    6. Record event in local hash-chained audit log (audit_log.py).
    7. Record event in Supabase cloud 'events' table.
    8. Return sanitized event confirmation (NEVER key bytes).
    """
    if not os.path.exists(drive_path):
        raise FileNotFoundError(f"Selected target path '{drive_path}' does not exist or is unmounted.")

    _assert_safe_target_path(drive_path)

    # 1. Master Key Existence Check (NEVER MOVE OR REGENERATE)
    if not os.path.exists(MASTER_SECRET_KEY_PATH):
        raise FileNotFoundError(
            f"Master secret key missing at '{MASTER_SECRET_KEY_PATH}'! "
            "System cannot provision without canonical master key."
        )

    # 2. Compute source SHA-256 baseline
    with open(MASTER_SECRET_KEY_PATH, "rb") as f:
        source_sk_bytes = f.read()
    expected_sk_hash = hashlib.sha256(source_sk_bytes).hexdigest()

    key_id = get_canonical_key_id()
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    serial = _get_drive_serial_best_effort(drive_path)

    dest_sk_path = os.path.join(drive_path, "secret_key.json")
    dest_meta_path = os.path.join(drive_path, "key_metadata.json")

    # 3. COPY (NEVER MOVE) secret_key.json to drive
    shutil.copyfile(MASTER_SECRET_KEY_PATH, dest_sk_path)

    # 4. Write key_metadata.json to drive
    metadata = {
        "key_id": key_id,
        "algo": "ML-KEM-768",
        "provisioned_at": now_iso,
        "provisioned_by": user_id,
        "volume_serial": serial,
        "public_key_fingerprint": expected_sk_hash[:16]
    }
    meta_bytes = json.dumps(metadata, indent=2).encode("utf-8")
    expected_meta_hash = hashlib.sha256(meta_bytes).hexdigest()

    with open(dest_meta_path, "wb") as f:
        f.write(meta_bytes)

    # 5. READ-BACK SHA-256 VERIFICATION
    # Fails loudly if USB hardware dropped packets, had bad sectors, or corrupted
    with open(dest_sk_path, "rb") as f:
        readback_sk_bytes = f.read()
    readback_sk_hash = hashlib.sha256(readback_sk_bytes).hexdigest()

    if readback_sk_hash != expected_sk_hash:
        # Hardware corruption on write
        try:
            os.remove(dest_sk_path)
        except Exception:
            pass
        raise RuntimeError(
            f"FATAL: Read-back SHA-256 verification failed on drive '{drive_path}'! "
            f"Expected {expected_sk_hash}, read back {readback_sk_hash}. Provisioning ABORTED."
        )

    with open(dest_meta_path, "rb") as f:
        readback_meta_bytes = f.read()
    readback_meta_hash = hashlib.sha256(readback_meta_bytes).hexdigest()

    if readback_meta_hash != expected_meta_hash:
        raise RuntimeError(
            f"FATAL: Metadata read-back SHA-256 verification failed on drive '{drive_path}'!"
        )

    # Cleanup sensitive in-memory bytes
    del source_sk_bytes
    del readback_sk_bytes

    # 6. Append event to local hash-chained audit log
    event_payload = {
        "key_id": key_id,
        "key_serial": serial,
        "drive_path": drive_path,
        "provisioned_by": user_id,
        "verification": "SHA-256_VERIFIED_MATCH",
        "is_test_mode": is_test_mode()
    }
    audit_entry = audit_log.append_audit_event("KEY_PROVISIONED", event_payload)

    # 7. Cloud Audit Log: Insert into Supabase "events" table
    supabase_logged = False
    supabase_url = os.environ.get("SUPABASE_URL")
    supabase_key = os.environ.get("SUPABASE_SERVICE_KEY") or os.environ.get("SUPABASE_KEY")

    if supabase_url and supabase_key:
        try:
            from supabase import create_client
            sb = create_client(supabase_url, supabase_key)
            cloud_row = {
                "event": "KEY_PROVISIONED",
                "key_serial": serial,
                "qids": "[]",
                "location": f"127.0.0.1 ({user_id})",
                "paper_hash": key_id
            }
            sb.table("events").insert(cloud_row).execute()
            supabase_logged = True
            logger.info("Successfully recorded KEY_PROVISIONED event to Supabase cloud vault.")
        except Exception as e:
            logger.warning("Supabase cloud event logging skipped: %s", e)
    else:
        logger.info("Supabase credentials not configured; skipped cloud event logging.")

    logger.info(
        "Successfully provisioned physical key to '%s' | Serial: %s | Verif: OK | User: %s",
        drive_path, serial, user_id
    )

    return {
        "status": "SUCCESS",
        "event": "KEY_PROVISIONED",
        "key_id": key_id,
        "drive_path": drive_path,
        "key_serial": serial,
        "provisioned_by": user_id,
        "timestamp": now_iso,
        "sha256_verified": True,
        "local_audit_hash": audit_entry["entry_hash"],
        "supabase_logged": supabase_logged,
        "is_test_mode": is_test_mode(),
        "instruction": "Remove pendrive and store physically in high-security examination lockbox. Next step: insert this pendrive into the print node once and register its hardware serial (lsblk -o NAME,SERIAL).",
        "serial_note": "Desktop volume serial recorded above is AUDIT METADATA ONLY. Print node enforces physical hardware serial registered on the Pi."
    }
