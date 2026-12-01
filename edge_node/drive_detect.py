"""
edge_node/drive_detect.py
Hardware pendrive detection and volume serial extraction:
- Detects physical removable USB drives (Windows ctypes + psutil, Linux /media mounts)
- Captures hardware volume serial number
- Matches against ALLOWED_SERIALS environment configuration
- Highlights unknown serials prominently for first-time hardware registration flow
- Includes clearly-labeled dev fallback via EDGE_DRIVE_PATH env var
"""

import os
import sys
import ctypes
import subprocess
import logging
from typing import Any, Dict, List, Optional
import psutil

logger = logging.getLogger("edge_node.drive_detect")


def get_allowed_serials() -> List[str]:
    """Reads comma-separated allowed serials from environment."""
    raw = os.environ.get("ALLOWED_SERIALS", "")
    if not raw.strip():
        return []
    return [s.strip().upper() for s in raw.split(",") if s.strip()]


def get_drive_serial(mount_path: str) -> str:
    """
    Extracts the volume serial number of the drive.
    Windows: GetVolumeInformationW with subprocess vol X: fallback.
    Linux: lsblk -no SERIAL.
    """
    mount_clean = os.path.abspath(mount_path)

    if sys.platform.startswith("win"):
        try:
            drive_root = mount_clean.rstrip("\\/ ") + "\\"
            kernel32 = ctypes.windll.kernel32
            vol_serial = ctypes.c_ulong()
            res = kernel32.GetVolumeInformationW(
                drive_root,
                None, 0,
                ctypes.byref(vol_serial),
                None, None,
                None, 0
            )
            if res and vol_serial.value:
                return f"{vol_serial.value:08X}"

            # Subprocess fallback: vol X:
            drive_letter = drive_root[0].upper()
            cmd = ["cmd", "/c", f"vol {drive_letter}:"]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=2)
            for line in proc.stdout.splitlines():
                if "Serial Number is" in line:
                    return line.split("Serial Number is")[-1].strip().replace("-", "").upper()

        except Exception as e:
            logger.debug("Windows volume serial query note: %s", e)

    elif sys.platform.startswith("linux"):
        try:
            proc = subprocess.run(
                ["lsblk", "-no", "SERIAL", mount_clean],
                capture_output=True, text=True, timeout=2
            )
            if proc.returncode == 0 and proc.stdout.strip():
                return proc.stdout.strip().splitlines()[0].upper()
        except Exception as e:
            logger.debug("Linux lsblk serial query note: %s", e)

    return "SERIAL_UNAVAILABLE"


def find_removable_drive() -> Optional[Dict[str, Any]]:
    """
    Finds the first active removable USB drive or dev fallback directory.

    Detection order:
    1. Physical removable USB drive (default priority)
    2. EDGE_DRIVE_PATH environment variable (clearly labeled dev fallback)

    Returns:
        {
            "mount": str,
            "serial": str,
            "label": str,
            "fstype": str,
            "is_allowed": bool,
            "is_dev_fallback": bool
        }
        or None if no drive detected.
    """
    allowed_serials = get_allowed_serials()

    # 1. Physical drive detection via psutil
    try:
        partitions = psutil.disk_partitions(all=True)
    except Exception as e:
        logger.error("Failed to query disk partitions: %s", e)
        partitions = []

    system_drive = os.path.splitdrive(os.path.abspath(os.environ.get("SystemRoot", "C:\\")))[0].upper()

    for p in partitions:
        mount = p.mountpoint
        opts = p.opts.lower()
        drive_letter = os.path.splitdrive(mount)[0].upper()

        is_removable = False

        if sys.platform.startswith("win"):
            # Never scan system drive (C:)
            if drive_letter == system_drive:
                continue

            drive_root = mount.rstrip("\\/ ") + "\\"
            try:
                # DRIVE_REMOVABLE = 2
                drive_type = ctypes.windll.kernel32.GetDriveTypeW(drive_root)
                if drive_type == 2:
                    is_removable = True
            except Exception:
                pass

            if "removable" in opts:
                is_removable = True

        elif sys.platform.startswith("linux"):
            if any(mount.startswith(m) for m in ["/media", "/run/media", "/mnt"]):
                is_removable = True

        if is_removable and os.path.exists(mount):
            serial = get_drive_serial(mount).upper()
            label = os.path.basename(mount.rstrip("\\/")) or mount

            # Check if this drive contains SecureStamp keys/job
            has_secret_key = os.path.exists(os.path.join(mount, "secret_key.json"))
            has_print_job = os.path.exists(os.path.join(mount, "print_job.json"))

            # Allowed check: if ALLOWED_SERIALS is configured, verify serial match.
            # If ALLOWED_SERIALS is empty, allow with prominent registration prompt.
            is_allowed = (serial in allowed_serials) if allowed_serials else True

            return {
                "mount": mount,
                "serial": serial,
                "label": label,
                "fstype": p.fstype or "FAT32",
                "is_allowed": is_allowed,
                "is_dev_fallback": False,
                "has_secret_key": has_secret_key,
                "has_print_job": has_print_job
            }

    # 2. Dev Fallback: EDGE_DRIVE_PATH (clearly labeled for local simulation)
    dev_path = os.environ.get("EDGE_DRIVE_PATH", "").strip()
    if dev_path and os.path.exists(dev_path):
        abs_dev = os.path.abspath(dev_path)
        serial = get_drive_serial(abs_dev).upper()
        if serial == "SERIAL_UNAVAILABLE" or not serial:
            serial = "DEV-FALLBACK-SIM"

        is_allowed = (serial in allowed_serials) if allowed_serials else True

        return {
            "mount": abs_dev,
            "serial": serial,
            "label": "DEV_FALLBACK_SIM",
            "fstype": "SIM_DIR",
            "is_allowed": is_allowed,
            "is_dev_fallback": True,
            "has_secret_key": os.path.exists(os.path.join(abs_dev, "secret_key.json")),
            "has_print_job": os.path.exists(os.path.join(abs_dev, "print_job.json"))
        }

    return None


def print_unregistered_serial_banner(serial: str, mount: str):
    """Prints prominent registration prompt when an unauthorized pendrive is inserted."""
    print("\n" + "=" * 70)
    print("  🚨 [HARDWARE REGISTRATION REQUIRED] UNRECOGNIZED PENDRIVE DETECTED")
    print("=" * 70)
    print(f"  Observed Volume Serial:  {serial}")
    print(f"  Drive Mount Point:       {mount}")
    print("\n  To authorize this physical hardware pendrive:")
    print(f"  Add the following line to your .env configuration file:")
    print(f"    ALLOWED_SERIALS={serial}")
    print("=" * 70 + "\n")
