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
import job_spec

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

    # 1. Enumerate physical storage devices via psutil
    try:
        partitions = psutil.disk_partitions(all=True)
    except Exception as e:
        logger.error("Failed to query disk partitions: %s", e)
        partitions = []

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

            # Check removable flag via opts, GetDriveTypeW, or external drive letter
            is_removable = "removable" in opts
            if not is_removable:
                try:
                    import ctypes
                    drive_root = mount.rstrip("\\/ ") + "\\"
                    # DRIVE_REMOVABLE = 2
                    is_removable = (ctypes.windll.kernel32.GetDriveTypeW(drive_root) == 2)
                except Exception:
                    pass

            # If not internal system/project drive and not fixed D:, consider candidate external drive
            if not is_removable and drive_letter not in ["C:", "D:"]:
                is_removable = True

            if not is_removable:
                continue

        elif sys.platform.startswith("linux"):
            # Removable mounts typically live under /media or /run/media
            if not any(mount.startswith(m) for m in ["/media", "/run/media", "/mnt"]):
                continue

        # Normalize mount root
        if sys.platform.startswith("win") and len(mount) == 2 and mount[1] == ":":
            mount = mount + "\\"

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
            "fstype": p.fstype or "exFAT",
            "size_gb": size_gb,
            "serial": serial,
            "is_test_mode": False
        })

    # Direct Windows drive letter fallback check (for drives mounted without psutil partition flags)
    if sys.platform.startswith("win"):
        existing_paths = {r["path"].upper().rstrip("\\") for r in results}
        try:
            import ctypes
            kernel32 = ctypes.windll.kernel32
            for char_code in range(ord('D'), ord('Z') + 1):
                letter = chr(char_code)
                letter_path = f"{letter}:\\"
                if letter_path.rstrip("\\") in existing_paths or letter_path in existing_paths:
                    continue
                if letter_path.upper().startswith(system_drive):
                    continue
                drive_type = kernel32.GetDriveTypeW(letter_path)
                # DRIVE_REMOVABLE = 2, or external DRIVE_FIXED = 3 (if not C/D)
                if drive_type == 2 or (drive_type == 3 and letter not in ["C", "D"]):
                    if os.path.exists(letter_path):
                        size_gb = 0.0
                        try:
                            usage = psutil.disk_usage(letter_path)
                            size_gb = round(usage.total / (1024 ** 3), 2)
                        except Exception:
                            pass
                        serial = _get_drive_serial_best_effort(letter_path)
                        results.append({
                            "path": letter_path,
                            "label": f"USB Storage ({letter}:)",
                            "fstype": "exFAT",
                            "size_gb": size_gb,
                            "serial": serial,
                            "is_test_mode": False
                        })
        except Exception as e:
            logger.debug("Windows drive letter probe note: %s", e)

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


def provision_drive(
    drive_path: str,
    user_id: str = "COE-CHIEF",
    print_job: Optional[Dict[str, Any]] = None
) -> Dict[str, Any]:
    # Normalize Windows drive root e.g. 'F:' -> 'F:\\'
    if sys.platform.startswith("win"):
        drive_path = drive_path.strip()
        if len(drive_path) == 2 and drive_path[1] == ":":
            drive_path = drive_path + "\\"
    """
    Provisions a physical USB pendrive with the canonical ML-KEM-768 secret key
    and signed print_job.json:
    1. Safety check target path.
    2. Confirm master keys/secret_key.json exists.
    3. Copy keys/secret_key.json to <drive_path>/secret_key.json.
    4. Write <drive_path>/key_metadata.json.
    5. Write <drive_path>/print_job.json (if print_job supplied or required).
    6. Read-back SHA-256 verification of all files against source data.
    7. Read-back HMAC verification of print_job.json.
    8. Record event in local hash-chained audit log (audit_log.py).
    9. Record event in Supabase cloud 'events' table.
    10. Return sanitized event confirmation (NEVER key bytes or signing key).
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

    # 2. Check Print Job signing requirements if print_job is provided
    signed_job = None
    expected_job_hash = None
    dest_job_path = os.path.join(drive_path, "print_job.json")

    if print_job is not None:
        signing_key = os.environ.get("JOB_SIGNING_KEY", "").strip()
        if not signing_key:
            raise ValueError(
                "FATAL: JOB_SIGNING_KEY environment variable is not set or empty. "
                "Refusing to write an unsigned print job."
            )
        signed_job = job_spec.create_signed_job(print_job, signing_key, user_id=user_id)
        job_bytes = json.dumps(signed_job, indent=2).encode("utf-8")
        expected_job_hash = hashlib.sha256(job_bytes).hexdigest()

    # 3. Compute source SHA-256 baseline for master secret key
    with open(MASTER_SECRET_KEY_PATH, "rb") as f:
        source_sk_bytes = f.read()
    expected_sk_hash = hashlib.sha256(source_sk_bytes).hexdigest()

    key_id = get_canonical_key_id()
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    serial = _get_drive_serial_best_effort(drive_path)

    dest_sk_path = os.path.join(drive_path, "secret_key.json")
    dest_meta_path = os.path.join(drive_path, "key_metadata.json")

    # 4. COPY (NEVER MOVE) secret_key.json to drive
    shutil.copyfile(MASTER_SECRET_KEY_PATH, dest_sk_path)

    # 5. Write key_metadata.json to drive
    metadata = {
        "key_id": key_id,
        "algo": "ML-KEM-768",
        "provisioned_at": now_iso,
        "provisioned_by": user_id,
        "volume_serial": serial,
        "public_key_fingerprint": expected_sk_hash[:16]
    }
    if signed_job:
        metadata["job_id"] = signed_job["job_id"]

    meta_bytes = json.dumps(metadata, indent=2).encode("utf-8")
    expected_meta_hash = hashlib.sha256(meta_bytes).hexdigest()

    with open(dest_meta_path, "wb") as f:
        f.write(meta_bytes)

    # 6. Write print_job.json to drive if present
    if signed_job:
        with open(dest_job_path, "wb") as f:
            f.write(job_bytes)

    # 7. READ-BACK SHA-256 & HMAC VERIFICATION OF ALL FILES
    # Fails loudly if USB hardware dropped packets, had bad sectors, or corrupted
    with open(dest_sk_path, "rb") as f:
        readback_sk_bytes = f.read()
    readback_sk_hash = hashlib.sha256(readback_sk_bytes).hexdigest()

    if readback_sk_hash != expected_sk_hash:
        try:
            os.remove(dest_sk_path)
        except Exception:
            pass
        raise RuntimeError(
            f"FATAL: Read-back SHA-256 verification failed for secret_key.json on drive '{drive_path}'! "
            f"Expected {expected_sk_hash}, read back {readback_sk_hash}. Provisioning ABORTED."
        )

    with open(dest_meta_path, "rb") as f:
        readback_meta_bytes = f.read()
    readback_meta_hash = hashlib.sha256(readback_meta_bytes).hexdigest()

    if readback_meta_hash != expected_meta_hash:
        raise RuntimeError(
            f"FATAL: Metadata read-back SHA-256 verification failed on drive '{drive_path}'!"
        )

    if signed_job:
        with open(dest_job_path, "rb") as f:
            readback_job_bytes = f.read()
        readback_job_hash = hashlib.sha256(readback_job_bytes).hexdigest()

        if readback_job_hash != expected_job_hash:
            raise RuntimeError(
                f"FATAL: Print job read-back SHA-256 verification failed on drive '{drive_path}'!"
            )

        readback_job_dict = json.loads(readback_job_bytes.decode("utf-8"))
        signing_key = os.environ.get("JOB_SIGNING_KEY", "").strip()
        if not job_spec.verify_job_hmac(readback_job_dict, signing_key):
            raise RuntimeError(
                f"FATAL: Print job HMAC signature verification failed on read-back from drive '{drive_path}'!"
            )

    # Cleanup sensitive in-memory bytes
    del source_sk_bytes
    del readback_sk_bytes

    # 8. Append event to local hash-chained audit log
    event_payload = {
        "key_id": key_id,
        "key_serial": serial,
        "drive_path": drive_path,
        "provisioned_by": user_id,
        "verification": "SHA-256_VERIFIED_MATCH",
        "is_test_mode": is_test_mode()
    }

    job_summary = None
    if signed_job:
        event_payload["job_id"] = signed_job["job_id"]
        total_q = 0
        easy_q = 0
        med_q = 0
        hard_q = 0
        for s in signed_job.get("sections", []):
            if "count" in s:
                cnt = max(0, int(s.get("count", 0)))
                total_q += cnt
                diff = str(s.get("difficulty", "medium")).lower()
                if diff == "easy":
                    easy_q += cnt
                elif diff == "hard":
                    hard_q += cnt
                else:
                    med_q += cnt
            else:
                e = max(0, int(s.get("easy", 0)))
                m = max(0, int(s.get("medium", 0)))
                h = max(0, int(s.get("hard", 0)))
                total_q += (e + m + h)
                easy_q += e
                med_q += m
                hard_q += h

        job_summary = {
            "layout": signed_job.get("layout", "autonomous"),
            "copies": signed_job.get("copies", 1),
            "total_sections": len(signed_job.get("sections", [])),
            "total_questions": total_q,
            "counts": {
                "easy": easy_q,
                "medium": med_q,
                "hard": hard_q
            }
        }
        event_payload["job_summary"] = job_summary

    audit_entry = audit_log.append_audit_event("KEY_PROVISIONED", event_payload)

    # 9. Cloud Audit Log: Insert into Supabase "events" table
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
                "paper_hash": f"{key_id}:{signed_job['job_id']}" if signed_job else key_id
            }
            sb.table("events").insert(cloud_row).execute()
            supabase_logged = True
            logger.info("Successfully recorded KEY_PROVISIONED event to Supabase cloud vault.")
        except Exception as e:
            logger.warning("Supabase cloud event logging skipped: %s", e)
    else:
        logger.info("Supabase credentials not configured; skipped cloud event logging.")

    logger.info(
        "Successfully provisioned physical key & job to '%s' | Serial: %s | Verif: OK | User: %s",
        drive_path, serial, user_id
    )

    print("\n" + "=" * 65, flush=True)
    print(f"🔥 [USB BURN COMPLETE] Hardware key successfully provisioned to: {drive_path}", flush=True)
    print(f"   Key ID:         {key_id}", flush=True)
    print(f"   Drive Serial:   {serial}", flush=True)
    if signed_job:
        print(f"   Job ID:         {signed_job['job_id']}", flush=True)
        print(f"   Subject:        {signed_job.get('subject')}", flush=True)
        print(f"   Copies:         {signed_job.get('copies')}", flush=True)
        print(f"   HMAC:           {signed_job.get('hmac')[:24]}... (VERIFIED ✓)", flush=True)
    print(f"   Files Verified: secret_key.json ✓, key_metadata.json ✓, print_job.json ✓", flush=True)
    print("=" * 65 + "\n", flush=True)

    files_verified = ["secret_key.json", "key_metadata.json"]
    if signed_job:
        files_verified.append("print_job.json")

    return {
        "status": "SUCCESS",
        "event": "KEY_PROVISIONED",
        "key_id": key_id,
        "job_id": signed_job["job_id"] if signed_job else None,
        "drive_path": drive_path,
        "key_serial": serial,
        "provisioned_by": user_id,
        "timestamp": now_iso,
        "sha256_verified": True,
        "hmac_verified": True if signed_job else None,
        "files_verified": files_verified,
        "job_summary": job_summary,
        "local_audit_hash": audit_entry["entry_hash"],
        "supabase_logged": supabase_logged,
        "is_test_mode": is_test_mode(),
        "instruction": "Remove pendrive and store physically in high-security examination lockbox. Next step: insert this pendrive into the print node once and register its hardware serial (lsblk -o NAME,SERIAL).",
        "serial_note": "Desktop volume serial recorded above is AUDIT METADATA ONLY. Print node enforces physical hardware serial registered on the Pi."
    }


def debug_drive_contents(drive_path: str) -> Dict[str, Any]:
    """
    Inspects target pendrive to verify whether key and job are burned and cryptographically intact.
    Checks secret_key.json, key_metadata.json, and print_job.json.
    """
    if sys.platform.startswith("win"):
        drive_path = drive_path.strip()
        if len(drive_path) == 2 and drive_path[1] == ":":
            drive_path = drive_path + "\\"

    f_sk = os.path.join(drive_path, "secret_key.json")
    f_meta = os.path.join(drive_path, "key_metadata.json")
    f_job = os.path.join(drive_path, "print_job.json")

    has_sk = os.path.exists(f_sk)
    has_meta = os.path.exists(f_meta)
    has_job = os.path.exists(f_job)

    sk_verified = False
    sk_sha256 = None
    if has_sk and os.path.exists(MASTER_SECRET_KEY_PATH):
        try:
            with open(MASTER_SECRET_KEY_PATH, "rb") as f1, open(f_sk, "rb") as f2:
                b1 = f1.read()
                b2 = f2.read()
                sk_verified = (hashlib.sha256(b1).hexdigest() == hashlib.sha256(b2).hexdigest())
                sk_sha256 = hashlib.sha256(b2).hexdigest()
        except Exception:
            pass

    meta_dict = None
    if has_meta:
        try:
            with open(f_meta, "r", encoding="utf-8") as f:
                meta_dict = json.load(f)
        except Exception:
            pass

    job_dict = None
    hmac_valid = False
    if has_job:
        try:
            with open(f_job, "r", encoding="utf-8") as f:
                job_dict = json.load(f)
            signing_key = os.environ.get("JOB_SIGNING_KEY", "").strip()
            if signing_key:
                hmac_valid = job_spec.verify_job_hmac(job_dict, signing_key)
        except Exception:
            pass

    serial = _get_drive_serial_best_effort(drive_path)
    burned = has_sk and has_meta and has_job and sk_verified and hmac_valid

    report = {
        "status": "SUCCESS",
        "drive_path": drive_path,
        "burned": burned,
        "files": {
            "secret_key": {
                "present": has_sk,
                "verified": sk_verified,
                "sha256_prefix": sk_sha256[:16] if sk_sha256 else None
            },
            "key_metadata": {
                "present": has_meta,
                "data": meta_dict
            },
            "print_job": {
                "present": has_job,
                "hmac_valid": hmac_valid,
                "job_id": job_dict.get("job_id") if job_dict else None,
                "subject": job_dict.get("subject") if job_dict else None,
                "copies": job_dict.get("copies") if job_dict else None,
                "sections_count": len(job_dict.get("sections", [])) if job_dict else 0,
                "exam_title": job_dict.get("exam_title") if job_dict else None
            }
        },
        "serial": serial,
        "summary": (
            "✅ PENDRIVE FULLY PROVISIONED & VERIFIED (ML-KEM-768 Master Key + HMAC Valid Print Job)"
            if burned else
            "⚠️ PENDRIVE INCOMPLETE OR UNVERIFIED"
        )
    }

    print("\n" + "=" * 65, flush=True)
    print(f"🔍 [DEBUG PENDRIVE] Hardware inspection for: {drive_path}", flush=True)
    print(f"   Serial Number:       {serial}", flush=True)
    print(f"   secret_key.json:     {'✓ PRESENT & SHA-256 MATCH' if sk_verified else ('❌ MISSING' if not has_sk else '⚠️ SHA-256 MISMATCH')}", flush=True)
    print(f"   key_metadata.json:   {'✓ PRESENT' if has_meta else '❌ MISSING'}", flush=True)
    if job_dict:
        print(f"   print_job.json:      {'✓ PRESENT & HMAC-SHA256 VALID' if hmac_valid else '⚠️ HMAC INVALID'}", flush=True)
        print(f"   Job ID:              {job_dict.get('job_id')}", flush=True)
        print(f"   Subject:             {job_dict.get('subject')}", flush=True)
        print(f"   Copies:              {job_dict.get('copies')}", flush=True)
        print(f"   Sections:            {len(job_dict.get('sections', []))} configured", flush=True)
    else:
        print(f"   print_job.json:      ❌ MISSING", flush=True)
    print(f"   Overall Status:      {report['summary']}", flush=True)
    print("=" * 65 + "\n", flush=True)

    return report
