"""
edge_node/edge_main.py
Main entrypoint for SecureStamp Edge Node Print Station:
- Detects physical USB pendrive or dev fallback
- Enforces hardware serial whitelist (ALLOWED_SERIALS)
- Replay prevention: enforces one-time-use per (serial, job_id)
- Verifies HMAC-SHA256 signature of print_job.json BEFORE any vault access
- Samples questions from Supabase vault in RAM
- Decrypts questions in RAM using ML-KEM-768 secret key
- Builds formatted examination PDF
- Emits tamper-evident hash-chained audit events
"""

import os
import sys
import gc
import time
import argparse
import logging
from typing import Any, Dict, List, Optional
from dotenv import load_dotenv

# Configure stdout encoding on Windows
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

load_dotenv()

# Setup paths for isolated permitted imports
_edge_dir = os.path.dirname(os.path.abspath(__file__))
_root_dir = os.path.dirname(_edge_dir)

if _edge_dir not in sys.path:
    sys.path.insert(0, _edge_dir)
if _root_dir not in sys.path:
    sys.path.insert(0, _root_dir)

# Permitted imports
from encryption_engine import crypto_core
import audit_log
import job_spec

# Edge node internal modules
import drive_detect
import key_source
import job_verify
import selection
import paper_builder
import state
import status
import audit_emitter
import printer_health

logging.basicConfig(
    level=logging.INFO,
    format="[%(asctime)s] [%(levelname)s] [EDGE_NODE] %(message)s",
    datefmt="%H:%M:%S"
)
logger = logging.getLogger("edge_node.main")

try:
    printer_health.purge_printer_spooler()
except Exception:
    pass


def run_pipeline(drive_info: Dict[str, Any], interactive_otp: bool = False) -> bool:
    """
    Executes the complete edge node print pipeline for a detected drive.
    Returns True on success, False on rejection.
    """
    mount = drive_info["mount"]
    serial = drive_info["serial"]
    is_dev = drive_info.get("is_dev_fallback", False)

    status.status_info(f"Target storage detected: '{mount}' (Serial: {serial}) [Dev Fallback: {is_dev}]")

    # Host platform check (Windows/PC in-memory isolation)
    logger.info("Host platform: Windows PC (in-memory GC isolation).")

    # Step 1: Serial Whitelist Verification
    if not drive_info.get("is_allowed", False):
        drive_detect.print_unregistered_serial_banner(serial, mount)
        audit_emitter.emit_event(
            "DRIVE_UNAUTHORIZED",
            key_serial=serial,
            details={"mount": mount, "reason": "SERIAL_NOT_IN_ALLOWED_LIST"}
        )
        status.status_err(f"Unauthorized Drive Serial '{serial}'. Execution rejected.")
        return False

    # Step 2: Read & Verify Job Signature BEFORE vault access
    try:
        job = job_verify.load_and_verify_job(mount)
    except job_verify.JobVerificationError as jve:
        status.status_err(str(jve))
        audit_emitter.emit_event(
            "JOB_TAMPERED",
            key_serial=serial,
            details={"error": str(jve), "mount": mount}
        )
        return False

    job_id = job.get("job_id", "UNKNOWN_JOB")
    audit_emitter.emit_event("JOB_VERIFIED", key_serial=serial, job_id=job_id)

    # Step 3: Replay Prevention (One-time-use state check)
    if state.is_consumed(serial, job_id):
        status.status_err(
            f"REJECT_CONSUMED: Job '{job_id}' on drive '{serial}' has already been printed. "
            "Re-printing is prohibited. Use 'python -m edge_node.rearm' to rearm."
        )
        audit_emitter.emit_event(
            "REJECT_CONSUMED",
            key_serial=serial,
            job_id=job_id,
            details={"reason": "JOB_ALREADY_PRINTED"}
        )
        return False

    # Step 4: Key Acceptance Check
    try:
        sk_bytes = key_source.load_secret_key_from_drive(mount)
        audit_emitter.emit_event("KEY_ACCEPTED", key_serial=serial, job_id=job_id)
        status.status_info("ML-KEM-768 secret key accepted from physical drive.")
    except Exception as e:
        status.status_err(f"Failed to read secret key from drive: {e}")
        audit_emitter.emit_event(
            "KEY_REJECTED",
            key_serial=serial,
            job_id=job_id,
            details={"error": str(e)}
        )
        return False

    # Step 5: Optional OTP Gate
    otp_required = os.environ.get("OTP_REQUIRED", "0").strip() == "1"
    if otp_required or interactive_otp:
        print("\n" + "-" * 50)
        otp_input = input("Enter One-Time Authorization PIN (OTP): ").strip()
        print("-" * 50)
        expected_otp = os.environ.get("EDGE_OTP", "").strip()
        if not expected_otp or expected_otp == "1234" or otp_input != expected_otp:
            status.status_err("Invalid OTP code. Authentication rejected.")
            audit_emitter.emit_event(
                "OTP_REJECTED",
                key_serial=serial,
                job_id=job_id,
                details={"provided_otp": "***"}
            )
            key_source.purge_secret_key(sk_bytes)
            return False
        status.status_info("OTP authentication verified.")

    # Step 6: Select Questions from Live Vault
    active_bp = job.get("pattern_blueprint") or job.get("blueprint")
    if job.get("pattern_id") and not isinstance(active_bp, dict):
        logger.warning(
            "[BLUEPRINT WARN] Job %s specifies pattern_id='%s' but no blueprint object is attached; falling back to sections.",
            job_id, job.get("pattern_id"),
        )
    sections = (active_bp.get("sections") if isinstance(active_bp, dict) and active_bp.get("sections") else None) or job.get("sections", [])
    difficulty_quota = job.get("difficulty_quota")
    try:
        status.status_info(f"Connecting to vault and sampling {len(sections)} section(s)...")
        selected_records, selected_qids = selection.select_questions_from_vault(
            sections,
            difficulty_quota=difficulty_quota,
            key_serial=serial,
            job_id=job_id,
            emit_shortfall_audit=False,
        )
        audit_emitter.emit_event(
            "QUESTIONS_SELECTED",
            key_serial=serial,
            job_id=job_id,
            qids=selected_qids,
            details={"total_questions": len(selected_records)}
        )
        status.status_info(f"Selected {len(selected_records)} ciphertext question blocks from vault.")
    except selection.VaultShortfallError as vse:
        status.status_err(str(vse))
        audit_emitter.emit_event(
            "SHORTFALL_REJECTED",
            key_serial=serial,
            job_id=job_id,
            details={"error": str(vse)}
        )
        key_source.purge_secret_key(sk_bytes)
        return False
    except Exception as e:
        status.status_err(f"Vault communication failed: {e}")
        key_source.purge_secret_key(sk_bytes)
        return False

    # Step 7: Decrypt Questions IN RAM
    status.status_info("Decrypting question blocks in RAM (ML-KEM-768 + AES-256-GCM)...")
    decrypted_questions: List[Dict[str, Any]] = []

    try:
        for rec in selected_records:
            raw_pt = crypto_core.decrypt_question(rec, sk_bytes)
            pt_text, qt_tag = selection.unpack_decrypted_question_payload(raw_pt)
            decrypted_questions.append({
                "qid": rec.get("qid"),
                "text": pt_text,
                "question_type": qt_tag,
                "difficulty": rec.get("difficulty", "Medium"),
                "topic": rec.get("topic", "General"),
                "marks": 5
            })
    except Exception as e:
        err_detail = f"{type(e).__name__}: {e}" if str(e) else f"{type(e).__name__} (secret key on drive does not match vault encryption key or AAD/ciphertext mismatch)"
        status.status_err(f"Cryptographic decryption failed: {err_detail}")
        key_source.purge_secret_key(sk_bytes)
        return False
    finally:
        # Crucial security purge: wipe secret key bytes from memory
        key_source.purge_secret_key(sk_bytes)
        del sk_bytes
        gc.collect()

    status.status_info(f"Successfully decrypted {len(decrypted_questions)} questions in volatile memory.")

    # Step 8: Build PDF Examination Paper
    status.status_info("Generating official examination paper PDF...")
    try:
        pdf_path, paper_sha256 = paper_builder.build_exam_pdf(
            job, decrypted_questions, pattern_blueprint=active_bp
        )
        status.status_info(f"PDF compiled: {pdf_path} (SHA-256: {paper_sha256[:16]}...)")
    except Exception as e:
        status.status_err(f"PDF compilation failed: {e}")
        return False
    finally:
        # Purge plaintext question statements from memory
        del decrypted_questions
        gc.collect()

    # Step 9: Mark Consumed & Emit Completion Event
    state.mark_consumed(serial, job_id, paper_sha256=paper_sha256)
    audit_emitter.emit_event(
        "PRINT_OK",
        key_serial=serial,
        job_id=job_id,
        paper_sha256=paper_sha256,
        details={"pdf_path": os.path.basename(pdf_path), "layout": job.get("layout")}
    )

    status.status_ok(f"EXAM PAPER PRINT READY: {pdf_path}")
    print("\n" + "=" * 70)
    print(f"  🎉 SECURESTAMP PRINT JOB COMPLETE: {job_id}")
    print(f"  📄 PDF Document:      {os.path.abspath(pdf_path)}")
    print(f"  🔒 Paper SHA-256:     {paper_sha256}")
    print(f"  🗝️ USB Drive Serial:  {serial}")
    print("=" * 70 + "\n")

    # Automatically open PDF viewer on Windows desktop unless suppressed by EDGE_NO_OPEN_PDF=1
    try:
        if os.environ.get("EDGE_NO_OPEN_PDF", "0").strip() != "1":
            os.startfile(os.path.abspath(pdf_path))
    except Exception:
        pass

    return True


def main():
    parser = argparse.ArgumentParser(description="SecureStamp Zero-Trust Edge Node Station")
    parser.add_argument("--once", action="store_true", help="Perform single drive scan then exit")
    parser.add_argument("--interval", type=int, default=2, help="Watch loop polling interval in seconds (default: 2)")
    parser.add_argument("--otp", action="store_true", help="Force interactive OTP verification prompt")

    args = parser.parse_args()

    print("=" * 70)
    print("  PROJECT SECURESTAMP // EDGE PRINT NODE CONTROLLER")
    print("  Zero-Trust Post-Quantum Ephemeral Exam Decryption Station")
    print("=" * 70)

    # Initial check on signing key
    if not os.environ.get("JOB_SIGNING_KEY"):
        status.status_err("FATAL: JOB_SIGNING_KEY is not configured in .env. Execution halted.")
        sys.exit(1)

    allowed = drive_detect.get_allowed_serials()
    if allowed:
        status.status_info(f"Allowed hardware serials: {', '.join(allowed)}")
    else:
        status.status_warn("ALLOWED_SERIALS is empty. Any inserted drive will prompt registration.")

    if args.once:
        status.status_info("Running single scan (--once)...")
        drive = drive_detect.find_removable_drive()
        if not drive:
            status.status_warn("No removable storage drive detected on this workstation.")
            sys.exit(1)
        success = run_pipeline(drive, interactive_otp=args.otp)
        sys.exit(0 if success else 1)

    # Watch loop
    status.status_info(f"Entering continuous watch loop (polling every {args.interval}s)...")
    print("  [Insert USB pendrive to trigger automated print]\n")

    seen_drives = set()

    try:
        while True:
            drive = drive_detect.find_removable_drive()
            if drive:
                drive_key = f"{drive['mount']}:{drive['serial']}"
                if drive_key not in seen_drives:
                    seen_drives.add(drive_key)
                    run_pipeline(drive, interactive_otp=args.otp)
            else:
                # Clear seen drives when USB is removed
                seen_drives.clear()

            time.sleep(args.interval)

    except KeyboardInterrupt:
        print("\n[Edge Node stopped by user]")
        status.cleanup_status()


if __name__ == "__main__":
    main()
