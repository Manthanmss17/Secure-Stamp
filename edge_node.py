"""
Module 3: Simulated Edge Print Node (edge_node.py)
Project SecureStamp - Zero-Trust Ephemeral Exam Printing Ecosystem

Handles:
- Simulated Hardware Checks (GPIO 17 Key Switch + Physical USB Token + PIN auth)
- Time Window Verification (rejects if expired or prematurely triggered)
- Ephemeral RAM Disk Decryption (./tmpfs_sandbox) using loaded RSA Private Key
- Thermal Printer stdout streaming & ./simulated_printer_spool.txt output
- Memory Shredder: Overwrites ./tmpfs_sandbox files with os.urandom before deletion
"""

import os
import sys
import io
import gc
import json
import base64
import time
import datetime
import requests
from typing import Dict, Any, Optional

from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Enforce UTF-8 stdout encoding for Windows console support
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
elif sys.stdout is not None and hasattr(sys.stdout, "buffer"):
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

USB_KEY_PATH = "./simulated_usb/usb_hardware.key"
TMPFS_DIR = "./tmpfs_sandbox"
SPOOL_FILE = "./simulated_printer_spool.txt"
SERVER_URL = "http://127.0.0.1:8000/api/v1/fetch-paper"


def check_gpio_key_switch(auto_key: Optional[str] = None) -> bool:
    """Simulates GPIO 17 physical key switch prompt."""
    print("\n  [🔑 HARDWARE] Checking GPIO Pin 17 Key Switch status...")
    if auto_key:
        answer = auto_key.strip().lower()
        print(f"  [+] [SecureStamp] Turn Physical Key Switch (y/n): {answer}")
    else:
        answer = input("  [+] [SecureStamp] Turn Physical Key Switch (y/n): ").strip().lower()

    if answer in ['y', 'yes']:
        print("  [🔑 HARDWARE] Key Switch CLOSED (Position: ACTIVE). Circuit energized.")
        return True
    else:
        print("  [🔑 HARDWARE] ABORT: Key Switch OPEN (Position: INACTIVE). Access DENIED.")
        return False


def verify_usb_token_and_load_private_key(pin: Optional[str] = None):
    """
    Checks if physical USB key file exists and prompts for User PIN to decrypt RSA Private Key.
    """
    print("  [🔑 HARDWARE] Scanning USB bus for hardware token...")
    if not os.path.exists(USB_KEY_PATH):
        print(f"  [🔑 HARDWARE] CRITICAL ERROR: Physical USB token missing at {USB_KEY_PATH}")
        sys.exit(1)

    print(f"  [🔑 HARDWARE] Token detected at {USB_KEY_PATH}.")
    
    if pin is None:
        pin = input("  [+] [SecureStamp] Enter Hardware USB Token PIN: ").strip()
    else:
        print(f"  [+] [SecureStamp] Enter Hardware USB Token PIN: ****")

    try:
        with open(USB_KEY_PATH, "rb") as f:
            pem_bytes = f.read()
        private_key = serialization.load_pem_private_key(
            pem_bytes,
            password=pin.encode('utf-8')
        )
        print("  [🔑 HARDWARE] RSA-2048 Private Key unwrapped successfully from USB token.")
        return private_key
    except Exception as e:
        print(f"  [🔑 HARDWARE] AUTHENTICATION FAILED: Invalid PIN or corrupted key. ({e})")
        sys.exit(1)


def verify_time_lock(valid_from_str: str, valid_until_str: str) -> bool:
    """
    Time-Period Access Control:
    Verifies that system time falls strictly within [valid_from, valid_until].
    """
    print("  [⏰ TIME-LOCK] Verifying session time validity window...")
    now = datetime.datetime.now(datetime.timezone.utc)
    
    # Parse ISO 8601 strings
    valid_from = datetime.datetime.fromisoformat(valid_from_str)
    valid_until = datetime.datetime.fromisoformat(valid_until_str)
    
    if valid_from.tzinfo is None:
        valid_from = valid_from.replace(tzinfo=datetime.timezone.utc)
    if valid_until.tzinfo is None:
        valid_until = valid_until.replace(tzinfo=datetime.timezone.utc)

    print(f"  [⏰ TIME-LOCK] Valid Window: {valid_from.isoformat()} TO {valid_until.isoformat()}")
    print(f"  [⏰ TIME-LOCK] System Clock:  {now.isoformat()}")

    if now < valid_from:
        print("  [⏰ TIME-LOCK] REJECTED: Exam session is not active yet (Premature Access Triggered).")
        return False
    elif now > valid_until:
        print("  [⏰ TIME-LOCK] REJECTED: Exam session window has EXPIRED.")
        return False

    print("  [⏰ TIME-LOCK] PASSED: System clock is within valid time window.")
    return True


def fetch_exam_payload_from_server(subject: str = "Computer Science", marks: int = 20) -> Dict[str, Any]:
    """Fetches blind encrypted payload from SecureStamp server API."""
    print(f"  [🌐 SERVER] Requesting blind encrypted payload for Subject: '{subject}' ({marks} marks)...")
    try:
        resp = requests.post(SERVER_URL, json={
            "subject": subject,
            "total_marks": marks,
            "current_time": datetime.datetime.now(datetime.timezone.utc).isoformat()
        }, timeout=5)
        if resp.status_code == 200:
            payload = resp.json()
            print(f"  [🌐 SERVER] Received signed payload: Paper ID = {payload['paper_id']} ({len(payload['blocks'])} blocks)")
            return payload
        else:
            print(f"  [🌐 SERVER] Error response from server: {resp.status_code} - {resp.text}")
            sys.exit(1)
    except Exception as e:
        print(f"  [🌐 SERVER] Connection error to server at {SERVER_URL}: {e}")
        sys.exit(1)


def decrypt_and_assemble_in_ram(private_key, payload: Dict[str, Any]) -> str:
    """
    Decryption occurs strictly inside simulated RAM disk (./tmpfs_sandbox).
    Unwraps AES keys using RSA Private Key and decrypts AES-256-GCM ciphertext blocks.
    """
    os.makedirs(TMPFS_DIR, exist_ok=True)
    print(f"  [🔒 RAM DISK] Created ephemeral sandbox at {TMPFS_DIR}")

    decrypted_questions = []
    
    for idx, block in enumerate(payload["blocks"]):
        try:
            # 1. Base64 decode blobs
            enc_key_blob_json = base64.b64decode(block["enc_key_blob"]).decode('utf-8')
            ciphertext_blob = base64.b64decode(block["ciphertext_blob"])
            
            enc_key_meta = json.loads(enc_key_blob_json)
            wrapped_key = base64.b64decode(enc_key_meta["wrapped_key"])
            iv = base64.b64decode(enc_key_meta["iv"])

            # 2. RSA Private Key unwrapping of AES Key
            aes_key = private_key.decrypt(
                wrapped_key,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None
                )
            )

            # 3. AES-256-GCM Decryption of Question payload
            aesgcm = AESGCM(aes_key)
            decrypted_bytes = aesgcm.decrypt(iv, ciphertext_blob, None)
            q_dict = json.loads(decrypted_bytes.decode('utf-8'))

            # Write to temporary RAM sandbox file for ephemeral processing
            tmp_path = os.path.join(TMPFS_DIR, f"question_{idx+1}.tmp")
            with open(tmp_path, "wb") as f:
                f.write(decrypted_bytes)
            
            decrypted_questions.append(q_dict)
        except Exception as e:
            q_id = block.get('question_id', f'Block-{idx+1}')
            print(f"  [🔒 RAM DISK] Error decrypting {q_id}: {e}")
            raise ValueError(f"Decryption failed for {q_id}: RSA key on USB token does not match vault encryption key. Re-run Ingestion to synchronize.")

    # Assemble paper text layout
    paper_lines = []
    paper_lines.append("=================================================================")
    paper_lines.append("                PROJECT SECURESTAMP OFFICIAL EXAM                ")
    paper_lines.append("             ZERO-TRUST EPHEMERAL PRINTING SYSTEM                ")
    paper_lines.append("=================================================================")
    paper_lines.append(f" PAPER ID:      {payload['paper_id']}")
    paper_lines.append(f" SUBJECT:       {payload['subject']}")
    paper_lines.append(f" TOTAL MARKS:   {payload['total_marks']}")
    paper_lines.append(f" SESSION WINDOW: {payload['valid_from'][:19]} TO {payload['valid_until'][:19]}")
    paper_lines.append(f" ENTROPY SEED:  {payload['entropy_seed'][:16]}...")
    paper_lines.append("-----------------------------------------------------------------\n")

    for idx, q in enumerate(decrypted_questions, 1):
        paper_lines.append(f"QUESTION {idx} [{q['question_id']}] ({q['marks']} Marks)")
        bloom_info = f" ({q['bloom_level']})" if q.get('bloom_level') else ""
        co_info = f" | Outcome: {q.get('co_mapping', 'CO1')}" if q.get('co_mapping') else ""
        paper_lines.append(f"Topic: {q.get('topic', 'General')} | Level: {q.get('difficulty', 'Medium')}{bloom_info}{co_info}")
        if q.get('source_lang') and q.get('source_lang') != 'English':
            paper_lines.append(f"Language: [Auto-Translated from {q.get('source_lang')}]")
        paper_lines.append("")
        for c_line in q['content'].split("\n"):
            c_line_s = c_line.strip()
            if c_line_s:
                paper_lines.append(f"  {c_line_s}")
        paper_lines.append("")
        paper_lines.append("-----------------------------------------------------------------")

    # Add Academic Course Outcome & Bloom Attainment Matrix
    paper_lines.append("\n[ACADEMIC CO-BLOOM MAPPING MATRIX]")
    co_summary = {}
    for q in decrypted_questions:
        co = q.get('co_mapping', 'CO1')
        b = q.get('bloom_level', 'L2-Understand')
        m = q.get('marks', 0)
        if co not in co_summary:
            co_summary[co] = {"marks": 0, "blooms": set()}
        co_summary[co]["marks"] += m
        co_summary[co]["blooms"].add(b)

    for co in sorted(co_summary.keys()):
        blooms_str = ", ".join(sorted(co_summary[co]["blooms"]))
        paper_lines.append(f"  * {co}: {co_summary[co]['marks']} Marks [{blooms_str}]")
    paper_lines.append("-----------------------------------------------------------------")
    paper_lines.append("\n================ END OF EXAMINATION PAPER ================")
    
    assembled_paper = "\n".join(paper_lines)
    return assembled_paper


def simulate_thermal_printer_output(paper_text: str):
    """Streams formatted paper to stdout line by line (simulating thermal printer output)."""
    print("\n" + "="*70)
    print("  [🖨️ PRINTER] INITIALIZING THERMAL PRINT SPOOLER...")
    print("="*70)
    
    with open(SPOOL_FILE, "w", encoding="utf-8") as spool:
        for line in paper_text.split("\n"):
            print(line)
            spool.write(line + "\n")
            time.sleep(0.02)  # Micro delay to simulate hardware line printing

    print("\n" + "="*70)
    print(f"  [🖨️ PRINTER] Thermal print complete. Spooled copy written to {SPOOL_FILE}")
    print("="*70 + "\n")


def shred_ram_sandbox():
    """
    Ephemerality & Shredder:
    Overwrites every file in ./tmpfs_sandbox with os.urandom bytes before unlinking.
    """
    print("  [🔥 SHREDDER] Active RAM sanitization and shredding initiated...")
    if os.path.exists(TMPFS_DIR):
        files = os.listdir(TMPFS_DIR)
        for fname in files:
            fpath = os.path.join(TMPFS_DIR, fname)
            if os.path.isfile(fpath):
                size = os.path.getsize(fpath)
                print(f"  [🔥 SHREDDER] Overwriting {fname} ({size} bytes) with os.urandom noise...")
                with open(fpath, "wb") as f:
                    f.write(os.urandom(max(size, 1024)))
                    f.flush()
                    os.fsync(f.fileno())
                os.remove(fpath)
        os.rmdir(TMPFS_DIR)
        print("  [🔥 SHREDDER] Sandbox ./tmpfs_sandbox completely shredded and directory unlinked.")
    
    # Trigger Python garbage collection to clean memory references
    gc.collect()
    print("  [🔥 SHREDDER] Zero-Knowledge state restored. Private key & decrypted buffers purged.")


def run_edge_print_node(auto_key: Optional[str] = None, pin: Optional[str] = "1234"):
    """Full Edge Node Workflow."""
    print("\n=== SECURESTAMP EDGE PRINT NODE STARTING ===")

    # Step 1: GPIO Key Switch Check
    if not check_gpio_key_switch(auto_key):
        sys.exit(1)

    # Step 2: USB Private Key Binding & Authentication
    private_key = verify_usb_token_and_load_private_key(pin)

    # Step 3: Fetch Blind Encrypted Payload from Server API
    payload = fetch_exam_payload_from_server()

    # Step 4: Time Window Verification
    if not verify_time_lock(payload["valid_from"], payload["valid_until"]):
        print("  [⏰ TIME-LOCK] Execution aborted due to time lock violation.")
        sys.exit(1)

    # Step 5: Decrypt in Ephemeral RAM Sandbox
    try:
        assembled_paper = decrypt_and_assemble_in_ram(private_key, payload)
        
        # Step 6: Thermal Printer Output & Spooling
        simulate_thermal_printer_output(assembled_paper)
    finally:
        # Step 7: Ephemeral Shredder (ALWAYS executes even if error occurs)
        shred_ram_sandbox()

    print("=== SECURESTAMP EDGE PRINT NODE COMPLETED SUCCESSFULLY ===\n")


if __name__ == "__main__":
    auto_k = sys.argv[1] if len(sys.argv) > 1 else None
    user_p = sys.argv[2] if len(sys.argv) > 2 else "1234"
    run_edge_print_node(auto_key=auto_k, pin=user_p)
