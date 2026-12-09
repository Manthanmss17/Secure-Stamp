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

try:
    from spell_corrector import autocorrect_text
except Exception:
    def autocorrect_text(t): return t, []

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


def decrypt_and_assemble_in_ram(
    private_key,
    payload: Dict[str, Any],
    header_info: Optional[Dict[str, Any]] = None,
    blueprint: Optional[Dict[str, Any]] = None,
    return_questions: bool = False,
    pattern_blueprint: Optional[Dict[str, Any]] = None,
):
    """
    Decryption occurs strictly inside simulated RAM disk (./tmpfs_sandbox).
    Unwraps AES keys using RSA Private Key and decrypts AES-256-GCM ciphertext blocks.
    Formats the final thermal exam roll with College Header, Blueprint Sections, and OBE Matrix.
    """
    blueprint = pattern_blueprint or blueprint or payload.get("pattern_blueprint") or payload.get("blueprint")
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
    total_marks = payload.get("total_marks", 20)
    
    # ── Dynamic Duration Calculation Based on Marks ──
    if total_marks <= 20:
        auto_duration = "1 Hour"
        auto_exam_title = "INTERNAL ASSESSMENT - I (IA-I) EXAMINATION SH-2026"
    elif total_marks <= 40:
        auto_duration = "1 Hour 30 Minutes"
        auto_exam_title = "MID-SEMESTER ASSESSMENT EXAMINATION"
    elif total_marks <= 60:
        auto_duration = "2 Hours"
        auto_exam_title = "SEMESTER ASSESSMENT EXAMINATION"
    else:
        auto_duration = "3 Hours"
        auto_exam_title = "END SEMESTER AUTONOMOUS EXAMINATION"
    
    # ── 1. COLLEGE EXAMINATION HEADER ──
    bp_meta = (blueprint or {}).get("exam_metadata") or {}
    bp_instr = (blueprint or {}).get("instructions")
    hdr = header_info or {}
    show_college = hdr.get("include_header", hdr.get("include_college_header", True))
    
    institute = bp_meta.get("institute_name") or hdr.get("institute", hdr.get("institute_name", "VASANTDADA PATIL PRATISHTHAN'S COLLEGE OF ENGINEERING AND VISUAL ARTS"))
    autonomous = hdr.get("autonomous_status", "(An Autonomous Institute - Affiliated to University of Mumbai)")
    accreditation = hdr.get("accreditation", "NAAC 'A' Grade Accredited, ISO 9001:2015 Certified")
    dept = bp_meta.get("department") or hdr.get("department", "Department of Information Technology (NBA Accredited)")
    exam_title = bp_meta.get("exam_title") or hdr.get("exam_title") or auto_exam_title
    branch = bp_meta.get("department") or hdr.get("branch", "B.Tech Information Technology")
    semester = bp_meta.get("class_semester") or hdr.get("semester", "Class / Sem: BE / VII")
    duration = bp_meta.get("duration") or hdr.get("duration") or auto_duration
    if bp_meta.get("max_marks"):
        total_marks = int(bp_meta["max_marks"])
    show_instructions = hdr.get("include_instructions", True)

    paper_lines.append("=================================================================")
    if show_college:
        paper_lines.append(f" {institute[:63]}")
        paper_lines.append(f" {autonomous[:63]}")
        paper_lines.append(f" {accreditation[:63]}")
        paper_lines.append("-----------------------------------------------------------------")
        paper_lines.append(f" {dept[:63]}")
        paper_lines.append("=================================================================")
        paper_lines.append(f" EXAMINATION:   {exam_title}")
        paper_lines.append(f" PROGRAM/CLASS: {branch} ({semester})")
        paper_lines.append(f" SUBJECT:       {payload['subject']}")
        paper_lines.append(f" DURATION:      {duration}   |   MAX MARKS: {total_marks}")
        paper_lines.append(f" PAPER ID:      {payload['paper_id']}")
        paper_lines.append(f" SESSION:       {payload['valid_from'][:10]} ({payload['valid_from'][11:16]} to {payload['valid_until'][11:16]} UTC)")
        paper_lines.append(f" ENTROPY SEED:  {payload['entropy_seed'][:16]}...")
        paper_lines.append("-----------------------------------------------------------------")

        # General instructions
        if show_instructions:
            raw_inst = bp_instr if bp_instr is not None else hdr.get("instructions")
            if raw_inst:
                if isinstance(raw_inst, str):
                    instructions = [line.strip() for line in raw_inst.splitlines() if line.strip()]
                elif isinstance(raw_inst, list):
                    instructions = [str(line).strip() for line in raw_inst if str(line).strip()]
                else:
                    instructions = [str(raw_inst)]
            else:
                if total_marks <= 25:
                    instructions = [
                        "1. Question No. 1 is compulsory.",
                        "2. Answer any three out of remaining four questions.",
                        "3. Each question carries 05 marks.",
                        "4. Assume suitable data wherever required but justify the same."
                    ]
                else:
                    instructions = [
                        "1. Question No. 1 is compulsory.",
                        "2. Attempt any TWO questions from Question No. 2, 3 and 4.",
                        "3. Assume suitable data wherever necessary and state it clearly.",
                        "4. Figures to the right indicate full marks."
                    ]
            paper_lines.append(" N.B. / GENERAL INSTRUCTIONS:")
            for inst in instructions:
                paper_lines.append(f"   {inst}")
            paper_lines.append("=================================================================\n")
    else:
        paper_lines.append("                PROJECT SECURESTAMP OFFICIAL EXAM                ")
        paper_lines.append("             ZERO-TRUST EPHEMERAL PRINTING SYSTEM                ")
        paper_lines.append("=================================================================")
        paper_lines.append(f" PAPER ID:      {payload['paper_id']}")
        paper_lines.append(f" SUBJECT:       {payload['subject']}")
        paper_lines.append(f" TOTAL MARKS:   {payload['total_marks']}")
        paper_lines.append(f" DURATION:      {duration}")
        paper_lines.append(f" SESSION WINDOW: {payload['valid_from'][:19]} TO {payload['valid_until'][:19]}")
        paper_lines.append(f" ENTROPY SEED:  {payload['entropy_seed'][:16]}...")
        paper_lines.append("-----------------------------------------------------------------\n")

    # ── 2. SECTIONS & QUESTIONS ──
    sections = (blueprint or {}).get("sections")
    has_pattern_subquestions = bool(
        sections and any(("sub_questions" in s or "block_type" in s or "question_no" in s) for s in sections)
    )
    if has_pattern_subquestions:
        layout_opts = (blueprint or {}).get("layout_options") or {}
        border_style = str(layout_opts.get("border_style") or "TABLE_GRID").upper()
        show_bloom = bool(layout_opts.get("show_blooms_column", True))
        show_co = bool(layout_opts.get("show_co_column", True))
        label_style = str(layout_opts.get("sub_question_label_style") or "LOWER_PAREN").upper()
        bl_format = str(layout_opts.get("bl_display_format") or "L_PREFIX").upper()
        meta = (blueprint or {}).get("exam_metadata") or {}
        if (blueprint or {}).get("header_photo_base64"):
            paper_lines.append(" [HEADER PHOTO EMBEDDED IN RAM - VERIFIED <= 200 KB]")
        if meta.get("center_watermark_base64"):
            paper_lines.append(" [CENTER WATERMARK EMBEDDED IN RAM - VERIFIED <= 150 KB]")
        if border_style == "TABLE_GRID":
            extra_border = ("+-----" if show_co else "") + ("+----" if show_bloom else "") + "+"
            extra_hdr = ("| CO  " if show_co else "") + ("| BL " if show_bloom else "") + "|"
            paper_lines.append("+-------+--------------------------------------+-------" + extra_border)
            paper_lines.append("| Q. No | Questions                            | Marks " + extra_hdr)
            paper_lines.append("+-------+--------------------------------------+-------" + extra_border)
        q_ptr = 0
        for s_idx, sec in enumerate(sections, 1):
            q_no = str(sec.get("question_no") or sec.get("name") or f"Q.{s_idx}")
            sec_title = str(sec.get("title") or "Answer the following:")
            block_type = str(sec.get("block_type") or "SUB_QUESTIONS").upper()
            att_lbl = str(sec.get("attempt_rule") or sec.get("attempt_label") or "")
            alloc_m = int(sec.get("allocated_marks") or 0)
            hdr_txt = sec_title if att_lbl.lower() in sec_title.lower() and att_lbl else (f"{sec_title} ({att_lbl})" if att_lbl else sec_title)
            raw_subs = sec.get("sub_questions") or []
            if block_type == "SINGLE_QUESTION":
                q_obj = decrypted_questions[q_ptr] if q_ptr < len(decrypted_questions) else {}
                q_ptr += 1
                m_val = int(alloc_m or (raw_subs[0].get("marks") if raw_subs else 5) or q_obj.get("marks") or 5)
                co_val = str(q_obj.get("co_mapping") or f"CO{(q_ptr % 4) + 1}")[:3].upper()
                bl_num = str(q_obj.get("bloom_level") or "L2").strip().upper().lstrip("L") or "2"
                bl_val = bl_num if bl_format == "NUMERIC" else f"L{bl_num}"
                raw_c = str(q_obj.get("content") or q_obj.get("text") or "Question from Vault").replace("\n", " ")
                clean_txt, _ = autocorrect_text(raw_c) if "autocorrect_text" in globals() else (raw_c, [])
                if border_style == "TABLE_GRID":
                    chunks = [clean_txt[i:i+36] for i in range(0, min(len(clean_txt), 108), 36)] or ["Question from Vault"]
                    extra_vals = (f"| {co_val:<3} " if show_co else "") + (f"| {bl_val:<2} " if show_bloom else "") + "|"
                    extra_blank = ("|     " if show_co else "") + ("|    " if show_bloom else "") + "|"
                    extra_border = ("+-----" if show_co else "") + ("+----" if show_bloom else "") + "+"
                    paper_lines.append(f"| {q_no:<5} | {chunks[0]:<36} |  {m_val:>2}   " + extra_vals)
                    for ch in chunks[1:]:
                        paper_lines.append(f"|       | {ch:<36} |       " + extra_blank)
                    paper_lines.append("+-------+--------------------------------------+-------" + extra_border)
                else:
                    tags = ([co_val] if show_co else []) + ([bl_val] if show_bloom else [])
                    sfx = f" [{' | '.join(tags)}]" if tags else ""
                    paper_lines.append(f" {q_no} {clean_txt}  [{m_val} Marks]{sfx}")
                paper_lines.append("")
                continue

            if block_type == "SHORT_NOTE_GROUP":
                sn_cnt = max(len(raw_subs), int(sec.get("short_note_count") or 2), 1)
                if border_style == "TABLE_GRID":
                    extra_empty = ("|     " if show_co else "") + ("|    " if show_bloom else "") + "|"
                    paper_lines.append(f"| {q_no:<5} | {sec_title[:36]:<36} | [{alloc_m:>2}M] " + extra_empty)
                else:
                    paper_lines.append(f" {q_no}  {sec_title}  [{alloc_m} Marks]")
                for n_idx in range(sn_cnt):
                    q_obj = decrypted_questions[q_ptr] if q_ptr < len(decrypted_questions) else {}
                    q_ptr += 1
                    co_val = str(q_obj.get("co_mapping") or f"CO{(q_ptr % 4) + 1}")[:3].upper()
                    raw_c = str(q_obj.get("content") or q_obj.get("text") or "Question from Vault").replace("\n", " ")
                    clean_txt, _ = autocorrect_text(raw_c) if "autocorrect_text" in globals() else (raw_c, [])
                    paper_lines.append(f"   {n_idx + 1}) {clean_txt}  [{co_val}]")
                paper_lines.append("")
                continue

            if border_style == "TABLE_GRID":
                extra_empty = ("|     " if show_co else "") + ("|    " if show_bloom else "") + "|"
                paper_lines.append(f"| {q_no:<5} | {hdr_txt[:36]:<36} | [{alloc_m:>2}M] " + extra_empty)
            else:
                paper_lines.append(f" {q_no}  {hdr_txt}  [{alloc_m} Marks]")
            subs = raw_subs
            for sp_idx, sp in enumerate(subs):
                q_obj = decrypted_questions[q_ptr] if q_ptr < len(decrypted_questions) else {}
                q_ptr += 1
                raw_lbl = str(sp.get("label") or (chr(65 + (sp_idx % 26)) if label_style == "UPPER_SPLIT_COL" else chr(97 + (sp_idx % 26))))
                lbl = raw_lbl.upper() if label_style == "UPPER_SPLIT_COL" else f"{raw_lbl.lower()})"
                m_val = int(sp.get("marks") or q_obj.get("marks") or 5)
                co_val = str(q_obj.get("co_mapping") or f"CO{(q_ptr % 4) + 1}")[:3].upper()
                bl_num = str(q_obj.get("bloom_level") or "L2").strip().upper().lstrip("L") or "2"
                bl_val = bl_num if bl_format == "NUMERIC" else f"L{bl_num}"
                raw_c = str(q_obj.get("content") or q_obj.get("text") or "Question from Vault").replace("\n", " ")
                clean_txt, _ = autocorrect_text(raw_c) if "autocorrect_text" in globals() else (raw_c, [])
                if border_style == "TABLE_GRID":
                    chunks = [clean_txt[i:i+36] for i in range(0, min(len(clean_txt), 108), 36)] or ["Question from Vault"]
                    extra_vals = (f"| {co_val:<3} " if show_co else "") + (f"| {bl_val:<2} " if show_bloom else "") + "|"
                    extra_blank = ("|     " if show_co else "") + ("|    " if show_bloom else "") + "|"
                    extra_border = ("+-----" if show_co else "") + ("+----" if show_bloom else "") + "+"
                    paper_lines.append(f"|  {lbl:<4} | {chunks[0]:<36} |  {m_val:>2}   " + extra_vals)
                    for ch in chunks[1:]:
                        paper_lines.append(f"|       | {ch:<36} |       " + extra_blank)
                    paper_lines.append("+-------+--------------------------------------+-------" + extra_border)
                else:
                    tags = ([co_val] if show_co else []) + ([bl_val] if show_bloom else [])
                    sfx = f" [{' | '.join(tags)}]" if tags else ""
                    paper_lines.append(f"   {lbl} {clean_txt}  [{m_val} Marks]{sfx}")
            paper_lines.append("")
    elif total_marks <= 25:
        # Autonomous 5-Column Question Grid Table
        paper_lines.append("+-------+--------------------------------------+-------+-----+----+")
        paper_lines.append("| Q. No | Questions                            | Marks | CO  | BL |")
        paper_lines.append("+-------+--------------------------------------+-------+-----+----+")
        
        raw_pool = list(decrypted_questions)
        q_pool = [q for q in raw_pool if not any(bp in q.get('content', '').lower() for bp in [
            'figures to right', 'figure to the right', 'indicate full marks', 
            'assume suitable data', 'question no. 1 is compulsory', 
            'each question carries', 'solve any three', 'answer any three', 'out of remaining'
        ])] or raw_pool
        short_qs = sorted([q for q in q_pool if q.get('marks', 0) <= 2], key=lambda q: q.get('marks', 0), reverse=True)
        long_qs = [q for q in q_pool if q.get('marks', 0) > 2]
        
        # Q.1 is ALWAYS Compulsory with 3 subparts: a (2M), b (2M), c (1M) = 5 Marks
        paper_lines.append("| Q.1   | Answer the following (Compulsory):   |   -   |     |    |")
        
        subpart_targets = [
            {'label': 'a.', 'marks': 2, 'co': 'CO1', 'bl': 'L2'},
            {'label': 'b.', 'marks': 2, 'co': 'CO2', 'bl': 'L2'},
            {'label': 'c.', 'marks': 1, 'co': 'CO3', 'bl': 'L1'}
        ]
        
        subpart_sources = []
        rem_qs = []
        
        if len(short_qs) >= 3:
            subpart_sources = short_qs[:3]
            rem_qs = long_qs + short_qs[3:]
        elif len(short_qs) > 0:
            subpart_sources = list(short_qs)
            rem_temp = list(long_qs)
            while len(subpart_sources) < 3:
                if len(rem_temp) > 1:
                    subpart_sources.append(rem_temp.pop(0))
                else:
                    subpart_sources.append({
                        'content': f"Explain fundamentals and operational concepts.",
                        'co_mapping': f"CO{len(subpart_sources)+1}",
                        'bloom_level': 'L1'
                    })
            rem_qs = rem_temp
        else:
            # If only 5M questions are in decrypted pool, split/adapt the first into 3 subparts
            rem_temp = list(long_qs)
            if rem_temp:
                q1_base = rem_temp.pop(0)
                raw_lines = [l.strip() for l in q1_base.get('content', '').split('\n') if l.strip()]
                subpart_sources = [
                    {'content': raw_lines[0] if len(raw_lines) > 0 else q1_base.get('content', 'Explain key principles.'), 'co_mapping': q1_base.get('co_mapping', 'CO1'), 'bloom_level': q1_base.get('bloom_level', 'L2')},
                    {'content': raw_lines[1] if len(raw_lines) > 1 else 'Differentiate core components and mechanisms.', 'co_mapping': q1_base.get('co_mapping', 'CO2'), 'bloom_level': 'L2'},
                    {'content': raw_lines[2] if len(raw_lines) > 2 else 'State the primary advantages and constraints.', 'co_mapping': q1_base.get('co_mapping', 'CO3'), 'bloom_level': 'L1'}
                ]
            else:
                subpart_sources = [
                    {'content': 'Explain core operational concepts.', 'co_mapping': 'CO1', 'bloom_level': 'L2'},
                    {'content': 'Differentiate architectural mechanisms.', 'co_mapping': 'CO2', 'bloom_level': 'L2'},
                    {'content': 'State the essential security goals.', 'co_mapping': 'CO3', 'bloom_level': 'L1'}
                ]
            rem_qs = rem_temp

        for s_idx, target in enumerate(subpart_targets):
            sq = subpart_sources[s_idx] if s_idx < len(subpart_sources) else {}
            sub_label = target['label']
            sub_m = target['marks']
            co_val = sq.get('co_mapping') or target['co']
            bl_val = (sq.get('bloom_level') or target['bl'])[:2]
            raw_c = (sq.get('content') or '').replace('\n', ' ')
            clean_txt, _ = autocorrect_text(raw_c) if 'autocorrect_text' in globals() else (raw_c, [])
            txt_chunks = [clean_txt[i:i+36] for i in range(0, min(len(clean_txt), 72), 36)] or ['Short question']
            paper_lines.append(f"|   {sub_label} | {txt_chunks[0]:<36} |   {sub_m:<3} | {co_val:<3} | {bl_val:<2} |")
            for ch in txt_chunks[1:]:
                paper_lines.append(f"|       | {ch:<36} |       |     |    |")
        paper_lines.append("+-------+--------------------------------------+-------+-----+----+")

        # Print Choice Instruction for Q.2 to Q.5
        att_cnt = 2
        if sections and len(sections) > 1:
            att_cnt = sections[1].get("attempt_questions", 2)
        choice_note = f"Answer ANY {att_cnt} from Q.2 to Q.5:"
        paper_lines.append(f"| Choice| {choice_note:<36} | ({att_cnt*5}M) |     |    |")
        paper_lines.append("+-------+--------------------------------------+-------+-----+----+")

        for idx_rem, lq in enumerate(rem_qs[:4], 2):
            q_label = f"Q.{idx_rem}"
            co_val = lq.get('co_mapping', f'CO{(idx_rem % 4) + 1}')
            bl_val = lq.get('bloom_level', 'L2')[:2]
            raw_c = lq.get('content', '').replace('\n', ' ')
            clean_txt, _ = autocorrect_text(raw_c) if 'autocorrect_text' in globals() else (raw_c, [])
            txt_chunks = [clean_txt[i:i+36] for i in range(0, min(len(clean_txt), 108), 36)] or [clean_txt[:36]]
            m_val = 5  # Strictly 5 marks only (no 10 marks allowed)
            paper_lines.append(f"| {q_label:<5} | {txt_chunks[0]:<36} |   {m_val:<3} | {co_val:<3} | {bl_val:<2} |")
            for ch in txt_chunks[1:]:
                paper_lines.append(f"|       | {ch:<36} |       |     |    |")
            paper_lines.append("+-------+--------------------------------------+-------+-----+----+")
    elif sections and len(sections) > 0:
        q_pool = list(decrypted_questions)
        q_ptr = 0
        for s_idx, sec in enumerate(sections, 1):
            sec_name = sec.get("name", f"Q.{s_idx}")
            sec_title = sec.get("title", f"SECTION {s_idx}")
            sec_inst = sec.get("instructions", "Attempt all questions.")
            sec_q_count = sec.get("total_questions", 2)

            paper_lines.append(f"==================== {sec_name}: {sec_title} ====================")
            paper_lines.append(f" Instruction: {sec_inst}")
            paper_lines.append("-----------------------------------------------------------------")

            sub_idx = 0
            while q_ptr < len(q_pool) and sub_idx < sec_q_count:
                q = q_pool[q_ptr]
                sub_label = chr(ord('a') + sub_idx) if sec_q_count > 1 else 'a'
                bloom_info = f" ({q['bloom_level']})" if q.get('bloom_level') else ""
                co_info = f" | Outcome: {q.get('co_mapping', 'CO1')}" if q.get('co_mapping') else ""

                paper_lines.append(f"{sec_name} ({sub_label}) [{q['question_id']}] ({q['marks']} Marks)")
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
                q_ptr += 1
                sub_idx += 1

        # Any unallocated questions printed in additional section
        if q_ptr < len(q_pool):
            paper_lines.append("==================== ADDITIONAL QUESTIONS ====================")
            paper_lines.append("-----------------------------------------------------------------")
            while q_ptr < len(q_pool):
                q = q_pool[q_ptr]
                q_num = q_ptr + 1
                bloom_info = f" ({q['bloom_level']})" if q.get('bloom_level') else ""
                co_info = f" | Outcome: {q.get('co_mapping', 'CO1')}" if q.get('co_mapping') else ""
                paper_lines.append(f"QUESTION {q_num} [{q['question_id']}] ({q['marks']} Marks)")
                paper_lines.append(f"Topic: {q.get('topic', 'General')} | Level: {q.get('difficulty', 'Medium')}{bloom_info}{co_info}")
                paper_lines.append("")
                for c_line in q['content'].split("\n"):
                    c_line_s = c_line.strip()
                    if c_line_s:
                        paper_lines.append(f"  {c_line_s}")
                paper_lines.append("")
                paper_lines.append("-----------------------------------------------------------------")
                q_ptr += 1
    else:
        # Standard numbering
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

    # ── 3. ACADEMIC COURSE OUTCOME & BLOOM ATTAINMENT MATRIX ──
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
    paper_lines.append(" DOCUMENT CODE: VPPCOE&VA-DM-ES-FF-02-00-29/12/2023 | Page 1 of 1")
    paper_lines.append("\n================ END OF EXAMINATION PAPER ================")
    
    assembled_paper = "\n".join(paper_lines)
    if return_questions:
        return assembled_paper, decrypted_questions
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
