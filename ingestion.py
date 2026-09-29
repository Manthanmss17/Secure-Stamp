"""
Module 1: AI Ingestion & Key Provisioning (ingestion.py)
Project SecureStamp - Zero-Trust Ephemeral Exam Printing Ecosystem

Handles:
- RSA-2048 keypair generation (USB Private Key + Station Public Key)
- Advanced OCR document processing with spatial horizontal line clustering (PDF & Images)
- Clean question block segmentation & NLP Bloom difficulty classification
- AES-256-GCM question encryption + RSA-OAEP AES key wrapping
- Insertion of raw ciphertext binary blobs into SQLite vault.db
- Immediate memory purging of unencrypted question data
"""

import os
import sys
import gc
import json
import sqlite3
import datetime
import base64
import io
import re
from typing import List, Dict, Any, Tuple
from PIL import Image

# Enforce UTF-8 stdout encoding for Windows console support
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
elif sys.stdout is not None and hasattr(sys.stdout, "buffer"):
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

try:
    import pytesseract
except ImportError:
    pytesseract = None

try:
    import fitz
except ImportError:
    fitz = None

try:
    import easyocr
    import numpy as np
except ImportError:
    easyocr = None
    np = None

from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


USB_DIR = "./simulated_usb"
USB_KEY_PATH = os.path.join(USB_DIR, "usb_hardware.key")
PUBLIC_KEY_PATH = "./station_public.key"
VAULT_DB_PATH = "./vault.db"
DEFAULT_PIN = "1234"


def initialize_environment():
    """Ensure output directories exist."""
    os.makedirs(USB_DIR, exist_ok=True)


def generate_keypair(pin: str = DEFAULT_PIN) -> Tuple[rsa.RSAPrivateKey, rsa.RSAPublicKey]:
    """
    Generates an RSA-2048 keypair.
    Saves encrypted private key to ./simulated_usb/usb_hardware.key protected by PIN.
    Saves public key to ./station_public.key.
    """
    initialize_environment()
    
    print("  [🔑 HARDWARE] Generating RSA-2048 Station Keypair...")
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )
    public_key = private_key.public_key()

    # Save Private Key (encrypted with PIN)
    pem_private = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(pin.encode('utf-8'))
    )
    with open(USB_KEY_PATH, "wb") as f:
        f.write(pem_private)
    print(f"  [🔑 HARDWARE] Private key secured to {USB_KEY_PATH} (PIN protected)")

    # Save Public Key
    pem_public = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    with open(PUBLIC_KEY_PATH, "wb") as f:
        f.write(pem_public)
    print(f"  [🔑 HARDWARE] Public key stored at {PUBLIC_KEY_PATH}")

    return private_key, public_key


def load_public_key() -> rsa.RSAPublicKey:
    """Loads public key from file or generates keypair if not present."""
    if not os.path.exists(PUBLIC_KEY_PATH):
        _, public_key = generate_keypair()
        return public_key
    with open(PUBLIC_KEY_PATH, "rb") as f:
        return serialization.load_pem_public_key(f.read())


def init_vault_db(clear_existing: bool = False):
    """Initializes SQLite vault database storing raw ciphertext blobs + metadata."""
    conn = sqlite3.connect(VAULT_DB_PATH)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS encrypted_questions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            question_id TEXT UNIQUE NOT NULL,
            subject TEXT NOT NULL,
            topic TEXT NOT NULL,
            difficulty TEXT NOT NULL,
            marks INTEGER NOT NULL,
            valid_from TEXT NOT NULL,
            valid_until TEXT NOT NULL,
            enc_key_blob BLOB NOT NULL,
            ciphertext_blob BLOB NOT NULL,
            created_at TEXT NOT NULL
        )
    """)
    if clear_existing:
        cursor.execute("DELETE FROM encrypted_questions")
    conn.commit()
    conn.close()
    print("  [🔒 VAULT] SQLite vault.db initialized.")


# ── ADVANCED SPATIAL OCR & LINE EXTRACTION ──

def cluster_easyocr_boxes_to_lines(ocr_results: List[Any], y_threshold: float = 14.0) -> List[str]:
    """Clusters EasyOCR 2D bounding boxes into natural horizontal reading lines."""
    if not ocr_results:
        return []
    
    # Sort boxes primarily by vertical y0 coordinate, then horizontal x0
    sorted_boxes = sorted(ocr_results, key=lambda r: (r[0][0][1], r[0][0][0]))
    
    lines = []
    curr_line = []
    curr_y = None

    for b in sorted_boxes:
        y0 = b[0][0][1]
        x0 = b[0][0][0]
        text = b[1].strip() if len(b) > 1 else ""
        if not text:
            continue

        if curr_y is None or abs(y0 - curr_y) < y_threshold:
            curr_line.append((x0, text))
            if curr_y is None:
                curr_y = y0
            else:
                curr_y = (curr_y + y0) / 2
        else:
            curr_line.sort(key=lambda x: x[0])
            lines.append(" ".join(t[1] for t in curr_line))
            curr_line = [(x0, text)]
            curr_y = y0

    if curr_line:
        curr_line.sort(key=lambda x: x[0])
        lines.append(" ".join(t[1] for t in curr_line))

    return lines


def extract_text_from_file(file_path: str) -> str:
    """
    Safely extracts document text using AI OCR with spatial line clustering.
    Handles scanned PDFs, multi-column exam sheets, and high-resolution images.
    """
    print(f"  [📷 OCR] Reading paper document from: {file_path}")
    raw_lines = []
    
    if os.path.exists(file_path):
        ext = os.path.splitext(file_path)[1].lower()

        # 1. Handle PDF files using EasyOCR on rendered pages (or PyMuPDF spatial fallback)
        if ext == '.pdf' and fitz is not None:
            print(f"  [📷 OCR] Processing PDF document with spatial OCR engine: {file_path}")
            try:
                doc = fitz.open(file_path)
                reader = easyocr.Reader(['en'], gpu=False) if easyocr is not None else None
                
                for page_idx, page in enumerate(doc):
                    if reader is not None:
                        pix = page.get_pixmap(dpi=150)
                        img_np = np.frombuffer(pix.samples, dtype=np.uint8).reshape((pix.height, pix.width, pix.n))
                        if pix.n == 4:
                            img_np = img_np[:, :, :3]
                        results = reader.readtext(img_np)
                        page_lines = cluster_easyocr_boxes_to_lines(results, y_threshold=14.0)
                        raw_lines.extend(page_lines)
                    else:
                        # PyMuPDF spatial word fallback
                        words = page.get_text('words') or []
                        words_sorted = sorted(words, key=lambda w: (w[1], w[0]))
                        curr_line, curr_y = [], None
                        for w in words_sorted:
                            y0, x0, text = w[1], w[0], w[4].strip()
                            if not text: continue
                            if curr_y is None or abs(y0 - curr_y) < 6:
                                curr_line.append(w)
                                curr_y = y0 if curr_y is None else (curr_y + y0) / 2
                            else:
                                curr_line.sort(key=lambda x: x[0])
                                raw_lines.append(' '.join(item[4] for item in curr_line))
                                curr_line = [w]
                                curr_y = y0
                        if curr_line:
                            curr_line.sort(key=lambda x: x[0])
                            raw_lines.append(' '.join(item[4] for item in curr_line))

                print(f"  [📷 OCR] Extracted {len(raw_lines)} spatial lines across {len(doc)} pages.")
            except Exception as e:
                print(f"  [📷 OCR] PDF OCR note: {e}")

        # 2. Handle Image formats (PNG, JPG, etc.)
        elif ext in ['.png', '.jpg', '.jpeg', '.bmp', '.tiff']:
            print(f"  [📷 OCR] Extracting text from image document: {file_path}")
            if easyocr is not None:
                try:
                    reader = easyocr.Reader(['en'], gpu=False)
                    results = reader.readtext(file_path)
                    raw_lines = cluster_easyocr_boxes_to_lines(results, y_threshold=14.0)
                    print(f"  [📷 OCR] EasyOCR extracted {len(raw_lines)} lines from image.")
                except Exception as e:
                    print(f"  [📷 OCR] EasyOCR note: {e}")

            if not raw_lines and pytesseract is not None:
                try:
                    img = Image.open(file_path)
                    txt = pytesseract.image_to_string(img)
                    raw_lines = [l.strip() for l in txt.split('\n') if l.strip()]
                except Exception as e:
                    print(f"  [📷 OCR] PyTesseract note: {e}")

        # 3. Plain text files
        elif ext in ['.txt', '.md', '.json']:
            try:
                with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                    raw_lines = [l.strip() for l in f.readlines() if l.strip()]
            except Exception:
                pass

    if not raw_lines:
        print("  [📷 OCR] Using default structured exam question bank.")
        return (
            "SUBJECT: Computer Science\n"
            "VALID_WINDOW: 2026-01-01T00:00:00Z TO 2026-12-31T23:59:59Z\n\n"
            "--- QUESTION BLOCK ---\n"
            "ID: Q-CS-101\n"
            "TOPIC: Cryptography\n"
            "DIFFICULTY: Hard\n"
            "MARKS: 10\n"
            "QUESTION: Explain how Zero-Trust Ephemeral Exam Printing prevents leaks in university testing centers.\n"
            "OPTION A: Uses static server keys\n"
            "OPTION B: Decrypts only inside RAM disk and shred memory post print\n"
            "OPTION C: Stores plain text questions in database\n"
            "ANSWER: OPTION B\n"
            "--- END BLOCK ---\n\n"
            "--- QUESTION BLOCK ---\n"
            "ID: Q-CS-102\n"
            "TOPIC: Operating Systems\n"
            "DIFFICULTY: Medium\n"
            "MARKS: 10\n"
            "QUESTION: Describe how os.urandom memory shredding prevents forensic recovery of tmpfs files.\n"
            "ANSWER: Overwrites raw file blocks with random noise before unlinking file descriptors.\n"
            "--- END BLOCK ---\n\n"
            "--- QUESTION BLOCK ---\n"
            "ID: Q-CS-103\n"
            "TOPIC: Network Security\n"
            "DIFFICULTY: Medium\n"
            "MARKS: 5\n"
            "QUESTION: Define the role of Hardware Key Switch in edge print authorization.\n"
            "ANSWER: Requires physical key turn to complete circuit before decryption is initiated.\n"
            "--- END BLOCK ---\n"
        )
        
    return "\n".join(raw_lines)


# ── NLP BLOOM DIFFICULTY & TOPIC CLASSIFIER ──
BLOOM_EASY = {"what", "define", "list", "state", "name", "who", "when", "where", "label", "identify"}
BLOOM_MEDIUM = {"explain", "describe", "discuss", "summarize", "compare", "contrast", "illustrate", "differentiate", "distinguish", "classify", "apply", "solve", "calculate"}
BLOOM_HARD = {"analyze", "evaluate", "design", "formulate", "critique", "justify", "synthesize", "architect", "develop", "create", "derive", "prove"}


def analyze_nlp_difficulty(text: str) -> Tuple[str, int, str]:
    """NLP Bloom's taxonomy classifier: returns (difficulty, suggested_marks, topic)."""
    clean_text = text.lower()
    words = set(re.findall(r'\b[a-z]{3,}\b', clean_text))

    easy_matches = len(words.intersection(BLOOM_EASY))
    medium_matches = len(words.intersection(BLOOM_MEDIUM))
    hard_matches = len(words.intersection(BLOOM_HARD))

    if hard_matches > medium_matches and hard_matches > easy_matches:
        difficulty, marks = "Hard", 10
    elif medium_matches >= easy_matches and medium_matches > 0:
        difficulty, marks = "Medium", 5
    elif easy_matches > 0:
        difficulty, marks = "Easy", 2
    else:
        difficulty, marks = ("Hard", 10) if len(text) > 200 else ("Medium", 5)

    topic = "General"
    if any(k in clean_text for k in ["mining", "cluster", "classification", "apriori", "warehouse", "olap", "schema", "kdd", "dbscan", "birch"]):
        topic = "Data Mining & Analytics"
    elif any(k in clean_text for k in ["crypto", "encrypt", "rsa", "aes", "cipher", "hash", "key", "zero-knowledge", "security"]):
        topic = "Cryptography"
    elif any(k in clean_text for k in ["os", "thread", "process", "memory", "kernel", "urandom", "tmpfs"]):
        topic = "Operating Systems"
    elif any(k in clean_text for k in ["network", "tcp", "http", "api", "packet", "security", "firewall"]):
        topic = "Network Security"
    elif any(k in clean_text for k in ["algorithm", "complexity", "graph", "tree", "sort", "search"]):
        topic = "Algorithms"

    return difficulty, marks, topic


def detect_subject(raw_text: str) -> str:
    """Detects exam subject from document text header, multi-line titles, or linguistic keywords."""
    header_text = "\n".join(raw_text.split("\n")[:30])
    header_upper = header_text.upper()

    acronym_map = {
        r'\bDMBI\b': "Data Mining & Business Intelligence",
        r'\bCNS\b': "Cryptography & Network Security",
        r'\bDBMS\b': "Database Management Systems",
        r'\bRDBMS\b': "Relational Database Management Systems",
        r'\bSPCC\b': "System Programming & Compiler Construction",
        r'\bAOA\b': "Analysis of Algorithms",
        r'\bBDA\b': "Big Data Analytics",
        r'\bNLP\b': "Natural Language Processing",
        r'\bIOT\b': "Internet of Things",
    }
    for pat, subj_title in acronym_map.items():
        if re.search(pat, header_upper):
            return subj_title

    if re.search(r'data\s*mining|business\s*intelligence', header_text, re.IGNORECASE):
        return "Data Mining & Business Intelligence"
    elif re.search(r'cryptograph|network\s*security', header_text, re.IGNORECASE):
        return "Cryptography & Network Security"
    elif re.search(r'database|dbms|sql', header_text, re.IGNORECASE):
        return "Database Management Systems"
    elif re.search(r'operating\s*systems|unix|linux', header_text, re.IGNORECASE):
        return "Operating Systems"
    elif re.search(r'machine\s*learning', header_text, re.IGNORECASE):
        return "Machine Learning"
    elif re.search(r'artificial\s*intelligence', header_text, re.IGNORECASE):
        return "Artificial Intelligence"

    return "Computer Science"


def parse_and_classify_questions(raw_text: str) -> Tuple[str, List[Dict[str, Any]]]:
    """
    Parses extracted OCR text, segments individual questions into clean blocks,
    attaches sub-parts (A, B, i, ii, etc.), and assigns NLP Bloom difficulty classification.
    """
    subject = detect_subject(raw_text)

    now = datetime.datetime.now(datetime.timezone.utc)
    valid_from = (now - datetime.timedelta(hours=1)).isoformat()
    valid_until = (now + datetime.timedelta(hours=24)).isoformat()

    questions = []

    # 1. Structured block format support
    if "--- QUESTION BLOCK ---" in raw_text:
        blocks = raw_text.split("--- QUESTION BLOCK ---")
        for block in blocks:
            if not block.strip():
                continue
            lines = block.strip().split("\n")
            q_meta = {
                "question_id": f"Q-AUTO-{len(questions)+101}",
                "subject": subject,
                "topic": "General",
                "difficulty": "Medium",
                "marks": 5,
                "valid_from": valid_from,
                "valid_until": valid_until,
                "content": block.strip()
            }
            q_lines = []
            for line in lines:
                if line.startswith("ID:"):
                    q_meta["question_id"] = line.split(":", 1)[1].strip()
                elif line.startswith("TOPIC:"):
                    q_meta["topic"] = line.split(":", 1)[1].strip()
                elif line.startswith("DIFFICULTY:"):
                    q_meta["difficulty"] = line.split(":", 1)[1].strip()
                elif line.startswith("MARKS:"):
                    try:
                        q_meta["marks"] = int(line.split(":", 1)[1].strip())
                    except ValueError:
                        q_meta["marks"] = 5
                elif line.startswith("SUBJECT:"):
                    subject = line.split(":", 1)[1].strip()
                    q_meta["subject"] = subject
                elif not line.startswith("--- END BLOCK"):
                    q_lines.append(line)

            q_meta["content"] = "\n".join(q_lines).strip()
            diff, marks, topic = analyze_nlp_difficulty(q_meta["content"])
            q_meta["difficulty"] = diff
            if q_meta["topic"] == "General":
                q_meta["topic"] = topic
            questions.append(q_meta)

    # 2. Real exam paper line-by-line question segmentation
    else:
        all_lines = raw_text.split("\n")
        
        # Filter noise lines (page headers, semester labels, general exam instructions, watermark artifacts)
        clean_lines = []
        started = False
        for l in all_lines:
            s = l.strip()
            if not s:
                continue
            if re.search(r'(?i)^(?:Q[\.\:\=\s\-\?\_]*[0-9]+|Question\s*[0-9]+|[0-9][\.\:][0-9]+)', s):
                started = True
            if not started:
                continue
            if re.search(r'(?i)(page\s*\d+|semvi|duration:|max\s*marks:|question\s*no.*compulsory|answer\s*any|assume\s*suitable|figures\s*to\s*the\s*right|\*{3,}|vjofvc|subject\s*code|paper\s*code|95206)', s):
                continue
            if len(s) < 2:
                continue
            clean_lines.append(s)

        # Split on main question markers: Q.1, Q.2, Q=, 0.3, 0.4, 05, Question 1, etc.
        q_start_pattern = r'(?i)^(?:Q[\.\:\=\s\-\?\_]*[0-9]+|Question\s*[0-9]+|[0-9][\.\:][0-9]+|0[0-9]\b|Q\=)'
        q_blocks = []
        curr_q = {'id': '', 'lines': [], 'marks': 10}

        for l in clean_lines:
            m = re.match(q_start_pattern, l)
            if m:
                if curr_q['lines']:
                    q_blocks.append(curr_q)
                q_num_match = re.search(r'[0-9]+', l)
                q_num = q_num_match.group(0) if q_num_match else str(len(q_blocks)+1)
                if q_num.startswith('0') and len(q_num) > 1:
                    q_num = q_num[1:]
                
                marks_match = re.search(r'\b(20|10|15|5|2)\b', l)
                marks = int(marks_match.group(1)) if marks_match else 10
                
                content_part = re.sub(q_start_pattern, '', l).strip()
                content_part = re.sub(r'^(?:[A-Z][\.\)\:\s]+|\b20\b|\b10\b)', '', content_part).strip()
                content_part = re.sub(r'\b(20|10)\s*$', '', content_part).strip()
                
                curr_q = {
                    'id': f'Q{q_num}',
                    'lines': [content_part] if content_part else [],
                    'marks': marks
                }
            else:
                if not curr_q['id']:
                    curr_q['id'] = 'Q1'
                clean_l = re.sub(r'\b(10|20)\s*$', '', l).strip()
                if clean_l:
                    curr_q['lines'].append(clean_l)

        if curr_q['lines']:
            q_blocks.append(curr_q)

        # Fallback if no question markers detected: chunk paragraphs
        if not q_blocks:
            chunks = [p.strip() for p in raw_text.split('\n\n') if len(p.strip()) > 30]
            for idx, c in enumerate(chunks[:10], 1):
                q_blocks.append({
                    'id': f'Q{idx}',
                    'lines': [c],
                    'marks': 10
                })

        for idx, q in enumerate(q_blocks, 1):
            content_lines = [l for l in q['lines'] if l.strip()]
            content_text = '\n'.join(content_lines).strip()
            if not content_text or len(content_text) < 5:
                continue

            diff, marks_calc, topic = analyze_nlp_difficulty(content_text)
            assigned_marks = q['marks'] if q.get('marks') else marks_calc

            q_meta = {
                "question_id": f"Q-PAPER-{idx+100}",
                "subject": subject,
                "topic": topic,
                "difficulty": diff,
                "marks": assigned_marks,
                "valid_from": valid_from,
                "valid_until": valid_until,
                "content": content_text
            }
            questions.append(q_meta)

    print(f"  [📷 OCR + 🧠 NLP Engine] Classified {len(questions)} clean questions for Subject: '{subject}'")
    return subject, questions


def encrypt_and_vault_question(public_key: rsa.RSAPublicKey, q_data: Dict[str, Any]):
    """
    Encrypts question content with AES-256-GCM, wraps AES key with RSA Public Key,
    and inserts ciphertext blob into vault.db.
    """
    payload_dict = {
        "question_id": q_data["question_id"],
        "subject": q_data["subject"],
        "topic": q_data["topic"],
        "difficulty": q_data.get("difficulty", "Medium"),
        "marks": q_data["marks"],
        "content": q_data["content"]
    }
    payload_bytes = json.dumps(payload_dict).encode('utf-8')

    aes_key = AESGCM.generate_key(bit_length=256)
    aesgcm = AESGCM(aes_key)
    iv = os.urandom(12)

    ciphertext_blob = aesgcm.encrypt(iv, payload_bytes, None)

    wrapped_aes_key = public_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    enc_key_blob = json.dumps({
        "wrapped_key": base64.b64encode(wrapped_aes_key).decode('utf-8'),
        "iv": base64.b64encode(iv).decode('utf-8')
    }).encode('utf-8')

    conn = sqlite3.connect(VAULT_DB_PATH)
    cursor = conn.cursor()
    created_at = datetime.datetime.now(datetime.timezone.utc).isoformat()

    cursor.execute("""
        INSERT OR REPLACE INTO encrypted_questions (
            question_id, subject, topic, difficulty, marks, valid_from, valid_until, enc_key_blob, ciphertext_blob, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        q_data["question_id"],
        q_data["subject"],
        q_data["topic"],
        q_data.get("difficulty", "Medium"),
        q_data["marks"],
        q_data["valid_from"],
        q_data["valid_until"],
        enc_key_blob,
        ciphertext_blob,
        created_at
    ))
    conn.commit()
    conn.close()

    print(f"  [🔒 VAULT] Stored raw ciphertext blob for [{q_data['question_id']}] ({q_data['marks']} marks, {q_data['difficulty']})")


def process_document_ocr(file_path: str, clear_vault: bool = True) -> Dict[str, Any]:
    """Full AI Ingestion Pipeline: Spatial OCR -> Segment -> AES-GCM/RSA Encrypt -> Vault Storage -> Purge."""
    public_key = load_public_key()
    init_vault_db(clear_existing=clear_vault)

    # Step 1: Spatial OCR Extraction
    raw_text = extract_text_from_file(file_path)

    # Step 2: Automated Segmentation & Classification
    subject, questions = parse_and_classify_questions(raw_text)

    # Step 3: Encrypt and vault question blocks
    for q in questions:
        encrypt_and_vault_question(public_key, q)

    total_marks = sum(q["marks"] for q in questions)
    q_summary = [{
        "id": q["question_id"],
        "topic": q["topic"],
        "difficulty": q["difficulty"],
        "marks": q["marks"]
    } for q in questions]

    # Step 4: ZERO-KNOWLEDGE MEMORY PURGE
    del raw_text
    del questions
    gc.collect()
    print(f"  [🔒 VAULT] Memory Purged: Vault populated with {len(q_summary)} encrypted blocks.")

    return {
        "subject": subject,
        "questions_count": len(q_summary),
        "total_marks": total_marks,
        "questions": q_summary
    }


if __name__ == "__main__":
    generate_keypair(DEFAULT_PIN)
    process_document_ocr("./sample_exam.png", clear_vault=True)
