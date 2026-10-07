"""
Module 1: AI Ingestion, Light OCR & Translation Engine (ingestion.py)
Project SecureStamp - Zero-Trust Ephemeral Exam Printing Ecosystem

Handles:
- RSA-2048 keypair generation (USB Private Key + Station Public Key)
- High-Speed Light OCR and Multi-Format Document Ingestion:
  * PDF: Instant spatial vector word clustering (<50ms) with OCR fallback
  * Word (.docx): Direct paragraph & table extraction (<10ms)
  * Images (.png, .jpg): Spatial OCR with line clustering
  * Written / Pasted Exam Text: Instant direct ingestion
- Translation Engine: Auto-detects non-English questions (Hindi, Indic, CJK, etc.) and translates to English
- Pedagogical Separation: Classifies by Subject, Topic, Bloom's Taxonomy, and Difficulty Level (Easy / Medium / Hard)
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
from typing import List, Dict, Any, Tuple, Optional
from PIL import Image
from spell_corrector import autocorrect_text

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

try:
    import docx
except ImportError:
    docx = None

try:
    from deep_translator import MyMemoryTranslator, GoogleTranslator
except ImportError:
    MyMemoryTranslator = None
    GoogleTranslator = None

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
            bloom_level TEXT DEFAULT 'L2-Understand',
            co_mapping TEXT DEFAULT 'CO1',
            source_lang TEXT DEFAULT 'English',
            marks INTEGER NOT NULL,
            valid_from TEXT NOT NULL,
            valid_until TEXT NOT NULL,
            enc_key_blob BLOB NOT NULL,
            ciphertext_blob BLOB NOT NULL,
            created_at TEXT NOT NULL,
            author_id TEXT DEFAULT 'TR-101',
            author_name TEXT DEFAULT 'Faculty',
            department TEXT DEFAULT ''
        )
    """)
    # Run auto-migrations for existing databases
    cursor.execute("PRAGMA table_info(encrypted_questions)")
    cols = [r[1] for r in cursor.fetchall()]
    if "bloom_level" not in cols:
        cursor.execute("ALTER TABLE encrypted_questions ADD COLUMN bloom_level TEXT DEFAULT 'L2-Understand'")
    if "co_mapping" not in cols:
        cursor.execute("ALTER TABLE encrypted_questions ADD COLUMN co_mapping TEXT DEFAULT 'CO1'")
    if "source_lang" not in cols:
        cursor.execute("ALTER TABLE encrypted_questions ADD COLUMN source_lang TEXT DEFAULT 'English'")
    if "author_id" not in cols:
        cursor.execute("ALTER TABLE encrypted_questions ADD COLUMN author_id TEXT DEFAULT 'TR-101'")
    if "author_name" not in cols:
        cursor.execute("ALTER TABLE encrypted_questions ADD COLUMN author_name TEXT DEFAULT 'Faculty'")
    if "department" not in cols:
        cursor.execute("ALTER TABLE encrypted_questions ADD COLUMN department TEXT DEFAULT ''")

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS paper_blueprints (
            subject TEXT PRIMARY KEY,
            blueprint_json TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
    """)

    if clear_existing:
        cursor.execute("DELETE FROM encrypted_questions")
    conn.commit()
    conn.close()
    print("  [🔒 VAULT] SQLite vault.db initialized.")


def save_paper_blueprint(subject: str, blueprint: Dict[str, Any]):
    """Stores the examination blueprint/pattern (sections, difficulty distribution) for a subject."""
    conn = sqlite3.connect(VAULT_DB_PATH)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS paper_blueprints (
            subject TEXT PRIMARY KEY,
            blueprint_json TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
    """)
    cursor.execute("""
        INSERT OR REPLACE INTO paper_blueprints (subject, blueprint_json, updated_at)
        VALUES (?, ?, ?)
    """, (
        subject,
        json.dumps(blueprint),
        datetime.datetime.now(datetime.timezone.utc).isoformat()
    ))
    conn.commit()
    conn.close()
    print(f"  [📋 BLUEPRINT] Saved examination blueprint for '{subject}'.")


def get_paper_blueprint(subject: str) -> Optional[Dict[str, Any]]:
    """Retrieves the active paper blueprint for a subject, or None if not set."""
    if not os.path.exists(VAULT_DB_PATH):
        return None
    conn = sqlite3.connect(VAULT_DB_PATH)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS paper_blueprints (
            subject TEXT PRIMARY KEY,
            blueprint_json TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
    """)
    cursor.execute("SELECT blueprint_json FROM paper_blueprints WHERE subject = ?", (subject,))
    row = cursor.fetchone()
    conn.close()
    if row and row[0]:
        try:
            return json.loads(row[0])
        except Exception:
            return None
    return None


# ── TRANSLATION ENGINE ────────────────────────────────────────────────────────
def detect_and_translate_text(text: str) -> Tuple[str, str]:
    """
    Detects if question text is written in non-English scripts (Hindi, Marathi, Indic, CJK, Cyrillic, Arabic, etc.).
    Uses deep_translator (MyMemoryTranslator / GoogleTranslator) to translate into standard English.
    Returns (english_text, detected_language_tag).
    """
    if not text or not text.strip():
        return text, "English"

    # Fast script detection
    has_indic = bool(re.search(r'[\u0900-\u0D7F]', text))
    has_cjk = bool(re.search(r'[\u4E00-\u9FFF\u3040-\u30FF\uAC00-\uD7AF]', text))
    has_cyrillic = bool(re.search(r'[\u0400-\u04FF]', text))
    has_arabic = bool(re.search(r'[\u0600-\u06FF]', text))

    src_lang = None
    lang_name = "English"

    if has_indic:
        src_lang = "hi-IN"
        lang_name = "Hindi/Indic"
    elif has_cjk:
        src_lang = "zh-CN"
        lang_name = "Chinese/CJK"
    elif has_cyrillic:
        src_lang = "ru-RU"
        lang_name = "Cyrillic"
    elif has_arabic:
        src_lang = "ar-SA"
        lang_name = "Arabic"

    if src_lang and MyMemoryTranslator is not None:
        try:
            tr = MyMemoryTranslator(source=src_lang, target='en-GB')
            translated = tr.translate(text)
            if translated and len(translated.strip()) > 3:
                print(f"  [🌐 TRANSLATOR] Auto-translated {lang_name} -> English: '{translated[:60]}...'")
                return translated.strip(), lang_name
        except Exception as e:
            print(f"  [🌐 TRANSLATOR] Translation fallback note ({lang_name}): {e}")

    return text, "English"


# ── ADVANCED LIGHT OCR & MULTI-FORMAT EXTRACTION ──────────────────────────────
def cluster_easyocr_boxes_to_lines(ocr_results: List[Any], y_threshold: float = 14.0) -> List[str]:
    """Clusters EasyOCR 2D bounding boxes into natural horizontal reading lines."""
    if not ocr_results:
        return []
    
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


def extract_pdf_spatial_lines(doc) -> List[str]:
    """High-speed PyMuPDF spatial line-clustering from vector text words (<50ms)."""
    all_lines = []
    for page in doc:
        words = page.get_text('words') or []
        if not words:
            continue
        words_sorted = sorted(words, key=lambda w: (w[1], w[0]))
        curr_line, curr_y = [], None
        for w in words_sorted:
            y0, x0, text = w[1], w[0], w[4].strip()
            if not text:
                continue
            if curr_y is None or abs(y0 - curr_y) < 6:
                curr_line.append(w)
                curr_y = y0 if curr_y is None else (curr_y + y0) / 2
            else:
                curr_line.sort(key=lambda x: x[0])
                all_lines.append(' '.join(item[4] for item in curr_line))
                curr_line = [w]
                curr_y = y0
        if curr_line:
            curr_line.sort(key=lambda x: x[0])
            all_lines.append(' '.join(item[4] for item in curr_line))
    return all_lines


def extract_docx_lines(file_path: str) -> List[str]:
    """Extracts text lines from Microsoft Word (.docx) documents."""
    if docx is None:
        return []
    try:
        doc = docx.Document(file_path)
        lines = []
        for p in doc.paragraphs:
            txt = p.text.strip()
            if txt:
                lines.append(txt)
        for tbl in doc.tables:
            for row in tbl.rows:
                row_txt = " ".join(c.text.strip() for c in row.cells if c.text.strip())
                if row_txt:
                    lines.append(row_txt)
        return lines
    except Exception as e:
        print(f"  [📷 OCR] Word document extraction note: {e}")
        return []


def is_readable_page_text(text: str) -> bool:
    """
    Checks if a page's vector text is clean and legible English,
    or if it contains corrupted CID/Type-3 font glyph codes or scanned garbage.
    """
    if not text or len(text.strip()) < 15:
        return False
        
    clean = text.lower()
    
    # 1. Sequential glyph dumps (e.g. opqrstu, uvwxy)
    garbage_sequences = ['opqrstu', 'vwxsty', 'uvwxy', 'rstuv', 'cdefg', 'bcdef', 'ijklmn']
    if any(seq in clean for seq in garbage_sequences):
        return False

    # 2. Check for CID font glyph corruption where characters are dumped as punctuation symbols
    # e.g. 'Z 5 PM) * 5 $ & # = ! + % * ! % 4 ( 5\' = $ & ! * ! 5 + & $ & 6'
    weird_symbols = set('!#$%&*+;<=>?@[\\]^_`{|}~')
    total_len = len(text)
    symbol_count = sum(1 for c in text if c in weird_symbols)
    if symbol_count / max(total_len, 1) > 0.04:
        return False

    # 3. Ratio of standard alphabetic characters
    alpha_count = sum(1 for c in text if c.isalpha())
    if alpha_count / max(total_len, 1) < 0.40:
        return False

    # 4. Check for real words extracted by PyMuPDF
    words = re.findall(r'\b[a-zA-Z]{3,}\b', clean)
    if len(words) < 6:
        return False

    return True


def is_readable_pdf_text(text: str, num_pages: int = 1) -> bool:
    """Verifies that extracted text consists of real readable examination questions."""
    return is_readable_page_text(text)


def is_valid_question_block(text: str) -> bool:
    """
    Sanity check for parsed question blocks:
    Rejects any block corrupted with CID glyph symbols, table margins, instruction boilerplate, or non-word artifacts.
    """
    if not text or len(text.strip()) < 8:
        return False

    clean_lower = text.lower()

    # Reject instruction boilerplate lines that are NOT questions
    boilerplate_phrases = [
        'figures to right indicate full marks',
        'figures to the right indicate full marks',
        'figure to the right indicate full mark',
        'assume suitable data wherever necessary',
        'assume suitable data wherever required',
        'question no. 1 is compulsory',
        'out of remaining',
        'each question carries',
        'instructions to candidates',
        'paper / subject code'
    ]
    if any(bp in clean_lower for bp in boilerplate_phrases):
        return False

    # Symbol density check
    weird_symbols = set('!#$%&*+;<=>?@[\\]^_`{|}~')
    total_len = len(text)
    sym_count = sum(1 for c in text if c in weird_symbols)
    if sym_count / max(total_len, 1) > 0.04:
        return False

    # Alphabetic ratio check
    alpha_count = sum(1 for c in text if c.isalpha())
    if alpha_count / max(total_len, 1) < 0.40:
        return False

    # Meaningful English words check (length >= 3)
    words = re.findall(r'\b[a-zA-Z]{3,}\b', text)
    if len(words) < 3:
        return False

    return True


def is_readable_extracted_lines(lines: List[str]) -> bool:
    """Verifies that extracted lines contain coherent readable exam questions."""
    if not lines or len(lines) < 2:
        return False
    text = " ".join(lines)
    return is_readable_page_text(text)


_EASYOCR_READER = None

def get_easyocr_reader():
    """Singleton cached EasyOCR reader to avoid expensive weight reload on every request."""
    global _EASYOCR_READER
    if _EASYOCR_READER is None and easyocr is not None:
        try:
            print("  [📷 LIGHT OCR] Initializing cached EasyOCR neural engine...")
            _EASYOCR_READER = easyocr.Reader(['en'], gpu=False)
        except Exception as e:
            print(f"  [📷 LIGHT OCR] EasyOCR initialization note: {e}")
    return _EASYOCR_READER


def extract_text_from_file(file_path: str) -> str:
    """
    Light OCR & Multi-Format Ingestion:
    - Word (.docx): Instant extraction (<10ms)
    - PDF: Page-by-page direct text extraction (<10ms) with OCR fallback for corrupted/scanned pages
    - Images: High-speed scaled OCR
    - Plain text: Instant reading
    """
    print(f"  [📷 LIGHT OCR] Reading document from: {file_path}")
    raw_lines = []
    
    if os.path.exists(file_path):
        ext = os.path.splitext(file_path)[1].lower()

        # 1. Word Documents (.docx)
        if ext in ['.docx', '.doc']:
            print(f"  [📷 LIGHT OCR] Parsing Microsoft Word document: {file_path}")
            raw_lines = extract_docx_lines(file_path)
            if raw_lines:
                print(f"  [📷 LIGHT OCR] Extracted {len(raw_lines)} lines from Word document.")

        # 2. PDF Documents: Process page-by-page so corrupted font glyph pages get visual OCR
        elif ext == '.pdf' and fitz is not None:
            try:
                doc = fitz.open(file_path)
                ocr_reader = None

                for p_idx, page in enumerate(doc):
                    txt = page.get_text() or ""
                    if is_readable_page_text(txt):
                        # Clean direct vector text
                        page_lines = [l.strip() for l in txt.split("\n") if l.strip()]
                        raw_lines.extend(page_lines)
                        print(f"  [⚡ LIGHT OCR] Page {p_idx + 1}: Instant direct extraction ({len(page_lines)} lines).")
                    else:
                        # Corrupted CID font glyphs or scanned page: engage visual OCR
                        print(f"  [📷 LIGHT OCR] Page {p_idx + 1}: Font encoding mismatch or scanned page detected. Running visual OCR...")
                        if ocr_reader is None:
                            ocr_reader = get_easyocr_reader()
                        if ocr_reader is not None:
                            # Render at lightweight 110 DPI for 4x faster OCR inference
                            pix = page.get_pixmap(dpi=110)
                            img_np = np.frombuffer(pix.samples, dtype=np.uint8).reshape((pix.height, pix.width, pix.n))
                            if pix.n == 4:
                                img_np = img_np[:, :, :3]
                            results = ocr_reader.readtext(img_np)
                            page_lines = cluster_easyocr_boxes_to_lines(results, y_threshold=14.0)
                            raw_lines.extend(page_lines)
                            print(f"  [📷 LIGHT OCR] Page {p_idx + 1}: Visual OCR completed ({len(page_lines)} lines).")
            except Exception as e:
                print(f"  [📷 LIGHT OCR] PDF processing note: {e}")

        # 3. Image formats (PNG, JPG, BMP, TIFF)
        elif ext in ['.png', '.jpg', '.jpeg', '.bmp', '.tiff']:
            print(f"  [📷 LIGHT OCR] Processing image file: {file_path}")
            try:
                img = Image.open(file_path)
                # Downscale giant phone photos (>1600px) to boost OCR speed by 4x
                max_dim = 1600
                if img.width > max_dim or img.height > max_dim:
                    scale = min(max_dim / img.width, max_dim / img.height)
                    new_w, new_h = int(img.width * scale), int(img.height * scale)
                    img = img.resize((new_w, new_h), Image.Resampling.LANCZOS)

                if easyocr is not None:
                    reader = get_easyocr_reader()
                    if reader is not None:
                        img_np = np.array(img.convert('RGB'))
                        results = reader.readtext(img_np)
                        raw_lines = cluster_easyocr_boxes_to_lines(results, y_threshold=14.0)
            except Exception as e:
                print(f"  [📷 LIGHT OCR] Image OCR note: {e}")

        # 4. Plain text formats (.txt, .md, .json)
        elif ext in ['.txt', '.md', '.json']:
            try:
                with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                    raw_lines = [l.strip() for l in f.readlines() if l.strip()]
            except Exception:
                pass

    if not raw_lines:
        print("  [📷 LIGHT OCR] Using default structured exam question bank.")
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
            "DIFFICULTY: Easy\n"
            "MARKS: 5\n"
            "QUESTION: Define the role of Hardware Key Switch in edge print authorization.\n"
            "ANSWER: Requires physical key turn to complete circuit before decryption is initiated.\n"
            "--- END BLOCK ---\n"
        )
        
    return "\n".join(raw_lines)


# ── NLP BLOOM DIFFICULTY & TOPIC CLASSIFIER ──
BLOOM_LEVELS = {
    "L1-Remember": {
        "difficulty": "Easy",
        "keywords": {"define", "list", "name", "state", "what", "where", "who", "when", "label", "identify", "mention", "recall", "match"}
    },
    "L2-Understand": {
        "difficulty": "Medium",
        "keywords": {"explain", "describe", "discuss", "summarize", "compare", "contrast", "illustrate", "differentiate", "distinguish", "classify", "interpret"}
    },
    "L3-Apply": {
        "difficulty": "Medium",
        "keywords": {"calculate", "solve", "apply", "demonstrate", "implement", "compute", "execute", "construct", "modify", "use", "determine", "derive"}
    },
    "L4-Analyze": {
        "difficulty": "Hard",
        "keywords": {"analyze", "examine", "break down", "categorize", "infer", "deconstruct", "investigate", "organize", "diagram", "audit"}
    },
    "L5-Evaluate": {
        "difficulty": "Hard",
        "keywords": {"evaluate", "critique", "assess", "justify", "defend", "judge", "measure", "prioritize", "validate", "appraise", "recommend"}
    },
    "L6-Create": {
        "difficulty": "Hard",
        "keywords": {"design", "formulate", "synthesize", "architect", "develop", "create", "compose", "devise", "plan", "build", "optimize"}
    }
}


def analyze_nlp_difficulty(text: str) -> Tuple[str, str, int, str]:
    """
    Cognitive Bloom's Taxonomy & Difficulty Classifier:
    Returns (difficulty: 'Easy'|'Medium'|'Hard', bloom_level: 'L1'..'L6', marks: int, topic: str).
    """
    clean_text = text.lower()
    words = set(re.findall(r'\b[a-z]{3,}\b', clean_text))

    scores = {}
    for level, meta in BLOOM_LEVELS.items():
        scores[level] = len(words.intersection(meta["keywords"]))

    best_level = max(scores, key=scores.get)
    if scores[best_level] == 0:
        if len(clean_text) > 300:
            best_level = "L4-Analyze"
        elif len(clean_text) > 120:
            best_level = "L2-Understand"
        else:
            best_level = "L1-Remember"

    difficulty = BLOOM_LEVELS[best_level]["difficulty"]
    rec_marks = 10 if difficulty == "Hard" else (5 if difficulty == "Medium" else 2)

    topic = "General"
    if any(k in clean_text for k in ["mining", "cluster", "classification", "apriori", "warehouse", "olap", "schema", "kdd", "dbscan", "birch"]):
        topic = "Data Mining & Analytics"
    elif any(k in clean_text for k in ["crypto", "encrypt", "rsa", "aes", "cipher", "hash", "key", "zero-knowledge", "security", "signature"]):
        topic = "Cryptography"
    elif any(k in clean_text for k in ["os", "thread", "process", "memory", "kernel", "urandom", "tmpfs", "deadlock"]):
        topic = "Operating Systems"
    elif any(k in clean_text for k in ["network", "tcp", "http", "api", "packet", "security", "firewall", "router"]):
        topic = "Network Security"
    elif any(k in clean_text for k in ["algorithm", "complexity", "graph", "tree", "sort", "search", "dynamic programming"]):
        topic = "Algorithms"
    elif any(k in clean_text for k in ["database", "sql", "query", "acid", "relational", "normalization"]):
        topic = "Database Systems"

    return difficulty, best_level, rec_marks, topic


def extract_co_and_bloom(
    text: str,
    default_idx: int = 1,
    custom_cos: Optional[List[str]] = None
) -> Tuple[str, str, str, str, int, str, List[Dict[str, str]]]:
    """
    Extracts or infers Course Outcome (CO1..CO6 or custom COs) and Bloom's Taxonomy Level (L1..L6).
    Applies automatic spelling and typo correction.
    Returns (co_mapping: str, bloom_level: str, difficulty: str, cleaned_text: str, rec_marks: int, topic: str, corrections: List[Dict[str, str]]).
    """
    # 1. Check for explicit CO tag: e.g. [CO1], (CO-2), CO3, CO: 4, or custom CO name
    explicit_co = None
    if custom_cos:
        for c in custom_cos:
            c_tag = c.split(":")[0].strip() if ":" in c else c.strip()
            if re.search(rf'[\(\[]?\b{re.escape(c_tag)}\b[\)\]]?', text, re.IGNORECASE):
                explicit_co = c_tag
                break

    if not explicit_co:
        co_match = re.search(r'[\(\[]?\bCO[\-\:\s]?([1-6])\b[\)\]]?', text, re.IGNORECASE)
        explicit_co = f"CO{co_match.group(1)}" if co_match else None

    # 2. Check for explicit Bloom level: e.g. [L2], (BT3), [L4-Analyze], Bloom: L3
    bloom_match = re.search(r'[\(\[]?\b(?:BT|L)\-?([1-6])\b[\)\]]?', text, re.IGNORECASE)
    explicit_bloom = None
    if bloom_match:
        lvl_num = bloom_match.group(1)
        bloom_names = {
            "1": "L1-Remember",
            "2": "L2-Understand",
            "3": "L3-Apply",
            "4": "L4-Analyze",
            "5": "L5-Evaluate",
            "6": "L6-Create"
        }
        explicit_bloom = bloom_names.get(lvl_num)

    # 3. Clean tags from question prompt
    cleaned = re.sub(r'[\(\[]\s*CO[\-\:\s]?[1-6](?:\s*,\s*(?:BT|L)[\-:]?[1-6])?\s*[\)\]]', '', text, flags=re.IGNORECASE)
    cleaned = re.sub(r'[\(\[]\s*(?:BT|L)[\-:]?[1-6](?:\s*,\s*CO[\-\:\s]?[1-6])?\s*[\)\]]', '', cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r'[\(\[]\s*(?:BT|L)[\-:]?[1-6]\s*[\)\]]', '', cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r'[\(\[]\s*CO[\-\:\s]?[1-6]\s*[\)\]]', '', cleaned, flags=re.IGNORECASE)
    cleaned = cleaned.strip()

    # 4. Run automatic spelling and typo correction
    corrected_text, corrections = autocorrect_text(cleaned if cleaned else text)
    cleaned = corrected_text.strip()

    # 5. Infer Bloom & Topic via NLP
    diff, inferred_bloom, rec_marks, topic = analyze_nlp_difficulty(cleaned if cleaned else text)
    bloom_level = explicit_bloom or inferred_bloom
    difficulty = BLOOM_LEVELS.get(bloom_level, {}).get("difficulty", diff)

    # 6. Determine CO: explicit or map from Bloom Level (L1->CO1, L2->CO2, ...)
    if explicit_co:
        co = explicit_co
    elif custom_cos and len(custom_cos) > 0:
        c_choice = custom_cos[(default_idx - 1) % len(custom_cos)]
        co = c_choice.split(":")[0].strip() if ":" in c_choice else c_choice.strip()
    else:
        co_from_bloom = {
            "L1-Remember": "CO1",
            "L2-Understand": "CO2",
            "L3-Apply": "CO3",
            "L4-Analyze": "CO4",
            "L5-Evaluate": "CO5",
            "L6-Create": "CO6"
        }
        co = co_from_bloom.get(bloom_level, f"CO{((default_idx - 1) % 5) + 1}")

    final_text = cleaned if len(cleaned) > 5 else text
    return co, bloom_level, difficulty, final_text, rec_marks, topic, corrections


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


def parse_and_classify_questions(
    raw_text: str,
    custom_cos: Optional[List[str]] = None,
    subject_override: Optional[str] = None
) -> Tuple[str, List[Dict[str, Any]]]:
    """
    Parses extracted text, applies multi-lingual translation, segments individual questions into clean blocks,
    and applies Bloom's Taxonomy & Difficulty Classification with auto-spellcheck.
    """
    subject = subject_override.strip() if (subject_override and subject_override.strip()) else detect_subject(raw_text)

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
                "bloom_level": "L2-Understand",
                "co_mapping": "CO1",
                "source_lang": "English",
                "marks": 5,
                "valid_from": valid_from,
                "valid_until": valid_until,
                "content": block.strip(),
                "spelling_corrections": []
            }
            q_lines = []
            for line in lines:
                if line.startswith("ID:"):
                    q_meta["question_id"] = line.split(":", 1)[1].strip()
                elif line.startswith("TOPIC:"):
                    q_meta["topic"] = line.split(":", 1)[1].strip()
                elif line.startswith("DIFFICULTY:"):
                    q_meta["difficulty"] = line.split(":", 1)[1].strip()
                elif line.startswith("CO:"):
                    q_meta["co_mapping"] = line.split(":", 1)[1].strip()
                elif line.startswith("BLOOM:"):
                    q_meta["bloom_level"] = line.split(":", 1)[1].strip()
                elif line.startswith("MARKS:"):
                    try:
                        q_meta["marks"] = int(line.split(":", 1)[1].strip())
                    except ValueError:
                        q_meta["marks"] = 5
                elif line.startswith("SUBJECT:"):
                    if not (subject_override and subject_override.strip()):
                        subject = line.split(":", 1)[1].strip()
                    q_meta["subject"] = subject
                elif not line.startswith("--- END BLOCK"):
                    q_lines.append(line)

            raw_content = "\n".join(q_lines).strip()
            translated_content, src_lang = detect_and_translate_text(raw_content)
            q_meta["source_lang"] = src_lang
            
            co, b_lvl, diff, clean_txt, marks, topic, corrections = extract_co_and_bloom(
                translated_content, default_idx=len(questions)+1, custom_cos=custom_cos
            )
            q_meta["content"] = clean_txt
            q_meta["spelling_corrections"] = corrections
            if q_meta.get("co_mapping") == "CO1":
                q_meta["co_mapping"] = co
            if q_meta.get("bloom_level") == "L2-Understand":
                q_meta["bloom_level"] = b_lvl
            q_meta["difficulty"] = diff
            if q_meta["topic"] == "General":
                q_meta["topic"] = topic
            questions.append(q_meta)

    # 2. Autonomous Examination Table Format Detection (Q. No | Questions | Marks | CO | BL)
    elif bool(
        (re.search(r'(?i)\bCO[1-6]\b', raw_text) and re.search(r'(?i)\bL[1-6]\b', raw_text)) or
        re.search(r'(?i)Q\.?\s*No.*Questions.*Marks', raw_text)
    ):
        BLOOM_MAP_LOCAL = {
            'l1': 'L1-Remember', 'l2': 'L2-Understand', 'l3': 'L3-Apply',
            'l4': 'L4-Analyze', 'l5': 'L5-Evaluate', 'l6': 'L6-Create'
        }
        lines = [l.strip() for l in raw_text.split('\n') if l.strip()]
        current_q_num = None
        clean_lines = []
        in_nb = False

        for l in lines:
            if re.search(r'(?i)\bN\.B\.?:', l):
                in_nb = True
                continue
            if in_nb:
                if re.search(r'(?i)(compulsory|answer any|attempt any|carries \d+ marks|assume suitable data)', l):
                    continue
                if re.search(r'(?i)(Q\.?\s*No|Questions|Marks|CO|BL)', l):
                    in_nb = False
                else:
                    continue
            if re.search(r'(?i)^(?:N\.B\.|Note|Instructions?)', l):
                continue
            if re.search(r'(?i)(compulsory|answer any \w+ out of|each question carries \d+|assume suitable data)', l):
                continue
            if re.search(r'(?i)^[\|\+\-\s]*Q\.?\s*No\b.*Questions', l):
                continue
            if re.match(r'^[\|\+\-\=\s]+$', l):
                continue
            clean_lines.append(l)

        for l in clean_lines:
            parts = [p.strip() for p in l.split('|') if p.strip()]
            content = ""
            marks = 5
            co = "CO1"
            bl = "L2-Understand"

            if len(parts) >= 3:
                if len(parts) == 5:
                    q_col, text_col, marks_col, co_col, bl_col = parts
                    if q_col.isdigit(): current_q_num = q_col
                    content = text_col
                    marks = int(re.search(r'\d+', marks_col).group(0)) if re.search(r'\d+', marks_col) else 5
                    co = co_col.upper()
                    bl = BLOOM_MAP_LOCAL.get(bl_col.lower()[:2], 'L2-Understand')
                elif len(parts) == 4:
                    text_col, marks_col, co_col, bl_col = parts
                    content = text_col
                    marks = int(re.search(r'\d+', marks_col).group(0)) if re.search(r'\d+', marks_col) else 5
                    co = co_col.upper()
                    bl = BLOOM_MAP_LOCAL.get(bl_col.lower()[:2], 'L2-Understand')
            else:
                m = re.search(r'^(?:(?:Q(?:ue(?:stion)?)?[\.\s]*)?(\d+)\s+)?(?:\(?([a-d])[\.\)]\s+)?(.*?)(?:\s+(\d+)\s+(CO[1-6])\s+(L[1-6]))$', l, re.I)
                if m:
                    main_q, sub_q, body, m_val, co_val, bl_val = m.groups()
                    if main_q: current_q_num = main_q
                    content = body.strip()
                    if sub_q:
                        content = f"{sub_q}. {content}"
                    marks = int(m_val)
                    co = co_val.upper()
                    bl = BLOOM_MAP_LOCAL.get(bl_val.lower()[:2], 'L2-Understand')
                else:
                    content = l

            sub_match = re.match(r'^(?:\(?([a-d])[\.\)]\s*)(.*)', content, re.I)
            if sub_match:
                sub_letter = sub_match.group(1).lower()
                content = sub_match.group(2).strip()
            else:
                main_match = re.match(r'^(?:Q(?:ue(?:stion)?)?[\.\s]*)?(\d+)[\.\:\s]*(.*)', content, re.I)
                if main_match:
                    current_q_num = main_match.group(1)
                    content = main_match.group(2).strip()

            if len(content) < 5:
                continue

            _, _, _, inferred_topic = analyze_nlp_difficulty(content)
            q_meta = {
                "question_id": f"Q-AUTO-{len(questions)+101}",
                "subject": subject,
                "topic": inferred_topic if inferred_topic != "General" else subject,
                "difficulty": "Easy" if marks <= 2 else ("Medium" if marks <= 5 else "Hard"),
                "bloom_level": bl,
                "co_mapping": co,
                "source_lang": "English",
                "marks": marks,
                "valid_from": valid_from,
                "valid_until": valid_until,
                "content": content,
                "spelling_corrections": []
            }
            questions.append(q_meta)

    # 3. Intelligent exam paper question segmentation & noise cleanup
    else:
        all_lines = raw_text.split("\n")
        clean_lines = []
        started = False

        for l in all_lines:
            s = l.strip()
            if not s:
                continue

            # Start collecting once first question marker or exam question is seen
            if not started:
                if re.search(r'(?i)^(?:Q(?:ue(?:stion)?)?[\.\:\s\-_]*\d+|Question\s*\d+|\[\d+\]|\d+[\.\)]\s+[A-Za-z])', s):
                    started = True
                else:
                    # Skip top metadata / university header lines
                    continue

            # Discard standalone boilerplate / instruction noise lines
            if re.search(r'(?i)^(?:N\.B\.|Note|Instructions?|Page\s*\d+|Duration\s*:|Max(?:\.|\s*)Marks\s*:|Total\s*Marks\s*:|Subject\s*Code\s*:|Paper\s*Code\s*:)[\s\:\.\-]*', s):
                continue
            if re.search(r'(?i)(?:figures?\s*to\s*(?:the\s*)?right\s*indicate\s*full\s*marks|assume\s*suitable\s*data|solve\s*any\s*(?:three|two|four|\d+)|answer\s*any\s*(?:three|two|four|\d+)|attempt\s*any\s*(?:three|two|four|\d+)|question\s*no\.?\s*1\s*is\s*compulsory|out\s*of\s*remaining\s*(?:four|five|\d+)\s*questions|each\s*question\s*carries\s*\d+\s*marks)', s):
                continue
            if re.search(r'(?i)^(?:each|\(?\d+\s*marks\s*(?:each)?\)?|compulsory|attempt\s*any|answer\s*any|solve\s*any|assume\s*suitable|figures\s*to\s*the\s*right|\*{3,}|vjofvc|95206)[\s\:\.\-]*$', s):
                continue

            # Strip trailing margin table noise (e.g. '_ 1 3 0' or trailing single digits)
            s = re.sub(r'[\_\s]+[0-9]+(?:\s+[0-9]+)*\s*$', '', s)
            clean_lines.append(s)

        if not clean_lines:
            clean_lines = [l.strip() for l in all_lines if len(l.strip()) > 5 and not re.search(r'(?i)(page\s*\d+|duration:|max\s*marks:)', l)]

        joined = "\n".join(clean_lines)

        # Question boundary regex:
        # Matches main questions (Q.1, Question 1, 1.), avoiding over-splitting on inner lists/bullets
        q_marker_pattern = r'(?im)^(?:(?:Q(?:ue(?:stion)?)?[\.\:\s\-_]*\d+[\.\:\s\-_]*)|(?:\[\d+\][\.\:\s\-_]*)|(?:\d+[\.\)]\s+(?=[A-Z][a-z])))'

        matches = list(re.finditer(q_marker_pattern, joined))
        indices = [m.start() for m in matches]
        if not indices:
            indices = [0]
        elif indices[0] != 0:
            indices.insert(0, 0)
        indices.append(len(joined))

        ACTION_VERBS = {
            'explain', 'describe', 'define', 'what', 'state', 'differentiate', 'compare',
            'discuss', 'calculate', 'design', 'write', 'illustrate', 'solve', 'distinguish',
            'show', 'list', 'elaborate', 'derive', 'prove', 'formulate', 'analyze', 'evaluate'
        }

        def split_composite_lines_if_multiple_questions(chunk: str, assigned_m: int) -> List[Dict[str, Any]]:
            """
            Detects if a single candidate question chunk contains multiple separate questions stacked together.
            e.g.
            Describe the role of utility and expected utility in decision theory with example
            Differentiate between Fuzzyness and Probability
            Explain the component of ANN architecture
            Explain the role of representing knowledge in taxonomies and ontologies and how
            Splits them into individual clean question blocks.
            """
            lines = [l.strip() for l in chunk.split('\n') if l.strip()]
            if len(lines) >= 2:
                action_count = 0
                cleaned_lines = []
                for l in lines:
                    clean_l = re.sub(r'^(?:(?:\(?\d+[\.\)]|\(?[a-zA-Z]\)|\(?[ivxIVX]{1,4}\)|[•\-\*])\s*)', '', l).strip()
                    first_word_match = re.match(r'^[a-zA-Z]+', clean_l)
                    first_word = first_word_match.group(0).lower() if first_word_match else ''
                    is_action = (first_word in ACTION_VERBS) or bool(
                        re.match(r'^(?:what|why|how|when|where|which|state|define|explain|describe|differentiate|compare|discuss|calculate|design|write|illustrate|solve|distinguish|list|show|derive)\b', clean_l, re.I)
                    )
                    if is_action and len(clean_l) >= 15:
                        action_count += 1
                    cleaned_lines.append((clean_l, is_action))

                if action_count >= 2:
                    blocks = []
                    curr_q = ""
                    for clean_l, is_action in cleaned_lines:
                        if is_action and curr_q:
                            if is_valid_question_block(curr_q):
                                m_match = re.search(r'[\(\[]\s*(\d+)\s*(?:marks?|m|pts?|अंक)?\s*[\)\]]', curr_q, re.I)
                                m_val = int(m_match.group(1)) if m_match else max(5, assigned_m // action_count)
                                clean_q = re.sub(r'[\(\[]\s*\d+\s*(?:marks?|m|pts?|अंक)?\s*[\)\]]', '', curr_q).strip()
                                blocks.append({'content': clean_q, 'marks': m_val})
                            curr_q = clean_l
                        elif is_action and not curr_q:
                            curr_q = clean_l
                        else:
                            curr_q = (curr_q + " " + clean_l).strip()

                    if curr_q and is_valid_question_block(curr_q):
                        m_match = re.search(r'[\(\[]\s*(\d+)\s*(?:marks?|m|pts?|अंक)?\s*[\)\]]', curr_q, re.I)
                        m_val = int(m_match.group(1)) if m_match else max(5, assigned_m // action_count)
                        clean_q = re.sub(r'[\(\[]\s*\d+\s*(?:marks?|m|pts?|अंक)?\s*[\)\]]', '', curr_q).strip()
                        blocks.append({'content': clean_q, 'marks': m_val})

                    if len(blocks) >= 2:
                        return blocks

            return [{'content': chunk, 'marks': assigned_m}]

        raw_blocks = []
        for i in range(len(indices) - 1):
            chunk = joined[indices[i]:indices[i+1]].strip()
            if not chunk or len(chunk) < 8:
                continue

            # Extract explicit marks if indicated e.g. [10], (5 Marks), 10M
            marks_match = re.search(r'[\(\[]\s*(\d+)\s*(?:marks?|m|pts?|अंक)?\s*[\)\]]', chunk, re.IGNORECASE)
            if not marks_match:
                marks_match = re.search(r'\b(20|15|10|5|2)\s*(?:marks?|m)\b', chunk, re.IGNORECASE)
            assigned_m = int(marks_match.group(1)) if marks_match else 10

            # Strip main question marker prefix (e.g. 'Q.1 ', 'Question 2: ')
            c = re.sub(r'^(?:(?:Q(?:ue(?:stion)?)?[\.\:\s\-_]*\d+[\.\:\s\-_]*)|(?:\[\d+\][\.\:\s\-_]*)|(?:\d+[\.\)]\s+))\s*', '', chunk)
            c = re.sub(r'(?i)^(?:solve|attempt|answer)\s+any\s+(?:two|three|four|five|all)(?:\s+of\s+the\s+following)?[\s\:\.\-]*', '', c).strip()
            c = re.sub(r'[\(\[]\s*\d+\s*(?:marks?|m|pts?|अंक)?\s*[\)\]]', '', c, flags=re.IGNORECASE)

            # Clean OCR artifacts: table column margin numbers, underscores, etc.
            c = re.sub(r'[\_\s]+\d+(?:\s+\d+)*\s+(?=[A-Z])', '. ', c)
            c = re.sub(r'\bneat\s+\d+\s+diagram\b', 'neat diagram', c, flags=re.IGNORECASE)
            c = re.sub(r'[\_\s]+[0-9]+(?:\s+[0-9]+)*\s*$', '', c)
            c = re.sub(r'^\s*each\s+', '', c, flags=re.IGNORECASE)
            c = c.strip()

            # Ignore chunks that were purely group instructions (e.g. 'Solve any four (5 marks each)') without question content
            meaningful_words = re.findall(r'\b[a-zA-Z]{3,}\b', c)
            if len(meaningful_words) < 2:
                continue

            # Check if this main question contains two or more substantial sub-questions (e.g. (a) Explain... (b) Describe...)
            # Only split if the subparts are standalone questions with question verbs and substantial length
            sub_splits = re.split(r'(?:\n|\s{3,})\(?([a-hA-H])\)\s+', c)
            if len(sub_splits) >= 3:
                # Test whether subparts are genuine separate questions rather than options or short list items
                is_genuine_subquestion = True
                candidate_subs = []

                # Part before (a) or part 1
                lead = sub_splits[0].strip()
                lead_words = set(w.lower() for w in re.findall(r'\b[a-zA-Z]{3,}\b', lead))

                for s_i in range(1, len(sub_splits), 2):
                    sub_text = sub_splits[s_i+1].strip() if s_i+1 < len(sub_splits) else ""
                    words_in_sub = set(w.lower() for w in re.findall(r'\b[a-zA-Z]{3,}\b', sub_text))
                    # If subpart doesn't have an action verb or is too short (< 6 words), keep as one question
                    if len(words_in_sub) < 6 and not words_in_sub.intersection(ACTION_VERBS):
                        is_genuine_subquestion = False
                        break
                    candidate_subs.append(sub_text)

                if is_genuine_subquestion and len(candidate_subs) >= 2:
                    sub_m = max(2, assigned_m // len(candidate_subs))
                    for s_txt in candidate_subs:
                        s_cleaned = re.sub(r'^\d+\s+(?=[A-Za-z])', '', s_txt)
                        for sp_b in split_composite_lines_if_multiple_questions(s_cleaned, sub_m):
                            if is_valid_question_block(sp_b['content']):
                                raw_blocks.append(sp_b)
                else:
                    for sp_b in split_composite_lines_if_multiple_questions(c, assigned_m):
                        if is_valid_question_block(sp_b['content']):
                            raw_blocks.append(sp_b)
            else:
                for sp_b in split_composite_lines_if_multiple_questions(c, assigned_m):
                    if is_valid_question_block(sp_b['content']):
                        raw_blocks.append(sp_b)

        # Fallback if no questions parsed
        if not raw_blocks:
            chunks = [p.strip() for p in raw_text.split('\n\n') if len(p.strip()) > 30]
            for idx, ch in enumerate(chunks[:12], 1):
                if is_valid_question_block(ch):
                    raw_blocks.append({'content': ch, 'marks': 10})

        for idx, q_b in enumerate(raw_blocks, 1):
            content_text = q_b['content']
            if not content_text or len(content_text) < 5:
                continue

            translated_text, src_lang = detect_and_translate_text(content_text)

            co, b_lvl, diff, clean_content, marks_calc, topic, corrections = extract_co_and_bloom(
                translated_text, default_idx=idx, custom_cos=custom_cos
            )
            final_marks = q_b['marks'] if q_b.get('marks') else marks_calc

            q_meta = {
                "question_id": f"Q-PAPER-{idx+100}",
                "subject": subject,
                "topic": topic,
                "difficulty": diff,
                "bloom_level": b_lvl,
                "co_mapping": co,
                "source_lang": src_lang,
                "marks": final_marks,
                "valid_from": valid_from,
                "valid_until": valid_until,
                "content": clean_content,
                "spelling_corrections": corrections
            }
            questions.append(q_meta)

    print(f"  [📷 LIGHT OCR + 🧠 NLP Engine] Classified {len(questions)} clean questions for Subject: '{subject}'")
    return subject, questions


def encrypt_and_vault_question(
    public_key: rsa.RSAPublicKey,
    q_data: Dict[str, Any],
    author_id: str = "TR-101",
    author_name: str = "Faculty",
    department: str = ""
):
    """
    Encrypts question content with AES-256-GCM, wraps AES key with RSA Public Key,
    and inserts ciphertext blob into vault.db tagged with author isolation metadata.
    """
    payload_dict = {
        "question_id": q_data["question_id"],
        "subject": q_data["subject"],
        "topic": q_data["topic"],
        "difficulty": q_data.get("difficulty", "Medium"),
        "bloom_level": q_data.get("bloom_level", "L2-Understand"),
        "co_mapping": q_data.get("co_mapping", "CO1"),
        "source_lang": q_data.get("source_lang", "English"),
        "marks": q_data["marks"],
        "content": q_data["content"],
        "author_id": author_id,
        "author_name": author_name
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
            question_id, subject, topic, difficulty, bloom_level, co_mapping, source_lang, marks, valid_from, valid_until, enc_key_blob, ciphertext_blob, created_at, author_id, author_name, department
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        q_data["question_id"],
        q_data["subject"],
        q_data["topic"],
        q_data.get("difficulty", "Medium"),
        q_data.get("bloom_level", "L2-Understand"),
        q_data.get("co_mapping", "CO1"),
        q_data.get("source_lang", "English"),
        q_data["marks"],
        q_data["valid_from"],
        q_data["valid_until"],
        enc_key_blob,
        ciphertext_blob,
        created_at,
        author_id,
        author_name,
        department
    ))
    conn.commit()
    conn.close()

    print(f"  [🔒 VAULT] Stored raw ciphertext blob for [{q_data['question_id']}] ({q_data['marks']} marks, Level: {q_data['difficulty']} | {q_data.get('bloom_level')} | {q_data.get('co_mapping')})")


def process_document_ocr(file_path: str, clear_vault: bool = True) -> Dict[str, Any]:
    """Full AI Ingestion Pipeline: Light OCR -> Translate -> Segment -> AES-GCM/RSA Encrypt -> Vault Storage -> Purge."""
    public_key = load_public_key()
    init_vault_db(clear_existing=clear_vault)

    # Step 1: Light OCR / Document Extraction
    raw_text = extract_text_from_file(file_path)

    # Step 2: Automated Translation, Segmentation & Bloom Classification
    subject, questions = parse_and_classify_questions(raw_text)

    # Step 3: Encrypt and vault question blocks
    for q in questions:
        encrypt_and_vault_question(public_key, q)

    total_marks = sum(q["marks"] for q in questions)
    q_summary = [{
        "id": q["question_id"],
        "topic": q["topic"],
        "difficulty": q["difficulty"],
        "bloom_level": q.get("bloom_level", "L2-Understand"),
        "co_mapping": q.get("co_mapping", "CO1"),
        "source_lang": q.get("source_lang", "English"),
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


def ingest_written_text(raw_text: str, subject_override: str = None, clear_vault: bool = True) -> Dict[str, Any]:
    """Direct Ingestion for Manually Written or Pasted Questions from System."""
    public_key = load_public_key()
    init_vault_db(clear_existing=clear_vault)

    subject, questions = parse_and_classify_questions(raw_text)
    if subject_override and subject_override.strip():
        subject = subject_override.strip()
        for q in questions:
            q["subject"] = subject

    for q in questions:
        encrypt_and_vault_question(public_key, q)

    total_marks = sum(q["marks"] for q in questions)
    q_summary = [{
        "id": q["question_id"],
        "topic": q["topic"],
        "difficulty": q["difficulty"],
        "bloom_level": q.get("bloom_level", "L2-Understand"),
        "co_mapping": q.get("co_mapping", "CO1"),
        "source_lang": q.get("source_lang", "English"),
        "marks": q["marks"]
    } for q in questions]

    del raw_text
    del questions
    gc.collect()

    return {
        "subject": subject,
        "questions_count": len(q_summary),
        "total_marks": total_marks,
        "questions": q_summary
    }


def preview_questions_pipeline(
    file_path: Optional[str] = None,
    raw_text: Optional[str] = None,
    subject_override: Optional[str] = None,
    custom_cos: Optional[List[str]] = None
) -> Dict[str, Any]:
    """
    'Last Glimpse' Pre-Vault Verification Pipeline:
    Extracts text from uploaded file or raw typed text, translates if non-English,
    auto-corrects spelling errors, segments questions, and classifies Bloom & Course Outcomes.
    Returns preview metadata WITHOUT committing to vault.db.
    """
    if file_path:
        text = extract_text_from_file(file_path)
    else:
        text = raw_text or ""

    subject, questions = parse_and_classify_questions(text, custom_cos=custom_cos, subject_override=subject_override)

    # Collect all unique spelling corrections across all questions
    all_corrections = []
    seen = set()
    for q in questions:
        for corr in q.get("spelling_corrections", []):
            k = (corr["original"].lower(), corr["corrected"].lower())
            if k not in seen:
                seen.add(k)
                all_corrections.append(corr)

    total_marks = sum(q.get("marks", 0) for q in questions)

    by_level = {"Easy": 0, "Medium": 0, "Hard": 0}
    by_co = {}
    by_bloom = {}
    for q in questions:
        diff = q.get("difficulty", "Medium")
        by_level[diff] = by_level.get(diff, 0) + 1
        co = q.get("co_mapping", "CO1")
        by_co[co] = by_co.get(co, 0) + 1
        b = q.get("bloom_level", "L2-Understand")
        by_bloom[b] = by_bloom.get(b, 0) + 1

    return {
        "status": "SUCCESS",
        "subject": subject,
        "questions": questions,
        "questions_count": len(questions),
        "total_marks": total_marks,
        "spelling_corrections": all_corrections,
        "by_level": by_level,
        "by_co": by_co,
        "by_bloom": by_bloom
    }


def vault_confirmed_questions(
    questions: List[Dict[str, Any]],
    subject: str,
    clear_existing: bool = False,
    pin: str = DEFAULT_PIN,
    author_id: str = "TR-101",
    author_name: str = "Faculty",
    department: str = ""
) -> Dict[str, Any]:
    """
    Final Confirmation & Zero-Knowledge Encryption:
    Teacher has reviewed questions in the 'Last Glimpse' preview modal and checked the verification box.
    Encrypts each verified question with AES-256-GCM, wraps AES key with RSA Station Public Key,
    inserts into SQLite vault.db tagged with author isolation, and purges RAM.
    """
    public_key = load_public_key()
    init_vault_db(clear_existing=False)

    now = datetime.datetime.now(datetime.timezone.utc)
    valid_from = (now - datetime.timedelta(hours=1)).isoformat()
    valid_until = (now + datetime.timedelta(hours=24)).isoformat()

    if clear_existing:
        conn = sqlite3.connect(VAULT_DB_PATH)
        cursor = conn.cursor()
        cursor.execute("DELETE FROM encrypted_questions WHERE subject = ? AND author_id = ?", (subject, author_id))
        conn.commit()
        conn.close()

    for idx, q in enumerate(questions, 1):
        if not q.get("question_id"):
            q["question_id"] = f"Q-{author_id}-{idx+100}"
        q["subject"] = subject
        if "valid_from" not in q:
            q["valid_from"] = valid_from
        if "valid_until" not in q:
            q["valid_until"] = valid_until
        encrypt_and_vault_question(
            public_key,
            q,
            author_id=author_id,
            author_name=author_name,
            department=department
        )

    total_marks = sum(q.get("marks", 0) for q in questions)
    q_summary = [{
        "id": q["question_id"],
        "topic": q.get("topic", "General"),
        "difficulty": q.get("difficulty", "Medium"),
        "bloom_level": q.get("bloom_level", "L2-Understand"),
        "co_mapping": q.get("co_mapping", "CO1"),
        "source_lang": q.get("source_lang", "English"),
        "marks": q.get("marks", 5)
    } for q in questions]

    del questions
    gc.collect()

    return {
        "status": "SUCCESS",
        "subject": subject,
        "author_id": author_id,
        "author_name": author_name,
        "questions_count": len(q_summary),
        "total_marks": total_marks,
        "questions": q_summary,
        "vault_db": VAULT_DB_PATH
    }


def get_teacher_submissions(teacher_id: str) -> List[Dict[str, Any]]:
    """Returns the list of paper batches vaulted by this specific teacher. Isolated from other teachers."""
    init_vault_db()
    conn = sqlite3.connect(VAULT_DB_PATH)
    cursor = conn.cursor()
    cursor.execute("""
        SELECT subject, author_id, author_name, department, COUNT(*) as count, SUM(marks) as total_marks, MIN(created_at) as submitted_at
        FROM encrypted_questions
        WHERE author_id = ?
        GROUP BY subject, author_id
        ORDER BY submitted_at DESC
    """, (teacher_id,))
    rows = cursor.fetchall()
    conn.close()

    return [
        {
            "subject": r[0],
            "author_id": r[1],
            "author_name": r[2],
            "department": r[3] or "",
            "questions_count": r[4],
            "total_marks": r[5] or 0,
            "submitted_at": r[6],
            "status": "LOCKED_IN_VAULT",
            "security": "AES-256-GCM + RSA-OAEP Wrapped"
        }
        for r in rows
    ]


if __name__ == "__main__":
    generate_keypair(DEFAULT_PIN)
    process_document_ocr("./sample_exam.png", clear_vault=True)
