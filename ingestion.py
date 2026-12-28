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
from backend.app.core.database import (
    connect_sqlite as _db_connect_sqlite,
    database_exists_or_postgres as _db_exists_or_pg,
    get_postgres_pool as _db_get_pg_pool,
)
import datetime
import base64
import io
import re
from typing import List, Dict, Any, Tuple, Optional
from PIL import Image
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from encryption_engine import crypto_core as _cc
from spell_corrector import autocorrect_text
from ocr_preprocessor import adaptive_preprocess_image, assess_image_condition
from question_classifier import (
    classify_question_difficulty,
    classify_short_note_type,
    detect_question_type,
    BLOOM_LEVEL_DEFINITIONS,
)
from question_segmenter import (
    segment_question_paper, clean_line_noise, extract_marks_from_text,
    extract_mcq_options, extract_subquestions
)

# Global metadata cache for latest OCR and segmentation run
_LAST_OCR_METADATA = {
    "avg_confidence": 0.95,
    "diagnostics": {},
    "page_count": 1
}

# Enforce UTF-8 stdout encoding for Windows console support
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
elif sys.stdout is not None and hasattr(sys.buffer if hasattr(sys, "buffer") else sys.stdout, "buffer"):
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

VAULT_DB_PATH = "./vault.db"


def _load_recipient_public_keys(recipient_pks: Optional[Dict[str, bytes]] = None) -> Dict[str, bytes]:
    """
    D1(B) fail-closed station key resolver:
    Resolves ACTIVE station public keys from Supabase `print_stations` (when configured)
    or local `print_stations`. Refuses to generate throwaway ephemeral keys so questions
    can NEVER be encrypted into an unrecoverable vault.
    """
    if recipient_pks:
        return {str(k).strip().lower(): bytes(v) for k, v in recipient_pks.items()}

    out: Dict[str, bytes] = {}
    sb_url = (os.environ.get("SUPABASE_URL") or "").strip()
    sb_key = (os.environ.get("SUPABASE_SERVICE_KEY") or os.environ.get("SUPABASE_KEY") or "").strip()
    if sb_url and sb_key and not (sb_url.startswith("mock") or sb_key.startswith("mock")):
        try:
            from supabase import create_client
            sb = create_client(sb_url, sb_key)
            for row in (sb.table("print_stations").select("station_id, mlkem_public_key_b64, status").eq("status", "ACTIVE").execute().data or []):
                sid = str(row.get("station_id") or "").strip().lower()
                pk_b64 = row.get("mlkem_public_key_b64")
                if sid and pk_b64:
                    out[sid] = _cc._b64decode_strict(pk_b64, _cc.MLKEM768_PK_LEN, f"station:{sid}")
        except Exception:
            pass

    if not out and _db_exists_or_pg(VAULT_DB_PATH):
        try:
            conn = _db_connect_sqlite(VAULT_DB_PATH)
            conn.row_factory = sqlite3.Row
            tbls = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            if "print_stations" in tbls:
                for row in conn.execute("SELECT station_id, mlkem_public_key_b64 FROM print_stations WHERE UPPER(status) = 'ACTIVE'").fetchall():
                    sid = str(row["station_id"] or "").strip().lower()
                    if sid and row["mlkem_public_key_b64"]:
                        out[sid] = _cc._b64decode_strict(row["mlkem_public_key_b64"], _cc.MLKEM768_PK_LEN, f"station:{sid}")
            conn.close()
        except Exception:
            pass

    if not out and os.environ.get("ALLOW_LEGACY_PUBLIC_KEY_FALLBACK", "").strip() == "1":
        pk_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "keys", "public_key.json")
        if os.path.exists(pk_path):
            with open(pk_path, "r", encoding="utf-8") as fh:
                meta = json.load(fh)
            pk_b64 = meta.get("public_key") or meta.get("pk")
            if pk_b64:
                out["default"] = _cc._b64decode_strict(pk_b64, _cc.MLKEM768_PK_LEN, "public_key")

    if not out:
        raise RuntimeError(
            "No ACTIVE print station is enrolled. Ask the Print Operator and two COE approvers "
            "to enroll and activate at least one print station before encrypting or uploading questions."
        )
    return out


def init_vault_db(clear_existing: bool = False):
    """Initializes SQLite/PostgreSQL vault database storing ML-KEM-768 ciphertexts and faculty submission metadata."""
    _init_vault_db_unlocked(clear_existing=clear_existing)


def _init_vault_db_unlocked(clear_existing: bool = False):
    conn = _db_connect_sqlite(VAULT_DB_PATH)
    if _db_get_pg_pool() is not None:
        conn.execute("SELECT pg_advisory_xact_lock(73910412)")
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS questions (
            qid BIGINT PRIMARY KEY,
            topic TEXT NOT NULL,
            difficulty TEXT NOT NULL,
            kem_ct TEXT NOT NULL,
            nonce TEXT NOT NULL,
            aes_ct TEXT NOT NULL,
            algo TEXT DEFAULT 'ML-KEM-768+AES-256-GCM',
            aad_version INTEGER NOT NULL DEFAULT 2,
            question_type TEXT NOT NULL DEFAULT 'standard',
            envelopes_json TEXT,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS question_envelopes (
            qid TEXT NOT NULL,
            station_id TEXT NOT NULL,
            key_id TEXT NOT NULL,
            kem_ct TEXT NOT NULL,
            wrapped_dek_nonce TEXT NOT NULL,
            wrapped_dek_ct TEXT NOT NULL,
            algo TEXT NOT NULL DEFAULT 'ML-KEM-768+AES-256-GCM',
            created_at TEXT NOT NULL,
            PRIMARY KEY (qid, station_id)
        )
    """)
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
    if "question_type" not in cols:
        cursor.execute("ALTER TABLE encrypted_questions ADD COLUMN question_type TEXT DEFAULT 'Theoretical'")
    if "difficulty_score" not in cols:
        cursor.execute("ALTER TABLE encrypted_questions ADD COLUMN difficulty_score INTEGER DEFAULT 50")
    if "class_year" not in cols:
        cursor.execute("ALTER TABLE encrypted_questions ADD COLUMN class_year TEXT DEFAULT 'BE'")
    if "semester" not in cols:
        cursor.execute("ALTER TABLE encrypted_questions ADD COLUMN semester TEXT DEFAULT 'Semester VII'")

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
    conn = _db_connect_sqlite(VAULT_DB_PATH)
    try:
        cursor = conn.cursor()
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS paper_blueprints (
                subject TEXT PRIMARY KEY,
                blueprint_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
        """)
        cols = {r[1] for r in cursor.execute("PRAGMA table_info(paper_blueprints)").fetchall()}
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        bp_json = json.dumps(blueprint)
        if "pattern_id" in cols and "name" in cols:
            import hashlib
            pid = str((blueprint or {}).get("pattern_id") or f"subj_{subject.strip().lower().replace(' ', '_')}").strip()
            pname = str((blueprint or {}).get("name") or f"{subject} Blueprint").strip()
            ptype = str((blueprint or {}).get("exam_type") or "CUSTOM").strip()
            phash = str((blueprint or {}).get("pattern_hash") or hashlib.sha256(bp_json.encode("utf-8")).hexdigest()).strip()
            if "pattern_hash" in cols:
                cursor.execute("""
                    INSERT OR REPLACE INTO paper_blueprints (
                        pattern_id, subject, name, exam_type, is_system_preset, blueprint_json, pattern_hash, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    pid,
                    subject,
                    pname,
                    ptype,
                    1 if (blueprint or {}).get("is_system_preset") else 0,
                    bp_json,
                    phash,
                    now_iso,
                ))
            else:
                cursor.execute("""
                    INSERT OR REPLACE INTO paper_blueprints (
                        pattern_id, subject, name, exam_type, is_system_preset, blueprint_json, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """, (
                    pid,
                    subject,
                    pname,
                    ptype,
                    1 if (blueprint or {}).get("is_system_preset") else 0,
                    bp_json,
                    now_iso,
                ))
        else:
            cursor.execute("""
                INSERT OR REPLACE INTO paper_blueprints (subject, blueprint_json, updated_at)
                VALUES (?, ?, ?)
            """, (subject, bp_json, now_iso))
        conn.commit()
    finally:
        conn.close()
    print(f"  [📋 BLUEPRINT] Saved examination blueprint for '{subject}'.")


def get_paper_blueprint(subject: str) -> Optional[Dict[str, Any]]:
    """Retrieves the active paper blueprint for a subject, or None if not set."""
    if not _db_exists_or_pg(VAULT_DB_PATH):
        return None
    conn = _db_connect_sqlite(VAULT_DB_PATH)
    try:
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
    finally:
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
    lines, _ = cluster_easyocr_boxes_with_confidence(ocr_results, y_threshold)
    return lines


def cluster_easyocr_boxes_with_confidence(ocr_results: List[Any], y_threshold: float = 14.0) -> Tuple[List[str], float]:
    """
    Clusters EasyOCR 2D bounding boxes into natural horizontal reading lines
    and computes overall average recognition confidence.
    """
    if not ocr_results:
        return [], 0.95

    # Calculate average bounding box height to set adaptive y_threshold
    heights = []
    confidences = []
    for b in ocr_results:
        if len(b) > 0 and len(b[0]) >= 3:
            h = abs(b[0][2][1] - b[0][0][1])
            if h > 2:
                heights.append(h)
        if len(b) > 2 and isinstance(b[2], (int, float)):
            confidences.append(float(b[2]))

    adaptive_thresh = (sum(heights) / len(heights) * 0.55) if heights else y_threshold
    thresh = max(8.0, min(24.0, adaptive_thresh))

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

        if curr_y is None or abs(y0 - curr_y) < thresh:
            curr_line.append((x0, text))
            if curr_y is None:
                curr_y = y0
            else:
                curr_y = (curr_y + y0) / 2
        else:
            curr_line.sort(key=lambda x: x[0])
            raw_line = " ".join(t[1] for t in curr_line)
            clean_l = clean_line_noise(raw_line)
            if clean_l:
                lines.append(clean_l)
            curr_line = [(x0, text)]
            curr_y = y0

    if curr_line:
        curr_line.sort(key=lambda x: x[0])
        raw_line = " ".join(t[1] for t in curr_line)
        clean_l = clean_line_noise(raw_line)
        if clean_l:
            lines.append(clean_l)

    avg_conf = float(sum(confidences) / len(confidences)) if confidences else 0.92
    return lines, round(avg_conf, 3)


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
    if symbol_count / max(total_len, 1) > 0.12:
        return False

    # 3. Ratio of standard alphabetic characters
    alpha_count = sum(1 for c in text if c.isalpha())
    if alpha_count / max(total_len, 1) < 0.40:
        return False

    # 4. Check for real words extracted by PyMuPDF
    words = re.findall(r'\b[a-zA-Z]{3,}\b', clean)
    if len(words) < 4:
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
    if sym_count / max(total_len, 1) > 0.12:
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


def extract_pages_with_metadata(file_path: str) -> Tuple[List[List[str]], float, Dict[str, Any]]:
    """
    Master Multi-Format Page Extraction Engine with Adaptive Preprocessing:
    - Word (.docx): Vector text extraction (1.0 confidence)
    - PDF: Native vector text per-page, with automatic high-res (200 DPI) adaptive OCR fallback
      applying deskewing, shadow removal, and CLAHE for scanned/corrupted pages.
    - Images: Condition-aware adaptive preprocessing + neural OCR with line clustering.
    - Plain text: UTF-8 parsing.
    Returns: (pages_lines: List[List[str]], avg_ocr_confidence: float, diagnostics: dict)
    """
    print(f"  [📷 LIGHT OCR] Reading document from: {file_path}")
    pages_lines: List[List[str]] = []
    confs: List[float] = []
    diag_summary: Dict[str, Any] = {}

    if os.path.exists(file_path):
        ext = os.path.splitext(file_path)[1].lower()

        # 1. Word Documents (.docx / reject legacy binary .doc clearly)
        if ext == '.doc':
            msg = "Legacy binary .doc format is not supported. Please convert/save the document as .docx, .pdf, or an image."
            print(f"  [📷 LIGHT OCR] {msg}")
            diag_summary["format"] = "doc_unsupported"
            diag_summary["error"] = msg
        elif ext == '.docx':
            print(f"  [📷 LIGHT OCR] Parsing Microsoft Word document: {file_path}")
            raw_lines = extract_docx_lines(file_path)
            if raw_lines:
                pages_lines.append(raw_lines)
                confs.append(1.0)
                diag_summary["format"] = "docx"
                print(f"  [📷 LIGHT OCR] Extracted {len(raw_lines)} lines from Word document.")
            else:
                diag_summary["format"] = "docx"
                diag_summary["error"] = "No readable paragraphs or tables found inside .docx file."

        # 2. PDF Documents: Process page-by-page so corrupted font glyph pages get visual OCR
        elif ext == '.pdf' and fitz is not None:
            try:
                doc = fitz.open(file_path)
                ocr_reader = None
                max_scanned_ocr_pages = int(os.getenv("MAX_SCANNED_OCR_PAGES", "12"))
                scanned_ocr_count = 0

                for p_idx, page in enumerate(doc):
                    txt = page.get_text() or ""
                    if is_readable_page_text(txt):
                        # Clean direct vector text
                        page_lines = [l.strip() for l in txt.split("\n") if l.strip()]
                        pages_lines.append(page_lines)
                        confs.append(1.0)
                        print(f"  [⚡ LIGHT OCR] Page {p_idx + 1}: Instant direct vector extraction ({len(page_lines)} lines).")
                    else:
                        if scanned_ocr_count >= max_scanned_ocr_pages:
                            print(f"  [ℹ️ VISION OCR] Page {p_idx + 1}: Reached maximum OCR page limit ({max_scanned_ocr_pages}). Skipping further scanned pages.")
                            diag_summary["skipped_scanned_pages"] = diag_summary.get("skipped_scanned_pages", 0) + 1
                            continue
                        scanned_ocr_count += 1
                        # Corrupted CID font glyphs or scanned page: engage adaptive visual OCR
                        print(f"  [📷 VISION OCR] Page {p_idx + 1}: Scanned page or font encoding mismatch detected. Running adaptive 200 DPI OCR...")
                        # Render at crisp 200 DPI for high-accuracy OCR inference
                        pix = page.get_pixmap(dpi=200)
                        img_np = np.frombuffer(pix.samples, dtype=np.uint8).reshape((pix.height, pix.width, pix.n))
                        if pix.n == 4:
                            img_np = img_np[:, :, :3]

                        # Adaptive OpenCV Preprocessing (Deskew + Flatten Lighting + CLAHE + Sharpen)
                        preprocessed_rgb, p_diag = adaptive_preprocess_image(img_np, deskew=True, remove_shadows=True)
                        diag_summary[f"page_{p_idx+1}"] = p_diag

                        # Tier 1: Multimodal Vision-Language Model (GLM-OCR)
                        glm_text = None
                        try:
                            from glm_ocr import extract_exam_text_with_glm_ocr
                            glm_text = extract_exam_text_with_glm_ocr(preprocessed_rgb)
                        except Exception as ge:
                            print(f"  [🧠 GLM-OCR] Vision engine note: {ge}")

                        if glm_text and len(glm_text.strip()) > 20:
                            page_lines = [l.strip() for l in glm_text.split('\n') if l.strip()]
                            p_conf = 0.98
                            pages_lines.append(page_lines)
                            confs.append(p_conf)
                            print(f"  [🧠 GLM-OCR] Page {p_idx + 1}: Vision-Language transcription completed ({len(page_lines)} lines, conf: {p_conf:.2f}).")
                        else:
                            # Tier 2: EasyOCR Neural Line Clustering Fallback
                            if ocr_reader is None:
                                ocr_reader = get_easyocr_reader()
                            if ocr_reader is not None:
                                results = ocr_reader.readtext(preprocessed_rgb)
                                page_lines, p_conf = cluster_easyocr_boxes_with_confidence(results)
                                pages_lines.append(page_lines)
                                confs.append(p_conf)
                                print(f"  [📷 LIGHT OCR] Page {p_idx + 1}: Visual OCR completed ({len(page_lines)} lines, conf: {p_conf:.2f}).")
            except Exception as e:
                print(f"  [📷 VISION OCR] PDF processing note: {e}")
                diag_summary["error"] = f"PDF extraction error: {e}"

        # 3. Image formats (PNG, JPG, BMP, TIFF, WebP, GIF, JFIF)
        elif ext in ['.png', '.jpg', '.jpeg', '.bmp', '.tiff', '.tif', '.webp', '.gif', '.jfif']:
            print(f"  [📷 VISION OCR] Processing image file with adaptive preprocessing: {file_path}")
            try:
                # Run condition-aware preprocessing pipeline
                preprocessed_rgb, img_diag = adaptive_preprocess_image(file_path, deskew=True, remove_shadows=True)
                diag_summary["image"] = img_diag
                print(f"  [📷 PREPROCESSOR] Applied steps: {img_diag.get('applied_steps', [])}")

                # Tier 1: Multimodal Vision-Language Model (GLM-OCR)
                glm_text = None
                try:
                    from glm_ocr import extract_exam_text_with_glm_ocr
                    glm_text = extract_exam_text_with_glm_ocr(preprocessed_rgb)
                except Exception as ge:
                    print(f"  [🧠 GLM-OCR] Image extraction note: {ge}")

                if glm_text and len(glm_text.strip()) > 20:
                    img_lines = [l.strip() for l in glm_text.split('\n') if l.strip()]
                    img_conf = 0.98
                    pages_lines.append(img_lines)
                    confs.append(img_conf)
                    print(f"  [🧠 GLM-OCR] Image VLM transcription completed ({len(img_lines)} lines, conf: {img_conf:.2f}).")
                else:
                    # Tier 2: EasyOCR Neural Line Clustering Fallback
                    reader = get_easyocr_reader()
                    if reader is not None:
                        results = reader.readtext(preprocessed_rgb)
                        img_lines, img_conf = cluster_easyocr_boxes_with_confidence(results)
                        pages_lines.append(img_lines)
                        confs.append(img_conf)
                        print(f"  [📷 LIGHT OCR] Image OCR completed ({len(img_lines)} lines, conf: {img_conf:.2f}).")
                    else:
                        diag_summary["error"] = "No OCR backend available (GLM-OCR and EasyOCR unavailable)."
            except Exception as e:
                print(f"  [📷 VISION OCR] Image OCR note: {e}")
                diag_summary["error"] = f"Image OCR error: {e}"

        # 4. Plain text formats (.txt, .md, .json)
        elif ext in ['.txt', '.md', '.json']:
            try:
                with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                    raw_lines = [l.strip() for l in f.readlines() if l.strip()]
                    if raw_lines:
                        pages_lines.append(raw_lines)
                        confs.append(1.0)
                    else:
                        diag_summary["error"] = "Uploaded text file is empty."
            except Exception as e:
                diag_summary["error"] = f"Text read error: {e}"
        else:
            diag_summary["error"] = f"Unsupported file format '{ext}'. Please upload PDF, DOCX, TXT, or PNG/JPG/WebP/TIFF images."
    else:
        diag_summary["error"] = f"Uploaded file not found on server: {file_path}"

    avg_conf = float(sum(confs) / len(confs)) if confs else 0.0
    return pages_lines, round(avg_conf, 3), diag_summary


def extract_text_from_file(file_path: str) -> str:
    """
    Light OCR & Multi-Format Ingestion:
    - Word (.docx): Instant extraction (<10ms)
    - PDF: Page-by-page direct text extraction (<10ms) with adaptive visual OCR fallback (200 DPI, deskew, shadow removal, CLAHE)
    - Images: High-speed adaptive scaled OCR
    - Plain text: Instant reading
    Never substitutes hardcoded sample questions when extraction yields nothing.
    """
    global _LAST_OCR_METADATA
    pages_lines, avg_conf, diags = extract_pages_with_metadata(file_path)

    _LAST_OCR_METADATA = {
        "avg_confidence": avg_conf,
        "diagnostics": diags,
        "page_count": max(1, len(pages_lines)),
        "error": diags.get("error"),
    }

    flat_lines = []
    for p in pages_lines:
        flat_lines.extend(p)

    if not flat_lines:
        print(f"  [📷 LIGHT OCR] Extraction returned empty text ({diags.get('error') or 'no readable lines'}).")
        return ""

    return "\n".join(flat_lines)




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
    Cognitive Bloom's Taxonomy & Multi-Factor Difficulty Classifier:
    Returns (difficulty: 'Easy'|'Medium'|'Hard', bloom_level: 'L1'..'L6', marks: int, topic: str).
    """
    diff_info = classify_question_difficulty(text)
    difficulty = diff_info["difficulty"]
    best_level = diff_info["bloom_level"]
    rec_marks = 10 if difficulty == "Hard" else (5 if difficulty == "Medium" else 2)

    clean_text = text.lower()
    topic = "General"
    if any(k in clean_text for k in ["mining", "cluster", "classification", "apriori", "warehouse", "olap", "schema", "kdd", "dbscan", "birch"]):
        topic = "Data Mining & Analytics"
    elif any(k in clean_text for k in ["crypto", "encrypt", "rsa", "aes", "cipher", "hash", "key", "zero-knowledge", "security", "signature", "kyber", "ml-kem"]):
        topic = "Cryptography"
    elif any(k in clean_text for k in ["os", "thread", "process", "memory", "kernel", "urandom", "tmpfs", "deadlock", "semaphore"]):
        topic = "Operating Systems"
    elif any(k in clean_text for k in ["network", "tcp", "http", "api", "packet", "security", "firewall", "router", "udp"]):
        topic = "Network Security"
    elif any(k in clean_text for k in ["algorithm", "complexity", "graph", "tree", "sort", "search", "dynamic programming", "dijkstra"]):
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
    header_text = "\n".join(raw_text.split("\n")[:35])
    header_upper = header_text.upper()

    # 1. Explicit Subject / Course header matching (including Mumbai University Paper Subject Code)
    mu_subj = re.search(r'(?i)Paper\s*Subject\s*Code\s*[:\-]?\s*(?:\d+)?\s*([a-zA-Z\s\&\-\+\/]+)', header_text)
    if mu_subj:
        cand = mu_subj.group(1).strip()
        cand = re.sub(r'(?i)\s*(?:sem|time|max|qp\s*code|hours|marks).*$', '', cand).strip()
        cand = re.sub(r'[\(\[\{].*?[\)\]\}]', '', cand).strip()
        if re.search(r'(?i)\bA[lI]\s*(?:and|\&)\s*DS(?:\s*[-_]?\s*II)?\b', cand):
            return "Artificial Intelligence & Data Science"
        if len(cand) >= 3 and cand.lower() not in ["none", "all", "examination", "question paper"]:
            return cand

    subj_match = re.search(
        r'(?i)(?:subject(?:\s*name)?|course(?:\s*name|\s*title)?|sub)\s*[:\-]\s*([^\n\r]+)',
        header_text
    )
    if subj_match:
        cand = subj_match.group(1).strip()
        # Clean trailing boilerplate like marks, time, date, code
        cand = re.sub(r'(?i)\s*(?:time|max\s*marks|marks|sem|code|date|co[1-6]|q\.?\s*no).*$', '', cand).strip()
        cand = re.sub(r'[\(\[\{].*?[\)\]\}]', '', cand).strip()
        if re.search(r'(?i)\bA[lI]\s*(?:and|\&)\s*DS(?:\s*[-_]?\s*II)?\b', cand):
            return "Artificial Intelligence & Data Science"
        if len(cand) >= 3 and cand.lower() not in ["none", "all", "examination", "question paper", "test", "ia", "internal assessment"]:
            return cand

    # 2. Acronym & Standard University Abbreviations
    acronym_map = {
        r'\bA[lI]\s*(?:and|\&)\s*DS\b': "Artificial Intelligence & Data Science",
        r'\bAIDS\b': "Artificial Intelligence & Data Science",
        r'\bDMBI\b': "Data Mining & Business Intelligence",
        r'\bCNS\b': "Cryptography & Network Security",
        r'\bDBMS\b': "Database Management Systems",
        r'\bRDBMS\b': "Relational Database Management Systems",
        r'\bSPCC\b': "System Programming & Compiler Construction",
        r'\bAOA\b': "Analysis of Algorithms",
        r'\bBDA\b': "Big Data Analytics",
        r'\bNLP\b': "Natural Language Processing",
        r'\bIOT\b': "Internet of Things",
        r'\bIR\b': "Information Retrieval",
        r'\bCC\b': "Cloud Computing",
        r'\bSE\b': "Software Engineering",
        r'\bCN\b': "Computer Networks",
        r'\bOS\b': "Operating Systems",
        r'\bAI\b': "Artificial Intelligence",
        r'\bML\b': "Machine Learning",
        r'\bDL\b': "Deep Learning",
    }
    for pat, subj_title in acronym_map.items():
        if re.search(pat, header_upper):
            return subj_title

    # 3. Comprehensive University Subject Dictionary
    subject_patterns = [
        (r'artificial\s*intelligence\s*(?:and|\&)\s*data\s*science|ai\s*(?:and|\&)\s*ds', "Artificial Intelligence & Data Science"),
        (r'information\s*retrieval', "Information Retrieval"),
        (r'internet\s*of\s*things|iot\b', "Internet of Things"),
        (r'cloud\s*computing', "Cloud Computing"),
        (r'data\s*mining|business\s*intelligence', "Data Mining & Business Intelligence"),
        (r'cryptograph|network\s*security', "Cryptography & Network Security"),
        (r'computer\s*networks?|\bnetworking\b', "Computer Networks"),
        (r'database|dbms|sql\b', "Database Management Systems"),
        (r'operating\s*systems?|unix|linux', "Operating Systems"),
        (r'software\s*engineering', "Software Engineering"),
        (r'big\s*data\s*analytics|\bbig\s*data\b', "Big Data Analytics"),
        (r'machine\s*learning', "Machine Learning"),
        (r'deep\s*learning|neural\s*network', "Deep Learning"),
        (r'artificial\s*intelligence|\bai\b', "Artificial Intelligence"),
        (r'natural\s*language\s*processing|\bnlp\b', "Natural Language Processing"),
        (r'data\s*structures?|\balgorithms?\b', "Data Structures & Algorithms"),
        (r'cyber\s*(?:security|forensics)', "Cyber Security"),
        (r'blockchain', "Blockchain Technology"),
        (r'mobile\s*app(?:lication)?\s*development', "Mobile Application Development"),
        (r'engineering\s*mathematics|calculus|linear\s*algebra', "Engineering Mathematics"),
        (r'programming\s*in\s*c|python|java\b', "Computer Programming"),
    ]

    for pat, subj_name in subject_patterns:
        if re.search(pat, header_text, re.IGNORECASE):
            return subj_name

    # Check whole document if header did not match
    full_sample = raw_text[:3000]
    for pat, subj_name in subject_patterns:
        if re.search(pat, full_sample, re.IGNORECASE):
            return subj_name

    return "General Engineering"


def parse_and_classify_questions(
    raw_text: str,
    custom_cos: Optional[List[str]] = None,
    subject_override: Optional[str] = None,
    default_marks_hint: Optional[int] = None,
    paper_mode: str = "theory"
) -> Tuple[str, List[Dict[str, Any]]]:
    """
    Parses extracted text, applies multi-lingual translation, segments individual questions into clean blocks,
    and applies Bloom's Taxonomy & Difficulty Classification with auto-spellcheck.
    Supports paper_mode='theory' (Descriptive/MU) and paper_mode='mcq' (Objective MCQ).
    """
    if default_marks_hint is None:
        if paper_mode and paper_mode.lower() == "mcq":
            default_marks_hint = 1
        else:
            try:
                from question_segmenter import detect_marks_from_header_or_text
                top_lines = [l.strip() for l in raw_text.split("\n")[:10] if l.strip()]
                for tl in top_lines:
                    if re.search(r'(?i)\b(?:max(?:\.|\:)?\s*marks|total\s*marks|maximum\s*marks)\b', tl):
                        continue
                    m_cand = detect_marks_from_header_or_text(tl)
                    if m_cand and 1 <= m_cand <= 20:
                        default_marks_hint = m_cand
                        break
            except Exception:
                pass
    elif default_marks_hint and default_marks_hint > 20:
        default_marks_hint = None

    detected = detect_subject(raw_text)
    if subject_override and subject_override.strip() and subject_override.strip().lower() not in ("auto", "null", "undefined"):
        subject = subject_override.strip()
    elif detected and detected != "General Engineering":
        subject = detected
    else:
        subject = detected or "Computer Science"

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

            diff_res = classify_question_difficulty(clean_txt, marks=q_meta["marks"])
            q_meta["difficulty"] = diff_res["difficulty"]
            q_meta["difficulty_score"] = diff_res["difficulty_score"]
            q_meta["difficulty_confidence"] = diff_res["confidence"]
            q_meta["pedagogical_type"] = diff_res["question_type"]
            q_meta["question_type"] = diff_res.get("short_note_type") or classify_short_note_type(clean_txt, marks=q_meta["marks"])
            q_meta["scores"] = diff_res["scores"]
            q_meta["question_number"] = str(len(questions)+1)
            q_meta["section"] = None
            q_meta["page"] = 1
            q_meta["ocr_confidence"] = 1.0
            q_meta["extraction_confidence"] = 1.0
            q_meta["subquestions"] = []
            q_meta["options"] = []
            q_meta["question_text"] = clean_txt
            q_meta["needs_review"] = diff_res["needs_review"]

            if q_meta["topic"] == "General":
                q_meta["topic"] = topic
            questions.append(q_meta)

    # 2. Autonomous Examination Table Format Detection (requires explicit pipe/column header or 2+ trailing Marks CO BL rows)
    elif bool(
        re.search(r'(?i)Q\.?\s*No\.?\s*[\|\t ].*Questions.*Marks', raw_text) or
        len(re.findall(r'\|.*\|.*\|', raw_text)) >= 2 or
        len(re.findall(r'(?im)\b\d{1,2}\s+CO[1-6]\s+L[1-6]\s*$', raw_text)) >= 2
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
            diff_res = classify_question_difficulty(content, marks=marks)
            q_meta = {
                "question_id": f"Q-AUTO-{len(questions)+101}",
                "question_number": str(current_q_num) if current_q_num else str(len(questions)+1),
                "section": None,
                "subject": subject,
                "topic": inferred_topic if inferred_topic != "General" else subject,
                "difficulty": diff_res["difficulty"],
                "difficulty_score": diff_res["difficulty_score"],
                "difficulty_confidence": diff_res["confidence"],
                "pedagogical_type": diff_res["question_type"],
                "question_type": diff_res.get("short_note_type") or classify_short_note_type(content, marks=marks),
                "scores": diff_res["scores"],
                "bloom_level": bl,
                "co_mapping": co,
                "source_lang": "English",
                "marks": marks,
                "page": 1,
                "ocr_confidence": _LAST_OCR_METADATA.get("avg_confidence", 0.95),
                "extraction_confidence": 0.95,
                "subquestions": [],
                "options": [],
                "question_text": content,
                "needs_review": diff_res["needs_review"],
                "valid_from": valid_from,
                "valid_until": valid_until,
                "content": content,
                "spelling_corrections": []
            }
            questions.append(q_meta)

    # 3. Intelligent multi-format exam paper question segmentation & classification
    if not questions:
        ocr_conf = _LAST_OCR_METADATA.get("avg_confidence", 0.95)
        pages_input = [raw_text.split("\n")]
        parsed_items = segment_question_paper(pages_input, subject=subject, default_marks_hint=default_marks_hint, paper_mode=paper_mode)

        if not parsed_items:
            chunks = [p.strip() for p in raw_text.split('\n\n') if len(p.strip()) > 15]
            for c_idx, ch in enumerate(chunks, 1):
                if is_valid_question_block(ch):
                    m_val, c_text = extract_marks_from_text(ch, fallback_marks=default_marks_hint)
                    parsed_items.append({
                        "question_number": str(c_idx),
                        "section": None,
                        "page": 1,
                        "raw_text": c_text,
                        "marks": m_val,
                        "subquestions": [],
                        "options": []
                    })

        # Manual-correction fallback: if OCR/text extracted content but regex segmentation matched 0 blocks,
        # surface the actual detected text as editable review card(s) instead of failing or injecting prefed samples.
        if not parsed_items and raw_text and len(raw_text.strip()) >= 8:
            raw_chunks = [c.strip() for c in re.split(r'\n\s*\n+', raw_text.strip()) if len(c.strip()) >= 8]
            if not raw_chunks:
                raw_chunks = [raw_text.strip()]
            for r_idx, rc in enumerate(raw_chunks, 1):
                parsed_items.append({
                    "question_number": str(r_idx),
                    "section": "Detected Document Text (Review & Split Manually)",
                    "page": 1,
                    "raw_text": rc,
                    "marks": default_marks_hint or (1 if paper_mode == 'mcq' else 5),
                    "subquestions": [],
                    "options": [],
                    "raw_ocr_fallback": True,
                })

        for idx, item in enumerate(parsed_items, 1):
            content_text = item["raw_text"]
            if not content_text or len(content_text.strip()) < 5:
                continue

            # Skip standalone instruction lines that got parsed as questions
            if re.search(r'(?i)^\s*(?:(?:solve|answer|attempt|write\s+short\s+notes?\s+on|note\s*:)\s*(?:any|all|\d+|the|two|three|four|five)|question\s*no\.?\s*\d+\s*is\s*compulsory|figures\s*to\s*the\s*right)\b', content_text.strip()):
                continue

            translated_text, src_lang = detect_and_translate_text(content_text)
            co, b_lvl, _, clean_content, marks_calc, topic, corrections = extract_co_and_bloom(
                translated_text, default_idx=idx, custom_cos=custom_cos
            )

            item_m = item.get("marks")
            final_marks = item_m if (item_m and 1 <= item_m <= 20) else None

            # Check if clean_content contains trailing OCR marks/margin noise (e.g. '0 8 E 6 7 6 1 10 marks.')
            detected_m, text_cleaned = extract_marks_from_text(clean_content, fallback_marks=final_marks)
            if detected_m and 1 <= detected_m <= 20 and (not final_marks or detected_m != 5):
                final_marks = detected_m
            clean_content = text_cleaned if (text_cleaned and len(text_cleaned) >= 5) else clean_content

            if not final_marks or final_marks > 20:
                if default_marks_hint and 1 <= default_marks_hint <= 20:
                    final_marks = default_marks_hint
                elif marks_calc and 1 <= marks_calc <= 20:
                    final_marks = marks_calc
                else:
                    q_num_s = str(item.get("question_number", ""))
                    is_main_later = any(q_num_s.startswith(p) for p in ("Q2", "Q3", "Q4", "Q5", "Q6", "2", "3", "4", "5", "6"))
                    final_marks = 1 if paper_mode == 'mcq' else (10 if is_main_later else 5)

            subqs = item.get("subquestions", [])
            opts = item.get("options", [])
            correct_ans = item.get("correct_answer")

            diff_res = classify_question_difficulty(
                clean_content,
                marks=final_marks,
                subquestion_count=len(subqs),
                has_options=bool(opts)
            )

            bloom_final = b_lvl if b_lvl != "L2-Understand" else diff_res["bloom_level"]
            diff_final = diff_res["difficulty"]
            ped_type = item.get("pedagogical_type") or ("MCQ" if (bool(opts) or paper_mode == "mcq") else diff_res["question_type"])
            raw_qt = str(item.get("question_type") or "").strip().lower()
            q_type = raw_qt if raw_qt in ("short_note", "standard") else (
                "standard" if (bool(opts) or paper_mode == "mcq")
                else (diff_res.get("short_note_type") or classify_short_note_type(
                    clean_content, marks=final_marks, subquestion_count=len(subqs), has_options=bool(opts)
                ))
            )

            q_meta = {
                "question_id": f"Q-PAPER-{idx+100}",
                "question_number": item.get("question_number", str(idx)),
                "section": item.get("section"),
                "subject": subject,
                "topic": topic,
                "difficulty": diff_final,
                "difficulty_score": diff_res["difficulty_score"],
                "difficulty_confidence": diff_res["confidence"],
                "pedagogical_type": ped_type,
                "question_type": q_type,
                "scores": diff_res["scores"],
                "needs_review": diff_res["needs_review"] or (ocr_conf < 0.70) or bool(item.get("raw_ocr_fallback")),
                "raw_ocr_fallback": bool(item.get("raw_ocr_fallback")),
                "bloom_level": bloom_final,
                "co_mapping": co,
                "source_lang": src_lang,
                "marks": final_marks,
                "page": item.get("page", 1),
                "ocr_confidence": ocr_conf,
                "extraction_confidence": 0.95 if item.get("question_number") else 0.80,
                "subquestions": subqs,
                "options": opts,
                "correct_answer": correct_ans,
                "question_text": clean_content,
                "valid_from": valid_from,
                "valid_until": valid_until,
                "content": clean_content,
                "spelling_corrections": corrections
            }
            questions.append(q_meta)

    from dedup_engine import scan_duplicates
    questions = scan_duplicates(questions, threshold=85.0)["questions"]

    print(f"  [📷 LIGHT OCR + 🧠 NLP Engine] Classified {len(questions)} clean questions for Subject: '{subject}'")
    return subject, questions


def encrypt_and_vault_question(
    recipient_pks: Any,
    q_data: Dict[str, Any],
    author_id: str = "TR-101",
    author_name: str = "Faculty",
    department: str = "",
    class_year: str = "BE",
    semester: str = "Semester VII"
):
    """
    Encrypts question content strictly using ML-KEM-768 D1(B) multi-recipient
    envelopes + AES-256-GCM (AAD v2) and inserts into vault.db (insert-only).
    """
    pks_map = recipient_pks if isinstance(recipient_pks, dict) else _load_recipient_public_keys()
    raw_qt = str(q_data.get("question_type") or "").strip().lower()
    if raw_qt in ("short_note", "standard"):
        q_type_final = raw_qt
    else:
        q_type_final = classify_short_note_type(
            q_data.get("content", ""),
            marks=int(q_data.get("marks") or 5),
            subquestion_count=len(q_data.get("subquestions") or []),
            has_options=bool(q_data.get("options")),
        )
    ped_type_final = q_data.get("pedagogical_type") or ("MCQ" if q_data.get("options") else "Theoretical")
    payload_dict = {
        "question_id": q_data["question_id"],
        "subject": q_data["subject"],
        "topic": q_data["topic"],
        "difficulty": q_data.get("difficulty", "Medium"),
        "bloom_level": q_data.get("bloom_level", "L2-Understand"),
        "co_mapping": q_data.get("co_mapping", "CO1"),
        "source_lang": q_data.get("source_lang", "English"),
        "marks": q_data["marks"],
        "text": q_data["content"],
        "content": q_data["content"],
        "options": q_data.get("options", []),
        "correct_answer": q_data.get("correct_answer"),
        "diagram_data": q_data.get("diagram_data"),
        "has_diagram": bool(q_data.get("diagram_data")),
        "question_type": q_type_final,
        "pedagogical_type": ped_type_final,
        "difficulty_score": int(q_data.get("difficulty_score", 50)),
        "author_id": author_id,
        "author_name": author_name,
        "class_year": class_year,
        "semester": semester,
    }
    payload_json = json.dumps(payload_dict, ensure_ascii=False)

    conn = _db_connect_sqlite(VAULT_DB_PATH)
    cursor = conn.cursor()
    created_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
    max_row = cursor.execute("SELECT COALESCE(MAX(qid), 0) FROM questions").fetchone()
    next_qid = int(max_row[0] or 0) + 1
    diff_norm = str(q_data.get("difficulty", "medium")).strip().lower()
    if diff_norm not in ("easy", "medium", "hard"):
        diff_norm = "medium"

    enc_rec = _cc.encrypt_question_for_recipients(
        {"qid": next_qid, "topic": q_data["subject"], "difficulty": diff_norm, "text": payload_json},
        pks_map,
    )
    envelopes_json = json.dumps(enc_rec["envelopes"], sort_keys=True)
    cursor.execute(
        """
        INSERT INTO questions (
            qid, topic, difficulty, kem_ct, nonce, aes_ct, algo, aad_version, question_type, envelopes_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, 2, ?, ?, ?)
        """,
        (
            next_qid,
            q_data["subject"],
            diff_norm,
            enc_rec["kem_ct"],
            enc_rec["nonce"],
            enc_rec["aes_ct"],
            enc_rec["algo"],
            q_type_final,
            envelopes_json,
            created_at,
        ),
    )
    for sid_norm, env in enc_rec["envelopes"].items():
        cursor.execute(
            """
            INSERT INTO question_envelopes (
                qid, station_id, key_id, kem_ct, wrapped_dek_nonce, wrapped_dek_ct, algo, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                str(next_qid),
                sid_norm,
                env["key_id"],
                env["kem_ct"],
                env["wrapped_dek_nonce"],
                env["wrapped_dek_ct"],
                enc_rec["algo"],
                created_at,
            ),
        )

    # Insert-only non-plaintext metadata index (unique question_id) for inventory/submission telemetry
    q_id_str = str(q_data["question_id"])
    existing_meta = cursor.execute(
        "SELECT 1 FROM encrypted_questions WHERE question_id = ?", (q_id_str,)
    ).fetchone()
    if existing_meta:
        q_id_str = f"{q_id_str}-{next_qid}"
    cursor.execute("""
        INSERT INTO encrypted_questions (
            question_id, subject, topic, difficulty, bloom_level, co_mapping, source_lang, marks, valid_from, valid_until, enc_key_blob, ciphertext_blob, created_at, author_id, author_name, department, question_type, difficulty_score, class_year, semester
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        q_id_str,
        q_data["subject"],
        q_data["topic"],
        q_data.get("difficulty", "Medium"),
        q_data.get("bloom_level", "L2-Understand"),
        q_data.get("co_mapping", "CO1"),
        q_data.get("source_lang", "English"),
        q_data["marks"],
        q_data["valid_from"],
        q_data["valid_until"],
        b"MLKEM768-D1B",
        b"",
        created_at,
        author_id,
        author_name,
        department,
        q_type_final,
        int(q_data.get("difficulty_score", 50)),
        class_year,
        semester
    ))
    conn.commit()
    conn.close()

    print(f"  [🔒 VAULT] Stored ML-KEM-768 D1(B) ciphertext for [{q_id_str}] ({q_data['marks']} marks, Level: {q_data.get('difficulty')} | {q_data.get('bloom_level')} | {q_data.get('co_mapping')})")


def process_document_ocr(file_path: str, clear_vault: bool = True) -> Dict[str, Any]:
    """Full AI Ingestion Pipeline: Light OCR -> Translate -> Segment -> ML-KEM-768 D1(B) Encrypt -> Vault Storage -> Purge."""
    recipient_pks = _load_recipient_public_keys()
    init_vault_db(clear_existing=clear_vault)

    # Step 1: Light OCR / Document Extraction
    raw_text = extract_text_from_file(file_path)
    if not raw_text or not raw_text.strip():
        err_detail = (_LAST_OCR_METADATA or {}).get("error") or "No readable text detected in uploaded document."
        raise ValueError(err_detail)

    # Step 2: Automated Translation, Segmentation & Bloom Classification
    subject, questions = parse_and_classify_questions(raw_text)

    # Step 3: Encrypt and vault question blocks
    for q in questions:
        encrypt_and_vault_question(recipient_pks, q)

    total_marks = sum(q["marks"] for q in questions)
    q_summary = [{
        "id": q["question_id"],
        "topic": q["topic"],
        "difficulty": q["difficulty"],
        "bloom_level": q.get("bloom_level", "L2-Understand"),
        "co_mapping": q.get("co_mapping", "CO1"),
        "source_lang": q.get("source_lang", "English"),
        "marks": q["marks"],
        "question_type": q.get("question_type", "Theoretical"),
        "difficulty_score": q.get("difficulty_score", 50)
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
    recipient_pks = _load_recipient_public_keys()
    init_vault_db(clear_existing=clear_vault)

    subject, questions = parse_and_classify_questions(raw_text)
    if subject_override and subject_override.strip():
        subject = subject_override.strip()
        for q in questions:
            q["subject"] = subject

    for q in questions:
        encrypt_and_vault_question(recipient_pks, q)

    total_marks = sum(q["marks"] for q in questions)
    q_summary = [{
        "id": q["question_id"],
        "topic": q["topic"],
        "difficulty": q["difficulty"],
        "bloom_level": q.get("bloom_level", "L2-Understand"),
        "co_mapping": q.get("co_mapping", "CO1"),
        "source_lang": q.get("source_lang", "English"),
        "marks": q["marks"],
        "question_type": q.get("question_type", "Theoretical"),
        "difficulty_score": q.get("difficulty_score", 50)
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
    custom_cos: Optional[List[str]] = None,
    paper_mode: str = "theory"
) -> Dict[str, Any]:
    """
    'Last Glimpse' Pre-Vault Verification Pipeline:
    Extracts text from uploaded file or raw typed text, translates if non-English,
    auto-corrects spelling errors, segments questions, and classifies Bloom, Difficulty, & Question Types.
    Returns preview metadata WITHOUT committing to vault.db.
    """
    global _LAST_OCR_METADATA
    if file_path:
        text = extract_text_from_file(file_path)
    else:
        text = raw_text or ""

    subject, questions = parse_and_classify_questions(text, custom_cos=custom_cos, subject_override=subject_override, paper_mode=paper_mode)

    from dedup_engine import scan_duplicates
    dedup_res = scan_duplicates(questions, threshold=85.0)
    questions = dedup_res["questions"]
    dedup_summary = dedup_res["summary"]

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
    by_type = {}

    for q in questions:
        diff = q.get("difficulty", "Medium")
        by_level[diff] = by_level.get(diff, 0) + 1
        co = q.get("co_mapping", "CO1")
        by_co[co] = by_co.get(co, 0) + 1
        b = q.get("bloom_level", "L2-Understand")
        by_bloom[b] = by_bloom.get(b, 0) + 1
        q_type = q.get("question_type", "Theoretical")
        by_type[q_type] = by_type.get(q_type, 0) + 1

    needs_review_count = sum(1 for q in questions if q.get("needs_review"))
    avg_confidence = round(
        sum(q.get("ocr_confidence", 0.95) for q in questions) / max(len(questions), 1),
        3
    )

    ocr_meta = dict(_LAST_OCR_METADATA) if file_path else {"avg_confidence": 1.0, "diagnostics": {"source": "direct_input"}}

    return {
        "status": "SUCCESS",
        "subject": subject,
        "questions": questions,
        "questions_count": len(questions),
        "total_marks": total_marks,
        "spelling_corrections": all_corrections,
        "by_level": by_level,
        "by_co": by_co,
        "by_bloom": by_bloom,
        "by_type": by_type,
        "needs_review_count": needs_review_count,
        "avg_confidence": avg_confidence,
        "ocr_metadata": ocr_meta,
        "dedup_summary": dedup_summary
    }


def _sync_questions_to_supabase_detailed(questions_list: List[Dict[str, Any]], default_topic: Optional[str] = None) -> Tuple[int, Optional[str]]:
    """
    Encrypts questions using Post-Quantum ML-KEM-768 + AES-256-GCM and
    upserts them into the Supabase cloud table 'questions'.
    Returns (uploaded_count, error_message_or_None).
    """
    try:
        from dotenv import load_dotenv
        load_dotenv()
    except Exception:
        pass

    supabase_url = os.environ.get("SUPABASE_URL")
    supabase_key = os.environ.get("SUPABASE_SERVICE_KEY") or os.environ.get("SUPABASE_KEY")
    if not supabase_url or not supabase_key:
        msg = "Missing SUPABASE_URL or SUPABASE_KEY; cloud sync skipped (stored in local vault.db only)."
        print(f"  [☁️ SUPABASE] {msg}")
        return 0, msg

    if not questions_list:
        return 0, None

    try:
        from supabase import create_client
        sb = create_client(supabase_url, supabase_key)

        from encryption_engine.crypto_core import encrypt_question_for_recipients, _b64decode_strict, MLKEM768_PK_LEN
        from encryption_engine.upload_supabase import upload_records

        # D1(B): Discover active enrolled station public keys first; fallback to public_key.json (public key only)
        recipient_pks: Dict[str, bytes] = {}
        try:
            st_res = sb.table("print_stations").select("station_id, mlkem_public_key_b64, status").eq("status", "ACTIVE").execute()
            for st_row in (st_res.data or []):
                sid = str(st_row.get("station_id") or "").strip().lower()
                pk_val = st_row.get("mlkem_public_key_b64")
                if sid and pk_val:
                    recipient_pks[sid] = _b64decode_strict(pk_val, MLKEM768_PK_LEN, f"station:{sid}")
        except Exception:
            pass

        if not recipient_pks and os.environ.get("ALLOW_LEGACY_PUBLIC_KEY_FALLBACK", "").strip() == "1":
            pk_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "keys", "public_key.json")
            if os.path.exists(pk_path):
                with open(pk_path, "r", encoding="utf-8") as f:
                    pk_meta = json.load(f)
                pk_b64 = pk_meta.get("public_key") or pk_meta.get("pk")
                if pk_b64:
                    recipient_pks["default"] = _b64decode_strict(pk_b64, MLKEM768_PK_LEN, "public_key")

        if not recipient_pks:
            msg = (
                "No ACTIVE print station found in Supabase `print_stations`. "
                "Activate at least one print station before syncing questions to cloud."
            )
            print(f"  [☁️ SUPABASE] {msg}")
            return 0, msg

        def _build_records(start_qid: int) -> List[Dict[str, Any]]:
            recs = []
            for idx, q in enumerate(questions_list, 1):
                q_text = (
                    q.get("question") or
                    q.get("question_text") or
                    q.get("content") or
                    q.get("text") or
                    q.get("raw_text") or
                    ""
                )
                if not q_text or len(str(q_text).strip()) < 5:
                    continue

                subj_clean = str(default_topic or q.get("subject") or "").strip()
                q_topic = (
                    subj_clean
                    if (subj_clean and subj_clean.lower() not in ("general", "auto", "unknown"))
                    else (str(q.get("topic") or "").strip() or "General")
                )
                q_diff = (q.get("difficulty") or "medium").lower()
                if q_diff not in ["easy", "medium", "hard"]:
                    q_diff = "medium"

                raw_qt = str(q.get("question_type") or "").strip().lower()
                if raw_qt in ("short_note", "standard"):
                    q_type_bin = raw_qt
                else:
                    q_type_bin = classify_short_note_type(
                        str(q_text),
                        marks=int(q.get("marks") or 5),
                        subquestion_count=len(q.get("subquestions") or []),
                        has_options=bool(q.get("options")),
                    )

                payload_envelope = json.dumps(
                    {
                        "text": str(q_text).strip(),
                        "question_type": q_type_bin,
                    },
                    ensure_ascii=False,
                )

                rec = {
                    "qid": start_qid + idx,
                    "topic": q_topic,
                    "difficulty": q_diff,
                    "text": payload_envelope,
                }
                enc = encrypt_question_for_recipients(rec, recipient_pks)
                enc["question_type"] = q_type_bin
                recs.append(enc)
            return recs

        # Allocate QIDs after current max and verify with skip_existing=True to prevent concurrent overwrites
        res_q = sb.table("questions").select("qid").order("qid", desc=True).limit(1).execute()
        current_max_qid = int(res_q.data[0]["qid"]) if (res_q.data and len(res_q.data) > 0) else 0
        encrypted_records = _build_records(current_max_qid)
        if not encrypted_records:
            return 0, "No questions passed minimum length (5 chars) for cloud upload."

        up_res = upload_records(encrypted_records, skip_existing=True)
        uploaded = int(up_res.get("uploaded") or 0)
        if uploaded == 0 and int(up_res.get("skipped") or 0) == len(encrypted_records):
            # Another concurrent upload claimed those QIDs; re-query max QID once and retry
            res_q2 = sb.table("questions").select("qid").order("qid", desc=True).limit(1).execute()
            current_max_qid2 = int(res_q2.data[0]["qid"]) if (res_q2.data and len(res_q2.data) > 0) else current_max_qid + len(encrypted_records)
            encrypted_records = _build_records(max(current_max_qid2, current_max_qid + len(encrypted_records)))
            up_res = upload_records(encrypted_records, skip_existing=True)
            uploaded = int(up_res.get("uploaded") or 0)

        if uploaded > 0:
            print(f"  [☁️ SUPABASE] Successfully uploaded {uploaded} encrypted question records to Supabase table 'questions'.")
            return uploaded, None
        return 0, "Cloud upload inserted 0 records (check Supabase table permissions or key)."
    except Exception as e:
        err_msg = f"Supabase cloud sync failed (saved to local vault.db only): {e}"
        print(f"  [☁️ SUPABASE] {err_msg}")
        return 0, err_msg


def sync_questions_to_supabase(questions_list: List[Dict[str, Any]], default_topic: Optional[str] = None) -> int:
    uploaded, _ = _sync_questions_to_supabase_detailed(questions_list, default_topic=default_topic)
    return uploaded


def vault_confirmed_questions(
    questions: List[Dict[str, Any]],
    subject: str,
    clear_existing: bool = False,
    pin: Optional[str] = None,
    author_id: str = "TR-101",
    author_name: str = "Faculty",
    department: str = "",
    class_year: str = "BE",
    semester: str = "Semester VII"
) -> Dict[str, Any]:
    """
    Final Confirmation & Zero-Knowledge ML-KEM-768 Encryption (D1-B):
    Teacher has reviewed questions in the 'Last Glimpse' preview modal and checked the verification box.
    Encrypts each verified question with ML-KEM-768 D1(B) multi-recipient envelopes + AES-256-GCM (AAD v2),
    inserts into vault.db + Supabase 'questions', and purges RAM.
    """
    recipient_pks = _load_recipient_public_keys()
    init_vault_db(clear_existing=False)

    now = datetime.datetime.now(datetime.timezone.utc)
    valid_from = (now - datetime.timedelta(hours=1)).isoformat()
    valid_until = (now + datetime.timedelta(hours=24)).isoformat()

    for idx, q in enumerate(questions, 1):
        if not q.get("question_id"):
            q["question_id"] = f"Q-{author_id}-{idx+100}"
        q["subject"] = subject
        if "valid_from" not in q:
            q["valid_from"] = valid_from
        if "valid_until" not in q:
            q["valid_until"] = valid_until
        encrypt_and_vault_question(
            recipient_pks,
            q,
            author_id=author_id,
            author_name=author_name,
            department=department,
            class_year=class_year,
            semester=semester
        )

    # Automatically sync verified questions to Supabase cloud vault
    supabase_synced, supabase_sync_error = _sync_questions_to_supabase_detailed(questions, default_topic=subject)

    total_marks = sum(q.get("marks", 0) for q in questions)
    q_summary = [{
        "id": q["question_id"],
        "topic": q.get("topic", "General"),
        "difficulty": q.get("difficulty", "Medium"),
        "bloom_level": q.get("bloom_level", "L2-Understand"),
        "co_mapping": q.get("co_mapping", "CO1"),
        "source_lang": q.get("source_lang", "English"),
        "marks": q.get("marks", 5),
        "has_diagram": bool(q.get("diagram_data"))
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
        "vault_db": VAULT_DB_PATH,
        "supabase_synced": supabase_synced,
        "supabase_sync_error": supabase_sync_error,
    }


def get_teacher_submissions(teacher_id: str) -> List[Dict[str, Any]]:
    """Returns the list of paper batches vaulted by this specific teacher. Isolated from other teachers."""
    init_vault_db()
    conn = _db_connect_sqlite(VAULT_DB_PATH)
    cursor = conn.cursor()
    cursor.execute("""
        SELECT subject, author_id, MAX(author_name) AS author_name, MAX(department) AS department, COUNT(*) as count, SUM(marks) as total_marks, MIN(created_at) as submitted_at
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
            "security": "ML-KEM-768 + AES-256-GCM (AAD v2)"
        }
        for r in rows
    ]


def get_all_faculty_submissions() -> List[Dict[str, Any]]:
    """
    Returns ALL paper batches vaulted across all teachers, classes, and departments.
    Used exclusively by the Controller of Examinations (COE) to audit who submitted what.
    """
    init_vault_db()
    conn = _db_connect_sqlite(VAULT_DB_PATH)
    cursor = conn.cursor()
    cursor.execute("PRAGMA table_info(encrypted_questions)")
    cols = [r[1] for r in cursor.fetchall()]
    has_year = "class_year" in cols
    has_sem = "semester" in cols
    
    select_cols = "subject, author_id, MAX(author_name) AS author_name, department, "
    select_cols += "MAX(class_year) AS class_year, " if has_year else "'BE' as class_year, "
    select_cols += "MAX(semester) AS semester, " if has_sem else "'Semester VII' as semester, "
    select_cols += "COUNT(*) as count, SUM(marks) as total_marks, MIN(created_at) as submitted_at"

    cursor.execute(f"""
        SELECT {select_cols}
        FROM encrypted_questions
        GROUP BY subject, author_id, department
        ORDER BY submitted_at DESC
    """)
    rows = cursor.fetchall()
    conn.close()

    results = []
    for r in rows:
        results.append({
            "subject": r[0],
            "author_id": r[1] or "TR-101",
            "author_name": r[2] or "Prof. S. Patil",
            "department": r[3] or "Department of Information Technology",
            "class_year": r[4] or "BE",
            "semester": r[5] or "Semester VII",
            "questions_count": r[6],
            "total_marks": r[7] or 0,
            "submitted_at": r[8],
            "status": "LOCKED_IN_VAULT",
            "security": "ML-KEM-768 + AES-256-GCM (AAD v2)"
        })

    return results


if __name__ == "__main__":
    print("Use POST /api/v1/confirm-vault or encryption_engine/ingest.py for ML-KEM-768 ingestion.")
