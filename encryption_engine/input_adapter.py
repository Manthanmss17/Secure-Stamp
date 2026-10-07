"""
Module: input_adapter.py
Project: SecureStamp - Zero-Trust Ephemeral Post-Quantum Exam Ingestion
Role: ONLY format-aware file. Consumes OCR/Classifier outputs and normalizes into
      canonical schema: list of {"topic": str, "difficulty": str, "text": str}.
"""

import os
import sys
import json
import logging
from typing import Any, Dict, List, Union

# Configure secure logging (no plaintext questions logged)
logger = logging.getLogger("encryption_engine.input_adapter")
if not logger.handlers:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(logging.Formatter("[%(asctime)s] [%(levelname)s] [INPUT_ADAPTER] %(message)s"))
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)

VALID_DIFFICULTIES = {"easy", "medium", "hard"}
DIFFICULTY_MAP = {
    "easy": "easy",
    "ez": "easy",
    "low": "easy",
    "medium": "medium",
    "med": "medium",
    "mod": "medium",
    "moderate": "medium",
    "intermediate": "medium",
    "hard": "hard",
    "difficult": "hard",
    "high": "hard"
}


def _normalize_record(raw: Dict[str, Any], record_idx: int) -> Union[Dict[str, str], None]:
    """
    Validates and normalizes a single question record into canonical format.
    Returns {"topic": str, "difficulty": str, "text": str} or None if invalid.
    """
    if not isinstance(raw, dict):
        logger.warning("Record #%d rejected: Expected dict, received %s", record_idx, type(raw).__name__)
        return None

    # Text extraction: check 'content' (Phase 0 discovered primary key), then fallbacks
    text = raw.get("content") or raw.get("text") or raw.get("question")
    if not text or not str(text).strip():
        logger.warning("Record #%d rejected: 'text'/'content' field is empty or missing", record_idx)
        return None
    clean_text = str(text).strip()

    # Topic extraction
    topic = raw.get("topic")
    if not topic or not str(topic).strip():
        # Fallback to subject if present, otherwise default to "General"
        topic = raw.get("subject") or "General"
    clean_topic = str(topic).strip()

    # Difficulty extraction and normalization
    raw_diff = raw.get("difficulty")
    if raw_diff is None:
        raw_diff = "medium"
    normalized_diff = DIFFICULTY_MAP.get(str(raw_diff).strip().lower())
    if normalized_diff not in VALID_DIFFICULTIES:
        logger.warning(
            "Record #%d rejected: Unrecognized difficulty '%s' not in {easy, medium, hard}",
            record_idx, raw_diff
        )
        return None

    return {
        "topic": clean_topic,
        "difficulty": normalized_diff,
        "text": clean_text
    }


def load_questions(path_or_data: Union[str, Dict[str, Any], List[Dict[str, Any]]]) -> List[Dict[str, str]]:
    """
    Loads questions from multiple formats and returns validated canonical records:
    [{"topic": str, "difficulty": str, "text": str}, ...]

    Accepts:
    1. File path to document (.pdf, .png, .jpg, .docx, .txt): Runs OCR & Classifier.
    2. File path to JSON file: Reads file and parses question array/dict.
    3. Raw JSON string.
    4. In-memory dict: e.g. preview pipeline output {"questions": [...]}.
    5. In-memory list: e.g. [{"content": "...", "topic": "...", "difficulty": "..."}, ...].
    """
    raw_records: List[Dict[str, Any]] = []

    # Case A: String input (File path or raw JSON)
    if isinstance(path_or_data, str):
        path_str = path_or_data.strip()
        
        # Check if it is a real file on disk
        if os.path.exists(path_str) and os.path.isfile(path_str):
            ext = os.path.splitext(path_str)[1].lower()
            
            if ext == ".json":
                with open(path_str, "r", encoding="utf-8") as f:
                    loaded = json.load(f)
                    if isinstance(loaded, list):
                        raw_records = loaded
                    elif isinstance(loaded, dict):
                        raw_records = loaded.get("questions", [loaded])
            elif ext in [".pdf", ".png", ".jpg", ".jpeg", ".docx", ".txt"]:
                # Integration Seam: Call repo's real OCR + Classifier pipeline
                try:
                    import ingestion
                    raw_text = ingestion.extract_text_from_file(path_str)
                    _, questions = ingestion.parse_and_classify_questions(raw_text)
                    raw_records = questions
                    logger.info("Executed OCR + Classifier on '%s' -> %d raw questions", path_str, len(questions))
                except Exception as e:
                    logger.error("Failed to execute OCR/classifier on '%s': %s", path_str, e)
                    return []
            else:
                # Attempt JSON parsing first, fallback to text file reading
                try:
                    with open(path_str, "r", encoding="utf-8") as f:
                        loaded = json.load(f)
                        raw_records = loaded if isinstance(loaded, list) else loaded.get("questions", [loaded])
                except Exception:
                    with open(path_str, "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read()
                        import ingestion
                        _, questions = ingestion.parse_and_classify_questions(content)
                        raw_records = questions
        else:
            # String is not a path; try parsing as JSON string
            try:
                loaded = json.loads(path_str)
                if isinstance(loaded, list):
                    raw_records = loaded
                elif isinstance(loaded, dict):
                    raw_records = loaded.get("questions", [loaded])
            except json.JSONDecodeError:
                # Raw text question statement
                import ingestion
                _, questions = ingestion.parse_and_classify_questions(path_str)
                raw_records = questions

    # Case B: Dictionary input
    elif isinstance(path_or_data, dict):
        if "questions" in path_or_data and isinstance(path_or_data["questions"], list):
            raw_records = path_or_data["questions"]
        else:
            raw_records = [path_or_data]

    # Case C: List input
    elif isinstance(path_or_data, list):
        raw_records = path_or_data

    else:
        logger.error("Unsupported input type '%s' passed to load_questions", type(path_or_data).__name__)
        return []

    # Validate and normalize every record
    canonical_questions: List[Dict[str, str]] = []
    for idx, r in enumerate(raw_records, 1):
        normalized = _normalize_record(r, idx)
        if normalized:
            canonical_questions.append(normalized)

    logger.info("Successfully loaded and validated %d/%d questions", len(canonical_questions), len(raw_records))
    return canonical_questions
