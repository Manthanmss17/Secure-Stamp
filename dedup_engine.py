"""
Post-OCR Duplicate Question Detection & Removal Engine (dedup_engine.py)
Project SecureStamp - Pre-Vault Teacher Review Pipeline

Provides standard-library duplicate question detection, similarity scoring,
batch annotation, removal, and pre-vault gate checks prior to encryption.
"""

import difflib
import hashlib
import re
from typing import Any, Dict, List, Optional, Tuple


# Leading question numbering patterns (applied repeatedly to strip chained prefixes like "Q1. (a)")
_PREFIX_PATTERNS = [
    re.compile(r"^\s*q(?:uestion)?\s*\.?\s*\d+\s*[\.\):\-]?\s*", re.IGNORECASE),
    re.compile(r"^\s*[\(\[]\s*(?:\d+|[a-z]|[ivxlcdm]+)\s*[\)\]]\s*[\.\:\-]?\s*", re.IGNORECASE),
    re.compile(r"^\s*(?:\d+|[a-z]|[ivxlcdm]+)\s*[\.\)]\s+", re.IGNORECASE),
]

# Marks tags like [5M], (10 Marks), [2m], (5 marks), [ 10 M ]
_MARKS_PATTERN = re.compile(
    r"[\[\(]\s*\d+\s*(?:m|marks?)\s*[\]\)]",
    re.IGNORECASE,
)


def normalize_question(text: Optional[str]) -> str:
    """
    Normalizes question text for deduplication:
    - Lowercases text
    - Strips leading question numbering prefixes (e.g. Q1., Q.2), 1), (a), a.)
    - Strips mark tags (e.g. [5M], (10 Marks), [2m])
    - Removes punctuation and collapses whitespace into single spaces
    """
    if not text or not isinstance(text, str):
        return ""

    cleaned = text.strip().lower()

    # Strip mark tags anywhere in the string
    cleaned = _MARKS_PATTERN.sub(" ", cleaned)

    # Iteratively strip leading numbering prefixes (e.g. "Q1. (a) What is..." -> "What is...")
    changed = True
    while changed:
        changed = False
        for pat in _PREFIX_PATTERNS:
            updated = pat.sub("", cleaned, count=1)
            if updated != cleaned:
                cleaned = updated
                changed = True

    # Remove punctuation and collapse whitespace
    cleaned = re.sub(r"[^\w\s]", " ", cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned


def _normalized_sha256(normalized_text: str) -> str:
    """Computes SHA-256 hex digest of normalized question text."""
    return hashlib.sha256(normalized_text.encode("utf-8")).hexdigest()


def _extract_question_text(question: Dict[str, Any]) -> str:
    """Extracts the primary text field from a question dictionary."""
    if not isinstance(question, dict):
        return ""
    for key in ("content", "question_text", "question", "text"):
        val = question.get(key)
        if isinstance(val, str) and val.strip():
            return val
    return ""


def _fuzzy_token_jaccard(tokens_a: List[str], tokens_b: List[str]) -> float:
    """
    Computes token-overlap Jaccard similarity with OCR-typo tolerance
    for longer words (len >= 4 and character ratio >= 0.80), while keeping
    short technical tokens (e.g. TCP vs UDP, CO1 vs CO2) exact.
    """
    set_a = set(tokens_a)
    set_b = set(tokens_b)
    if not set_a or not set_b:
        return 0.0

    exact_matches = set_a & set_b
    rem_a = sorted(set_a - exact_matches)
    rem_b = sorted(set_b - exact_matches)

    matched_score = float(len(exact_matches))
    used_b = set()

    for ta in rem_a:
        if len(ta) < 4:
            continue
        best_sim = 0.0
        best_tb = None
        for tb in rem_b:
            if tb in used_b or len(tb) < 4:
                continue
            sim = difflib.SequenceMatcher(None, ta, tb).ratio()
            if sim >= 0.80 and sim > best_sim:
                best_sim = sim
                best_tb = tb
        if best_tb is not None:
            matched_score += best_sim
            used_b.add(best_tb)

    denom = len(set_a | set_b) - len(used_b)
    return matched_score / max(denom, 1)


def compute_similarity(text_a: Optional[str], text_b: Optional[str]) -> float:
    """
    Computes similarity score in range [0.0, 100.0] between two question texts.
    - Returns 100.0 for exact normalized SHA-256 matches.
    - Otherwise blends character sequence similarity (difflib.SequenceMatcher)
      and token-overlap Jaccard similarity (with OCR typo tolerance), capped strictly below 100.0.
    """
    norm_a = normalize_question(text_a)
    norm_b = normalize_question(text_b)

    if not norm_a or not norm_b:
        return 0.0

    if _normalized_sha256(norm_a) == _normalized_sha256(norm_b):
        return 100.0

    seq_ratio = difflib.SequenceMatcher(None, norm_a, norm_b).ratio()
    jaccard = _fuzzy_token_jaccard(norm_a.split(), norm_b.split())

    blended = (0.40 * seq_ratio + 0.60 * jaccard) * 100.0
    return min(99.9, round(blended, 2))


def _clamp_threshold(threshold: float) -> float:
    """Validates and clamps threshold to [70.0, 100.0]."""
    try:
        val = float(threshold)
    except (TypeError, ValueError):
        val = 85.0
    return max(70.0, min(100.0, val))


def scan_duplicates(
    questions: List[Dict[str, Any]],
    threshold: float = 85.0,
) -> Dict[str, Any]:
    """
    Scans a list of extracted question dicts for duplicates against earlier primary questions.
    Preserves primary occurrences intact and annotates matching subsequent questions.
    """
    eff_threshold = _clamp_threshold(threshold)
    annotated: List[Dict[str, Any]] = []
    primaries: List[Tuple[int, str]] = []

    for idx, q in enumerate(questions or []):
        item = dict(q) if isinstance(q, dict) else {"content": str(q)}
        raw_text = _extract_question_text(item)

        best_primary_idx: Optional[int] = None
        best_primary_text: Optional[str] = None
        best_score: float = 0.0

        for p_idx, p_text in primaries:
            score = compute_similarity(p_text, raw_text)
            if score >= eff_threshold and score > best_score:
                best_score = score
                best_primary_idx = p_idx
                best_primary_text = p_text

        if best_primary_idx is not None:
            item["is_duplicate"] = True
            item["duplicate_of_index"] = best_primary_idx
            item["matched_question_text"] = best_primary_text
            item["similarity_score"] = round(best_score, 2)
            item["keep_duplicate"] = bool(q.get("keep_duplicate", False)) if isinstance(q, dict) else False
        else:
            item["is_duplicate"] = False
            item["duplicate_of_index"] = None
            item["matched_question_text"] = None
            item["similarity_score"] = 0.0
            item["keep_duplicate"] = False
            primaries.append((idx, raw_text))

        annotated.append(item)

    duplicate_count = sum(1 for item in annotated if item.get("is_duplicate") is True)
    unresolved_count = sum(
        1 for item in annotated
        if item.get("is_duplicate") is True and item.get("keep_duplicate") is not True
    )
    total = len(annotated)

    summary = {
        "total": total,
        "unique_count": total - duplicate_count,
        "duplicate_count": duplicate_count,
        "unresolved_count": unresolved_count,
        "threshold": eff_threshold,
    }

    return {
        "questions": annotated,
        "summary": summary,
    }


def has_unresolved_duplicates(questions: List[Dict[str, Any]]) -> List[int]:
    """
    Returns list of indices where is_duplicate is True and keep_duplicate is not True.
    """
    unresolved: List[int] = []
    for idx, q in enumerate(questions or []):
        if isinstance(q, dict) and q.get("is_duplicate") is True and q.get("keep_duplicate") is not True:
            unresolved.append(idx)
    return unresolved


def remove_duplicates(
    questions: List[Dict[str, Any]],
    indices_to_remove: Optional[List[int]] = None,
    threshold: float = 85.0,
) -> Dict[str, Any]:
    """
    Removes specified question indices (or all unresolved flagged duplicates if indices_to_remove is None),
    then re-scans the remaining list so indices and summary counts remain consistent.
    """
    working = list(questions or [])

    if indices_to_remove is None:
        if any(not isinstance(q, dict) or "is_duplicate" not in q for q in working):
            working = scan_duplicates(working, threshold=threshold)["questions"]
        remove_set = set(has_unresolved_duplicates(working))
    else:
        remove_set = {int(i) for i in indices_to_remove if 0 <= int(i) < len(working)}

    remaining = [q for idx, q in enumerate(working) if idx not in remove_set]
    rescanned = scan_duplicates(remaining, threshold=threshold)
    rescanned["removed_count"] = len(working) - len(remaining)
    return rescanned
