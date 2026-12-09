"""
fingerprinting/text_watermark.py
Layer 3: Layout-level text watermark (ENABLED BY DEFAULT).
Modulates question-body horizontal micro-indent (+-0.55mm) and inter-question
vertical gap (+-0.45mm) without modifying any word, character, punctuation,
option, symbol, equation, numbering, or instruction.
"""

import os
import hashlib
from typing import List, Optional


GAP_MODULATION_MM = 0.45
INDENT_MODULATION_MM = 0.55
TAG_BIT_COUNT = 16


def is_experimental_text_watermark_enabled(explicit_flag: Optional[bool] = None) -> bool:
    """
    Returns True by default so Layer 3 text steganography runs automatically
    unless explicitly disabled via argument (`False`) or
    `ENABLE_EXPERIMENTAL_TEXT_WATERMARK=0`.
    """
    if explicit_flag is not None:
        return bool(explicit_flag)
    return os.environ.get("ENABLE_EXPERIMENTAL_TEXT_WATERMARK", "1").strip() != "0"


def fingerprint_to_layout_bits(fingerprint_id: str, bit_count: int = TAG_BIT_COUNT) -> List[int]:
    """
    Derives a deterministic 16-bit tag from fingerprint_id for layout spacing.
    Guarantees non-constant prefixes in the 3-bit indent and gap windows so
    small 3-4 question exam pages always exhibit measurable modulation spread.
    """
    digest = hashlib.sha256(str(fingerprint_id).strip().encode("utf-8")).digest()
    bits: List[int] = []
    for byte in digest:
        for shift in range(7, -1, -1):
            bits.append((byte >> shift) & 1)
            if len(bits) >= bit_count:
                break
        if len(bits) >= bit_count:
            break
    if len(bits) >= 3 and len(set(bits[:3])) == 1:
        bits[2] ^= 1
    if len(bits) >= 11 and len(set(bits[8:11])) == 1:
        bits[10] ^= 1
    return bits


def compute_question_indent_deltas(fingerprint_id: str, num_questions: int) -> List[float]:
    """
    Computes subtle question-body horizontal micro-indent offsets (+-0.55mm)
    around nominal 12.0mm without changing any text content.
    """
    if num_questions <= 0:
        return []
    bits = fingerprint_to_layout_bits(fingerprint_id, TAG_BIT_COUNT)
    return [
        (INDENT_MODULATION_MM if bits[i % len(bits)] == 1 else -INDENT_MODULATION_MM)
        for i in range(num_questions)
    ]


def compute_question_gap_deltas(fingerprint_id: str, num_questions: int) -> List[float]:
    """
    Computes subtle inter-question vertical spacing offsets (+-0.45mm) for
    consecutive question gaps without changing any text content.
    """
    if num_questions <= 0:
        return []
    bits = fingerprint_to_layout_bits(fingerprint_id, TAG_BIT_COUNT)
    return [
        (GAP_MODULATION_MM if bits[(i + 8) % len(bits)] == 1 else -GAP_MODULATION_MM)
        for i in range(num_questions)
    ]
