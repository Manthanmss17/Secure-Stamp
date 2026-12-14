"""
fingerprinting/text_watermark.py
Layer 3: Dual-channel text-level layout & typography steganography (ENABLED BY DEFAULT).
Channel 3A (Word Spacing): Modulates inter-word space width (+0.34mm / -0.22mm) across wrapped lines.
Channel 3B (Line Spacing & Layout): Modulates wrapped line height (+0.56mm / -0.00mm) and
inter-question vertical gap (+0.95mm / -0.00mm) without altering any words, characters,
punctuation, options, symbols, equations, numbering, marks, or instructions.

Both 12-bit channels use a systematic (12, 8) Hamming SEC linear code:
  - Bits [0..7]: HMAC-SHA256 bound payload bits (8 bits, balanced >=3 ones & zeros)
  - Bits [8..11]: 4 systematic Hamming parity-check bits (d_min >= 3, corrects 1 bit error)
"""

import hashlib
import hmac
import os
from typing import Any, Dict, List, Optional, Tuple


GAP_MODULATION_MM = 0.95
GAP_MINUS_MM = 0.0
INDENT_MODULATION_MM = 0.0
WORD_SPACE_PLUS_MM = 0.34
WORD_SPACE_MINUS_MM = 0.22
LINE_HEIGHT_PLUS_MM = 0.56
LINE_HEIGHT_MINUS_MM = 0.0

TAG_BIT_COUNT = 16
WORD_TAG_BITS = 12
LINE_TAG_BITS = 12

# Systematic (12, 8) Hamming parity columns P (8 data rows x 4 parity bits), weight >= 2
# All 12 columns of H = [P^T | I_4] are distinct and non-zero => d_min = 3 (1-bit SEC).
_SEC12_8_PARITY_WEIGHTS: Tuple[Tuple[int, int, int, int], ...] = (
    (1, 1, 0, 0),  # col 0  -> syndrome 12
    (1, 0, 1, 0),  # col 1  -> syndrome 10
    (1, 0, 0, 1),  # col 2  -> syndrome 9
    (0, 1, 1, 0),  # col 3  -> syndrome 6
    (0, 1, 0, 1),  # col 4  -> syndrome 5
    (0, 0, 1, 1),  # col 5  -> syndrome 3
    (1, 1, 1, 0),  # col 6  -> syndrome 14
    (1, 1, 0, 1),  # col 7  -> syndrome 13
)

# Precomputed H matrix (4 x 12) columns as integer bitmasks (bit3=row0 .. bit0=row3)
_H_COLS: Tuple[int, ...] = tuple(
    (p[0] << 3) | (p[1] << 2) | (p[2] << 1) | p[3]
    for p in _SEC12_8_PARITY_WEIGHTS
) + (8, 4, 2, 1)


def is_experimental_text_watermark_enabled(explicit_flag: Optional[bool] = None) -> bool:
    """
    Disabled by default (ENABLE_EXPERIMENTAL_TEXT_WATERMARK=0) until Layer 3
    uses dedicated server-side HMAC keys instead of QR-public tags.
    In production-safe mode (including unset/typoed SECURESTAMP_ENV), Layer 3 cannot
    be turned on by client request flags when server ENABLE_EXPERIMENTAL_TEXT_WATERMARK != '1' (B5.3, T1).
    """
    import security_config as _sec_cfg

    server_enabled = os.environ.get("ENABLE_EXPERIMENTAL_TEXT_WATERMARK", "0").strip() == "1"
    if _sec_cfg.is_production_mode() and not server_enabled:
        return False
    if explicit_flag is not None:
        return bool(explicit_flag)
    return server_enabled


def _digest_to_bits(digest: bytes, bit_count: int) -> List[int]:
    bits: List[int] = []
    for byte in digest:
        for shift in range(7, -1, -1):
            bits.append((byte >> shift) & 1)
            if len(bits) >= bit_count:
                break
        if len(bits) >= bit_count:
            break
    return bits


def _ensure_balanced_bits(bits: List[int], min_each: int = 3) -> List[int]:
    out = list(bits)
    n = len(out)
    if n < 2:
        return out
    ones = sum(out)
    idx = 0
    while ones < min(min_each, n // 2) and idx < n:
        if out[idx] == 0:
            out[idx] = 1
            ones += 1
        idx += 2
    idx = 1
    while (n - ones) < min(min_each, n // 2) and idx < n:
        if out[idx] == 1:
            out[idx] = 0
            ones -= 1
        idx += 2
    return out


def encode_sec12_8(data8: List[int]) -> List[int]:
    """Encodes 8 payload bits into a 12-bit systematic Hamming (12, 8) codeword (d_min = 3)."""
    if len(data8) != 8:
        raise ValueError("data8 must contain exactly 8 bits.")
    d = [int(b) & 1 for b in data8]
    p = [0, 0, 0, 0]
    for i, bit in enumerate(d):
        if bit:
            w = _SEC12_8_PARITY_WEIGHTS[i]
            p[0] ^= w[0]
            p[1] ^= w[1]
            p[2] ^= w[2]
            p[3] ^= w[3]
    return d + p


def decode_sec12_8_soft(
    bit_scores: Dict[int, float],
) -> Tuple[Dict[int, int], Dict[str, Any]]:
    """
    Verifies and optionally performs 1-bit SEC error correction on a 12-bit Hamming (12, 8)
    observation dict {slot_idx: signed_llr}. Never fabricates missing slots.
    """
    hard: Dict[int, int] = {k: (1 if float(v) > 0.0 else 0) for k, v in bit_scores.items() if 0 <= k < 12}
    if len(hard) < 12:
        return hard, {
            "ecc_ok": False,
            "errors_corrected": 0,
            "syndrome": None,
            "complete_codeword": False,
        }

    syndrome = 0
    for idx in range(12):
        if hard[idx]:
            syndrome ^= _H_COLS[idx]

    if syndrome == 0:
        return hard, {
            "ecc_ok": True,
            "errors_corrected": 0,
            "syndrome": 0,
            "complete_codeword": True,
        }

    # Single-error syndrome maps uniquely to one of the 12 columns
    if syndrome in _H_COLS:
        err_col = _H_COLS.index(syndrome)
        corrected = dict(hard)
        corrected[err_col] ^= 1
        return corrected, {
            "ecc_ok": True,
            "errors_corrected": 1,
            "corrected_index": err_col,
            "syndrome": syndrome,
            "complete_codeword": True,
        }

    # Uncorrectable (>= 2 bit errors detected honestly)
    return hard, {
        "ecc_ok": False,
        "errors_corrected": 0,
        "syndrome": syndrome,
        "complete_codeword": True,
    }


def compute_word_spacing_bits(
    fingerprint_id: str,
    hmac_hex: Optional[str] = None,
    bit_count: int = WORD_TAG_BITS,
) -> List[int]:
    """Derives an HMAC-bound 12-bit SEC-protected word-spacing steganography sequence."""
    key = (str(hmac_hex or "")[:32] or "ss-text-ws").encode("utf-8")
    msg = f"WS|{str(fingerprint_id).strip()}".encode("utf-8")
    digest = hmac.new(key, msg, hashlib.sha256).digest()
    data8 = _ensure_balanced_bits(_digest_to_bits(digest, 8), min_each=3)
    if len(data8) >= 3 and len(set(data8[:3])) == 1:
        data8[2] ^= 1
    cw = encode_sec12_8(data8)
    if bit_count <= 12:
        return cw[:bit_count]
    return cw + _digest_to_bits(digest[2:], bit_count - 12)


def compute_line_spacing_bits(
    fingerprint_id: str,
    hmac_hex: Optional[str] = None,
    bit_count: int = LINE_TAG_BITS,
) -> List[int]:
    """Derives an independent HMAC-bound 12-bit SEC-protected line-spacing / gap sequence."""
    key = (str(hmac_hex or "")[:32] or "ss-text-ls").encode("utf-8")
    msg = f"LS|{str(fingerprint_id).strip()}".encode("utf-8")
    digest = hmac.new(key, msg, hashlib.sha256).digest()
    data8 = _ensure_balanced_bits(_digest_to_bits(digest, 8), min_each=3)
    # Guarantee non-constant prefix in first 3 questions so small 3-4Q papers exhibit measurable spread
    if len(data8) >= 3 and len(set(data8[:3])) == 1:
        data8[2] ^= 1
    if len(data8) >= 4 and len(set(data8[:4])) == 1:
        data8[3] ^= 1
    cw = encode_sec12_8(data8)
    if bit_count <= 12:
        return cw[:bit_count]
    return cw + _digest_to_bits(digest[2:], bit_count - 12)


def fingerprint_to_layout_bits(
    fingerprint_id: str,
    bit_count: int = TAG_BIT_COUNT,
    hmac_hex: Optional[str] = None,
) -> List[int]:
    """
    Derives a deterministic 16-bit tag from fingerprint_id (+ optional HMAC) for layout spacing.
    Guarantees non-constant prefixes in the 3-bit indent and gap windows so
    small 3-4 question exam pages always exhibit measurable modulation spread.
    """
    seed = f"{str(fingerprint_id).strip()}|{str(hmac_hex or '')[:16]}" if hmac_hex else str(fingerprint_id).strip()
    digest = hashlib.sha256(seed.encode("utf-8")).digest()
    bits = _digest_to_bits(digest, bit_count)
    if len(bits) >= 3 and len(set(bits[:3])) == 1:
        bits[2] ^= 1
    if len(bits) >= 11 and len(set(bits[8:11])) == 1:
        bits[10] ^= 1
    return bits


def derive_text_steganography_payload(
    fingerprint_id: str,
    hmac_hex: Optional[str] = None,
) -> Dict[str, Any]:
    """Returns full dual-channel word-spacing & line-spacing payload bound to fingerprint + HMAC."""
    return {
        "fingerprint_id": str(fingerprint_id).strip(),
        "word_bits": compute_word_spacing_bits(fingerprint_id, hmac_hex=hmac_hex),
        "line_bits": compute_line_spacing_bits(fingerprint_id, hmac_hex=hmac_hex),
        "layout_bits": fingerprint_to_layout_bits(fingerprint_id, TAG_BIT_COUNT, hmac_hex=hmac_hex),
    }


def compute_question_indent_deltas(
    fingerprint_id: str,
    num_questions: int,
    hmac_hex: Optional[str] = None,
) -> List[float]:
    """Computes subtle question-body horizontal micro-indent offsets."""
    if num_questions <= 0:
        return []
    bits = fingerprint_to_layout_bits(fingerprint_id, TAG_BIT_COUNT, hmac_hex=hmac_hex)
    return [
        (INDENT_MODULATION_MM if bits[i % len(bits)] == 1 else -INDENT_MODULATION_MM)
        for i in range(num_questions)
    ]


def compute_question_gap_deltas(
    fingerprint_id: str,
    num_questions: int,
    hmac_hex: Optional[str] = None,
) -> List[float]:
    """Computes subtle inter-question vertical spacing offsets (0.00mm vs +0.95mm)."""
    if num_questions <= 0:
        return []
    bits = compute_line_spacing_bits(fingerprint_id, hmac_hex=hmac_hex)
    return [
        (GAP_MODULATION_MM if bits[i % len(bits)] == 1 else -GAP_MINUS_MM)
        for i in range(num_questions)
    ]


def compute_question_line_height_deltas(
    fingerprint_id: str,
    num_questions: int,
    hmac_hex: Optional[str] = None,
) -> List[float]:
    """Computes subtle per-question wrapped line-height offsets (0.00mm vs +0.56mm) around LH=5.20mm."""
    if num_questions <= 0:
        return []
    bits = compute_line_spacing_bits(fingerprint_id, hmac_hex=hmac_hex)
    return [
        (LINE_HEIGHT_PLUS_MM if bits[i % len(bits)] == 1 else -LINE_HEIGHT_MINUS_MM)
        for i in range(num_questions)
    ]
