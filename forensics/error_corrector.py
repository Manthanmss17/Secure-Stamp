"""
forensics/error_corrector.py
Wrapper around fingerprinting Reed-Solomon ECC decoding with multi-copy voting telemetry.
"""

from typing import Any, Dict, List, Optional, Tuple
from fingerprinting.error_correction import bits_to_bytes, rs_decode, rs_decode_compact, rs_decode_v3
from fingerprinting.payload_encoder import (
    decode_binary_packet,
    decode_compact_question_packet,
    decode_compact_v3_packet,
)


def decode_and_correct_bits(
    bits: List[int],
    valid_mask: Optional[List[bool]] = None,
) -> Tuple[Optional[Dict[str, Any]], Dict[str, Any]]:
    """
    Converts recovered bit array (320 bits = 40 bytes) into bytes, applies
    Reed-Solomon error correction (RS(40, 25)) with optional out-of-frame
    erasure positions, and parses the 25-byte packet.
    """
    if len(bits) != 320:
        return None, {"ok": False, "errors_corrected": 0, "error": f"Unexpected bit length {len(bits)}"}
    raw_bytes = bits_to_bytes(bits)
    erase_pos: Optional[List[int]] = None
    if valid_mask is not None and len(valid_mask) == 320:
        erase_pos = [
            b for b in range(40)
            if not all(valid_mask[b * 8 : (b + 1) * 8])
        ]
    corrected, telemetry = rs_decode(raw_bytes, erase_pos=erase_pos)
    if corrected is None and erase_pos:
        # Retry without erase_pos in case partial bytes are still clean
        corrected, telemetry = rs_decode(raw_bytes, erase_pos=None)
    if corrected is None:
        return None, telemetry
    decoded = decode_binary_packet(corrected)
    if decoded is None:
        return None, {**telemetry, "ok": False, "error": "Decoded RS packet failed structural header check"}
    return decoded, telemetry


def decode_and_correct_compact_bits(
    bits: List[int],
    valid_mask: Optional[List[bool]] = None,
) -> Tuple[Optional[Dict[str, Any]], Dict[str, Any]]:
    """
    Converts recovered single-question bit array (232 bits = 29 bytes) into bytes,
    applies Reed-Solomon error correction (RS(29, 21)), and parses the 21-byte packet.
    """
    if len(bits) != 232:
        return None, {"ok": False, "errors_corrected": 0, "error": f"Unexpected bit length {len(bits)}"}
    raw_bytes = bits_to_bytes(bits)
    erase_pos: Optional[List[int]] = None
    if valid_mask is not None and len(valid_mask) == 232:
        erase_pos = [
            b for b in range(29)
            if not all(valid_mask[b * 8 : (b + 1) * 8])
        ]
    corrected, telemetry = rs_decode_compact(raw_bytes, erase_pos=erase_pos)
    if corrected is None and erase_pos:
        corrected, telemetry = rs_decode_compact(raw_bytes, erase_pos=None)
    if corrected is None:
        return None, telemetry
    decoded = decode_compact_question_packet(corrected)
    if decoded is None:
        return None, {**telemetry, "ok": False, "error": "Decoded compact RS packet failed structural header check"}
    return decoded, telemetry


def decode_and_correct_v3_bits(
    bits: List[int],
    valid_mask: Optional[List[bool]] = None,
) -> Tuple[Optional[Dict[str, Any]], Dict[str, Any]]:
    """
    Converts recovered single-question v3 bit array (224 bits = 28 bytes) into bytes,
    applies RS(28, 16) error correction (up to 12 erased bytes), and parses the 16-byte packet.
    """
    if len(bits) != 224:
        return None, {"ok": False, "errors_corrected": 0, "error": f"Unexpected bit length {len(bits)}"}
    raw_bytes = bits_to_bytes(bits)
    erase_pos: Optional[List[int]] = None
    if valid_mask is not None and len(valid_mask) == 224:
        erase_pos = [
            b for b in range(28)
            if not all(valid_mask[b * 8 : (b + 1) * 8])
        ]
    corrected, telemetry = rs_decode_v3(raw_bytes, erase_pos=erase_pos)
    if corrected is None and erase_pos:
        corrected, telemetry = rs_decode_v3(raw_bytes, erase_pos=None)
    if corrected is None:
        return None, telemetry
    decoded = decode_compact_v3_packet(corrected)
    if decoded is None:
        return None, {**telemetry, "ok": False, "error": "Decoded v3 RS packet failed structural header check"}
    return decoded, telemetry
