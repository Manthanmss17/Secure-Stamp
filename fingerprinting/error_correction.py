"""
fingerprinting/error_correction.py
Reed-Solomon ECC encoding/decoding (RS(40, 25)) and bit-level conversions.
"""

from typing import Any, Dict, List, Optional, Tuple
from reedsolo import RSCodec, ReedSolomonError

RS_NSYM = 15  # 25 data bytes + 15 ECC bytes = 40 bytes (320 bits), corrects up to 7 byte errors
_CODEC = RSCodec(RS_NSYM)

RS_Q_NSYM = 8  # Compact v2: 21 data bytes + 8 ECC bytes = 29 bytes (232 bits)
_Q_CODEC = RSCodec(RS_Q_NSYM)

RS_Q3_NSYM = 12  # Compact v3: 16 data bytes + 12 ECC bytes = 28 bytes (224 bits), tolerates up to 12 erased bytes
_Q3_CODEC = RSCodec(RS_Q3_NSYM)

RS_QIMG_NSYM = 8  # Robust question image v5: 12 data bytes + 8 ECC bytes = 20 bytes (160 bits)
_QIMG_CODEC = RSCodec(RS_QIMG_NSYM)


def rs_encode(data: bytes) -> bytes:
    """Appends Reed-Solomon parity symbols to raw binary packet."""
    if not isinstance(data, (bytes, bytearray)) or len(data) == 0:
        raise ValueError("data must be non-empty bytes.")
    return bytes(_CODEC.encode(bytes(data)))


def rs_encode_compact(data: bytes) -> bytes:
    """Appends 8-byte Reed-Solomon parity symbols for compact v2 packets."""
    if not isinstance(data, (bytes, bytearray)) or len(data) == 0:
        raise ValueError("data must be non-empty bytes.")
    return bytes(_Q_CODEC.encode(bytes(data)))


def rs_encode_v3(data: bytes) -> bytes:
    """Appends 12-byte Reed-Solomon parity symbols for compact v3 per-question packets."""
    if not isinstance(data, (bytes, bytearray)) or len(data) == 0:
        raise ValueError("data must be non-empty bytes.")
    return bytes(_Q3_CODEC.encode(bytes(data)))


def rs_encode_qimg(data: bytes) -> bytes:
    """Appends 8-byte Reed-Solomon parity symbols for robust question-image (v5) packets."""
    if not isinstance(data, (bytes, bytearray)) or len(data) == 0:
        raise ValueError("data must be non-empty bytes.")
    return bytes(_QIMG_CODEC.encode(bytes(data)))


def _rs_decode_with_codec(
    codec: RSCodec,
    nsym: int,
    encoded: bytes,
    erase_pos: Optional[List[int]] = None,
) -> Tuple[Optional[bytes], Dict[str, Any]]:
    if not isinstance(encoded, (bytes, bytearray)) or len(encoded) <= nsym:
        return None, {"ok": False, "errors_corrected": 0, "error": "Invalid buffer length"}
    try:
        if erase_pos and len(erase_pos) <= nsym:
            decoded_msg, _decoded_msgecc, errata_pos = codec.decode(bytes(encoded), erase_pos=erase_pos)
        else:
            decoded_msg, _decoded_msgecc, errata_pos = codec.decode(bytes(encoded))
        return bytes(decoded_msg), {
            "ok": True,
            "errors_corrected": len(errata_pos) if errata_pos is not None else 0,
            "erasures_used": len(erase_pos) if (erase_pos and len(erase_pos) <= nsym) else 0,
        }
    except ReedSolomonError as rse:
        return None, {"ok": False, "errors_corrected": 0, "error": str(rse)}
    except Exception as exc:
        return None, {"ok": False, "errors_corrected": 0, "error": str(exc)}


def rs_decode(
    encoded: bytes,
    erase_pos: Optional[List[int]] = None,
) -> Tuple[Optional[bytes], Dict[str, Any]]:
    """Attempts RS(40, 25) error correction on an encoded byte buffer."""
    return _rs_decode_with_codec(_CODEC, RS_NSYM, encoded, erase_pos=erase_pos)


def rs_decode_compact(
    encoded: bytes,
    erase_pos: Optional[List[int]] = None,
) -> Tuple[Optional[bytes], Dict[str, Any]]:
    """Attempts RS(29, 21) error correction on a compact v2 byte buffer."""
    return _rs_decode_with_codec(_Q_CODEC, RS_Q_NSYM, encoded, erase_pos=erase_pos)


def rs_decode_v3(
    encoded: bytes,
    erase_pos: Optional[List[int]] = None,
) -> Tuple[Optional[bytes], Dict[str, Any]]:
    """Attempts RS(28, 16) error correction on a compact v3 byte buffer."""
    return _rs_decode_with_codec(_Q3_CODEC, RS_Q3_NSYM, encoded, erase_pos=erase_pos)


def rs_decode_qimg(
    encoded: bytes,
    erase_pos: Optional[List[int]] = None,
) -> Tuple[Optional[bytes], Dict[str, Any]]:
    """Attempts RS(20, 12) error correction on a robust question-image v5 byte buffer."""
    return _rs_decode_with_codec(_QIMG_CODEC, RS_QIMG_NSYM, encoded, erase_pos=erase_pos)


def bytes_to_bits(data: bytes) -> List[int]:
    """Converts bytes into MSB-first bit list (0/1 ints)."""
    bits: List[int] = []
    for b in data:
        for shift in range(7, -1, -1):
            bits.append((b >> shift) & 1)
    return bits


def bits_to_bytes(bits: List[int]) -> bytes:
    """Converts MSB-first bit list (multiple of 8) back to bytes."""
    if len(bits) % 8 != 0:
        raise ValueError("Bit list length must be a multiple of 8.")
    out = bytearray()
    for i in range(0, len(bits), 8):
        val = 0
        for j in range(8):
            val = (val << 1) | (1 if bits[i + j] else 0)
        out.append(val)
    return bytes(out)
