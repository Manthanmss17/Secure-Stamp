"""
forensics/error_corrector.py
Wrapper around fingerprinting Reed-Solomon ECC decoding with multi-copy voting telemetry
and GF(2) bit-level soft-erasure solvers for RS(29, 21) v2 and RS(20, 12) QIMG v5.
"""

from typing import Any, Callable, Dict, List, Optional, Tuple
import numpy as np

from fingerprinting.error_correction import (
    bits_to_bytes,
    bytes_to_bits,
    rs_decode,
    rs_decode_compact,
    rs_decode_qimg,
    rs_decode_v3,
    rs_encode_compact,
    rs_encode_qimg,
)
from fingerprinting.payload_encoder import (
    decode_binary_packet,
    decode_compact_question_packet,
    decode_compact_v3_packet,
    decode_question_image_v5_packet,
    decode_question_v4_packet,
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
    Converts recovered single-question v3/v4 bit array (224 bits = 28 bytes) into bytes,
    applies RS(28, 16) error correction (up to 12 erased bytes), and parses v4 or v3 packets.
    """
    return decode_and_correct_question_bits(bits, valid_mask=valid_mask, allow_v3_fallback=True)


def decode_and_correct_question_bits(
    bits: List[int],
    valid_mask: Optional[List[bool]] = None,
    allow_v3_fallback: bool = True,
) -> Tuple[Optional[Dict[str, Any]], Dict[str, Any]]:
    """
    Converts recovered 224-bit RS(28, 16) question-region bit array into bytes, applies
    Reed-Solomon error correction, and parses Question-Level (v4) or legacy v3 packet.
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
    if erase_pos and len(erase_pos) > 10:
        erase_pos = None
    corrected, telemetry = rs_decode_v3(raw_bytes, erase_pos=erase_pos)
    if corrected is None and erase_pos:
        corrected, telemetry = rs_decode_v3(raw_bytes, erase_pos=None)
    if corrected is None:
        return None, telemetry

    decoded_v4 = decode_question_v4_packet(corrected)
    if decoded_v4 is not None:
        return decoded_v4, telemetry
    if allow_v3_fallback:
        decoded_v3 = decode_compact_v3_packet(corrected)
        if decoded_v3 is not None:
            return decoded_v3, telemetry
    return None, {**telemetry, "ok": False, "error": "Decoded RS(28,16) packet failed v4/v3 header check"}


_V2_GF2_PARITY_H: Optional[np.ndarray] = None
_V5_QIMG_GF2_PARITY_H: Optional[np.ndarray] = None


def _build_gf2_parity_matrix(data_bytes: int, total_bits: int, encode_fn: Callable[[bytes], bytes]) -> np.ndarray:
    """Builds systematic (nsym*8 x total_bits) parity-check matrix H over GF(2)."""
    data_bits = data_bytes * 8
    par_bits = total_bits - data_bits
    P = np.zeros((data_bits, par_bits), dtype=np.uint8)
    for bit_i in range(data_bits):
        msg = bytearray(data_bytes)
        msg[bit_i // 8] = 1 << (7 - (bit_i % 8))
        cw = encode_fn(bytes(msg))
        P[bit_i, :] = bytes_to_bits(cw[data_bytes:])
    return np.concatenate([P.T, np.eye(par_bits, dtype=np.uint8)], axis=1)


def _solve_gf2_soft_erasures(
    H: np.ndarray,
    sc_arr: np.ndarray,
    vm: np.ndarray,
    total_bits: int,
    data_bytes: int,
    max_unk: int,
    weak_floor: float,
    weak_frac: float,
    extra_steps: Tuple[int, ...],
    packet_decoder: Callable[[bytes], Optional[Dict[str, Any]]],
    method_name: str,
) -> Optional[Tuple[Dict[str, Any], Dict[str, Any]]]:
    """Solves scattered bit-level RS erasures and weak margin noise slots over GF(2)."""
    med_abs = float(np.median(np.abs(sc_arr[vm])))
    base_unk = list(np.where(~vm)[0])
    weak_thresh = max(weak_floor, weak_frac * med_abs)
    valid_indices = np.where(vm)[0].tolist()
    sorted_valid = sorted(valid_indices, key=lambda idx: abs(float(sc_arr[idx])))
    low_conf = [idx for idx in sorted_valid if abs(float(sc_arr[idx])) < weak_thresh]
    rest_sorted = [idx for idx in sorted_valid if abs(float(sc_arr[idx])) >= weak_thresh]

    for extra_k in extra_steps:
        cand_unk = sorted(set(base_unk + low_conf + rest_sorted[:extra_k]))
        if len(cand_unk) > max_unk:
            continue
        unk_arr = np.array(cand_unk, dtype=np.int32)
        unk_set = set(cand_unk)
        knw_arr = np.array([i for i in range(total_bits) if i not in unk_set], dtype=np.int32)
        x_known = np.array([1 if float(sc_arr[i]) > 0.0 else 0 for i in knw_arr], dtype=np.uint8)
        rhs = (H[:, knw_arr] @ x_known) % 2
        A = H[:, unk_arr].copy()
        m, n = A.shape
        M = np.concatenate([A, rhs[:, None]], axis=1)
        pivots: List[Tuple[int, int]] = []
        r = 0
        for c in range(n):
            piv = next((rr for rr in range(r, m) if M[rr, c]), None)
            if piv is None:
                continue
            if piv != r:
                M[[r, piv]] = M[[piv, r]]
            for rr in range(m):
                if rr != r and M[rr, c]:
                    M[rr] ^= M[r]
            pivots.append((r, c))
            r += 1
        incons = any(bool(M[rr, n]) and not np.any(M[rr, :n]) for rr in range(m))
        if incons or len(pivots) < n:
            continue

        x_full = np.zeros(total_bits, dtype=np.uint8)
        x_full[knw_arr] = x_known
        for rr, cc in pivots:
            x_full[unk_arr[cc]] = M[rr, n]
        rec_bytes = bits_to_bytes(x_full.tolist())
        dec = packet_decoder(rec_bytes[:data_bytes])
        if dec is not None:
            flipped = sum(
                1 for idx in cand_unk
                if bool(vm[idx]) and int(x_full[idx]) != (1 if float(sc_arr[idx]) > 0.0 else 0)
            )
            return dec, {
                "ok": True,
                "errors_corrected": flipped,
                "erasures_used": len(cand_unk),
                "gf2_parity_checks": int(m - len(pivots)),
                "method": method_name,
            }
    return None


def decode_and_correct_compact_bits_gf2(
    scores: np.ndarray,
    valid_mask: np.ndarray,
) -> Tuple[Optional[Dict[str, Any]], Dict[str, Any]]:
    """
    Decodes 232-bit RS(29, 21) v2 packets, falling back to GF(2) binary parity-check
    erasure solving when valid dot signal survives on >=176 slots with <=44 erased/weak bits.
    """
    global _V2_GF2_PARITY_H
    if len(scores) != 232 or len(valid_mask) != 232:
        return None, {"ok": False, "errors_corrected": 0, "error": f"Unexpected score length {len(scores)}"}

    bits = [1 if float(v) > 0.0 else 0 for v in scores]
    decoded, tel = decode_and_correct_compact_bits(bits, valid_mask=[bool(x) for x in valid_mask])
    if decoded is not None:
        return decoded, tel

    vm = np.asarray(valid_mask, dtype=bool)
    if int(np.sum(vm)) < 176:
        return None, tel
    sc_arr = np.asarray(scores, dtype=np.float32)
    if float(np.median(np.abs(sc_arr[vm]))) < 13.0:
        return None, tel

    if _V2_GF2_PARITY_H is None:
        _V2_GF2_PARITY_H = _build_gf2_parity_matrix(21, 232, rs_encode_compact)
    solved = _solve_gf2_soft_erasures(
        _V2_GF2_PARITY_H, sc_arr, vm, 232, 21, 44, 2.2, 0.20, (0, 2, 4, 6, 8),
        decode_compact_question_packet, "rs_v2_gf2_soft_erasure",
    )
    return solved if solved is not None else (None, tel)


def decode_and_correct_qimg_v5_bits_gf2(
    scores: np.ndarray,
    valid_mask: np.ndarray,
) -> Tuple[Optional[Dict[str, Any]], Dict[str, Any]]:
    """
    Decodes 160-bit RS(20, 12) question-image v5 packets via byte RS first,
    then GF(2) soft-erasure decoding (>=118 valid slots, <=42 unknowns -> >=22 parity checks).
    """
    global _V5_QIMG_GF2_PARITY_H
    if len(scores) != 160 or len(valid_mask) != 160:
        return None, {"ok": False, "errors_corrected": 0, "error": f"Unexpected score length {len(scores)}"}

    vm = np.asarray(valid_mask, dtype=bool)
    sc_arr = np.asarray(scores, dtype=np.float32)
    bits = [1 if float(v) > 0.0 else 0 for v in sc_arr]
    raw_bytes = bits_to_bytes(bits)
    erase_pos = [b for b in range(20) if not all(vm[b * 8 : (b + 1) * 8])]
    if len(erase_pos) > 8:
        erase_pos = None
    corrected, tel = rs_decode_qimg(raw_bytes, erase_pos=erase_pos)
    if corrected is None and erase_pos:
        corrected, tel = rs_decode_qimg(raw_bytes, erase_pos=None)
    if corrected is not None:
        dec = decode_question_image_v5_packet(corrected)
        if dec is not None:
            return dec, tel

    if int(np.sum(vm)) < 102:
        return None, tel
    if float(np.median(np.abs(sc_arr[vm]))) < 2.2:
        return None, tel

    if _V5_QIMG_GF2_PARITY_H is None:
        _V5_QIMG_GF2_PARITY_H = _build_gf2_parity_matrix(12, 160, rs_encode_qimg)
    solved = _solve_gf2_soft_erasures(
        _V5_QIMG_GF2_PARITY_H, sc_arr, vm, 160, 12, 58, 0.85, 0.22, (0, 2, 4, 6, 8, 12),
        decode_question_image_v5_packet, "rs_v5_qimg_gf2_soft_erasure",
    )
    return solved if solved is not None else (None, tel)
