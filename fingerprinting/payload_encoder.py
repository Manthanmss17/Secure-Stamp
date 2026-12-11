"""
fingerprinting/payload_encoder.py
Encodes/decodes compact QR JSON payloads and 25-byte binary geometric packets.
"""

import base64
import json
import uuid
from typing import Any, Dict, Optional

BINARY_PACKET_LEN = 25  # 1B version + 16B fingerprint_uuid + 8B hmac_prefix
COMPACT_PACKET_LEN = 21  # 1B version(2) + 16B fingerprint_uuid + 4B hmac_prefix
COMPACT_V3_PACKET_LEN = 16  # 1B version(3) + 11B fingerprint_uuid_prefix + 4B hmac_prefix (RS(28,16))
QUESTION_V4_PACKET_LEN = 16  # 1B version(4) + 11B question_fingerprint_id_prefix + 4B hmac_prefix (RS(28,16))
QUESTION_V5_PACKET_LEN = 12  # 1B version(5) + 7B question_fingerprint_id_prefix + 4B hmac_prefix (RS(20,12) QIMG)


def encode_qr_payload(payload: Dict[str, Any], hmac_hex: str) -> str:
    """
    Serializes authenticated fingerprint payload into compact SS1:<b64url> format
    for lower QR density (larger modules, higher scan/photo/low-DPI resilience)
    while preserving 100% lossless canonical fields + full 256-bit HMAC.
    """
    version = int(payload["version"])
    b_bytes = uuid.UUID(str(payload["batch_id"])).bytes
    f_bytes = uuid.UUID(str(payload["fingerprint_id"])).bytes
    n_raw = bytes.fromhex(str(payload["nonce"]))
    h_raw = bytes.fromhex(str(hmac_hex).strip())
    if len(h_raw) != 32:
        raise ValueError("Expected 32-byte (64-hex) HMAC-SHA256 tag.")
    t_bytes = str(payload["timestamp"]).encode("utf-8")
    j_bytes = str(payload["job_id"]).encode("utf-8")
    if len(n_raw) > 255 or len(t_bytes) > 255 or len(j_bytes) > 255:
        raise ValueError("Field exceeds compact QR length limit.")
    packed = (
        bytes([version])
        + b_bytes
        + f_bytes
        + h_raw
        + bytes([len(n_raw)])
        + n_raw
        + bytes([len(t_bytes)])
        + t_bytes
        + bytes([len(j_bytes)])
        + j_bytes
    )
    return "SS1:" + base64.urlsafe_b64encode(packed).decode("ascii").rstrip("=")


def decode_qr_payload(raw_text: str) -> Optional[Dict[str, Any]]:
    """
    Validates and reconstructs canonical payload + HMAC from decoded QR text.
    Supports compact SS1:<b64url> and JSON v1 payloads. Returns None if invalid.
    """
    if not raw_text or not isinstance(raw_text, str):
        return None
    s = raw_text.strip()

    if s.startswith("SS1:"):
        try:
            b64_part = s[4:]
            pad = "=" * ((4 - len(b64_part) % 4) % 4)
            buf = base64.urlsafe_b64decode(b64_part + pad)
            if len(buf) < 68 or buf[0] != 1:
                return None
            version = buf[0]
            batch_id = str(uuid.UUID(bytes=buf[1:17]))
            fingerprint_id = str(uuid.UUID(bytes=buf[17:33]))
            hmac_hex = buf[33:65].hex()
            pos = 65
            n_len = buf[pos]; pos += 1
            nonce = buf[pos : pos + n_len].hex(); pos += n_len
            t_len = buf[pos]; pos += 1
            timestamp = buf[pos : pos + t_len].decode("utf-8"); pos += t_len
            j_len = buf[pos]; pos += 1
            job_id = buf[pos : pos + j_len].decode("utf-8"); pos += j_len
            if pos != len(buf) or not job_id or not timestamp or not nonce:
                return None
            return {
                "payload": {
                    "version": version,
                    "batch_id": batch_id,
                    "fingerprint_id": fingerprint_id,
                    "job_id": job_id,
                    "timestamp": timestamp,
                    "nonce": nonce,
                },
                "hmac": hmac_hex,
            }
        except Exception:
            return None

    try:
        obj = json.loads(s)
    except Exception:
        return None

    if not isinstance(obj, dict):
        return None

    try:
        version = int(obj.get("v"))
        if version != 1:
            return None
        batch_id = str(uuid.UUID(str(obj.get("b", ""))))
        fingerprint_id = str(uuid.UUID(str(obj.get("f", ""))))
        job_id = str(obj.get("j", "")).strip()
        timestamp = str(obj.get("t", "")).strip()
        nonce = str(obj.get("n", "")).strip()
        hmac_hex = str(obj.get("h", "")).strip().lower()
        if not job_id or not timestamp or not nonce or len(hmac_hex) != 64:
            return None
        bytes.fromhex(hmac_hex)
    except Exception:
        return None

    return {
        "payload": {
            "version": version,
            "batch_id": batch_id,
            "fingerprint_id": fingerprint_id,
            "job_id": job_id,
            "timestamp": timestamp,
            "nonce": nonce,
        },
        "hmac": hmac_hex,
    }


def encode_binary_packet(payload: Dict[str, Any], hmac_hex: str) -> bytes:
    """
    Encodes a compact 25-byte binary packet for the Layer 2 geometric watermark:
      [0]     : version (1 byte, 0x01)
      [1..17] : fingerprint_id UUID bytes (16 bytes)
      [17..25]: leading 8 bytes of HMAC-SHA256 tag
    """
    version = int(payload["version"])
    if not (1 <= version <= 255):
        raise ValueError("Unsupported payload version for binary encoding.")
    fp_bytes = uuid.UUID(str(payload["fingerprint_id"])).bytes
    hmac_bytes = bytes.fromhex(str(hmac_hex).strip())[:8]
    if len(hmac_bytes) != 8:
        raise ValueError("HMAC hex must be at least 16 hex chars (8 bytes).")
    packet = bytes([version]) + fp_bytes + hmac_bytes
    assert len(packet) == BINARY_PACKET_LEN
    return packet


def decode_binary_packet(packet: bytes) -> Optional[Dict[str, Any]]:
    """Decodes and structurally validates a 25-byte geometric watermark packet."""
    if not isinstance(packet, (bytes, bytearray)) or len(packet) != BINARY_PACKET_LEN:
        return None
    raw = bytes(packet)
    version = raw[0]
    if version != 1:
        return None
    try:
        fp_id = str(uuid.UUID(bytes=raw[1:17]))
    except Exception:
        return None
    return {
        "version": version,
        "fingerprint_id": fp_id,
        "hmac_prefix": raw[17:25].hex(),
    }


def encode_compact_question_packet(payload: Dict[str, Any], hmac_hex: str) -> bytes:
    """
    Encodes a compact 21-byte single-question packet (version 2):
      [0]     : version (1 byte, 0x02)
      [1..17] : fingerprint_id UUID bytes (16 bytes)
      [17..21]: leading 4 bytes of HMAC-SHA256 tag
    """
    fp_bytes = uuid.UUID(str(payload["fingerprint_id"])).bytes
    hmac_bytes = bytes.fromhex(str(hmac_hex).strip())[:4]
    if len(hmac_bytes) != 4:
        raise ValueError("HMAC hex must be at least 8 hex chars (4 bytes).")
    packet = bytes([2]) + fp_bytes + hmac_bytes
    assert len(packet) == COMPACT_PACKET_LEN
    return packet


def decode_compact_question_packet(packet: bytes) -> Optional[Dict[str, Any]]:
    """Decodes and structurally validates a 21-byte compact single-question packet (version 2)."""
    if not isinstance(packet, (bytes, bytearray)) or len(packet) != COMPACT_PACKET_LEN:
        return None
    raw = bytes(packet)
    if raw[0] != 2:
        return None
    try:
        fp_id = str(uuid.UUID(bytes=raw[1:17]))
    except Exception:
        return None
    return {
        "version": 2,
        "fingerprint_id": fp_id,
        "hmac_prefix": raw[17:21].hex(),
    }


def encode_compact_v3_packet(payload: Dict[str, Any], hmac_hex: str) -> bytes:
    """
    Encodes a compact 16-byte single-question packet (version 3):
      [0]     : version (1 byte, 0x03)
      [1..12] : leading 11 bytes (88 bits) of fingerprint_id UUID
      [12..16]: leading 4 bytes (32 bits) of HMAC-SHA256 tag
    """
    fp_prefix = uuid.UUID(str(payload["fingerprint_id"])).bytes[:11]
    hmac_bytes = bytes.fromhex(str(hmac_hex).strip())[:4]
    if len(hmac_bytes) != 4:
        raise ValueError("HMAC hex must be at least 8 hex chars (4 bytes).")
    packet = bytes([3]) + fp_prefix + hmac_bytes
    assert len(packet) == COMPACT_V3_PACKET_LEN
    return packet


def decode_compact_v3_packet(packet: bytes) -> Optional[Dict[str, Any]]:
    """Decodes and structurally validates a 16-byte compact single-question packet (version 3)."""
    if not isinstance(packet, (bytes, bytearray)) or len(packet) != COMPACT_V3_PACKET_LEN:
        return None
    raw = bytes(packet)
    if raw[0] != 3:
        return None
    return {
        "version": 3,
        "fingerprint_id_prefix": raw[1:12].hex(),
        "hmac_prefix": raw[12:16].hex(),
    }


def encode_question_v4_packet(question_payload: Dict[str, Any], question_hmac_hex: str) -> bytes:
    """
    Encodes a compact 16-byte question-level packet (version 4):
      [0]     : version (1 byte, 0x04)
      [1..12] : leading 11 bytes (88 bits) of question_fingerprint_id UUID
      [12..16]: leading 4 bytes (32 bits) of question-level HMAC-SHA256 tag
    """
    qfp_prefix = uuid.UUID(str(question_payload["question_fingerprint_id"])).bytes[:11]
    hmac_bytes = bytes.fromhex(str(question_hmac_hex).strip())[:4]
    if len(hmac_bytes) != 4:
        raise ValueError("Question HMAC hex must be at least 8 hex chars (4 bytes).")
    packet = bytes([4]) + qfp_prefix + hmac_bytes
    assert len(packet) == QUESTION_V4_PACKET_LEN
    return packet


def decode_question_v4_packet(packet: bytes) -> Optional[Dict[str, Any]]:
    """Decodes and structurally validates a 16-byte question-level packet (version 4)."""
    if not isinstance(packet, (bytes, bytearray)) or len(packet) != QUESTION_V4_PACKET_LEN:
        return None
    raw = bytes(packet)
    if raw[0] != 4:
        return None
    return {
        "version": 4,
        "question_fingerprint_id_prefix": raw[1:12].hex(),
        "hmac_prefix": raw[12:16].hex(),
    }


def encode_question_image_v5_packet(question_payload: Dict[str, Any], question_hmac_hex: str) -> bytes:
    """
    Encodes a compact 12-byte robust image-based question packet (version 5):
      [0]    : version (1 byte, 0x05)
      [1..8] : leading 7 bytes (56 bits) of question_fingerprint_id UUID
      [8..12]: leading 4 bytes (32 bits) of question-level HMAC-SHA256 tag
    """
    qfp_prefix = uuid.UUID(str(question_payload["question_fingerprint_id"])).bytes[:7]
    hmac_bytes = bytes.fromhex(str(question_hmac_hex).strip())[:4]
    if len(hmac_bytes) != 4:
        raise ValueError("Question HMAC hex must be at least 8 hex chars (4 bytes).")
    packet = bytes([5]) + qfp_prefix + hmac_bytes
    assert len(packet) == QUESTION_V5_PACKET_LEN
    return packet


def decode_question_image_v5_packet(packet: bytes) -> Optional[Dict[str, Any]]:
    """Decodes and structurally validates a 12-byte question image watermark packet (version 5)."""
    if not isinstance(packet, (bytes, bytearray)) or len(packet) != QUESTION_V5_PACKET_LEN:
        return None
    raw = bytes(packet)
    if raw[0] != 5:
        return None
    return {
        "version": 5,
        "question_fingerprint_id_prefix": raw[1:8].hex(),
        "hmac_prefix": raw[8:12].hex(),
    }
