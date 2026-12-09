"""
SecureStamp Digital Document Fingerprinting Package.
Provides batch fingerprint generation, canonical payload encoding,
Reed-Solomon error correction, QR/Geometric/Text watermarking,
PDF embedding, pre-release validation, and registry persistence.
"""

from .fingerprint_generator import (
    PAYLOAD_VERSION,
    WATERMARK_VERSION,
    get_fingerprint_hmac_secret,
    create_canonical_payload,
    serialize_canonical_payload,
    compute_payload_hmac,
    compute_fingerprint_hash,
    verify_payload_hmac,
)
from .payload_encoder import (
    encode_qr_payload,
    decode_qr_payload,
    encode_binary_packet,
    decode_binary_packet,
)

__all__ = [
    "PAYLOAD_VERSION",
    "WATERMARK_VERSION",
    "get_fingerprint_hmac_secret",
    "create_canonical_payload",
    "serialize_canonical_payload",
    "compute_payload_hmac",
    "compute_fingerprint_hash",
    "verify_payload_hmac",
    "encode_qr_payload",
    "decode_qr_payload",
    "encode_binary_packet",
    "decode_binary_packet",
]
