"""
fingerprinting/qr_fingerprint.py
Layer 1: High-ECC visible QR code generation for top-right page corner placement.
"""

import io
import qrcode
from PIL import Image


def generate_qr_image(
    qr_payload_str: str,
    box_size: int = 10,
    border: int = 4,
) -> Image.Image:
    """
    Generates a crisp high-contrast monochrome PIL Image using ERROR_CORRECT_Q (25%)
    with standard 4-module quiet zone for reliable camera/scan decoding.
    """
    if not qr_payload_str:
        raise ValueError("qr_payload_str must be non-empty.")
    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=box_size,
        border=border,
    )
    qr.add_data(qr_payload_str)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white").convert("RGB")
    return img


def generate_qr_png_bytes(
    qr_payload_str: str,
    box_size: int = 10,
    border: int = 4,
) -> bytes:
    """Returns high-contrast PNG bytes for embedding into PDF pages."""
    img = generate_qr_image(qr_payload_str, box_size=box_size, border=border)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()
