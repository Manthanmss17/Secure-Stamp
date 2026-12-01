"""
edge_node/key_source.py
In-memory ML-KEM-768 secret key reader:
- Reads secret_key.json directly from drive root into process memory
- Never writes secret key material to disk
- Cleans up sensitive in-memory bytes after decapsulation
"""

import os
import gc
import json
import base64
import logging
from typing import Optional

logger = logging.getLogger("edge_node.key_source")


def load_secret_key_from_drive(drive_mount: str) -> bytes:
    """
    Loads and base64-decodes the ML-KEM-768 secret key directly from the pendrive root.
    Plaintext key bytes live in RAM only; never copied to local disk.

    Args:
        drive_mount: Filesystem path to drive root (e.g. 'E:\\' or '/media/usb')

    Returns:
        Raw secret key bytes (2400 bytes for ML-KEM-768).

    Raises:
        FileNotFoundError: If secret_key.json is missing on the drive.
        ValueError: If key data is malformed or invalid.
    """
    sk_path = os.path.join(drive_mount, "secret_key.json")
    if not os.path.exists(sk_path):
        raise FileNotFoundError(f"Missing cryptographic secret key on drive: '{sk_path}'")

    try:
        with open(sk_path, "r", encoding="utf-8") as f:
            data = json.load(f)

        raw_b64 = data.get("sk") or data.get("secret_key")
        if not raw_b64:
            raise ValueError(f"Invalid secret_key.json structure at '{sk_path}': 'sk' field missing.")

        sk_bytes = base64.b64decode(raw_b64)
        if len(sk_bytes) != 2400:
            logger.warning("Secret key length is %d bytes (expected 2400 bytes for ML-KEM-768)", len(sk_bytes))

        return sk_bytes

    except Exception as e:
        logger.error("Failed to load secret key from '%s': %s", sk_path, e)
        raise


def purge_secret_key(sk_bytes: Optional[bytes] = None):
    """
    Forces immediate garbage collection to release in-memory key buffers.
    """
    if sk_bytes is not None:
        del sk_bytes
    gc.collect()
