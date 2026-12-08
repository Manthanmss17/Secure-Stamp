"""
Module: crypto_core.py
Project: SecureStamp - Zero-Trust Ephemeral Post-Quantum Exam Ingestion
Role: Pure cryptographic primitives implementing Hybrid Post-Quantum
      ML-KEM-768 (Kyber) + AES-256-GCM authenticated encryption.
"""

import os
import gc
import base64
import hashlib
import logging
from typing import Any, Dict, Union

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from kyber_py.ml_kem import ML_KEM_768

logger = logging.getLogger("encryption_engine.crypto_core")

ALGO_IDENTIFIER = "ML-KEM-768+AES-256-GCM"
HKDF_INFO = b"exam-vault-dek-v1"


def generate_dek() -> bytes:
    """
    Generates a 32-byte (256-bit) Data Encryption Key from OS CSPRNG.
    Fresh per question, never reused.
    """
    return os.urandom(32)


def encrypt_question(record: Dict[str, Any], pk: bytes) -> Dict[str, Any]:
    """
    Encrypts a question record using ML-KEM-768 Key Encapsulation + AES-256-GCM.

    Args:
        record: {"qid": int, "topic": str, "difficulty": str, "text": str}
        pk: Raw ML-KEM-768 public key bytes (1184 bytes).

    Returns:
        {
            "qid": int,
            "topic": str,
            "difficulty": str,
            "algo": "ML-KEM-768+AES-256-GCM",
            "kem_ct": str (base64),
            "nonce": str (base64),
            "aes_ct": str (base64)
        }
    """
    qid = int(record["qid"])
    topic = str(record["topic"])
    difficulty = str(record["difficulty"])
    text_content = str(record["text"])

    # 1. Generate 12-byte fresh nonce from OS CSPRNG
    nonce = os.urandom(12)

    # 2. Construct Authenticated Associated Data (AAD) to cryptographically bind ciphertext to metadata
    aad = f"{qid}|{topic}|{difficulty}".encode("utf-8")

    # 3. ML-KEM-768 key encapsulation against public key
    # shared_secret is 32 bytes; kem_ct is 1088 bytes
    shared_secret, kem_ct = ML_KEM_768.encaps(pk)

    # 4. Derive AES-256 Data Encryption Key using HKDF-SHA256
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=HKDF_INFO
    )
    aes_key = hkdf.derive(shared_secret)

    # 5. AES-256-GCM Authenticated Encryption with AAD
    aesgcm = AESGCM(aes_key)
    plaintext_bytes = text_content.encode("utf-8")
    aes_ct = aesgcm.encrypt(nonce, plaintext_bytes, aad)

    # 6. Best-effort memory cleanup (Python runtime does not guarantee immediate zeroization)
    del shared_secret
    del aes_key
    del plaintext_bytes
    gc.collect()

    # 7. Package encrypted record (binary fields base64-encoded)
    encrypted_record = {
        "qid": qid,
        "topic": topic,
        "difficulty": difficulty,
        "algo": ALGO_IDENTIFIER,
        "kem_ct": base64.b64encode(kem_ct).decode("utf-8"),
        "nonce": base64.b64encode(nonce).decode("utf-8"),
        "aes_ct": base64.b64encode(aes_ct).decode("utf-8")
    }

    return encrypted_record


def decrypt_question(encrypted_record: Dict[str, Any], sk: Union[bytes, bytearray]) -> str:
    """
    Decrypts an encrypted question record using ML-KEM-768 decapsulation + AES-256-GCM.

    Args:
        encrypted_record: Record with qid, topic, difficulty, kem_ct, nonce, aes_ct
        sk: Raw ML-KEM-768 secret key bytes (2400 bytes).

    Returns:
        Decrypted plaintext question statement string.

    Raises:
        cryptography.exceptions.InvalidTag: If ciphertext or AAD has been tampered with.
    """
    qid = int(encrypted_record["qid"])
    topic = str(encrypted_record["topic"])
    difficulty = str(encrypted_record["difficulty"])

    kem_ct = base64.b64decode(encrypted_record["kem_ct"])
    nonce = base64.b64decode(encrypted_record["nonce"])
    aes_ct = base64.b64decode(encrypted_record["aes_ct"])

    # Reconstruct exact AAD
    aad = f"{qid}|{topic}|{difficulty}".encode("utf-8")

    # Decapsulate shared secret using ML-KEM-768 secret key
    shared_secret = ML_KEM_768.decaps(bytes(sk), kem_ct)

    # Derive AES-256 key via HKDF-SHA256
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=HKDF_INFO
    )
    aes_key = hkdf.derive(shared_secret)

    # Authenticated decryption with AAD check
    aesgcm = AESGCM(aes_key)
    plaintext_bytes = aesgcm.decrypt(nonce, aes_ct, aad)

    # Memory cleanup
    del shared_secret
    del aes_key
    gc.collect()

    return plaintext_bytes.decode("utf-8")


KEY_WRAP_ITERATIONS = 600_000


def scrub_bytearray(buf: Any) -> None:
    """Zeroes out a mutable bytearray buffer in-place."""
    if isinstance(buf, bytearray) and len(buf) > 0:
        buf[:] = b"\x00" * len(buf)


def wrap_private_key(sk_bytes: Union[bytes, bytearray], password: str) -> Dict[str, str]:
    """
    Wraps raw ML-KEM-768 private key bytes with an AES-256-GCM Key Encryption Key (KEK)
    derived from the operator's password using PBKDF2-HMAC-SHA256 (600,000 iterations).
    """
    if not sk_bytes:
        raise ValueError("Cannot wrap empty ML-KEM-768 private key.")
    if not password:
        raise ValueError("Password is required to wrap private key.")

    salt = os.urandom(16)
    nonce = os.urandom(12)
    kek_buf = bytearray(
        hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, KEY_WRAP_ITERATIONS)
    )
    try:
        aesgcm = AESGCM(bytes(kek_buf))
        encrypted_sk = aesgcm.encrypt(nonce, bytes(sk_bytes), b"securestamp-mlkem768-wrap-v1")
    finally:
        scrub_bytearray(kek_buf)
        del kek_buf
        gc.collect()

    return {
        "encrypted_sk": base64.b64encode(encrypted_sk).decode("ascii"),
        "kdf_salt": base64.b64encode(salt).decode("ascii"),
        "kdf_nonce": base64.b64encode(nonce).decode("ascii"),
    }


def unwrap_private_key(bundle: Dict[str, Any], password: str) -> bytearray:
    """
    Derives the KEK via PBKDF2-HMAC-SHA256 (600,000 iterations) and decrypts
    the wrapped ML-KEM-768 private key into a mutable RAM bytearray.
    """
    if not isinstance(bundle, dict):
        raise ValueError("Wrapped key bundle must be a dictionary.")
    if not password:
        raise ValueError("Password is required to unwrap private key.")

    enc_b64 = bundle.get("encrypted_sk")
    salt_b64 = bundle.get("kdf_salt")
    nonce_b64 = bundle.get("kdf_nonce")
    if not enc_b64 or not salt_b64 or not nonce_b64:
        raise ValueError("Missing wrapped private key fields (encrypted_sk, kdf_salt, kdf_nonce).")

    encrypted_sk = base64.b64decode(enc_b64)
    salt = base64.b64decode(salt_b64)
    nonce = base64.b64decode(nonce_b64)

    kek_buf = bytearray(
        hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, KEY_WRAP_ITERATIONS)
    )
    try:
        aesgcm = AESGCM(bytes(kek_buf))
        plaintext_sk = aesgcm.decrypt(nonce, encrypted_sk, b"securestamp-mlkem768-wrap-v1")
        return bytearray(plaintext_sk)
    finally:
        scrub_bytearray(kek_buf)
        del kek_buf
        gc.collect()
