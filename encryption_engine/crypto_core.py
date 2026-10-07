"""
Module: crypto_core.py
Project: SecureStamp - Zero-Trust Ephemeral Post-Quantum Exam Ingestion
Role: Pure cryptographic primitives implementing Hybrid Post-Quantum
      ML-KEM-768 (Kyber) + AES-256-GCM authenticated encryption.
"""

import os
import gc
import base64
import logging
from typing import Any, Dict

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


def decrypt_question(encrypted_record: Dict[str, Any], sk: bytes) -> str:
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
    shared_secret = ML_KEM_768.decaps(sk, kem_ct)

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
