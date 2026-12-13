"""
Module: test_roundtrip.py
Project: SecureStamp - Zero-Trust Ephemeral Post-Quantum Exam Ingestion
Role: Comprehensive test harness verifying:
      1. Throwaway in-memory keypair generation
      2. Correct encrypt -> decrypt roundtrip restoration
      3. AES-256-GCM ciphertext 1-bit tamper detection (InvalidTag)
      4. KEM ciphertext swap detection (InvalidTag)
      5. Metadata AAD tampering detection (InvalidTag)
"""

import sys
import base64
import os
from typing import Dict, Any

# Enforce UTF-8 stdout encoding
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

# Ensure encryption_engine is in sys.path
engine_dir = os.path.dirname(os.path.abspath(__file__))
if engine_dir not in sys.path:
    sys.path.insert(0, engine_dir)

from kyber_py.ml_kem import ML_KEM_768
from crypto_core import (
    encrypt_question,
    decrypt_question,
    wrap_private_key,
    unwrap_private_key,
    scrub_bytearray,
)
from cryptography.exceptions import InvalidTag


def test_encryption_roundtrip():
    print("\n" + "=" * 70)
    print(" [TEST 1/4] IN-MEMORY ML-KEM-768 + AES-256-GCM ENCRYPT/DECRYPT ROUNDTRIP")
    print("=" * 70)

    # 1. Generate throwaway in-memory keypair
    pk, sk = ML_KEM_768.keygen()
    print("  [+] Generated throwaway ML-KEM-768 keypair in RAM (pk: %d B, sk: %d B)" % (len(pk), len(sk)))

    original_text = (
        "Explain how ML-KEM-768 post-quantum key encapsulation protects "
        "university examination questions against retroactive decryption by quantum adversaries."
    )
    record = {
        "qid": 101,
        "topic": "Post-Quantum Cryptography",
        "difficulty": "hard",
        "text": original_text
    }

    # 2. Encrypt
    enc_record = encrypt_question(record, pk)
    print("  [+] Encrypted question statement (AES ciphertext length: %d bytes)" % len(enc_record["aes_ct"]))

    # 3. Decrypt
    decrypted_text = decrypt_question(enc_record, sk)
    print("  [+] Decrypted plaintext successfully using ephemeral secret key.")

    # 4. Assert equality
    assert decrypted_text == original_text, "Decrypted text did not match original plaintext!"
    print("  [PASS] Asserted exact match: Plaintext restored with 100% fidelity.")
    return pk, sk, enc_record, original_text


def test_ciphertext_tamper_detection(sk: bytes, valid_record: Dict[str, Any]):
    print("\n" + "=" * 70)
    print(" [TEST 2/4] AES-256-GCM BIT-FLIP TAMPER DETECTION")
    print("=" * 70)

    # Decode valid aes_ct
    raw_ct = bytearray(base64.b64decode(valid_record["aes_ct"]))
    
    # Flip the first byte
    raw_ct[0] ^= 0x01
    tampered_b64 = base64.b64encode(bytes(raw_ct)).decode("utf-8")

    tampered_record = dict(valid_record)
    tampered_record["aes_ct"] = tampered_b64

    try:
        decrypt_question(tampered_record, sk)
        raise AssertionError("SECURITY BREACH: Decryption succeeded on tampered ciphertext!")
    except InvalidTag:
        print("  [PASS] AES-256-GCM authentication tag rejected modified ciphertext (InvalidTag).")


def test_kem_swap_detection(pk: bytes, sk: bytes):
    print("\n" + "=" * 70)
    print(" [TEST 3/4] KEM CIPHERTEXT SWAP DETECTION")
    print("=" * 70)

    # Create two different records
    rec_a = {"qid": 201, "topic": "Networking", "difficulty": "easy", "text": "Question Alpha"}
    rec_b = {"qid": 202, "topic": "Database", "difficulty": "medium", "text": "Question Beta"}

    enc_a = encrypt_question(rec_a, pk)
    enc_b = encrypt_question(rec_b, pk)

    # Swap kem_ct of record A into record B
    swapped_record = dict(rec_b)
    swapped_record["kem_ct"] = enc_a["kem_ct"]
    swapped_record["nonce"] = enc_b["nonce"]
    swapped_record["aes_ct"] = enc_b["aes_ct"]

    try:
        decrypt_question(swapped_record, sk)
        raise AssertionError("SECURITY BREACH: Decryption succeeded with swapped KEM ciphertext!")
    except InvalidTag:
        print("  [PASS] Decryption failed as expected when KEM ciphertext was swapped (InvalidTag).")


def test_aad_metadata_tampering(sk: bytes, valid_record: Dict[str, Any]):
    print("\n" + "=" * 70)
    print(" [TEST 4/4] AUTHENTICATED ASSOCIATED DATA (AAD) TAMPER DETECTION")
    print("=" * 70)

    # Tamper with the QID or Difficulty without altering the ciphertext
    tampered_qid_record = dict(valid_record)
    tampered_qid_record["qid"] = valid_record["qid"] + 999

    try:
        decrypt_question(tampered_qid_record, sk)
        raise AssertionError("SECURITY BREACH: Decryption succeeded with modified QID in metadata!")
    except InvalidTag:
        print("  [PASS] AAD verification failed when QID was modified (InvalidTag).")

    tampered_diff_record = dict(valid_record)
    tampered_diff_record["difficulty"] = "easy" if valid_record["difficulty"] != "easy" else "hard"

    try:
        decrypt_question(tampered_diff_record, sk)
        raise AssertionError("SECURITY BREACH: Decryption succeeded with modified difficulty!")
    except InvalidTag:
        print("  [PASS] AAD verification failed when difficulty was modified (InvalidTag).")


def test_key_wrapping_and_ram_zeroing():
    print("\n" + "=" * 70)
    print(" [TEST 5/5] ARGON2ID KEY WRAPPING, WRONG-PASSWORD & RAM BYTEARRAY ZEROING")
    print("=" * 70)

    pk, sk = ML_KEM_768.keygen()
    bundle = wrap_private_key(sk, "CorrectHorseBattery!99", username="op_roundtrip", key_id="STA-TEST")
    assert {"encrypted_sk", "kdf_salt", "kdf_nonce", "kdf", "kdf_params", "version", "username", "key_id"}.issubset(bundle.keys())

    # 1. Wrong password must fail with InvalidTag
    try:
        unwrap_private_key(bundle, "WrongPassword!00")
        raise AssertionError("SECURITY BREACH: Unwrap succeeded with wrong password!")
    except InvalidTag:
        print("  [PASS] Wrong password rejected with InvalidTag.")

    # 2. Correct password returns mutable bytearray matching original sk
    sk_buf = unwrap_private_key(bundle, "CorrectHorseBattery!99")
    assert isinstance(sk_buf, bytearray), "Unwrapped secret key must be a mutable bytearray"
    assert bytes(sk_buf) == sk, "Unwrapped secret key mismatch!"
    print("  [PASS] wrap_private_key / unwrap_private_key roundtrip succeeded (bytearray).")

    # 3. Verify decrypt works with mutable bytearray and active scrubbing zeroes all bytes
    sample = {"qid": 777, "topic": "Security", "difficulty": "medium", "text": "Zero-visibility test?"}
    enc = encrypt_question(sample, pk)
    assert decrypt_question(enc, sk_buf) == sample["text"]

    buf_len = len(sk_buf)
    scrub_bytearray(sk_buf)
    assert len(sk_buf) == buf_len and sk_buf == bytearray(buf_len), "bytearray was not zeroed!"
    print(f"  [PASS] scrub_bytearray zeroed {buf_len}-byte key buffer in-place.")


def main():
    print("\n" + "#" * 70)
    print("  RUNNING SECURESTAMP POST-QUANTUM CRYPTOGRAPHIC VERIFICATION SUITE")
    print("#" * 70)

    try:
        pk, sk, valid_record, _ = test_encryption_roundtrip()
        test_ciphertext_tamper_detection(sk, valid_record)
        test_kem_swap_detection(pk, sk)
        test_aad_metadata_tampering(sk, valid_record)
        test_key_wrapping_and_ram_zeroing()

        print("\n" + "=" * 70)
        print("  ALL 5/5 CRYPTOGRAPHIC SECURITY TESTS PASSED SUCCESSFULLY! (EXIT 0)")
        print("=" * 70 + "\n")
        sys.exit(0)
    except Exception as e:
        print(f"\n[FAIL] Test suite failed: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
