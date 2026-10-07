"""
Module: keygen.py
Project: SecureStamp - Zero-Trust Ephemeral Post-Quantum Exam Ingestion
Role: CLI key generation utility for ML-KEM-768 (Kyber).
      Generates public_key.json and secret_key.json (base64 encoded).
      Emits hard security warnings to isolate secret_key to physical pendrive.
"""

import os
import gc
import sys
import json
import base64
import argparse
import datetime
from kyber_py.ml_kem import ML_KEM_768

# Enforce UTF-8 stdout encoding on Windows consoles
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")


def generate_keypair(output_dir: str):
    """
    Generates an ML-KEM-768 keypair and saves public_key.json and secret_key.json to output_dir.
    """
    os.makedirs(output_dir, exist_ok=True)

    print("\n" + "=" * 70)
    print(" [KEYGEN] GENERATING POST-QUANTUM ML-KEM-768 (KYBER) KEYPAIR")
    print("=" * 70)

    # 1. Generate in-memory keypair
    # pk: 1184 bytes, sk: 2400 bytes
    pk, sk = ML_KEM_768.keygen()

    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()

    # 2. Package public key (Station ingestion key)
    pub_payload = {
        "algo": "ML-KEM-768",
        "created_at": now_iso,
        "public_key": base64.b64encode(pk).decode("utf-8")
    }
    pub_path = os.path.join(output_dir, "public_key.json")
    with open(pub_path, "w", encoding="utf-8") as f:
        json.dump(pub_payload, f, indent=2)
    print(f"  [+] Public Key saved to: {pub_path} (length: {len(pk)} bytes)")

    # 3. Package secret key (Edge print node key)
    # WARNING: sk touches disk ONLY at this creation step before pendrive transfer
    sec_payload = {
        "algo": "ML-KEM-768",
        "created_at": now_iso,
        "secret_key": base64.b64encode(sk).decode("utf-8"),
        "sk": base64.b64encode(sk).decode("utf-8")
    }
    sec_path = os.path.join(output_dir, "secret_key.json")
    with open(sec_path, "w", encoding="utf-8") as f:
        json.dump(sec_payload, f, indent=2)
    print(f"  [+] Secret Key saved to: {sec_path} (length: {len(sk)} bytes)")

    # 4. Best-effort memory cleanup
    # NOTE: Python's memory manager and garbage collector cannot guarantee immediate
    # physical zeroization of deallocated memory pages.
    del pk
    del sk
    gc.collect()

    # 5. Security compliance warning
    print("\n" + "!" * 70)
    print(" [CRITICAL SECURITY WARNING]")
    print(f" 1. MOVE '{sec_path}' IMMEDIATELY TO AN AIR-GAPPED HARDWARE USB PENDRIVE.")
    print(" 2. DELETE 'secret_key.json' FROM THIS INGESTION WORKSTATION.")
    print(" 3. NEVER UPLOAD, COMMIT, OR TRANSMIT THE SECRET KEY ACROSS ANY NETWORK.")
    print("!" * 70 + "\n")


def main():
    parser = argparse.ArgumentParser(
        description="SecureStamp Post-Quantum ML-KEM-768 (Kyber) Key Generator"
    )
    parser.add_argument(
        "--out-keys",
        dest="out_keys",
        default="./keys",
        help="Directory to save public_key.json and secret_key.json (default: ./keys)"
    )
    args = parser.parse_args()

    generate_keypair(args.out_keys)


if __name__ == "__main__":
    main()
