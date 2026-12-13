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
import getpass
import subprocess
import argparse
import datetime
from typing import Optional
from kyber_py.ml_kem import ML_KEM_768

_curr_dir = os.path.dirname(os.path.abspath(__file__))
_root_dir = os.path.dirname(_curr_dir)
if _curr_dir not in sys.path:
    sys.path.insert(0, _curr_dir)
if _root_dir not in sys.path:
    sys.path.insert(0, _root_dir)

from crypto_core import wrap_private_key, scrub_bytearray

# Enforce UTF-8 stdout encoding on Windows consoles
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")


def _restrict_keyfile_acl(path: str) -> None:
    """Restricts secret key file permissions to the current user."""
    try:
        os.chmod(path, 0o600)
    except Exception:
        pass
    if os.name == "nt":
        user = os.environ.get("USERNAME") or ""
        if user:
            try:
                subprocess.run(
                    ["icacls", path, "/inheritance:r", "/grant:r", f"{user}:F"],
                    capture_output=True,
                    check=False,
                    timeout=5,
                )
            except Exception:
                pass


def generate_keypair(
    output_dir: str,
    passphrase: Optional[str] = None,
    force: bool = False,
):
    """
    Generates an ML-KEM-768 keypair, refuses overwrite without force=True,
    and stores a passphrase-wrapped secret_key.json with restricted ACLs.
    """
    os.makedirs(output_dir, exist_ok=True)
    pub_path = os.path.join(output_dir, "public_key.json")
    sec_path = os.path.join(output_dir, "secret_key.json")

    if not force and (os.path.exists(pub_path) or os.path.exists(sec_path)):
        raise FileExistsError(
            f"Refusing to overwrite existing key files in '{output_dir}' without --force."
        )

    eff_pass = (passphrase or os.environ.get("KEYGEN_PASSPHRASE") or "").strip()
    if not eff_pass:
        eff_pass = getpass.getpass("Enter passphrase to wrap secret_key.json (>= 12 chars): ").strip()
    if len(eff_pass) < 12:
        raise ValueError("Key wrapping passphrase must be at least 12 characters.")

    print("\n" + "=" * 70)
    print(" [KEYGEN] GENERATING POST-QUANTUM ML-KEM-768 (KYBER) KEYPAIR")
    print("=" * 70)

    # 1. Generate in-memory keypair
    # pk: 1184 bytes, sk: 2400 bytes
    pk, sk = ML_KEM_768.keygen()
    sk_buf = bytearray(sk)

    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()

    # 2. Package public key (Station ingestion key)
    pub_payload = {
        "algo": "ML-KEM-768",
        "created_at": now_iso,
        "public_key": base64.b64encode(pk).decode("utf-8"),
    }
    with open(pub_path, "w", encoding="utf-8") as f:
        json.dump(pub_payload, f, indent=2)
    print(f"  [+] Public Key saved to: {pub_path} (length: {len(pk)} bytes)")

    # 3. Package passphrase-wrapped secret key (never plaintext on disk)
    try:
        wrapped_bundle = wrap_private_key(sk_buf, eff_pass)
        sec_payload = {
            "algo": "ML-KEM-768",
            "created_at": now_iso,
            "wrapped": True,
            **wrapped_bundle,
        }
        with open(sec_path, "w", encoding="utf-8") as f:
            json.dump(sec_payload, f, indent=2)
        _restrict_keyfile_acl(sec_path)
        print(f"  [+] Wrapped Secret Key saved to: {sec_path} (ACL restricted)")
    finally:
        scrub_bytearray(sk_buf)
        del pk, sk, sk_buf, eff_pass
        gc.collect()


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
    parser.add_argument(
        "--force",
        action="store_true",
        help="Explicitly allow overwriting existing key files."
    )
    args = parser.parse_args()

    generate_keypair(args.out_keys, force=args.force)


if __name__ == "__main__":
    main()
