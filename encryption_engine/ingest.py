"""
Module: ingest.py
Project: SecureStamp - Zero-Trust Ephemeral Post-Quantum Exam Ingestion
Role: Master CLI ingestion runner.
      Loads questions from discovered OCR/Classifier source, assigns sequential QIDs,
      encrypts each using ML-KEM-768 + AES-256-GCM, and uploads ciphertexts to Supabase.
"""

import os
import sys
import gc
import json
import base64
import argparse
import logging
from typing import Any, Dict, List, Optional

# Enforce UTF-8 stdout encoding
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

# Ensure encryption_engine and root are importable
current_dir = os.path.dirname(os.path.abspath(__file__))
parent_dir = os.path.dirname(current_dir)
if current_dir not in sys.path:
    sys.path.insert(0, current_dir)
if parent_dir not in sys.path:
    sys.path.insert(0, parent_dir)

from input_adapter import load_questions
from crypto_core import encrypt_question_for_recipients, _b64decode_strict, MLKEM768_PK_LEN

logger = logging.getLogger("encryption_engine.ingest")
if not logger.handlers:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(logging.Formatter("[%(asctime)s] [%(levelname)s] [INGEST] %(message)s"))
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)


def load_public_key(keys_dir: str) -> bytes:
    """Loads and decodes the ML-KEM-768 public key from public_key.json."""
    pk_file = os.path.join(keys_dir, "public_key.json")
    if not os.path.exists(pk_file):
        raise FileNotFoundError(
            f"Public key file not found at: {pk_file}. "
            "Please run 'python keygen.py --out-keys <keys_dir>' first."
        )

    with open(pk_file, "r", encoding="utf-8") as f:
        meta = json.load(f)

    pk_b64 = meta.get("public_key")
    if not pk_b64:
        raise ValueError(f"Invalid public_key.json at {pk_file}: missing 'public_key' field.")

    return base64.b64decode(pk_b64)


def run_ingest(
    input_source: str,
    keys_dir: str,
    qid_start: Optional[int] = None,
    dry_run: bool = False,
    skip_existing: bool = False,
    overwrite: bool = False,
    stations_json: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """
    Executes end-to-end ingestion pipeline:
    1. Loads questions via input_adapter.load_questions
    2. Loads ML-KEM-768 public key
    3. Assigns non-overlapping sequential QIDs (auto-advancing past max existing QID on live upload)
    4. Purges plaintext statements from memory
    5. Inserts into Supabase (insert-only by default) or logs sanitized summary on dry-run
    """
    logger.info("Starting SecureStamp Ingestion Engine | Source: '%s'", input_source)

    # 1. Load validated canonical questions
    questions = load_questions(input_source)
    if not questions:
        logger.error("No valid questions found to ingest from source: %s", input_source)
        return []

    eff_qid_start = qid_start
    if eff_qid_start is None:
        if dry_run:
            eff_qid_start = 1
        else:
            from upload_supabase import get_existing_qids, get_supabase_client
            existing = get_existing_qids(get_supabase_client())
            eff_qid_start = (max(existing) + 1) if existing else 1

    logger.info("Loaded %d questions for encryption. Assigning QIDs starting at %d...", len(questions), eff_qid_start)

    # 2. Load Station Public Keys (D1-B multi-recipient) or fallback public_key.json
    recipients: Dict[str, bytes] = {}
    if stations_json:
        with open(stations_json, "r", encoding="utf-8") as sfh:
            raw_map = json.load(sfh)
        if isinstance(raw_map, dict):
            for sid, pk_b64 in raw_map.items():
                recipients[str(sid).strip().lower()] = _b64decode_strict(pk_b64, MLKEM768_PK_LEN, sid)
    if not recipients:
        pk_bytes = load_public_key(keys_dir)
        recipients["default"] = pk_bytes
    logger.info("Loaded ML-KEM-768 public key(s) for %d recipient station(s)", len(recipients))

    # 3. Encrypt each record (AAD v2 + per-question DEK wrapped for each authorized station)
    encrypted_records: List[Dict[str, Any]] = []
    current_qid = eff_qid_start

    for q in questions:
        record_to_encrypt = {
            "qid": current_qid,
            "topic": q["topic"],
            "difficulty": q["difficulty"],
            "text": q["text"]
        }

        enc_rec = encrypt_question_for_recipients(record_to_encrypt, recipients)
        encrypted_records.append(enc_rec)

        # STRICT SECURITY: Log only metadata, byte lengths, event names
        logger.info(
            "Encrypted QID %d | Topic: %s | Diff: %s | KEM_ct: %d bytes | Nonce: %d bytes | AES_ct: %d bytes | Stations: %d",
            current_qid,
            enc_rec["topic"],
            enc_rec["difficulty"],
            len(enc_rec["kem_ct"]),
            len(enc_rec["nonce"]),
            len(enc_rec["aes_ct"]),
            len(enc_rec["envelopes"]),
        )
        current_qid += 1

    # 4. ZERO-KNOWLEDGE RAM PURGE of plaintext questions
    del questions
    recipients.clear()
    gc.collect()
    logger.info("Purged plaintext question memory.")

    # 5. Handle output: Dry-run vs Supabase Upload
    if dry_run:
        print("\n" + "=" * 70)
        print(" [DRY-RUN COMPLETE] VAULT ENCRYPTION SUMMARY (NO NETWORK TRANSMISSION)")
        print("=" * 70)
        print(f" Total Encrypted Records: {len(encrypted_records)}")
        print(f" Algorithm: ML-KEM-768 + AES-256-GCM")
        print(f" QID Range: {eff_qid_start} -> {current_qid - 1}")
        print("\n First 3 Encrypted Ciphertext Records (Sanitized):")
        for rec in encrypted_records[:3]:
            print(json.dumps({
                "qid": rec["qid"],
                "topic": rec["topic"],
                "difficulty": rec["difficulty"],
                "algo": rec["algo"],
                "kem_ct_preview": rec["kem_ct"][:24] + "...",
                "nonce": rec["nonce"],
                "aes_ct_preview": rec["aes_ct"][:24] + "..."
            }, indent=2))
        print("=" * 70 + "\n")
        return encrypted_records

    # Live Supabase Upload
    logger.info("Uploading %d encrypted records to Supabase Vault...", len(encrypted_records))
    from upload_supabase import upload_records
    res = upload_records(encrypted_records, skip_existing=skip_existing, overwrite=overwrite)
    logger.info("Supabase Vault Ingestion Complete: %s", res)
    if res.get("status") == "FAILED":
        raise RuntimeError(f"Supabase Vault upload failed for all records: {res}")

    return encrypted_records


def main():
    parser = argparse.ArgumentParser(
        description="SecureStamp Post-Quantum Exam Ingestion Pipeline"
    )
    parser.add_argument(
        "--input",
        required=True,
        help="Path to exam document (.pdf, .png, .docx, .txt), JSON file, or raw text"
    )
    parser.add_argument(
        "--keys",
        default="./keys",
        help="Path to directory containing public_key.json (default: ./keys)"
    )
    parser.add_argument(
        "--qid-start",
        type=int,
        default=None,
        help="Starting sequential integer QID (default: auto max(existing)+1 on live upload, 1 on dry-run)"
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Perform local encryption only, skip network upload to Supabase"
    )
    parser.add_argument(
        "--skip-existing",
        action="store_true",
        help="Skip records whose QID already exists in Supabase table (crash resume)"
    )
    parser.add_argument(
        "--overwrite",
        action="store_true",
        help="Explicitly allow overwriting existing QIDs via upsert instead of insert-only"
    )
    args = parser.parse_args()

    run_ingest(
        input_source=args.input,
        keys_dir=args.keys,
        qid_start=args.qid_start,
        dry_run=args.dry_run,
        skip_existing=args.skip_existing,
        overwrite=args.overwrite,
    )


if __name__ == "__main__":
    main()
