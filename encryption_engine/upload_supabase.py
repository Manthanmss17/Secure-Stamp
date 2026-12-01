"""
Module: upload_supabase.py
Project: SecureStamp - Zero-Trust Ephemeral Post-Quantum Exam Ingestion
Role: Remote Supabase Vault client. Uploads encrypted ciphertext records
      to table 'questions'. Upserts on qid conflict with crash resume support.
"""

import os
import sys
import gc
import logging
from typing import Any, Dict, List, Optional
from dotenv import load_dotenv

# Enforce UTF-8 stdout encoding
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

logger = logging.getLogger("encryption_engine.upload_supabase")
if not logger.handlers:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(logging.Formatter("[%(asctime)s] [%(levelname)s] [VAULT_UPLOAD] %(message)s"))
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)

# Load environment variables from .env
load_dotenv()


def get_supabase_client():
    """
    Initializes and returns Supabase client using environment variables.
    Raises RuntimeError if credentials are not configured.
    """
    supabase_url = os.getenv("SUPABASE_URL")
    supabase_key = os.getenv("SUPABASE_SERVICE_KEY") or os.getenv("SUPABASE_KEY")

    if not supabase_url or not supabase_key:
        raise RuntimeError(
            "Missing Supabase credentials! Please set SUPABASE_URL and SUPABASE_SERVICE_KEY "
            "in your environment or in a .env file."
        )

    try:
        from supabase import create_client
        return create_client(supabase_url, supabase_key)
    except Exception as e:
        logger.error("Failed to initialize Supabase client: %s", e)
        raise


def get_existing_qids(client) -> set:
    """Retrieves all currently uploaded question IDs for crash resumption."""
    try:
        response = client.table("questions").select("qid").execute()
        if response.data:
            return {r["qid"] for r in response.data if "qid" in r}
        return set()
    except Exception as e:
        logger.warning("Could not query existing QIDs from Supabase: %s", e)
        return set()


def upload_records(
    records: List[Dict[str, Any]],
    skip_existing: bool = False
) -> Dict[str, Any]:
    """
    Uploads list of encrypted records to Supabase 'questions' table.
    Record format expected:
    {
        "qid": int,
        "topic": str,
        "difficulty": str,
        "algo": "ML-KEM-768+AES-256-GCM",
        "kem_ct": str (base64),
        "nonce": str (base64),
        "aes_ct": str (base64)
    }

    Table columns:
    qid (int primary key), topic, difficulty, kem_ct, nonce, aes_ct
    """
    client = get_supabase_client()
    
    existing_qids = get_existing_qids(client) if skip_existing else set()
    if skip_existing:
        logger.info("Found %d existing records in vault. Resuming crash-safe upload.", len(existing_qids))

    uploaded_count = 0
    skipped_count = 0

    rows_to_upload = []
    for rec in records:
        qid = rec["qid"]

        if skip_existing and qid in existing_qids:
            logger.info("Skipping QID %d (already exists in vault)", qid)
            skipped_count += 1
            continue

        rows_to_upload.append({
            "qid": qid,
            "topic": rec["topic"],
            "difficulty": rec["difficulty"],
            "kem_ct": rec["kem_ct"],
            "nonce": rec["nonce"],
            "aes_ct": rec["aes_ct"]
        })

    if rows_to_upload:
        try:
            # High-speed batch upsert in chunks of 50
            chunk_size = 50
            for i in range(0, len(rows_to_upload), chunk_size):
                chunk = rows_to_upload[i:i + chunk_size]
                client.table("questions").upsert(chunk, on_conflict="qid").execute()
                uploaded_count += len(chunk)
                logger.info(
                    "Batch uploaded %d encrypted question(s) to Supabase (QIDs %d..%d)",
                    len(chunk), chunk[0]["qid"], chunk[-1]["qid"]
                )
        except Exception as batch_err:
            logger.warning("Batch upsert encountered note (%s); executing resilient individual upsert fallback", batch_err)
            for r in rows_to_upload:
                try:
                    client.table("questions").upsert(r, on_conflict="qid").execute()
                    uploaded_count += 1
                except Exception as inner_err:
                    logger.error("Failed to upload QID %d to Supabase: %s", r["qid"], inner_err)

    # Cleanup client reference
    del client
    gc.collect()

    return {
        "status": "SUCCESS",
        "total": len(records),
        "uploaded": uploaded_count,
        "skipped": skipped_count
    }
