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
    """Retrieves all currently uploaded question IDs using paginated .range() queries."""
    qids = set()
    page_size = 1000
    offset = 0
    try:
        while True:
            response = (
                client.table("questions")
                .select("qid")
                .order("qid")
                .range(offset, offset + page_size - 1)
                .execute()
            )
            batch = response.data or []
            for r in batch:
                if "qid" in r and r["qid"] is not None:
                    qids.add(int(r["qid"]))
            if len(batch) < page_size:
                break
            offset += page_size
        return qids
    except Exception as e:
        logger.warning("Could not query existing QIDs from Supabase: %s", e)
        raise


def upload_records(
    records: List[Dict[str, Any]],
    skip_existing: bool = False,
    overwrite: bool = False,
) -> Dict[str, Any]:
    """
    Uploads list of encrypted records to Supabase 'questions' table.
    Insert-only by default (overwrite=False) so existing QIDs are never silently replaced.
    """
    client = get_supabase_client()

    existing_qids = get_existing_qids(client) if skip_existing else set()
    if skip_existing:
        logger.info("Found %d existing records in vault. Resuming crash-safe upload.", len(existing_qids))

    uploaded_count = 0
    skipped_count = 0
    failed_count = 0

    rows_to_upload = []
    envelope_rows_to_upload = []
    for rec in records:
        qid = rec["qid"]

        if skip_existing and qid in existing_qids:
            logger.info("Skipping QID %d (already exists in vault)", qid)
            skipped_count += 1
            continue

        row_obj = {
            "qid": qid,
            "topic": rec["topic"],
            "difficulty": rec["difficulty"],
            "kem_ct": rec["kem_ct"],
            "nonce": rec["nonce"],
            "aes_ct": rec["aes_ct"],
        }
        if "algo" in rec:
            row_obj["algo"] = rec["algo"]
        if "aad_version" in rec:
            row_obj["aad_version"] = int(rec["aad_version"])
        if "question_type" in rec and rec["question_type"]:
            row_obj["question_type"] = str(rec["question_type"])
        if isinstance(rec.get("envelopes"), dict) and rec["envelopes"]:
            row_obj["envelopes"] = rec["envelopes"]
            for sid, env in rec["envelopes"].items():
                envelope_rows_to_upload.append({
                    "qid": qid,
                    "station_id": str(sid),
                    "key_id": str(env.get("key_id") or ""),
                    "kem_ct": str(env["kem_ct"]),
                    "wrapped_dek_nonce": str(env["wrapped_dek_nonce"]),
                    "wrapped_dek_ct": str(env["wrapped_dek_ct"]),
                    "algo": str(rec.get("algo") or "ML-KEM-768+AES-256-GCM"),
                })
        rows_to_upload.append(row_obj)

    if rows_to_upload:
        try:
            chunk_size = 50
            for i in range(0, len(rows_to_upload), chunk_size):
                chunk = rows_to_upload[i:i + chunk_size]
                if overwrite:
                    client.table("questions").upsert(chunk, on_conflict="qid").execute()
                else:
                    client.table("questions").insert(chunk).execute()
                uploaded_count += len(chunk)
                logger.info(
                    "Batch uploaded %d encrypted question(s) to Supabase (QIDs %s..%s)",
                    len(chunk), chunk[0]["qid"], chunk[-1]["qid"]
                )
        except Exception as batch_err:
            logger.warning("Batch write encountered note (%s); executing individual fallback", batch_err)
            for r in rows_to_upload:
                try:
                    if overwrite:
                        client.table("questions").upsert(r, on_conflict="qid").execute()
                    else:
                        client.table("questions").insert(r).execute()
                    uploaded_count += 1
                except Exception as inner_err:
                    failed_count += 1
                    logger.error("Failed to upload QID %s to Supabase: %s", r["qid"], inner_err)

    if envelope_rows_to_upload and uploaded_count > 0:
        try:
            for i in range(0, len(envelope_rows_to_upload), 100):
                env_chunk = envelope_rows_to_upload[i:i + 100]
                client.table("question_envelopes").upsert(env_chunk, on_conflict="qid,station_id").execute()
        except Exception as env_err:
            logger.debug("Optional question_envelopes sync note: %s", env_err)

    del client
    gc.collect()

    if rows_to_upload and uploaded_count == 0:
        status = "FAILED"
    elif failed_count > 0:
        status = "PARTIAL"
    else:
        status = "SUCCESS"

    return {
        "status": status,
        "total": len(records),
        "uploaded": uploaded_count,
        "skipped": skipped_count,
        "failed": failed_count,
    }
