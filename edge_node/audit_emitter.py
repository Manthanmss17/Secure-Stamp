"""
edge_node/audit_emitter.py
Cryptographic audit event emitter and cloud mirror for edge node:
- Uses audit_log.py to write tamper-evident local hash-chained records
- Mirrors events asynchronously to Supabase 'events' table using anon key
- Fault-tolerant: if cloud is unreachable, queues locally to JSONL, never blocking printing
"""

import os
import sys
import json
import logging
from typing import Any, Dict, List, Optional
from dotenv import load_dotenv

# Permitted import: audit_log from root
_root_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _root_dir not in sys.path:
    sys.path.insert(0, _root_dir)

import audit_log

logger = logging.getLogger("edge_node.audit_emitter")

OFFLINE_EVENT_QUEUE = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    "edge_state",
    "cloud_events_offline.jsonl"
)


def emit_event(
    event_type: str,
    key_serial: str,
    job_id: str = "",
    qids: Optional[List[str]] = None,
    paper_sha256: str = "",
    details: Optional[Dict[str, Any]] = None
) -> Dict[str, Any]:
    """
    Appends a hash-chained audit event locally and attempts insertion to Supabase.

    Security Rule:
    - Never include secret key material or plaintext question statements in events.
    """
    payload = details.copy() if details else {}
    payload["key_serial"] = key_serial
    if job_id:
        payload["job_id"] = job_id
    if qids is not None:
        payload["qids"] = qids
    if paper_sha256:
        payload["paper_sha256"] = paper_sha256

    # 1. Local tamper-evident hash-chained audit log
    local_record = audit_log.append_audit_event(event_type, payload)

    # 2. Supabase Cloud Mirror (insert-only, anon key)
    supabase_url = os.environ.get("SUPABASE_URL", "")
    supabase_anon_key = os.environ.get("SUPABASE_ANON_KEY", "")

    cloud_logged = False
    cloud_row = {
        "event": event_type,
        "key_serial": key_serial,
        "qids": json.dumps(qids or []),
        "location": f"EDGE-NODE ({os.environ.get('EDGE_PLATFORM', 'PC')})",
        "paper_hash": paper_sha256 or job_id or "N/A"
    }

    if supabase_url and supabase_anon_key:
        try:
            from supabase import create_client
            sb = create_client(supabase_url, supabase_anon_key)
            sb.table("events").insert(cloud_row).execute()
            cloud_logged = True
            logger.info("Mirrored %s event to Supabase cloud vault.", event_type)
        except Exception as e:
            logger.warning("Cloud event mirroring skipped (%s). Queuing locally.", e)
            _queue_offline_event(cloud_row)
    else:
        _queue_offline_event(cloud_row)

    return {
        "local_entry_hash": local_record.get("entry_hash"),
        "cloud_logged": cloud_logged
    }


def _queue_offline_event(event_row: Dict[str, Any]):
    """Saves un-synced events locally so printing never fails when offline."""
    try:
        os.makedirs(os.path.dirname(OFFLINE_EVENT_QUEUE), exist_ok=True)
        with open(OFFLINE_EVENT_QUEUE, "a", encoding="utf-8") as f:
            f.write(json.dumps(event_row) + "\n")
    except Exception as e:
        logger.debug("Failed to queue offline event: %s", e)
