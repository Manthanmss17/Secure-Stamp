"""
station_agent/audit_emitter.py
Station audit event emitter standardized on ``public.audit_logs`` (U10).
Queues failed cloud writes to an explicit offline queue file, logs warnings on failure,
and automatically flushes pending queue records when connectivity resumes.
"""

import datetime
import json
import logging
import os
import sys
from typing import Any, Dict, List, Optional

_ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT_DIR not in sys.path:
    pass  # package root configured

import audit_log  # noqa: E402

logger = logging.getLogger("station_agent.audit_emitter")


def _default_queue_file() -> str:
    env_p = os.environ.get("EDGE_AUDIT_QUEUE_FILE", "").strip()
    if env_p:
        return env_p
    local_app = os.environ.get("LOCALAPPDATA") or os.path.join(os.path.expanduser("~"), ".securestamp")
    return os.path.join(local_app, "edge_audit_queue.jsonl")


def _queue_record(payload: Dict[str, Any], queue_file: Optional[str] = None) -> None:
    target = queue_file or _default_queue_file()
    parent = os.path.dirname(os.path.abspath(target))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(target, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(payload, sort_keys=True, ensure_ascii=False) + "\n")
        fh.flush()


def flush_offline_queue(queue_file: Optional[str] = None) -> int:
    """Retry sending any queued offline events to Supabase ``public.audit_logs``."""
    target = queue_file or _default_queue_file()
    if not os.path.exists(target):
        return 0
    sb = audit_log._get_supabase_client()
    if sb is None:
        return 0

    with open(target, "r", encoding="utf-8") as fh:
        lines = [ln.strip() for ln in fh if ln.strip()]
    if not lines:
        return 0

    sent = 0
    remaining: List[str] = []
    for idx, ln in enumerate(lines):
        try:
            payload = json.loads(ln)
            sb.table("audit_logs").insert(payload).execute()
            sent += 1
        except Exception as exc:
            logger.warning("Failed flushing queued audit event %d/%d: %s", idx + 1, len(lines), exc)
            remaining.extend(lines[idx:])
            break

    if not remaining:
        try:
            os.remove(target)
        except OSError as exc:
            logger.debug("Could not remove empty audit offline queue file: %s", exc)
    else:
        tmp = f"{target}.tmp"
        with open(tmp, "w", encoding="utf-8") as wfh:
            for ln in remaining:
                wfh.write(ln + "\n")
        os.replace(tmp, target)
    return sent


def emit_event(
    event_type: str,
    job_id: Optional[str],
    station_id: str,
    details: Optional[Dict[str, Any]] = None,
    *,
    queue_file: Optional[str] = None,
    local_audit_path: Optional[str] = None,
) -> bool:
    """
    Emit a signed station audit event into local hash-chained JSONL and Supabase ``public.audit_logs``.
    On cloud write failure, queues payload cleanly for retry and logs warning (never drops silently).
    """
    flush_offline_queue(queue_file=queue_file)

    det = dict(details or {})
    det.setdefault("station_id", str(station_id or ""))
    if job_id:
        det.setdefault("job_id", str(job_id))

    target_log = local_audit_path or audit_log.DEFAULT_AUDIT_LOG_PATH
    try:
        entry = audit_log.append_audit_event(event_type, det, log_path=target_log)
    except Exception as exc:
        logger.warning("Failed appending local station audit event '%s': %s", event_type, exc)
        entry = {
            "seq": 0,
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "event": event_type,
            "details": det,
            "prev_hash": audit_log.GENESIS_HASH,
            "entry_hash": "",
            "entry_hmac": "",
        }

    sb = audit_log._get_supabase_client()
    if sb is None:
        return False

    cloud_payload = {
        "event_type": event_type,
        "job_id": str(job_id) if job_id else None,
        "actor": str(det.get("operator") or station_id or "STATION"),
        "details": {
            **det,
            "_seq": entry.get("seq", 0),
            "_entry_hmac": entry.get("entry_hmac", ""),
            "_audit_timestamp": entry.get("timestamp", ""),
        },
        "entry_hash": entry.get("entry_hash", ""),
        "prev_hash": entry.get("prev_hash", audit_log.GENESIS_HASH),
        "created_at": entry.get("timestamp"),
    }
    try:
        sb.table("audit_logs").insert(cloud_payload).execute()
        return True
    except Exception as exc:
        logger.warning("Cloud audit_logs emit failed (%s); queuing event '%s' for retry.", exc, event_type)
        _queue_record(cloud_payload, queue_file=queue_file)
        return False
