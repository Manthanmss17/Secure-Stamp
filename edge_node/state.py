"""
edge_node/state.py
One-time-use state tracking engine:
- Persists consumed (drive_serial, job_id) pairs in edge_state/state.json
- Enforces replay protection: prevents printing the same job twice
- Emits hash-chained audit events upon consumption or rearm
"""

import os
import sys
import json
import datetime
import logging
from typing import Any, Dict, List, Optional

# Permitted import: audit_log from root
_root_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _root_dir not in sys.path:
    sys.path.insert(0, _root_dir)

import audit_log

logger = logging.getLogger("edge_node.state")

DEFAULT_STATE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "edge_state")
DEFAULT_STATE_FILE = os.path.join(DEFAULT_STATE_DIR, "state.json")


def _load_state_file(state_file: Optional[str] = None) -> Dict[str, Any]:
    """Loads JSON state from disk, initializing if missing."""
    eff_file = state_file or DEFAULT_STATE_FILE
    if not os.path.exists(eff_file):
        return {"consumed": []}
    try:
        with open(eff_file, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception as e:
        logger.warning("Could not read state file %s: %s", eff_file, e)
        return {"consumed": []}


def _save_state_file(data: Dict[str, Any], state_file: Optional[str] = None):
    """Atomically writes JSON state to disk."""
    eff_file = state_file or DEFAULT_STATE_FILE
    state_dir = os.path.dirname(os.path.abspath(eff_file))
    os.makedirs(state_dir, exist_ok=True)
    tmp_path = f"{eff_file}.tmp"
    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    os.replace(tmp_path, eff_file)


def is_consumed(drive_serial: str, job_id: str, state_file: Optional[str] = None) -> bool:
    """
    Checks if a (drive_serial, job_id) pair has already been executed on this node.
    """
    clean_serial = str(drive_serial).strip().upper()
    clean_job = str(job_id).strip()
    state = _load_state_file(state_file)

    for entry in state.get("consumed", []):
        if entry.get("serial") == clean_serial and entry.get("job_id") == clean_job:
            return True
    return False


def mark_consumed(
    drive_serial: str,
    job_id: str,
    paper_sha256: str = "",
    state_file: Optional[str] = None
) -> Dict[str, Any]:
    """
    Marks a (drive_serial, job_id) pair as consumed in local state and logs audit event.
    """
    clean_serial = str(drive_serial).strip().upper()
    clean_job = str(job_id).strip()
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()

    state = _load_state_file(state_file)
    entry = {
        "serial": clean_serial,
        "job_id": clean_job,
        "consumed_at": now_iso,
        "paper_sha256": paper_sha256
    }
    state["consumed"].append(entry)
    _save_state_file(state, state_file)

    # Log to local hash-chained audit log
    event_details = {
        "key_serial": clean_serial,
        "job_id": clean_job,
        "paper_sha256": paper_sha256,
        "status": "CONSUMED"
    }
    audit_log.append_audit_event("JOB_CONSUMED", event_details)
    logger.info("Marked job %s on drive %s as CONSUMED", clean_job, clean_serial)
    return entry


def rearm_job(
    drive_serial: str,
    job_id: str,
    rearmed_by: str = "ADMIN",
    state_file: Optional[str] = None
) -> bool:
    """
    Removes a consumed entry to permit a re-print (administrative override).
    Writes a JOB_REARMED audit event.
    """
    clean_serial = str(drive_serial).strip().upper()
    clean_job = str(job_id).strip()

    state = _load_state_file(state_file)
    original_count = len(state.get("consumed", []))
    new_consumed = [
        e for e in state.get("consumed", [])
        if not (e.get("serial") == clean_serial and e.get("job_id") == clean_job)
    ]

    if len(new_consumed) < original_count:
        state["consumed"] = new_consumed
        _save_state_file(state, state_file)

        # Log hash-chained audit event
        event_details = {
            "key_serial": clean_serial,
            "job_id": clean_job,
            "rearmed_by": rearmed_by,
            "action": "RESET_CONSUMED_STATE"
        }
        audit_log.append_audit_event("JOB_REARMED", event_details)
        logger.info("Admin rearmed job %s on drive %s", clean_job, clean_serial)
        return True

    return False


def get_consumed_records(state_file: Optional[str] = None) -> List[Dict[str, Any]]:
    """Returns list of consumed records."""
    state = _load_state_file(state_file)
    return state.get("consumed", [])
