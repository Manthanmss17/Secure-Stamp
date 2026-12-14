"""
station_agent/wal_journal.py
Fsync'd Write-Ahead Journal (WAL) for Print Station Crash Recovery (Section 6):
- Every print operation writes an fsync'd BEGIN record before GDI streaming starts,
  per-copy CHECKPOINT records, and COMMIT/ABORT upon clean completion.
- On startup after an abnormal crash / power cut, unfinished operations are flagged
  and operator re-verification is mandatory before resuming any print job.
"""

import datetime
import json
import logging
import os
import threading
from typing import Any, Dict, List, Optional


logger = logging.getLogger("station_agent.wal_journal")


logger = logging.getLogger("station_agent.wal_journal")


logger = logging.getLogger("station_agent.wal_journal")


logger = logging.getLogger("station_agent.wal_journal")


logger = logging.getLogger("station_agent.wal_journal")


logger = logging.getLogger("station_agent.wal_journal")


logger = logging.getLogger("station_agent.wal_journal")


logger = logging.getLogger("station_agent.wal_journal")


logger = logging.getLogger("station_agent.wal_journal")


logger = logging.getLogger("station_agent.wal_journal")


class CrashRecoveryReverificationRequired(RuntimeError):
    """Raised when dirty WAL transactions exist after abnormal restart."""


def default_wal_path() -> str:
    base = os.environ.get("LOCALAPPDATA") or os.path.join(os.path.expanduser("~"), ".securestamp")
    return os.path.join(base, "station_wal.jsonl")


class WALJournal:
    """Thread-safe, fsync'd append-only Write-Ahead Journal."""

    def __init__(self, wal_path: Optional[str] = None):
        self.wal_path = wal_path or default_wal_path()
        self._lock = threading.Lock()
        parent = os.path.dirname(os.path.abspath(self.wal_path))
        if parent:
            os.makedirs(parent, exist_ok=True)

    def _append(self, record: Dict[str, Any]) -> Dict[str, Any]:
        payload = {
            **record,
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        }
        line = json.dumps(payload, sort_keys=True, ensure_ascii=False) + "\n"
        with self._lock:
            with open(self.wal_path, "a", encoding="utf-8") as fh:
                fh.write(line)
                fh.flush()
                try:
                    os.fsync(fh.fileno())
                except OSError as exc:
                    logger.debug("WAL fsync fallback note: %s", exc)
        return payload

    def begin_operation(
        self,
        op_id: str,
        *,
        job_id: str,
        batch_id: str,
        copies_requested: int,
        station_id: str = "",
    ) -> Dict[str, Any]:
        return self._append({
            "type": "BEGIN",
            "op_id": str(op_id),
            "job_id": str(job_id),
            "batch_id": str(batch_id),
            "copies_requested": max(1, int(copies_requested)),
            "station_id": str(station_id),
        })

    def checkpoint_copy(self, op_id: str, copy_number: int) -> Dict[str, Any]:
        return self._append({
            "type": "CHECKPOINT",
            "op_id": str(op_id),
            "copies_confirmed": max(0, int(copy_number)),
        })

    def commit_operation(self, op_id: str, *, copies_confirmed: int) -> Dict[str, Any]:
        return self._append({
            "type": "COMMIT",
            "op_id": str(op_id),
            "copies_confirmed": max(0, int(copies_confirmed)),
        })

    def abort_operation(self, op_id: str, reason: str = "") -> Dict[str, Any]:
        return self._append({
            "type": "ABORT",
            "op_id": str(op_id),
            "reason": str(reason or ""),
        })

    def mark_operator_reverified(self, op_id: str, operator_username: str) -> Dict[str, Any]:
        return self._append({
            "type": "REVERIFIED",
            "op_id": str(op_id),
            "operator": str(operator_username or "").strip().lower(),
        })

    def list_incomplete_operations(self) -> List[Dict[str, Any]]:
        if not os.path.exists(self.wal_path):
            return []
        active: Dict[str, Dict[str, Any]] = {}
        with self._lock:
            with open(self.wal_path, "r", encoding="utf-8") as fh:
                for raw in fh:
                    ln = raw.strip()
                    if not ln:
                        continue
                    try:
                        rec = json.loads(ln)
                    except json.JSONDecodeError:
                        continue
                    op_id = str(rec.get("op_id") or "")
                    if not op_id:
                        continue
                    rtype = rec.get("type")
                    if rtype == "BEGIN":
                        active[op_id] = {
                            "op_id": op_id,
                            "job_id": rec.get("job_id"),
                            "batch_id": rec.get("batch_id"),
                            "copies_requested": int(rec.get("copies_requested") or 1),
                            "copies_confirmed": 0,
                            "station_id": rec.get("station_id", ""),
                            "reverified": False,
                            "started_at": rec.get("timestamp"),
                        }
                    elif rtype == "CHECKPOINT" and op_id in active:
                        active[op_id]["copies_confirmed"] = max(
                            active[op_id]["copies_confirmed"],
                            int(rec.get("copies_confirmed") or 0),
                        )
                    elif rtype == "REVERIFIED" and op_id in active:
                        active[op_id]["reverified"] = True
                    elif rtype in ("COMMIT", "ABORT"):
                        active.pop(op_id, None)
        return [op for op in active.values() if not op.get("reverified")]

    def assert_clean_or_reverified(self, *, operator_reverified: bool = False) -> None:
        dirty = self.list_incomplete_operations()
        if dirty and not operator_reverified:
            raise CrashRecoveryReverificationRequired(
                f"Station aborted mid-print on {len(dirty)} job(s) ({dirty[0].get('job_id')}); "
                "operator re-verification is required before resuming."
            )
