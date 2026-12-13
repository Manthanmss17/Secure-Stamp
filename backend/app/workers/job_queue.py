"""
Bounded background task queue with persistent status tracking (Section 6).
Offloads CPU-heavy OCR, watermark embedding, and forensic scans off the
FastAPI event loop while persisting task lifecycle in SQLite/memory.
"""

import datetime
import json
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Dict, Optional

from backend.app.core.database import connect_sqlite

_EXECUTOR = ThreadPoolExecutor(max_workers=2, thread_name_prefix="ss-worker")
_QUEUE_LOCK = threading.Lock()
_MEMORY_TASKS: Dict[str, Dict[str, Any]] = {}


def _ensure_jobs_table(db_path: str) -> None:
    conn = connect_sqlite(db_path)
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS background_tasks (
                task_id TEXT PRIMARY KEY,
                task_type TEXT NOT NULL,
                status TEXT NOT NULL,
                owner_username TEXT NOT NULL DEFAULT '',
                result_json TEXT,
                error_detail TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        conn.commit()
    finally:
        conn.close()


def _save_task_state(db_path: str, rec: Dict[str, Any]) -> None:
    with _QUEUE_LOCK:
        _MEMORY_TASKS[rec["task_id"]] = dict(rec)
    try:
        _ensure_jobs_table(db_path)
        conn = connect_sqlite(db_path)
        try:
            conn.execute(
                """
                INSERT OR REPLACE INTO background_tasks (
                    task_id, task_type, status, owner_username, result_json, error_detail, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec["task_id"],
                    rec["task_type"],
                    rec["status"],
                    rec["owner_username"],
                    json.dumps(rec.get("result")) if rec.get("result") is not None else None,
                    rec.get("error"),
                    rec["created_at"],
                    rec["updated_at"],
                ),
            )
            conn.commit()
        finally:
            conn.close()
    except Exception:
        pass


def submit_background_task(
    task_type: str,
    fn: Callable[..., Any],
    *args: Any,
    owner_username: str = "",
    db_path: str = "./vault.db",
    **kwargs: Any,
) -> str:
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    task_id = f"TASK-{uuid.uuid4().hex[:12].upper()}"
    rec = {
        "task_id": task_id,
        "task_type": str(task_type),
        "status": "QUEUED",
        "owner_username": str(owner_username or "").strip().lower(),
        "result": None,
        "error": None,
        "created_at": now_iso,
        "updated_at": now_iso,
    }
    _save_task_state(db_path, rec)

    def _runner():
        rec_run = {**rec, "status": "RUNNING", "updated_at": datetime.datetime.now(datetime.timezone.utc).isoformat()}
        _save_task_state(db_path, rec_run)
        try:
            res = fn(*args, **kwargs)
            _save_task_state(
                db_path,
                {
                    **rec_run,
                    "status": "COMPLETED",
                    "result": res if isinstance(res, (dict, list, str, int, float, bool, type(None))) else {"done": True},
                    "updated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                },
            )
        except Exception as exc:
            _save_task_state(
                db_path,
                {
                    **rec_run,
                    "status": "FAILED",
                    "error": str(exc),
                    "updated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                },
            )

    _EXECUTOR.submit(_runner)
    return task_id


def get_background_task_status(task_id: str, *, db_path: str = "./vault.db") -> Optional[Dict[str, Any]]:
    try:
        _ensure_jobs_table(db_path)
        conn = connect_sqlite(db_path)
        try:
            row = conn.execute(
                "SELECT task_id, task_type, status, owner_username, result_json, error_detail, created_at, updated_at FROM background_tasks WHERE task_id = ?",
                (task_id,),
            ).fetchone()
            if row:
                res_obj = json.loads(row[4]) if row[4] else None
                return {
                    "task_id": row[0],
                    "task_type": row[1],
                    "status": row[2],
                    "owner_username": row[3],
                    "result": res_obj,
                    "error": row[5],
                    "created_at": row[6],
                    "updated_at": row[7],
                }
        finally:
            conn.close()
    except Exception:
        pass
    with _QUEUE_LOCK:
        snap = _MEMORY_TASKS.get(task_id)
        return dict(snap) if snap else None
