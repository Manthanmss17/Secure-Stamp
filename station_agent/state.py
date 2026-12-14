"""
station_agent/state.py
Station execution audit state tracking (no USB drive serial coupling).
Authoritative one-time print enforcement lives on the server database state machine.
"""

import datetime
import json
import os
import sqlite3
from typing import Any, Dict, List, Optional

_BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_STATE_DIR = os.path.join(_BASE_DIR, "edge_state")
DEFAULT_STATE_FILE = os.path.join(DEFAULT_STATE_DIR, "station_journal.db")


def _db_path(state_file: Optional[str] = None) -> str:
    if state_file:
        if state_file.endswith(".json"):
            return state_file[:-5] + ".db"
        return state_file
    return DEFAULT_STATE_FILE


def _ensure_journal_table(db_path: str) -> None:
    parent = os.path.dirname(os.path.abspath(db_path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    conn = sqlite3.connect(db_path, timeout=10.0)
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS station_print_journal (
                station_id TEXT NOT NULL,
                job_id TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'DONE',
                details_json TEXT NOT NULL DEFAULT '{}',
                updated_at TEXT NOT NULL,
                PRIMARY KEY (station_id, job_id)
            )
            """
        )
        conn.commit()
    finally:
        conn.close()


def is_consumed(station_id: str, job_id: str, state_file: Optional[str] = None) -> bool:
    db_path = _db_path(state_file)
    if not os.path.exists(db_path):
        return False
    conn = sqlite3.connect(db_path, timeout=10.0)
    try:
        row = conn.execute(
            "SELECT status FROM station_print_journal WHERE station_id = ? AND job_id = ?",
            (str(station_id).strip().lower(), str(job_id).strip()),
        ).fetchone()
        return bool(row and row[0] == "DONE")
    except sqlite3.Error:
        return False
    finally:
        conn.close()


def mark_consumed(
    station_id: str,
    job_id: str,
    metadata: Optional[Dict[str, Any]] = None,
    state_file: Optional[str] = None,
) -> Dict[str, Any]:
    db_path = _db_path(state_file)
    _ensure_journal_table(db_path)
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    sid = str(station_id).strip().lower()
    jid = str(job_id).strip()
    meta = dict(metadata or {})
    meta["updated_at"] = now_iso

    conn = sqlite3.connect(db_path, timeout=10.0)
    try:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(
            """
            INSERT INTO station_print_journal (station_id, job_id, status, details_json, updated_at)
            VALUES (?, ?, 'DONE', ?, ?)
            ON CONFLICT(station_id, job_id) DO UPDATE SET
                status = 'DONE',
                details_json = excluded.details_json,
                updated_at = excluded.updated_at
            """,
            (sid, jid, json.dumps(meta), now_iso),
        )
        conn.commit()
        return {"station_id": sid, "job_id": jid, "status": "DONE", "details": meta}
    finally:
        conn.close()


def get_consumed_jobs(station_id: Optional[str] = None, state_file: Optional[str] = None) -> List[Dict[str, Any]]:
    db_path = _db_path(state_file)
    if not os.path.exists(db_path):
        return []
    conn = sqlite3.connect(db_path, timeout=10.0)
    try:
        if station_id:
            rows = conn.execute(
                "SELECT station_id, job_id, status, details_json, updated_at FROM station_print_journal WHERE station_id = ?",
                (str(station_id).strip().lower(),),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT station_id, job_id, status, details_json, updated_at FROM station_print_journal"
            ).fetchall()
        out = []
        for sid, jid, st, dj, ts in rows:
            try:
                details = json.loads(dj)
            except Exception:
                details = {}
            out.append({"station_id": sid, "job_id": jid, "status": st, "details": details, "updated_at": ts})
        return out
    finally:
        conn.close()
