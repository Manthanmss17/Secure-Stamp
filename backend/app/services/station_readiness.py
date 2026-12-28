"""
Active print-station readiness & D1(B) envelope coverage helpers.

Operational rules enforced here:
1. No active print station -> Teachers cannot upload/preview/vault questions
   (UI blocked + backend returns HTTP 409; zero throwaway key encryption).
2. Teacher-facing readiness endpoints expose ONLY counts/booleans (never
   station IDs, public keys, or operator usernames).
3. When multiple print stations exist or a new station is added/revoked, COE
   dispatch verifies that the target operator's ACTIVE station holds envelopes
   for all questions in the selected subject(s), flagging Option A re-wrap
   (`scripts/rotate_and_migrate_d1b.py`) whenever envelopes are missing.
4. When exactly 1 ACTIVE station exists, surface `backup_station_recommended=True`.
"""

from __future__ import annotations

import json
import sqlite3
from typing import Any, Dict, Iterable, List, Optional, Set

from fastapi import HTTPException

from backend.app.core import runtime as rt
from backend.app.core.database import connect_sqlite, database_exists_or_postgres


def _normalize_topics(topics: Optional[Iterable[str]]) -> List[str]:
    out: List[str] = []
    seen: Set[str] = set()
    for t in (topics or ()):
        clean = str(t or "").strip()
        low = clean.lower()
        if clean and low not in seen and low not in ("all", "general", "auto"):
            seen.add(low)
            out.append(clean)
    return out


def _query_active_stations_raw() -> tuple[List[Dict[str, Any]], str]:
    """Return `(active_station_rows, source)` checking Supabase first when configured, else local DB."""
    try:
        sb = rt.create_supabase_client()
    except Exception:
        sb = None

    if sb is not None:
        try:
            res = (
                sb.table("print_stations")
                .select("station_id, operator_username, key_id, status, approved_at, mlkem_public_key_b64")
                .eq("status", "ACTIVE")
                .execute()
            )
            rows = []
            for r in (res.data or []):
                sid = str(r.get("station_id") or "").strip().lower()
                if sid and r.get("mlkem_public_key_b64"):
                    rows.append({
                        "station_id": sid,
                        "operator_username": str(r.get("operator_username") or "").strip().lower(),
                        "key_id": str(r.get("key_id") or ""),
                        "approved_at": r.get("approved_at"),
                    })
            return rows, "supabase"
        except Exception:
            # Fail closed to local check only if Supabase query genuinely failed
            pass

    if database_exists_or_postgres(rt.VAULT_DB_PATH):
        conn = None
        try:
            conn = connect_sqlite(rt.VAULT_DB_PATH, row_factory=sqlite3.Row)
            tbls = {str(r[0]).lower() for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            if "print_stations" not in tbls:
                return [], "local_db"
            rows_db = conn.execute(
                "SELECT station_id, operator_username, key_id, approved_at, mlkem_public_key_b64 "
                "FROM print_stations WHERE UPPER(status) = 'ACTIVE'"
            ).fetchall()
            rows = []
            for r in rows_db:
                sid = str(r["station_id"] or "").strip().lower()
                if sid and r["mlkem_public_key_b64"]:
                    rows.append({
                        "station_id": sid,
                        "operator_username": str(r["operator_username"] or "").strip().lower(),
                        "key_id": str(r["key_id"] or ""),
                        "approved_at": r["approved_at"],
                    })
            return rows, "local_db"
        except Exception:
            return [], "local_db"
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    return [], "none"


def get_active_station_summary() -> Dict[str, Any]:
    """Safe teacher/public summary containing counts and booleans ONLY (no IDs/keys/operators)."""
    active_rows, source = _query_active_stations_raw()
    count = len(active_rows)
    uploads_allowed = count >= 1
    backup_recommended = count == 1
    if count == 0:
        msg = (
            "No print station is active yet. Ask the Print Operator and two COE approvers "
            "to enroll and activate at least one print station before uploading questions."
        )
    elif count == 1:
        msg = (
            "1 print station is active and ready. Tip: Activate a second backup print station "
            "so exams can still be printed and re-wrapped if one PC fails."
        )
    else:
        msg = f"{count} print stations are active. Newly uploaded questions will be encrypted for all {count} stations."
    return {
        "active_station_count": count,
        "uploads_allowed": uploads_allowed,
        "backup_station_recommended": backup_recommended,
        "source": source,
        "message": msg,
    }


def require_active_print_station() -> Dict[str, Any]:
    """Fail-closed guard blocking question preview/upload/vaulting when 0 ACTIVE stations exist."""
    summary = get_active_station_summary()
    if not summary["uploads_allowed"]:
        raise HTTPException(
            status_code=409,
            detail=summary["message"],
        )
    return summary


def _parse_envelopes_map(raw_val: Any) -> Dict[str, Any]:
    if isinstance(raw_val, dict):
        return {str(k).strip().lower(): v for k, v in raw_val.items() if str(k).strip()}
    if isinstance(raw_val, str) and raw_val.strip():
        try:
            parsed = json.loads(raw_val)
            if isinstance(parsed, dict):
                return {str(k).strip().lower(): v for k, v in parsed.items() if str(k).strip()}
        except Exception:
            return {}
    return {}


def _load_envelope_rows_for_coverage(topics: Optional[Iterable[str]] = None) -> tuple[List[Dict[str, Any]], str]:
    """Load `(qid, topic, envelopes_map)` rows strictly for envelope coverage checks (never plaintext)."""
    norm_topics = _normalize_topics(topics)
    topic_filter_low = {t.lower() for t in norm_topics}

    def _matches_topic(topic_val: str) -> bool:
        if not topic_filter_low:
            return True
        return str(topic_val or "").strip().lower() in topic_filter_low

    try:
        sb = rt.create_supabase_client()
    except Exception:
        sb = None

    if sb is not None:
        try:
            out: List[Dict[str, Any]] = []
            offset = 0
            batch_size = 1000
            while True:
                res = (
                    sb.table("questions")
                    .select("qid, topic, envelopes_json")
                    .order("qid")
                    .range(offset, offset + batch_size - 1)
                    .execute()
                )
                batch = res.data or []
                for r in batch:
                    t_val = str(r.get("topic") or "").strip()
                    if not _matches_topic(t_val):
                        continue
                    out.append({
                        "qid": str(r.get("qid")),
                        "topic": t_val,
                        "envelopes": _parse_envelopes_map(r.get("envelopes_json")),
                    })
                if len(batch) < batch_size:
                    break
                offset += batch_size
            return out, "supabase"
        except Exception:
            pass

    if not database_exists_or_postgres(rt.VAULT_DB_PATH):
        return [], "none"

    conn = None
    try:
        conn = connect_sqlite(rt.VAULT_DB_PATH, row_factory=sqlite3.Row)
        tbls = {str(r[0]).lower() for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        env_by_qid: Dict[str, Dict[str, Any]] = {}
        if "question_envelopes" in tbls:
            for er in conn.execute("SELECT qid, station_id, key_id FROM question_envelopes").fetchall():
                qid_k = str(er["qid"])
                sid_k = str(er["station_id"] or "").strip().lower()
                if qid_k and sid_k:
                    env_by_qid.setdefault(qid_k, {})[sid_k] = {"key_id": er["key_id"]}

        out: List[Dict[str, Any]] = []
        if "questions" in tbls:
            cols = {str(r[1]).lower() for r in conn.execute("PRAGMA table_info(questions)").fetchall()}
            sel_env = ", envelopes_json" if "envelopes_json" in cols else ""
            for qr in conn.execute(f"SELECT qid, topic{sel_env} FROM questions").fetchall():
                t_val = str(qr["topic"] or "").strip()
                if not _matches_topic(t_val):
                    continue
                qid_k = str(qr["qid"])
                envs = _parse_envelopes_map(qr["envelopes_json"]) if "envelopes_json" in cols else {}
                if not envs and qid_k in env_by_qid:
                    envs = dict(env_by_qid[qid_k])
                out.append({"qid": qid_k, "topic": t_val, "envelopes": envs})
        elif "encrypted_questions" in tbls:
            for qr in conn.execute("SELECT question_id, subject FROM encrypted_questions").fetchall():
                t_val = str(qr["subject"] or "").strip()
                if not _matches_topic(t_val):
                    continue
                qid_k = str(qr["question_id"])
                out.append({"qid": qid_k, "topic": t_val, "envelopes": dict(env_by_qid.get(qid_k, {}))})
        return out, "local_db"
    except Exception:
        return [], "local_db"
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def get_station_envelope_coverage(topics: Optional[Iterable[str]] = None) -> Dict[str, Any]:
    """
    COE-facing report showing per-station D1(B) envelope coverage across encrypted questions.
    Detects stations added after older questions were vaulted so COE can run Option A re-wrap.
    """
    active_rows, st_source = _query_active_stations_raw()
    q_rows, q_source = _load_envelope_rows_for_coverage(topics)

    # Count only questions that already carry D1(B) envelope maps
    envelope_questions = [q for q in q_rows if q["envelopes"]]
    total_questions = len(q_rows)
    total_envelope_questions = len(envelope_questions)

    station_reports: List[Dict[str, Any]] = []
    needs_rewrap = False
    for st in active_rows:
        sid = st["station_id"]
        covered = sum(1 for q in envelope_questions if sid in q["envelopes"])
        missing = total_envelope_questions - covered
        missing_topics_set = sorted({
            q["topic"] for q in envelope_questions
            if sid not in q["envelopes"] and q.get("topic")
        })
        if missing > 0:
            needs_rewrap = True
        station_reports.append({
            "station_id": sid,
            "operator_username": st["operator_username"],
            "key_id": st["key_id"],
            "covered_questions": covered,
            "total_envelope_questions": total_envelope_questions,
            "missing_questions": missing,
            "missing_topics": missing_topics_set,
            "fully_covered": (missing == 0),
        })

    return {
        "active_station_count": len(active_rows),
        "backup_station_recommended": len(active_rows) == 1,
        "total_questions": total_questions,
        "total_envelope_questions": total_envelope_questions,
        "needs_rewrap": needs_rewrap,
        "stations": station_reports,
        "source": q_source if q_source != "none" else st_source,
        "rewrap_command": (
            "python scripts/rotate_and_migrate_d1b.py --supabase --authorizer-station-id <healthy_station_id> "
            "--authorizer-sk <path_to_wrapped_key.json>"
            if st_source == "supabase"
            else "python scripts/rotate_and_migrate_d1b.py --db ./vault.db --auto-active-stations "
            "--authorizer-station-id <healthy_station_id> --authorizer-sk <path_to_wrapped_key.json>"
        ),
    }


def assert_operator_station_can_print_topics(
    operator_username: str,
    topics: Optional[Iterable[str]] = None,
    station_id: Optional[str] = None,
) -> Optional[str]:
    """
    Verify the target operator's ACTIVE station holds D1(B) envelopes for all envelope-backed
    questions in `topics`. Returns the matched `station_id` (if resolved), or raises HTTP 409
    with actionable Option A re-wrap instructions when envelopes are missing.
    """
    op_clean = str(operator_username or "").strip().lower()
    req_sid = str(station_id or "").strip().lower() or None

    active_rows, _ = _query_active_stations_raw()
    if not active_rows:
        return req_sid

    q_rows, _ = _load_envelope_rows_for_coverage(topics)
    envelope_questions = [q for q in q_rows if q["envelopes"]]
    if not envelope_questions:
        # No D1(B) envelope-backed questions in scope (legacy single-key or empty fixture)
        return req_sid

    if req_sid:
        matched = [st for st in active_rows if st["station_id"] == req_sid]
        if not matched:
            raise HTTPException(
                status_code=409,
                detail=(
                    f"Print station '{req_sid}' is not ACTIVE. Approve or select an ACTIVE print station "
                    "before assigning this print job."
                ),
            )
        if matched[0]["operator_username"] and matched[0]["operator_username"] != op_clean:
            raise HTTPException(
                status_code=409,
                detail=(
                    f"Print station '{req_sid}' is registered to operator '{matched[0]['operator_username']}', "
                    f"not '{op_clean}'."
                ),
            )
        candidates = matched
    else:
        candidates = [st for st in active_rows if st["operator_username"] == op_clean]
        if not candidates:
            # No station registered for this operator yet while active D1(B) stations exist
            raise HTTPException(
                status_code=409,
                detail=(
                    f"Operator '{op_clean}' does not have an ACTIVE enrolled print station yet. "
                    "Enroll and approve a station for this operator (and re-wrap existing questions if needed) "
                    "before assigning this print job."
                ),
            )

    best_sid = candidates[0]["station_id"]
    best_missing = len(envelope_questions)
    best_missing_topics: List[str] = []
    for st in candidates:
        sid = st["station_id"]
        missing_qs = [q for q in envelope_questions if sid not in q["envelopes"]]
        if len(missing_qs) == 0:
            return sid
        if len(missing_qs) < best_missing:
            best_missing = len(missing_qs)
            best_sid = sid
            best_missing_topics = sorted({q["topic"] for q in missing_qs if q.get("topic")})

    topics_note = f" (subjects: {', '.join(best_missing_topics)})" if best_missing_topics else ""
    raise HTTPException(
        status_code=409,
        detail=(
            f"Station '{best_sid}' (operator '{op_clean}') is missing encrypted envelopes for "
            f"{best_missing}/{len(envelope_questions)} question(s){topics_note}. "
            "Run Option A re-wrap migration (`scripts/rotate_and_migrate_d1b.py`) from an existing "
            "authorized ACTIVE station so this station can decrypt and print these questions."
        ),
    )
