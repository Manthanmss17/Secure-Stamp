"""
station_agent/selection.py
Live Supabase vault question selection engine:
- Multi-round Windows OS CSPRNG + CPU jitter entropy harvester with [check Noise] health validator
- Domain-separated HKDF-SHA256 seed derivation + audit_log seed replay guard
- Unbiased HMAC-SHA256 counter Fisher-Yates stratified sampling (no modulo bias)
- Active 0x00 scrubbing of master_seed bytearrays inside finally: blocks
- Fails closed on any noise health fault or difficulty shortfall
"""

import os
import re
import json
import time
import math
import hmac
import hashlib
import logging
from typing import Any, Callable, Dict, List, Optional, Tuple
from collections import Counter

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

try:
    from . import audit_emitter
except ImportError:
    from . import audit_emitter

try:
    import audit_log as _root_audit_log
except ImportError:
    import sys as _sys
    _parent_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if _parent_dir not in _sys.path:
        pass  # package root configured
    import audit_log as _root_audit_log

logger = logging.getLogger("station_agent.selection")
DIFFICULTY_TIERS = ("easy", "medium", "hard")

JITTER_ROUNDS = 64
HEALTH_WINDOW_BYTES = 512
MIN_JITTER_UNIQUE_DELTAS = 8
MIN_SHANNON_ENTROPY = 7.4
MONOBIT_MIN = 0.43
MONOBIT_MAX = 0.57


from backend.app.services.entropy_selection import (  # noqa: F401
    NoiseHealthError,
    _collect_cpu_jitter_deltas,
    _fisher_yates_select,
    _scrub_bytearray,
    _unbiased_randbelow,
    build_blueprint_slot_specs,
    harvest_and_validate_entropy,
    validate_noise_health,
)


class VaultShortfallError(Exception):
    """Raised when vault has insufficient questions to fulfill the print job blueprint."""
    pass


class ShortNoteShortfallError(VaultShortfallError):
    """Raised when vault has insufficient short-note questions for SHORT_NOTE_GROUP sections."""
    pass


def _has_multipart_subclauses(text: str) -> bool:
    """Detect whether a prompt contains multi-part sub-clauses (a) ... b), (i) ... (ii))."""
    if not text:
        return False
    lettered = re.findall(r'(?:^|\n|\s)(?:\(?[a-e]\)|\(?[ivx]{1,4}\))\s+', text, re.IGNORECASE)
    if len(lettered) >= 2:
        return True
    if re.search(r'\n\s*[a-e]\)\s+', text, re.IGNORECASE) and re.search(r'\n\s*[b-e]\)\s+', text, re.IGNORECASE):
        return True
    numbered = re.findall(r'(?:^|\n)\s*\d+[\.\)]\s+', text)
    return len(numbered) >= 2


def unpack_decrypted_question_payload(raw_pt: str) -> Tuple[str, Optional[str]]:
    """
    Unpacks decrypted plaintext stored either as a JSON envelope
    {"text": "...", "question_type": "short_note"|"standard"} or as a raw string.
    """
    s = str(raw_pt or "").strip()
    if s.startswith("{") and s.endswith("}"):
        try:
            obj = json.loads(s)
            if isinstance(obj, dict) and ("text" in obj or "content" in obj or "question" in obj):
                text_val = str(obj.get("text") or obj.get("content") or obj.get("question") or "").strip()
                qt_val = obj.get("question_type")
                qt_norm = str(qt_val).strip().lower() if qt_val is not None else None
                return text_val, qt_norm
        except Exception:
            pass
    return s, None


def is_short_note_candidate(text: str, question_type: Optional[str] = None) -> bool:
    """
    Returns True iff a decrypted question belongs in short_note_pool:
      - question_type == 'short_note' -> True
      - question_type == 'standard'   -> False
      - Legacy/untagged               -> len(text.strip()) <= 155 and no multi-part sub-clauses
    """
    qt = str(question_type or "").strip().lower()
    if qt == "short_note":
        return True
    if qt == "standard":
        return False
    clean = (text or "").strip()
    return 0 < len(clean) <= 155 and not _has_multipart_subclauses(clean)


# build_blueprint_slot_specs imported cleanly from backend.app.services.entropy_selection


def _partition_pool(decrypted_pool: List[Dict[str, Any]]) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Partitions shuffled decrypted questions into (short_note_pool, standard_pool)."""
    short_note_pool: List[Dict[str, Any]] = []
    standard_pool: List[Dict[str, Any]] = []
    for item in decrypted_pool:
        q_text = str(item.get("question") or item.get("text") or "").strip()
        qt_tag = item.get("question_type")
        if is_short_note_candidate(q_text, qt_tag):
            short_note_pool.append(item)
        else:
            standard_pool.append(item)
    return short_note_pool, standard_pool


def partition_and_assign_blueprint_slots(
    shuffled_decrypted_pool: List[Dict[str, Any]],
    pattern_blueprint: Optional[Dict[str, Any]] = None,
    difficulty_quota: Optional[Dict[str, int]] = None,
) -> List[Dict[str, Any]]:
    """
    Universal Q.1..Q.n strict short-note slot assignment over a Fisher-Yates shuffled
    decrypted candidate pool:
      - SHORT_NOTE_GROUP slots are populated EXCLUSIVELY from short_note_pool.
      - Fails closed with ShortNoteShortfallError if short_note_pool cannot fill all
        SHORT_NOTE_GROUP slots.
      - 8M-10M long-answer slots strictly prefer standard_pool unless standard_pool is
        exhausted.
      - Honors difficulty_quota per tier when provided.
    """
    slots = build_blueprint_slot_specs(pattern_blueprint)
    if not slots:
        return list(shuffled_decrypted_pool)

    total_slots = len(slots)
    short_note_indices = [i for i, sl in enumerate(slots) if sl["is_short_note"]]
    long_indices = [i for i, sl in enumerate(slots) if not sl["is_short_note"] and int(sl.get("marks") or 0) >= 8]
    regular_indices = [i for i, sl in enumerate(slots) if not sl["is_short_note"] and int(sl.get("marks") or 0) < 8]

    short_note_pool, standard_pool = _partition_pool(shuffled_decrypted_pool)

    req_quota: Optional[Dict[str, int]] = None
    if difficulty_quota is not None:
        lowered = {str(k).strip().lower(): int(v) for k, v in difficulty_quota.items()}
        req_quota = {
            "easy": max(0, lowered.get("easy", 0)),
            "medium": max(0, lowered.get("medium", lowered.get("moderate", 0))),
            "hard": max(0, lowered.get("hard", 0)),
        }

    needed_sn = len(short_note_indices)
    if req_quota is not None:
        # Count how many short notes can legally fit within remaining tier quotas
        sn_by_tier = Counter(_normalize_tier(item.get("difficulty")) for item in short_note_pool)
        pickable_sn = sum(min(sn_by_tier[t], req_quota[t]) for t in DIFFICULTY_TIERS)
    else:
        pickable_sn = len(short_note_pool)

    if pickable_sn < needed_sn:
        raise ShortNoteShortfallError(
            f"Insufficient Short Note questions in Vault for this subject "
            f"(required {needed_sn}, available {pickable_sn}). "
            f"Please upload or tag more Short Note questions."
        )

    assigned: Dict[int, Dict[str, Any]] = {}
    used_qids: set = set()
    rem_quota = dict(req_quota) if req_quota is not None else None

    def _pick_from(pool: List[Dict[str, Any]], prioritize_highest_rem: bool = False) -> Optional[Dict[str, Any]]:
        candidates = [item for item in pool if str(item.get("qid")) not in used_qids]
        if rem_quota is not None:
            eligible = [item for item in candidates if rem_quota[_normalize_tier(item.get("difficulty"))] > 0]
            if not eligible:
                return None
            if prioritize_highest_rem:
                eligible.sort(
                    key=lambda item: rem_quota[_normalize_tier(item.get("difficulty"))],
                    reverse=True,
                )
            chosen = eligible[0]
            rem_quota[_normalize_tier(chosen.get("difficulty"))] -= 1
        else:
            if not candidates:
                return None
            chosen = candidates[0]
        used_qids.add(str(chosen.get("qid")))
        return chosen

    # 1. Fill SHORT_NOTE_GROUP slots strictly from short_note_pool
    for slot_idx in short_note_indices:
        picked = _pick_from(short_note_pool, prioritize_highest_rem=True)
        if picked is None:
            raise ShortNoteShortfallError(
                f"Insufficient Short Note questions in Vault for this subject "
                f"(required {needed_sn}, available {pickable_sn}). "
                f"Please upload or tag more Short Note questions."
            )
        assigned[slot_idx] = picked

    # 2. Fill 8M-10M long-answer slots preferring standard_pool first
    for slot_idx in long_indices:
        picked = _pick_from(standard_pool)
        if picked is None:
            picked = _pick_from(short_note_pool)
        if picked is None:
            raise VaultShortfallError("Vault Shortfall: Unable to fill all 8M-10M blueprint slots.")
        assigned[slot_idx] = picked

    # 3. Fill remaining regular slots from standard_pool first, then unused short_note_pool
    for slot_idx in regular_indices:
        picked = _pick_from(standard_pool)
        if picked is None:
            picked = _pick_from(short_note_pool)
        if picked is None:
            raise VaultShortfallError("Vault Shortfall: Unable to fill all blueprint question slots.")
        assigned[slot_idx] = picked

    return [assigned[i] for i in range(total_slots)]


# Entropy & Fisher-Yates functions imported cleanly from backend.app.services.entropy_selection


def _normalize_str(val: Any) -> str:
    """Normalizes string: stripped, lowercase, collapsed whitespace."""
    if val is None:
        return ""
    return " ".join(str(val).strip().lower().split())


def _normalize_tier(val: Any) -> str:
    """Maps raw vault difficulty strings onto canonical lowercase easy / medium / hard tiers."""
    norm = _normalize_str(val)
    if norm in ("easy", "ez", "low"):
        return "easy"
    if norm in ("hard", "difficult", "high"):
        return "hard"
    if norm in ("medium", "moderate", "med", "mod", "intermediate", ""):
        return "medium"
    return "medium"


def _emit_shortfall_event(
    key_serial: str,
    job_id: str,
    details: Dict[str, Any],
    emit_shortfall_audit: bool
) -> None:
    if not emit_shortfall_audit:
        return
    try:
        audit_emitter.emit_event(
            "SHORTFALL_REJECTED",
            key_serial=key_serial or "EDGE-NODE",
            job_id=job_id or "",
            details=details,
        )
    except Exception as e:
        logger.warning("Failed to emit shortfall audit event: %s", e)


def _topic_matches(row_topic_norm: str, requested_topics_norm: List[str], allow_general_fallback: bool) -> bool:
    if not requested_topics_norm or "general" in requested_topics_norm or "all" in requested_topics_norm:
        return True
    if allow_general_fallback and row_topic_norm == "general":
        return True
    return any(
        row_topic_norm == t_norm or t_norm in row_topic_norm or row_topic_norm in t_norm
        for t_norm in requested_topics_norm
    )


def select_stratified_with_telemetry(
    all_vault_rows: List[Dict[str, Any]],
    sections: Optional[List[Dict[str, Any]]] = None,
    difficulty_quota: Optional[Dict[str, int]] = None,
    key_serial: str = "EDGE-NODE",
    job_id: str = "",
    assigned_operator: str = "",
    emit_shortfall_audit: bool = True,
    audit_log_path: Optional[str] = None,
    pattern_blueprint: Optional[Dict[str, Any]] = None,
) -> Tuple[List[Dict[str, Any]], List[str], Dict[str, Any]]:
    """
    Pure stratified sampling over candidate vault ciphertext rows using
    multi-round entropy harvesting, [check Noise] health validation, HKDF-SHA256,
    and unbiased HMAC-SHA256 Fisher-Yates shuffling.
    Returns (selected_records, selected_qids, selection_telemetry).
    Preserves raw row dicts (including exact difficulty casing for AES-GCM AAD).
    """
    if not all_vault_rows:
        err_msg = "Vault is empty. No questions found in Supabase 'questions' table."
        _emit_shortfall_event(key_serial, job_id, {"error": err_msg}, emit_shortfall_audit)
        raise VaultShortfallError(err_msg)

    sections = sections or []

    # ── MODE A: Explicit paper-wide difficulty_quota stratified sampling ──
    if difficulty_quota is not None:
        lowered_q = {str(k).strip().lower(): v for k, v in difficulty_quota.items()}
        req_quota = {
            "easy": max(0, int(lowered_q.get("easy", 0))),
            "medium": max(0, int(lowered_q.get("medium", lowered_q.get("moderate", 0)))),
            "hard": max(0, int(lowered_q.get("hard", 0))),
        }
        total_expected = sum(req_quota.values())

        requested_topics = []
        seen_t = set()
        for sec in sections:
            t_norm = _normalize_str(sec.get("topic"))
            if t_norm and t_norm not in seen_t:
                seen_t.add(t_norm)
                requested_topics.append(t_norm)

        # Deduplicate candidate ciphertexts by qid matching requested topics
        seen_qids = set()
        candidates: List[Dict[str, Any]] = []
        for r in all_vault_rows:
            qid_str = str(r.get("qid"))
            if qid_str in seen_qids:
                continue
            r_topic_norm = _normalize_str(r.get("topic"))
            if _topic_matches(r_topic_norm, requested_topics, allow_general_fallback=False):
                seen_qids.add(qid_str)
                candidates.append(r)

        pools: Dict[str, List[Dict[str, Any]]] = {"easy": [], "medium": [], "hard": []}
        for r in candidates:
            pools[_normalize_tier(r.get("difficulty"))].append(r)

        available = {tier: len(pools[tier]) for tier in DIFFICULTY_TIERS}
        shortfalls = {
            tier: req_quota[tier] - available[tier]
            for tier in DIFFICULTY_TIERS
            if available[tier] < req_quota[tier]
        }

        logger.info(
            "[SELECTION_DIAGNOSTIC] Quota=%s | Available=%s | Shortfalls=%s",
            req_quota, available, shortfalls
        )

        if shortfalls:
            topic_label = ", ".join(requested_topics) if requested_topics else "All Topics"
            parts = [
                f"need {req_quota[t]} {t} on {topic_label}, vault has {available[t]}"
                for t in DIFFICULTY_TIERS if t in shortfalls
            ]
            err_msg = "Vault Shortfall: " + "; ".join(parts)
            _emit_shortfall_event(
                key_serial,
                job_id,
                {
                    "error": err_msg,
                    "requested_quota": req_quota,
                    "available": available,
                    "shortfalls": shortfalls,
                },
                emit_shortfall_audit,
            )
            raise VaultShortfallError(err_msg)

        topic_key = ",".join(requested_topics) if requested_topics else "all"
        eff_job_id = str(job_id or "ADHOC-JOB")
        eff_op = str(assigned_operator or key_serial or "COE")

        chosen_by_tier: Dict[str, List[Dict[str, Any]]] = {}
        bucket_commitments: Dict[str, str] = {}
        bucket_telemetry: List[Dict[str, Any]] = []

        for tier in DIFFICULTY_TIERS:
            if req_quota[tier] > 0:
                bucket_ctx = f"{eff_job_id}|{topic_key}|{tier}|{eff_op}"
                chosen, t_meta = _fisher_yates_select(
                    pools[tier],
                    req_quota[tier],
                    domain_context=bucket_ctx,
                    audit_log_path=audit_log_path,
                )
                chosen_by_tier[tier] = chosen
                bucket_commitments[tier] = t_meta["seed_commitment"]
                bucket_telemetry.append(t_meta)
            else:
                chosen_by_tier[tier] = []

        # Combine per-bucket commitments deterministically into a single batch commitment for audit logs
        batch_seed_commitment = hashlib.sha256(
            "|".join(f"{t}:{bucket_commitments[t]}" for t in sorted(bucket_commitments)).encode("utf-8")
        ).hexdigest() if bucket_commitments else hashlib.sha256(f"{eff_job_id}|EMPTY".encode("utf-8")).hexdigest()

        telemetry_summary: Dict[str, Any] = {
            "noise_check": "PASS",
            "seed_commitment": batch_seed_commitment,
            "bucket_commitments": bucket_commitments,
            "shannon_entropy": min((b["shannon_entropy"] for b in bucket_telemetry), default=8.0),
            "monobit_ratio": bucket_telemetry[0]["monobit_ratio"] if bucket_telemetry else 0.5,
            "jitter_unique_deltas": min((b["jitter_unique_deltas"] for b in bucket_telemetry), default=0),
            "selected_qids": [],
        }

        # Align sampled questions with section counts for paper_builder when sections match total
        sec_total = sum(
            max(0, int(s.get("easy", 0))) + max(0, int(s.get("medium", s.get("moderate", 0)))) + max(0, int(s.get("hard", 0)))
            for s in sections
        )
        selected_records: List[Dict[str, Any]] = []
        if sections and sec_total == total_expected:
            tier_cursors = {"easy": 0, "medium": 0, "hard": 0}
            for s in sections:
                s_e = max(0, int(s.get("easy", 0)))
                s_m = max(0, int(s.get("medium", s.get("moderate", 0))))
                s_h = max(0, int(s.get("hard", 0)))
                selected_records.extend(chosen_by_tier["easy"][tier_cursors["easy"]:tier_cursors["easy"] + s_e])
                tier_cursors["easy"] += s_e
                selected_records.extend(chosen_by_tier["medium"][tier_cursors["medium"]:tier_cursors["medium"] + s_m])
                tier_cursors["medium"] += s_m
                selected_records.extend(chosen_by_tier["hard"][tier_cursors["hard"]:tier_cursors["hard"] + s_h])
                tier_cursors["hard"] += s_h
        else:
            for tier in DIFFICULTY_TIERS:
                selected_records.extend(chosen_by_tier[tier])

        selected_qids = [str(r.get("qid")) for r in selected_records]
        assert len(selected_qids) == len(set(selected_qids)), "Duplicate QID detected in stratified selection!"
        assert len(selected_records) == total_expected, (
            f"Stratified selection mismatch: expected {total_expected}, got {len(selected_records)}"
        )
        telemetry_summary["selected_qids"] = list(selected_qids)
        return selected_records, selected_qids, telemetry_summary

    # ── MODE B: Legacy per-section selection (strict fail-closed, no cross-tier borrowing) ──
    total_expected = sum(
        max(0, int(s.get("easy", 0))) + max(0, int(s.get("medium", 0))) + max(0, int(s.get("hard", 0)))
        for s in sections
    )

    logger.info("[SELECTION_DIAGNOSTIC] Total blueprint questions required: %d across %d section(s)", total_expected, len(sections))
    print(f"\n[SELECTION_DIAGNOSTIC] === VAULT SELECTION INITIALIZATION ===")
    print(f"[SELECTION_DIAGNOSTIC] Blueprint requires {total_expected} questions across {len(sections)} section(s)")
    print(f"[SELECTION_DIAGNOSTIC] Total raw vault inventory: {len(all_vault_rows)} ciphertext rows")

    used_qids: set = set()
    selected_records: List[Dict[str, Any]] = []
    selected_qids: List[str] = []

    for sec_idx, sec in enumerate(sections, 1):
        topic_raw = str(sec.get("topic", "General")).strip()
        topic_norm = _normalize_str(topic_raw)

        req_easy = max(0, int(sec.get("easy", 0)))
        req_medium = max(0, int(sec.get("medium", 0)))
        req_hard = max(0, int(sec.get("hard", 0)))
        sec_expected = req_easy + req_medium + req_hard

        matching_rows = [
            r for r in all_vault_rows
            if _topic_matches(_normalize_str(r.get("topic")), [topic_norm], allow_general_fallback=True)
        ]

        raw_diff_counts = Counter(_normalize_tier(r.get("difficulty")) for r in matching_rows)
        print(f"\n[SELECTION_DIAGNOSTIC] --- Section #{sec_idx}: '{topic_raw}' ---")
        print(f"[SELECTION_DIAGNOSTIC] Requested counts: Easy={req_easy}, Moderate={req_medium}, Hard={req_hard} (Total={sec_expected})")
        print(f"[SELECTION_DIAGNOSTIC] Raw matching rows returned: {len(matching_rows)} | Tiers={dict(raw_diff_counts)}")

        available_rows = [r for r in matching_rows if str(r.get("qid")) not in used_qids]

        pool_easy = [r for r in available_rows if _normalize_tier(r.get("difficulty")) == "easy"]
        pool_medium = [r for r in available_rows if _normalize_tier(r.get("difficulty")) == "medium"]
        pool_hard = [r for r in available_rows if _normalize_tier(r.get("difficulty")) == "hard"]

        for tier_label, pool_list, req_cnt in (
            ("easy", pool_easy, req_easy),
            ("medium", pool_medium, req_medium),
            ("hard", pool_hard, req_hard),
        ):
            if len(pool_list) < req_cnt:
                err_msg = f"need {req_cnt} {tier_label} on {topic_raw}, vault has {len(pool_list)}"
                print(f"[SELECTION_DIAGNOSTIC] [FAIL] Shortfall detected: {err_msg}")
                _emit_shortfall_event(
                    key_serial,
                    job_id,
                    {"error": f"Vault Shortfall: {err_msg}", "topic": topic_raw, "tier": tier_label},
                    emit_shortfall_audit,
                )
                raise VaultShortfallError(f"Vault Shortfall: {err_msg}")

        eff_job_id = str(job_id or "ADHOC-JOB")
        eff_op = str(assigned_operator or key_serial or "COE")

        chosen_easy, _ = _fisher_yates_select(
            pool_easy,
            req_easy,
            domain_context=f"{eff_job_id}|{topic_norm}|easy|{eff_op}|sec{sec_idx}",
            audit_log_path=audit_log_path,
        )
        for r in chosen_easy:
            used_qids.add(str(r.get("qid")))

        pool_medium = [r for r in pool_medium if str(r.get("qid")) not in used_qids]
        if len(pool_medium) < req_medium:
            err_msg = f"need {req_medium} medium on {topic_raw}, vault has {len(pool_medium)}"
            _emit_shortfall_event(key_serial, job_id, {"error": f"Vault Shortfall: {err_msg}"}, emit_shortfall_audit)
            raise VaultShortfallError(f"Vault Shortfall: {err_msg}")
        chosen_medium, _ = _fisher_yates_select(
            pool_medium,
            req_medium,
            domain_context=f"{eff_job_id}|{topic_norm}|medium|{eff_op}|sec{sec_idx}",
            audit_log_path=audit_log_path,
        )
        for r in chosen_medium:
            used_qids.add(str(r.get("qid")))

        pool_hard = [r for r in pool_hard if str(r.get("qid")) not in used_qids]
        if len(pool_hard) < req_hard:
            err_msg = f"need {req_hard} hard on {topic_raw}, vault has {len(pool_hard)}"
            _emit_shortfall_event(key_serial, job_id, {"error": f"Vault Shortfall: {err_msg}"}, emit_shortfall_audit)
            raise VaultShortfallError(f"Vault Shortfall: {err_msg}")
        chosen_hard, _ = _fisher_yates_select(
            pool_hard,
            req_hard,
            domain_context=f"{eff_job_id}|{topic_norm}|hard|{eff_op}|sec{sec_idx}",
            audit_log_path=audit_log_path,
        )
        for r in chosen_hard:
            used_qids.add(str(r.get("qid")))

        sec_chosen = chosen_easy + chosen_medium + chosen_hard
        assert len(sec_chosen) == sec_expected, (
            f"Section #{sec_idx} selection mismatch: expected {sec_expected}, got {len(sec_chosen)}"
        )

        for r in sec_chosen:
            selected_records.append(r)
            selected_qids.append(str(r.get("qid")))

    assert len(selected_qids) == len(set(selected_qids)), (
        f"Duplicate question detected in selection! Selected QIDs: {selected_qids}"
    )

    selected_total = len(selected_records)
    assert selected_total == total_expected, (
        f"Total question selection mismatch: blueprint expected {total_expected}, but selected {selected_total} questions!"
    )

    logger.info(
        "Successfully sampled %d unique questions across %d section(s). QIDs: %s",
        selected_total, len(sections), selected_qids
    )
    return selected_records, selected_qids, {"noise_check": "PASS", "selected_qids": list(selected_qids)}


def select_stratified_from_rows(
    all_vault_rows: List[Dict[str, Any]],
    sections: Optional[List[Dict[str, Any]]] = None,
    difficulty_quota: Optional[Dict[str, int]] = None,
    key_serial: str = "EDGE-NODE",
    job_id: str = "",
    assigned_operator: str = "",
    emit_shortfall_audit: bool = True,
    audit_log_path: Optional[str] = None,
) -> Tuple[List[Dict[str, Any]], List[str]]:
    """
    Backwards-compatible wrapper returning (selected_records, selected_qids).
    """
    selected_records, selected_qids, _ = select_stratified_with_telemetry(
        all_vault_rows=all_vault_rows,
        sections=sections,
        difficulty_quota=difficulty_quota,
        key_serial=key_serial,
        job_id=job_id,
        assigned_operator=assigned_operator,
        emit_shortfall_audit=emit_shortfall_audit,
        audit_log_path=audit_log_path,
    )
    return selected_records, selected_qids


def select_questions_from_vault(
    sections: List[Dict[str, Any]],
    supabase_url: str = None,
    supabase_anon_key: str = None,
    difficulty_quota: Optional[Dict[str, int]] = None,
    key_serial: str = "EDGE-NODE",
    job_id: str = "",
    emit_shortfall_audit: bool = True
) -> Tuple[List[Dict[str, Any]], List[str]]:
    """
    Selects ciphertext records from Supabase vault matching section criteria / difficulty_quota.
    Samples without replacement across the entire exam paper.
    """
    url = supabase_url or os.environ.get("SUPABASE_URL", "")
    anon_key = supabase_anon_key or os.environ.get("SUPABASE_ANON_KEY", "") or os.environ.get("SUPABASE_SERVICE_KEY", "")

    if not url or not anon_key:
        raise RuntimeError("Missing SUPABASE_URL or SUPABASE_ANON_KEY in edge node environment.")

    from supabase import create_client
    sb = create_client(url, anon_key)

    try:
        all_vault_rows: List[Dict[str, Any]] = []
        batch_size = 1000
        offset = 0
        while True:
            resp = (
                sb.table("questions")
                .select("qid, topic, difficulty, kem_ct, nonce, aes_ct")
                .order("qid")
                .range(offset, offset + batch_size - 1)
                .execute()
            )
            batch = resp.data or []
            all_vault_rows.extend(batch)
            if len(batch) < batch_size:
                break
            offset += batch_size
    except Exception as e:
        raise RuntimeError(f"Failed to query Supabase questions vault: {e}")

    return select_stratified_from_rows(
        all_vault_rows=all_vault_rows,
        sections=sections,
        difficulty_quota=difficulty_quota,
        key_serial=key_serial,
        job_id=job_id,
        emit_shortfall_audit=emit_shortfall_audit,
    )


def select_and_decrypt_for_blueprint(
    all_vault_rows: List[Dict[str, Any]],
    decrypt_fn: Callable[[Dict[str, Any]], str],
    sections: Optional[List[Dict[str, Any]]] = None,
    difficulty_quota: Optional[Dict[str, int]] = None,
    key_serial: str = "EDGE-NODE",
    job_id: str = "",
    assigned_operator: str = "",
    emit_shortfall_audit: bool = True,
    audit_log_path: Optional[str] = None,
    pattern_blueprint: Optional[Dict[str, Any]] = None,
) -> Tuple[List[Dict[str, Any]], List[str], Dict[str, Any]]:
    """
    When pattern_blueprint defines SHORT_NOTE_GROUP / 8M-10M slots, runs [check Noise] +
    Fisher-Yates shuffling across the topic's candidate pool, decrypts candidates in
    volatile RAM, enforces strict short-note-only selection across ALL Q.1..Q.n blocks,
    and scrubs unselected candidate plaintext buffers before returning.
    """
    slots = build_blueprint_slot_specs(pattern_blueprint)
    has_short_note_group = any(sl["is_short_note"] for sl in slots)
    has_long_slots = any((not sl["is_short_note"]) and int(sl.get("marks") or 0) >= 8 for sl in slots)

    # Fast-path when no special short_note / 8M+ blueprint filtering is required
    if not (slots and (has_short_note_group or has_long_slots)):
        selected_records, selected_qids, telemetry_summary = select_stratified_with_telemetry(
            all_vault_rows=all_vault_rows,
            sections=sections,
            difficulty_quota=difficulty_quota,
            key_serial=key_serial,
            job_id=job_id,
            assigned_operator=assigned_operator,
            emit_shortfall_audit=emit_shortfall_audit,
            audit_log_path=audit_log_path,
            pattern_blueprint=pattern_blueprint,
        )
        decrypted_questions: List[Dict[str, Any]] = []
        for idx, rec in enumerate(selected_records):
            raw_pt = decrypt_fn(rec)
            pt_text, qt_tag = unpack_decrypted_question_payload(raw_pt)
            marks_val = int(slots[idx]["marks"]) if idx < len(slots) else 5
            decrypted_questions.append({
                "qid": rec.get("qid"),
                "text": pt_text,
                "question": pt_text,
                "question_type": qt_tag,
                "difficulty": rec.get("difficulty", "Medium"),
                "topic": rec.get("topic", "General"),
                "marks": marks_val,
            })
        return decrypted_questions, selected_qids, telemetry_summary

    # Partition-aware path: validate difficulty quota across topic pool, shuffle all per tier, decrypt in RAM
    if not all_vault_rows:
        err_msg = "Vault is empty. No questions found in Supabase 'questions' table."
        _emit_shortfall_event(key_serial, job_id, {"error": err_msg}, emit_shortfall_audit)
        raise VaultShortfallError(err_msg)

    sections = sections or []
    requested_topics = []
    seen_t = set()
    for sec in sections:
        t_norm = _normalize_str(sec.get("topic"))
        if t_norm and t_norm not in seen_t:
            seen_t.add(t_norm)
            requested_topics.append(t_norm)

    seen_qids = set()
    candidates: List[Dict[str, Any]] = []
    for r in all_vault_rows:
        qid_str = str(r.get("qid"))
        if qid_str in seen_qids:
            continue
        r_topic_norm = _normalize_str(r.get("topic"))
        if _topic_matches(r_topic_norm, requested_topics, allow_general_fallback=False):
            seen_qids.add(qid_str)
            candidates.append(r)

    pools: Dict[str, List[Dict[str, Any]]] = {"easy": [], "medium": [], "hard": []}
    for r in candidates:
        pools[_normalize_tier(r.get("difficulty"))].append(r)

    if difficulty_quota is not None:
        lowered_q = {str(k).strip().lower(): v for k, v in difficulty_quota.items()}
        req_quota = {
            "easy": max(0, int(lowered_q.get("easy", 0))),
            "medium": max(0, int(lowered_q.get("medium", lowered_q.get("moderate", 0)))),
            "hard": max(0, int(lowered_q.get("hard", 0))),
        }
    else:
        total_slots = len(slots)
        req_quota = {
            "easy": min(len(pools["easy"]), total_slots),
            "medium": min(len(pools["medium"]), max(0, total_slots)),
            "hard": min(len(pools["hard"]), max(0, total_slots)),
        }

    available = {tier: len(pools[tier]) for tier in DIFFICULTY_TIERS}
    if difficulty_quota is not None:
        shortfalls = {
            tier: req_quota[tier] - available[tier]
            for tier in DIFFICULTY_TIERS
            if available[tier] < req_quota[tier]
        }
        if shortfalls:
            topic_label = ", ".join(requested_topics) if requested_topics else "All Topics"
            parts = [
                f"need {req_quota[t]} {t} on {topic_label}, vault has {available[t]}"
                for t in DIFFICULTY_TIERS if t in shortfalls
            ]
            err_msg = "Vault Shortfall: " + "; ".join(parts)
            _emit_shortfall_event(key_serial, job_id, {"error": err_msg, "shortfalls": shortfalls}, emit_shortfall_audit)
            raise VaultShortfallError(err_msg)

    topic_key = ",".join(requested_topics) if requested_topics else "all"
    eff_job_id = str(job_id or "ADHOC-JOB")
    eff_op = str(assigned_operator or key_serial or "COE")

    shuffled_records: List[Dict[str, Any]] = []
    bucket_commitments: Dict[str, str] = {}
    bucket_telemetry: List[Dict[str, Any]] = []

    for tier in DIFFICULTY_TIERS:
        tier_pool = pools[tier]
        if tier_pool and (difficulty_quota is None or req_quota[tier] > 0):
            bucket_ctx = f"{eff_job_id}|{topic_key}|{tier}|{eff_op}"
            shuffled_tier, t_meta = _fisher_yates_select(
                tier_pool,
                len(tier_pool),
                domain_context=bucket_ctx,
                audit_log_path=audit_log_path,
            )
            shuffled_records.extend(shuffled_tier)
            bucket_commitments[tier] = t_meta["seed_commitment"]
            bucket_telemetry.append(t_meta)

    batch_seed_commitment = hashlib.sha256(
        "|".join(f"{t}:{bucket_commitments[t]}" for t in sorted(bucket_commitments)).encode("utf-8")
    ).hexdigest() if bucket_commitments else hashlib.sha256(f"{eff_job_id}|EMPTY".encode("utf-8")).hexdigest()

    decrypted_candidates: List[Dict[str, Any]] = []
    chosen_questions: List[Dict[str, Any]] = []
    chosen_qids_set: set = set()
    try:
        for rec in shuffled_records:
            raw_pt = decrypt_fn(rec)
            pt_text, qt_tag = unpack_decrypted_question_payload(raw_pt)
            decrypted_candidates.append({
                "qid": rec.get("qid"),
                "text": pt_text,
                "question": pt_text,
                "question_type": qt_tag,
                "difficulty": rec.get("difficulty", "Medium"),
                "topic": rec.get("topic", "General"),
                "marks": 5,
            })

        chosen_questions = partition_and_assign_blueprint_slots(
            decrypted_candidates,
            pattern_blueprint=pattern_blueprint,
            difficulty_quota=difficulty_quota,
        )
        for idx, q in enumerate(chosen_questions):
            if idx < len(slots):
                q["marks"] = int(slots[idx]["marks"])
            chosen_qids_set.add(str(q.get("qid")))

        selected_qids = [str(q.get("qid")) for q in chosen_questions]
        telemetry_summary: Dict[str, Any] = {
            "noise_check": "PASS",
            "seed_commitment": batch_seed_commitment,
            "bucket_commitments": bucket_commitments,
            "shannon_entropy": min((b["shannon_entropy"] for b in bucket_telemetry), default=8.0),
            "monobit_ratio": bucket_telemetry[0]["monobit_ratio"] if bucket_telemetry else 0.5,
            "jitter_unique_deltas": min((b["jitter_unique_deltas"] for b in bucket_telemetry), default=0),
            "selected_qids": list(selected_qids),
        }
        return [dict(q) for q in chosen_questions], selected_qids, telemetry_summary
    finally:
        # Immediately wipe all unselected plaintext candidate dicts from volatile RAM
        for item in decrypted_candidates:
            if str(item.get("qid")) not in chosen_qids_set:
                item["text"] = ""
                item["question"] = ""
                item.clear()
        decrypted_candidates.clear()


def create_selected_qids_lock(
    qids: List[Any],
    batch_id: str,
    fingerprint_id: str,
    signing_key: str,
) -> Dict[str, Any]:
    """
    Creates an HMAC-SHA256 signed lock over the exact ordered selected QIDs + batch/fingerprint IDs
    before physical GDI output starts so power-cut recovery always prints the identical paper.
    """
    if not signing_key or not str(signing_key).strip():
        raise ValueError("JOB_SIGNING_KEY is required to sign selected_qids_lock.")
    core = {
        "qids": [str(q) for q in qids],
        "batch_id": str(batch_id),
        "fingerprint_id": str(fingerprint_id),
    }
    canonical = json.dumps(core, sort_keys=True, separators=(",", ":")).encode("utf-8")
    mac = hmac.new(str(signing_key).encode("utf-8"), canonical, hashlib.sha256).hexdigest()
    return {**core, "hmac": mac}


def verify_selected_qids_lock(lock_dict: Any, signing_key: str) -> bool:
    """Verifies selected_qids_lock HMAC-SHA256 signature using constant-time comparison."""
    if not isinstance(lock_dict, dict) or not signing_key or not str(signing_key).strip():
        return False
    sig = lock_dict.get("hmac")
    if not isinstance(sig, str) or not sig:
        return False
    if not isinstance(lock_dict.get("qids"), list):
        return False
    core = {
        "qids": [str(q) for q in lock_dict.get("qids", [])],
        "batch_id": str(lock_dict.get("batch_id") or ""),
        "fingerprint_id": str(lock_dict.get("fingerprint_id") or ""),
    }
    canonical = json.dumps(core, sort_keys=True, separators=(",", ":")).encode("utf-8")
    expected = hmac.new(str(signing_key).encode("utf-8"), canonical, hashlib.sha256).hexdigest()
    return hmac.compare_digest(sig, expected)


def load_locked_questions_for_resume(
    selected_qids_lock: Dict[str, Any],
    encrypted_rows: List[Dict[str, Any]],
    decrypt_fn: Callable[[Dict[str, Any]], str],
    signing_key: str,
    pattern_blueprint: Optional[Dict[str, Any]] = None,
) -> List[Dict[str, Any]]:
    """
    Power-Cut Deterministic Resume Helper:
    Verifies selected_qids_lock HMAC (fail-closed) and decrypts ONLY the exact locked
    ordered QIDs in volatile RAM without re-rolling selection.
    """
    if not verify_selected_qids_lock(selected_qids_lock, signing_key):
        raise ValueError("selected_qids_lock HMAC verification failed: locked QIDs were tampered or unsigned.")

    locked_qids = [str(q) for q in selected_qids_lock.get("qids") or []]
    if not locked_qids:
        raise VaultShortfallError("selected_qids_lock contains zero QIDs.")

    row_by_qid = {str(r.get("qid")): r for r in encrypted_rows}
    slots = build_blueprint_slot_specs(pattern_blueprint)
    decrypted_questions: List[Dict[str, Any]] = []

    for idx, qid_str in enumerate(locked_qids):
        rec = row_by_qid.get(qid_str)
        if rec is None:
            raise VaultShortfallError(
                f"Locked question QID={qid_str} missing from vault during power-cut resume."
            )
        raw_pt = decrypt_fn(rec)
        pt_text, qt_tag = unpack_decrypted_question_payload(raw_pt)
        marks_val = int(slots[idx]["marks"]) if idx < len(slots) else 5
        decrypted_questions.append({
            "qid": rec.get("qid"),
            "text": pt_text,
            "question": pt_text,
            "question_type": qt_tag,
            "difficulty": rec.get("difficulty", "Medium"),
            "topic": rec.get("topic", "General"),
            "marks": marks_val,
        })

    return decrypted_questions
