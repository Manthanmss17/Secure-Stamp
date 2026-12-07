"""
edge_node/selection.py
Live Supabase vault question selection engine:
- Queries Supabase 'questions' table (ciphertext-only rows) using anon key
- Normalizes topic and difficulty with case-insensitive whitespace-trimmed matching
- Partitions candidate ciphertexts by difficulty metadata into Easy / Moderate / Hard
- Samples each tier independently via secrets.SystemRandom().sample() without replacement
- Fails closed on any difficulty shortfall and emits SHORTFALL_REJECTED via audit_emitter
"""

import os
import secrets
import logging
from typing import Any, Dict, List, Optional, Tuple
from collections import Counter

try:
    from . import audit_emitter
except ImportError:
    import audit_emitter

logger = logging.getLogger("edge_node.selection")
_SYS_RNG = secrets.SystemRandom()
DIFFICULTY_TIERS = ("easy", "medium", "hard")


class VaultShortfallError(Exception):
    """Raised when vault has insufficient questions to fulfill the print job blueprint."""
    pass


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


def select_stratified_from_rows(
    all_vault_rows: List[Dict[str, Any]],
    sections: Optional[List[Dict[str, Any]]] = None,
    difficulty_quota: Optional[Dict[str, int]] = None,
    key_serial: str = "EDGE-NODE",
    job_id: str = "",
    emit_shortfall_audit: bool = True
) -> Tuple[List[Dict[str, Any]], List[str]]:
    """
    Pure stratified sampling over candidate vault ciphertext rows.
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

        chosen_by_tier: Dict[str, List[Dict[str, Any]]] = {
            tier: (_SYS_RNG.sample(pools[tier], req_quota[tier]) if req_quota[tier] > 0 else [])
            for tier in DIFFICULTY_TIERS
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
        return selected_records, selected_qids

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

        chosen_easy = _SYS_RNG.sample(pool_easy, req_easy) if req_easy > 0 else []
        for r in chosen_easy:
            used_qids.add(str(r.get("qid")))

        pool_medium = [r for r in pool_medium if str(r.get("qid")) not in used_qids]
        if len(pool_medium) < req_medium:
            err_msg = f"need {req_medium} medium on {topic_raw}, vault has {len(pool_medium)}"
            _emit_shortfall_event(key_serial, job_id, {"error": f"Vault Shortfall: {err_msg}"}, emit_shortfall_audit)
            raise VaultShortfallError(f"Vault Shortfall: {err_msg}")
        chosen_medium = _SYS_RNG.sample(pool_medium, req_medium) if req_medium > 0 else []
        for r in chosen_medium:
            used_qids.add(str(r.get("qid")))

        pool_hard = [r for r in pool_hard if str(r.get("qid")) not in used_qids]
        if len(pool_hard) < req_hard:
            err_msg = f"need {req_hard} hard on {topic_raw}, vault has {len(pool_hard)}"
            _emit_shortfall_event(key_serial, job_id, {"error": f"Vault Shortfall: {err_msg}"}, emit_shortfall_audit)
            raise VaultShortfallError(f"Vault Shortfall: {err_msg}")
        chosen_hard = _SYS_RNG.sample(pool_hard, req_hard) if req_hard > 0 else []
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
