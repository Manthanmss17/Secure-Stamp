"""
edge_node/selection.py
Live Supabase vault question selection engine:
- Multi-round Windows OS CSPRNG + CPU jitter entropy harvester with [check Noise] health validator
- Domain-separated HKDF-SHA256 seed derivation + audit_log seed replay guard
- Unbiased HMAC-SHA256 counter Fisher-Yates stratified sampling (no modulo bias)
- Active 0x00 scrubbing of master_seed bytearrays inside finally: blocks
- Fails closed on any noise health fault or difficulty shortfall
"""

import os
import time
import math
import hmac
import hashlib
import logging
from typing import Any, Dict, List, Optional, Tuple
from collections import Counter

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

try:
    from . import audit_emitter
except ImportError:
    import audit_emitter

try:
    import audit_log as _root_audit_log
except ImportError:
    import sys as _sys
    _parent_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if _parent_dir not in _sys.path:
        _sys.path.insert(0, _parent_dir)
    import audit_log as _root_audit_log

logger = logging.getLogger("edge_node.selection")
DIFFICULTY_TIERS = ("easy", "medium", "hard")

JITTER_ROUNDS = 64
HEALTH_WINDOW_BYTES = 512
MIN_JITTER_UNIQUE_DELTAS = 8
MIN_SHANNON_ENTROPY = 7.4
MONOBIT_MIN = 0.43
MONOBIT_MAX = 0.57


class NoiseHealthError(Exception):
    """Raised when entropy harvesting or [check Noise] health validation fails closed."""
    pass


class VaultShortfallError(Exception):
    """Raised when vault has insufficient questions to fulfill the print job blueprint."""
    pass


def _scrub_bytearray(buf: Any) -> None:
    """Zeroes out a mutable bytearray buffer in-place."""
    if isinstance(buf, bytearray) and len(buf) > 0:
        buf[:] = b"\x00" * len(buf)


def _collect_cpu_jitter_deltas(rounds: int = JITTER_ROUNDS) -> List[int]:
    """
    Collects consecutive nanosecond CPU execution timing deltas across lightweight
    memory + SHA-256 hash jitter loops.
    """
    deltas: List[int] = []
    state = b"securestamp-cpu-jitter-v1"
    for idx in range(rounds):
        t0 = time.perf_counter_ns()
        work_buf = bytearray(state)
        for inner in range(64):
            state = hashlib.sha256(
                bytes(work_buf) + idx.to_bytes(4, "big") + inner.to_bytes(2, "big")
            ).digest()
            work_buf[inner % len(work_buf)] ^= state[inner % len(state)]
        t1 = time.perf_counter_ns()
        _scrub_bytearray(work_buf)
        deltas.append(max(0, int(t1 - t0)))
    return deltas


def validate_noise_health(jitter_deltas: List[int], health_window: bytes) -> Dict[str, Any]:
    """
    Built-In [check Noise] Validator:
    1. Jitter Variance Check: non-zero variance and >= 8 distinct delta values.
    2. Shannon Entropy Check: H >= 7.4 bits/byte across the 512-byte health test window.
    3. Monobit Balance Check: fraction of '1' bits across 4,096 bits within [0.43, 0.57].
    """
    if not jitter_deltas or len(jitter_deltas) < 2:
        raise NoiseHealthError("[check Noise] Jitter check failed: insufficient timing samples.")

    n = len(jitter_deltas)
    mean = sum(jitter_deltas) / n
    variance = sum((d - mean) ** 2 for d in jitter_deltas) / n
    unique_deltas = len(set(jitter_deltas))

    if variance <= 0.0 or unique_deltas < MIN_JITTER_UNIQUE_DELTAS:
        raise NoiseHealthError(
            f"[check Noise] Jitter variance check failed: variance={variance:.4f}, "
            f"unique_deltas={unique_deltas} (min {MIN_JITTER_UNIQUE_DELTAS})."
        )

    if not health_window or len(health_window) < HEALTH_WINDOW_BYTES:
        raise NoiseHealthError(
            f"[check Noise] Health window too small ({len(health_window) if health_window else 0} < {HEALTH_WINDOW_BYTES} bytes)."
        )

    sample = bytes(health_window[:HEALTH_WINDOW_BYTES])
    counts = Counter(sample)
    total_bytes = len(sample)
    shannon_entropy = -sum(
        (cnt / total_bytes) * math.log2(cnt / total_bytes)
        for cnt in counts.values()
        if cnt > 0
    )
    if shannon_entropy < MIN_SHANNON_ENTROPY:
        raise NoiseHealthError(
            f"[check Noise] Shannon entropy check failed: H={shannon_entropy:.4f} < {MIN_SHANNON_ENTROPY} bits/byte."
        )

    ones_count = sum(b.bit_count() for b in sample)
    total_bits = total_bytes * 8
    monobit_ratio = ones_count / total_bits
    if monobit_ratio < MONOBIT_MIN or monobit_ratio > MONOBIT_MAX:
        raise NoiseHealthError(
            f"[check Noise] Monobit balance check failed: ratio={monobit_ratio:.4f} outside [{MONOBIT_MIN}, {MONOBIT_MAX}]."
        )

    return {
        "shannon_entropy": round(shannon_entropy, 6),
        "monobit_ratio": round(monobit_ratio, 6),
        "jitter_unique_deltas": unique_deltas,
        "jitter_variance": round(variance, 4),
        "noise_check": "PASS",
    }


def harvest_and_validate_entropy(
    domain_context: str,
    *,
    _jitter_deltas: Optional[List[int]] = None,
    _health_window: Optional[bytes] = None,
    _os_rand_1: Optional[bytes] = None,
    _os_rand_2: Optional[bytes] = None,
    audit_log_path: Optional[str] = None,
) -> Tuple[bytearray, Dict[str, Any]]:
    """
    Multi-round entropy harvester + [check Noise] health validator + HKDF-SHA256 seed derivation
    with audit_log seed replay protection.
    Returns (mutable 32-byte master_seed bytearray, telemetry_dict).
    Caller MUST scrub master_seed with 0x00 bytes inside a finally: block.
    """
    deltas = list(_jitter_deltas) if _jitter_deltas is not None else _collect_cpu_jitter_deltas(JITTER_ROUNDS)
    delta_bytes = b"|".join(str(d).encode("ascii") for d in deltas)
    jitter_digest = hashlib.sha256(delta_bytes).digest()

    os_rand_1_buf = bytearray(_os_rand_1 if _os_rand_1 is not None else os.urandom(32))
    os_rand_2_buf = bytearray(_os_rand_2 if _os_rand_2 is not None else os.urandom(32))
    ikm_buf = bytearray()

    try:
        if _health_window is not None:
            health_window = bytes(_health_window)
        else:
            extra_window = os.urandom(HEALTH_WINDOW_BYTES - 96)
            health_window = bytes(os_rand_1_buf) + jitter_digest + bytes(os_rand_2_buf) + extra_window

        telemetry = validate_noise_health(deltas, health_window)

        ikm_buf = bytearray(bytes(os_rand_1_buf) + jitter_digest + bytes(os_rand_2_buf))
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=str(domain_context or "securestamp-default").encode("utf-8"),
        )
        master_seed = bytearray(hkdf.derive(bytes(ikm_buf)))
    finally:
        _scrub_bytearray(os_rand_1_buf)
        _scrub_bytearray(os_rand_2_buf)
        _scrub_bytearray(ikm_buf)

    seed_commitment = hashlib.sha256(bytes(master_seed)).hexdigest()
    eff_log_path = audit_log_path or _root_audit_log.DEFAULT_AUDIT_LOG_PATH
    if _root_audit_log.has_seed_commitment(seed_commitment, log_path=eff_log_path):
        _scrub_bytearray(master_seed)
        raise NoiseHealthError(
            f"[check Noise] Seed Replay Guard triggered: duplicate seed_commitment {seed_commitment[:16]}... detected."
        )

    telemetry["seed_commitment"] = seed_commitment
    telemetry["domain_context"] = str(domain_context)
    return master_seed, telemetry


def _unbiased_randbelow(master_seed: bytearray, upper: int, counter: int) -> Tuple[int, int]:
    """
    Draws an unbiased uniform integer in [0, upper) using HMAC-SHA256 counter blocks
    and 256-bit rejection sampling (eliminates modulo bias).
    """
    if upper <= 0:
        raise ValueError(f"upper bound must be > 0, got {upper}")
    if upper == 1:
        return 0, counter

    modulus = 1 << 256
    limit = modulus - (modulus % upper)
    seed_bytes = bytes(master_seed)

    while True:
        block = hmac.new(seed_bytes, counter.to_bytes(8, "big"), hashlib.sha256).digest()
        counter += 1
        candidate = int.from_bytes(block, "big")
        if candidate < limit:
            return candidate % upper, counter


def _fisher_yates_select(
    pool: List[Any],
    count: int,
    domain_context: str,
    audit_log_path: Optional[str] = None,
) -> Tuple[List[Any], Dict[str, Any]]:
    """
    Performs an in-place unbiased Fisher-Yates shuffle over pool driven by an
    HKDF-derived master_seed and returns the first `count` items plus telemetry.
    Actively zeroes master_seed in a finally: block immediately after selection.
    """
    if count <= 0:
        return [], {}
    if count > len(pool):
        raise ValueError(f"Cannot select {count} items from pool of size {len(pool)}")

    master_seed, telemetry = harvest_and_validate_entropy(
        domain_context=domain_context,
        audit_log_path=audit_log_path,
    )
    items = list(pool)
    counter = 0
    try:
        n = len(items)
        for i in range(n - 1, 0, -1):
            j, counter = _unbiased_randbelow(master_seed, i + 1, counter)
            items[i], items[j] = items[j], items[i]
        return items[:count], telemetry
    finally:
        _scrub_bytearray(master_seed)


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
