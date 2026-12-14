"""
Pure CSPRNG entropy validation, unbiased Fisher-Yates selection, and blueprint
slot expansion shared cleanly without importing any hardware/printer code
into the cloud backend.
"""

from collections import Counter
import hashlib
import hmac
import math
import os
import time
from typing import Any, Dict, List, Optional, Tuple

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

import audit_log as _root_audit_log

JITTER_ROUNDS = 64
HEALTH_WINDOW_BYTES = 512
MIN_JITTER_UNIQUE_DELTAS = 8
MIN_SHANNON_ENTROPY = 7.4
MONOBIT_MIN = 0.43
MONOBIT_MAX = 0.57


class NoiseHealthError(Exception):
    """Raised when entropy harvesting or [check Noise] health validation fails closed."""


def _scrub_bytearray(buf: Any) -> None:
    """Zeroes out a mutable bytearray buffer in-place."""
    if isinstance(buf, bytearray) and len(buf) > 0:
        buf[:] = b"\x00" * len(buf)


def build_blueprint_slot_specs(pattern_blueprint: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Expands blueprint_json['sections'] (Q.1..Q.n) into ordered per-slot specs matching
    station_agent/paper_builder.py consumption order.
    """
    if not isinstance(pattern_blueprint, dict):
        return []
    bp_sections = pattern_blueprint.get("sections") or []
    slots: List[Dict[str, Any]] = []
    for s_idx, sec in enumerate(bp_sections, 1):
        if not isinstance(sec, dict):
            continue
        is_pattern_sec = any(
            k in sec
            for k in ("block_type", "sub_questions", "subparts", "question_no", "allocated_marks", "short_note_count")
        )
        if not is_pattern_sec:
            continue
        block_type = str(sec.get("block_type") or "SUB_QUESTIONS").strip().upper()
        if block_type not in ("SUB_QUESTIONS", "SINGLE_QUESTION", "SHORT_NOTE_GROUP"):
            block_type = "SUB_QUESTIONS"
        alloc_m = int(sec.get("allocated_marks") or 0)
        raw_subs = sec.get("sub_questions") or sec.get("subparts") or []
        q_no = str(sec.get("question_no") or sec.get("name") or f"Q.{s_idx}")

        if block_type == "SINGLE_QUESTION":
            m_val = int(alloc_m or (raw_subs[0].get("marks", 5) if raw_subs else 5) or 5)
            slots.append({"section": q_no, "block_type": block_type, "is_short_note": False, "marks": m_val})
        elif block_type == "SHORT_NOTE_GROUP":
            sn_cnt = max(len(raw_subs), int(sec.get("short_note_count") or 2), 1)
            for idx in range(sn_cnt):
                m_val = int(raw_subs[idx].get("marks", alloc_m or 5) if idx < len(raw_subs) else (alloc_m or 5))
                slots.append({"section": q_no, "block_type": block_type, "is_short_note": True, "marks": m_val})
        else:
            if raw_subs:
                for sub in raw_subs:
                    m_val = int(sub.get("marks") or 5) if isinstance(sub, dict) else 5
                    slots.append({"section": q_no, "block_type": block_type, "is_short_note": False, "marks": m_val})
            else:
                cnt = max(1, int(sec.get("count") or 1))
                mpq = max(1, int(sec.get("marks_per_question") or 5))
                for _ in range(cnt):
                    slots.append({"section": q_no, "block_type": block_type, "is_short_note": False, "marks": mpq})
    return slots


def _collect_cpu_jitter_deltas(rounds: int = JITTER_ROUNDS) -> List[int]:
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
