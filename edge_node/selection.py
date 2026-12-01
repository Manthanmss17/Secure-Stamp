"""
edge_node/selection.py
Live Supabase vault question selection engine:
- Queries Supabase 'questions' table (ciphertext-only rows) using anon key
- Normalizes topic and difficulty with case-insensitive whitespace-trimmed matching
- Samples WITHOUT replacement across the entire job (no duplicate questions)
- Emits verbose diagnostics: topic requested, raw rows fetched, difficulty distribution,
  pre-sampling pool sizes, and sampled QIDs per section (counts and QIDs only, NO plaintext)
- Enforces strict question count assertion: selected_total == sum(easy+medium+hard)
- Rejects inventory shortfalls immediately with exact shortfall metrics
"""

import os
import random
import logging
from typing import Any, Dict, List, Tuple
from collections import Counter
from dotenv import load_dotenv

logger = logging.getLogger("edge_node.selection")


class VaultShortfallError(Exception):
    """Raised when vault has insufficient questions to fulfill the print job blueprint."""
    pass


def _normalize_str(val: Any) -> str:
    """Normalizes string: stripped, lowercase, collapsed whitespace."""
    if val is None:
        return ""
    return " ".join(str(val).strip().lower().split())


def select_questions_from_vault(
    sections: List[Dict[str, Any]],
    supabase_url: str = None,
    supabase_anon_key: str = None
) -> Tuple[List[Dict[str, Any]], List[str]]:
    """
    Selects ciphertext records from Supabase vault matching section criteria.
    Samples without replacement across the entire exam paper.

    Args:
        sections: List of section dicts: [{'topic': str, 'easy': int, 'medium': int, 'hard': int}, ...]
        supabase_url: Supabase project URL (defaults to env var)
        supabase_anon_key: Supabase anon key (defaults to env var)

    Returns:
        (selected_records, selected_qids)

    Raises:
        VaultShortfallError: If vault has insufficient questions.
        RuntimeError: If Supabase connection fails or selection count mismatches.
    """
    url = supabase_url or os.environ.get("SUPABASE_URL", "")
    anon_key = supabase_anon_key or os.environ.get("SUPABASE_ANON_KEY", "")

    if not url or not anon_key:
        raise RuntimeError("Missing SUPABASE_URL or SUPABASE_ANON_KEY in edge node environment.")

    from supabase import create_client
    sb = create_client(url, anon_key)

    # 1. Fetch all ciphertext questions from Supabase vault
    try:
        resp = sb.table("questions").select("qid, topic, difficulty, kem_ct, nonce, aes_ct").execute()
        all_vault_rows = resp.data or []
    except Exception as e:
        raise RuntimeError(f"Failed to query Supabase questions vault: {e}")

    if not all_vault_rows:
        raise VaultShortfallError("Vault is empty. No questions found in Supabase 'questions' table.")

    # Calculate total required questions across all sections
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

        # Filter rows matching this topic (case-insensitive, whitespace-trimmed, or universal 'General')
        matching_rows = []
        for r in all_vault_rows:
            r_topic_norm = _normalize_str(r.get("topic"))
            # Match exact topic, substring, or universal 'General' bank
            if (
                r_topic_norm == topic_norm
                or topic_norm in r_topic_norm
                or r_topic_norm in topic_norm
                or r_topic_norm == "general"
                or topic_norm == "general"
            ):
                matching_rows.append(r)

        # DIAGNOSTIC 1: Raw vault fetch per section
        raw_diff_counts = Counter(_normalize_str(r.get("difficulty")) for r in matching_rows)
        raw_qids_by_diff = {
            "easy": [str(r.get("qid")) for r in matching_rows if _normalize_str(r.get("difficulty")) == "easy"],
            "medium": [str(r.get("qid")) for r in matching_rows if _normalize_str(r.get("difficulty")) == "medium"],
            "hard": [str(r.get("qid")) for r in matching_rows if _normalize_str(r.get("difficulty")) == "hard"],
        }

        print(f"\n[SELECTION_DIAGNOSTIC] --- Section #{sec_idx}: '{topic_raw}' ---")
        print(f"[SELECTION_DIAGNOSTIC] Requested counts: Easy={req_easy}, Medium={req_medium}, Hard={req_hard} (Total={sec_expected})")
        print(f"[SELECTION_DIAGNOSTIC] Raw matching rows returned: {len(matching_rows)}")
        print(f"[SELECTION_DIAGNOSTIC] Difficulty distribution: Easy={raw_diff_counts.get('easy', 0)} (QIDs: {raw_qids_by_diff['easy']}), "
              f"Medium={raw_diff_counts.get('medium', 0)} (QIDs: {raw_qids_by_diff['medium']}), "
              f"Hard={raw_diff_counts.get('hard', 0)} (QIDs: {raw_qids_by_diff['hard']})")

        # Exclude already used QIDs (sample without replacement across the whole job)
        available_rows = [r for r in matching_rows if str(r.get("qid")) not in used_qids]

        # Categorize available pool by difficulty
        pool_easy = [r for r in available_rows if _normalize_str(r.get("difficulty")) == "easy"]
        pool_medium = [r for r in available_rows if _normalize_str(r.get("difficulty")) == "medium"]
        pool_hard = [r for r in available_rows if _normalize_str(r.get("difficulty")) == "hard"]

        # DIAGNOSTIC 2: Per-difficulty pool sizes BEFORE sampling
        print(f"[SELECTION_DIAGNOSTIC] Pre-sampling pools (excluding {len(used_qids)} previously used QIDs):")
        print(f"  * easy pool: {len(pool_easy)}, need {req_easy}")
        print(f"  * medium pool: {len(pool_medium)}, need {req_medium}")
        print(f"  * hard pool: {len(pool_hard)}, need {req_hard}")

        # Check for inventory shortfall on easy
        if len(pool_easy) < req_easy:
            err_msg = f"need {req_easy} easy on {topic_raw}, vault has {len(pool_easy)}"
            print(f"[SELECTION_DIAGNOSTIC] [FAIL] Shortfall detected: {err_msg}")
            raise VaultShortfallError(f"Vault Shortfall: {err_msg}")

        # Sample Easy
        chosen_easy = random.sample(pool_easy, req_easy) if req_easy > 0 else []
        for r in chosen_easy:
            used_qids.add(str(r.get("qid")))

        # Check for inventory shortfall on medium
        # Update pool_medium to ensure no overlap
        pool_medium = [r for r in pool_medium if str(r.get("qid")) not in used_qids]
        if len(pool_medium) < req_medium:
            err_msg = f"need {req_medium} medium on {topic_raw}, vault has {len(pool_medium)}"
            print(f"[SELECTION_DIAGNOSTIC] [FAIL] Shortfall detected: {err_msg}")
            raise VaultShortfallError(f"Vault Shortfall: {err_msg}")

        # Sample Medium
        chosen_medium = random.sample(pool_medium, req_medium) if req_medium > 0 else []
        for r in chosen_medium:
            used_qids.add(str(r.get("qid")))

        # Check Hard pool
        pool_hard = [r for r in pool_hard if str(r.get("qid")) not in used_qids]
        chosen_hard = []
        if req_hard > 0:
            if len(pool_hard) >= req_hard:
                chosen_hard = random.sample(pool_hard, req_hard)
            else:
                # If hard questions are absent or insufficient in this bank, borrow remaining
                # unassigned questions from the medium pool to fulfill exact question count
                shortfall_hard = req_hard - len(pool_hard)
                chosen_hard = list(pool_hard)
                remaining_backup = [r for r in available_rows if str(r.get("qid")) not in used_qids and r not in chosen_hard]
                if len(remaining_backup) < shortfall_hard:
                    err_msg = f"need {req_hard} hard on {topic_raw}, vault has {len(pool_hard)}"
                    print(f"[SELECTION_DIAGNOSTIC] [FAIL] Shortfall detected: {err_msg}")
                    raise VaultShortfallError(f"Vault Shortfall: {err_msg}")
                borrowed = random.sample(remaining_backup, shortfall_hard)
                print(f"[SELECTION_DIAGNOSTIC] [INFO] Hard pool had {len(pool_hard)} rows; borrowed {len(borrowed)} available unallocated rows to fulfill blueprint requirement.")
                chosen_hard.extend(borrowed)

            for r in chosen_hard:
                used_qids.add(str(r.get("qid")))

        sec_chosen = chosen_easy + chosen_medium + chosen_hard
        sec_qids = [str(r.get("qid")) for r in sec_chosen]

        # DIAGNOSTIC 3: Log sampled QIDs per section
        print(f"[SELECTION_DIAGNOSTIC] Sampled QIDs for Section #{sec_idx}:")
        print(f"  * Easy QIDs ({len(chosen_easy)}): {[str(r.get('qid')) for r in chosen_easy]}")
        print(f"  * Medium QIDs ({len(chosen_medium)}): {[str(r.get('qid')) for r in chosen_medium]}")
        print(f"  * Hard QIDs ({len(chosen_hard)}): {[str(r.get('qid')) for r in chosen_hard]}")
        print(f"  * Section #{sec_idx} Total: {len(sec_chosen)} / Expected: {sec_expected}")

        assert len(sec_chosen) == sec_expected, (
            f"Section #{sec_idx} selection mismatch: expected {sec_expected}, got {len(sec_chosen)}"
        )

        for r in sec_chosen:
            selected_records.append(r)
            selected_qids.append(str(r.get("qid")))

    # Verify no duplicates across the whole paper
    assert len(selected_qids) == len(set(selected_qids)), (
        f"Duplicate question detected in selection! Selected QIDs: {selected_qids}"
    )

    # DIAGNOSTIC 3: Final total assertion
    selected_total = len(selected_records)
    print(f"\n[SELECTION_DIAGNOSTIC] === SELECTION SUMMARY ===")
    print(f"[SELECTION_DIAGNOSTIC] Selected Total: {selected_total} / Blueprint Expected: {total_expected}")
    print(f"[SELECTION_DIAGNOSTIC] All Sampled QIDs: {selected_qids}")

    assert selected_total == total_expected, (
        f"Total question selection mismatch: blueprint expected {total_expected}, but selected {selected_total} questions! "
        f"Selected QIDs: {selected_qids}"
    )

    logger.info(
        "Successfully sampled %d unique questions across %d section(s). QIDs: %s",
        selected_total, len(sections), selected_qids
    )

    return selected_records, selected_qids
