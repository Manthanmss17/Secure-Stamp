"""
forensics/batch_matcher.py
Cross-layer batch identification & conflict detection between authenticated
QR, Page-Level Geometric, Question-Level Geometric (Layer 2A), and
Question-Level Robust Image (Layer 2B) identities.
"""

from typing import Any, Dict, List, Optional

from fingerprinting.fingerprint_registry import DEFAULT_DB_PATH, get_batch_with_job_details


def _merge_authenticated_questions(
    q_geo_auth: Dict[str, Any],
    q_img_auth: Dict[str, Any],
) -> List[Dict[str, Any]]:
    """Deduplicates authenticated question hits across Layer 2A (QGEO) and Layer 2B (QIMG)."""
    merged: List[Dict[str, Any]] = []
    by_qfp: Dict[str, Dict[str, Any]] = {}

    for src_name, auth_dict in (("question_geometric", q_geo_auth), ("question_image", q_img_auth)):
        for item in (auth_dict.get("authenticated_questions") or []):
            qfp_id = str(item.get("question_fingerprint_id") or "")
            if not qfp_id:
                continue
            if qfp_id in by_qfp:
                layers = by_qfp[qfp_id].setdefault("source_layers", [])
                if src_name not in layers:
                    layers.append(src_name)
                continue
            entry = dict(item)
            entry["source_layers"] = [src_name]
            by_qfp[qfp_id] = entry
            merged.append(entry)

    return merged


def match_batch_from_evidence(
    qr_auth: Dict[str, Any],
    geo_auth: Dict[str, Any],
    q_geo_auth: Optional[Dict[str, Any]] = None,
    q_img_auth: Optional[Dict[str, Any]] = None,
    db_path: str = DEFAULT_DB_PATH,
) -> Dict[str, Any]:
    """
    Cross-checks authenticated Layer 1 (QR + Page Geometric) and Layer 2
    (Question-Level Geometric + Question-Level Image) identities and retrieves batch context.
    """
    q_geo_auth = q_geo_auth or {}
    q_img_auth = q_img_auth or {}
    qr_ok = bool(qr_auth.get("authenticated"))
    geo_ok = bool(geo_auth.get("authenticated"))
    q_ok = bool(q_geo_auth.get("authenticated"))
    q_img_ok = bool(q_img_auth.get("authenticated"))

    merged_questions = _merge_authenticated_questions(q_geo_auth, q_img_auth)

    auth_fp_ids: List[str] = []
    if qr_ok and qr_auth.get("fingerprint_id"):
        auth_fp_ids.append(str(qr_auth["fingerprint_id"]))
    if geo_ok and geo_auth.get("fingerprint_id"):
        auth_fp_ids.append(str(geo_auth["fingerprint_id"]))
    for qm in merged_questions:
        dfp = qm.get("document_fingerprint_id")
        if dfp:
            auth_fp_ids.append(str(dfp))

    unique_fp_ids: List[str] = []
    for fid in auth_fp_ids:
        if fid not in unique_fp_ids:
            unique_fp_ids.append(fid)

    if len(unique_fp_ids) > 1:
        cands = [
            get_batch_with_job_details(fingerprint_id=fid, db_path=db_path)
            for fid in unique_fp_ids
        ]
        return {
            "agreement": False,
            "conflict": True,
            "candidates": [c for c in cands if c is not None],
            "primary_match": None,
            "matched_questions": merged_questions,
        }

    if not unique_fp_ids:
        return {
            "agreement": False,
            "conflict": False,
            "candidates": [],
            "primary_match": None,
            "matched_questions": [],
        }

    target_fp = unique_fp_ids[0]
    matched = get_batch_with_job_details(fingerprint_id=target_fp, db_path=db_path)
    active_layer_count = sum(1 for flag in (qr_ok, geo_ok, q_ok, q_img_ok) if flag)
    return {
        "agreement": active_layer_count >= 2,
        "conflict": False,
        "candidates": [matched] if matched else [],
        "primary_match": matched,
        "matched_questions": merged_questions,
    }
