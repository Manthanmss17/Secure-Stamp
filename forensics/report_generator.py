"""
forensics/report_generator.py
Formats complete forensic investigation reports (JSON + downloadable HTML).
"""

import datetime
import html
import json
import os
from typing import Any, Dict, List, Optional


def _resolve_stored_print_timestamp(
    batch_rec: Optional[Dict[str, Any]],
    fp_rec: Optional[Dict[str, Any]],
    job_rec: Optional[Dict[str, Any]],
    attempts: Optional[List[Dict[str, Any]]],
) -> Optional[str]:
    """Resolves the actual recorded print timestamp from DB/attempts/audit log. Never invents one."""
    candidates: List[Optional[str]] = [
        (batch_rec or {}).get("completed_at"),
    ]
    for att in reversed(attempts or []):
        if isinstance(att, dict) and att.get("completed_at"):
            candidates.append(att.get("completed_at"))
            break
    candidates.append((job_rec or {}).get("completed_at"))

    # Optional local audit log lookup for PRINT_JOB_COMPLETED if DB completed_at was unavailable
    b_id = (batch_rec or {}).get("batch_id")
    j_id = (batch_rec or fp_rec or {}).get("job_id")
    if not any(candidates) and (b_id or j_id):
        audit_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "audit_log.jsonl")
        if os.path.exists(audit_path):
            try:
                with open(audit_path, "r", encoding="utf-8") as fh:
                    for raw_line in fh:
                        line = raw_line.strip()
                        if not line or "PRINT_JOB_COMPLETED" not in line:
                            continue
                        try:
                            ev = json.loads(line)
                        except Exception:
                            continue
                        if ev.get("event_type") != "PRINT_JOB_COMPLETED":
                            continue
                        det = ev.get("details") or {}
                        if (b_id and det.get("batch_id") == b_id) or (j_id and det.get("job_id") == j_id):
                            ts_ev = det.get("completed_at") or ev.get("timestamp")
                            if ts_ev:
                                candidates.append(ts_ev)
            except Exception:
                pass

    candidates.extend([
        (batch_rec or {}).get("submitted_at"),
        (fp_rec or {}).get("created_at"),
        (job_rec or {}).get("created_at"),
    ])
    for att in reversed(attempts or []):
        if isinstance(att, dict) and att.get("started_at"):
            candidates.append(att.get("started_at"))
            break

    for c in candidates:
        if c and str(c).strip():
            return str(c).strip()
    return None


def _get_asia_tz() -> datetime.tzinfo:
    try:
        from zoneinfo import ZoneInfo
        return ZoneInfo("Asia/Kolkata")
    except Exception:
        return datetime.timezone(datetime.timedelta(hours=5, minutes=30), name="IST")


def _format_stored_print_datetime(raw_ts: Optional[str]) -> Dict[str, Any]:
    """Converts a stored print timestamp into readable date & HH:MM:SS Asia/Kolkata (IST) time."""
    if not raw_ts or not str(raw_ts).strip():
        return {"print_timestamp": None, "print_date": "Not Available", "print_time": "Not Available"}
    s = str(raw_ts).strip()
    try:
        iso_s = f"{s[:-1]}+00:00" if s.endswith("Z") else s
        dt = datetime.datetime.fromisoformat(iso_s)
    except Exception:
        return {"print_timestamp": None, "print_date": "Not Available", "print_time": "Not Available"}

    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    dt_asia = dt.astimezone(_get_asia_tz())
    print_date = f"{dt_asia.day} {dt_asia.strftime('%B %Y')}"
    print_time = f"{dt_asia.strftime('%H:%M:%S')} IST"

    return {
        "print_timestamp": s,
        "print_date": print_date,
        "print_time": print_time,
    }


def build_investigation_report(
    investigation_id: str,
    created_at: str,
    upload_info: Dict[str, Any],
    storage_reference: str,
    page_count: int,
    quality_summary: List[Dict[str, Any]],
    qr_res: Dict[str, Any],
    geo_res: Dict[str, Any],
    text_res: Dict[str, Any],
    qr_auth: Dict[str, Any],
    geo_auth: Dict[str, Any],
    batch_match: Dict[str, Any],
    verification_status: str,
    confidence_score: float,
    score_breakdown: List[Dict[str, Any]],
    investigator_id: str,
    page_geo_res: Optional[Dict[str, Any]] = None,
    q_geo_res: Optional[Dict[str, Any]] = None,
    q_geo_auth: Optional[Dict[str, Any]] = None,
    q_img_res: Optional[Dict[str, Any]] = None,
    q_img_auth: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    page_geo_res = page_geo_res or geo_res
    q_geo_res = q_geo_res or {"status": "FAILED", "matches": []}
    q_geo_auth = q_geo_auth or {"authenticated": False, "authenticated_questions": []}
    q_img_res = q_img_res or {"status": "FAILED", "recovered_count": 0}
    q_img_auth = q_img_auth or {"authenticated": False, "authenticated_questions": []}

    primary = batch_match.get("primary_match")
    fp_rec = primary.get("fingerprint") if primary else None
    batch_rec = primary.get("batch") if primary else None
    job_rec = primary.get("job") if primary else None
    matched_questions = (
        batch_match.get("matched_questions")
        or q_geo_auth.get("authenticated_questions")
        or q_img_auth.get("authenticated_questions")
        or []
    )

    is_pdf = (upload_info.get("file_type") == "pdf")
    pdf_hash_match: Optional[bool] = None
    if is_pdf and fp_rec and fp_rec.get("pdf_sha256"):
        pdf_hash_match = (upload_info.get("sha256") == fp_rec.get("pdf_sha256"))

    if not is_pdf:
        pdf_hash_status = "NOT_VERIFIABLE_FROM_RASTER_EVIDENCE"
    elif pdf_hash_match is True:
        pdf_hash_status = "MATCH"
    elif pdf_hash_match is False:
        pdf_hash_status = "MISMATCH"
    else:
        pdf_hash_status = "NOT_AVAILABLE"

    # Infer cropped partial-region status vs recoverable/failed states accurately
    p0_q = quality_summary[0] if quality_summary else {}
    p0_w = int(p0_q.get("width_px") or 0)
    p0_h = int(p0_q.get("height_px") or 0)
    looks_like_strip_crop = bool(p0_w > 0 and p0_h > 0 and p0_h < 0.65 * p0_w and not is_pdf)

    qr_state = (
        "VERIFIED" if qr_auth.get("authenticated")
        else ("FAILED" if (qr_auth.get("tampered") or qr_auth.get("revoked") or qr_res.get("status") == "PARTIAL")
              else ("NOT_PRESENT" if looks_like_strip_crop else ("NOT_RECOVERABLE" if "unreadable" in str(qr_res.get("error") or "").lower() else "FAILED")))
    )
    q_geo_state = (
        "VERIFIED" if q_geo_auth.get("authenticated")
        else ("FAILED" if (q_geo_auth.get("tampered") or q_geo_auth.get("revoked")) else "NOT_RECOVERABLE")
    )
    q_img_state = (
        "VERIFIED" if q_img_auth.get("authenticated")
        else ("FAILED" if (q_img_auth.get("tampered") or q_img_auth.get("revoked")) else "NOT_RECOVERABLE")
    )
    pb_diag = str(
        page_geo_res.get("page_border_diagnosis")
        or ("BORDER_VERIFIED" if geo_auth.get("authenticated")
            else ("BORDER_DETECTED_DECODE_FAILED" if bool(page_geo_res.get("border_detected"))
                  else ("BORDER_CROPPED_OUT" if looks_like_strip_crop else "BORDER_ABSENT_OR_UNWATERMARKED")))
    )
    if geo_auth.get("authenticated"):
        page_geo_state = "VERIFIED"
    elif geo_auth.get("tampered") or geo_auth.get("revoked") or pb_diag == "BORDER_DETECTED_DECODE_FAILED":
        page_geo_state = "FAILED"
    else:
        page_geo_state = "NOT_PRESENT"
    ws_info = text_res.get("word_spacing") or {}
    ls_info = text_res.get("line_spacing") or {}
    text_state = text_res.get("layer_state") or (
        "VERIFIED" if text_res.get("status") == "SUCCESS"
        else ("NOT_ENABLED" if text_res.get("status") == "SKIPPED" else "NOT_RECOVERABLE")
    )
    ws_state = ws_info.get("state") or text_state
    ls_state = ls_info.get("state") or text_state
    text_hmac_ok = bool(
        (ws_state == "VERIFIED" or ls_state == "VERIFIED")
        and primary is not None
    )
    prep_ops: List[str] = []
    for qs in quality_summary:
        for st in (qs.get("steps") or []):
            if st not in prep_ops:
                prep_ops.append(st)

    ecc_tel = (
        (q_geo_res.get("ecc_telemetry") if q_geo_res.get("status") == "SUCCESS" else None)
        or page_geo_res.get("ecc_telemetry")
        or geo_res.get("ecc_telemetry")
        or {}
    )
    layers_succeeded: List[str] = []
    layers_failed: List[str] = []
    for lname, lres in (
        ("qr", qr_res),
        ("page_geometric", page_geo_res),
        ("question_geometric", q_geo_res),
        ("question_image", q_img_res),
        ("text", text_res),
    ):
        if lres.get("status") == "SUCCESS":
            layers_succeeded.append(lname)
        elif lres.get("status") != "SKIPPED":
            layers_failed.append(lname)

    limitations: List[str] = [
        "A batch/question fingerprint identifies the registered printing batch, examination, and specific question slot; it does not prove which individual physical copy leaked or who personally leaked it."
    ]
    if verification_status == "PROBABLE_MATCH":
        limitations.append("Primary Layer 1 QR was absent or unrecovered; attribution rests on Layer 2 Geometric watermark + constant-time registry HMAC verification.")
    elif verification_status == "MULTIPLE_CANDIDATES":
        limitations.append("Independent extraction layers or spliced questions returned conflicting batch/fingerprint identities. Manual forensic review is required.")
    elif verification_status == "INVALID_OR_TAMPERED":
        limitations.append("Extracted payload failed HMAC-SHA256 authentication, mismatched registry, or referenced a revoked/invalid fingerprint.")
    elif verification_status == "UNIDENTIFIED":
        limitations.append("Insufficient verified QR or geometric watermark evidence recovered from the uploaded artifact.")

    original_batch_section: Optional[Dict[str, Any]] = None
    if primary:
        original_batch_section = {
            "exam_title": (job_rec or {}).get("exam_title") or "Unknown",
            "topics": (job_rec or {}).get("topics") or [],
            "subject": ", ".join((job_rec or {}).get("topics") or []) or "Unknown",
            "job_id": (batch_rec or fp_rec or {}).get("job_id"),
            "batch_id": (batch_rec or {}).get("batch_id"),
            "fingerprint_id": (fp_rec or {}).get("fingerprint_id"),
            "printer_id": (batch_rec or {}).get("printer_id") or None,
            "operator_id": (batch_rec or {}).get("operator_id") or (job_rec or {}).get("assigned_operator") or None,
            "original_batch_timestamp": (batch_rec or {}).get("submitted_at") or (fp_rec or {}).get("created_at"),
            "completed_at": (batch_rec or {}).get("completed_at"),
            "copies_requested": (batch_rec or {}).get("copies_requested"),
            "copies_confirmed": (batch_rec or {}).get("copies_confirmed"),
            "attempt_count": (batch_rec or {}).get("attempt_count"),
            "printing_status": (batch_rec or {}).get("batch_status"),
            "job_status": (job_rec or {}).get("status"),
            "attempts": primary.get("attempts") or [],
        }

    eff_geo_status = "SUCCESS" if (page_geo_res.get("status") == "SUCCESS" or q_geo_res.get("status") == "SUCCESS" or q_img_res.get("status") == "SUCCESS") else "FAILED"
    eff_geo_hmac = bool(geo_auth.get("authenticated") or q_geo_auth.get("authenticated") or q_img_auth.get("authenticated"))

    # Consolidated user-facing final attribution (truthful status; never promote PROBABLE_MATCH to VERIFIED)
    is_attributed = bool(
        primary is not None
        and not batch_match.get("conflict")
        and verification_status in ("VERIFIED", "PROBABLE_MATCH")
        and (bool(qr_auth.get("authenticated")) or eff_geo_hmac or text_hmac_ok)
    )
    if is_attributed:
        dedup_qs: List[Dict[str, Any]] = []
        seen_q_keys: set = set()
        for q_item in matched_questions:
            if not isinstance(q_item, dict):
                continue
            q_key = str(
                q_item.get("question_fingerprint_id")
                or q_item.get("question_id")
                or q_item.get("question_label")
                or ""
            ).strip()
            if not q_key or q_key in seen_q_keys:
                continue
            seen_q_keys.add(q_key)
            q_entry: Dict[str, Any] = {}
            if q_item.get("question_label"):
                q_entry["question_label"] = str(q_item["question_label"])
            if q_item.get("question_id"):
                q_entry["question_id"] = str(q_item["question_id"])
            if q_item.get("question_fingerprint_id"):
                q_entry["question_fingerprint_id"] = str(q_item["question_fingerprint_id"])
            if q_item.get("printer_id"):
                q_entry["printer_id"] = str(q_item["printer_id"])
            if q_entry:
                dedup_qs.append(q_entry)

        attr_exam_id = (job_rec or {}).get("job_id") or (batch_rec or fp_rec or {}).get("job_id") or None
        raw_title = str((job_rec or {}).get("exam_title") or "").strip()
        attr_exam_title = raw_title if raw_title and raw_title != "Unknown" else None
        raw_subj = ", ".join(str(t) for t in ((job_rec or {}).get("topics") or []) if t).strip()
        attr_subject = raw_subj if raw_subj and raw_subj != "Unknown" else None
        attr_batch_id = (batch_rec or {}).get("batch_id") or (fp_rec or {}).get("batch_id") or None
        attr_fp_id = (fp_rec or {}).get("fingerprint_id") or None
        attr_printer_id = (
            (batch_rec or {}).get("printer_id")
            or next((q.get("printer_id") for q in dedup_qs if q.get("printer_id")), None)
            or None
        )
        raw_print_ts = _resolve_stored_print_timestamp(batch_rec, fp_rec, job_rec, primary.get("attempts") if primary else None)
        fmt_print_dt = _format_stored_print_datetime(raw_print_ts)
        human_review_notice = (
            "INDICATIVE FORENSIC EVIDENCE ONLY — HUMAN REVIEW REQUIRED BEFORE ATTRIBUTION"
        )
        final_attribution: Dict[str, Any] = {
            "attributed": True,
            "status": verification_status,
            "message": (
                "VERIFIED (Human Review Required)"
                if verification_status == "VERIFIED"
                else f"{verification_status} (Indicative Only — Human Review Required)"
            ),
            "human_review_required": True,
            "notice": human_review_notice,
            "exam_id": attr_exam_id,
            "exam_title": attr_exam_title,
            "subject": attr_subject,
            "batch_id": attr_batch_id,
            "printer_id": attr_printer_id,
            "fingerprint_id": attr_fp_id,
            "print_timestamp": fmt_print_dt["print_timestamp"],
            "print_date": fmt_print_dt["print_date"],
            "print_time": fmt_print_dt["print_time"],
            "identified_questions": dedup_qs,
        }
    else:
        human_review_notice = (
            "INDICATIVE FORENSIC EVIDENCE ONLY — HUMAN REVIEW REQUIRED BEFORE ATTRIBUTION"
        )
        final_attribution = {
            "attributed": False,
            "status": verification_status if verification_status in ("INVALID_OR_TAMPERED", "INCONCLUSIVE") else "UNIDENTIFIED",
            "message": "Unable to establish reliable attribution.",
            "human_review_required": True,
            "notice": human_review_notice,
            "exam_id": None,
            "exam_title": None,
            "subject": None,
            "batch_id": None,
            "printer_id": None,
            "fingerprint_id": None,
            "print_timestamp": None,
            "print_date": "Not Available",
            "print_time": "Not Available",
            "identified_questions": [],
        }

    return {
        "investigation_id": investigation_id,
        "investigator_id": investigator_id,
        "verification_status": verification_status,
        "human_review_required": True,
        "notice": human_review_notice,
        "final_attribution": final_attribution,
        "confidence_score": round(float(confidence_score), 4),
        "score_breakdown": score_breakdown,
        "uploaded_document": {
            "filename": upload_info.get("safe_filename"),
            "file_type": upload_info.get("file_type"),
            "evidence_type": "PDF" if is_pdf else "RASTER_IMAGE",
            "preprocessing_operations": prep_ops,
            "size_bytes": upload_info.get("size_bytes"),
            "uploaded_sha256": upload_info.get("sha256"),
            "storage_reference": storage_reference,
            "page_count": page_count,
            "upload_timestamp": created_at,
            "processing_status": "COMPLETED",
            "image_quality": quality_summary,
        },
        "fingerprint_extraction": {
            "fingerprint_id": (fp_rec or {}).get("fingerprint_id") or qr_auth.get("fingerprint_id") or geo_auth.get("fingerprint_id") or q_geo_auth.get("fingerprint_id") or q_img_auth.get("fingerprint_id"),
            "batch_id": (batch_rec or {}).get("batch_id") or qr_auth.get("batch_id") or geo_auth.get("batch_id") or q_geo_auth.get("batch_id") or q_img_auth.get("batch_id"),
            "qr_status": qr_res.get("status"),
            "qr_state": qr_state,
            "qr_method": qr_res.get("method"),
            "qr_hmac_verified": bool(qr_auth.get("authenticated")),
            "page_geometric_status": page_geo_res.get("status"),
            "page_geometric_state": page_geo_state,
            "page_geometric_method": page_geo_res.get("method"),
            "page_geometric_hmac_verified": bool(geo_auth.get("authenticated")),
            "page_border_diagnosis": pb_diag,
            "question_geometric_status": q_geo_res.get("status"),
            "question_geometric_state": q_geo_state,
            "question_geometric_method": q_geo_res.get("method"),
            "question_hmac_verified": bool(q_geo_auth.get("authenticated")),
            "question_image_status": q_img_res.get("status"),
            "question_image_state": q_img_state,
            "question_image_method": q_img_res.get("method"),
            "question_image_hmac_verified": bool(q_img_auth.get("authenticated")),
            "question_image_recovered_count": len(q_img_auth.get("authenticated_questions") or []),
            "matched_questions": matched_questions,
            "geometric_status": eff_geo_status,
            "geometric_method": (
                q_geo_res.get("method")
                if q_geo_res.get("status") == "SUCCESS"
                else (q_img_res.get("method") if q_img_res.get("status") == "SUCCESS" else page_geo_res.get("method"))
            ),
            "geometric_hmac_verified": eff_geo_hmac,
            "error_correction_status": "OK" if ecc_tel.get("ok") else (ecc_tel.get("error") or "FAILED"),
            "ecc_errors_corrected": ecc_tel.get("errors_corrected", 0),
            "text_status": text_res.get("status"),
            "text_state": text_state,
            "text_reason": text_res.get("reason"),
            "text_word_spacing_state": ws_state,
            "text_word_spacing_reason": ws_info.get("reason"),
            "text_word_spacing_bits_matched": f"{ws_info.get('bits_matched', 0)}/{ws_info.get('bits_total', 0)}",
            "text_line_spacing_state": ls_state,
            "text_line_spacing_reason": ls_info.get("reason"),
            "text_line_spacing_bits_matched": f"{ls_info.get('bits_matched', 0)}/{ls_info.get('bits_total', 0)}",
            "hmac_verification_status": (
                "VERIFIED" if (qr_auth.get("authenticated") or eff_geo_hmac or text_hmac_ok)
                else ("FAILED" if (qr_auth.get("tampered") or geo_auth.get("tampered") or q_geo_auth.get("tampered") or q_img_auth.get("tampered")) else "NOT_AVAILABLE")
            ),
            "registered_pdf_sha256": (fp_rec or {}).get("pdf_sha256") or None,
            "pdf_hash_comparison": pdf_hash_match,
            "pdf_hash_status": pdf_hash_status,
            "layer_states": {
                "qr": qr_state,
                "page_geometric": page_geo_state,
                "question_geometric": q_geo_state,
                "question_image": q_img_state,
                "text": text_state,
                "text_word_spacing": ws_state,
                "text_line_spacing": ls_state,
                "hmac": (
                    "VERIFIED" if (qr_auth.get("authenticated") or eff_geo_hmac or text_hmac_ok)
                    else ("FAILED" if (qr_auth.get("tampered") or geo_auth.get("tampered") or q_geo_auth.get("tampered") or q_img_auth.get("tampered")) else "NOT_AVAILABLE")
                ),
                "pdf_sha256": pdf_hash_status,
            },
        },
        "matched_questions": matched_questions,
        "original_batch": original_batch_section,
        "candidate_matches": [
            {
                "batch_id": (c.get("batch") or {}).get("batch_id"),
                "fingerprint_id": (c.get("fingerprint") or {}).get("fingerprint_id"),
                "job_id": (c.get("batch") or c.get("fingerprint") or {}).get("job_id"),
                "exam_title": (c.get("job") or {}).get("exam_title"),
            }
            for c in (batch_match.get("candidates") or [])
        ],
        "evidence_summary": {
            "layers_succeeded": layers_succeeded,
            "layers_failed": layers_failed,
            "layers_agree": bool(batch_match.get("agreement")),
            "conflict_detected": bool(batch_match.get("conflict")),
            "qr_auth_reason": qr_auth.get("reason"),
            "geometric_auth_reason": (
                q_geo_auth.get("reason")
                if q_geo_auth.get("authenticated") or q_geo_auth.get("tampered") or q_geo_auth.get("revoked")
                else geo_auth.get("reason")
            ),
            "page_geometric_auth_reason": (
                geo_auth.get("reason")
                if (geo_auth.get("authenticated") or geo_auth.get("tampered") or geo_auth.get("revoked"))
                else (page_geo_res.get("error") or geo_auth.get("reason"))
            ),
            "question_geometric_auth_reason": q_geo_auth.get("reason"),
            "question_image_auth_reason": (
                q_img_auth.get("reason")
                if (q_img_auth.get("authenticated") or q_img_auth.get("tampered") or q_img_auth.get("revoked"))
                else (q_img_res.get("error") or q_img_auth.get("reason"))
            ),
            "limitations": limitations,
        },
    }


def render_report_html(report_payload: Dict[str, Any]) -> str:
    """Renders a clean standalone downloadable HTML forensic report."""
    esc = lambda v: html.escape(str(v if v is not None else "N/A"))
    doc = report_payload.get("uploaded_document") or {}
    ext = report_payload.get("fingerprint_extraction") or {}
    batch = report_payload.get("original_batch") or {}
    ev = report_payload.get("evidence_summary") or {}

    status = report_payload.get("verification_status", "UNIDENTIFIED")
    score = report_payload.get("confidence_score", 0.0)
    raw_json = html.escape(json.dumps(report_payload, indent=2, sort_keys=True))

    matched_qs = ext.get("matched_questions") or report_payload.get("matched_questions") or []
    matched_qs_summary = ", ".join(
        f"{q.get('question_label') or q.get('question_id') or '?'} ({q.get('question_id') or '?'})"
        for q in matched_qs
    ) or "None"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>SecureStamp Forensic Investigation Report - {esc(report_payload.get('investigation_id'))}</title>
  <style>
    body {{ font-family: Segoe UI, Arial, sans-serif; margin: 28px; color: #0f172a; background: #f8fafc; }}
    .card {{ background: #fff; border: 1px solid #cbd5e1; border-radius: 10px; padding: 18px; margin-bottom: 16px; }}
    h1 {{ margin: 0 0 6px; font-size: 20px; }}
    h2 {{ margin: 0 0 10px; font-size: 15px; color: #1e3a8a; border-bottom: 1px solid #e2e8f0; padding-bottom: 6px; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
    td {{ padding: 6px 8px; border-bottom: 1px solid #f1f5f9; vertical-align: top; }}
    td.k {{ width: 220px; font-weight: 700; color: #334155; }}
    .badge {{ display: inline-block; padding: 4px 10px; border-radius: 999px; font-weight: 800; font-size: 12px; background: #e0f2fe; color: #0369a1; }}
    pre {{ background: #0f172a; color: #e2e8f0; padding: 12px; border-radius: 8px; font-size: 11.5px; overflow-x: auto; }}
  </style>
</head>
<body>
  <div class="card">
    <h1>SecureStamp Forensic Backtracking Report</h1>
    <div>Investigation ID: <strong>{esc(report_payload.get('investigation_id'))}</strong> &middot;
         Status: <span class="badge">{esc(status)}</span> &middot;
         Evidence Score: <strong>{esc(score)}</strong></div>
    <div style="margin-top:10px;padding:10px 12px;border:1px solid #f59e0b;background:#fffbeb;color:#92400e;border-radius:6px;font-weight:600;">
      INDICATIVE FORENSIC EVIDENCE ONLY &mdash; HUMAN REVIEW REQUIRED BEFORE ANY ATTRIBUTION OR ACTION.
    </div>
  </div>
  <div class="card">
    <h2>Uploaded Document Details</h2>
    <table>
      <tr><td class="k">Filename</td><td>{esc(doc.get('filename'))} ({esc(doc.get('evidence_type') or 'RASTER_IMAGE')})</td></tr>
      <tr><td class="k">File Type / Pages</td><td>{esc(doc.get('file_type'))} / {esc(doc.get('page_count'))} page(s)</td></tr>
      <tr><td class="k">Preprocessing Applied</td><td>{esc(', '.join(doc.get('preprocessing_operations') or ['none']))}</td></tr>
      <tr><td class="k">Upload Timestamp</td><td>{esc(doc.get('upload_timestamp'))}</td></tr>
      <tr><td class="k">Storage Reference</td><td>{esc(doc.get('storage_reference'))}</td></tr>
      <tr><td class="k">Uploaded SHA-256</td><td><code>{esc(doc.get('uploaded_sha256'))}</code></td></tr>
    </table>
  </div>
  <div class="card">
    <h2>Fingerprint Extraction &amp; Authentication</h2>
    <table>
      <tr><td class="k">Fingerprint ID</td><td><code>{esc(ext.get('fingerprint_id'))}</code></td></tr>
      <tr><td class="k">Batch ID</td><td><code>{esc(ext.get('batch_id'))}</code></td></tr>
      <tr><td class="k">QR Extraction (Layer 1)</td><td>{esc(ext.get('qr_state') or ext.get('qr_status'))} (HMAC Verified: {esc(ext.get('qr_hmac_verified'))}) &mdash; {esc(ev.get('qr_auth_reason'))}</td></tr>
      <tr><td class="k">Page Geometric (Layer 1)</td><td>{esc(ext.get('page_geometric_state') or ext.get('page_geometric_status'))} (HMAC Verified: {esc(ext.get('page_geometric_hmac_verified'))}) &mdash; {esc(ev.get('page_geometric_auth_reason'))}</td></tr>
      <tr><td class="k">Question Geometric (Layer 2A)</td><td>{esc(ext.get('question_geometric_state') or ext.get('question_geometric_status'))} (HMAC Verified: {esc(ext.get('question_hmac_verified'))}, Matched Questions: {esc(matched_qs_summary)})</td></tr>
      <tr><td class="k">Robust Image Fingerprint (Layer 2B)</td><td>{esc(ext.get('question_image_state') or ext.get('question_image_status'))} (HMAC Verified: {esc(ext.get('question_image_hmac_verified'))}, Recovered: {esc(ext.get('question_image_recovered_count', 0))}) &mdash; {esc(ev.get('question_image_auth_reason'))}</td></tr>
      <tr><td class="k">ECC / Errors Corrected</td><td>{esc(ext.get('error_correction_status'))} / {esc(ext.get('ecc_errors_corrected'))}</td></tr>
      <tr><td class="k">Text Word Spacing (Layer 3A)</td><td>{esc(ext.get('text_word_spacing_state') or ext.get('text_state'))} ({esc(ext.get('text_word_spacing_reason'))})</td></tr>
      <tr><td class="k">Text Line Spacing (Layer 3B)</td><td>{esc(ext.get('text_line_spacing_state') or ext.get('text_state'))} ({esc(ext.get('text_line_spacing_reason'))})</td></tr>
      <tr><td class="k">PDF Hash Status</td><td>{esc(ext.get('pdf_hash_status') or ext.get('pdf_hash_comparison'))}</td></tr>
    </table>
  </div>
  <div class="card">
    <h2>Original Registered Print Batch</h2>
    <table>
      <tr><td class="k">Exam Title</td><td>{esc(batch.get('exam_title'))}</td></tr>
      <tr><td class="k">Subject / Topics</td><td>{esc(batch.get('subject'))}</td></tr>
      <tr><td class="k">Job ID</td><td>{esc(batch.get('job_id'))}</td></tr>
      <tr><td class="k">Operator / Printer</td><td>{esc(batch.get('operator_id'))} / {esc(batch.get('printer_id'))}</td></tr>
      <tr><td class="k">Batch Timestamp</td><td>{esc(batch.get('original_batch_timestamp'))}</td></tr>
      <tr><td class="k">Copies (Req / Conf)</td><td>{esc(batch.get('copies_requested'))} / {esc(batch.get('copies_confirmed'))} (Attempts: {esc(batch.get('attempt_count'))})</td></tr>
      <tr><td class="k">Printing Status</td><td>{esc(batch.get('printing_status'))}</td></tr>
    </table>
  </div>
  <div class="card">
    <h2>Evidence Summary &amp; Limitations</h2>
    <p>Layers succeeded: <strong>{esc(', '.join(ev.get('layers_succeeded') or ['none']))}</strong> | Layers agree: <strong>{esc(ev.get('layers_agree'))}</strong></p>
    <ul>{"".join(f"<li>{esc(item)}</li>" for item in (ev.get('limitations') or []))}</ul>
  </div>
  <div class="card">
    <h2>Raw Canonical Evidence JSON</h2>
    <pre>{raw_json}</pre>
  </div>
</body>
</html>"""
