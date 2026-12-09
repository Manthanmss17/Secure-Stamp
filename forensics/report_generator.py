"""
forensics/report_generator.py
Formats complete forensic investigation reports (JSON + downloadable HTML).
"""

import html
import json
from typing import Any, Dict, List, Optional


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
) -> Dict[str, Any]:
    primary = batch_match.get("primary_match")
    fp_rec = primary.get("fingerprint") if primary else None
    batch_rec = primary.get("batch") if primary else None
    job_rec = primary.get("job") if primary else None

    pdf_hash_match: Optional[bool] = None
    if upload_info.get("file_type") == "pdf" and fp_rec and fp_rec.get("pdf_sha256"):
        pdf_hash_match = (upload_info.get("sha256") == fp_rec.get("pdf_sha256"))

    ecc_tel = geo_res.get("ecc_telemetry") or {}
    layers_succeeded: List[str] = []
    layers_failed: List[str] = []
    for lname, lres in (("qr", qr_res), ("geometric", geo_res), ("text", text_res)):
        if lres.get("status") == "SUCCESS":
            layers_succeeded.append(lname)
        elif lres.get("status") != "SKIPPED":
            layers_failed.append(lname)

    limitations: List[str] = [
        "A batch fingerprint identifies the registered printing batch and job context; it does not prove which individual physical copy leaked or who personally leaked it."
    ]
    if verification_status == "PROBABLE_MATCH":
        limitations.append("Primary QR layer did not authenticate; attribution rests on secondary Layer 2 geometric watermark + registry HMAC prefix.")
    elif verification_status == "MULTIPLE_CANDIDATES":
        limitations.append("Independent extraction layers returned conflicting batch/fingerprint identities. Manual forensic review is required.")
    elif verification_status == "INVALID_OR_TAMPERED":
        limitations.append("Extracted payload failed HMAC-SHA256 authentication, mismatched registry, or referenced a revoked/invalid fingerprint.")
    elif verification_status == "UNIDENTIFIED":
        limitations.append("Neither QR nor geometric watermark could be reliably decoded from the uploaded artifact.")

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

    return {
        "investigation_id": investigation_id,
        "investigator_id": investigator_id,
        "verification_status": verification_status,
        "confidence_score": round(float(confidence_score), 4),
        "score_breakdown": score_breakdown,
        "uploaded_document": {
            "filename": upload_info.get("safe_filename"),
            "file_type": upload_info.get("file_type"),
            "size_bytes": upload_info.get("size_bytes"),
            "uploaded_sha256": upload_info.get("sha256"),
            "storage_reference": storage_reference,
            "page_count": page_count,
            "upload_timestamp": created_at,
            "processing_status": "COMPLETED",
            "image_quality": quality_summary,
        },
        "fingerprint_extraction": {
            "fingerprint_id": (fp_rec or {}).get("fingerprint_id") or qr_auth.get("fingerprint_id") or geo_auth.get("fingerprint_id"),
            "batch_id": (batch_rec or {}).get("batch_id") or qr_auth.get("batch_id") or geo_auth.get("batch_id"),
            "qr_status": qr_res.get("status"),
            "qr_method": qr_res.get("method"),
            "qr_hmac_verified": bool(qr_auth.get("authenticated")),
            "geometric_status": geo_res.get("status"),
            "geometric_method": geo_res.get("method"),
            "geometric_hmac_verified": bool(geo_auth.get("authenticated")),
            "error_correction_status": "OK" if ecc_tel.get("ok") else (ecc_tel.get("error") or "FAILED"),
            "ecc_errors_corrected": ecc_tel.get("errors_corrected", 0),
            "text_status": text_res.get("status"),
            "text_reason": text_res.get("reason"),
            "hmac_verification_status": (
                "VERIFIED" if (qr_auth.get("authenticated") or geo_auth.get("authenticated"))
                else ("FAILED" if (qr_auth.get("tampered") or geo_auth.get("tampered")) else "NOT_AVAILABLE")
            ),
            "registered_pdf_sha256": (fp_rec or {}).get("pdf_sha256") or None,
            "pdf_hash_comparison": pdf_hash_match,
        },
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
            "geometric_auth_reason": geo_auth.get("reason"),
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
  </div>
  <div class="card">
    <h2>Uploaded Document Details</h2>
    <table>
      <tr><td class="k">Filename</td><td>{esc(doc.get('filename'))}</td></tr>
      <tr><td class="k">File Type / Pages</td><td>{esc(doc.get('file_type'))} / {esc(doc.get('page_count'))} page(s)</td></tr>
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
      <tr><td class="k">QR Extraction</td><td>{esc(ext.get('qr_status'))} (HMAC Verified: {esc(ext.get('qr_hmac_verified'))})</td></tr>
      <tr><td class="k">Geometric Watermark</td><td>{esc(ext.get('geometric_status'))} (ECC: {esc(ext.get('error_correction_status'))}, Errors Corrected: {esc(ext.get('ecc_errors_corrected'))})</td></tr>
      <tr><td class="k">Text Watermark</td><td>{esc(ext.get('text_status'))} ({esc(ext.get('text_reason'))})</td></tr>
      <tr><td class="k">PDF Hash Match</td><td>{esc(ext.get('pdf_hash_comparison'))}</td></tr>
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
