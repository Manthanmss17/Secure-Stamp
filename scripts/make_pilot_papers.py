"""Generate synthetic, non-exam pilot question papers with unique canary markers.

Generates three non-sensitive sample files for internal pilot testing:
1. ``pilot_paper_01_vector.pdf`` (vector text PDF)
2. ``pilot_paper_02_structured.docx`` (Microsoft Word DOCX)
3. ``pilot_paper_03_scanned.pdf`` (rasterized image-only PDF with zero text layer)

Also writes a valid non-preset ``pattern_schema`` blueprint JSON and a
``pilot_manifest.json`` file documenting expected question counts, vault target,
and generated ``CANARY_PILOT_<hex>`` strings for post-run residue sweeps.
"""

from __future__ import annotations

import argparse
import copy
import io
import json
import secrets
import sys
from pathlib import Path
from typing import Any, Dict, List

import docx
import pymupdf
from PIL import Image, ImageDraw, ImageFont

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))


def _build_dummy_questions(kind_label: str, canary: str, subject: str) -> List[str]:
    """Return 4 strictly fictional, non-exam, distinct sample questions per format."""
    if kind_label == "Vector PDF":
        return [
            f"Q.1 Explain how an append-only hash chain detects reordering of sample log entries ({canary}). (5 Marks) CO1",
            f"Q.2 Compare symmetric AES-GCM sealing and ML-KEM-768 key encapsulation in {subject} widgets ({canary}). (5 Marks) CO2",
            f"Q.3 Why does two-person approval require the approver identity to differ from the proposer ({canary})? (5 Marks) CO3",
            f"Q.4 Describe how volatile print buffers are cleared after a dummy print job completes ({canary}). (5 Marks) CO4",
        ]
    if kind_label == "DOCX":
        return [
            f"Q.1 Outline the step-by-step challenge-response flow using Ed25519 station assertions ({canary}). (5 Marks) CO1",
            f"Q.2 Illustrate why PostgreSQL row-level locking prevents two stations claiming one single-use job ({canary}). (5 Marks) CO2",
            f"Q.3 Contrast deterministic blueprint selection rules against random per-batch question draws ({canary}). (5 Marks) CO3",
            f"Q.4 Summarize post-run canary residue scanning across Windows print spool directories ({canary}). (5 Marks) CO4",
        ]
    return [
        f"Q.1 Discuss clock-skew tolerance validation using server-signed UTC timestamps ({canary}). (5 Marks) CO1",
        f"Q.2 Detail Argon2id memory-hard password verification sizing during exam login rushes ({canary}). (5 Marks) CO2",
        f"Q.3 Evaluate the role of invisible geometric micro-dots in printed sheet traceability ({canary}). (5 Marks) CO3",
        f"Q.4 Specify offline backup encryption and table-count parity verification requirements ({canary}). (5 Marks) CO4",
    ]


def _write_vector_pdf(path: Path, subject: str, canary: str, questions: List[str]) -> None:
    doc = pymupdf.open()
    page = doc.new_page(width=595, height=842)
    lines = [
        f"INTERNAL PILOT DUMMY PAPER (NON-EXAM) - {subject}",
        f"Document Marker: {canary} | Layout: Vector PDF | Max Marks: 20",
        "",
        *questions,
    ]
    y = 56
    for line in lines:
        page.insert_text((48, y), line, fontsize=11, fontname="helv")
        y += 28
    doc.save(str(path))
    doc.close()


def _write_docx_paper(path: Path, subject: str, canary: str, questions: List[str]) -> None:
    document = docx.Document()
    document.add_heading(f"INTERNAL PILOT DUMMY PAPER (NON-EXAM) - {subject}", level=1)
    document.add_paragraph(f"Document Marker: {canary} | Layout: DOCX | Max Marks: 20")
    for q in questions:
        document.add_paragraph(q)
    document.save(str(path))


def _load_readable_font(size: int) -> ImageFont.ImageFont | ImageFont.FreeTypeFont:
    for candidate in (
        r"C:\Windows\Fonts\arial.ttf",
        r"C:\Windows\Fonts\calibri.ttf",
        r"C:\Windows\Fonts\consola.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    ):
        if Path(candidate).is_file():
            try:
                return ImageFont.truetype(candidate, size=size)
            except OSError:
                continue
    return ImageFont.load_default()


def _wrap_text(text: str, width_chars: int = 62) -> List[str]:
    words = text.split()
    lines: List[str] = []
    cur: List[str] = []
    cur_len = 0
    for w in words:
        if cur and cur_len + 1 + len(w) > width_chars:
            lines.append(" ".join(cur))
            cur = [w]
            cur_len = len(w)
        else:
            cur.append(w)
            cur_len += (1 if cur_len else 0) + len(w)
    if cur:
        lines.append(" ".join(cur))
    return lines


def _write_scanned_pdf(path: Path, subject: str, canary: str, questions: List[str]) -> None:
    width, height = 1654, 2339  # ~200 DPI A4 raster canvas
    img = Image.new("RGB", (width, height), color=(255, 255, 255))
    draw = ImageDraw.Draw(img)
    title_font = _load_readable_font(34)
    body_font = _load_readable_font(28)

    y = 90
    draw.text((90, y), f"INTERNAL PILOT DUMMY PAPER (NON-EXAM) - {subject}", fill=(0, 0, 0), font=title_font)
    y += 58
    draw.text((90, y), f"Document Marker: {canary} | Layout: Scanned PDF | Max Marks: 20", fill=(0, 0, 0), font=body_font)
    y += 72

    for q in questions:
        for wrapped in _wrap_text(q, width_chars=66):
            draw.text((90, y), wrapped, fill=(0, 0, 0), font=body_font)
            y += 44
        y += 34

    buf = io.BytesIO()
    img.save(buf, format="PNG")
    png_bytes = buf.getvalue()

    doc = pymupdf.open()
    page = doc.new_page(width=595, height=842)
    page.insert_image(page.rect, stream=png_bytes)
    doc.save(str(path))
    doc.close()


def _build_blueprint_payload(subject: str) -> Dict[str, Any]:
    import pattern_schema

    bp = copy.deepcopy(pattern_schema.get_system_presets()[0])
    bp["pattern_id"] = "pat_pilot_dummy_20m"
    bp["name"] = "Pilot Dummy Exam Preset (20M)"
    bp["is_system_preset"] = False
    bp["exam_metadata"]["institute_name"] = "SecureStamp Internal Pilot Sandbox"
    bp["exam_metadata"]["exam_title"] = "INTERNAL PILOT DUMMY TEST (NON-EXAM)"
    bp["exam_metadata"]["department"] = "Pilot Cryptography"
    bp["exam_metadata"]["course_code"] = "PILOT101"
    return {"subject": subject, "blueprint": bp}


def run_ocr_extraction_check(manifest_papers: List[Dict[str, Any]], subject: str) -> List[Dict[str, Any]]:
    """Run ``ingestion.preview_questions_pipeline`` on each paper without touching question_segmenter.py."""
    import ingestion

    results: List[Dict[str, Any]] = []
    for item in manifest_papers:
        fpath = item["path"]
        try:
            preview = ingestion.preview_questions_pipeline(
                file_path=fpath,
                subject_override=subject,
                paper_mode="theory",
            )
            questions = preview.get("questions", [])
            extracted_count = len(questions)
            matches_expected = extracted_count == item["expected_questions"]
            results.append(
                {
                    "filename": item["filename"],
                    "kind": item["kind"],
                    "expected_questions": item["expected_questions"],
                    "extracted_questions": extracted_count,
                    "matches_expected": matches_expected,
                    "ocr_source": preview.get("ocr_metadata", {}).get("source", "unknown"),
                    "error": None,
                }
            )
        except Exception as exc:
            results.append(
                {
                    "filename": item["filename"],
                    "kind": item["kind"],
                    "expected_questions": item["expected_questions"],
                    "extracted_questions": 0,
                    "matches_expected": False,
                    "ocr_source": "error",
                    "error": f"{type(exc).__name__}: {exc}",
                }
            )
    return results


def generate_pilot_bundle(
    out_dir: str | Path,
    subject: str = "Pilot Cryptography",
    verify_ocr: bool = False,
) -> Dict[str, Any]:
    """Generate the 3 non-exam dummy papers, blueprint preset, and manifest JSON."""
    target_dir = Path(out_dir).resolve()
    target_dir.mkdir(parents=True, exist_ok=True)

    papers_spec = [
        ("vector_pdf", "pilot_paper_01_vector.pdf", "Vector PDF", _write_vector_pdf),
        ("docx", "pilot_paper_02_structured.docx", "DOCX", _write_docx_paper),
        ("scanned_pdf", "pilot_paper_03_scanned.pdf", "Scanned PDF", _write_scanned_pdf),
    ]

    papers_meta: List[Dict[str, Any]] = []
    for kind, fname, label, writer in papers_spec:
        canary = f"CANARY_PILOT_{secrets.token_hex(6).upper()}"
        questions = _build_dummy_questions(label, canary, subject)
        fpath = target_dir / fname
        writer(fpath, subject, canary, questions)
        papers_meta.append(
            {
                "kind": kind,
                "filename": fname,
                "path": str(fpath),
                "canary": canary,
                "expected_questions": len(questions),
                "expected_marks": 20,
            }
        )

    blueprint_path = target_dir / "pilot_blueprint_preset.json"
    blueprint_path.write_text(
        json.dumps(_build_blueprint_payload(subject), indent=2),
        encoding="utf-8",
    )

    summary: Dict[str, Any] = {
        "subject": subject,
        "non_exam_dummy": True,
        "papers": papers_meta,
        "expected_total_vault_questions": sum(p["expected_questions"] for p in papers_meta),
        "blueprint_path": str(blueprint_path),
    }

    if verify_ocr:
        summary["ocr_verification"] = run_ocr_extraction_check(papers_meta, subject)

    manifest_path = target_dir / "pilot_manifest.json"
    manifest_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    summary["manifest_path"] = str(manifest_path)
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate synthetic non-exam pilot question papers.")
    parser.add_argument("--out-dir", default="pilot_runtime/papers", help="Target directory for generated dummy files.")
    parser.add_argument("--subject", default="Pilot Cryptography", help="Fictional subject name.")
    parser.add_argument("--verify-ocr", action="store_true", help="Run ingestion OCR extraction check on generated files.")
    parser.add_argument("--format", choices=("text", "json"), default="text", help="Output format.")
    args = parser.parse_args()

    summary = generate_pilot_bundle(
        out_dir=args.out_dir,
        subject=args.subject,
        verify_ocr=args.verify_ocr,
    )
    if args.format == "json":
        print(json.dumps(summary, indent=2))
    else:
        print(f"Generated {len(summary['papers'])} dummy pilot papers for '{summary['subject']}':")
        for p in summary["papers"]:
            print(f"  - {p['filename']} ({p['kind']}): expected_questions={p['expected_questions']} canary={p['canary']}")
        print(f"Expected total vault count: {summary['expected_total_vault_questions']}")
        print(f"Blueprint preset: {summary['blueprint_path']}")
        print(f"Manifest: {summary['manifest_path']}")
        for o in summary.get("ocr_verification", []):
            status = "MATCH" if o["matches_expected"] else "MISMATCH"
            print(
                f"  [OCR {status}] {o['filename']}: extracted={o['extracted_questions']}/{o['expected_questions']} "
                f"source={o['ocr_source']} err={o['error']}"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
