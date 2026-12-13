"""
Module: pattern_schema.py
Project: SecureStamp - Zero-Trust Ephemeral Post-Quantum Exam Ecosystem
Role: Canonical Pydantic models, built-in VPPCOE&VA IA/ESE presets,
      normalization helpers, quota derivation, and canonical SHA-256 hashing
      for COE Paper Pattern Blueprints & Presets.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import re
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

MAX_HEADER_PHOTO_BYTES = 200 * 1024  # 200 KB decoded cap
MAX_WATERMARK_BYTES = 150 * 1024     # 150 KB decoded cap
MAX_IMAGE_DIMENSION = 4096
MAX_IMAGE_PIXELS = 16_000_000
_DATA_URI_IMG_RE = re.compile(
    r"^data:image/(png|jpeg|jpg|webp);base64,([A-Za-z0-9+/=\s]+)$",
    re.IGNORECASE,
)


DMPAPER_A4 = 9
DMPAPER_LETTER = 1
DMPAPER_LEGAL = 5


def normalize_paper_size(raw: Optional[str]) -> str:
    """Normalizes paper_layout_standard / paper_size into canonical 'A4', 'Letter', or 'Legal'."""
    s = str(raw or "A4").strip().lower()
    if "letter" in s:
        return "Letter"
    if "legal" in s:
        return "Legal"
    return "A4"


def paper_size_to_devmode(raw: Optional[str]) -> int:
    """Maps COE paper size to Windows DEVMODE dmPaperSize constant."""
    norm = normalize_paper_size(raw)
    if norm == "Letter":
        return DMPAPER_LETTER
    if norm == "Legal":
        return DMPAPER_LEGAL
    return DMPAPER_A4


def paper_size_to_fpdf_format(raw: Optional[str]) -> str:
    """Maps COE paper size to fpdf2 format string ('A4', 'Letter', 'Legal')."""
    return normalize_paper_size(raw)


def normalize_duplex_mode(raw: Optional[str]) -> str:
    """Normalizes COE duplex setting into 'simplex', 'long', or 'short'."""
    s = str(raw or "simplex").strip().lower()
    if s in ("long", "vertical", "duplex_long", "double_long"):
        return "long"
    if s in ("short", "horizontal", "duplex_short", "double_short"):
        return "short"
    return "simplex"


def normalize_bloom_short(raw: Optional[str], bl_format: str = "L_PREFIX") -> str:
    """
    Normalizes Bloom's tag to 'L1'..'L6' (L_PREFIX) or '1'..'6' (NUMERIC).
    """
    s = str(raw or "").strip().upper()
    num = "2"
    m = re.match(r"^L?([1-6])\b", s)
    if m:
        num = m.group(1)
    else:
        mapping = {
            "REMEMBER": "1",
            "UNDERSTAND": "2",
            "APPLY": "3",
            "ANALYZE": "4",
            "ANALYSE": "4",
            "EVALUATE": "5",
            "CREATE": "6",
        }
        for word, code in mapping.items():
            if word in s:
                num = code
                break
    return num if str(bl_format).upper() == "NUMERIC" else f"L{num}"


def extract_base64_image_bytes(
    data_uri: Optional[str],
    max_bytes: int = MAX_HEADER_PHOTO_BYTES,
    label: str = "header_photo_base64",
) -> Optional[bytearray]:
    """
    Validates a data:image/*;base64,... URI, checks magic bytes + image dimensions +
    decompression bomb limits via Pillow, strips EXIF/metadata by re-encoding, and
    returns a mutable bytearray in RAM. Returns None if empty.
    """
    if not data_uri:
        return None
    raw = str(data_uri).strip()
    if not raw:
        return None
    m = _DATA_URI_IMG_RE.match(raw)
    if not m:
        raise ValueError(
            f"{label} must be a valid PNG, JPG/JPEG, or WebP base64 data URI."
        )
    fmt_hint = m.group(1).lower()
    b64_body = re.sub(r"\s+", "", m.group(2))
    try:
        decoded = bytearray(base64.b64decode(b64_body, validate=True))
    except Exception as exc:
        raise ValueError(f"Invalid base64 image payload in {label}: {exc}") from exc
    if len(decoded) > max_bytes:
        decoded[:] = b"\x00" * len(decoded)
        raise ValueError(
            f"{label} exceeds {max_bytes // 1024} KB limit ({len(decoded)} bytes decoded)."
        )

    # Magic-byte & structural Pillow verify() + dimension cap + EXIF stripping (P-02)
    head = bytes(decoded[:16])
    is_png = head.startswith(b"\x89PNG\r\n\x1a\n")
    is_jpeg = head.startswith(b"\xff\xd8\xff")
    is_webp = head[:4] == b"RIFF" and head[8:12] == b"WEBP"
    if not (is_png or is_jpeg or is_webp):
        decoded[:] = b"\x00" * len(decoded)
        raise ValueError(f"{label} failed image magic-byte validation.")

    import io as _io
    from PIL import Image as _PilImage

    prev_limit = _PilImage.MAX_IMAGE_PIXELS
    _PilImage.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS
    try:
        with _PilImage.open(_io.BytesIO(decoded)) as im_check:
            im_check.verify()
        with _PilImage.open(_io.BytesIO(decoded)) as im_open:
            w, h = im_open.size
            if w <= 0 or h <= 0 or w > MAX_IMAGE_DIMENSION or h > MAX_IMAGE_DIMENSION or (w * h) > MAX_IMAGE_PIXELS:
                raise ValueError(
                    f"{label} image dimensions ({w}x{h}) exceed safety limit ({MAX_IMAGE_DIMENSION}px)."
                )
            save_fmt = "JPEG" if fmt_hint in ("jpg", "jpeg") else ("WEBP" if fmt_hint == "webp" else "PNG")
            out_buf = _io.BytesIO()
            clean_im = im_open.convert("RGB") if save_fmt == "JPEG" else im_open.copy()
            clean_im.save(out_buf, format=save_fmt)
            sanitized = bytearray(out_buf.getvalue())
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError(f"{label} failed image decoding/verification: {exc}") from exc
    finally:
        decoded[:] = b"\x00" * len(decoded)
        _PilImage.MAX_IMAGE_PIXELS = prev_limit
    return sanitized


class SubQuestionSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")
    label: str = Field(..., min_length=1, max_length=12)
    marks: int = Field(..., ge=1, le=100)

    @field_validator("label")
    @classmethod
    def _clean_label(cls, v: str) -> str:
        s = str(v).strip()
        if not s:
            raise ValueError("Sub-question label cannot be empty.")
        return s


class QuestionBlockSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str = Field(..., min_length=1, max_length=64)
    question_no: str = Field(..., min_length=1, max_length=32)
    block_type: Literal["SUB_QUESTIONS", "SINGLE_QUESTION", "SHORT_NOTE_GROUP"] = "SUB_QUESTIONS"
    title: str = Field(default="Answer the following:", max_length=300)
    attempt_rule: str = Field(default="", max_length=200)
    allocated_marks: int = Field(..., ge=1, le=500)
    attempt_count: int = Field(default=1, ge=1, le=50)
    attempt_label: str = Field(default="", max_length=200)
    short_note_count: int = Field(default=2, ge=1, le=20)
    sub_questions: List[SubQuestionSpec] = Field(default_factory=list, max_length=30)
    topic: Optional[str] = Field(default=None, max_length=120)

    @field_validator("block_type", mode="before")
    @classmethod
    def _norm_block_type(cls, v: Any) -> str:
        s = str(v or "SUB_QUESTIONS").strip().upper().replace("-", "_")
        if s in ("SUB_QUESTIONS", "SINGLE_QUESTION", "SHORT_NOTE_GROUP"):
            return s
        raise ValueError(f"Unsupported block_type '{v}'.")

    @model_validator(mode="after")
    def _validate_block(self) -> "QuestionBlockSpec":
        if self.block_type == "SINGLE_QUESTION":
            self.attempt_count = 1
            if not self.attempt_label.strip():
                self.attempt_label = "Standalone Question"
            return self

        if self.block_type == "SHORT_NOTE_GROUP":
            target_n = max(len(self.sub_questions), int(self.short_note_count or 2))
            self.short_note_count = target_n
            if not self.sub_questions:
                self.sub_questions = [
                    SubQuestionSpec(label=str(i + 1), marks=self.allocated_marks)
                    for i in range(target_n)
                ]
            if self.attempt_count > target_n:
                self.attempt_count = 1
            if not self.attempt_label.strip():
                self.attempt_label = f"Attempt {self.attempt_count} of {target_n}"
            return self

        # SUB_QUESTIONS
        if not self.sub_questions:
            raise ValueError(
                f"Section '{self.question_no}' (SUB_QUESTIONS) must contain at least one sub-question."
            )
        if self.attempt_count > len(self.sub_questions):
            self.attempt_count = len(self.sub_questions)
        if not self.attempt_label.strip():
            total_subs = len(self.sub_questions)
            if self.attempt_count == total_subs:
                self.attempt_label = f"Attempt All {total_subs} Questions"
            else:
                self.attempt_label = f"Any {self.attempt_count} of {total_subs} Questions"
        return self


class ExamMetadataSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")
    paper_layout_standard: str = Field(default="Official Autonomous Paper (A4 Standard)", max_length=120)
    duplex_mode: Literal["simplex", "long", "short"] = "simplex"
    institute_name: Optional[str] = Field(default="", max_length=200)
    exam_title: Optional[str] = Field(default="", max_length=200)
    duration: str = Field(default="3 Hours (180 Mins)", max_length=80)
    department: str = Field(default="Information Technology", max_length=120)
    class_semester: str = Field(default="BE / VII", max_length=80)
    max_marks: int = Field(default=80, ge=1, le=1000)
    subject: Optional[str] = Field(default=None, max_length=120)
    course_code: str = Field(default="", max_length=64)
    division: str = Field(default="", max_length=40)
    exam_date: str = Field(default="", max_length=64)
    time_slot: str = Field(default="", max_length=64)
    instructions_heading: Literal["N.B.:", "Note :-", "Instructions to Candidates:"] = "Note :-"
    show_question_paper_code_label: bool = False
    document_control_code: str = Field(default="", max_length=80)
    closing_text: Optional[str] = Field(default="-- ALL THE BEST --", max_length=200)
    center_watermark_base64: Optional[str] = Field(default=None, max_length=350_000)

    @field_validator("duplex_mode", mode="before")
    @classmethod
    def _norm_duplex(cls, v: Any) -> str:
        return normalize_duplex_mode(v)

    @field_validator("institute_name", "exam_title", "closing_text", mode="before")
    @classmethod
    def _clean_optional_header_text(cls, v: Any) -> str:
        if v is None:
            return ""
        return str(v).strip()

    @field_validator("max_marks", mode="before")
    @classmethod
    def _norm_max_marks(cls, v: Any) -> int:
        if v is None:
            return 80
        if isinstance(v, str) and not v.strip():
            raise ValueError("max_marks cannot be blank.")
        val = int(v)
        if val <= 0:
            raise ValueError(f"max_marks must be a positive integer (>= 1, got {val}).")
        return val

    @field_validator("instructions_heading", mode="before")
    @classmethod
    def _norm_heading(cls, v: Any) -> str:
        s = str(v or "Note :-").strip()
        low = s.lower()
        if low.startswith("n.b"):
            return "N.B.:"
        if "candidate" in low:
            return "Instructions to Candidates:"
        return "Note :-"

    @field_validator("center_watermark_base64")
    @classmethod
    def _validate_watermark(cls, v: Optional[str]) -> Optional[str]:
        if v is None or not str(v).strip():
            return None
        buf = extract_base64_image_bytes(
            v,
            max_bytes=MAX_WATERMARK_BYTES,
            label="center_watermark_base64",
        )
        if buf is not None:
            buf[:] = b"\x00" * len(buf)
        return str(v).strip()


class LayoutOptionsSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")
    border_style: Literal["TABLE_GRID", "NO_BORDER"] = "TABLE_GRID"
    show_blooms_column: bool = True
    show_co_column: bool = True
    sub_question_label_style: Literal["LOWER_PAREN", "UPPER_SPLIT_COL"] = "LOWER_PAREN"
    bl_display_format: Literal["L_PREFIX", "NUMERIC"] = "L_PREFIX"

    @field_validator("border_style", mode="before")
    @classmethod
    def _norm_border_style(cls, v: Any) -> str:
        s = str(v or "TABLE_GRID").strip().upper().replace("-", "_")
        if s in ("TABLE", "GRID", "TABLE_GRID", "BORDER", "BORDERED"):
            return "TABLE_GRID"
        if s in ("NO_BORDER", "NONE", "STANDARD", "NOBORDER"):
            return "NO_BORDER"
        raise ValueError(f"Unsupported border_style '{v}'. Expected 'TABLE_GRID' or 'NO_BORDER'.")

    @field_validator("sub_question_label_style", mode="before")
    @classmethod
    def _norm_label_style(cls, v: Any) -> str:
        s = str(v or "LOWER_PAREN").strip().upper().replace("-", "_")
        if s in ("LOWER_PAREN", "UPPER_SPLIT_COL"):
            return s
        raise ValueError(f"Unsupported sub_question_label_style '{v}'.")

    @field_validator("bl_display_format", mode="before")
    @classmethod
    def _norm_bl_format(cls, v: Any) -> str:
        s = str(v or "L_PREFIX").strip().upper().replace("-", "_")
        if s in ("L_PREFIX", "NUMERIC"):
            return s
        raise ValueError(f"Unsupported bl_display_format '{v}'.")


class DifficultyDistributionSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")
    easy_pct: int = Field(default=30, ge=0, le=100)
    medium_pct: int = Field(default=50, ge=0, le=100)
    hard_pct: int = Field(default=20, ge=0, le=100)

    @model_validator(mode="after")
    def _check_sum(self) -> "DifficultyDistributionSpec":
        total = int(self.easy_pct) + int(self.medium_pct) + int(self.hard_pct)
        if total != 100:
            raise ValueError(
                f"difficulty_distribution percentages must sum to 100 (got {total})."
            )
        return self


class PaperPatternBlueprint(BaseModel):
    model_config = ConfigDict(extra="forbid")
    pattern_id: str = Field(..., min_length=1, max_length=96)
    name: str = Field(..., min_length=1, max_length=120)
    exam_type: str = Field(default="CUSTOM", min_length=1, max_length=40)
    is_system_preset: bool = False
    header_photo_base64: Optional[str] = Field(default=None, max_length=450_000)
    exam_metadata: ExamMetadataSpec = Field(default_factory=ExamMetadataSpec)
    instructions: List[str] = Field(default_factory=list, max_length=40)
    layout_options: LayoutOptionsSpec = Field(default_factory=LayoutOptionsSpec)
    difficulty_distribution: DifficultyDistributionSpec = Field(
        default_factory=DifficultyDistributionSpec
    )
    sections: List[QuestionBlockSpec] = Field(default_factory=list, min_length=1, max_length=40)

    @field_validator("header_photo_base64")
    @classmethod
    def _validate_photo(cls, v: Optional[str]) -> Optional[str]:
        if v is None or not str(v).strip():
            return None
        buf = extract_base64_image_bytes(
            v,
            max_bytes=MAX_HEADER_PHOTO_BYTES,
            label="header_photo_base64",
        )
        if buf is not None:
            buf[:] = b"\x00" * len(buf)
        return str(v).strip()

    @field_validator("instructions", mode="before")
    @classmethod
    def _norm_instructions(cls, v: Any) -> List[str]:
        if v is None:
            return []
        if isinstance(v, str):
            return [line.strip() for line in v.splitlines() if line.strip()]
        if isinstance(v, list):
            return [str(item).strip() for item in v if str(item).strip()]
        return [str(v).strip()]


def section_question_count(sec: Dict[str, Any] | QuestionBlockSpec) -> int:
    """Returns exact count of Vault questions required by one section block."""
    if isinstance(sec, QuestionBlockSpec):
        btype = sec.block_type
        if btype == "SINGLE_QUESTION":
            return 1
        if btype == "SHORT_NOTE_GROUP":
            return max(len(sec.sub_questions), int(sec.short_note_count or 2))
        return len(sec.sub_questions)

    btype = str(sec.get("block_type") or "SUB_QUESTIONS").strip().upper()
    if btype == "SINGLE_QUESTION":
        return 1
    subs = sec.get("sub_questions") or sec.get("subparts") or []
    if btype == "SHORT_NOTE_GROUP":
        return max(len(subs), int(sec.get("short_note_count") or 2))
    if subs:
        return len(subs)
    return max(0, int(sec.get("count") or sec.get("total_questions") or 0))


def total_subquestions(pattern: Dict[str, Any] | PaperPatternBlueprint) -> int:
    """Returns total number of Vault question slots required across all blocks."""
    secs = pattern.sections if isinstance(pattern, PaperPatternBlueprint) else (pattern.get("sections") or [])
    return sum(section_question_count(s) for s in secs)


def total_allocated_marks(pattern: Dict[str, Any] | PaperPatternBlueprint) -> int:
    """Returns sum of allocated_marks across all question blocks."""
    secs = pattern.sections if isinstance(pattern, PaperPatternBlueprint) else (pattern.get("sections") or [])
    total = 0
    for s in secs:
        if isinstance(s, QuestionBlockSpec):
            total += int(s.allocated_marks)
        elif isinstance(s, dict):
            if "allocated_marks" in s:
                total += max(0, int(s.get("allocated_marks") or 0))
            elif s.get("sub_questions") or s.get("subparts"):
                subs = s.get("sub_questions") or s.get("subparts") or []
                total += sum(max(0, int(sp.get("marks") or 0)) for sp in subs)
            else:
                q_cnt = int(s.get("attempt_questions") or s.get("total_questions") or s.get("count") or 0)
                total += max(0, q_cnt * int(s.get("marks_per_question") or 5))
    return total


def derive_difficulty_quota(
    pattern: Dict[str, Any] | PaperPatternBlueprint,
    total_questions_override: Optional[int] = None,
) -> Dict[str, int]:
    """
    Derives integer {"easy", "medium", "hard"} quota for the pattern's total
    Vault question slots using largest-remainder integer rounding.
    """
    total_q = (
        max(0, int(total_questions_override))
        if total_questions_override is not None
        else total_subquestions(pattern)
    )
    if isinstance(pattern, PaperPatternBlueprint):
        dist = pattern.difficulty_distribution
        e_pct, m_pct, h_pct = dist.easy_pct, dist.medium_pct, dist.hard_pct
    else:
        dist = pattern.get("difficulty_distribution") or {}
        e_pct = int(dist.get("easy_pct", 30))
        m_pct = int(dist.get("medium_pct", 50))
        h_pct = int(dist.get("hard_pct", 20))

    exact = {
        "easy": (total_q * e_pct) / 100.0,
        "medium": (total_q * m_pct) / 100.0,
        "hard": (total_q * h_pct) / 100.0,
    }
    quota = {k: int(v) for k, v in exact.items()}
    rem = total_q - sum(quota.values())
    priority = {"medium": 0, "easy": 1, "hard": 2}
    ranked = sorted(
        ("easy", "medium", "hard"),
        key=lambda k: (-(exact[k] - quota[k]), priority[k]),
    )
    for idx in range(max(0, rem)):
        quota[ranked[idx % 3]] += 1
    return quota


def canonical_pattern_hash(pattern: Dict[str, Any] | PaperPatternBlueprint) -> str:
    """Computes canonical SHA-256 hex digest after normalizing through PaperPatternBlueprint."""
    if isinstance(pattern, PaperPatternBlueprint):
        raw = pattern.model_dump()
    else:
        clean_in = {k: v for k, v in dict(pattern).items() if k not in ("pattern_hash", "updated_at")}
        raw = PaperPatternBlueprint.model_validate(clean_in).model_dump()
    clean = {k: v for k, v in raw.items() if k not in ("pattern_hash", "updated_at")}
    payload = json.dumps(clean, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def pattern_to_job_sections(
    pattern: Dict[str, Any] | PaperPatternBlueprint,
    default_topic: str = "General",
) -> List[Dict[str, Any]]:
    """
    Converts a PaperPatternBlueprint into vault-compatible sections containing
    canonical question counts while preserving block_type and sub-question structure.
    """
    p_dict = pattern.model_dump() if isinstance(pattern, PaperPatternBlueprint) else dict(pattern)
    meta_subj = (p_dict.get("exam_metadata") or {}).get("subject")
    base_topic = str(meta_subj or default_topic or "General").strip()
    out: List[Dict[str, Any]] = []
    for sec in p_dict.get("sections") or []:
        btype = str(sec.get("block_type") or "SUB_QUESTIONS").strip().upper()
        subs = sec.get("sub_questions") or sec.get("subparts") or []
        q_cnt = max(1, section_question_count(sec))
        out.append({
            "id": sec.get("id") or sec.get("section_id") or f"sec_{len(out) + 1}",
            "question_no": sec.get("question_no") or sec.get("name") or f"Q.{len(out) + 1}",
            "name": sec.get("question_no") or sec.get("name") or f"Q.{len(out) + 1}",
            "block_type": btype,
            "title": sec.get("title") or "Answer the following:",
            "attempt_rule": sec.get("attempt_rule") or "",
            "allocated_marks": int(sec.get("allocated_marks") or sum(int(sp.get("marks", 5)) for sp in subs) or (q_cnt * 5)),
            "attempt_count": int(sec.get("attempt_count") or sec.get("attempt_questions") or q_cnt),
            "attempt_label": sec.get("attempt_label") or "",
            "short_note_count": int(sec.get("short_note_count") or max(len(subs), 2)),
            "sub_questions": subs,
            "topic": str(sec.get("topic") or base_topic).strip(),
            "count": q_cnt,
        })
    return out


# ── BUILT-IN VPPCOE&VA SYSTEM PRESETS ────────────────────────────────────────

_IA_20M_PRESET: Dict[str, Any] = {
    "pattern_id": "pat_ia_20m",
    "name": "Internal Assessment (20M)",
    "exam_type": "INTERNAL_ASSESSMENT",
    "is_system_preset": True,
    "header_photo_base64": None,
    "exam_metadata": {
        "paper_layout_standard": "Official Autonomous Paper (A4 Standard)",
        "institute_name": "Vasantdada Patil Pratishthan's College of Engineering & Visual Arts",
        "exam_title": "INTERNAL ASSESSMENT - I (IA-I) EXAMINATION",
        "duration": "1 Hour",
        "department": "Information Technology",
        "class_semester": "BE / VII",
        "max_marks": 20,
        "course_code": "CHC701",
        "division": "A/B",
        "exam_date": "19/08/2025",
        "time_slot": "10:00 to 11:00",
        "instructions_heading": "N.B.:",
        "show_question_paper_code_label": False,
        "document_control_code": "",
        "center_watermark_base64": None,
    },
    "instructions": [
        "1. Q.1 is compulsory.",
        "2. Attempt any THREE from Q.2, Q.3, Q.4 and Q.5.",
        "3. Figures to the right indicate full marks.",
        "4. Assume suitable data if necessary.",
    ],
    "layout_options": {
        "border_style": "TABLE_GRID",
        "show_blooms_column": True,
        "show_co_column": True,
        "sub_question_label_style": "LOWER_PAREN",
        "bl_display_format": "NUMERIC",
    },
    "difficulty_distribution": {
        "easy_pct": 30,
        "medium_pct": 50,
        "hard_pct": 20,
    },
    "sections": [
        {
            "id": "sec_q1",
            "question_no": "Q.1",
            "block_type": "SUB_QUESTIONS",
            "title": "Answer the following compulsory short questions:",
            "attempt_rule": "Compulsory",
            "allocated_marks": 5,
            "attempt_count": 3,
            "attempt_label": "Attempt All 3 Questions",
            "sub_questions": [
                {"label": "a", "marks": 2},
                {"label": "b", "marks": 2},
                {"label": "c", "marks": 1},
            ],
        },
        {
            "id": "sec_q2",
            "question_no": "Q.2",
            "block_type": "SINGLE_QUESTION",
            "title": "",
            "attempt_rule": "",
            "allocated_marks": 5,
            "attempt_count": 1,
            "attempt_label": "Standalone Question",
            "sub_questions": [],
        },
        {
            "id": "sec_q3",
            "question_no": "Q.3",
            "block_type": "SINGLE_QUESTION",
            "title": "",
            "attempt_rule": "",
            "allocated_marks": 5,
            "attempt_count": 1,
            "attempt_label": "Standalone Question",
            "sub_questions": [],
        },
        {
            "id": "sec_q4",
            "question_no": "Q.4",
            "block_type": "SINGLE_QUESTION",
            "title": "",
            "attempt_rule": "",
            "allocated_marks": 5,
            "attempt_count": 1,
            "attempt_label": "Standalone Question",
            "sub_questions": [],
        },
        {
            "id": "sec_q5",
            "question_no": "Q.5",
            "block_type": "SHORT_NOTE_GROUP",
            "title": "Write short note on anyone:",
            "attempt_rule": "",
            "allocated_marks": 5,
            "attempt_count": 1,
            "attempt_label": "Attempt 1 of 2",
            "short_note_count": 2,
            "sub_questions": [
                {"label": "1", "marks": 5},
                {"label": "2", "marks": 5},
            ],
        },
    ],
}

_MIDTERM_30M_PRESET: Dict[str, Any] = {
    "pattern_id": "pat_midterm_30m",
    "name": "Mid-Term Test (30M)",
    "exam_type": "MID_TERM",
    "is_system_preset": True,
    "header_photo_base64": None,
    "exam_metadata": {
        "paper_layout_standard": "Official Autonomous Paper (A4 Standard)",
        "institute_name": "Vasantdada Patil Pratishthan's College of Engineering & Visual Arts",
        "exam_title": "MID-TERM AUTONOMOUS TEST (2026)",
        "duration": "1.5 Hours (90 Mins)",
        "department": "Information Technology",
        "class_semester": "BE / VII",
        "max_marks": 30,
        "course_code": "CHC702",
        "division": "",
        "exam_date": "",
        "time_slot": "",
        "instructions_heading": "Note :-",
        "show_question_paper_code_label": False,
        "document_control_code": "",
        "center_watermark_base64": None,
    },
    "instructions": [
        "1. Question No. 1 is compulsory.",
        "2. Attempt sub-questions as indicated in Q.2 and Q.3.",
        "3. Figures to the right indicate full marks.",
        "4. Assume suitable data wherever necessary and state it clearly.",
    ],
    "layout_options": {
        "border_style": "TABLE_GRID",
        "show_blooms_column": True,
        "show_co_column": True,
        "sub_question_label_style": "LOWER_PAREN",
        "bl_display_format": "L_PREFIX",
    },
    "difficulty_distribution": {
        "easy_pct": 30,
        "medium_pct": 50,
        "hard_pct": 20,
    },
    "sections": [
        {
            "id": "sec_q1",
            "question_no": "Q.1",
            "block_type": "SUB_QUESTIONS",
            "title": "Solve any TWO of the following:",
            "attempt_rule": "Solve any two",
            "allocated_marks": 10,
            "attempt_count": 2,
            "attempt_label": "Any 2 of 3 Questions",
            "sub_questions": [
                {"label": "a", "marks": 5},
                {"label": "b", "marks": 5},
                {"label": "c", "marks": 5},
            ],
        },
        {
            "id": "sec_q2",
            "question_no": "Q.2",
            "block_type": "SUB_QUESTIONS",
            "title": "Solve any TWO of the following:",
            "attempt_rule": "Solve any two",
            "allocated_marks": 10,
            "attempt_count": 2,
            "attempt_label": "Any 2 of 3 Questions",
            "sub_questions": [
                {"label": "a", "marks": 5},
                {"label": "b", "marks": 5},
                {"label": "c", "marks": 5},
            ],
        },
        {
            "id": "sec_q3",
            "question_no": "Q.3",
            "block_type": "SUB_QUESTIONS",
            "title": "Solve any TWO of the following:",
            "attempt_rule": "Solve any two",
            "allocated_marks": 10,
            "attempt_count": 2,
            "attempt_label": "Any 2 of 3 Questions",
            "sub_questions": [
                {"label": "a", "marks": 5},
                {"label": "b", "marks": 5},
                {"label": "c", "marks": 5},
            ],
        },
    ],
}

_ENDSEM_80M_PRESET: Dict[str, Any] = {
    "pattern_id": "pat_endsem_80m",
    "name": "End Semester Autonomous (80M)",
    "exam_type": "END_SEM",
    "is_system_preset": True,
    "header_photo_base64": None,
    "exam_metadata": {
        "paper_layout_standard": "Official Autonomous Paper (A4 Standard)",
        "institute_name": "Vasantdada Patil Pratishthan's College of Engineering & Visual Arts",
        "exam_title": "END SEMESTER AUTONOMOUS EXAMINATION",
        "duration": "3 Hours (180 Mins)",
        "department": "Information Technology",
        "class_semester": "BE / VII",
        "max_marks": 80,
        "course_code": "ILO7013",
        "division": "",
        "exam_date": "",
        "time_slot": "",
        "instructions_heading": "Note :-",
        "show_question_paper_code_label": True,
        "document_control_code": "VPPCOE&VA-DM-ES-FF-34-00-29/12/23",
        "center_watermark_base64": None,
    },
    "instructions": [
        "1. Question No. 1 is compulsory.",
        "2. Answer any THREE questions from the remaining FOUR questions (Q.2 - Q.5).",
        "3. Figures to the right indicate full marks.",
        "4. Assumptions should be made clearly and stated wherever necessary.",
    ],
    "layout_options": {
        "border_style": "TABLE_GRID",
        "show_blooms_column": True,
        "show_co_column": True,
        "sub_question_label_style": "UPPER_SPLIT_COL",
        "bl_display_format": "L_PREFIX",
    },
    "difficulty_distribution": {
        "easy_pct": 30,
        "medium_pct": 50,
        "hard_pct": 20,
    },
    "sections": [
        {
            "id": "sec_q1",
            "question_no": "Q.1",
            "block_type": "SUB_QUESTIONS",
            "title": "Compulsory Question Block",
            "attempt_rule": "Solve any four",
            "allocated_marks": 20,
            "attempt_count": 4,
            "attempt_label": "Any 4 of 5 Questions",
            "sub_questions": [
                {"label": "A", "marks": 5},
                {"label": "B", "marks": 5},
                {"label": "C", "marks": 5},
                {"label": "D", "marks": 5},
                {"label": "E", "marks": 5},
            ],
        },
        {
            "id": "sec_q2",
            "question_no": "Q.2",
            "block_type": "SUB_QUESTIONS",
            "title": "Descriptive & Analytical",
            "attempt_rule": "",
            "allocated_marks": 20,
            "attempt_count": 3,
            "attempt_label": "Attempt All 3 Sub-Questions",
            "sub_questions": [
                {"label": "A", "marks": 5},
                {"label": "B", "marks": 5},
                {"label": "C", "marks": 10},
            ],
        },
        {
            "id": "sec_q3",
            "question_no": "Q.3",
            "block_type": "SUB_QUESTIONS",
            "title": "Descriptive & Analytical",
            "attempt_rule": "",
            "allocated_marks": 20,
            "attempt_count": 3,
            "attempt_label": "Attempt All 3 Sub-Questions",
            "sub_questions": [
                {"label": "A", "marks": 5},
                {"label": "B", "marks": 5},
                {"label": "C", "marks": 10},
            ],
        },
        {
            "id": "sec_q4",
            "question_no": "Q.4",
            "block_type": "SUB_QUESTIONS",
            "title": "Descriptive & Analytical",
            "attempt_rule": "",
            "allocated_marks": 20,
            "attempt_count": 3,
            "attempt_label": "Attempt All 3 Sub-Questions",
            "sub_questions": [
                {"label": "A", "marks": 5},
                {"label": "B", "marks": 5},
                {"label": "C", "marks": 10},
            ],
        },
        {
            "id": "sec_q5",
            "question_no": "Q.5",
            "block_type": "SUB_QUESTIONS",
            "title": "Descriptive & Analytical",
            "attempt_rule": "",
            "allocated_marks": 20,
            "attempt_count": 3,
            "attempt_label": "Attempt All 3 Sub-Questions",
            "sub_questions": [
                {"label": "A", "marks": 5},
                {"label": "B", "marks": 5},
                {"label": "C", "marks": 10},
            ],
        },
    ],
}

SYSTEM_PRESETS: List[Dict[str, Any]] = [
    _IA_20M_PRESET,
    _MIDTERM_30M_PRESET,
    _ENDSEM_80M_PRESET,
]

SYSTEM_PRESET_IDS = {p["pattern_id"] for p in SYSTEM_PRESETS}


def get_system_presets() -> List[Dict[str, Any]]:
    return copy.deepcopy(SYSTEM_PRESETS)


def normalize_blueprint_payload(
    raw: Dict[str, Any],
    subject: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Accepts either a new PaperPatternBlueprint dict OR a legacy /api/v1/save-blueprint
    dict and returns a validated PaperPatternBlueprint dictionary.
    """
    if not isinstance(raw, dict):
        raise ValueError("Blueprint payload must be a JSON object.")

    if "exam_metadata" in raw or "layout_options" in raw or (
        isinstance(raw.get("sections"), list)
        and raw["sections"]
        and any(k in raw["sections"][0] for k in ("sub_questions", "block_type", "question_no"))
    ):
        candidate = {k: v for k, v in copy.deepcopy(raw).items() if k not in ("pattern_hash", "updated_at")}
        candidate.setdefault(
            "pattern_id",
            f"pat_custom_{hashlib.sha256(str(subject or 'custom').encode('utf-8')).hexdigest()[:8]}",
        )
        candidate.setdefault("name", f"{subject or 'Custom'} Blueprint")
        candidate.setdefault("exam_type", "CUSTOM")
        if (
            subject
            and isinstance(candidate.get("exam_metadata"), dict)
            and not candidate["exam_metadata"].get("subject")
        ):
            candidate["exam_metadata"]["subject"] = subject
        validated = PaperPatternBlueprint.model_validate(candidate)
        return validated.model_dump()

    # Legacy blueprint shape conversion
    raw_sections = raw.get("sections") or []
    converted_sections: List[Dict[str, Any]] = []
    alpha = "abcdefghijklmnopqrstuvwxyz"
    for idx, sec in enumerate(raw_sections, 1):
        sec_id = str(sec.get("section_id") or sec.get("id") or f"sec_q{idx}")
        q_no = str(sec.get("name") or sec.get("question_no") or f"Q.{idx}").strip()
        title = str(sec.get("title") or sec.get("instructions") or "Answer the following:").strip()
        raw_subs = sec.get("subparts") or sec.get("sub_questions") or []
        sub_questions: List[Dict[str, Any]] = []
        if raw_subs:
            for sp_idx, sp in enumerate(raw_subs):
                sub_questions.append({
                    "label": str(sp.get("label") or alpha[sp_idx % len(alpha)]),
                    "marks": max(1, int(sp.get("marks") or 5)),
                })
            attempt_cnt = max(1, int(sec.get("attempt_questions") or sec.get("attempt_count") or len(sub_questions)))
            alloc_marks = sum(int(sp["marks"]) for sp in sub_questions[:attempt_cnt])
        else:
            cnt = max(1, int(sec.get("total_questions") or sec.get("count") or 1))
            mpq = max(1, int(sec.get("marks_per_question") or 5))
            attempt_cnt = max(1, min(cnt, int(sec.get("attempt_questions") or sec.get("attempt_count") or cnt)))
            for sp_idx in range(cnt):
                sub_questions.append({
                    "label": alpha[sp_idx] if sp_idx < len(alpha) else f"p{sp_idx + 1}",
                    "marks": mpq,
                })
            alloc_marks = attempt_cnt * mpq

        converted_sections.append({
            "id": sec_id,
            "question_no": q_no,
            "block_type": "SUB_QUESTIONS",
            "title": title,
            "attempt_rule": "",
            "allocated_marks": alloc_marks,
            "attempt_count": min(attempt_cnt, len(sub_questions)),
            "attempt_label": (
                f"Attempt All {len(sub_questions)} Questions"
                if attempt_cnt >= len(sub_questions)
                else f"Any {attempt_cnt} of {len(sub_questions)} Questions"
            ),
            "sub_questions": sub_questions,
            **({"topic": str(sec["topic"]).strip()} if sec.get("topic") else {}),
        })

    if not converted_sections:
        base = copy.deepcopy(_IA_20M_PRESET)
        if subject:
            base["exam_metadata"]["subject"] = subject
        return base

    diff_mix = raw.get("difficulty_mix") or raw.get("difficulty_distribution") or {}
    if "easy_pct" in diff_mix:
        e_p = int(diff_mix.get("easy_pct", 30))
        m_p = int(diff_mix.get("medium_pct", 50))
        h_p = int(diff_mix.get("hard_pct", 20))
    else:
        e_v = max(0, int(diff_mix.get("Easy", diff_mix.get("easy", 2))))
        m_v = max(0, int(diff_mix.get("Medium", diff_mix.get("medium", 3))))
        h_v = max(0, int(diff_mix.get("Hard", diff_mix.get("hard", 1))))
        tot_v = e_v + m_v + h_v
        if tot_v > 0:
            e_p = round((e_v * 100) / tot_v)
            m_p = round((m_v * 100) / tot_v)
            h_p = max(0, 100 - e_p - m_p)
        else:
            e_p, m_p, h_p = 30, 50, 20

    total_m = sum(s["allocated_marks"] for s in converted_sections)
    validated = PaperPatternBlueprint.model_validate({
        "pattern_id": str(raw.get("pattern_id") or f"subj_{re.sub(r'[^a-z0-9]+', '_', str(subject or 'general').lower()).strip('_')}"),
        "name": str(raw.get("name") or f"{subject or 'Examination'} Pattern ({total_m}M)"),
        "exam_type": str(raw.get("exam_type") or ("END_SEM" if total_m >= 70 else "INTERNAL_ASSESSMENT")),
        "is_system_preset": False,
        "header_photo_base64": raw.get("header_photo_base64"),
        "exam_metadata": {
            "paper_layout_standard": "Official Autonomous Paper (A4 Standard)",
            "institute_name": str(raw.get("institute") or "Vasantdada Patil Pratishthan's College of Engineering & Visual Arts"),
            "exam_title": str(raw.get("exam_title") or f"{subject or 'EXAMINATION'} ({total_m}M)"),
            "duration": str(raw.get("duration") or ("3 Hours (180 Mins)" if total_m >= 70 else "1 Hour")),
            "department": str(raw.get("department") or "Information Technology"),
            "class_semester": str(raw.get("class_semester") or "BE / VII"),
            "max_marks": total_m,
            "subject": subject or raw.get("subject"),
        },
        "instructions": raw.get("instructions") or [
            "1. Question No. 1 is compulsory.",
            "2. Figures to the right indicate full marks.",
        ],
        "layout_options": raw.get("layout_options") or {
            "border_style": "TABLE_GRID",
            "show_blooms_column": True,
            "show_co_column": True,
            "sub_question_label_style": "LOWER_PAREN",
            "bl_display_format": "L_PREFIX",
        },
        "difficulty_distribution": {"easy_pct": e_p, "medium_pct": m_p, "hard_pct": h_p},
        "sections": converted_sections,
    })
    return validated.model_dump()
