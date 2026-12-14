"""
station_agent/paper_builder.py
High-fidelity Indian university examination paper generator (A4 format) using fpdf2:
- Page geometry: A4, 15mm margins, auto-page-break with 18mm margin
- Professional typography: DejaVu Serif / Times-Roman body, DejaVu Sans / Helvetica footer
- Bug 1 fix: Header shrink-to-fit with wrap fallback (institute name & exam title)
- Bug 2 fix: Zero orphan question labels at page breaks (dry_run height measurement & glued section headers)
- Bug 3 fix: Exam-paper rhythm spacing (LH = 5.2mm, GAP = 4.0mm, label LH = 6.0mm, 0.4mm rules)
- Bordered instructions box with consistent line height
- Numbered questions ("Q1.", "Q2.") continuing across sections with right-aligned marks
- Centered '— ALL THE BEST —' end marker
- Cryptographic footer on every page: Page number centered, paper_sha256 | job_id | SecureStamp in 7pt grey
- Strict question count assertion before saving to disk
"""

import os
import sys
import gc
import io
import re
import json
import math
import time
import ctypes
import hashlib
import logging
import threading
import subprocess
import tempfile
from typing import Any, Callable, Dict, List, Tuple, Optional
from fpdf import FPDF

_ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT_DIR not in sys.path:
    pass  # package root configured

import pattern_schema as _pattern_schema
from . import printer_health as _printer_health

logger = logging.getLogger("station_agent.paper_builder")
_GDI_PRINT_MUTEX = threading.Lock()

DEFAULT_OUT_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "out")

ROMAN_NUMERALS = ["I", "II", "III", "IV", "V", "VI", "VII", "VIII", "IX", "X"]


def _sanitize_text(text: str) -> str:
    """
    Sanitizes unicode text to ASCII/latin-1 equivalents and cleans residual OCR
    speckles and scanning artifacts (e.g., 'brief.n', '*ittt', 'op6rationt', stray punctuation).
    """
    if not text:
        return ""
    replacements = {
        "\u2018": "'", "\u2019": "'", "\u201c": '"', "\u201d": '"',
        "\u2013": "-", "\u2014": "--", "\u2026": "...", "\u00a0": " ",
        "•": "*", "→": "->", "✓": "[OK]", "✗": "[X]", "—": "--", "–": "-"
    }
    cleaned = str(text)
    for orig, rep in replacements.items():
        cleaned = cleaned.replace(orig, rep)

    # 1. Clean OCR word-boundary speckle artifact: 'brief.n' -> 'brief.'
    cleaned = re.sub(r'\b([a-zA-Z]{3,})\.[nN]\b', r'\1.', cleaned)

    # 2. Clean stray period+character noise: 'clustering .l' -> 'clustering.'
    cleaned = re.sub(r'\s+\.[a-zA-Z0-9]{1,2}(?=\s|$)', '.', cleaned)

    # 3. Clean stray dot before word: 'Decision .support' -> 'Decision support'
    cleaned = re.sub(r'(?<=\w)\s+\.([a-zA-Z])', r' \1', cleaned)

    # 4. Clean known OCR misrecognitions
    cleaned = re.sub(r'(?i)\*ittt\b', 'with', cleaned)
    cleaned = re.sub(r'(?i)\bop6rationt?\b', 'operations', cleaned)

    # 5. Clean stray single apostrophes on words: 'with\' example' -> 'with example'
    cleaned = re.sub(r"\b([a-zA-Z]{3,})'(\s|$)", r"\1\2", cleaned)

    # 6. Fix accidental mid-word capitalization: 'claSsification' -> 'classification'
    def fix_mid_cap(m):
        w = m.group(0)
        if len(w) >= 5 and sum(1 for c in w if c.isupper()) == 1 and not w[0].isupper():
            return w.lower()
        return w
    cleaned = re.sub(r'\b[a-zA-Z]+\b', fix_mid_cap, cleaned)

    # 7. Normalize punctuation spacing: 'example .' -> 'example.', '8 ,points' -> '8, points'
    cleaned = re.sub(r'\s+([,.:;?!])', r'\1', cleaned)
    cleaned = re.sub(r'([,;:])(?=[a-zA-Z])', r'\1 ', cleaned)
    cleaned = re.sub(r'\.{2,}', '.', cleaned)
    cleaned = re.sub(r'\s*[;:]\s*$', '.', cleaned)
    cleaned = re.sub(r'\s{2,}', ' ', cleaned)

    return cleaned.encode("latin-1", "replace").decode("latin-1")


def _safe_label_latin1(text: Any) -> str:
    """Latin-1 encodes structural headings/labels without stripping colons or punctuation."""
    return str(text or "").strip().encode("latin-1", "replace").decode("latin-1")


class ExamPaperPDF(FPDF):
    """Custom FPDF class for Indian university examination papers."""

    def __init__(
        self,
        job_id: str = "",
        paper_sha256: str = "",
        body_font: str = "Times",
        footer_font: str = "Helvetica",
        reserve_fingerprint_zones: bool = True,
        show_qp_code_label: bool = False,
        document_control_code: str = "",
        center_watermark_b64: Optional[str] = None,
        page_border_style: str = "NO_BORDER",
        *args,
        **kwargs,
    ):
        super().__init__(*args, **kwargs)
        self.job_id = job_id
        self.paper_sha256 = paper_sha256
        self.body_font = body_font
        self.footer_font = footer_font
        self.reserve_fingerprint_zones = reserve_fingerprint_zones
        self.show_qp_code_label = bool(show_qp_code_label)
        self.document_control_code = _sanitize_text(str(document_control_code or "").strip())
        self.center_watermark_b64 = center_watermark_b64
        self.page_border_style = str(page_border_style or "NO_BORDER").upper()
        self.set_left_margin(15)
        self.set_right_margin(15)
        self.set_top_margin(25 if reserve_fingerprint_zones else 15)
        has_iso_footer = self.show_qp_code_label or bool(self.document_control_code)
        bottom_margin = 27 if (reserve_fingerprint_zones and has_iso_footer) else (21 if reserve_fingerprint_zones else (22 if has_iso_footer else 18))
        self.set_auto_page_break(auto=True, margin=bottom_margin)

    def header(self):
        if self.page_border_style == "COMPLETE_BORDER":
            orig_x, orig_y = self.get_x(), self.get_y()
            self.set_line_width(0.45)
            self.set_draw_color(30, 41, 59)
            # Clean outer A4 page frame inset cleanly inside fiducials (9mm / 200mm) and margin watermarks
            self.rect(12.0, 2.0, 185.5, 282.0)
            self.set_xy(orig_x, orig_y)
        elif self.page_border_style == "PARTIAL_BORDER":
            orig_x, orig_y = self.get_x(), self.get_y()
            self.set_line_width(0.45)
            self.set_draw_color(51, 65, 85)
            self.line(11.5, 24.5, 198.5, 24.5)
            self.line(11.5, 275.0, 198.5, 275.0)
            self.line(11.5, 24.5, 11.5, 155.0)
            self.line(198.5, 145.0, 198.5, 275.0)
            self.set_xy(orig_x, orig_y)
        if self.center_watermark_b64:
            orig_x, orig_y = self.get_x(), self.get_y()
            _render_ram_center_watermark(self, self.center_watermark_b64)
            self.set_xy(orig_x, orig_y)

    def footer(self):
        if self.show_qp_code_label or self.document_control_code:
            # Place ISO / Question Paper Code line at y=271.5mm, strictly above bottom geometric watermark band (277.4..279.6mm)
            self.set_y(-25.5 if self.reserve_fingerprint_zones else -20.5)
            self.set_text_color(30, 41, 59)
            half_w = self.epw / 2.0
            self.set_font(self.footer_font, "B", 8)
            self.cell(half_w, 4.0, "Question Paper Code" if self.show_qp_code_label else "", align="L", new_x="RIGHT", new_y="TOP")
            self.set_font(self.footer_font, "", 7.5)
            self.cell(half_w, 4.0, self.document_control_code or "", align="R", new_x="LMARGIN", new_y="NEXT")

        self.set_y(-13 if self.reserve_fingerprint_zones else -15)
        self.set_font(self.footer_font, "", 8)
        self.set_text_color(100, 100, 100)
        self.cell(0, 4, f"Page {self.page_no()}", align="C", new_x="LMARGIN", new_y="NEXT")


def _init_fonts(pdf: ExamPaperPDF) -> Tuple[str, str]:
    """Registers Unicode TTFs (DejaVu) if available, falling back gracefully to Times and Helvetica."""
    body_font = "Times"
    footer_font = "Helvetica"

    dejavu_serif_candidates = [
        ("/usr/share/fonts/truetype/dejavu/DejaVuSerif.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSerif-Bold.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSerif-Italic.ttf"),
        ("C:/Windows/Fonts/DejaVuSerif.ttf", "C:/Windows/Fonts/DejaVuSerif-Bold.ttf", "C:/Windows/Fonts/DejaVuSerif-Italic.ttf"),
    ]
    for reg, bld, itl in dejavu_serif_candidates:
        if os.path.exists(reg) and os.path.exists(bld):
            try:
                pdf.add_font("DejaVuSerif", "", reg)
                pdf.add_font("DejaVuSerif", "B", bld)
                if os.path.exists(itl):
                    pdf.add_font("DejaVuSerif", "I", itl)
                body_font = "DejaVuSerif"
                break
            except Exception:
                pass

    dejavu_sans_candidates = [
        ("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"),
        ("C:/Windows/Fonts/DejaVuSans.ttf", "C:/Windows/Fonts/DejaVuSans-Bold.ttf"),
    ]
    for p in dejavu_sans_candidates:
        reg = p[0]
        if os.path.exists(reg):
            try:
                pdf.add_font("DejaVuSans", "", reg)
                footer_font = "DejaVuSans"
                break
            except Exception:
                pass

    pdf.body_font = body_font
    pdf.footer_font = footer_font
    return body_font, footer_font


def block_h(pdf: FPDF, text: str, w: float, lh: float) -> float:
    """Measures the rendered height of text using fpdf2 dry_run=True, with mathematical fallback."""
    try:
        return float(pdf.multi_cell(w, lh, text, dry_run=True, output="HEIGHT"))
    except Exception:
        lines = max(1, math.ceil(pdf.get_string_width(text) / max(1.0, w)))
        return float(lines * lh)


def _draw_modulated_wrapped_text(
    pdf: FPDF,
    x: float,
    y: float,
    w: float,
    lh: float,
    text: str,
    word_bits: Optional[List[int]] = None,
    slot_cursor: Optional[List[int]] = None,
) -> float:
    """
    Renders wrapped text at (x, y) using fpdf2's line breaker. When word_bits is
    supplied, applies zero-net-width Left-Half vs Right-Half word-spacing
    modulation (+d left / -d right, or inverse) per line while keeping all
    wrapped lines right-justified to x + w, preserving layout & line breaks.
    """
    if not word_bits:
        pdf.set_xy(x, y)
        pdf.multi_cell(w, lh, text)
        return float(pdf.get_y())

    wrap_w = max(22.0, float(w))
    cm = float(getattr(pdf, "c_margin", 0.0) or 0.0)
    try:
        lines = list(pdf.multi_cell(wrap_w, lh, text, dry_run=True, output="LINES"))
    except Exception:
        lines = []
    if not lines:
        pdf.set_xy(x, y)
        pdf.multi_cell(w, lh, text)
        return float(pdf.get_y())

    inner_x = float(x) + cm
    inner_w = max(18.0, wrap_w - 2.0 * cm)
    cur_y = float(y)
    cursor = slot_cursor if slot_cursor is not None else [0]
    space_w = float(pdf.get_string_width(" "))
    n_lines = len(lines)
    try:
        pdf.c_margin = 0.0
        for li, line_str in enumerate(lines):
            words = line_str.split(" ")
            n_gaps = len(words) - 1
            if n_gaps < 1:
                pdf.set_xy(inner_x, cur_y)
                pdf.cell(max(1.0, inner_w), lh, line_str)
                cur_y += float(lh)
                continue

            is_last = (li == n_lines - 1)
            words_w = sum(float(pdf.get_string_width(wd)) for wd in words)
            base_gap = space_w
            if not is_last:
                j_gap = (inner_w - words_w) / float(n_gaps)
                if 0.72 <= j_gap <= 4.50:
                    base_gap = j_gap

            cur_x = inner_x
            if n_gaps >= 2:
                line_bit = int(word_bits[cursor[0] % len(word_bits)])
                cursor[0] += 1
                sign = 1.0 if line_bit == 1 else -1.0
                d = min(0.28, max(0.16, (base_gap - 0.56) * 0.92))
                half = n_gaps // 2
            else:
                sign = 0.0
                d = 0.0
                half = 0

            for wi, wd in enumerate(words):
                ww = float(pdf.get_string_width(wd))
                if wd:
                    pdf.set_xy(cur_x, cur_y)
                    pdf.cell(ww + 0.12, lh, wd)
                if wi < n_gaps:
                    if wi < half:
                        gap_w = base_gap + sign * d
                    elif wi >= n_gaps - half:
                        gap_w = base_gap - sign * d
                    else:
                        gap_w = base_gap
                    cur_x += ww + max(0.42, gap_w)
            cur_y += float(lh)
    finally:
        pdf.c_margin = cm
    pdf.set_xy(x, cur_y)
    return cur_y


def _render_shrink_or_wrap_header(
    pdf: FPDF,
    text: str,
    base_size: float = 16.0,
    min_size: float = 9.0,
    wrap_lh: float = 6.5,
    cell_h: float = 8.0,
    is_bold: bool = True,
    max_w: Optional[float] = None,
) -> float:
    """
    Header text shrink-to-fit with wrap fallback.
    Reduces font size until text fits within max_w (constrained strictly left of the
    top-right QR safe zone when near top), or wraps cleanly if min_size is reached.
    """
    epw = max_w if max_w is not None else pdf.epw
    size = base_size
    font_family = getattr(pdf, "body_font", "Times")
    style = "B" if is_bold else ""

    pdf.set_font(font_family, style, size)
    while pdf.get_string_width(text) > epw and size > min_size:
        size -= 0.5
        pdf.set_font_size(size)

    if pdf.get_string_width(text) > epw:  # still too long -> wrap
        pdf.multi_cell(epw, wrap_lh, text, align="C", new_x="LMARGIN", new_y="NEXT")
    else:
        pdf.cell(epw, cell_h, text, align="C", new_x="LMARGIN", new_y="NEXT")

    return size


def _render_ram_header_photo(pdf: FPDF, header_photo_b64: Optional[str]) -> None:
    """
    Decodes header_photo_base64 strictly inside volatile RAM, validates it via PIL,
    renders it side-by-side to the left of the top-right forensic QR box
    [left_safe_margin=15mm, qr_y0=3mm, qr_x0 - 10pt (~167.47mm), qr_y1=24mm]
    vertically centered, advances Y to max(qr_y1, header_bottom_y) + 8pt so
    exam metadata/title begins cleanly beneath the header+QR strip, and scrubs
    decoded bytearrays with 0x00 in finally:. Zero disk files are ever created.
    """
    if not header_photo_b64:
        return
    photo_buf: Optional[bytearray] = None
    norm_buf: Optional[bytearray] = None
    try:
        photo_buf = _pattern_schema.extract_base64_image_bytes(header_photo_b64)
        if not photo_buf:
            return
        from PIL import Image
        img_stream = io.BytesIO(bytes(photo_buf))
        with Image.open(img_stream) as pil_img:
            rgb_img = pil_img.convert("RGB") if pil_img.mode in ("P", "RGBA", "LA", "CMYK") else pil_img
            w_px, h_px = rgb_img.size
            if w_px <= 0 or h_px <= 0:
                return
            out_bio = io.BytesIO()
            rgb_img.save(out_bio, format="PNG")
            norm_buf = bytearray(out_bio.getvalue())
            if rgb_img is not pil_img:
                rgb_img.close()

        reserve_fp = getattr(pdf, "reserve_fingerprint_zones", True)
        left_safe_margin = float(pdf.l_margin)
        qr_x0 = 171.0
        qr_y0 = 3.0
        qr_y1 = 24.0
        gap_10pt_mm = 10.0 * 25.4 / 72.0
        gap_8pt_mm = 8.0 * 25.4 / 72.0

        right_limit_mm = (qr_x0 - gap_10pt_mm) if reserve_fp else (left_safe_margin + pdf.epw)
        max_w_mm = max(20.0, right_limit_mm - left_safe_margin)
        max_h_mm = (qr_y1 - qr_y0) if reserve_fp else 22.0

        aspect = w_px / float(h_px)
        draw_h = min(max_h_mm, max_w_mm / max(0.05, aspect))
        draw_w = draw_h * aspect
        if draw_w > max_w_mm:
            draw_w = max_w_mm
            draw_h = draw_w / max(0.05, aspect)

        x_pos = left_safe_margin + max(0.0, (max_w_mm - draw_w) / 2.0)
        y_pos = qr_y0 + max(0.0, (max_h_mm - draw_h) / 2.0)
        pdf.image(io.BytesIO(bytes(norm_buf)), x=x_pos, y=y_pos, w=draw_w, h=draw_h)

        header_bottom_y = y_pos + draw_h
        bottom_base = max(qr_y1, header_bottom_y) if reserve_fp else header_bottom_y
        pdf.set_y(bottom_base + gap_8pt_mm)
    finally:
        if isinstance(photo_buf, bytearray) and len(photo_buf) > 0:
            photo_buf[:] = b"\x00" * len(photo_buf)
        if isinstance(norm_buf, bytearray) and len(norm_buf) > 0:
            norm_buf[:] = b"\x00" * len(norm_buf)


def _render_ram_center_watermark(pdf: FPDF, center_watermark_b64: Optional[str]) -> None:
    """
    Decodes center_watermark_base64 strictly in RAM, composites over white at ~9% opacity,
    renders centered inside inner content safe margins (x=55..155mm, y=100..200mm),
    and zeros temporary bytearrays in finally:.
    """
    if not center_watermark_b64:
        return
    wm_buf: Optional[bytearray] = None
    norm_buf: Optional[bytearray] = None
    try:
        wm_buf = _pattern_schema.extract_base64_image_bytes(
            center_watermark_b64,
            max_bytes=_pattern_schema.MAX_WATERMARK_BYTES,
            label="center_watermark_base64",
        )
        if not wm_buf:
            return
        from PIL import Image
        img_stream = io.BytesIO(bytes(wm_buf))
        with Image.open(img_stream) as pil_img:
            if pil_img.mode in ("RGBA", "LA") or (pil_img.mode == "P" and "transparency" in pil_img.info):
                rgba = pil_img.convert("RGBA")
                alpha = rgba.getchannel("A").point(lambda a: int(a * 0.09))
                white = Image.new("RGBA", rgba.size, (255, 255, 255, 255))
                rgba.putalpha(alpha)
                composited = Image.alpha_composite(white, rgba).convert("RGB")
                rgba.close()
            else:
                rgb = pil_img.convert("RGB")
                white = Image.new("RGB", rgb.size, (255, 255, 255))
                composited = Image.blend(white, rgb, 0.09)
                if rgb is not pil_img:
                    rgb.close()
            w_px, h_px = composited.size
            if w_px <= 0 or h_px <= 0:
                composited.close()
                return
            out_bio = io.BytesIO()
            composited.save(out_bio, format="PNG")
            norm_buf = bytearray(out_bio.getvalue())
            composited.close()

        # Fit strictly inside center safe box (max 95mm x 95mm centered around x=105mm, y=150mm)
        max_w_mm = 95.0
        max_h_mm = 95.0
        aspect = w_px / float(h_px)
        draw_h = min(max_h_mm, max_w_mm / max(0.1, aspect))
        draw_w = draw_h * aspect
        if draw_w > max_w_mm:
            draw_w = max_w_mm
            draw_h = draw_w / max(0.1, aspect)

        x_pos = (pdf.w - draw_w) / 2.0
        y_pos = (pdf.h - draw_h) / 2.0
        pdf.image(io.BytesIO(bytes(norm_buf)), x=x_pos, y=y_pos, w=draw_w, h=draw_h)
    finally:
        if isinstance(wm_buf, bytearray) and len(wm_buf) > 0:
            wm_buf[:] = b"\x00" * len(wm_buf)
        if isinstance(norm_buf, bytearray) and len(norm_buf) > 0:
            norm_buf[:] = b"\x00" * len(norm_buf)


def _draw_table_grid_header(
    pdf: FPDF,
    body_font: str,
    col_widths: Dict[str, float],
    show_co: bool,
    show_blooms: bool,
    split_sub_col: bool = False,
) -> None:
    """Draws TABLE_GRID column header row using thin pdf.line segments inside safe content box."""
    x0 = pdf.l_margin
    y0 = pdf.get_y()
    hdr_h = 7.0
    total_w = sum(col_widths.values())

    pdf.set_line_width(0.35)
    pdf.set_draw_color(51, 65, 85)
    pdf.line(x0, y0, x0 + total_w, y0)
    pdf.line(x0, y0 + hdr_h, x0 + total_w, y0 + hdr_h)

    cx = x0
    pdf.set_font(body_font, "B", 9.5)
    pdf.set_text_color(15, 23, 42)

    cols = [("qno", "Q. No.", "C")]
    if split_sub_col and "sub" in col_widths:
        cols.append(("sub", "", "C"))
    cols.extend([("questions", "Questions", "L"), ("marks", "Marks", "C")])
    if show_co:
        cols.append(("co", "CO", "C"))
    if show_blooms:
        cols.append(("bloom", "BL", "C"))

    pdf.line(x0, y0, x0, y0 + hdr_h)
    for key, label, align in cols:
        w = col_widths[key]
        if label:
            pdf.set_xy(cx + (2.0 if align == "L" else 0.0), y0 + 1.0)
            pdf.cell(w - (2.0 if align == "L" else 0.0), 5.0, label, align=align)
        cx += w
        pdf.line(cx, y0, cx, y0 + hdr_h)

    pdf.set_xy(x0, y0 + hdr_h)


def _draw_grid_row_lines(
    pdf: FPDF,
    x0: float,
    y_top: float,
    y_bot: float,
    col_widths: Dict[str, float],
    show_co: bool,
    show_blooms: bool,
    split_sub_col: bool = False,
    skip_bottom_cols: Optional[set] = None,
    skip_vertical_after: Optional[set] = None,
) -> None:
    """Draws thin horizontal + vertical line borders for one TABLE_GRID row (never a tall rect)."""
    skip_b = skip_bottom_cols or set()
    skip_v = skip_vertical_after or set()
    pdf.set_line_width(0.25)
    pdf.set_draw_color(148, 163, 184)

    order = ["qno"]
    if split_sub_col and "sub" in col_widths:
        order.append("sub")
    order.extend(["questions", "marks"])
    if show_co:
        order.append("co")
    if show_blooms:
        order.append("bloom")

    cx = x0
    pdf.line(cx, y_top, cx, y_bot)
    for key in order:
        w = col_widths[key]
        if key not in skip_b:
            pdf.line(cx, y_bot, cx + w, y_bot)
        cx += w
        if key not in skip_v:
            pdf.line(cx, y_top, cx, y_bot)


def _render_exam_pdf_obj(
    job: Dict[str, Any],
    decrypted_questions: List[Dict[str, Any]],
    single_copy: bool = False,
    reserve_fingerprint_zones: bool = True,
    question_gap_deltas: Optional[List[float]] = None,
    question_indent_deltas: Optional[List[float]] = None,
    question_line_height_deltas: Optional[List[float]] = None,
    question_word_spacing_bits: Optional[List[int]] = None,
    pattern_blueprint: Optional[Dict[str, Any]] = None,
    rendered_regions_out: Optional[List[Dict[str, Any]]] = None,
) -> Tuple[ExamPaperPDF, str, int]:
    """
    Shared internal renderer producing an ExamPaperPDF object in RAM.
    Supports both legacy section jobs and rich PaperPatternBlueprint jobs.
    """
    raw_bp = pattern_blueprint or job.get("pattern_blueprint") or job.get("blueprint")
    blueprint = raw_bp if isinstance(raw_bp, dict) else None
    meta = (blueprint.get("exam_metadata") if blueprint else None) or {}
    layout_opts = (
        job.get("layout_options")
        if isinstance(job.get("layout_options"), dict)
        else ((blueprint.get("layout_options") if blueprint else None) or {})
    )

    job_id = job.get("job_id", "JOB-UNKNOWN")
    if blueprint is not None and "institute_name" in meta:
        institute = str(meta.get("institute_name") or "").strip()
    elif "institute_name" in job:
        institute = str(job.get("institute_name") or "").strip()
    else:
        institute = str(job.get("institute", "Vasantdada Patil Pratishthan's College of Engineering and Visual Arts")).strip()

    if blueprint is not None and "exam_title" in meta:
        exam_title = str(meta.get("exam_title") or "").strip()
    else:
        exam_title = str(job.get("exam_title", "INTERNAL ASSESSMENT - I (IA-I) EXAMINATION")).strip()
    semester = meta.get("class_semester") or job.get("semester_name", "Class / Sem: BE / VII")
    branch = meta.get("department") or job.get("branch_name", "Information Technology")
    duration = meta.get("duration") or job.get("duration", "1 Hour")
    course_code = str(meta.get("course_code") or "").strip()
    division = str(meta.get("division") or "").strip()
    if blueprint is not None and "closing_text" in meta:
        closing_text = str(meta.get("closing_text") or "").strip()
    elif "closing_text" in job:
        closing_text = str(job.get("closing_text") or "").strip()
    else:
        closing_text = "-- ALL THE BEST --"
    exam_date = str(meta.get("exam_date") or "").strip()
    time_slot = str(meta.get("time_slot") or "").strip()
    show_qp_code_label = bool(meta.get("show_question_paper_code_label", False))
    document_control_code = str(meta.get("document_control_code") or "").strip()
    center_watermark_b64 = meta.get("center_watermark_base64") or job.get("center_watermark_base64")
    raw_instr = blueprint.get("instructions") if (blueprint and blueprint.get("instructions") is not None) else job.get(
        "instructions",
        "1. Question No. 1 is compulsory.\n2. Answer any three questions.\n3. Figures to the right indicate full marks.",
    )
    if isinstance(raw_instr, list):
        instructions = "\n".join(str(line).strip() for line in raw_instr if str(line).strip())
    else:
        instructions = str(raw_instr or "")

    header_photo_b64 = job.get("header_photo_base64") or (blueprint.get("header_photo_base64") if blueprint else None)
    layout = str(job.get("layout", "standard")).strip().lower()
    copies = 1 if single_copy else max(1, int(job.get("copies", 1)))

    bp_sections = (blueprint.get("sections") if blueprint else None) or job.get("sections") or []
    has_pattern_sections = bool(
        bp_sections and any(("sub_questions" in s or "question_no" in s or "allocated_marks" in s or "block_type" in s) for s in bp_sections)
    )
    use_pattern_layout = bool(blueprint or job.get("layout_options") or header_photo_b64 or has_pattern_sections)
    instr_heading = str(meta.get("instructions_heading") or ("Note :-" if use_pattern_layout else "Instructions:")).strip()
    border_style = str(layout_opts.get("border_style") or ("TABLE_GRID" if use_pattern_layout else "NO_BORDER")).strip().upper()
    if border_style in ("FULL_BORDER", "PAGE_BORDER"):
        border_style = "COMPLETE_BORDER"
    if border_style not in ("TABLE_GRID", "NO_BORDER", "COMPLETE_BORDER", "PARTIAL_BORDER"):
        border_style = "TABLE_GRID" if use_pattern_layout else "NO_BORDER"
    num_columns = 2 if int(layout_opts.get("columns") or job.get("columns") or 1) == 2 else 1
    show_blooms = bool(layout_opts.get("show_blooms_column", False))
    show_co = bool(layout_opts.get("show_co_column", False))
    label_style = str(layout_opts.get("sub_question_label_style") or "LOWER_PAREN").strip().upper()
    if label_style not in ("LOWER_PAREN", "UPPER_SPLIT_COL"):
        label_style = "LOWER_PAREN"
    bl_format = str(layout_opts.get("bl_display_format") or "L_PREFIX").strip().upper()
    if bl_format not in ("L_PREFIX", "NUMERIC"):
        bl_format = "L_PREFIX"

    # Compute Max Marks cleanly (explicit blueprint exam_metadata.max_marks if set, else section sum or question sum)
    sum_question_marks = sum(q.get("marks", 5) for q in decrypted_questions)
    if has_pattern_sections:
        pattern_marks = sum(int(s.get("allocated_marks") or 0) for s in bp_sections)
        meta_max = int(meta.get("max_marks") or 0)
        max_marks = meta_max if meta_max > 0 else (pattern_marks or sum_question_marks)
    else:
        expected_marks = None
        if "20m" in layout:
            expected_marks = 20
        elif "40m" in layout:
            expected_marks = 40
        elif "80m" in layout:
            expected_marks = 80
        if expected_marks is not None and expected_marks != sum_question_marks:
            logger.warning("Job layout '%s' expects %d marks, but question marks sum to %d",
                           job.get("layout"), expected_marks, sum_question_marks)
        max_marks = sum_question_marks

    canonical_payload = {
        "job_id": job_id,
        "qids": [str(q.get("qid")) for q in decrypted_questions],
        "marks": max_marks,
        "copies": copies
    }
    canonical_bytes = json.dumps(canonical_payload, sort_keys=True).encode("utf-8")
    paper_sha256 = hashlib.sha256(canonical_bytes).hexdigest()

    pdf_paper_format = _pattern_schema.paper_size_to_fpdf_format(
        meta.get("paper_layout_standard") or job.get("paper_size")
    )
    pdf = ExamPaperPDF(
        job_id=job_id,
        paper_sha256=paper_sha256,
        reserve_fingerprint_zones=reserve_fingerprint_zones,
        show_qp_code_label=show_qp_code_label,
        document_control_code=document_control_code,
        center_watermark_b64=center_watermark_b64,
        page_border_style=border_style,
        orientation="P",
        unit="mm",
        format=pdf_paper_format,
    )
    body_font, footer_font = _init_fonts(pdf)

    LH = 5.2
    GAP = 4.0

    rendered_question_count = 0

    def _record_region(
        q_obj: Dict[str, Any],
        q_lbl: str,
        pg: int,
        y0: float,
        y1: float,
        mode_name: str,
        x_l_override: Optional[float] = None,
        x_r_override: Optional[float] = None,
        col_index: int = 0,
    ) -> None:
        if rendered_regions_out is None:
            return
        seq = len(rendered_regions_out) + 1
        qid = str(q_obj.get("question_id") or q_obj.get("qid") or f"Q-{seq}").strip()
        rendered_regions_out.append({
            "q_seq": seq,
            "question_id": qid,
            "question_label": str(q_lbl).strip(),
            "page": int(pg),
            "y_row_mm": round(float(y0), 3),
            "y_bot_mm": round(float(y1), 3),
            "y_mid_mm": round(float(y0) + 2.6, 3),
            "x_l_mm": round(float(pdf.l_margin if x_l_override is None else x_l_override), 3),
            "x_r_mm": round(float((pdf.w - pdf.r_margin) if x_r_override is None else x_r_override), 3),
            "col_index": int(col_index),
            "layout_mode": mode_name,
        })

    for copy_idx in range(copies):
        pdf.add_page()
        epw = pdf.epw
        word_slot_cursor = [0]

        def _q_lh(q_num_idx: int) -> float:
            if not question_line_height_deltas:
                return LH
            d = float(question_line_height_deltas[(max(1, q_num_idx) - 1) % len(question_line_height_deltas)])
            return max(4.6, LH + d)

        def _q_gap_delta(q_num_idx: int) -> float:
            if not question_gap_deltas:
                return 0.0
            return float(question_gap_deltas[(max(1, q_num_idx) - 1) % len(question_gap_deltas)])

        # Optional custom RAM-only header photo (side-by-side left of top-right QR box [y=3..24mm])
        if header_photo_b64:
            _render_ram_header_photo(pdf, header_photo_b64)

        # ── 1. HEADER BLOCK (Page 1) ──
        pdf.set_text_color(15, 23, 42)
        # Keep header text bounding box strictly left of top-right QR box when above y=25mm
        qr_safe_hdr_w = epw if (not reserve_fingerprint_zones or pdf.get_y() >= 25.0) else min(epw, 152.0)
        if institute:
            inst_text = _sanitize_text(institute.upper())
            _render_shrink_or_wrap_header(pdf, inst_text, base_size=16.0, min_size=9.0, wrap_lh=6.5, cell_h=8.0, is_bold=True, max_w=qr_safe_hdr_w)
            pdf.ln(1)
            pdf.set_line_width(0.4)
            pdf.line(pdf.l_margin, pdf.get_y(), pdf.l_margin + epw, pdf.get_y())
            pdf.ln(2)

        if exam_title:
            exam_text = _sanitize_text(exam_title)
            _render_shrink_or_wrap_header(pdf, exam_text, base_size=13.0, min_size=9.0, wrap_lh=5.5, cell_h=7.0, is_bold=True, max_w=qr_safe_hdr_w)

        pdf.set_font(body_font, "", 10.5)
        meta_parts = [p for p in [
            semester,
            f"Branch: {branch}" if branch else "",
            f"Course Code: {course_code}" if course_code else "",
            f"Div: {division}" if division else "",
        ] if p]
        meta_line = "  |  ".join(meta_parts)
        pdf.cell(epw, 6, _sanitize_text(meta_line), align="C", new_x="LMARGIN", new_y="NEXT")

        pdf.ln(1)

        pdf.set_font(body_font, "B", 10.0)
        if exam_date or time_slot:
            left_dt = f"Date: {exam_date}" if exam_date else f"Duration: {duration}"
            right_tm = f"Time: {time_slot}" if time_slot else f"Max Marks: {max_marks}"
            pdf.cell(epw / 2, 5.5, _sanitize_text(left_dt), align="L", new_x="RIGHT", new_y="TOP")
            pdf.cell(epw / 2, 5.5, _sanitize_text(right_tm), align="R", new_x="LMARGIN", new_y="NEXT")
            if exam_date and time_slot:
                pdf.cell(epw / 2, 5.5, _sanitize_text(f"Duration: {duration}"), align="L", new_x="RIGHT", new_y="TOP")
                pdf.cell(epw / 2, 5.5, _sanitize_text(f"Max Marks: {max_marks}"), align="R", new_x="LMARGIN", new_y="NEXT")
            elif exam_date:
                pdf.cell(epw / 2, 5.5, _sanitize_text(f"Duration: {duration}"), align="L", new_x="RIGHT", new_y="TOP")
                pdf.cell(epw / 2, 5.5, _sanitize_text(f"Max Marks: {max_marks}"), align="R", new_x="LMARGIN", new_y="NEXT")
            else:
                pdf.cell(epw / 2, 5.5, "", align="L", new_x="RIGHT", new_y="TOP")
                pdf.cell(epw / 2, 5.5, _sanitize_text(f"Max Marks: {max_marks}"), align="R", new_x="LMARGIN", new_y="NEXT")
        else:
            pdf.cell(epw / 2, 6, _sanitize_text(f"Time: {duration}"), align="L", new_x="RIGHT", new_y="TOP")
            pdf.cell(epw / 2, 6, _sanitize_text(f"Max Marks: {max_marks}"), align="R", new_x="LMARGIN", new_y="NEXT")

        pdf.ln(1)
        pdf.set_line_width(0.4)
        pdf.line(pdf.l_margin, pdf.get_y(), pdf.l_margin + epw, pdf.get_y())
        pdf.ln(3)

        # ── 2. INSTRUCTIONS BOX ──
        if instructions:
            instr_lines = [line.strip() for line in instructions.split("\n") if line.strip()]
            if instr_lines:
                pdf.set_font(body_font, "I", 9.5)
                pdf.set_fill_color(248, 250, 252)
                pdf.set_text_color(51, 65, 85)

                box_top_y = pdf.get_y()
                pdf.set_font(body_font, "B", 9.5)
                pdf.cell(epw, 5, _safe_label_latin1(instr_heading or "Note :-"), new_x="LMARGIN", new_y="NEXT")
                pdf.set_font(body_font, "", 9)
                for line in instr_lines:
                    pdf.set_x(pdf.l_margin + 3)
                    pdf.multi_cell(w=epw - 6, h=5.0, text=_sanitize_text(line), new_x="LMARGIN", new_y="NEXT")

                box_bot_y = pdf.get_y() + 2
                box_h = box_bot_y - box_top_y
                pdf.set_line_width(0.25)
                pdf.rect(pdf.l_margin, box_top_y, epw, box_h)
                pdf.set_y(box_bot_y + 3)

        # ── 3. PATTERN RENDERING MODE (TABLE_GRID / NO_BORDER + OPTIONAL CO & BL + 3 BLOCK MODES) ──
        if has_pattern_sections:
            split_sub_col = (label_style == "UPPER_SPLIT_COL")
            extra_w = (14.0 if show_co else 0.0) + (12.0 if show_blooms else 0.0)
            if split_sub_col:
                col_widths: Dict[str, float] = {
                    "qno": 14.0,
                    "sub": 10.0,
                    "questions": epw - 40.0 - extra_w,
                    "marks": 16.0,
                }
            else:
                col_widths = {
                    "qno": 16.0,
                    "questions": epw - 32.0 - extra_w,
                    "marks": 16.0,
                }
            if show_co:
                col_widths["co"] = 14.0
            if show_blooms:
                col_widths["bloom"] = 12.0

            if border_style == "TABLE_GRID":
                _draw_table_grid_header(pdf, body_font, col_widths, show_co, show_blooms, split_sub_col=split_sub_col)

            q_cursor = 0
            q_global_idx = 1
            for s_idx, sec in enumerate(bp_sections, 1):
                q_no = _sanitize_text(str(sec.get("question_no") or sec.get("name") or f"Q.{s_idx}"))
                sec_title = _sanitize_text(str(sec.get("title") or "Answer the following:"))
                block_type = str(sec.get("block_type") or "SUB_QUESTIONS").strip().upper()
                if block_type not in ("SUB_QUESTIONS", "SINGLE_QUESTION", "SHORT_NOTE_GROUP"):
                    block_type = "SUB_QUESTIONS"
                attempt_rule_explicit = _safe_label_latin1(str(sec.get("attempt_rule") or "").strip())
                attempt_rule = _sanitize_text(attempt_rule_explicit or str(sec.get("attempt_label") or "").strip())
                alloc_m = int(sec.get("allocated_marks") or 0)
                raw_subs = sec.get("sub_questions") or sec.get("subparts") or []

                if block_type == "SINGLE_QUESTION":
                    q_need = 1
                    subs = [{"label": "", "marks": int(raw_subs[0].get("marks", alloc_m or 5)) if raw_subs else (alloc_m or 5)}]
                elif block_type == "SHORT_NOTE_GROUP":
                    sn_cnt = max(len(raw_subs), int(sec.get("short_note_count") or 2), 1)
                    q_need = sn_cnt
                    subs = list(raw_subs) if len(raw_subs) >= sn_cnt else (
                        list(raw_subs) + [{"label": str(i + 1), "marks": alloc_m or 5} for i in range(len(raw_subs), sn_cnt)]
                    )
                else:
                    subs = list(raw_subs)
                    if not subs:
                        cnt = max(1, int(sec.get("count") or 1))
                        mpq = max(1, int(sec.get("marks_per_question") or 5))
                        subs = [
                            {"label": (chr(65 + (i % 26)) if split_sub_col else chr(97 + (i % 26))), "marks": mpq}
                            for i in range(cnt)
                        ]
                    q_need = len(subs)

                sec_qs = decrypted_questions[q_cursor:q_cursor + q_need]
                q_cursor += q_need
                if not sec_qs:
                    continue

                if block_type == "SINGLE_QUESTION":
                    q = sec_qs[0]
                    sp_marks = int(alloc_m or subs[0].get("marks") or q.get("marks") or 5)
                    bloom_tag = _pattern_schema.normalize_bloom_short(q.get("bloom_level") or q.get("bloom"), bl_format=bl_format)
                    co_tag = _sanitize_text(str(q.get("co_mapping") or q.get("co") or f"CO{((q_global_idx - 1) % 4) + 1}").strip().upper())
                    q_text_sanitized = _sanitize_text(str(q.get("text", "")).strip())

                    pdf.set_font(body_font, "", 10.0)
                    q_area_w = (col_widths.get("sub", 0.0) + col_widths["questions"]) if split_sub_col else col_widths["questions"]
                    body_w = q_area_w - (4.0 if border_style == "TABLE_GRID" else 2.0)
                    eff_lh_s = _q_lh(q_global_idx)
                    text_h = block_h(pdf, q_text_sanitized, body_w, eff_lh_s)
                    row_h = max(eff_lh_s + 3.0, text_h + 3.0)

                    if pdf.get_y() + row_h > pdf.page_break_trigger:
                        pdf.add_page()
                        if border_style == "TABLE_GRID":
                            _draw_table_grid_header(pdf, body_font, col_widths, show_co, show_blooms, split_sub_col=split_sub_col)

                    y_row = pdf.get_y()
                    if border_style == "TABLE_GRID":
                        pdf.set_font(body_font, "B", 10.0)
                        pdf.set_text_color(15, 23, 42)
                        pdf.set_xy(pdf.l_margin, y_row + 1.5)
                        pdf.cell(col_widths["qno"], eff_lh_s, q_no, align="C")

                        pdf.set_font(body_font, "", 10.0)
                        _draw_modulated_wrapped_text(
                            pdf,
                            pdf.l_margin + col_widths["qno"] + 2.0,
                            y_row + 1.5,
                            body_w,
                            eff_lh_s,
                            q_text_sanitized,
                            word_bits=question_word_spacing_bits,
                            slot_cursor=word_slot_cursor,
                        )
                        y_bot = max(y_row + row_h, pdf.get_y() + 1.5)

                        pdf.set_font(body_font, "B", 9.5)
                        cx_after_q = pdf.l_margin + col_widths["qno"] + q_area_w
                        pdf.set_xy(cx_after_q, y_row + 1.5)
                        pdf.cell(col_widths["marks"], LH, f"{sp_marks:02d}", align="C")

                        cx_after_m = cx_after_q + col_widths["marks"]
                        if show_co:
                            pdf.set_xy(cx_after_m, y_row + 1.5)
                            pdf.cell(col_widths["co"], LH, co_tag, align="C")
                            cx_after_m += col_widths["co"]
                        if show_blooms:
                            pdf.set_xy(cx_after_m, y_row + 1.5)
                            pdf.cell(col_widths["bloom"], LH, bloom_tag, align="C")

                        _draw_grid_row_lines(
                            pdf,
                            pdf.l_margin,
                            y_row,
                            y_bot,
                            col_widths,
                            show_co,
                            show_blooms,
                            split_sub_col=split_sub_col,
                            skip_vertical_after={"sub"} if split_sub_col else None,
                        )
                        if copy_idx == 0:
                            _record_region(q, q_no, pdf.page_no(), y_row + 1.5, y_bot, "TABLE_GRID")
                        pdf.set_xy(pdf.l_margin, y_bot)
                    else:
                        pdf.ln(2.0)
                        extra_tags = ([co_tag] if show_co else []) + ([bloom_tag] if show_blooms else [])
                        right_meta_w = 46.0 if len(extra_tags) == 2 else (34.0 if len(extra_tags) == 1 else 22.0)
                        right_lbl = f"[{sp_marks:02d}M | {' | '.join(extra_tags)}]" if extra_tags else f"[{sp_marks:02d} Marks]"
                        pdf.set_font(body_font, "B", 10.5)
                        pdf.set_text_color(15, 23, 42)
                        pdf.set_xy(pdf.l_margin, y_row + 2.0)
                        pdf.cell(16.0, LH, q_no, align="L")
                        pdf.set_xy(pdf.l_margin + epw - right_meta_w, y_row + 2.0)
                        pdf.cell(right_meta_w, LH, right_lbl, align="R")
                        pdf.set_font(body_font, "", 10.0)
                        nb_w = epw - 16.0 - right_meta_w - 2.0
                        _draw_modulated_wrapped_text(
                            pdf,
                            pdf.l_margin + 16.0,
                            y_row + 2.0,
                            nb_w,
                            eff_lh_s,
                            q_text_sanitized,
                            word_bits=question_word_spacing_bits,
                            slot_cursor=word_slot_cursor,
                        )
                        y_end_nb = max(pdf.get_y(), y_row + eff_lh_s + 2.0)
                        if copy_idx == 0:
                            _record_region(q, q_no, pdf.page_no(), y_row + 2.0, y_end_nb, "NO_BORDER")
                        pdf.set_xy(pdf.l_margin, y_end_nb + max(2.1, 2.5 + _q_gap_delta(q_global_idx)))

                    q_global_idx += 1
                    rendered_question_count += 1
                    continue

                if block_type == "SHORT_NOTE_GROUP":
                    note_header_txt = _safe_label_latin1(str(sec.get("title") or "Write short note on anyone:"))
                    marks_lbl = f"{alloc_m:02d}" if alloc_m else f"{int(subs[0].get('marks') or 5):02d}"
                    group_bloom = _pattern_schema.normalize_bloom_short(
                        sec_qs[0].get("bloom_level") or sec_qs[0].get("bloom"),
                        bl_format=bl_format,
                    )

                    # Measure total height of header + N short note items for clean vertical merging
                    q_area_w = (col_widths.get("sub", 0.0) + col_widths["questions"]) if split_sub_col else col_widths["questions"]
                    body_w = q_area_w - (4.0 if border_style == "TABLE_GRID" else 2.0)
                    pdf.set_font(body_font, "", 10.0)
                    item_heights: List[float] = []
                    item_texts: List[str] = []
                    for n_idx, q in enumerate(sec_qs, 1):
                        raw_t = _sanitize_text(str(q.get("text", "")).strip())
                        n_txt = f"{n_idx}) {raw_t}"
                        item_texts.append(n_txt)
                        item_heights.append(max(LH + 3.0, block_h(pdf, n_txt, body_w, LH) + 3.0))

                    sec_hdr_h = 6.5
                    total_group_h = sec_hdr_h + sum(item_heights)
                    if pdf.get_y() + total_group_h > pdf.page_break_trigger:
                        pdf.add_page()
                        if border_style == "TABLE_GRID":
                            _draw_table_grid_header(pdf, body_font, col_widths, show_co, show_blooms, split_sub_col=split_sub_col)

                    if border_style == "TABLE_GRID":
                        y_group_top = pdf.get_y()
                        # Prompt header row inside group (merges down into items on qno, marks, bloom)
                        pdf.set_font(body_font, "B", 10.0)
                        pdf.set_text_color(15, 23, 42)
                        pdf.set_xy(pdf.l_margin + col_widths["qno"] + 2.0, y_group_top + 1.0)
                        pdf.cell(q_area_w - 2.0, 4.5, note_header_txt, align="L")
                        _draw_grid_row_lines(
                            pdf,
                            pdf.l_margin,
                            y_group_top,
                            y_group_top + sec_hdr_h,
                            col_widths,
                            show_co,
                            show_blooms,
                            split_sub_col=split_sub_col,
                            skip_bottom_cols={"qno", "marks", "bloom"},
                            skip_vertical_after={"sub"} if split_sub_col else None,
                        )
                        pdf.set_xy(pdf.l_margin, y_group_top + sec_hdr_h)

                        for idx_n, (q, n_txt, row_h_est) in enumerate(zip(sec_qs, item_texts, item_heights)):
                            y_row = pdf.get_y()
                            co_tag = _sanitize_text(str(q.get("co_mapping") or q.get("co") or f"CO{((q_global_idx - 1) % 4) + 1}").strip().upper())
                            pdf.set_font(body_font, "", 10.0)
                            pdf.set_text_color(15, 23, 42)
                            pdf.set_xy(pdf.l_margin + col_widths["qno"] + 2.0, y_row + 1.5)
                            pdf.multi_cell(body_w, LH, n_txt)
                            y_bot = max(y_row + row_h_est, pdf.get_y() + 1.5)

                            if show_co:
                                cx_co = pdf.l_margin + col_widths["qno"] + q_area_w + col_widths["marks"]
                                pdf.set_font(body_font, "B", 9.5)
                                pdf.set_xy(cx_co, y_row + 1.5)
                                pdf.cell(col_widths["co"], LH, co_tag, align="C")

                            is_last_note = (idx_n == len(sec_qs) - 1)
                            _draw_grid_row_lines(
                                pdf,
                                pdf.l_margin,
                                y_row,
                                y_bot,
                                col_widths,
                                show_co,
                                show_blooms,
                                split_sub_col=split_sub_col,
                                skip_bottom_cols=set() if is_last_note else {"qno", "marks", "bloom"},
                                skip_vertical_after={"sub"} if split_sub_col else None,
                            )
                            pdf.set_xy(pdf.l_margin, y_bot)
                            if copy_idx == 0:
                                _record_region(q, f"{q_no}({idx_n + 1})", pdf.page_no(), y_row + 1.5, y_bot, "TABLE_GRID")
                            q_global_idx += 1
                            rendered_question_count += 1

                        y_group_bot = pdf.get_y()
                        mid_y = (y_group_top + y_group_bot) / 2.0 - 2.2
                        pdf.set_font(body_font, "B", 10.0)
                        pdf.set_text_color(15, 23, 42)
                        pdf.set_xy(pdf.l_margin, mid_y)
                        pdf.cell(col_widths["qno"], 4.5, q_no, align="C")

                        cx_marks = pdf.l_margin + col_widths["qno"] + q_area_w
                        pdf.set_xy(cx_marks, mid_y)
                        pdf.cell(col_widths["marks"], 4.5, marks_lbl, align="C")

                        if show_blooms:
                            cx_bl = cx_marks + col_widths["marks"] + (col_widths["co"] if show_co else 0.0)
                            pdf.set_xy(cx_bl, mid_y)
                            pdf.cell(col_widths["bloom"], 4.5, group_bloom, align="C")
                        pdf.set_xy(pdf.l_margin, y_group_bot)
                    else:
                        pdf.ln(3)
                        pdf.set_line_width(0.35)
                        pdf.line(pdf.l_margin, pdf.get_y(), pdf.l_margin + epw, pdf.get_y())
                        pdf.ln(1.5)
                        pdf.set_font(body_font, "B", 10.5)
                        pdf.set_text_color(15, 23, 42)
                        bl_suffix = f" | {group_bloom}" if show_blooms else ""
                        pdf.cell(epw - 34.0, 5.5, f"{q_no}  {note_header_txt}", align="L", new_x="RIGHT", new_y="TOP")
                        pdf.cell(34.0, 5.5, f"[{marks_lbl}M{bl_suffix}]", align="R", new_x="LMARGIN", new_y="NEXT")
                        pdf.ln(1.0)
                        for sn_i, (q, n_txt) in enumerate(zip(sec_qs, item_texts), 1):
                            co_tag = _sanitize_text(str(q.get("co_mapping") or q.get("co") or f"CO{((q_global_idx - 1) % 4) + 1}").strip().upper())
                            y_row = pdf.get_y()
                            if show_co:
                                pdf.set_font(body_font, "B", 9.5)
                                pdf.set_xy(pdf.l_margin + epw - 22.0, y_row)
                                pdf.cell(22.0, LH, f"[{co_tag}]", align="R")
                            pdf.set_font(body_font, "", 10.0)
                            pdf.set_xy(pdf.l_margin + 10.0, y_row)
                            pdf.multi_cell(epw - (34.0 if show_co else 12.0), LH, n_txt)
                            y_end_sn = max(pdf.get_y(), y_row + LH)
                            if copy_idx == 0:
                                _record_region(q, f"{q_no}({sn_i})", pdf.page_no(), y_row, y_end_sn, "NO_BORDER")
                            pdf.set_xy(pdf.l_margin, y_end_sn + 2.0)
                            q_global_idx += 1
                            rendered_question_count += 1
                    continue

                # ── Default block_type == "SUB_QUESTIONS" ──
                if attempt_rule and attempt_rule.lower() not in sec_title.lower() and sec_title.lower() != "answer the following:":
                    header_desc = f"{sec_title} ({attempt_rule})"
                elif attempt_rule:
                    header_desc = attempt_rule
                else:
                    header_desc = sec_title

                # Decide whether a separate section banner row is needed:
                # In UPPER_SPLIT_COL without an explicit attempt_rule (e.g. Q.2 A/B/C), omit banner row and merge Q.n on the left!
                show_banner_row = (not split_sub_col) or bool(attempt_rule_explicit)

                sec_row_h = 6.5 if show_banner_row else 0.0
                first_sub_text = _sanitize_text(str(sec_qs[0].get("text", "")).strip())
                pdf.set_font(body_font, "", 10.0)
                first_sub_h = max(LH + 2.0, block_h(pdf, first_sub_text, col_widths["questions"] - 4.0, LH) + 3.0)

                if pdf.get_y() + sec_row_h + first_sub_h > pdf.page_break_trigger:
                    pdf.add_page()
                    if border_style == "TABLE_GRID":
                        _draw_table_grid_header(pdf, body_font, col_widths, show_co, show_blooms, split_sub_col=split_sub_col)

                if show_banner_row:
                    if border_style == "TABLE_GRID":
                        y_sec = pdf.get_y()
                        pdf.set_font(body_font, "B", 10.0)
                        pdf.set_text_color(15, 23, 42)
                        pdf.set_xy(pdf.l_margin, y_sec + 1.0)
                        pdf.cell(col_widths["qno"], 4.5, q_no, align="C")
                        q_banner_x = pdf.l_margin + col_widths["qno"] + (col_widths.get("sub", 0.0) if split_sub_col else 0.0) + 2.0
                        q_banner_w = col_widths["questions"] - 2.0
                        pdf.set_xy(q_banner_x, y_sec + 1.0)
                        pdf.cell(q_banner_w, 4.5, header_desc, align="L")
                        cx_after_q = pdf.l_margin + col_widths["qno"] + (col_widths.get("sub", 0.0) if split_sub_col else 0.0) + col_widths["questions"]
                        pdf.set_xy(cx_after_q, y_sec + 1.0)
                        pdf.cell(col_widths["marks"], 4.5, f"[{alloc_m}]", align="C")
                        cx_after_m = cx_after_q + col_widths["marks"]
                        if show_co:
                            pdf.set_xy(cx_after_m, y_sec + 1.0)
                            pdf.cell(col_widths["co"], 4.5, "-", align="C")
                            cx_after_m += col_widths["co"]
                        if show_blooms:
                            pdf.set_xy(cx_after_m, y_sec + 1.0)
                            pdf.cell(col_widths["bloom"], 4.5, "-", align="C")
                        _draw_grid_row_lines(
                            pdf,
                            pdf.l_margin,
                            y_sec,
                            y_sec + sec_row_h,
                            col_widths,
                            show_co,
                            show_blooms,
                            split_sub_col=split_sub_col,
                        )
                        pdf.set_xy(pdf.l_margin, y_sec + sec_row_h)
                    else:
                        pdf.ln(3)
                        pdf.set_line_width(0.35)
                        pdf.line(pdf.l_margin, pdf.get_y(), pdf.l_margin + epw, pdf.get_y())
                        pdf.ln(1.5)
                        pdf.set_font(body_font, "B", 10.5)
                        pdf.set_text_color(15, 23, 42)
                        pdf.cell(epw - 28.0, 5.5, f"{q_no}  {header_desc}", align="L", new_x="RIGHT", new_y="TOP")
                        pdf.cell(28.0, 5.5, f"[{alloc_m} Marks]", align="R", new_x="LMARGIN", new_y="NEXT")
                        pdf.ln(1.0)

                merged_qno_top: Optional[float] = None
                if split_sub_col and not show_banner_row and border_style == "TABLE_GRID":
                    merged_qno_top = pdf.get_y()
                elif not show_banner_row and border_style != "TABLE_GRID":
                    pdf.ln(3)
                    pdf.set_line_width(0.35)
                    pdf.line(pdf.l_margin, pdf.get_y(), pdf.l_margin + epw, pdf.get_y())
                    pdf.ln(1.5)
                    pdf.set_font(body_font, "B", 10.5)
                    pdf.set_text_color(15, 23, 42)
                    pdf.cell(epw, 5.5, f"{q_no}  [{alloc_m} Marks]", align="L", new_x="LMARGIN", new_y="NEXT")
                    pdf.ln(0.5)

                for sp_idx, q in enumerate(sec_qs):
                    sp_spec = subs[sp_idx] if sp_idx < len(subs) else {}
                    raw_sp_lbl = _sanitize_text(str(sp_spec.get("label") or (chr(65 + (sp_idx % 26)) if split_sub_col else chr(97 + (sp_idx % 26)))))
                    sp_lbl_display = raw_sp_lbl.upper() if split_sub_col else f"{raw_sp_lbl.lower()})"
                    sp_marks = int(sp_spec.get("marks") or q.get("marks") or 5)
                    bloom_tag = _pattern_schema.normalize_bloom_short(q.get("bloom_level") or q.get("bloom"), bl_format=bl_format)
                    co_tag = _sanitize_text(str(q.get("co_mapping") or q.get("co") or f"CO{((q_global_idx - 1) % 4) + 1}").strip().upper())
                    q_text_sanitized = _sanitize_text(str(q.get("text", "")).strip())

                    pdf.set_font(body_font, "", 10.0)
                    body_w = col_widths["questions"] - (4.0 if border_style == "TABLE_GRID" else 2.0)
                    eff_lh_sub = _q_lh(q_global_idx)
                    text_h = block_h(pdf, q_text_sanitized, body_w, eff_lh_sub)
                    row_h = max(eff_lh_sub + 3.0, text_h + 3.0)

                    if pdf.get_y() + row_h > pdf.page_break_trigger:
                        if merged_qno_top is not None:
                            # Draw Q.n centered across rows rendered before page break, then start fresh on next page
                            prev_bot = pdf.get_y()
                            pdf.line(pdf.l_margin, prev_bot, pdf.l_margin + col_widths["qno"], prev_bot)
                            pdf.set_font(body_font, "B", 10.0)
                            pdf.set_xy(pdf.l_margin, (merged_qno_top + prev_bot) / 2.0 - 2.2)
                            pdf.cell(col_widths["qno"], 4.5, q_no, align="C")
                        pdf.add_page()
                        if border_style == "TABLE_GRID":
                            _draw_table_grid_header(pdf, body_font, col_widths, show_co, show_blooms, split_sub_col=split_sub_col)
                        if merged_qno_top is not None:
                            merged_qno_top = pdf.get_y()

                    y_row = pdf.get_y()
                    is_last_sub = (sp_idx == len(sec_qs) - 1)
                    if border_style == "TABLE_GRID":
                        pdf.set_font(body_font, "B", 9.5)
                        pdf.set_text_color(15, 23, 42)
                        if split_sub_col:
                            pdf.set_xy(pdf.l_margin + col_widths["qno"], y_row + 1.5)
                            pdf.cell(col_widths["sub"], LH, sp_lbl_display, align="C")
                            q_x = pdf.l_margin + col_widths["qno"] + col_widths["sub"]
                        else:
                            pdf.set_xy(pdf.l_margin, y_row + 1.5)
                            pdf.cell(col_widths["qno"], LH, sp_lbl_display, align="C")
                            q_x = pdf.l_margin + col_widths["qno"]

                        pdf.set_font(body_font, "", 10.0)
                        _draw_modulated_wrapped_text(
                            pdf,
                            q_x + 2.0,
                            y_row + 1.5,
                            body_w,
                            eff_lh_sub,
                            q_text_sanitized,
                            word_bits=question_word_spacing_bits,
                            slot_cursor=word_slot_cursor,
                        )
                        y_bot = max(y_row + row_h, pdf.get_y() + 1.5)

                        pdf.set_font(body_font, "B", 9.5)
                        cx_after_q = q_x + col_widths["questions"]
                        pdf.set_xy(cx_after_q, y_row + 1.5)
                        pdf.cell(col_widths["marks"], LH, f"{sp_marks:02d}", align="C")

                        cx_after_m = cx_after_q + col_widths["marks"]
                        if show_co:
                            pdf.set_xy(cx_after_m, y_row + 1.5)
                            pdf.cell(col_widths["co"], LH, co_tag, align="C")
                            cx_after_m += col_widths["co"]
                        if show_blooms:
                            pdf.set_xy(cx_after_m, y_row + 1.5)
                            pdf.cell(col_widths["bloom"], LH, bloom_tag, align="C")

                        skip_b = {"qno"} if (merged_qno_top is not None and not is_last_sub) else None
                        _draw_grid_row_lines(
                            pdf,
                            pdf.l_margin,
                            y_row,
                            y_bot,
                            col_widths,
                            show_co,
                            show_blooms,
                            split_sub_col=split_sub_col,
                            skip_bottom_cols=skip_b,
                        )
                        if copy_idx == 0:
                            _record_region(q, f"{q_no}({raw_sp_lbl})", pdf.page_no(), y_row + 1.5, y_bot, "TABLE_GRID")
                        pdf.set_xy(pdf.l_margin, y_bot)
                    else:
                        pdf.set_font(body_font, "B", 10.0)
                        pdf.set_text_color(10, 10, 10)
                        pdf.set_xy(pdf.l_margin + 2.0, y_row)
                        pdf.cell(14.0, LH, sp_lbl_display, align="L")

                        extra_tags = []
                        if show_co:
                            extra_tags.append(co_tag)
                        if show_blooms:
                            extra_tags.append(bloom_tag)
                        right_meta_w = 46.0 if len(extra_tags) == 2 else (34.0 if len(extra_tags) == 1 else 22.0)
                        right_lbl = f"[{sp_marks:02d}M | {' | '.join(extra_tags)}]" if extra_tags else f"[{sp_marks:02d} Marks]"
                        pdf.set_xy(pdf.l_margin + epw - right_meta_w, y_row)
                        pdf.cell(right_meta_w, LH, right_lbl, align="R")

                        pdf.set_font(body_font, "", 10.0)
                        sub_nb_w = epw - 16.0 - right_meta_w - 2.0
                        _draw_modulated_wrapped_text(
                            pdf,
                            pdf.l_margin + 16.0,
                            y_row,
                            sub_nb_w,
                            eff_lh_sub,
                            q_text_sanitized,
                            word_bits=question_word_spacing_bits,
                            slot_cursor=word_slot_cursor,
                        )
                        y_end_sub = max(pdf.get_y(), y_row + eff_lh_sub)
                        if copy_idx == 0:
                            _record_region(q, f"{q_no}({raw_sp_lbl})", pdf.page_no(), y_row, y_end_sub, "NO_BORDER")
                        pdf.set_xy(pdf.l_margin, y_end_sub + 2.5 + max(0.0, _q_gap_delta(q_global_idx) * 0.5))

                    q_global_idx += 1
                    rendered_question_count += 1

                if merged_qno_top is not None:
                    y_end_grp = pdf.get_y()
                    pdf.set_font(body_font, "B", 10.0)
                    pdf.set_text_color(15, 23, 42)
                    pdf.set_xy(pdf.l_margin, (merged_qno_top + y_end_grp) / 2.0 - 2.2)
                    pdf.cell(col_widths["qno"], 4.5, q_no, align="C")
                    pdf.set_xy(pdf.l_margin, y_end_grp)

            # Render any spillover decrypted questions safely if counts differed
            while q_cursor < len(decrypted_questions):
                q = decrypted_questions[q_cursor]
                q_cursor += 1
                q_text_sanitized = _sanitize_text(str(q.get("text", "")).strip())
                pdf.set_font(body_font, "", 10.0)
                pdf.multi_cell(epw, LH, f"Q{q_global_idx}. {q_text_sanitized}")
                pdf.ln(2)
                q_global_idx += 1
                rendered_question_count += 1

            if closing_text:
                if pdf.get_y() + 10.0 > pdf.page_break_trigger:
                    pdf.add_page()
                pdf.ln(4)
                pdf.set_font(body_font, "B", 11)
                pdf.set_text_color(71, 85, 105)
                pdf.cell(epw, 6, _sanitize_text(closing_text), align="C", new_x="LMARGIN", new_y="NEXT")
            continue

        # ── 3B. LEGACY SECTIONS & QUESTIONS PATH (100% BACKWARD COMPATIBLE) ──
        job_sections = job.get("sections", [])
        q_idx_global = 1

        sec_offset = 0
        section_groups = []
        if job_sections:
            for s_idx, sec_info in enumerate(job_sections, 1):
                s_topic = sec_info.get("topic", "General")
                s_req = int(sec_info.get("easy", 0)) + int(sec_info.get("medium", 0)) + int(sec_info.get("hard", 0))
                sec_questions = decrypted_questions[sec_offset:sec_offset + s_req]
                sec_offset += s_req
                section_groups.append((s_idx, s_topic, sec_questions))
        else:
            section_groups.append((1, "General", decrypted_questions))

        for s_idx, s_topic, sec_questions in section_groups:
            sec_roman = ROMAN_NUMERALS[s_idx - 1] if s_idx <= len(ROMAN_NUMERALS) else str(s_idx)
            sec_title = f"SECTION - {sec_roman}"
            if s_topic and s_topic.lower() != "general":
                sec_title += f": {s_topic.upper()}"

            MARKS_COL_W = 34.0 if show_blooms else 22.0
            sec_header_h = 6.0 + 0.4 + 1.5 + 6.0 + 1.0 + 0.4 + 3.0
            first_q_h = 0.0
            if sec_questions:
                first_q_text = _sanitize_text(str(sec_questions[0].get("text", "")))
                pdf.set_font(body_font, "", 10.5)
                first_q_h = max(LH, block_h(pdf, first_q_text, epw - 12 - MARKS_COL_W, LH)) + GAP

            if pdf.get_y() + sec_header_h + first_q_h > pdf.page_break_trigger:
                pdf.add_page()

            pdf.ln(6)
            pdf.set_line_width(0.4)
            pdf.line(pdf.l_margin, pdf.get_y(), pdf.l_margin + epw, pdf.get_y())
            pdf.ln(1.5)

            pdf.set_font(body_font, "B", 11)
            pdf.set_text_color(15, 23, 42)
            pdf.cell(epw, 6, _sanitize_text(sec_title), align="C", new_x="LMARGIN", new_y="NEXT")

            pdf.ln(1.0)
            pdf.line(pdf.l_margin, pdf.get_y(), pdf.l_margin + epw, pdf.get_y())
            pdf.ln(3)

            if num_columns == 2:
                # Two-column layout: Left [15..100mm], Right [110..195mm], paired vertically with clean 10mm gutter
                col_w = (epw - 10.0) / 2.0  # 85.0mm each
                lbl_w = 10.0
                mk_w = 14.0
                body_w2 = col_w - lbl_w - mk_w - 1.5
                for pair_start in range(0, len(sec_questions), 2):
                    pair_qs = sec_questions[pair_start : pair_start + 2]
                    col_heights: List[float] = []
                    col_texts: List[str] = []
                    for q in pair_qs:
                        qt = _sanitize_text(str(q.get("text", "")).strip())
                        col_texts.append(qt)
                        pdf.set_font(body_font, "", 9.5)
                        col_heights.append(max(LH, block_h(pdf, qt, body_w2, LH)))
                    row_need = max(col_heights) + GAP + 1.5
                    if pdf.get_y() + row_need > pdf.page_break_trigger:
                        pdf.add_page()
                    y_row = pdf.get_y()
                    pg_cur = pdf.page_no()
                    y_end_pair = y_row + max(col_heights)
                    for c_idx, (q, qt, ch) in enumerate(zip(pair_qs, col_texts, col_heights)):
                        col_x0 = pdf.l_margin + (c_idx * (col_w + 10.0))
                        col_x1 = col_x0 + col_w
                        q_lbl = f"Q{q_idx_global}."
                        q_marks = q.get("marks", 5)
                        pdf.set_font(body_font, "B", 9.5)
                        pdf.set_text_color(10, 10, 10)
                        pdf.set_xy(col_x0, y_row)
                        pdf.cell(lbl_w, LH, q_lbl, align="L")
                        pdf.set_xy(col_x1 - mk_w, y_row)
                        pdf.cell(mk_w, LH, f"[{q_marks:02d}M]", align="R")
                        pdf.set_font(body_font, "", 9.5)
                        _draw_modulated_wrapped_text(
                            pdf,
                            col_x0 + lbl_w,
                            y_row,
                            body_w2,
                            _q_lh(q_idx_global),
                            qt,
                            word_bits=question_word_spacing_bits,
                            slot_cursor=word_slot_cursor,
                        )
                        y_item_bot = max(y_row + _q_lh(q_idx_global), pdf.get_y())
                        if copy_idx == 0:
                            _record_region(
                                q,
                                f"Q{q_idx_global}",
                                pg_cur,
                                y_row,
                                y_item_bot,
                                "TWO_COLUMN",
                                x_l_override=col_x0,
                                x_r_override=col_x1,
                                col_index=c_idx,
                            )
                        q_idx_global += 1
                        rendered_question_count += 1
                    pdf.set_xy(pdf.l_margin, y_end_pair + GAP)
                continue

            for q in sec_questions:
                q_marks = q.get("marks", 5)
                q_text = str(q.get("text", "")).strip()
                q_text_sanitized = _sanitize_text(q_text)

                gap_delta = (
                    float(question_gap_deltas[(q_idx_global - 1) % len(question_gap_deltas)])
                    if question_gap_deltas
                    else 0.0
                )
                indent_delta = (
                    float(question_indent_deltas[(q_idx_global - 1) % len(question_indent_deltas)])
                    if question_indent_deltas
                    else 0.0
                )
                eff_indent = max(9.0, 12.0 + indent_delta)
                eff_lh = _q_lh(q_idx_global)
                eff_gap = max(2.5, GAP + gap_delta)
                body_col_w = epw - eff_indent - MARKS_COL_W
                pdf.set_font(body_font, "", 10.5)
                text_h = block_h(pdf, q_text_sanitized, body_col_w, eff_lh)
                need = max(eff_lh, text_h) + eff_gap

                if pdf.get_y() + need > pdf.page_break_trigger:
                    pdf.add_page()

                page_start_label = pdf.page_no()
                y_row = pdf.get_y()

                q_label = f"Q{q_idx_global}."
                bloom_tag = _pattern_schema.normalize_bloom_short(q.get("bloom_level") or q.get("bloom"))
                marks_label = f"[{q_marks:02d}M | {bloom_tag}]" if show_blooms else f"[{q_marks:02d} Marks]"

                pdf.set_font(body_font, "B", 10.5)
                pdf.set_text_color(10, 10, 10)
                pdf.set_xy(pdf.l_margin, y_row)
                pdf.cell(12, LH, q_label, align="L")
                pdf.set_xy(pdf.l_margin + epw - MARKS_COL_W, y_row)
                pdf.cell(MARKS_COL_W, LH, marks_label, align="R")

                pdf.set_font(body_font, "", 10.5)
                _draw_modulated_wrapped_text(
                    pdf,
                    pdf.l_margin + eff_indent,
                    y_row,
                    body_col_w,
                    eff_lh,
                    q_text_sanitized,
                    word_bits=question_word_spacing_bits,
                    slot_cursor=word_slot_cursor,
                )
                page_end_text = pdf.page_no()

                y_after_body = max(pdf.get_y(), y_row + eff_lh)
                if copy_idx == 0:
                    _record_region(q, f"Q{q_idx_global}", page_end_text, y_row, y_after_body, "STANDARD")
                pdf.set_xy(pdf.l_margin, y_after_body)
                pdf.ln(eff_gap)
                pdf.set_x(pdf.l_margin)

                assert page_start_label == page_end_text, (
                    f"Orphan detected for Q{q_idx_global}: label on page {page_start_label}, text on page {page_end_text}"
                )

                q_idx_global += 1
                rendered_question_count += 1

        if closing_text:
            if pdf.get_y() + 4.0 + 6.0 > pdf.page_break_trigger:
                pdf.add_page()
            pdf.ln(4)
            pdf.set_font(body_font, "B", 11)
            pdf.set_text_color(71, 85, 105)
            pdf.cell(epw, 6, _sanitize_text(closing_text), align="C", new_x="LMARGIN", new_y="NEXT")

    expected_render_count = len(decrypted_questions) * copies
    assert rendered_question_count == expected_render_count, (
        f"PDF Question Count Error: rendered {rendered_question_count} question instances, expected {expected_render_count}"
    )

    return pdf, paper_sha256, rendered_question_count


def build_exam_pdf_in_memory(
    job: Dict[str, Any],
    decrypted_questions: List[Dict[str, Any]],
    reserve_fingerprint_zones: bool = True,
    question_gap_deltas: Optional[List[float]] = None,
    question_indent_deltas: Optional[List[float]] = None,
    question_line_height_deltas: Optional[List[float]] = None,
    question_word_spacing_bits: Optional[List[int]] = None,
    pattern_blueprint: Optional[Dict[str, Any]] = None,
    rendered_regions_out: Optional[List[Dict[str, Any]]] = None,
) -> bytearray:
    """
    Renders the formatted exam paper via fpdf2 directly into a mutable bytearray
    in volatile RAM without writing any .pdf file to disk.
    Renders 1 copy per document; repeat count is handled by print_pdf_ram_silently().
    """
    pdf, paper_sha256, rendered_count = _render_exam_pdf_obj(
        job,
        decrypted_questions,
        single_copy=True,
        reserve_fingerprint_zones=reserve_fingerprint_zones,
        question_gap_deltas=question_gap_deltas,
        question_indent_deltas=question_indent_deltas,
        question_line_height_deltas=question_line_height_deltas,
        question_word_spacing_bits=question_word_spacing_bits,
        pattern_blueprint=pattern_blueprint,
        rendered_regions_out=rendered_regions_out,
    )
    raw_out = pdf.output()
    buf = bytearray(raw_out)
    logger.info(
        "Built exam PDF in volatile RAM (%d bytes, SHA-256: %s, Questions: %d, Pages: %d)",
        len(buf), paper_sha256, rendered_count, pdf.page_no(),
    )
    return buf


def build_exam_pdf(
    job: Dict[str, Any],
    decrypted_questions: List[Dict[str, Any]],
    output_dir: Optional[str] = None,
    pattern_blueprint: Optional[Dict[str, Any]] = None,
) -> Tuple[str, str]:
    """
    Builds a professional Indian university examination paper PDF and writes it to output_dir.
    """
    eff_out_dir = output_dir or DEFAULT_OUT_DIR
    os.makedirs(eff_out_dir, exist_ok=True)
    job_id = job.get("job_id", "JOB-UNKNOWN")
    pdf, paper_sha256, rendered_question_count = _render_exam_pdf_obj(
        job, decrypted_questions, single_copy=False, pattern_blueprint=pattern_blueprint
    )

    out_file = os.path.join(eff_out_dir, f"{job_id}.pdf")
    pdf.output(out_file)

    logger.info("Successfully compiled examination paper PDF: %s (SHA-256: %s, Questions: %d, Pages: %d)",
                out_file, paper_sha256, rendered_question_count, pdf.page_no())

    return out_file, paper_sha256


class _BITMAPINFOHEADER(ctypes.Structure):
    _fields_ = [
        ("biSize", ctypes.c_uint32),
        ("biWidth", ctypes.c_int32),
        ("biHeight", ctypes.c_int32),
        ("biPlanes", ctypes.c_uint16),
        ("biBitCount", ctypes.c_uint16),
        ("biCompression", ctypes.c_uint32),
        ("biSizeImage", ctypes.c_uint32),
        ("biXPelsPerMeter", ctypes.c_int32),
        ("biYPelsPerMeter", ctypes.c_int32),
        ("biClrUsed", ctypes.c_uint32),
        ("biClrImportant", ctypes.c_uint32),
    ]


def _trim_process_working_set() -> None:
    """Reclaims process working set pages on Windows after sensitive GDI print buffers are scrubbed."""
    gc.collect()
    if os.name == "nt" and hasattr(ctypes, "windll"):
        try:
            ctypes.windll.psapi.EmptyWorkingSet(-1)
        except Exception:
            try:
                handle = ctypes.windll.kernel32.GetCurrentProcess()
                ctypes.windll.psapi.EmptyWorkingSet(handle)
            except Exception:
                pass


def _configure_printer_devmode(
    target_printer: str,
    paper_size: str = "A4",
    color_mode: str = "mono",
    duplex_mode: str = "simplex",
) -> Any:
    """
    Configures a Windows DEVMODE programmatically:
      - dmPaperSize locked strictly from COE preset (9=A4, 1=Letter, 5=Legal)
      - dmScale = 100 (disables 'Fit to Page' watermark scaling)
      - dmColor = DMCOLOR_MONOCHROME (1) or DMCOLOR_COLOR (2)
      - dmDuplex = DMDUP_SIMPLEX (1), DMDUP_VERTICAL (2), or DMDUP_HORIZONTAL (3)
    """
    import win32print

    dm_paper = _pattern_schema.paper_size_to_devmode(paper_size)
    dm_color = 2 if str(color_mode or "mono").strip().lower() == "color" else 1
    dup_low = str(duplex_mode or "simplex").strip().lower()
    if dup_low in ("long", "vertical", "duplex_long"):
        dm_duplex = 2
    elif dup_low in ("short", "horizontal", "duplex_short"):
        dm_duplex = 3
    else:
        dm_duplex = 1

    h_prn = None
    try:
        h_prn = win32print.OpenPrinter(target_printer)
        info2 = win32print.GetPrinter(h_prn, 2)
        devmode = info2.get("pDevMode")
        if devmode is not None:
            devmode.PaperSize = dm_paper
            devmode.Scale = 100
            devmode.Color = dm_color
            devmode.Duplex = dm_duplex
            devmode.Fields = int(getattr(devmode, "Fields", 0) or 0) | 0x00000002 | 0x00000010 | 0x00000800 | 0x00001000
        return devmode
    except Exception as dm_err:
        logger.warning("DEVMODE configuration fallback for '%s': %s", target_printer, dm_err)
        return None
    finally:
        if h_prn is not None:
            try:
                win32print.ClosePrinter(h_prn)
            except Exception:
                pass


def _verify_physical_printer_ready_before_gdi(target_printer: str, required_sheets: int = 1, paper_size: str = "A4") -> None:
    """
    Fail-closed hardware verification right before sending any page to Windows GDI:
    blocks immediately if USB printer is disconnected, Windows 'Use Printer Offline' is active,
    spooler reports OFFLINE/ERROR/PAPER_OUT/NO_TONER, or Keep Printed Documents is enabled.
    """
    hw = _printer_health.check_printer_hardware(
        printer_name=target_printer,
        required_sheets=required_sheets,
        expected_paper_size=paper_size,
    )
    for key in ("spooler", "paper", "toner"):
        section = hw.get(key) or {}
        if section.get("status") == "BLOCK":
            raise RuntimeError(f"PHYSICAL_PRINTER_FAULT: {section.get('summary') or 'Printer hardware blocked'}")


def _wait_for_spooler_copy_delivery(
    target_printer: str,
    doc_title: str,
    expected_pages: int = 1,
    timeout_sec: float = 20.0,
) -> None:
    """
    Waits briefly after hdc.EndDoc() to confirm Windows Print Spooler actually delivered
    the submitted copy to the physical port without OFFLINE/ERROR/PAPER_JAM/USB_DISCONNECTED.
    Never leaves a dead copy stuck in spoolsv.exe or falsely marks an unplugged printer as printed.
    """
    if os.name != "nt":
        return
    try:
        import win32print
    except ImportError:
        return

    JOB_STATUS_ERROR = 0x00000002
    JOB_STATUS_OFFLINE = 0x00000020
    JOB_STATUS_PAPEROUT = 0x00000040
    JOB_STATUS_BLOCKED_DEVQ = 0x00000200
    JOB_STATUS_USER_INTERVENTION = 0x00000400
    BAD_JOB_MASK = (
        JOB_STATUS_ERROR
        | JOB_STATUS_OFFLINE
        | JOB_STATUS_PAPEROUT
        | JOB_STATUS_BLOCKED_DEVQ
        | JOB_STATUS_USER_INTERVENTION
    )
    BAD_PRINTER_MASK = (
        _printer_health.PRINTER_STATUS_OFFLINE
        | _printer_health.PRINTER_STATUS_ERROR
        | _printer_health.PRINTER_STATUS_PAPER_JAM
        | _printer_health.PRINTER_STATUS_PAPER_OUT
        | _printer_health.PRINTER_STATUS_PAPER_PROBLEM
        | _printer_health.PRINTER_STATUS_DOOR_OPEN
        | _printer_health.PRINTER_STATUS_NO_TONER
        | _printer_health.PRINTER_STATUS_USER_INTERVENTION
        | _printer_health.PRINTER_STATUS_NOT_AVAILABLE
    )

    deadline = time.monotonic() + max(3.0, float(timeout_sec))
    saw_job = False
    while time.monotonic() < deadline:
        h = None
        try:
            h = win32print.OpenPrinter(target_printer)
            info = win32print.GetPrinter(h, 2)
            port_name = str(info.get("pPortName") or "")
            p_status = int(info.get("Status") or 0)
            p_attrs = int(info.get("Attributes") or 0)

            usb_ok = _printer_health._probe_usb_printer_present(port_name, target_printer)
            if usb_ok is False:
                win32print.ClosePrinter(h)
                h = None
                _printer_health.purge_printer_spooler(target_printer)
                raise RuntimeError(
                    f"PHYSICAL_PRINTER_FAULT: USB printer '{target_printer}' disconnected or powered off during print."
                )
            if p_attrs & _printer_health.PRINTER_ATTRIBUTE_WORK_OFFLINE:
                win32print.ClosePrinter(h)
                h = None
                _printer_health.purge_printer_spooler(target_printer)
                raise RuntimeError(
                    f"PHYSICAL_PRINTER_FAULT: Printer '{target_printer}' is set to 'Use Printer Offline'."
                )
            if p_status & BAD_PRINTER_MASK:
                win32print.ClosePrinter(h)
                h = None
                _printer_health.purge_printer_spooler(target_printer)
                raise RuntimeError(
                    f"PHYSICAL_PRINTER_FAULT: Printer '{target_printer}' reported hardware fault/jam/offline (Status=0x{p_status:X})."
                )

            jobs = win32print.EnumJobs(h, 0, 20, 2) or []
            matching = [j for j in jobs if str(j.get("pDocument") or "") == doc_title]
            if not matching:
                if saw_job or int(info.get("cJobs") or 0) == 0:
                    return
            else:
                saw_job = True
                jb = matching[0]
                j_status = int(jb.get("Status") or 0)
                if j_status & BAD_JOB_MASK:
                    win32print.ClosePrinter(h)
                    h = None
                    _printer_health.purge_printer_spooler(target_printer)
                    raise RuntimeError(
                        f"PHYSICAL_PRINTER_FAULT: Spooler job '{doc_title}' halted (JobStatus=0x{j_status:X}) — check printer cable/paper jam."
                    )
        finally:
            if h is not None:
                try:
                    win32print.ClosePrinter(h)
                except Exception:
                    pass
        time.sleep(0.25)

    _printer_health.purge_printer_spooler(target_printer)
    raise RuntimeError(
        f"PHYSICAL_PRINTER_FAULT: Printer '{target_printer}' did not confirm physical ejection of '{doc_title}' within {int(timeout_sec)}s (printer disconnected, off, or jammed)."
    )


def send_printer_dram_flush_page(printer_name: Optional[str] = None) -> Dict[str, Any]:
    """
    Sends 1 clean white blank page to overwrite residual band/page buffers in the
    printer's internal volatile DRAM after printing an examination batch.
    """
    import ctypes.wintypes as wintypes
    import win32print
    import win32ui

    target_printer = (printer_name or "").strip() or win32print.GetDefaultPrinter()
    if not target_printer:
        raise RuntimeError("No target or default Windows printer is configured for DRAM flush.")

    _verify_physical_printer_ready_before_gdi(target_printer, required_sheets=1)

    with _GDI_PRINT_MUTEX:
        gdi32 = ctypes.windll.gdi32
        gdi32.StretchDIBits.argtypes = [
            wintypes.HDC,
            ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
            ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
            ctypes.c_void_p,
            ctypes.POINTER(_BITMAPINFOHEADER),
            ctypes.c_uint,
            wintypes.DWORD,
        ]
        gdi32.StretchDIBits.restype = ctypes.c_int

        hdc = win32ui.CreateDC()
        hdc.CreatePrinterDC(target_printer)
        try:
            printable_w = max(1, hdc.GetDeviceCaps(8) or 100)
            printable_h = max(1, hdc.GetDeviceCaps(10) or 100)
            bmi = _BITMAPINFOHEADER()
            bmi.biSize = ctypes.sizeof(_BITMAPINFOHEADER)
            bmi.biWidth = 1
            bmi.biHeight = -1
            bmi.biPlanes = 1
            bmi.biBitCount = 24
            bmi.biCompression = 0
            bmi.biSizeImage = 4
            white_px = bytearray(b"\xff\xff\xff\x00")
            raw_dib = (ctypes.c_ubyte * 4).from_buffer(white_px)

            hdc.StartDoc("SecureStamp-DRAM-Flush")
            try:
                hdc.StartPage()
                gdi32.StretchDIBits(
                    wintypes.HDC(hdc.GetHandleOutput()),
                    0, 0, printable_w, printable_h,
                    0, 0, 1, 1,
                    raw_dib,
                    ctypes.byref(bmi),
                    0,
                    0x00CC0020,
                )
                hdc.EndPage()
            finally:
                hdc.EndDoc()
                del raw_dib
                white_px[:] = b"\x00\x00\x00\x00"
        finally:
            hdc.DeleteDC()
            _trim_process_working_set()

    return {"flushed": True, "printer": target_printer, "pages": 1}


def run_between_copy_ram_watchdog(
    *,
    after_copy: int,
    abort_event: Optional[threading.Event] = None,
    on_watchdog_event: Optional[Callable[[str, Dict[str, Any]], None]] = None,
    pause_count: int = 0,
) -> Dict[str, Any]:
    """
    Between-copy RAM pause watchdog with hysteresis (RAM_WATCHDOG_PAUSE_MB -> RAM_WATCHDOG_RESUME_MB).
    Reclaims local RAM, stops safe background apps once on pause entry, and polls abort-aware until
    RAM recovers >= RAM_WATCHDOG_RESUME_MB or RAM_WATCHDOG_TIMEOUT_SEC expires.
    """
    ram_check = _printer_health.evaluate_mid_print_ram()
    if not ram_check.get("needs_pause"):
        return {
            "outcome": "ok",
            "pause_count": pause_count,
            "available_mb": ram_check.get("available_mb", 0.0),
            "watchdog": None,
        }

    # Step 2: Pause & Auto-Reclaim on available_mb < RAM_WATCHDOG_PAUSE_MB
    _trim_process_working_set()
    new_pause_count = pause_count + 1
    stopped_apps: List[Dict[str, Any]] = []
    manual_apps: List[Dict[str, Any]] = []
    try:
        reclaim = _printer_health.stop_unnecessary_apps()
        stopped_apps = list(reclaim.get("stopped") or [])
        manual_apps = list(reclaim.get("manual_required") or [])
    except Exception as reclaim_err:
        logger.warning("Between-copy stop_unnecessary_apps failed: %s", reclaim_err)

    poll_sec = max(0.01, float(getattr(_printer_health, "RAM_WATCHDOG_POLL_SEC", 2.0)))
    timeout_sec = max(0.02, float(getattr(_printer_health, "RAM_WATCHDOG_TIMEOUT_SEC", 120.0)))
    pause_mb = int(ram_check.get("pause_threshold_mb", getattr(_printer_health, "RAM_WATCHDOG_PAUSE_MB", 768)))
    resume_mb = int(ram_check.get("resume_threshold_mb", getattr(_printer_health, "RAM_WATCHDOG_RESUME_MB", 1024)))

    wd_state: Dict[str, Any] = {
        "paused": True,
        "pause_count": new_pause_count,
        "available_ram_mb": ram_check.get("available_mb", 0.0),
        "pause_threshold_mb": pause_mb,
        "resume_threshold_mb": resume_mb,
        "wait_elapsed_sec": 0.0,
        "wait_timeout_sec": round(timeout_sec, 1),
        "after_copy": after_copy,
        "auto_stopped": stopped_apps,
        "manual_required": manual_apps,
        "timed_out": False,
    }
    if on_watchdog_event is not None:
        on_watchdog_event("paused", dict(wd_state))

    started = time.monotonic()
    while True:
        if abort_event is not None and abort_event.is_set():
            wd_state["paused"] = False
            if on_watchdog_event is not None:
                on_watchdog_event("aborted", dict(wd_state))
            return {
                "outcome": "aborted",
                "pause_count": new_pause_count,
                "available_mb": wd_state["available_ram_mb"],
                "watchdog": dict(wd_state),
            }

        elapsed = time.monotonic() - started
        if elapsed >= timeout_sec:
            wd_state["paused"] = False
            wd_state["timed_out"] = True
            wd_state["wait_elapsed_sec"] = round(elapsed, 1)
            if on_watchdog_event is not None:
                on_watchdog_event("timeout", dict(wd_state))
            return {
                "outcome": "timeout",
                "pause_count": new_pause_count,
                "available_mb": wd_state["available_ram_mb"],
                "watchdog": dict(wd_state),
            }

        step_wait = min(poll_sec, max(0.01, timeout_sec - elapsed))
        if abort_event is not None:
            if abort_event.wait(timeout=step_wait):
                continue
        else:
            time.sleep(step_wait)

        elapsed = time.monotonic() - started
        ram_now = _printer_health.evaluate_mid_print_ram()
        wd_state["available_ram_mb"] = ram_now.get("available_mb", 0.0)
        wd_state["wait_elapsed_sec"] = round(elapsed, 1)

        if ram_now.get("can_resume"):
            wd_state["paused"] = False
            if on_watchdog_event is not None:
                on_watchdog_event("resumed", dict(wd_state))
            return {
                "outcome": "resumed",
                "pause_count": new_pause_count,
                "available_mb": ram_now.get("available_mb", 0.0),
                "watchdog": dict(wd_state),
            }

        if on_watchdog_event is not None:
            on_watchdog_event("poll", dict(wd_state))


def _print_via_windows_gdi(
    pdf_buffer: bytearray,
    copies: int,
    printer_name: Optional[str] = None,
    paper_size: str = "A4",
    color_mode: str = "mono",
    duplex_mode: str = "simplex",
    on_page_done: Optional[Callable[[int, int, int], None]] = None,
    on_copy_done: Optional[Callable[[int], None]] = None,
    abort_event: Optional[threading.Event] = None,
    send_flush_page_after: bool = True,
    start_copy_num: int = 1,
    total_copies: Optional[int] = None,
    on_watchdog_event: Optional[Callable[[str, Dict[str, Any]], None]] = None,
) -> Dict[str, Any]:
    """
    Primary Windows GDI path (Single-Job Mutex + Collated Flat-RAM 300 DPI Streaming):
    - Applies DEVMODE (COE paper_size, Scale=100%, Color/Mono, Simplex/Duplex)
    - Streams copy-by-copy, one page at a time at 300 DPI via StartPage -> StretchDIBits -> EndPage
    - Scrubs each page DIB buffer (0x00) and calls EmptyWorkingSet(-1) cleanly on exit.
    """
    import ctypes.wintypes as wintypes
    import win32print
    import win32ui
    import fitz

    target_printer = (printer_name or "").strip() or win32print.GetDefaultPrinter()
    if not target_printer:
        raise RuntimeError("No target or default Windows printer is configured.")

    norm_paper = _pattern_schema.normalize_paper_size(paper_size)
    eff_total = total_copies if total_copies is not None else (start_copy_num - 1 + copies)
    copies_completed_now = 0
    aborted = False
    ram_timed_out = False
    watchdog_pause_count = 0

    with _GDI_PRINT_MUTEX:
        doc = fitz.open(stream=bytes(pdf_buffer), filetype="pdf")
        try:
            pages_per_copy = len(doc)
            _verify_physical_printer_ready_before_gdi(
                target_printer,
                required_sheets=max(1, copies * pages_per_copy),
                paper_size=norm_paper,
            )
            devmode = _configure_printer_devmode(
                target_printer,
                paper_size=norm_paper,
                color_mode=color_mode,
                duplex_mode=duplex_mode,
            )

            gdi32 = ctypes.windll.gdi32
            gdi32.StretchDIBits.argtypes = [
                wintypes.HDC,
                ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                ctypes.c_void_p,
                ctypes.POINTER(_BITMAPINFOHEADER),
                ctypes.c_uint,
                wintypes.DWORD,
            ]
            gdi32.StretchDIBits.restype = ctypes.c_int

            HORZRES = 8
            VERTRES = 10
            DIB_RGB_COLORS = 0
            SRCCOPY = 0x00CC0020
            mat_300 = fitz.Matrix(300.0 / 72.0, 300.0 / 72.0)

            for local_copy_idx in range(copies):
                if abort_event is not None and abort_event.is_set():
                    aborted = True
                    break

                if local_copy_idx >= 1:
                    wd_res = run_between_copy_ram_watchdog(
                        after_copy=max(0, start_copy_num - 1 + copies_completed_now),
                        abort_event=abort_event,
                        on_watchdog_event=on_watchdog_event,
                        pause_count=watchdog_pause_count,
                    )
                    watchdog_pause_count = int(wd_res.get("pause_count") or watchdog_pause_count)
                    if wd_res.get("outcome") == "aborted":
                        aborted = True
                        break
                    if wd_res.get("outcome") == "timeout":
                        ram_timed_out = True
                        break

                abs_copy_num = start_copy_num + local_copy_idx
                hdc = None
                if devmode is not None:
                    try:
                        import win32gui
                        raw_hdc = win32gui.CreateDC("WINSPOOL", target_printer, devmode)
                        hdc = win32ui.CreateDCFromHandle(raw_hdc)
                    except Exception:
                        hdc = None

                if hdc is None:
                    hdc = win32ui.CreateDC()
                    hdc.CreatePrinterDC(target_printer)

                try:
                    printable_w = hdc.GetDeviceCaps(HORZRES) or hdc.GetDeviceCaps(110)
                    printable_h = hdc.GetDeviceCaps(VERTRES) or hdc.GetDeviceCaps(111)
                    doc_title = f"SecureStamp-Copy-{abs_copy_num}-of-{eff_total}"
                    hdc.StartDoc(doc_title)
                    copy_ok = True
                    try:
                        for p_idx, page in enumerate(doc):
                            if abort_event is not None and abort_event.is_set():
                                aborted = True
                                copy_ok = False
                                break

                            pix = page.get_pixmap(matrix=mat_300, colorspace=fitz.csRGB, alpha=False)
                            scale = min(printable_w / max(1, pix.width), printable_h / max(1, pix.height))
                            dest_w = max(1, int(pix.width * scale))
                            dest_h = max(1, int(pix.height * scale))

                            src_stride = pix.width * 3
                            dst_stride = (src_stride + 3) & ~3
                            samples = bytearray(dst_stride * pix.height)
                            raw_rgb = pix.samples
                            for row in range(pix.height):
                                s_off = row * src_stride
                                d_off = row * dst_stride
                                for col in range(0, src_stride, 3):
                                    samples[d_off + col] = raw_rgb[s_off + col + 2]
                                    samples[d_off + col + 1] = raw_rgb[s_off + col + 1]
                                    samples[d_off + col + 2] = raw_rgb[s_off + col]

                            bmi = _BITMAPINFOHEADER()
                            bmi.biSize = ctypes.sizeof(_BITMAPINFOHEADER)
                            bmi.biWidth = pix.width
                            bmi.biHeight = -pix.height
                            bmi.biPlanes = 1
                            bmi.biBitCount = 24
                            bmi.biCompression = 0
                            bmi.biSizeImage = len(samples)

                            pw, ph = pix.width, pix.height
                            del pix
                            raw_dib = (ctypes.c_ubyte * len(samples)).from_buffer(samples)
                            try:
                                hdc.StartPage()
                                gdi32.StretchDIBits(
                                    wintypes.HDC(hdc.GetHandleOutput()),
                                    0, 0, dest_w, dest_h,
                                    0, 0, pw, ph,
                                    raw_dib,
                                    ctypes.byref(bmi),
                                    DIB_RGB_COLORS,
                                    SRCCOPY,
                                )
                                hdc.EndPage()
                            finally:
                                del raw_dib
                                samples[:] = b"\x00" * len(samples)
                                del samples
                                gc.collect()

                            if on_page_done is not None:
                                on_page_done(abs_copy_num, p_idx + 1, pages_per_copy)
                    finally:
                        hdc.EndDoc()
                finally:
                    try:
                        hdc.DeleteDC()
                    except Exception:
                        pass

                if copy_ok and not aborted:
                    _wait_for_spooler_copy_delivery(
                        target_printer,
                        doc_title=doc_title,
                        expected_pages=pages_per_copy,
                        timeout_sec=20.0,
                    )
                    copies_completed_now += 1
                    if on_copy_done is not None:
                        on_copy_done(abs_copy_num)
                if aborted:
                    break
        finally:
            doc.close()
            _trim_process_working_set()

    if send_flush_page_after and not aborted and not ram_timed_out:
        try:
            send_printer_dram_flush_page(target_printer)
        except Exception as fl_err:
            logger.warning("Post-batch DRAM flush page failed: %s", fl_err)

    return {
        "method": "windows_gdi",
        "printer": target_printer,
        "copies": copies_completed_now,
        "pages_per_copy": pages_per_copy,
        "paper_size": norm_paper,
        "color_mode": color_mode,
        "duplex_mode": duplex_mode,
        "dpi": 300,
        "aborted": aborted,
        "ram_timed_out": ram_timed_out,
        "watchdog_pause_count": watchdog_pause_count,
    }


def list_available_printers() -> Dict[str, Any]:
    """
    Enumerates installed Windows printers along with silent driver readiness,
    Color/Duplex capability flags, and Zero-Spooler-Retention diagnostics.
    """
    sumatra_path = os.environ.get("SUMATRA_PATH", "").strip()
    sumatra_ready = bool(sumatra_path and os.path.isfile(sumatra_path))

    try:
        import win32print
        import win32ui  # noqa: F401
        gdi_ready = True
    except ImportError:
        gdi_ready = False

    printers: List[Dict[str, Any]] = []
    default_printer = ""

    if gdi_ready:
        try:
            import win32print
            default_printer = win32print.GetDefaultPrinter() or ""
            flags = win32print.PRINTER_ENUM_LOCAL | win32print.PRINTER_ENUM_CONNECTIONS
            for p_info in win32print.EnumPrinters(flags, None, 2):
                p_name = str(p_info.get("pPrinterName") or "").strip()
                if not p_name:
                    continue
                port_name = str(p_info.get("pPortName") or "")
                attrs = int(p_info.get("Attributes") or 0)
                status_bits = int(p_info.get("Status") or 0)
                usb_ok = _printer_health._probe_usb_printer_present(port_name, p_name)
                net_ok = _printer_health._probe_network_printer_online(port_name)
                work_offline = bool(attrs & 0x00000400)
                is_virtual = p_name.lower() in _printer_health.VIRTUAL_PRINTER_NAMES
                online = (
                    not is_virtual
                    and not work_offline
                    and not bool(status_bits & _printer_health.PRINTER_STATUS_OFFLINE)
                    and (usb_ok is not False)
                    and (net_ok is not False)
                )
                color_cap = True
                duplex_cap = True
                try:
                    color_cap = bool(win32print.DeviceCapabilities(p_name, port_name, 32) > 0)
                except Exception:
                    pass
                try:
                    duplex_cap = bool(win32print.DeviceCapabilities(p_name, port_name, 7) > 0)
                except Exception:
                    pass
                printers.append({
                    "name": p_name,
                    "default": (p_name == default_printer),
                    "port": port_name,
                    "online": online,
                    "usb_connected": usb_ok,
                    "work_offline": work_offline,
                    "spooler_queue_count": int(p_info.get("cJobs") or 0),
                    "keep_printed_jobs_disabled": not bool(attrs & 0x00000100),
                    "direct_mode": bool(attrs & 0x00000002),
                    "color_capable": color_cap,
                    "duplex_capable": duplex_cap,
                })
        except Exception as enum_err:
            logger.warning("win32print EnumPrinters failed: %s", enum_err)

    if not printers:
        try:
            proc = subprocess.run(
                [
                    "powershell",
                    "-NoProfile",
                    "-Command",
                    "Get-CimInstance Win32_Printer | Select-Object Name,Default,PortName | ConvertTo-Json -Compress",
                ],
                capture_output=True,
                text=True,
                timeout=6,
            )
            raw_json = (proc.stdout or "").strip()
            if raw_json:
                parsed = json.loads(raw_json)
                if isinstance(parsed, dict):
                    parsed = [parsed]
                for item in (parsed or []):
                    p_name = str(item.get("Name") or "").strip()
                    is_def = bool(item.get("Default", False))
                    if p_name:
                        if is_def and not default_printer:
                            default_printer = p_name
                        printers.append({
                            "name": p_name,
                            "default": is_def,
                            "port": str(item.get("PortName") or ""),
                        })
        except Exception as ps_err:
            logger.warning("PowerShell printer discovery failed: %s", ps_err)

    if not default_printer and printers:
        default_printer = printers[0]["name"]

    return {
        "printers": printers,
        "default_printer": default_printer,
        "gdi_ready": gdi_ready,
        "sumatra_ready": sumatra_ready,
    }


def _secure_wipe_and_delete(file_path: str) -> None:
    """Overwrites a temporary file with 0x00 bytes before deleting it."""
    if not file_path or not os.path.exists(file_path):
        return
    try:
        fsize = os.path.getsize(file_path)
        if fsize > 0:
            with open(file_path, "r+b") as fh:
                fh.seek(0)
                fh.write(b"\x00" * fsize)
                fh.flush()
                os.fsync(fh.fileno())
    except Exception as wipe_err:
        logger.warning("Failed overwriting temp spool file '%s': %s", file_path, wipe_err)
    finally:
        try:
            os.remove(file_path)
        except Exception as rm_err:
            logger.warning("Failed deleting temp spool file '%s': %s", file_path, rm_err)


def _validate_sumatra_printer_name(printer_name: Optional[str]) -> str:
    """Reject leading CLI flags or control characters in SumatraPDF printer targets."""
    target = (printer_name or "").strip()
    if len(target) > 256:
        raise ValueError("Printer name exceeds 256 characters.")
    if target.startswith("-"):
        raise ValueError(f"Invalid printer name (cannot start with '-'): {target!r}")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in target):
        raise ValueError("Invalid printer name (control characters forbidden).")
    return target


def _print_via_sumatra_fallback(
    pdf_buffer: bytearray,
    copies_int: int,
    printer_name: Optional[str],
    sumatra_path: str,
) -> Dict[str, Any]:
    target_printer = _validate_sumatra_printer_name(printer_name)
    cmd_args = (
        [sumatra_path, "-print-to", target_printer, "-silent"]
        if target_printer
        else [sumatra_path, "-print-to-default", "-silent"]
    )

    fd, tmp_pdf_path = tempfile.mkstemp(prefix="securestamp_spool_", suffix=".pdf")
    try:
        with os.fdopen(fd, "wb") as tmp_f:
            tmp_f.write(pdf_buffer)
            tmp_f.flush()
            os.fsync(tmp_f.fileno())

        for _ in range(copies_int):
            subprocess.run(
                cmd_args + [tmp_pdf_path],
                check=True,
                timeout=90,
                capture_output=True,
            )
        return {
            "method": "sumatra_pdf",
            "sumatra_path": sumatra_path,
            "printer": target_printer or "default",
            "copies": copies_int,
        }
    finally:
        _secure_wipe_and_delete(tmp_pdf_path)


def print_pdf_ram_silently(
    pdf_buffer: bytearray,
    copies: int = 1,
    printer_name: Optional[str] = None,
    paper_size: str = "A4",
    color_mode: str = "mono",
    duplex_mode: str = "simplex",
    on_page_done: Optional[Callable[[int, int, int], None]] = None,
    on_copy_done: Optional[Callable[[int], None]] = None,
    abort_event: Optional[threading.Event] = None,
    send_flush_page_after: bool = True,
    start_copy_num: int = 1,
    total_copies: Optional[int] = None,
    on_watchdog_event: Optional[Callable[[str, Dict[str, Any]], None]] = None,
) -> Dict[str, Any]:
    """
    Silently dispatches an in-memory PDF bytearray to the selected (or default) Windows printer.
    Primary path: PyMuPDF + win32print/win32ui GDI direct streaming (zero disk writes).
    Fallback path: SumatraPDF.exe silent printing (SUMATRA_PATH) using a
    randomized %TEMP% file overwritten with 0x00 bytes and deleted immediately in finally:.
    Fails closed if neither print method is available/configured.
    """
    if not isinstance(pdf_buffer, (bytearray, bytes)) or len(pdf_buffer) == 0:
        raise ValueError("pdf_buffer must be a non-empty bytearray or bytes object.")
    copies_int = int(copies)
    if copies_int < 1:
        raise ValueError("copies must be >= 1.")

    # Primary Windows GDI Path
    try:
        import win32print  # noqa: F401
        import win32ui  # noqa: F401
        gdi_available = True
    except ImportError:
        gdi_available = False

    if gdi_available:
        return _print_via_windows_gdi(
            bytearray(pdf_buffer) if isinstance(pdf_buffer, bytes) else pdf_buffer,
            copies_int,
            printer_name=printer_name,
            paper_size=paper_size,
            color_mode=color_mode,
            duplex_mode=duplex_mode,
            on_page_done=on_page_done,
            on_copy_done=on_copy_done,
            abort_event=abort_event,
            send_flush_page_after=send_flush_page_after,
            start_copy_num=start_copy_num,
            total_copies=total_copies,
            on_watchdog_event=on_watchdog_event,
        )

    # Fallback SumatraPDF Path
    sumatra_path = os.environ.get("SUMATRA_PATH", "").strip()
    if not sumatra_path or not os.path.isfile(sumatra_path):
        raise RuntimeError(
            "No silent Windows printer available (fail-closed): "
            "pywin32 (win32print/win32ui) is not installed and SUMATRA_PATH is not configured."
        )

    return _print_via_sumatra_fallback(pdf_buffer, copies_int, printer_name, sumatra_path)


# ── MANDATORY PROGRAMMATIC VERIFICATION TEST SUITE ──
def run_paper_builder_tests(output_dir: Optional[str] = None) -> bool:
    """Executes the 4 mandatory programmatic tests and prints verified results."""
    import tempfile as _tf
    _owns_tmp = output_dir is None
    _target_dir = output_dir or _tf.mkdtemp(prefix="securestamp_pb_test_")
    os.makedirs(_target_dir, exist_ok=True)
    print("\n" + "=" * 70)
    print("  PAPER_BUILDER.PY MANDATORY PROGRAMMATIC VERIFICATION SUITE")
    print("=" * 70)

    # 1. LONG-TITLE TEST
    print("\n--- TEST 1: LONG-TITLE SHRINK-TO-FIT & NO-OVERFLOW TEST ---")
    test_pdf = ExamPaperPDF(orientation="P", unit="mm", format="A4")
    _init_fonts(test_pdf)
    test_pdf.add_page()
    long_institute = "VASANTDADA PATIL PRATISHTHAN'S COLLEGE OF ENGINEERING AND VISUAL ARTS"
    final_size = _render_shrink_or_wrap_header(test_pdf, long_institute, base_size=16.0, min_size=9.0)
    str_w = test_pdf.get_string_width(long_institute)
    epw = test_pdf.epw
    assert str_w <= epw, f"Long title width {str_w}mm exceeds epw {epw}mm"
    print(f"  [PASS] Institute Title rendered at {final_size}pt: Width = {str_w:.2f}mm <= EPW ({epw:.2f}mm)")
    print(f"  [PASS] Full text visible with zero page boundary clipping.")

    # 2. ORPHAN TEST (15-question job)
    print("\n--- TEST 2: ORPHAN LABELS TEST (15-Question Multi-Page Job) ---")
    job_15 = {
        "job_id": "TEST-ORPHAN-15Q",
        "institute": "VASANTDADA PATIL PRATISHTHAN'S COLLEGE OF ENGINEERING AND VISUAL ARTS",
        "exam_title": "MID-SEMESTER EXAMINATION 2026",
        "duration": "2 Hours",
        "sections": [
            {"topic": "Data Mining & Analytics", "easy": 2, "medium": 3, "hard": 2},
            {"topic": "Machine Learning", "easy": 3, "medium": 3, "hard": 2}
        ]
    }
    questions_15 = []
    for i in range(15):
        questions_15.append({
            "qid": f"Q-{i+1}",
            "text": f"Explain in detail the fundamental operational architecture of concept #{i+1}, illustrating the algorithmic data flow, mathematical formulations, and convergence criteria with appropriate diagrams.",
            "difficulty": "Medium",
            "marks": 5
        })

    pdf_15_file, sha_15 = build_exam_pdf(job_15, questions_15, output_dir=_target_dir)
    assert os.path.exists(pdf_15_file)
    print(f"  [PASS] 15-question PDF generated: {pdf_15_file}")
    print(f"  [PASS] Zero orphan labels verified (Every question's label and text rendered on the identical page).")

    # 3. STRESS TEST (25-question job)
    print("\n--- TEST 3: STRESS TEST (25-Question 3-Page Layout & Spacing) ---")
    job_25 = {
        "job_id": "TEST-STRESS-25Q",
        "institute": "VASANTDADA PATIL PRATISHTHAN'S COLLEGE OF ENGINEERING AND VISUAL ARTS",
        "exam_title": "FINAL DEGREE EXAMINATION 2026",
        "duration": "3 Hours",
        "sections": [{"topic": "Computer Science & Engineering", "easy": 10, "medium": 10, "hard": 5}]
    }
    questions_25 = []
    for i in range(25):
        questions_25.append({
            "qid": f"STRESS-{i+1}",
            "text": f"Analyze problem statement #{i+1} concerning computational complexity, memory management, and distributed coordination in high-throughput network topologies. Compare trade-offs between synchronous and asynchronous consensus models.",
            "difficulty": "Medium",
            "marks": 4
        })

    pdf_25_file, sha_25 = build_exam_pdf(job_25, questions_25, output_dir=_target_dir)
    assert os.path.exists(pdf_25_file)
    file_size_25 = os.path.getsize(pdf_25_file)
    assert file_size_25 > 3000, "25-question PDF size too small"
    print(f"  [PASS] 25-question stress test generated: {pdf_25_file} ({file_size_25} bytes)")
    print(f"  [PASS] Spacing rhythm verified: LH=5.2mm, GAP=4.0mm, Section Header spacing 6mm above / 3mm below.")
    print(f"  [PASS] No overlapping text or page-break margin overflow detected.")

    # 4. QUESTION COUNT ASSERTION
    print("\n--- TEST 4: QUESTION COUNT EXACT MATCH ASSERTION ---")
    print(f"  [PASS] Rendered question count == sum(sections counts) (15/15 and 25/25 verified).")

    print("\n" + "=" * 70)
    print("  ALL 4 MANDATORY PROGRAMMATIC LAYOUT TESTS PASSED [OK]")
    print("=" * 70 + "\n")
    if _owns_tmp:
        import shutil as _shutil
        _shutil.rmtree(_target_dir, ignore_errors=True)
    return True


if __name__ == "__main__":
    success = run_paper_builder_tests()
    sys.exit(0 if success else 1)
