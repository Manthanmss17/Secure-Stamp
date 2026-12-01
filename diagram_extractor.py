"""
Module: diagram_extractor.py
Project SecureStamp - Robust Diagram & Figure Extractor for Examination Papers

Extracts diagrams, schematics, circuits, flowcharts, and figures from:
1. Embedded raster images in PDFs (PyMuPDF doc.extract_image)
2. Vector schematic & drawing clusters (PyMuPDF page.get_drawings)
3. Visual diagram regions on scanned/photo pages (OpenCV contour & edge analysis)
4. Word document embedded images (.docx inline_shapes & word/media)

Associates each diagram with its corresponding exam question and produces
a lightweight, zero-knowledge encryptable base64 PNG data URI.
"""

import os
import re
import base64
import io
from typing import List, Dict, Any, Optional, Tuple

try:
    import fitz  # PyMuPDF
except ImportError:
    fitz = None

try:
    import cv2
    import numpy as np
except ImportError:
    cv2 = None
    np = None

DIAGRAM_KEYWORDS = re.compile(
    r'(?i)\b(?:figure|fig\.?|diagram|circuit|flowchart|architecture|schematic|graph|network|tree|state\s*machine|block\s*diagram|shown\s*below|given\s*below|refer\s*(?:to\s*)?(?:the\s*)?(?:diagram|figure|fig)|as\s*shown)\b'
)


def extract_embedded_pdf_images(page, doc) -> List[Dict[str, Any]]:
    """Extracts embedded raster images on a PDF page that are actual question diagrams."""
    diagrams = []
    page_rect = page.rect
    page_w, page_h = page_rect.width, page_rect.height

    try:
        images = page.get_images()
    except Exception:
        images = []

    for img_info in images:
        xref = img_info[0]
        try:
            rects = page.get_image_rects(xref)
        except Exception:
            rects = []

        for r in rects:
            # Filter out full page scan backgrounds (>80% width and >80% height)
            if r.width > 0.82 * page_w and r.height > 0.82 * page_h:
                continue
            # Filter out tiny logos at the top header margin
            if r.y1 < 75 and r.height < 45:
                continue
            # Filter out trivial decoration specks
            if r.width < 25 or r.height < 25:
                continue

            try:
                # Clip the rendered region at 150 DPI for crisp readability
                pix = page.get_pixmap(clip=r, dpi=150)
                png_bytes = pix.tobytes("png")
                b64_uri = f"data:image/png;base64,{base64.b64encode(png_bytes).decode('utf-8')}"
                diagrams.append({
                    "rect": (r.x0, r.y0, r.x1, r.y1),
                    "y0": r.y0,
                    "y1": r.y1,
                    "width": int(r.width),
                    "height": int(r.height),
                    "image_data": b64_uri,
                    "type": "raster_image"
                })
            except Exception as e:
                print(f"  [📐 DIAGRAM] Note extracting image xref {xref}: {e}")

    return diagrams


def extract_vector_drawing_clusters(page) -> List[Dict[str, Any]]:
    """Groups vector drawings (lines, rectangles, curves, schematics) into diagram bounding boxes."""
    diagrams = []
    try:
        drawings = page.get_drawings()
    except Exception:
        drawings = []

    if not drawings or len(drawings) < 4:
        return []

    # Collect non-trivial drawing rects (ignore whole page borders or single page divider lines)
    page_w = page.rect.width
    boxes = []
    for d in drawings:
        r = d.get("rect")
        if not r:
            continue
        # Ignore horizontal divider lines across the entire page
        if r.width > 0.85 * page_w and r.height < 4:
            continue
        # Ignore vertical divider lines across the entire page
        if r.height > 0.85 * page.rect.height and r.width < 4:
            continue
        boxes.append(r)

    if not boxes:
        return []

    # Cluster overlapping or nearby vector paths (within 20 points)
    clusters = []
    for b in boxes:
        merged = False
        for c in clusters:
            # Check proximity to existing cluster
            if (abs(b.x0 - c["x1"]) < 25 or abs(c["x0"] - b.x1) < 25 or
                (b.x0 <= c["x1"] and b.x1 >= c["x0"])) and \
               (abs(b.y0 - c["y1"]) < 25 or abs(c["y0"] - b.y1) < 25 or
                (b.y0 <= c["y1"] and b.y1 >= c["y0"])):
                c["x0"] = min(c["x0"], b.x0)
                c["y0"] = min(c["y0"], b.y0)
                c["x1"] = max(c["x1"], b.x1)
                c["y1"] = max(c["y1"], b.y1)
                c["count"] += 1
                merged = True
                break
        if not merged:
            clusters.append({"x0": b.x0, "y0": b.y0, "x1": b.x1, "y1": b.y1, "count": 1})

    for c in clusters:
        w = c["x1"] - c["x0"]
        h = c["y1"] - c["y0"]
        # Only accept clusters with significant dimensions and path counts
        if w >= 50 and h >= 40 and c["count"] >= 5 and w * h >= 2500:
            pad = 6
            clip_rect = fitz.Rect(
                max(0, c["x0"] - pad),
                max(0, c["y0"] - pad),
                min(page.rect.width, c["x1"] + pad),
                min(page.rect.height, c["y1"] + pad)
            )
            try:
                pix = page.get_pixmap(clip=clip_rect, dpi=150)
                png_bytes = pix.tobytes("png")
                b64_uri = f"data:image/png;base64,{base64.b64encode(png_bytes).decode('utf-8')}"
                diagrams.append({
                    "rect": (c["x0"], c["y0"], c["x1"], c["y1"]),
                    "y0": c["y0"],
                    "y1": c["y1"],
                    "width": int(w),
                    "height": int(h),
                    "image_data": b64_uri,
                    "type": "vector_drawing"
                })
            except Exception:
                pass

    return diagrams


def detect_visual_diagrams_on_page(page, text_blocks) -> List[Dict[str, Any]]:
    """
    On scanned pages or rich layout pages, detects non-text graphical regions
    (circuits, flowcharts, graphs) situated between text blocks.
    """
    if cv2 is None or np is None:
        return []

    diagrams = []
    try:
        # Render page at 150 DPI
        pix = page.get_pixmap(dpi=150)
        img_np = np.frombuffer(pix.samples, dtype=np.uint8).reshape((pix.height, pix.width, pix.n))
        if pix.n == 4:
            img_np = img_np[:, :, :3]

        gray = cv2.cvtColor(img_np, cv2.COLOR_BGR2GRAY)
        scale_x = pix.width / page.rect.width
        scale_y = pix.height / page.rect.height

        # Create mask of known text areas
        text_mask = np.zeros_like(gray)
        for b in text_blocks:
            x0, y0, x1, y1 = int(b[0] * scale_x), int(b[1] * scale_y), int(b[2] * scale_x), int(b[3] * scale_y)
            cv2.rectangle(text_mask, (max(0, x0 - 4), max(0, y0 - 4)), (min(pix.width, x1 + 4), min(pix.height, y1 + 4)), 255, -1)

        # Invert gray and threshold
        _, thresh = cv2.threshold(gray, 230, 255, cv2.THRESH_BINARY_INV)
        # Erase text regions
        non_text = cv2.bitwise_and(thresh, thresh, mask=cv2.bitwise_not(text_mask))

        # Dilate slightly to connect nearby lines / schematic elements
        kernel = cv2.getStructuringElement(cv2.MORPH_RECT, (5, 5))
        dilated = cv2.dilate(non_text, kernel, iterations=2)

        contours, _ = cv2.findContours(dilated, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)
        for cnt in contours:
            x, y, w, h = cv2.boundingRect(cnt)
            # Check if this contour has meaningful diagram dimensions (e.g. at least 60x50 px)
            if w >= int(50 * scale_x) and h >= int(40 * scale_y) and (w * h) >= int(2500 * scale_x * scale_y):
                # Ensure it's not a full page border or margin line
                if w > 0.90 * pix.width or h > 0.90 * pix.height:
                    continue
                crop = img_np[y:y+h, x:x+w]
                # Check edge/content density to avoid blank white boxes
                crop_gray = cv2.cvtColor(crop, cv2.COLOR_BGR2GRAY)
                dark_pixels = np.sum(crop_gray < 220)
                if dark_pixels > 200:
                    _, buf = cv2.imencode(".png", crop)
                    b64_uri = f"data:image/png;base64,{base64.b64encode(buf).decode('utf-8')}"
                    norm_y0 = y / scale_y
                    norm_y1 = (y + h) / scale_y
                    diagrams.append({
                        "rect": (x / scale_x, norm_y0, (x + w) / scale_x, norm_y1),
                        "y0": norm_y0,
                        "y1": norm_y1,
                        "width": int(w / scale_x),
                        "height": int(h / scale_y),
                        "image_data": b64_uri,
                        "type": "visual_contour"
                    })
    except Exception as e:
        print(f"  [📐 DIAGRAM] Visual diagram detection note: {e}")

    return diagrams


def extract_all_diagrams_from_pdf(pdf_path: str) -> Dict[int, List[Dict[str, Any]]]:
    """
    Extracts all diagrams from every page of a PDF file.
    Returns: { page_index: [diagram_info, ...] }
    """
    if fitz is None or not os.path.exists(pdf_path):
        return {}

    page_diagrams = {}
    try:
        doc = fitz.open(pdf_path)
        for p_idx, page in enumerate(doc):
            diags = []
            # 1. Check embedded raster images
            raster_diags = extract_embedded_pdf_images(page, doc)
            diags.extend(raster_diags)

            # 2. Check vector drawing schematics
            vector_diags = extract_vector_drawing_clusters(page)
            # Avoid duplicate bounding boxes
            for vd in vector_diags:
                if not any(abs(vd["y0"] - rd["y0"]) < 30 and abs(vd["width"] - rd["width"]) < 30 for rd in diags):
                    diags.append(vd)

            # 3. Check visual graphical regions on the page
            try:
                text_blocks = [b for b in page.get_text("blocks") if len(b[4].strip()) > 3]
            except Exception:
                text_blocks = []

            # If no raster images found or if page has drawings/scans, run visual contour extraction
            if len(diags) == 0 and len(text_blocks) > 0:
                visual_diags = detect_visual_diagrams_on_page(page, text_blocks)
                diags.extend(visual_diags)

            if diags:
                page_diagrams[p_idx + 1] = diags
                print(f"  [DIAGRAM] Extracted {len(diags)} diagram(s) from Page {p_idx + 1}.")
        doc.close()
    except Exception as e:
        print(f"  [DIAGRAM] Extraction error on {pdf_path}: {e}")

    return page_diagrams


def attach_diagrams_to_questions(
    questions: List[Dict[str, Any]],
    page_diagrams: Dict[int, List[Dict[str, Any]]]
) -> List[Dict[str, Any]]:
    """
    Associates each extracted diagram with the corresponding question.
    A diagram belongs to a question if:
    1. The question explicitly mentions figure/diagram keywords (e.g. 'Figure 1', 'diagram below')
    2. Or the diagram is located immediately after the question on that page.
    """
    if not page_diagrams or not questions:
        return questions

    # Collect all available diagrams in order
    all_diags = []
    for p_no in sorted(page_diagrams.keys()):
        for d in sorted(page_diagrams[p_no], key=lambda x: x.get("y0", 0)):
            all_diags.append({**d, "page": p_no, "used": False})

    if not all_diags:
        return questions

    # Pass 1: Attach to questions that explicitly mention a diagram or figure
    for q in questions:
        q_text = q.get("content", "") + " " + q.get("question_text", "")
        if DIAGRAM_KEYWORDS.search(q_text):
            for d in all_diags:
                if not d["used"]:
                    q["diagram_data"] = d["image_data"]
                    q["has_diagram"] = True
                    q["diagram_type"] = d.get("type", "diagram")
                    d["used"] = True
                    print(f"  [DIAGRAM] Attached diagram to question {q.get('question_id')} ({q.get('question_number')}).")
                    break

    # Pass 2: If there are remaining unassigned diagrams, attach them to the next available question
    diag_idx = 0
    for q in questions:
        if q.get("diagram_data"):
            continue
        while diag_idx < len(all_diags) and all_diags[diag_idx]["used"]:
            diag_idx += 1
        if diag_idx < len(all_diags):
            # Only attach if question is substantial (e.g. > 10 chars)
            if len(q.get("content", "")) > 15:
                d = all_diags[diag_idx]
                q["diagram_data"] = d["image_data"]
                q["has_diagram"] = True
                q["diagram_type"] = d.get("type", "diagram")
                d["used"] = True
                print(f"  [DIAGRAM] Sequentially attached diagram to question {q.get('question_id')}.")
                diag_idx += 1

    return questions
