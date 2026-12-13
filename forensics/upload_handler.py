"""
forensics/upload_handler.py
Validates leaked document uploads (JPG, JPEG, PNG, PDF), stores files in
protected object storage (Supabase Storage bucket with local fallback),
and renders document pages into BGR NumPy images for preprocessing.
"""

import os
import re
import hashlib
from typing import Any, Dict, List, Tuple
import cv2
import fitz
import numpy as np
from PIL import Image, ImageOps
import io

ALLOWED_EXTENSIONS = {".jpg", ".jpeg", ".png", ".pdf"}
MAX_UPLOAD_BYTES = 25 * 1024 * 1024  # 25 MB
MAX_PDF_PAGES = 50
MAX_PDF_DIM_PT = 3000.0
MAX_IMAGE_PIXELS = 16_000_000
MAX_IMAGE_DIM_PX = 4096
LOCAL_FORENSIC_STORAGE_DIR = "./forensic_storage"
SUPABASE_FORENSIC_BUCKET = "forensic-uploads"
INVESTIGATION_ID_RE = re.compile(r"^INV-[A-F0-9]{12}$")


def _sanitize_filename(name: str) -> str:
    base = os.path.basename(str(name or "upload.bin"))
    cleaned = re.sub(r"[^A-Za-z0-9_.-]+", "_", base).strip("._")
    return cleaned[:100] or "document.bin"


def _validate_investigation_id(investigation_id: str) -> str:
    clean_id = str(investigation_id or "").strip()
    if not INVESTIGATION_ID_RE.fullmatch(clean_id):
        raise ValueError("Invalid investigation_id format; expected INV-[A-F0-9]{12}.")
    return clean_id


def validate_uploaded_document(filename: str, raw_bytes: bytes) -> Dict[str, Any]:
    """Validates filename extension, size, and magic bytes."""
    if not raw_bytes or len(raw_bytes) == 0:
        raise ValueError("Uploaded file is empty.")
    if len(raw_bytes) > MAX_UPLOAD_BYTES:
        raise ValueError(f"Uploaded file exceeds maximum allowed size ({MAX_UPLOAD_BYTES // (1024 * 1024)} MB).")

    safe_name = _sanitize_filename(filename)
    ext = os.path.splitext(safe_name)[1].lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise ValueError(f"Unsupported file type '{ext}'. Allowed types: JPG, JPEG, PNG, PDF.")

    if ext == ".pdf":
        if not raw_bytes.lstrip().startswith(b"%PDF"):
            raise ValueError("Invalid PDF signature.")
        file_type = "pdf"
    elif ext in (".jpg", ".jpeg"):
        if not raw_bytes.startswith(b"\xff\xd8"):
            raise ValueError("Invalid JPEG signature.")
        file_type = "jpeg"
    else:
        if not raw_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
            raise ValueError("Invalid PNG signature.")
        file_type = "png"

    return {
        "safe_filename": safe_name,
        "file_type": file_type,
        "size_bytes": len(raw_bytes),
        "sha256": hashlib.sha256(raw_bytes).hexdigest(),
    }


def store_forensic_upload(
    investigation_id: str,
    safe_filename: str,
    raw_bytes: bytes,
    content_type: str = "application/octet-stream",
) -> str:
    """
    Stores uploaded forensic evidence in Supabase Storage (primary) or
    protected local storage directory (fallback). Never embeds file bytes in DB metadata.
    """
    clean_id = _validate_investigation_id(investigation_id)
    clean_file = _sanitize_filename(safe_filename)
    object_path = f"{clean_id}/{clean_file}"

    url = (os.environ.get("SUPABASE_URL") or "").strip()
    key = (
        os.environ.get("SUPABASE_SERVICE_KEY")
        or os.environ.get("SUPABASE_KEY")
        or ""
    ).strip()
    if url and key:
        try:
            from supabase import create_client
            sb = create_client(url, key)
            try:
                buckets = sb.storage.list_buckets()
                names = {getattr(b, "name", None) or (b.get("name") if isinstance(b, dict) else None) for b in (buckets or [])}
                if SUPABASE_FORENSIC_BUCKET not in names:
                    sb.storage.create_bucket(SUPABASE_FORENSIC_BUCKET, options={"public": False})
            except Exception:
                pass
            sb.storage.from_(SUPABASE_FORENSIC_BUCKET).upload(
                object_path,
                raw_bytes,
                file_options={"content-type": content_type, "upsert": "true"},
            )
            return f"supabase://{SUPABASE_FORENSIC_BUCKET}/{object_path}"
        except Exception:
            pass

    root_real = os.path.realpath(LOCAL_FORENSIC_STORAGE_DIR)
    os.makedirs(root_real, exist_ok=True)
    target_dir = os.path.join(root_real, clean_id)
    if os.path.islink(target_dir):
        raise ValueError("Refusing to write to symlinked forensic storage directory.")
    os.makedirs(target_dir, exist_ok=True)
    target_dir_real = os.path.realpath(target_dir)
    if os.path.commonpath([root_real, target_dir_real]) != root_real or os.path.dirname(target_dir_real) != root_real:
        raise ValueError("Resolved forensic storage path escapes storage root.")
    target_path = os.path.join(target_dir_real, clean_file)
    with open(target_path, "wb") as fh:
        fh.write(raw_bytes)
    return f"local://{LOCAL_FORENSIC_STORAGE_DIR}/{object_path}"


def load_pages_as_bgr(raw_bytes: bytes, file_type: str, pdf_dpi: int = 250) -> Tuple[List[np.ndarray], Dict[str, Any]]:
    """
    Converts an uploaded PDF (multipage supported) or image (JPG/PNG with EXIF orientation)
    into a list of BGR OpenCV images.
    """
    pages: List[np.ndarray] = []
    meta: Dict[str, Any] = {"file_type": file_type, "pdf_dpi": pdf_dpi if file_type == "pdf" else None}

    if file_type == "pdf":
        doc = None
        try:
            doc = fitz.open(stream=raw_bytes, filetype="pdf")
            if len(doc) == 0:
                raise ValueError("Uploaded PDF contains zero pages.")
            if len(doc) > MAX_PDF_PAGES:
                raise ValueError(
                    f"Uploaded PDF has {len(doc)} pages (max {MAX_PDF_PAGES} allowed)."
                )
            meta["page_count"] = len(doc)
            for p_idx, page in enumerate(doc, start=1):
                rect = page.rect
                if (
                    rect.width <= 0
                    or rect.height <= 0
                    or rect.width > MAX_PDF_DIM_PT
                    or rect.height > MAX_PDF_DIM_PT
                ):
                    raise ValueError(
                        f"Uploaded PDF page {p_idx} dimensions ({rect.width:.1f}x{rect.height:.1f} pt) exceed safety limit."
                    )
                pix = page.get_pixmap(dpi=pdf_dpi, colorspace=fitz.csRGB, alpha=False)
                if pix.width > MAX_IMAGE_DIM_PX * 2 or pix.height > MAX_IMAGE_DIM_PX * 2 or (pix.width * pix.height) > MAX_IMAGE_PIXELS * 2:
                    raise ValueError(f"Uploaded PDF page {p_idx} raster exceeds pixel limit.")
                rgb = np.frombuffer(pix.samples, dtype=np.uint8).reshape(pix.height, pix.width, 3)
                pages.append(cv2.cvtColor(rgb, cv2.COLOR_RGB2BGR))
        except ValueError:
            raise
        except Exception as exc:
            raise ValueError(f"Corrupted or unsupported PDF document: {exc}") from exc
        finally:
            if doc is not None:
                doc.close()
        return pages, meta

    prev_limit = Image.MAX_IMAGE_PIXELS
    Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS
    try:
        with Image.open(io.BytesIO(raw_bytes)) as img_probe:
            img_probe.verify()
        with Image.open(io.BytesIO(raw_bytes)) as pil_opened:
            pil_img = ImageOps.exif_transpose(pil_opened).convert("RGB")
            w, h = pil_img.size
            if w <= 0 or h <= 0 or w > MAX_IMAGE_DIM_PX or h > MAX_IMAGE_DIM_PX or (w * h) > MAX_IMAGE_PIXELS:
                raise ValueError(
                    f"Uploaded image dimensions ({w}x{h}) exceed safety limit ({MAX_IMAGE_DIM_PX}px)."
                )
            rgb = np.array(pil_img, dtype=np.uint8)
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError(f"Corrupted or unsupported image upload: {exc}") from exc
    finally:
        Image.MAX_IMAGE_PIXELS = prev_limit
    bgr = cv2.cvtColor(rgb, cv2.COLOR_RGB2BGR)
    pages.append(bgr)
    meta["page_count"] = 1
    return pages, meta
