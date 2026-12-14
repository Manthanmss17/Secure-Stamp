"""
Module: glm_ocr.py
Project SecureStamp - Vision-Language Document & Examination Paper OCR Engine
Powered by GLM-OCR (zai-org/GLM-OCR) / 0.9B Multimodal Vision Model

Capabilities:
1. Structured Markdown / LaTeX question extraction from examination papers.
2. Extracts math formulas, matrices, subquestions ((a), (b), (c)), and marks brackets.
3. Supports local Hugging Face Transformers pipeline (Glm46VProcessor + GlmOcrForConditionalGeneration).
4. Supports local serving endpoints (Ollama 'glm-ocr' / vLLM / SGLang).
5. Seamless fallback to EasyOCR + PyMuPDF high-speed spatial clustering when offline or on low-spec hardware.
"""

import os
import io
import re
import json
import base64
from typing import Optional, Union, Dict, Any, List
from PIL import Image

# Global singleton cached instances to avoid reloading weights repeatedly
_GLM_MODEL = None
_GLM_PROCESSOR = None
_GLM_INITIALIZED = False
_GLM_LOAD_FAILED = False

GLM_MODEL_ID = os.getenv("GLM_OCR_MODEL_ID", "zai-org/GLM-OCR")
GLM_ENDPOINT = os.getenv("GLM_OCR_ENDPOINT", "").strip()  # e.g., "http://localhost:11434" or "http://localhost:8000/v1"


def validate_glm_endpoint_url(endpoint: str) -> str:
    """
    SSRF allowlist guard for GLM_OCR_ENDPOINT (Section 5):
    Allows only http/https targeting loopback or explicitly allowlisted hosts
    (GLM_OCR_ALLOWED_HOSTS); blocks cloud metadata IPs and arbitrary hostnames.
    """
    from urllib.parse import urlparse

    clean = (endpoint or "").strip()
    if not clean:
        raise ValueError("GLM_OCR_ENDPOINT is empty.")
    parsed = urlparse(clean)
    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError(f"Unsupported GLM_OCR_ENDPOINT scheme '{parsed.scheme}'.")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise ValueError("GLM_OCR_ENDPOINT missing hostname.")
    if host in ("169.254.169.254", "metadata.google.internal", "metadata"):
        raise ValueError(f"Forbidden metadata host in GLM_OCR_ENDPOINT: {host}")

    allowed_extra = {
        h.strip().lower()
        for h in (os.getenv("GLM_OCR_ALLOWED_HOSTS", "") or "").split(",")
        if h.strip()
    }
    if host not in ({"localhost", "127.0.0.1", "::1"} | allowed_extra):
        raise ValueError(
            f"GLM_OCR_ENDPOINT host '{host}' is not in loopback or GLM_OCR_ALLOWED_HOSTS allowlist."
        )
    allowed_ports_raw = (os.getenv("GLM_OCR_ALLOWED_PORTS", "11434,8080,8000,8001,443,80") or "").strip()
    allowed_ports = {int(p.strip()) for p in allowed_ports_raw.split(",") if p.strip().isdigit()}
    eff_port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    if eff_port not in allowed_ports:
        raise ValueError(
            f"GLM_OCR_ENDPOINT port {eff_port} is not in allowlisted OCR ports {sorted(allowed_ports)}."
        )
    return clean.rstrip("/")


def has_local_glm_weights() -> bool:
    """Checks if GLM-OCR model weights are cached locally on disk."""
    if os.path.exists(GLM_MODEL_ID) and os.path.isdir(GLM_MODEL_ID):
        return any(f.endswith(('.safetensors', '.bin')) for f in os.listdir(GLM_MODEL_ID))
    try:
        from huggingface_hub import try_to_load_from_cache
        res = try_to_load_from_cache(GLM_MODEL_ID, "model.safetensors")
        if isinstance(res, str) and os.path.exists(res):
            return True
        res_bin = try_to_load_from_cache(GLM_MODEL_ID, "pytorch_model.bin")
        if isinstance(res_bin, str) and os.path.exists(res_bin):
            return True
        return False
    except Exception:
        return False


def is_glm_endpoint_reachable(timeout: float = 1.5) -> bool:
    """Checks whether configured GLM_ENDPOINT is currently responsive (after SSRF allowlist validation)."""
    if not GLM_ENDPOINT:
        return False
    try:
        import urllib.request
        safe_base = validate_glm_endpoint_url(GLM_ENDPOINT)
        check_url = f"{safe_base}/api/version" if ":11434" in safe_base else f"{safe_base}/v1/models"
        req = urllib.request.Request(check_url, headers={"User-Agent": "SecureStamp-GLM-Health"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status in (200, 204)
    except Exception:
        return False


def is_glm_ocr_available() -> bool:
    """Checks whether GLM-OCR environment has accessible weights or an active endpoint."""
    if GLM_ENDPOINT and is_glm_endpoint_reachable():
        return True
    return has_local_glm_weights()


def get_glm_ocr_pipeline():
    """Lazy-loads GLM-OCR model and processor singleton."""
    global _GLM_MODEL, _GLM_PROCESSOR, _GLM_INITIALIZED, _GLM_LOAD_FAILED
    if _GLM_INITIALIZED:
        return _GLM_MODEL, _GLM_PROCESSOR
    if _GLM_LOAD_FAILED:
        return None, None

    if not has_local_glm_weights():
        print(f"  [🧠 GLM-OCR] Weights for '{GLM_MODEL_ID}' not cached locally. Seamlessly falling back to EasyOCR neural engine.")
        _GLM_LOAD_FAILED = True
        return None, None

    try:
        import torch
        from transformers import AutoProcessor
        try:
            from transformers.models.glm_ocr import GlmOcrForConditionalGeneration
            ModelClass = GlmOcrForConditionalGeneration
        except ImportError:
            from transformers import AutoModel
            ModelClass = AutoModel

        print(f"  [🧠 GLM-OCR] Initializing multimodal Vision-Language engine ({GLM_MODEL_ID})...")
        _GLM_PROCESSOR = AutoProcessor.from_pretrained(GLM_MODEL_ID, local_files_only=True)
        
        device = "cuda" if torch.cuda.is_available() else "cpu"
        torch_dtype = torch.float16 if torch.cuda.is_available() else torch.float32

        # Load conditional generation model
        _GLM_MODEL = ModelClass.from_pretrained(
            GLM_MODEL_ID,
            torch_dtype=torch_dtype,
            device_map="auto" if torch.cuda.is_available() else None,
            local_files_only=True
        )

        if device == "cpu" and hasattr(_GLM_MODEL, "to"):
            _GLM_MODEL.to(device)

        _GLM_INITIALIZED = True
        print(f"  [🧠 GLM-OCR] Engine successfully initialized on device: {device}")
        return _GLM_MODEL, _GLM_PROCESSOR
    except Exception as e:
        print(f"  [🧠 GLM-OCR] Local weights initialization note: {e}")
        _GLM_LOAD_FAILED = True
        return None, None


def query_glm_ocr_endpoint(image: Image.Image, prompt: str) -> Optional[str]:
    """Queries an external or local Ollama / vLLM / OpenAI-compatible endpoint hosting GLM-OCR."""
    if not GLM_ENDPOINT:
        return None
    try:
        import urllib.request
        safe_base = validate_glm_endpoint_url(GLM_ENDPOINT)
        buffered = io.BytesIO()
        image.save(buffered, format="PNG")
        img_b64 = base64.b64encode(buffered.getvalue()).decode("utf-8")

        # 1. Ollama compatibility: http://localhost:11434/api/generate
        if ":11434" in safe_base:
            url = f"{safe_base}/api/generate"
            payload = {
                "model": "glm-ocr",
                "prompt": prompt,
                "images": [img_b64],
                "stream": False
            }
            req = urllib.request.Request(
                url,
                data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json"}
            )
            with urllib.request.urlopen(req, timeout=30) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                return data.get("response", "").strip()

        # 2. OpenAI / vLLM compatibility: /v1/chat/completions
        url = f"{safe_base}/v1/chat/completions"
        payload = {
            "model": "glm-ocr",
            "messages": [
                {
                    "role": "user",
                    "content": [
                        {"type": "text", "text": prompt},
                        {"type": "image_url", "image_url": {"url": f"data:image/png;base64,{img_b64}"}}
                    ]
                }
            ],
            "max_tokens": 2048
        }
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"}
        )
        with urllib.request.urlopen(req, timeout=30) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            return data["choices"][0]["message"]["content"].strip()
    except Exception as e:
        print(f"  [🧠 GLM-OCR] Endpoint query error on {GLM_ENDPOINT}: {e}")
        return None


def extract_exam_text_with_glm_ocr(
    image_input: Union[str, bytes, Image.Image],
    prompt: Optional[str] = None
) -> Optional[str]:
    """
    Core GLM-OCR extraction method:
    Takes an examination page image and returns structured Markdown with
    accurate question numbering, subparts (a)-(f), mathematical formulas, and marks.
    """
    if not is_glm_ocr_available():
        return None

    # 1. Prepare PIL Image
    if isinstance(image_input, Image.Image):
        pil_img = image_input.convert("RGB")
    elif isinstance(image_input, bytes):
        pil_img = Image.open(io.BytesIO(image_input)).convert("RGB")
    elif isinstance(image_input, str) and os.path.exists(image_input):
        pil_img = Image.open(image_input).convert("RGB")
    else:
        return None

    system_prompt = prompt or (
        "Extract all examination questions from this question paper page into structured Markdown format. "
        "Strictly preserve question numbers (e.g. Q.1, Q.2, Question 1), subquestion labels ((a), (b), (c)), "
        "bracketed marks allocations (e.g. [05], [10]), mathematical equations in LaTeX ($...$), and options. "
        "Do not summarize or skip any questions."
    )

    # 2. Try remote/local serving endpoint first (Ollama/vLLM) if configured
    if GLM_ENDPOINT:
        result = query_glm_ocr_endpoint(pil_img, system_prompt)
        if result and len(result.strip()) > 10:
            print("  [🧠 GLM-OCR] Successfully transcribed page via GLM-OCR endpoint.")
            return clean_glm_markdown_output(result)

    # 3. Try local Transformers model
    model, processor = get_glm_ocr_pipeline()
    if model is not None and processor is not None:
        try:
            import torch
            messages = [
                {
                    "role": "user",
                    "content": [
                        {"type": "image"},
                        {"type": "text", "text": system_prompt}
                    ]
                }
            ]
            text_prompt = processor.apply_chat_template(messages, add_generation_prompt=True)
            inputs = processor(text=[text_prompt], images=[pil_img], return_tensors="pt")
            
            device = next(model.parameters()).device
            inputs = {k: v.to(device) for k, v in inputs.items()}

            with torch.no_grad():
                generated_ids = model.generate(
                    **inputs,
                    max_new_tokens=2048,
                    do_sample=False,
                    pad_token_id=processor.tokenizer.eos_token_id
                )

            # Strip input prompt tokens from output
            input_token_len = inputs["input_ids"].shape[-1]
            generated_ids_trimmed = generated_ids[:, input_token_len:]
            output_text = processor.batch_decode(
                generated_ids_trimmed,
                skip_special_tokens=True,
                clean_up_tokenization_spaces=False
            )[0]

            if output_text and len(output_text.strip()) > 10:
                print("  [🧠 GLM-OCR] Successfully transcribed page via local GLM-OCR model.")
                return clean_glm_markdown_output(output_text)
        except Exception as e:
            print(f"  [🧠 GLM-OCR] Local inference exception: {e}")

    return None


def clean_glm_markdown_output(text: str) -> str:
    """Post-processes GLM-OCR output to ensure clean question boundaries."""
    t = text.strip()
    # Strip markdown block wrappers ```markdown ... ```
    t = re.sub(r'^```(?:markdown)?\s*', '', t, flags=re.IGNORECASE)
    t = re.sub(r'\s*```$', '', t)
    # Strip administrative markdown tags if generated
    t = re.sub(r'^(?:#+\s*Question\s*Paper|#+\s*Exam\s*Paper)\s*\n', '', t, flags=re.IGNORECASE)
    return t.strip()
