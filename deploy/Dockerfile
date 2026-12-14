# Multi-stage non-root cloud API container (Section 10)
ARG PYTHON_BASE_IMAGE=python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
FROM ${PYTHON_BASE_IMAGE} AS builder

WORKDIR /build
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev && rm -rf /var/lib/apt/lists/*
COPY requirements.lock.txt .
RUN python -m venv /opt/venv && /opt/venv/bin/pip install --no-cache-dir --require-hashes -r requirements.lock.txt

FROM ${PYTHON_BASE_IMAGE} AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH" \
    SECURESTAMP_ENV="production" \
    SECURESTAMP_DEPLOYMENT_MODE="cloud"

RUN apt-get update && apt-get install -y --no-install-recommends tesseract-ocr libgl1 libglib2.0-0 && rm -rf /var/lib/apt/lists/* \
    && groupadd -g 10001 securestamp \
    && useradd -u 10001 -g 10001 -m -s /usr/sbin/nologin securestamp

WORKDIR /app
COPY --from=builder /opt/venv /opt/venv
COPY backend/ ./backend/
COPY encryption_engine/ ./encryption_engine/
COPY fingerprinting/ ./fingerprinting/
COPY forensics/ ./forensics/
COPY server.py security_config.py audit_log.py job_spec.py pattern_schema.py ingestion.py \
     ocr_preprocessor.py question_segmenter.py question_classifier.py dedup_engine.py \
     diagram_extractor.py spell_corrector.py glm_ocr.py ./

RUN mkdir -p /tmp/securestamp && chown -R 10001:10001 /tmp/securestamp
USER 10001:10001

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health/live', timeout=3)"

CMD ["uvicorn", "backend.app.main:app", "--host", "0.0.0.0", "--port", "8000"]
