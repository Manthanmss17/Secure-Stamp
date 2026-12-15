# Multi-stage non-root cloud API container (Section 10)
ARG PYTHON_BASE_IMAGE=python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
FROM ${PYTHON_BASE_IMAGE} AS builder

SHELL ["/bin/bash", "-o", "pipefail", "-c"]

ARG LIBOQS_VERSION=0.12.0
ARG LIBOQS_SHA256=df999915204eb1eba311d89e83d1edd3a514d5a07374745d6a9e5b2dd0d59c08
ARG LIBOQS_PY_SHA256=9a92e781800a3a3ea83a2ccfb4f81211cacd38f34b98b40df59f2023494102d6

WORKDIR /build
# hadolint ignore=DL3008
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates cmake curl g++ gcc libc6-dev libssl-dev ninja-build \
    && rm -rf /var/lib/apt/lists/*

RUN curl -fsSL -o /tmp/liboqs.tar.gz \
      "https://github.com/open-quantum-safe/liboqs/archive/refs/tags/${LIBOQS_VERSION}.tar.gz" \
    && echo "${LIBOQS_SHA256}  /tmp/liboqs.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/liboqs.tar.gz -C /tmp \
    && cmake -S "/tmp/liboqs-${LIBOQS_VERSION}" -B /tmp/liboqs-build \
      -GNinja \
      -DBUILD_SHARED_LIBS=ON \
      -DOQS_DIST_BUILD=ON \
      -DOQS_BUILD_ONLY_LIB=ON \
      -DCMAKE_INSTALL_PREFIX=/usr/local \
    && cmake --build /tmp/liboqs-build \
    && cmake --install /tmp/liboqs-build \
    && rm -rf /tmp/liboqs*

COPY requirements.lock.txt .
RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir --require-hashes -r requirements.lock.txt \
    && curl -fsSL -o /tmp/liboqs-python.tar.gz \
      "https://github.com/open-quantum-safe/liboqs-python/archive/refs/tags/${LIBOQS_VERSION}.tar.gz" \
    && echo "${LIBOQS_PY_SHA256}  /tmp/liboqs-python.tar.gz" | sha256sum -c - \
    && /opt/venv/bin/pip install --no-cache-dir --no-deps /tmp/liboqs-python.tar.gz \
    && rm -f /tmp/liboqs-python.tar.gz

FROM ${PYTHON_BASE_IMAGE} AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH" \
    OQS_INSTALL_PATH="/usr/local" \
    LD_LIBRARY_PATH="/usr/local/lib" \
    SECURESTAMP_DEPLOYMENT_MODE="cloud" \
    VAULT_DB_PATH="/tmp/securestamp/vault.db" \
    DEFAULT_AUDIT_LOG_PATH="/tmp/securestamp/audit_log.jsonl"

# hadolint ignore=DL3008
RUN apt-get update && apt-get upgrade -y --no-install-recommends \
    && apt-get install -y --no-install-recommends \
      libgl1 libglib2.0-0 tesseract-ocr \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -g 10001 securestamp \
    && useradd -u 10001 -g 10001 -m -s /usr/sbin/nologin securestamp

COPY --from=builder /usr/local/lib/liboqs.so* /usr/local/lib/
RUN ldconfig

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
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health/live', timeout=3)"]

CMD ["uvicorn", "backend.app.main:app", "--host", "0.0.0.0", "--port", "8000"]
