# --- Dockerfile for the SPTQ worker (see README: Mac steps) ------------
# Multi-stage: build yara-python in the builder, ship a slim runtime
# with the ClamAV daemon so real signature scanning runs in-container.
FROM python:3.12-slim AS builder

WORKDIR /build
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential libyara-dev pkg-config \
    && rm -rf /var/lib/apt/lists/*
COPY requirements.txt .
RUN pip install --no-cache-dir --prefix=/install -r requirements.txt

FROM python:3.12-slim

# ClamAV daemon + freshclam database updates.
RUN apt-get update && apt-get install -y --no-install-recommends \
        clamav clamav-daemon \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /var/lib/clamav /var/log/clamav /var/run/clamav \
    && chown -R clamav:clamav /var/lib/clamav /var/log/clamav /var/run/clamav

COPY --from=builder /install /usr/local
WORKDIR /app
COPY src/ ./src/
COPY worker/ ./worker/
COPY rules/ ./rules/
COPY scripts/entrypoint.sh ./scripts/entrypoint.sh
RUN chmod +x scripts/entrypoint.sh

ENV PYTHONUNBUFFERED=1 \
    SPTQ_WORKERS=4

# Non-root runtime user (defence in depth: the scanner never needs root).
RUN useradd -m -u 10001 sptq && chown -R sptq:sptq /app
USER sptq

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD python -c "import src.scanner; print('ok')" || exit 1

ENTRYPOINT ["./scripts/entrypoint.sh"]
