#!/bin/sh
# Worker container entrypoint: refresh ClamAV signatures, start the
# daemon in the background, then run the worker pool.
set -eu

# freshclam needs network on first boot; failure must not kill the worker
# (the labelled signature fallback still runs) -- but log it loudly.
freshclam --quiet || echo "WARN: freshclam failed; ClamAV signatures may be stale" >&2
clamd --foreground &
CLAMD_PID=$!
trap 'kill $CLAMD_PID 2>/dev/null || true' TERM INT

exec python -m worker.worker \
  --queue-dir "${SPTQ_QUEUE_DIR:-/data/staging}" \
  --base-dir "${SPTQ_BASE_DIR:-/data}" \
  --workers "${SPTQ_WORKERS:-4}"
