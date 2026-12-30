"""Containerized worker pool: parallel YARA + ClamAV scanning.

In production this runs as a set of containers (see ``Dockerfile`` and
``docker-compose.yml``) behind the SQS queue: each worker pulls a job,
downloads the staged object, runs both scan engines, and hands the
verdict to the state machine for promotion/quarantine. Locally it runs
against a directory queue (``--queue-dir``) so the pool can be exercised
without AWS: drop files in the queue dir, workers pick them up.

Scaling: workers are stateless and horizontally scalable -- add replicas
in ``docker-compose.yml`` (``--scale worker=N``) or raise the Lambda
concurrency / ECS task count in production. Throughput is bounded by
ClamAV scan latency per file, not by the queue.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Optional

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.scanner import Scanner  # noqa: E402
from src.state_machine import StateMachine  # noqa: E402


_BUCKETS = (0.01, 0.05, 0.1, 0.5, 1, 5, 10, 30)


class Metrics:
    """Minimal thread-safe Prometheus counters/histogram (no dependencies)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.files_scanned = 0
        self.alerts_emitted = 0
        self._bucket_counts = [0] * len(_BUCKETS)
        self._duration_sum = 0.0

    def observe(self, seconds: float, alert: bool) -> None:
        with self._lock:
            self.files_scanned += 1
            self.alerts_emitted += int(alert)
            self._duration_sum += seconds
            for i, le in enumerate(_BUCKETS):
                if seconds <= le:
                    self._bucket_counts[i] += 1

    def render(self) -> str:
        with self._lock:
            lines = [
                "# TYPE sptq_files_scanned_total counter",
                f"sptq_files_scanned_total {self.files_scanned}",
                "# TYPE sptq_alerts_emitted_total counter",
                f"sptq_alerts_emitted_total {self.alerts_emitted}",
                "# TYPE sptq_scan_duration_seconds histogram",
            ]
            for le, n in zip(_BUCKETS, self._bucket_counts):
                lines.append(f'sptq_scan_duration_seconds_bucket{{le="{le}"}} {n}')
            lines += [
                f'sptq_scan_duration_seconds_bucket{{le="+Inf"}} {self.files_scanned}',
                f"sptq_scan_duration_seconds_sum {self._duration_sum}",
                f"sptq_scan_duration_seconds_count {self.files_scanned}",
            ]
        return "\n".join(lines) + "\n"

    def serve(self, port: int, host: str = "127.0.0.1") -> ThreadingHTTPServer:
        metrics = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                if self.path != "/metrics":
                    self.send_error(404)
                    return
                body = metrics.render().encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; version=0.0.4")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args) -> None:
                pass

        server = ThreadingHTTPServer((host, port), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        return server


class WorkerPool:
    """Thread pool that drains a queue directory into the state machine."""

    def __init__(
        self,
        *,
        queue_dir: str | Path,
        base_dir: str | Path,
        workers: int = 4,
        signing_key: Optional[str] = None,
    ) -> None:
        self.queue_dir = Path(queue_dir)
        self.base_dir = Path(base_dir)
        self.workers = workers
        self.signing_key = signing_key or os.environ.get(
            "SPTQ_SIGNING_KEY", "local-dev-only-key"
        )
        self._lock = threading.Lock()
        self.processed = 0
        self.flagged = 0
        self.metrics = Metrics()

    def _thread_staging(self) -> Path:
        # Each worker thread owns a staging dir. Claiming = atomically
        # moving the file out of the shared queue into that dir, so two
        # threads can never process (or lose) the same object.
        d = self.base_dir / f".staging-{threading.get_ident()}"
        d.mkdir(parents=True, exist_ok=True)
        return d

    def _machine(self) -> StateMachine:
        # One state machine per worker thread (Scanner is not shared
        # across threads; YARA compiled rules are cheap to load per thread
        # relative to scan cost, and this keeps the pool race-free).
        return StateMachine(
            staging_dir=self._thread_staging(),
            clean_dir=self.base_dir / "clean",
            quarantine_dir=self.base_dir / "quarantine",
            alerts_dir=self.base_dir / "alerts",
            signing_key=self.signing_key,
        )

    def _claim_next(self) -> Optional[Path]:
        """Atomically claim the next queued file (move = claim)."""
        with self._lock:
            for candidate in sorted(self.queue_dir.iterdir()):
                if candidate.is_file() and not candidate.name.startswith("."):
                    dest = self._thread_staging() / candidate.name
                    try:
                        candidate.rename(dest)
                    except FileNotFoundError:
                        continue
                    return dest
        return None

    def _work_one(self) -> Optional[dict]:
        claimed = self._claim_next()
        if claimed is None:
            return None
        started = time.perf_counter()
        transition = self._machine().process(claimed.name)
        self.metrics.observe(
            time.perf_counter() - started, transition.to_state == "QUARANTINED"
        )
        with self._lock:
            self.processed += 1
            if transition.to_state == "QUARANTINED":
                self.flagged += 1
        return {
            "key": transition.object_key,
            "state": transition.to_state,
            "sha256": transition.verdict.sha256,
            "reasons": transition.verdict.reasons,
        }

    def run_once(self) -> list[dict]:
        """Drain the queue once with ``workers`` threads; return results."""
        results: list[dict] = []
        with ThreadPoolExecutor(max_workers=self.workers) as pool:
            futures = [pool.submit(self._drain) for _ in range(self.workers)]
            for fut in futures:
                results.extend(fut.result())
        return results

    def _drain(self) -> list[dict]:
        out: list[dict] = []
        while True:
            item = self._work_one()
            if item is None:
                return out
            out.append(item)

    def run_forever(self, poll_interval: float = 2.0) -> None:
        print(
            f"worker pool up: {self.workers} workers, queue={self.queue_dir}",
            flush=True,
        )
        while True:
            results = self.run_once()
            for r in results:
                print(json.dumps(r), flush=True)
            time.sleep(poll_interval)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SPTQ worker pool.")
    parser.add_argument("--queue-dir", type=Path, required=True)
    parser.add_argument("--base-dir", type=Path, required=True)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--once", action="store_true", help="Drain once and exit.")
    parser.add_argument(
        "--metrics-port",
        type=int,
        default=0,
        help="Serve Prometheus /metrics on this port (0 disables).",
    )
    parser.add_argument(
        "--metrics-host",
        default="127.0.0.1",
        help="Address /metrics binds to (use 0.0.0.0 in a container).",
    )
    args = parser.parse_args(argv)

    pool = WorkerPool(
        queue_dir=args.queue_dir, base_dir=args.base_dir, workers=args.workers
    )
    if args.metrics_port:
        pool.metrics.serve(args.metrics_port, args.metrics_host)
    if args.once:
        for r in pool.run_once():
            print(json.dumps(r))
        print(f"processed={pool.processed} flagged={pool.flagged}")
        return 0
    pool.run_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
