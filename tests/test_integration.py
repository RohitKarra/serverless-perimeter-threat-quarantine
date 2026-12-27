"""Integration tests: end-to-end pipeline + Lambda record handling."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from src.lambda_handler import handle_record
from src.scanner import Scanner
from tests.conftest import CLEAN_FILE, EICAR_FILE, REPO_ROOT


def test_local_runner_end_to_end(tmp_path, monkeypatch):
    """`python -m src.local_runner run` drains staging correctly."""
    base = tmp_path / "buckets"
    staging = base / "staging"
    staging.mkdir(parents=True)
    shutil.copy(EICAR_FILE, staging / "eicar.txt")
    shutil.copy(CLEAN_FILE, staging / "report.txt")

    monkeypatch.setenv("SPTQ_SIGNING_KEY", "test-only-key")
    env = {"PYTHONPATH": str(REPO_ROOT), "SPTQ_SIGNING_KEY": "test-only-key"}
    proc = subprocess.run(
        [sys.executable, "-m", "src.local_runner", "run", "--base-dir", str(base)],
        cwd=REPO_ROOT,
        env={**__import__("os").environ, **env},
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert proc.returncode == 0, proc.stderr
    assert "eicar.txt: SCANNING -> QUARANTINED" in proc.stdout
    assert "report.txt: SCANNING -> CLEAN" in proc.stdout
    assert (base / "clean" / "report.txt").is_file()
    assert (base / "quarantine" / "eicar.txt").is_file()
    assert len(list((base / "alerts").glob("*.json"))) == 1


def test_local_runner_scan_exit_codes(tmp_path):
    env = {"PYTHONPATH": str(REPO_ROOT)}
    clean = subprocess.run(
        [sys.executable, "-m", "src.local_runner", "scan", str(CLEAN_FILE)],
        cwd=REPO_ROOT,
        env={**__import__("os").environ, **env},
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert clean.returncode == 0
    assert '"verdict": "clean"' in clean.stdout

    flagged = subprocess.run(
        [sys.executable, "-m", "src.local_runner", "scan", str(EICAR_FILE)],
        cwd=REPO_ROOT,
        env={**__import__("os").environ, **env},
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert flagged.returncode == 2
    assert '"verdict": "flagged"' in flagged.stdout


class FakeStorage:
    """In-memory stand-in for S3/SNS used by the Lambda handler test."""

    def __init__(self, files: dict[str, bytes]):
        self.files = dict(files)  # "bucket/key" -> bytes
        self.alerts: list[dict] = []
        self.deleted: list[str] = []

    def download(self, bucket, key, path):
        Path(path).write_bytes(self.files[f"{bucket}/{key}"])

    def copy(self, src_bucket, src_key, dst_bucket, dst_key, tags):
        self.files[f"{dst_bucket}/{dst_key}"] = self.files[f"{src_bucket}/{src_key}"]
        self.files[f"{dst_bucket}/{dst_key}.tags"] = json.dumps(tags).encode()

    def move(self, src_bucket, src_key, dst_bucket, dst_key):
        self.copy(src_bucket, src_key, dst_bucket, dst_key, {})
        del self.files[f"{src_bucket}/{src_key}"]

    def delete(self, bucket, key):
        self.deleted.append(f"{bucket}/{key}")
        self.files.pop(f"{bucket}/{key}", None)

    def revoke(self, bucket, key):
        self.files[f"{bucket}/{key}.revoked"] = b"revoked"

    def publish_alert(self, alert):
        self.alerts.append(alert)


def _sqs_record(bucket: str, key: str) -> dict:
    return {
        "body": json.dumps(
            {
                "Records": [
                    {"s3": {"bucket": {"name": bucket}, "object": {"key": key}}}
                ]
            }
        )
    }


def test_lambda_handle_record_quarantines_eicar(monkeypatch):
    monkeypatch.setenv("SPTQ_SIGNING_KEY", "test-only-key")
    storage = FakeStorage({"sptq-staging/eicar.txt": EICAR_FILE.read_bytes()})
    result = handle_record(_sqs_record("sptq-staging", "eicar.txt"), Scanner(), storage)

    assert result["state"] == "QUARANTINED"
    assert "sptq-quarantine/eicar.txt" in storage.files
    assert "sptq-quarantine/eicar.txt.revoked" in storage.files
    assert "sptq-staging/eicar.txt" not in storage.files
    assert len(storage.alerts) == 1
    assert storage.alerts[0]["event_type"] == "file.quarantined"


def test_lambda_handle_record_promotes_clean(monkeypatch):
    monkeypatch.setenv("SPTQ_SIGNING_KEY", "test-only-key")
    storage = FakeStorage({"sptq-staging/report.txt": CLEAN_FILE.read_bytes()})
    result = handle_record(_sqs_record("sptq-staging", "report.txt"), Scanner(), storage)

    assert result["state"] == "CLEAN"
    assert "sptq-clean-internal/report.txt" in storage.files
    assert "sptq-staging/report.txt" in storage.deleted
    assert storage.alerts == []
    tags = json.loads(storage.files["sptq-clean-internal/report.txt.tags"])
    assert tags["sptq-verdict"] == "clean"


def test_worker_pool_drains_queue(tmp_path, monkeypatch):
    """Worker pool processes a mixed queue in parallel, once."""
    from worker.worker import WorkerPool

    monkeypatch.setenv("SPTQ_SIGNING_KEY", "test-only-key")
    base = tmp_path / "buckets"
    queue = base / "staging"
    queue.mkdir(parents=True)
    for i in range(3):
        shutil.copy(CLEAN_FILE, queue / f"clean{i}.txt")
    shutil.copy(EICAR_FILE, queue / "bad.txt")

    pool = WorkerPool(queue_dir=queue, base_dir=base, workers=2)
    results = pool.run_once()
    states = {r["key"]: r["state"] for r in results}
    assert states == {
        "clean0.txt": "CLEAN",
        "clean1.txt": "CLEAN",
        "clean2.txt": "CLEAN",
        "bad.txt": "QUARANTINED",
    }
    assert pool.processed == 4
    assert pool.flagged == 1
    assert list(queue.iterdir()) == []


def test_worker_metrics_exposition(tmp_path):
    """Worker /metrics counts clean and EICAR scans in Prometheus format."""
    from urllib.request import urlopen

    from worker.worker import WorkerPool

    queue = tmp_path / "queue"
    queue.mkdir()
    shutil.copy(EICAR_FILE, queue / "eicar.txt")
    shutil.copy(CLEAN_FILE, queue / "report.txt")

    pool = WorkerPool(queue_dir=queue, base_dir=tmp_path / "buckets", workers=2)
    server = pool.metrics.serve(0)
    try:
        pool.run_once()
        url = f"http://127.0.0.1:{server.server_address[1]}/metrics"
        body = urlopen(url).read().decode()
    finally:
        server.shutdown()
    assert "sptq_files_scanned_total 2\n" in body
    assert "sptq_alerts_emitted_total 1\n" in body
    assert "sptq_scan_duration_seconds_count 2\n" in body
    assert 'sptq_scan_duration_seconds_bucket{le="+Inf"} 2\n' in body
