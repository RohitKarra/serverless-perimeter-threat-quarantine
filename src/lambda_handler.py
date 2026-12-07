"""AWS Lambda handler (S3 -> SQS -> scan -> promote/quarantine).

Wiring (see ``terraform/``): an S3 ``ObjectCreated`` event on the staging
bucket is published to SQS; this Lambda is the queue consumer. It
downloads the object to ``/tmp``, scans it with :class:`src.scanner.Scanner`,
then either copies it to the internal clean bucket with signed tags or
moves it to the quarantine bucket, revokes its permissions and publishes
a structured alert to SNS.

The handler is written so the core logic is importable and unit-testable
without AWS credentials: :func:`handle_record` takes a plain dict and a
storage backend. The local simulation uses the same state machine via
``python -m src.local_runner``.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Optional

from src.alerts import build_alert
from src.scanner import Scanner
from src.signing import signed_metadata_tags

STAGING_BUCKET = os.environ.get("SPTQ_STAGING_BUCKET", "sptq-staging")
CLEAN_BUCKET = os.environ.get("SPTQ_CLEAN_BUCKET", "sptq-clean-internal")
QUARANTINE_BUCKET = os.environ.get("SPTQ_QUARANTINE_BUCKET", "sptq-quarantine")
ALERT_TOPIC_ARN = os.environ.get("SPTQ_ALERT_TOPIC_ARN", "")


def _s3_client():  # pragma: no cover - requires AWS credentials
    import boto3

    return boto3.client("s3")


def _sns_client():  # pragma: no cover - requires AWS credentials
    import boto3

    return boto3.client("sns")


def handle_record(record: dict, scanner: Scanner, storage: Any) -> dict:
    """Process one SQS record (one staged object).

    ``storage`` is any object with ``download(bucket, key, path)``,
    ``copy(src_bucket, src_key, dst_bucket, dst_key, tags)``,
    ``move(src_bucket, src_key, dst_bucket, dst_key)``,
    ``revoke(bucket, key)`` and ``publish_alert(alert)`` methods --
    the real one is :class:`S3Storage`, the test double is in ``tests/``.
    Returns a summary dict (also the per-record Lambda result).
    """
    body = json.loads(record.get("body", "{}"))
    s3_record = body.get("Records", [body])[0]
    bucket = s3_record["s3"]["bucket"]["name"]
    key = s3_record["s3"]["object"]["key"]
    uploader = body.get("uploader")

    tmp_path = Path("/tmp") / Path(key).name
    storage.download(bucket, key, tmp_path)
    verdict = scanner.scan_file(tmp_path)

    if verdict.flagged:
        storage.move(bucket, key, QUARANTINE_BUCKET, key)
        storage.revoke(QUARANTINE_BUCKET, key)
        alert = build_alert(
            object_key=key,
            sha256=verdict.sha256,
            size_bytes=verdict.size_bytes,
            yara_matches=verdict.yara_matches,
            clamav_result=verdict.clamav_result,
            yara_engine=verdict.yara_engine,
            clamav_engine=verdict.clamav_engine,
            source_bucket=bucket,
            quarantine_bucket=QUARANTINE_BUCKET,
            uploader=uploader,
        )
        storage.publish_alert(alert)
        return {
            "key": key,
            "state": "QUARANTINED",
            "sha256": verdict.sha256,
            "alert_id": alert["alert_id"],
            "reasons": verdict.reasons,
        }

    tags = signed_metadata_tags(verdict.sha256, verdict.verdict)
    storage.copy(bucket, key, CLEAN_BUCKET, key, tags)
    storage.delete(bucket, key)
    return {
        "key": key,
        "state": "CLEAN",
        "sha256": verdict.sha256,
        "tags": tags,
        "reasons": [],
    }


class S3Storage:  # pragma: no cover - requires AWS credentials
    """Real S3/SNS backend for the Lambda runtime."""

    def __init__(self) -> None:
        self.s3 = _s3_client()
        self.sns = _sns_client() if ALERT_TOPIC_ARN else None

    def download(self, bucket: str, key: str, path: Path) -> None:
        self.s3.download_file(bucket, key, str(path))

    def copy(self, src_bucket, src_key, dst_bucket, dst_key, tags) -> None:
        tag_str = "&".join(f"{k}={v}" for k, v in tags.items())
        self.s3.copy_object(
            Bucket=dst_bucket,
            Key=dst_key,
            CopySource={"Bucket": src_bucket, "Key": src_key},
            Tagging=tag_str,
            TaggingDirective="REPLACE",
        )

    def move(self, src_bucket, src_key, dst_bucket, dst_key) -> None:
        self.copy(src_bucket, src_key, dst_bucket, dst_key, {})
        self.s3.delete_object(Bucket=src_bucket, Key=src_key)

    def delete(self, bucket: str, key: str) -> None:
        self.s3.delete_object(Bucket=bucket, Key=key)

    def revoke(self, bucket: str, key: str) -> None:
        # Quarantine bucket policy denies all principals except the
        # security-analyst role; also strip any object ACL grant.
        self.s3.put_object_acl(Bucket=bucket, Key=key, ACL="private")

    def publish_alert(self, alert: dict) -> None:
        if self.sns is None:
            return
        self.sns.publish(
            TopicArn=ALERT_TOPIC_ARN,
            Message=json.dumps(alert),
            Subject=f"[SPTQ] Quarantined upload: {alert['object']['key']}",
        )


def lambda_handler(event: dict, context: Any) -> dict:
    """AWS Lambda entry point (SQS event source)."""
    scanner = Scanner()
    storage = S3Storage()
    results = []
    for record in event.get("Records", []):
        try:
            results.append(handle_record(record, scanner, storage))
        except Exception as exc:  # noqa: BLE001 - per-record failure must not kill the batch
            results.append({"error": str(exc), "record": record.get("messageId")})
    return {"results": results}
