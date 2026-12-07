"""Structured security alerts (JSON).

Flagged files trigger a machine-readable alert that downstream SIEM /
SOAR tooling (Splunk, PagerDuty, BigPanda-style correlation) can ingest
without parsing free text. The schema is versioned; fields are stable
across releases.
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

ALERT_SCHEMA_VERSION = "1.0"


def build_alert(
    *,
    object_key: str,
    sha256: str,
    size_bytes: int,
    yara_matches: list[str],
    clamav_result: str,
    yara_engine: str,
    clamav_engine: str,
    source_bucket: str,
    quarantine_bucket: str,
    uploader: Optional[str] = None,
    severity: str = "high",
) -> dict:
    """Build one alert dict. Severity is ``critical`` when both engines
    agree, ``high`` when one engine flags the file."""
    if yara_matches and clamav_result.startswith("infected:"):
        severity = "critical"
    return {
        "alert_id": str(uuid.uuid4()),
        "schema_version": ALERT_SCHEMA_VERSION,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "service": "serverless-perimeter-threat-quarantine",
        "event_type": "file.quarantined",
        "severity": severity,
        "object": {
            "key": object_key,
            "sha256": sha256,
            "size_bytes": size_bytes,
            "source_bucket": source_bucket,
            "quarantine_bucket": quarantine_bucket,
            "uploader": uploader,
        },
        "detection": {
            "yara_engine": yara_engine,
            "yara_matches": yara_matches,
            "clamav_engine": clamav_engine,
            "clamav_result": clamav_result,
        },
        "action_taken": (
            "Object moved to quarantine bucket; public/staging permissions "
            "revoked; downstream ingestion blocked pending analyst review."
        ),
        "recommended_action": (
            "Review the quarantined object in the isolated zone. "
            "Do not re-upload or open it on a workstation."
        ),
    }


def write_alert(alert: dict, alerts_dir: str | Path) -> Path:
    """Persist an alert as ``<alert_id>.json`` and return its path."""
    alerts_dir = Path(alerts_dir)
    alerts_dir.mkdir(parents=True, exist_ok=True)
    path = alerts_dir / f"{alert['alert_id']}.json"
    path.write_text(json.dumps(alert, indent=2, sort_keys=True) + "\n")
    return path


def emit_alert(path: str | Path, alert: dict) -> Path:
    """Write ``alert`` next to a quarantined object (local simulation)."""
    return write_alert(alert, Path(path).parent)
