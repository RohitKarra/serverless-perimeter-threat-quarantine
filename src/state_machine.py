"""Automated promotion / quarantine state machine.

States: ``STAGED -> SCANNING -> CLEAN | QUARANTINED``.

* CLEAN: the file is copied to the internal (clean) bucket with signed
  metadata tags (HMAC over sha256 + verdict) and removed from staging.
* QUARANTINED: the file is moved to the isolated quarantine bucket, its
  permissions are revoked (local simulation: mode ``0o000`` plus a
  ``.quarantine`` manifest recording the revocation), and a structured
  JSON security alert is emitted.

The machine is storage-agnostic: :class:`LocalDirectoryBackend` models
S3 buckets as local directories so the whole pipeline runs offline with
``python -m src.local_runner``. In AWS the same transitions run in the
Lambda handler (:mod:`src.lambda_handler`) against real S3 buckets.
"""

from __future__ import annotations

import json
import shutil
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional, Protocol

from src.alerts import build_alert, write_alert
from src.scanner import Scanner, ScanVerdict
from src.signing import signed_metadata_tags


@dataclass
class Transition:
    object_key: str
    from_state: str
    to_state: str
    verdict: ScanVerdict
    destination: str
    alert_path: Optional[str] = None
    tags: dict[str, str] = field(default_factory=dict)


class BucketBackend(Protocol):
    """Minimal bucket interface shared by local and S3 backends."""

    def move(self, src: Path, dst: Path) -> None: ...
    def copy(self, src: Path, dst: Path) -> None: ...
    def revoke(self, path: Path) -> None: ...
    def write_tags(self, path: Path, tags: dict[str, str]) -> None: ...


class LocalDirectoryBackend:
    """Buckets as local directories (offline simulation / tests).

    ``revoke`` chmods the quarantined file to ``0o000`` and writes a
    ``<name>.quarantine`` manifest next to it recording the revocation,
    mirroring the S3 behaviour of removing the object's ACL / bucket
    policy grant in production.
    """

    def move(self, src: Path, dst: Path) -> None:
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(src), str(dst))

    def copy(self, src: Path, dst: Path) -> None:
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(str(src), str(dst))

    def revoke(self, path: Path) -> None:
        path.chmod(0o000)
        manifest = path.with_suffix(path.suffix + ".quarantine")
        manifest.write_text(
            json.dumps(
                {
                    "status": "quarantined",
                    "permissions": "revoked",
                    "mode": "000",
                    "note": (
                        "Access revoked. Object isolated pending analyst "
                        "review. Do not open or re-upload."
                    ),
                },
                indent=2,
            )
            + "\n"
        )

    def write_tags(self, path: Path, tags: dict[str, str]) -> None:
        sidecar = path.with_suffix(path.suffix + ".tags.json")
        sidecar.write_text(json.dumps(tags, indent=2, sort_keys=True) + "\n")


class StateMachine:
    """Runs one staged object through scan -> promote / quarantine."""

    def __init__(
        self,
        *,
        staging_dir: str | Path,
        clean_dir: str | Path,
        quarantine_dir: str | Path,
        alerts_dir: str | Path,
        scanner: Optional[Scanner] = None,
        backend: Optional[BucketBackend] = None,
        signing_key: Optional[str] = None,
        source_bucket: str = "sptq-staging",
        clean_bucket: str = "sptq-clean-internal",
        quarantine_bucket: str = "sptq-quarantine",
    ) -> None:
        self.staging_dir = Path(staging_dir)
        self.clean_dir = Path(clean_dir)
        self.quarantine_dir = Path(quarantine_dir)
        self.alerts_dir = Path(alerts_dir)
        self.scanner = scanner or Scanner()
        self.backend = backend or LocalDirectoryBackend()
        self.signing_key = signing_key
        self.source_bucket = source_bucket
        self.clean_bucket = clean_bucket
        self.quarantine_bucket = quarantine_bucket
        for d in (self.staging_dir, self.clean_dir, self.quarantine_dir, self.alerts_dir):
            d.mkdir(parents=True, exist_ok=True)

    def process(self, object_key: str, uploader: Optional[str] = None) -> Transition:
        """Scan one staged object and transition it. Returns the record."""
        staged = self.staging_dir / object_key
        if not staged.is_file():
            raise FileNotFoundError(f"Staged object not found: {staged}")
        verdict = self.scanner.scan_file(staged)
        if verdict.flagged:
            return self._quarantine(object_key, staged, verdict, uploader)
        return self._promote(object_key, staged, verdict)

    def _promote(self, object_key: str, staged: Path, verdict: ScanVerdict) -> Transition:
        dest = self.clean_dir / object_key
        tags = signed_metadata_tags(
            verdict.sha256, verdict.verdict, key=self.signing_key
        )
        self.backend.copy(staged, dest)
        self.backend.write_tags(dest, tags)
        staged.unlink()
        return Transition(
            object_key=object_key,
            from_state="SCANNING",
            to_state="CLEAN",
            verdict=verdict,
            destination=str(dest),
            tags=tags,
        )

    def _quarantine(
        self, object_key: str, staged: Path, verdict: ScanVerdict, uploader: Optional[str]
    ) -> Transition:
        dest = self.quarantine_dir / object_key
        self.backend.move(staged, dest)
        self.backend.revoke(dest)
        alert = build_alert(
            object_key=object_key,
            sha256=verdict.sha256,
            size_bytes=verdict.size_bytes,
            yara_matches=verdict.yara_matches,
            clamav_result=verdict.clamav_result,
            yara_engine=verdict.yara_engine,
            clamav_engine=verdict.clamav_engine,
            source_bucket=self.source_bucket,
            quarantine_bucket=self.quarantine_bucket,
            uploader=uploader,
        )
        alert_path = write_alert(alert, self.alerts_dir)
        return Transition(
            object_key=object_key,
            from_state="SCANNING",
            to_state="QUARANTINED",
            verdict=verdict,
            destination=str(dest),
            alert_path=str(alert_path),
        )

    def process_all(self, uploader: Optional[str] = None) -> list[Transition]:
        """Process every object currently in staging (sorted, stable)."""
        keys = sorted(
            p.name
            for p in self.staging_dir.iterdir()
            if p.is_file() and not p.name.startswith(".")
        )
        return [self.process(key, uploader=uploader) for key in keys]
