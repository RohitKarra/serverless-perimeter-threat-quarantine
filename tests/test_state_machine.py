"""State machine tests: promote clean, quarantine flagged."""

from __future__ import annotations

import json
import os
import shutil

from src.signing import verify_file_record
from src.state_machine import StateMachine
from tests.conftest import CLEAN_FILE, EICAR_FILE


def _machine(buckets):
    return StateMachine(
        staging_dir=buckets["staging"],
        clean_dir=buckets["clean"],
        quarantine_dir=buckets["quarantine"],
        alerts_dir=buckets["alerts"],
        signing_key="test-only-key",
    )


def test_clean_file_promoted_with_signed_tags(buckets):
    shutil.copy(CLEAN_FILE, buckets["staging"] / "report.txt")
    transition = _machine(buckets).process("report.txt")

    assert transition.to_state == "CLEAN"
    assert transition.verdict.verdict == "clean"
    assert (buckets["clean"] / "report.txt").is_file()
    assert not (buckets["staging"] / "report.txt").exists()

    tags_path = buckets["clean"] / "report.txt.tags.json"
    assert tags_path.is_file()
    tags = json.loads(tags_path.read_text())
    assert tags["sptq-verdict"] == "clean"
    assert tags["sptq-sha256"] == transition.verdict.sha256
    assert verify_file_record(
        tags["sptq-sha256"], "clean", tags["sptq-signature"], key="test-only-key"
    )
    # A tampered signature must NOT verify.
    assert not verify_file_record(
        tags["sptq-sha256"], "clean", "0" * 64, key="test-only-key"
    )


def test_flagged_file_quarantined_permissions_revoked_alert_emitted(buckets):
    shutil.copy(EICAR_FILE, buckets["staging"] / "eicar.txt")
    transition = _machine(buckets).process("eicar.txt", uploader="uploader@example.com")

    assert transition.to_state == "QUARANTINED"
    assert transition.verdict.verdict == "flagged"
    quarantined = buckets["quarantine"] / "eicar.txt"
    assert quarantined.is_file()
    assert not (buckets["staging"] / "eicar.txt").exists()
    assert not (buckets["clean"] / "eicar.txt").exists()

    # Permissions revoked (mode 000) + revocation manifest present.
    assert oct(quarantined.stat().st_mode & 0o777) == "0o0"
    manifest = json.loads((buckets["quarantine"] / "eicar.txt.quarantine").read_text())
    assert manifest["status"] == "quarantined"
    assert manifest["permissions"] == "revoked"

    # Structured JSON alert exists and carries the detection details.
    assert transition.alert_path is not None
    alert = json.loads(open(transition.alert_path).read())
    assert alert["schema_version"] == "1.0"
    assert alert["event_type"] == "file.quarantined"
    assert alert["severity"] in ("high", "critical")
    assert alert["object"]["key"] == "eicar.txt"
    assert alert["object"]["sha256"] == transition.verdict.sha256
    assert alert["object"]["uploader"] == "uploader@example.com"
    assert "EICAR_Test_File" in alert["detection"]["yara_matches"]
    assert alert["detection"]["clamav_result"].startswith("infected:")


def test_process_all_handles_mixed_batch(buckets):
    shutil.copy(CLEAN_FILE, buckets["staging"] / "a.txt")
    shutil.copy(EICAR_FILE, buckets["staging"] / "b.txt")
    shutil.copy(CLEAN_FILE, buckets["staging"] / "c.txt")

    transitions = _machine(buckets).process_all()
    states = {t.object_key: t.to_state for t in transitions}
    assert states == {"a.txt": "CLEAN", "b.txt": "QUARANTINED", "c.txt": "CLEAN"}
    assert list(buckets["staging"].iterdir()) == []  # staging drained
    assert len(list(buckets["alerts"].glob("*.json"))) == 1


def test_missing_staged_object_raises(buckets):
    import pytest

    with pytest.raises(FileNotFoundError):
        _machine(buckets).process("does-not-exist.bin")
