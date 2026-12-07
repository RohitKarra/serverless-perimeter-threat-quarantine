"""Shared fixtures for the SPTQ test suite."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

TESTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = TESTS_DIR.parent

EICAR_FILE = TESTS_DIR / "eicar_test_file.txt"
CLEAN_FILE = TESTS_DIR / "clean_sample.txt"

# The EICAR test string (harmless, standard test signature).
EICAR_STRING = (
    b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
)


@pytest.fixture(autouse=True)
def _signing_key(monkeypatch):
    monkeypatch.setenv("SPTQ_SIGNING_KEY", "test-only-key")


@pytest.fixture
def buckets(tmp_path):
    """Local directory buckets: staging / clean / quarantine / alerts."""
    base = tmp_path / "buckets"
    dirs = {
        "base": base,
        "staging": base / "staging",
        "clean": base / "clean",
        "quarantine": base / "quarantine",
        "alerts": base / "alerts",
    }
    for d in dirs.values():
        d.mkdir(parents=True)
    return dirs
