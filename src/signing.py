"""HMAC signing for promoted (clean) files.

A clean file is promoted to the internal bucket with signed metadata
tags so downstream microservices can verify the file was scanned and
cleared by this pipeline -- and that its hash has not changed since.
Signing uses HMAC-SHA256 with a key supplied via the
``SPTQ_SIGNING_KEY`` environment variable (KMS / Secrets Manager in
AWS; never commit a real key). Verification is constant-time.
"""

from __future__ import annotations

import hashlib
import hmac
import os
from typing import Optional

ENV_VAR = "SPTQ_SIGNING_KEY"


def _key(explicit: Optional[str] = None) -> bytes:
    key = explicit or os.environ.get(ENV_VAR)
    if not key:
        raise ValueError(
            f"No signing key: set {ENV_VAR} (or pass one explicitly). "
            "In AWS this comes from KMS / Secrets Manager."
        )
    return key.encode()


def sign_payload(payload: str, key: Optional[str] = None) -> str:
    """HMAC-SHA256 hex signature of ``payload``."""
    return hmac.new(_key(key), payload.encode(), hashlib.sha256).hexdigest()


def sign_file_record(sha256: str, verdict: str, key: Optional[str] = None) -> str:
    """Sign the canonical record ``"<sha256>:<verdict>"``."""
    return sign_payload(f"{sha256}:{verdict}", key)


def verify_file_record(
    sha256: str, verdict: str, signature: str, key: Optional[str] = None
) -> bool:
    """Constant-time verification of a file-record signature."""
    expected = sign_file_record(sha256, verdict, key)
    return hmac.compare_digest(expected, signature)


def signed_metadata_tags(
    sha256: str, verdict: str, key: Optional[str] = None
) -> dict[str, str]:
    """Object tags attached to a promoted file in the internal bucket."""
    return {
        "sptq-verdict": verdict,
        "sptq-sha256": sha256,
        "sptq-signature": sign_file_record(sha256, verdict, key),
        "sptq-scanner": "serverless-perimeter-threat-quarantine",
    }
