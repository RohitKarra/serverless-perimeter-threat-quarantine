"""File scanning: YARA heuristics + ClamAV signatures.

Two engines run in parallel (conceptually; sequentially in-process):
  1. YARA rule engine -- heuristic / pattern rules in ``rules/``.
     Uses ``yara-python`` when installed; otherwise falls back to a
     pure-Python rule matcher (:mod:`src.yara_fallback`) that evaluates the
     same rule files' literal strings and regexes. The fallback is
     clearly reported in the verdict so nobody mistakes it for libyara.
  2. ClamAV -- signature scan via ``clamdscan``/``clamscan`` when a
     ClamAV daemon or binary is available. When it is not (e.g. local
     development without the daemon), a clearly-labelled
     ``signature-fallback`` checks the file against the EICAR test
     signature and a small built-in test-signature set. It is NOT
     ClamAV and must never be reported as such.

A file is FLAGGED if either engine reports a hit; otherwise CLEAN.
"""

from __future__ import annotations

import hashlib
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

try:  # pragma: no cover - import availability varies by environment
    import yara as _yara
except ImportError:  # pragma: no cover
    _yara = None

from src.yara_fallback import PurePythonYaraMatcher

# The EICAR test string (https://www.eicar.org). Harmless by design;
# it is the standard test signature, not malware.
EICAR_STRING = (
    b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
)

# Small built-in test-signature set used ONLY by the labelled fallback
# when no ClamAV binary/daemon is present. EICAR is the only entry that
# a real deployment would ever see in tests; the others are inert
# canary strings used by the unit tests.
FALLBACK_TEST_SIGNATURES = {
    b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE": "Eicar-Test-Signature",
}

DEFAULT_RULES_DIR = Path(__file__).resolve().parent.parent / "rules"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


@dataclass
class ScanVerdict:
    """Result of scanning one file with both engines."""

    path: str
    sha256: str
    size_bytes: int
    verdict: str  # "clean" | "flagged"
    yara_matches: list[str] = field(default_factory=list)
    yara_engine: str = "unknown"  # "yara-python" | "pure-python-fallback"
    clamav_result: str = "not-run"  # "clean" | "infected:<name>" | "unavailable"
    clamav_engine: str = "unknown"  # "clamdscan" | "clamscan" | "signature-fallback"
    reasons: list[str] = field(default_factory=list)

    @property
    def flagged(self) -> bool:
        return self.verdict == "flagged"


class YaraEngine:
    """Loads ``rules/*.yar`` and matches them against a file."""

    def __init__(self, rules_dir: Path = DEFAULT_RULES_DIR) -> None:
        self.rules_dir = Path(rules_dir)
        self.rule_files = sorted(self.rules_dir.glob("*.yar"))
        if not self.rule_files:
            raise FileNotFoundError(f"No YARA rule files found in {self.rules_dir}")
        self.engine = "yara-python" if _yara is not None else "pure-python-fallback"
        self._compiled = None
        self._fallback = None
        if _yara is not None:
            self._compiled = _yara.compile(
                filepaths={p.stem: str(p) for p in self.rule_files}
            )
        else:
            self._fallback = PurePythonYaraMatcher(self.rule_files)

    def match(self, path: Path) -> list[str]:
        """Return the names of the rules that matched ``path``."""
        if self._compiled is not None:
            matches = self._compiled.match(str(path))
            return sorted({m.rule for m in matches})
        assert self._fallback is not None
        return self._fallback.match(path)


class ClamAvEngine:
    """Signature scan via a real ClamAV binary, else a labelled fallback."""

    def __init__(self) -> None:
        self._clamdscan = shutil.which("clamdscan")
        self._clamscan = shutil.which("clamscan")
        self.binary = self._clamdscan or self._clamscan
        self.engine = (
            "clamdscan"
            if self._clamdscan
            else ("clamscan" if self._clamscan else "signature-fallback")
        )

    def _run_binary(self, binary: str, path: Path) -> subprocess.CompletedProcess[str]:
        cmd = [binary]
        if Path(binary).name == "clamdscan":
            cmd.append("--fdpass")
        cmd.extend(["--no-summary", str(path)])
        return subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=120,
        )

    def scan(self, path: Path) -> str:
        """Return ``"clean"`` or ``"infected:<signature-name>"``."""
        if self.binary:
            proc = self._run_binary(self.binary, path)
            # If clamdscan cannot reach clamd, fall back to standalone clamscan.
            if (
                proc.returncode == 2
                and self.binary == self._clamdscan
                and self._clamscan
            ):
                self.binary = self._clamscan
                self.engine = "clamscan"
                proc = self._run_binary(self.binary, path)
            # clamscan exit 0 = clean, 1 = infected, 2 = error.
            if proc.returncode == 1:
                name = self._parse_signature(proc.stdout)
                return f"infected:{name}"
            if proc.returncode == 0:
                return "clean"
            raise RuntimeError(
                f"ClamAV scan failed (exit {proc.returncode}): "
                f"{proc.stderr.strip() or proc.stdout.strip()}"
            )
        # Labelled fallback: NOT ClamAV. Only the harmless EICAR test
        # signature (plus inert canaries) is checked here.
        data = Path(path).read_bytes()
        for signature, name in FALLBACK_TEST_SIGNATURES.items():
            if signature in data:
                return f"infected:{name}"
        return "clean"

    @staticmethod
    def _parse_signature(output: str) -> str:
        match = re.search(r":\s*(.+?)\s+FOUND\s*$", output, re.MULTILINE)
        return match.group(1).strip() if match else "unknown-signature"


class Scanner:
    """Runs both engines and produces a single verdict per file."""

    def __init__(
        self,
        rules_dir: Path = DEFAULT_RULES_DIR,
        yara_engine: Optional[YaraEngine] = None,
        clamav_engine: Optional[ClamAvEngine] = None,
    ) -> None:
        self.yara = yara_engine or YaraEngine(rules_dir)
        self.clamav = clamav_engine or ClamAvEngine()

    def scan_file(self, path: str | Path) -> ScanVerdict:
        path = Path(path)
        if not path.is_file():
            raise FileNotFoundError(f"File not found: {path}")
        data_size = path.stat().st_size
        digest = sha256_file(path)

        yara_matches = self.yara.match(path)
        clamav_result = self.clamav.scan(path)

        reasons: list[str] = []
        if yara_matches:
            reasons.append(
                "yara:" + ",".join(yara_matches)
            )
        if clamav_result.startswith("infected:"):
            reasons.append("clamav:" + clamav_result.split(":", 1)[1])

        verdict = "flagged" if reasons else "clean"
        return ScanVerdict(
            path=str(path),
            sha256=digest,
            size_bytes=data_size,
            verdict=verdict,
            yara_matches=yara_matches,
            yara_engine=self.yara.engine,
            clamav_result=clamav_result,
            clamav_engine=self.clamav.engine,
            reasons=reasons,
        )
