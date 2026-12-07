"""Micro-benchmark: scan latency of both engines on sample files.

Measures wall-clock time per file for the YARA pass and the ClamAV
(or labelled fallback) pass, plus end-to-end state-machine throughput
on a mixed batch. Results feed the README benchmark table -- re-run
after any scanner change and paste the output.

Usage: python scripts/benchmark.py [--files N] [--size-kb N]
"""

from __future__ import annotations

import argparse
import shutil
import statistics
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.scanner import Scanner  # noqa: E402
from src.state_machine import StateMachine  # noqa: E402
from tests.conftest import CLEAN_FILE, EICAR_FILE  # noqa: E402


def _make_files(tmp: Path, n: int, size_kb: int) -> list[Path]:
    out = []
    clean_blob = (b"Quarterly report line. All figures are placeholders.\n" * 64)[: size_kb * 1024]
    for i in range(n):
        p = tmp / f"file_{i:03d}.txt"
        p.write_bytes(clean_blob)
        out.append(p)
    eicar = tmp / "eicar.txt"
    eicar.write_bytes(EICAR_FILE.read_bytes())
    out.append(eicar)
    return out


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--files", type=int, default=50)
    parser.add_argument("--size-kb", type=int, default=4)
    args = parser.parse_args()

    scanner = Scanner()
    print(f"yara engine:   {scanner.yara.engine}")
    print(f"clamav engine: {scanner.clamav.engine} (binary={scanner.clamav.binary})")

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        files = _make_files(tmp, args.files, args.size_kb)

        latencies: list[float] = []
        flagged = 0
        for f in files:
            start = time.perf_counter()
            verdict = scanner.scan_file(f)
            latencies.append((time.perf_counter() - start) * 1000)
            flagged += verdict.flagged
        latencies.sort()
        print(f"\nscan latency over {len(files)} files ({args.size_kb} KiB each):")
        print(f"  mean:   {statistics.mean(latencies):.2f} ms")
        print(f"  median: {statistics.median(latencies):.2f} ms")
        print(f"  p95:    {latencies[int(len(latencies) * 0.95) - 1]:.2f} ms")
        print(f"  max:    {latencies[-1]:.2f} ms")
        print(f"  flagged: {flagged} (expected: 1 EICAR)")

        # End-to-end state machine throughput.
        base = tmp / "buckets"
        staging = base / "staging"
        staging.mkdir(parents=True)
        for f in files:
            shutil.copy(f, staging / f.name)
        machine = StateMachine(
            staging_dir=staging,
            clean_dir=base / "clean",
            quarantine_dir=base / "quarantine",
            alerts_dir=base / "alerts",
            scanner=scanner,
            signing_key="benchmark-only-key",
        )
        start = time.perf_counter()
        transitions = machine.process_all()
        elapsed = time.perf_counter() - start
        print(
            f"\nend-to-end: {len(transitions)} files in {elapsed:.2f}s "
            f"({len(transitions) / elapsed:.1f} files/sec, single worker)"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
