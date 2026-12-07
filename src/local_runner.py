"""Local runner: the whole pipeline against local directories.

Simulates the three S3 buckets as directories under ``--base-dir``:

    <base>/staging/      <- drop files here (the "public staging bucket")
    <base>/clean/        <- promoted files land here, with .tags.json
    <base>/quarantine/   <- flagged files land here, mode 000 + manifest
    <base>/alerts/       <- structured JSON alerts

Usage:
    python -m src.local_runner scan path/to/file.bin
    python -m src.local_runner run --base-dir ./local-buckets
    python -m src.local_runner run --base-dir ./local-buckets --watch 5
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

from src.scanner import Scanner
from src.state_machine import StateMachine

DEFAULT_BASE = Path(__file__).resolve().parent.parent / "local-buckets"


def cmd_scan(args: argparse.Namespace) -> int:
    scanner = Scanner()
    verdict = scanner.scan_file(args.file)
    print(json.dumps(verdict.__dict__, indent=2, sort_keys=True))
    return 0 if verdict.verdict == "clean" else 2


def cmd_run(args: argparse.Namespace) -> int:
    base = Path(args.base_dir)
    machine = StateMachine(
        staging_dir=base / "staging",
        clean_dir=base / "clean",
        quarantine_dir=base / "quarantine",
        alerts_dir=base / "alerts",
        signing_key=os.environ.get("SPTQ_SIGNING_KEY", "local-dev-only-key"),
    )
    while True:
        transitions = machine.process_all()
        for t in transitions:
            print(
                f"{t.object_key}: {t.from_state} -> {t.to_state} "
                f"[{t.verdict.verdict}] reasons={t.verdict.reasons or ['-']} "
                f"yara={t.verdict.yara_engine} clamav={t.verdict.clamav_engine}"
            )
            if t.alert_path:
                print(f"  alert: {t.alert_path}")
        if not args.watch:
            return 0
        time.sleep(args.watch)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="local_runner", description="Run the quarantine pipeline locally."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Scan a single file and print the verdict.")
    p_scan.add_argument("file", type=Path)
    p_scan.set_defaults(func=cmd_scan)

    p_run = sub.add_parser("run", help="Process everything in the staging dir.")
    p_run.add_argument("--base-dir", type=Path, default=DEFAULT_BASE)
    p_run.add_argument(
        "--watch",
        type=int,
        default=0,
        help="If > 0, re-poll staging every N seconds.",
    )
    p_run.set_defaults(func=cmd_run)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
