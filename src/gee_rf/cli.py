"""Command-line interface for passive RF analysis."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .ingest import iter_jsonl
from .reporting import build_detailed_report


def load_jsonl(path: str):
    """Load a JSONL file (or stdin) into memory for cross-record analysis."""
    if path == "-":
        return list(iter_jsonl(sys.stdin))
    with Path(path).open("r", encoding="utf-8") as source:
        return list(iter_jsonl(source))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="gee", description="Passive RF metadata analysis")
    sub = parser.add_subparsers(dest="command", required=True)
    analyze = sub.add_parser("analyze", help="analyze receive-only scanner JSONL")
    analyze.add_argument("input", help="JSONL file path, or - for stdin")
    analyze.add_argument("--json-out", help="optional path for a privacy-redacted JSON report")
    args = parser.parse_args(argv)

    try:
        report = build_detailed_report(load_jsonl(args.input))
    except (OSError, ValueError) as exc:
        print(f"gee: {exc}", file=sys.stderr)
        return 2

    rendered = json.dumps(report, indent=2, default=str)
    if args.json_out:
        Path(args.json_out).write_text(rendered + "\n", encoding="utf-8")
    print(json.dumps(report["summary"], indent=2))
    for finding in report["cellular_findings"]:
        print(
            f"[{finding['level'].upper()} {finding['risk_score']}] "
            f"{finding['sensor_id']} {finding['source_id']}: "
            + "; ".join(finding["reasons"])
        )
    if args.json_out:
        print(f"Full privacy-redacted report written to {args.json_out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
