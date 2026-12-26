"""Command-line interface for passive RF analysis."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .analyzer import Observation
from .reporting import build_detailed_report


def load_jsonl(path: str) -> list[Observation]:
    observations = []
    source = sys.stdin if path == "-" else Path(path).open("r", encoding="utf-8")
    try:
        for line_number, line in enumerate(source, start=1):
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            try:
                raw = json.loads(line)
                if not isinstance(raw, dict):
                    raise ValueError("each JSONL line must be an object")
                observations.append(Observation.from_dict(raw))
            except (json.JSONDecodeError, ValueError) as exc:
                raise ValueError(f"line {line_number}: {exc}") from exc
    finally:
        if source is not sys.stdin:
            source.close()
    return observations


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
