"""Command-line interface for passive RF analysis and local ingestion."""
from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from pathlib import Path

from .ingest import iter_jsonl
from .reporting import build_detailed_report
from .store import ObservationStore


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

    ingest = sub.add_parser("ingest", help="append receive-only JSONL observations to local SQLite")
    ingest.add_argument("input", help="JSONL file path, or - for stdin")
    ingest.add_argument("--db", required=True, help="local SQLite database path")

    args = parser.parse_args(argv)

    try:
        if args.command == "ingest":
            if args.input == "-":
                inserted_source = iter_jsonl(sys.stdin)
                with ObservationStore(args.db) as store:
                    inserted = store.add_many(inserted_source)
                    total = store.count()
            else:
                with Path(args.input).open("r", encoding="utf-8") as source:
                    inserted_source = iter_jsonl(source)
                    with ObservationStore(args.db) as store:
                        inserted = store.add_many(inserted_source)
                        total = store.count()
            print(json.dumps({
                "inserted_observations": inserted,
                "database_observation_count": total,
                "mode": "receive_only_local_ingestion",
            }, indent=2))
            return 0

        report = build_detailed_report(load_jsonl(args.input))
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
    except (OSError, ValueError, sqlite3.Error) as exc:
        print(f"gee: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
