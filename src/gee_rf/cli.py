"""Command-line interface for passive RF analysis and local ingestion."""
from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from datetime import datetime
from pathlib import Path

from .ingest import iter_android_csv, iter_jsonl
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
    ingest.add_argument(
        "--format", choices=("jsonl", "android-csv"), default="jsonl",
        help="input format (android-csv imports Cellular Guardian scan history)",
    )

    summarize = sub.add_parser(
        "summarize-db",
        help="summarize stored observations in fixed UTC time windows",
    )
    summarize.add_argument("--db", required=True, help="local SQLite database path")
    summarize.add_argument("--window-seconds", type=int, default=60)
    summarize.add_argument("--since", help="inclusive ISO-8601 timestamp with timezone")
    summarize.add_argument("--until", help="inclusive ISO-8601 timestamp with timezone")
    summarize.add_argument(
        "--technology", choices=("cellular", "wifi", "bluetooth", "unknown")
    )

    check_db = sub.add_parser("db-check", help="check local SQLite database integrity")
    check_db.add_argument("--db", required=True, help="local SQLite database path")

    backup_db = sub.add_parser("db-backup", help="create a consistent SQLite backup")
    backup_db.add_argument("--db", required=True, help="source SQLite database path")
    backup_db.add_argument("destination", help="new backup path (must not already exist)")

    prune_db = sub.add_parser(
        "prune-db", help="preview or explicitly delete observations older than a cutoff"
    )
    prune_db.add_argument("--db", required=True, help="local SQLite database path")
    prune_db.add_argument("--before", required=True, help="exclusive ISO-8601 cutoff with timezone")
    prune_db.add_argument(
        "--confirm", action="store_true",
        help="actually delete the previewed records; without this flag, no data is changed",
    )

    args = parser.parse_args(argv)

    try:
        if args.command in {"db-check", "db-backup", "prune-db"}:
            with ObservationStore(args.db) as store:
                if args.command == "db-check":
                    results = store.integrity_check()
                    print(json.dumps({
                        "database": args.db, "integrity": results,
                        "ok": results == ("ok",),
                    }, indent=2))
                    return 0 if results == ("ok",) else 1
                if args.command == "db-backup":
                    destination = store.backup(args.destination)
                    print(json.dumps({
                        "backup": str(destination), "integrity": "ok",
                    }, indent=2))
                    return 0

                cutoff = datetime.fromisoformat(args.before.replace("Z", "+00:00"))
                count = store.retention_preview(cutoff)
                if args.confirm:
                    deleted = store.prune_before(cutoff, confirm=True)
                    print(json.dumps({
                        "mode": "retention_delete_confirmed",
                        "cutoff_exclusive": cutoff.isoformat(),
                        "deleted_observations": deleted,
                        "remaining_observations": store.count(),
                    }, indent=2))
                else:
                    print(json.dumps({
                        "mode": "retention_preview_only",
                        "cutoff_exclusive": cutoff.isoformat(),
                        "eligible_observations": count,
                        "deleted_observations": 0,
                        "instruction": "rerun with --confirm to delete these observations",
                    }, indent=2))
                return 0

        if args.command == "summarize-db":
            def parse_filter(value: str | None):
                if value is None:
                    return None
                parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
                if parsed.tzinfo is None:
                    raise ValueError("time filters must include a timezone")
                return parsed

            with ObservationStore(args.db) as store:
                windows = list(store.iter_window_summaries(
                    args.window_seconds,
                    since=parse_filter(args.since),
                    until=parse_filter(args.until),
                    technology=args.technology,
                ))
            print(json.dumps({
                "mode": "receive_only_aggregate_summary",
                "window_count": len(windows),
                "windows": windows,
                "privacy": "aggregate output excludes sensor/source identifiers and raw metadata",
            }, indent=2))
            return 0

        if args.command == "ingest":
            iterator = iter_android_csv if args.format == "android-csv" else iter_jsonl
            if args.input == "-":
                inserted_source = iterator(sys.stdin)
                with ObservationStore(args.db) as store:
                    inserted = store.add_many(inserted_source)
                    total = store.count()
            else:
                with Path(args.input).open("r", encoding="utf-8", newline="") as source:
                    inserted_source = iterator(source)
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
