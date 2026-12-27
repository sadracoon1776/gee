"""Command-line interface for passive RF analysis and local ingestion."""
from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from datetime import datetime
from pathlib import Path

from .ingest import iter_android_csv, iter_jsonl
from .reporting import build_detailed_report, render_html_report, validate_detailed_report
from .store import ObservationStore


def load_jsonl(path: str, *, max_records: int = 100_000):
    """Load a bounded JSONL file (or stdin) for cross-record analysis."""
    if path == "-":
        return list(iter_jsonl(sys.stdin, max_records=max_records))
    with Path(path).open("r", encoding="utf-8") as source:
        return list(iter_jsonl(source, max_records=max_records))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="gee", description="Passive RF metadata analysis")
    sub = parser.add_subparsers(dest="command", required=True)

    analyze = sub.add_parser("analyze", help="analyze receive-only scanner JSONL")
    analyze.add_argument("input", help="JSONL file path, or - for stdin")
    analyze.add_argument("--json-out", help="optional path for a privacy-redacted JSON report")
    analyze.add_argument("--html-out", help="optional path for a self-contained HTML investigation report")
    analyze.add_argument(
        "--timeline-limit", type=int, default=50,
        help="maximum recent events to print in the human-readable timeline (default: 50)",
    )
    analyze.add_argument("--max-records", type=int, default=100_000,
        help="maximum JSONL observations to load (default: 100000)",
    )

    ingest = sub.add_parser("ingest", help="append receive-only JSONL observations to local SQLite")
    ingest.add_argument("input", help="JSONL file path, or - for stdin")
    ingest.add_argument("--db", required=True, help="local SQLite database path")
    ingest.add_argument(
        "--format", choices=("jsonl", "android-csv"), default="jsonl",
        help="input format (android-csv imports Cellular Guardian scan history)",
    )
    ingest.add_argument("--max-records", type=int, default=100_000,
        help="maximum JSONL observations to import (default: 100000)",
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

    args = parser.parse_args(argv)

    try:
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
            if args.max_records < 1:
                raise ValueError("max_records must be a positive integer")
            iterator = iter_android_csv if args.format == "android-csv" else (
                lambda source: iter_jsonl(source, max_records=args.max_records)
            )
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

        report = build_detailed_report(
            load_jsonl(args.input, max_records=args.max_records), timeline_limit=args.timeline_limit
        )
        validation_issues = validate_detailed_report(report)
        if validation_issues:
            for issue in validation_issues:
                print(
                    f"report validation [{issue['code']}] {issue['path']}: {issue['message']}",
                    file=sys.stderr,
                )
            return 2
        print("Report validation passed.", file=sys.stderr)
        rendered = json.dumps(report, indent=2, default=str)
        if args.json_out:
            Path(args.json_out).write_text(rendered + "\n", encoding="utf-8")
        if args.html_out:
            Path(args.html_out).write_text(render_html_report(report), encoding="utf-8")
        print(json.dumps(report["summary"], indent=2))
        for finding in report["cellular_findings"]:
            print(
                f"[{finding['level'].upper()} {finding['risk_score']}] "
                f"{finding['sensor_id']} {finding['source_id']}: "
                + "; ".join(finding["reasons"])
            )
        timeline = report["event_timeline"]
        print(
            f"\nEVENT TIMELINE ({timeline['included_event_count']}/"
            f"{timeline['event_count']} events; "
            f"{timeline['omitted_event_count']} older events omitted)"
        )
        for event in timeline["events"]:
            signal = (
                f"{event['signal_dbm']:.1f} dBm"
                if event["signal_dbm"] is not None else "signal unavailable"
            )
            print(
                f"{event['timestamp']} | {event['technology'].upper():9} | "
                f"{signal:20} | {event['sensor_id']} / {event['source_id']}"
            )
            for finding in event["cellular_findings"]:
                rules = ",".join(finding["rule_ids"]) or "unclassified"
                print(
                    f"  -> [{finding['level'].upper()} {finding['triage_score']}] "
                    f"{rules}: {finding['summary']}"
                )
        if args.json_out:
            print(f"Full privacy-redacted report written to {args.json_out}")
        if args.html_out:
            print(f"Privacy-redacted HTML report written to {args.html_out}")
        return 0
    except (OSError, ValueError, sqlite3.Error) as exc:
        print(f"gee: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
