from datetime import datetime, timezone

import pytest

from gee_rf.ingest import iter_jsonl


def test_iter_jsonl_yields_records_incrementally_and_skips_comments():
    lines = iter([
        "# scanner session\n",
        "\n",
        '{"timestamp":"2026-12-26T12:00:00Z","technology":"wifi"}\n',
        '{"timestamp":"2026-12-26T12:00:01Z","technology":"bluetooth"}\n',
    ])
    records = iter_jsonl(lines)

    first = next(records)
    assert first.technology == "wifi"
    assert first.timestamp == datetime(2026, 12, 26, 12, 0, tzinfo=timezone.utc)
    assert next(records).technology == "bluetooth"
    with pytest.raises(StopIteration):
        next(records)


def test_iter_jsonl_reports_source_line_for_invalid_json():
    with pytest.raises(ValueError, match=r"line 2:"):
        list(iter_jsonl(["# header\n", "{not-json}\n"]))


def test_iter_jsonl_rejects_non_object_records():
    with pytest.raises(ValueError, match=r"line 1: each JSONL line must be an object"):
        list(iter_jsonl(['["not", "an", "object"]\n']))
