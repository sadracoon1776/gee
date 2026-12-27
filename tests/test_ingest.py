from datetime import datetime, timezone
from io import StringIO

import pytest

from gee_rf.ingest import iter_android_csv, iter_jsonl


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


ANDROID_HEADER = (
    "scan_time,radio_type,registered,plmn,cell_id,area_code,pci,channel,"
    "signal_dbm,signal_level\n"
)


def test_iter_android_csv_normalizes_cellular_scan_rows():
    rows = (
        ANDROID_HEADER
        + '"2026-12-26T12:00:00-0500","LTE",true,"302-720","12345",'
        + '"77","10","66586",-83,3\n'
    )
    item = next(iter_android_csv(StringIO(rows)))

    assert item.timestamp == datetime.fromisoformat("2026-12-26T17:00:00+00:00")
    assert item.technology == "cellular"
    assert item.sensor_id == "android-cellular-guardian"
    assert item.source_id.startswith("android-cell-")
    assert item.rssi_dbm is None
    assert item.metadata["signal_value_dbm"] == "-83"
    assert item.metadata["rat"] == "LTE"
    assert item.metadata["registered"] is True
    assert item.metadata["mcc"] == "302"
    assert item.metadata["mnc"] == "720"
    assert item.metadata["cell_id"] == "12345"


def test_iter_android_csv_rejects_wrong_header_and_invalid_rows():
    with pytest.raises(ValueError, match="missing required columns"):
        list(iter_android_csv(StringIO("time,radio\n")))

    invalid = ANDROID_HEADER + '"2026-12-26T12:00:00","LTE",true,"302-720","1","2","3","4",-80,2\n'
    with pytest.raises(ValueError, match=r"line 2: observation timestamp must include a timezone"):
        list(iter_android_csv(StringIO(invalid)))


def test_android_csv_keeps_only_gsm_as_generic_rssi():
    rows = ANDROID_HEADER + (
        '"2026-12-26T12:00:00Z","GSM",true,"302-720","1","2","3","4",-83,3\n'
        '"2026-12-26T12:00:01Z","NR (5G)",false,"302-720","2","2","3","4",-91,2\n'
    )
    gsm, nr = list(iter_android_csv(StringIO(rows)))
    assert gsm.rssi_dbm == -83.0
    assert nr.rssi_dbm is None
    assert nr.metadata["signal_value_dbm"] == "-91"


@pytest.mark.parametrize("row", [
    '"2026-12-26T12:00:00Z","LTE",true,"302-720","1","2","3"\n',
    '"2026-12-26T12:00:00Z","LTE",true,"302-720","1","2","3","4",-80,2,extra\n',
])
def test_android_csv_rejects_wrong_row_width(row):
    with pytest.raises(ValueError, match=r"line 2: row has (more|fewer) fields"):
        list(iter_android_csv(StringIO(ANDROID_HEADER + row)))


def test_android_csv_accepts_utf8_bom_and_rejects_duplicate_headers():
    bom = StringIO("\ufeff" + ANDROID_HEADER)
    assert list(iter_android_csv(bom)) == []
    duplicate = ANDROID_HEADER.rstrip("\n") + ",radio_type\n"
    with pytest.raises(ValueError, match="duplicate column"):
        list(iter_android_csv(StringIO(duplicate)))


def test_jsonl_rejects_oversized_line():
    with pytest.raises(ValueError, match="maximum size"):
        list(iter_jsonl(['{"timestamp":"' + "x" * 100 + '"}'], max_line_bytes=64))


def test_jsonl_rejects_excessive_nesting_before_observation_creation():
    nested = '{"timestamp":"2026-12-26T12:00:00Z","metadata":' + "[" * 20 + "0" + "]" * 20 + "}"
    with pytest.raises(ValueError, match="nesting depth"):
        list(iter_jsonl([nested], max_depth=8))


@pytest.mark.parametrize("number", ["NaN", "Infinity", "-Infinity", "1e999"])
def test_jsonl_rejects_non_finite_numbers(number):
    line = '{"timestamp":"2026-12-26T12:00:00Z","rssi_dbm":' + number + "}"
    with pytest.raises(ValueError, match="finite"):
        list(iter_jsonl([line]))


def test_jsonl_rejects_excessive_node_and_string_counts():
    line = '{"timestamp":"2026-12-26T12:00:00Z","metadata":{"a":[1,2,3]}}'
    with pytest.raises(ValueError, match="node count"):
        list(iter_jsonl([line], max_nodes=5))
    with pytest.raises(ValueError, match="string exceeds"):
        list(iter_jsonl([line], max_string_bytes=8))


def test_jsonl_rejects_excessive_record_count():
    lines = [
        '{"timestamp":"2026-12-26T12:00:00Z"}',
        '{"timestamp":"2026-12-26T12:00:01Z"}',
    ]
    with pytest.raises(ValueError, match="maximum record count"):
        list(iter_jsonl(lines, max_records=1))


def test_jsonl_rejects_invalid_limit_configuration():
    with pytest.raises(ValueError, match="max_depth"):
        list(iter_jsonl([], max_depth=0))
