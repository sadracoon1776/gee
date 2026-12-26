from datetime import datetime, timezone

from gee_rf.analyzer import Observation
from gee_rf.reporting import build_detailed_report, sanitize_metadata


def observation(timestamp, source="src-a", technology="wifi", rssi=-60, metadata=None):
    return Observation(
        timestamp=datetime.fromisoformat(timestamp).astimezone(timezone.utc),
        sensor_id="sensor-local",
        source_id=source,
        technology=technology,
        rssi_dbm=rssi,
        metadata=metadata or {},
    )


def test_report_adds_time_series_and_quality_metrics():
    items = [
        observation("2026-12-26T12:00:00+00:00"),
        observation("2026-12-26T12:00:02+00:00", source="src-b", rssi=-50),
    ]
    report = build_detailed_report(items)

    assert report["report_version"] == 3
    assert report["summary"]["observation_count"] == 2
    assert report["summary"]["duration_seconds"] == 2.0
    assert report["summary"]["average_observations_per_second"] == 1.0
    assert report["summary"]["interval_seconds"]["mean"] == 2.0
    assert report["summary"]["unique_source_pseudonyms"] == 2
    assert report["summary"]["signal_strength"]["mean_dbm"] == -55.0
    assert report["summary"]["technology_counts"] == {"wifi": 2}


def test_report_redacts_endpoint_and_subscriber_identifiers_recursively():
    raw = {
        "ssid": "private-network",
        "bssid": "00:11:22:33:44:55",
        "nested": {"device_name": "personal-phone", "channel": 11},
        "rat": "LTE",
    }
    clean = sanitize_metadata(raw)

    assert clean == {"nested": {"channel": 11}, "rat": "LTE"}


def test_detailed_report_keeps_non_identifying_radio_metadata():
    item = observation(
        "2026-12-26T12:00:00+00:00",
        metadata={"rat": "LTE", "ssid": "private-network", "channel": 6},
    )
    report = build_detailed_report([item])

    assert report["observations"][0]["metadata"] == {"rat": "LTE", "channel": 6}
    assert report["privacy"]["report_metadata_redaction"] == "enabled"


def test_report_redacts_additional_common_identifier_aliases():
    clean = sanitize_metadata({
        "mac_address": "00:11:22:33:44:55",
        "bt_address": "AA:BB:CC:DD:EE:FF",
        "hardware_address": "00:00:00:00:00:00",
        "serial_number": "device-serial",
        "network_name": "private-network",
        "ipaddr": "192.0.2.1",
        "channel": 11,
    })
    assert clean == {"channel": 11}


def test_report_pseudonymizes_ids_and_redacts_cellular_identity():
    item = observation(
        "2026-12-26T12:00:00+00:00",
        source="302-720:cell-123:area-77",
        technology="cellular",
        rssi=None,
        metadata={"rat": "LTE", "mcc": "302", "mnc": "720", "cell_id": "cell-123", "tac": "77"},
    )
    report = build_detailed_report([item])
    rendered = report["observations"][0]
    serialized = str(report)
    assert rendered["sensor_id"].startswith("sensor-")
    assert rendered["source_id"].startswith("source-")
    assert "cell-123" not in serialized
    assert "302-720" not in serialized
    assert report["privacy"]["identifier_pseudonymization"] == "enabled"


def test_shareable_report_omits_precise_sensor_coordinates():
    item = observation("2026-12-26T12:00:00+00:00")
    item.latitude = 44.300123
    item.longitude = -78.300456
    rendered = build_detailed_report([item])["observations"][0]
    assert rendered["latitude"] is None
    assert rendered["longitude"] is None
