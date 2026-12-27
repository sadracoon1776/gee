from datetime import datetime, timezone

import pytest

from gee_rf.analyzer import Observation, analyze_cellular, build_report, classify, mobility_summary


def obs(technology="cellular", source="cell-1", **kwargs):
    data = {
        "timestamp": "2026-12-26T12:00:00Z",
        "sensor_id": "sensor-1",
        "source_id": source,
        "technology": technology,
        "rssi_dbm": -70,
        "metadata": {},
    }
    data.update(kwargs)
    return Observation.from_dict(data)


def test_classifies_signal_families():
    assert classify(obs("cellular")) == "cellular_infrastructure"
    assert classify(obs("wifi")) == "wifi_access_point"
    assert classify(obs("bluetooth")) == "bluetooth_device"
    assert classify(obs("unknown")) == "unknown_rf_emitter"


def test_cellular_anomaly_uses_multiple_metadata_indicators():
    suspicious = obs(
        metadata={
            "rat": "GSM",
            "encryption": "NONE",
            "operator_name": "",
            "mcc": "001",
            "mnc": "01",
        },
        rssi_dbm=-40,
    )
    findings = analyze_cellular([suspicious])
    assert findings
    assert findings[0]["risk_score"] >= 30
    assert "not proof" in findings[0]["caveat"]


def test_strong_signal_alone_is_not_flagged():
    ordinary = obs(metadata={"rat": "LTE", "encryption": "LTE", "operator_name": "Example"})
    assert analyze_cellular([ordinary]) == []


def test_rejects_timezone_naive_timestamp():
    with pytest.raises(ValueError, match="timezone"):
        Observation.from_dict({
            "timestamp": "2026-12-26T12:00:00",
            "technology": "wifi",
        })


def test_report_contains_classifications_and_disclaimer():
    report = build_report([obs("bluetooth"), obs("wifi")])
    assert report["summary"]["observation_count"] == 2
    assert report["summary"]["classification_counts"]["bluetooth_device"] == 1
    assert "heuristic" in report["disclaimer"]


def test_bearing_variation_is_only_possible_motion():
    first = obs(source="beacon-x", technology="bluetooth", bearing_deg=10)
    second = Observation.from_dict({
        "timestamp": "2026-12-26T12:00:10Z",
        "sensor_id": "sensor-1",
        "source_id": "beacon-x",
        "technology": "bluetooth",
        "bearing_deg": 70,
        "metadata": {},
    })
    result = mobility_summary([first, second])
    assert result[0]["motion"] == "possible_moving_emitter"
    assert result[0]["confidence"] == "low"



def test_explicit_scanner_hints_distinguish_vehicle_pc_and_wifi_client():
    vehicle = obs("bluetooth", metadata={"device_class": "vehicle"})
    pc = obs("wifi", metadata={"device_class": "computer"})
    client = obs("wifi", metadata={"kind": "client"})
    assert classify(vehicle) == "possible_vehicle_emitter"
    assert classify(pc) == "computer_endpoint"
    assert classify(client) == "wifi_client"


@pytest.mark.parametrize("field,value", [
    ("rssi_dbm", float("nan")),
    ("rssi_dbm", float("inf")),
    ("latitude", float("-inf")),
    ("longitude", True),
    ("bearing_deg", "not-a-number"),
])
def test_rejects_non_finite_or_non_numeric_observation_values(field, value):
    with pytest.raises(ValueError, match=field):
        obs(**{field: value})


@pytest.mark.parametrize("field,value", [
    ("latitude", 91),
    ("latitude", -91),
    ("longitude", 181),
    ("longitude", -181),
    ("bearing_deg", 360),
    ("bearing_deg", -1),
])
def test_rejects_out_of_range_coordinates_and_bearings(field, value):
    with pytest.raises(ValueError, match=field):
        obs(**{field: value})


def test_rejects_non_object_metadata_including_empty_list():
    with pytest.raises(ValueError, match="metadata must be an object"):
        obs(metadata=[])


def test_cellular_identity_changes_after_capture_gap_start_new_session():
    first = obs(
        timestamp="2026-12-26T12:00:00Z",
        metadata={"mcc": "001", "mnc": "01", "operator_name": "Carrier"},
    )
    later = obs(
        timestamp="2026-12-26T13:00:00Z",
        metadata={"mcc": "999", "mnc": "99", "operator_name": "Other"},
    )
    assert analyze_cellular([first, later]) == []


def test_cellular_identity_change_within_session_remains_a_weak_finding():
    first = obs(
        timestamp="2026-12-26T12:00:00Z",
        metadata={"mcc": "001", "mnc": "01", "operator_name": "Carrier"},
    )
    later = obs(
        timestamp="2026-12-26T12:05:00Z",
        metadata={"mcc": "999", "mnc": "99", "operator_name": "Other"},
    )
    findings = analyze_cellular([first, later])
    assert len(findings) == 1
    assert findings[0]["risk_score"] == 15


def test_bearing_span_wraps_across_north_and_keeps_multipath_caveat():
    first = obs(
        source="beacon-wrap",
        technology="bluetooth",
        bearing_deg=350,
        latitude=43.0,
        longitude=-78.0,
    )
    second = obs(
        source="beacon-wrap",
        technology="bluetooth",
        timestamp="2026-12-26T12:00:10Z",
        bearing_deg=10,
        latitude=43.0,
        longitude=-78.0,
    )
    result = mobility_summary([first, second])[0]

    assert result["bearing_span_deg"] == 20.0
    assert result["motion"] == "possible_moving_emitter"
    assert result["confidence"] == "low"
    assert "multipath can mimic motion" in result["explanation"]


def test_sensor_position_change_is_not_misreported_as_emitter_motion():
    first = obs(
        source="beacon-moved-sensor",
        technology="bluetooth",
        bearing_deg=10,
        latitude=43.0,
        longitude=-78.0,
    )
    second = obs(
        source="beacon-moved-sensor",
        technology="bluetooth",
        timestamp="2026-12-26T12:00:10Z",
        bearing_deg=80,
        latitude=43.002,
        longitude=-78.0,
    )
    result = mobility_summary([first, second])[0]

    assert result["motion"] == "inconclusive_sensor_or_emitter_motion"
    assert result["confidence"] == "low"


def test_rssi_variation_alone_remains_inconclusive_for_mobility():
    first = obs(source="beacon-rssi", technology="bluetooth", rssi_dbm=-90)
    second = obs(
        source="beacon-rssi",
        technology="bluetooth",
        timestamp="2026-12-26T12:00:10Z",
        rssi_dbm=-60,
    )
    result = mobility_summary([first, second])[0]

    assert result["motion"] == "inconclusive_signal_variation"
    assert result["confidence"] == "low"



def test_unavailable_cell_identity_sentinels_are_not_treated_as_real_cells():
    item = obs(
        technology="cellular",
        metadata={
            "mcc": "Unavailable",
            "mnc": "302",
            "tac": "Unknown",
            "cell_id": "Unavailable",
            "rat": "LTE",
        },
    )
    from gee_rf.analyzer import analyze_cellular

    assert analyze_cellular([item]) == []



def test_cellular_findings_explain_each_score_contribution_with_traceable_rules():
    item = obs(
        metadata={
            "rat": "GSM",
            "encryption": "NONE",
            "operator_name": "",
            "mcc": "001",
            "mnc": "01",
        },
        rssi_dbm=-40,
    )
    finding = analyze_cellular([item])[0]

    assert finding["confidence"] == "low"
    assert "not a probability" in finding["score_semantics"]
    assert sum(entry["points"] for entry in finding["evidence"]) == finding["risk_score"]
    assert {entry["rule_id"] for entry in finding["evidence"]} == {
        "CELL-LEGACY-RAT",
        "CELL-SECURITY-METADATA",
        "CELL-STRONG-SIGNAL",
        "CELL-MISSING-OPERATOR",
    }
    assert all(entry["confidence"] == "low" for entry in finding["evidence"])
    assert all("observed" in entry and "interpretation" in entry for entry in finding["evidence"])


def test_network_transition_evidence_records_previous_and_current_network():
    first = obs(metadata={"mcc": "001", "mnc": "01", "operator_name": "A"})
    second = obs(
        timestamp="2026-12-26T12:05:00Z",
        metadata={"mcc": "999", "mnc": "99", "operator_name": "B"},
    )
    finding = analyze_cellular([first, second])[0]
    transition = next(entry for entry in finding["evidence"] if entry["rule_id"] == "CELL-NETWORK-CHANGE")

    assert transition["points"] == 15
    assert transition["observed"]["current_network"] == ["999", "99"]
    assert transition["observed"]["previous_networks"] == [["001", "01"]]
    assert "roaming" in transition["interpretation"]
