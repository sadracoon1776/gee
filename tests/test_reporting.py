from datetime import datetime, timezone

from gee_rf.analyzer import Observation
from gee_rf.reporting import build_detailed_report, render_html_report, sanitize_metadata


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

    assert report["report_version"] == 7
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


def test_data_quality_reports_stale_future_and_missing_fields_without_risk_claims():
    old = observation("2026-12-26T11:00:00+00:00", source="unknown", rssi=None)
    future = observation("2026-12-26T12:00:10+00:00")
    partial = observation("2026-12-26T12:00:00+00:00")
    partial.latitude = 44.0
    report = build_detailed_report(
        [old, future, partial],
        assessed_at=datetime(2026, 12, 26, 12, 0, 0, tzinfo=timezone.utc),
        stale_after_seconds=300,
    )
    quality = report["summary"]["data_quality"]
    assert quality["stale_observations"] == 1
    assert quality["future_dated_observations"] == 1
    assert quality["observations_with_missing_rssi"] == 1
    assert quality["observations_with_missing_source_id"] == 1
    assert quality["observations_with_partial_location"] == 1
    assert "not establish malicious activity" in quality["quality_note"]


def test_data_quality_rejects_naive_assessment_time():
    import pytest
    item = observation("2026-12-26T12:00:00+00:00")
    with pytest.raises(ValueError, match="assessed_at"):
        build_detailed_report([item], assessed_at=datetime(2026, 12, 26, 12, 0, 0))


def test_data_quality_rejects_negative_staleness_threshold():
    import pytest
    item = observation("2026-12-26T12:00:00+00:00")
    with pytest.raises(ValueError, match="stale_after_seconds"):
        build_detailed_report([item], stale_after_seconds=-1)



def test_temporal_assessment_counts_duplicates_gaps_and_input_order():
    items = [
        observation("2026-12-26T12:00:00+00:00"),
        observation("2026-12-26T12:00:10+00:00"),
        observation("2026-12-26T12:00:10+00:00"),
        observation("2026-12-26T12:02:00+00:00"),
        observation("2026-12-26T12:00:20+00:00"),
    ]
    temporal = build_detailed_report(items)["summary"]["temporal_consistency"]
    assert temporal["duplicate_capture_timestamps"] == 1
    assert temporal["out_of_order_transitions"] == 1
    assert temporal["sampling_gaps"] == 1
    assert temporal["gap_threshold_seconds"] == 60
    assert temporal["interval_count"] == 4


def test_temporal_assessment_keeps_independent_sensor_source_streams_separate():
    first = observation("2026-12-26T12:00:00+00:00", source="a")
    second = observation("2026-12-26T12:00:00+00:00", source="b")
    temporal = build_detailed_report([first, second])["summary"]["temporal_consistency"]
    assert temporal["stream_count"] == 2
    assert temporal["duplicate_capture_timestamps"] == 0
    assert temporal["interval_count"] == 0


def test_temporal_assessment_reports_irregular_cadence_with_enough_samples():
    items = [
        observation("2026-12-26T12:00:00+00:00"),
        observation("2026-12-26T12:00:10+00:00"),
        observation("2026-12-26T12:00:20+00:00"),
        observation("2026-12-26T12:01:00+00:00"),
        observation("2026-12-26T12:01:10+00:00"),
    ]
    temporal = build_detailed_report(items)["summary"]["temporal_consistency"]
    assert temporal["irregular_intervals"] == 1
    assert temporal["streams_with_irregular_cadence"] == 1
    assert "not evidence" in temporal["note"]


def test_temporal_assessment_rejects_nonpositive_gap_threshold():
    import pytest
    item = observation("2026-12-26T12:00:00+00:00")
    with pytest.raises(ValueError, match="gap_threshold_seconds"):
        build_detailed_report([item], gap_threshold_seconds=0)


def test_evidence_assessment_explains_measured_conditions_with_rule_ids():
    items = [
        observation("2026-12-26T11:00:00+00:00", source="unknown", rssi=None),
        observation("2026-12-26T12:00:00+00:00"),
        observation("2026-12-26T12:00:10+00:00"),
        observation("2026-12-26T12:00:10+00:00"),
        observation("2026-12-26T12:02:00+00:00"),
    ]
    report = build_detailed_report(
        items,
        assessed_at=datetime(2026, 12, 26, 12, 0, 0, tzinfo=timezone.utc),
    )
    evidence = report["evidence_assessment"]
    by_rule = {item["rule_id"]: item for item in evidence["findings"]}

    assert evidence["model"] == "rule-based evidence summary"
    assert by_rule["DATA-STALE-001"]["observed_count"] == 1
    assert by_rule["DATA-SIGNAL-001"]["observed_count"] == 1
    assert by_rule["TIME-DUPLICATE-001"]["observed_count"] == 1
    assert by_rule["TIME-GAP-001"]["threshold"] == {"gap_threshold_seconds": 60}
    assert by_rule["TIME-CADENCE-001"]["confidence"] == "moderate"
    assert "do not establish" in evidence["scope_note"]


def test_evidence_assessment_omits_zero_count_findings():
    item = observation("2026-12-26T12:00:00+00:00")
    evidence = build_detailed_report(
        [item],
        assessed_at=datetime(2026, 12, 26, 12, 0, 0, tzinfo=timezone.utc),
    )["evidence_assessment"]
    assert evidence["finding_count"] == 0
    assert evidence["findings"] == []



def test_cross_observation_correlation_identifies_persistence_and_sensor_diversity():
    items = [
        observation("2026-12-26T12:00:00+00:00", technology="cellular",
                    metadata={"mcc": "302", "mnc": "720", "tac": "77",
                              "cell_id": "private-cell-a", "rat": "LTE"}),
        observation("2026-12-26T12:00:30+00:00", technology="cellular",
                    metadata={"mcc": "302", "mnc": "720", "tac": "77",
                              "cell_id": "private-cell-a", "rat": "LTE"}),
        observation("2026-12-26T12:01:10+00:00", technology="cellular",
                    metadata={"mcc": "302", "mnc": "720", "tac": "77",
                              "cell_id": "private-cell-a", "rat": "LTE"}),
    ]
    items[1].sensor_id = "sensor-second"
    correlation = build_detailed_report(items)["summary"]["cross_observation_correlation"]
    assert correlation["group_count"] == 1
    group = correlation["groups"][0]
    assert group["persistence"] == "persistent"
    assert group["observation_count"] == 3
    assert group["distinct_sensor_label_count"] == 2
    assert group["observed_span_seconds"] == 70.0


def test_cross_observation_correlation_skips_incomplete_identity_and_redacts_keys():
    items = [
        observation("2026-12-26T12:00:00+00:00", technology="cellular",
                    metadata={"mcc": "302", "mnc": "720", "tac": "77",
                              "cell_id": "secret-cell-123"}),
        observation("2026-12-26T12:00:10+00:00", technology="cellular",
                    metadata={"mcc": "302", "mnc": "720", "cell_id": "unknown"}),
    ]
    report = build_detailed_report(items)
    correlation = report["summary"]["cross_observation_correlation"]
    serialized = str(report)
    assert correlation["group_count"] == 1
    assert correlation["cellular_observations_without_complete_identity"] == 1
    assert "secret-cell-123" not in serialized
    assert "302" not in serialized
    assert "cell-group-001" in serialized


def test_cross_observation_correlation_is_deterministically_ordered():
    first = observation("2026-12-26T12:00:10+00:00", technology="cellular",
                        metadata={"mcc": "302", "mnc": "720", "tac": "77",
                                  "cell_id": "cell-b"})
    second = observation("2026-12-26T12:00:00+00:00", technology="cellular",
                         metadata={"mcc": "302", "mnc": "720", "tac": "77",
                                   "cell_id": "cell-a"})
    correlation = build_detailed_report([first, second])["summary"]["cross_observation_correlation"]
    assert [item["group_id"] for item in correlation["groups"]] == [
        "cell-group-001", "cell-group-002"
    ]
    assert correlation["groups"][0]["first_seen"] == "2026-12-26T12:00:00+00:00"


def test_cross_observation_correlation_validates_thresholds():
    import pytest
    item = observation("2026-12-26T12:00:00+00:00", technology="cellular",
                       metadata={"mcc": "302", "mnc": "720", "tac": "77",
                                 "cell_id": "cell-a"})
    with pytest.raises(ValueError, match="persistent_after_seconds"):
        build_detailed_report([item], correlation_persistent_after_seconds=-1)
    with pytest.raises(ValueError, match="correlation_min_observations"):
        build_detailed_report([item], correlation_min_observations=1)



def test_corroboration_assessment_combines_dimensions_without_claiming_causation():
    items = [
        observation("2026-12-26T11:00:00+00:00", source="unknown", rssi=None,
                    technology="cellular",
                    metadata={"mcc": "302", "mnc": "720", "tac": "77",
                              "cell_id": "cell-a", "rat": "GSM", "encryption": "NONE"}),
        observation("2026-12-26T12:00:00+00:00", technology="cellular",
                    metadata={"mcc": "302", "mnc": "720", "tac": "77",
                              "cell_id": "cell-a", "rat": "GSM", "encryption": "NONE"}),
        observation("2026-12-26T12:01:10+00:00", technology="cellular",
                    metadata={"mcc": "302", "mnc": "720", "tac": "77",
                              "cell_id": "cell-a", "rat": "GSM", "encryption": "NONE"}),
    ]
    items[2].sensor_id = "sensor-b"
    report = build_detailed_report(
        items,
        assessed_at=datetime(2026, 12, 26, 12, 1, 10, tzinfo=timezone.utc),
    )
    assessment = report["corroboration_assessment"]
    assert assessment["assessment_scope"] == "report_level_only"
    assert assessment["cellular_finding_count"] >= 1
    assert assessment["cellular_rule_evidence_count"] >= 1
    assert assessment["data_quality_condition_count"] >= 1
    assert assessment["persistent_group_count"] == 1
    assert assessment["groups_with_multiple_sensor_labels"] == 1
    assert "does not join" in assessment["interpretation"]
    assert "not verified independent receivers" in " ".join(assessment["limitations"])


def test_corroboration_assessment_handles_clean_empty_report():
    report = build_detailed_report(
        [],
        assessed_at=datetime(2026, 12, 26, 12, 0, 0, tzinfo=timezone.utc),
    )
    assessment = report["corroboration_assessment"]
    assert assessment["cellular_finding_count"] == 0
    assert assessment["cellular_rule_evidence_count"] == 0
    assert assessment["data_quality_condition_count"] == 0
    assert assessment["timeline_condition_count"] == 0
    assert assessment["persistent_group_count"] == 0



def test_event_timeline_is_chronological_and_links_cellular_rule_summaries():
    items = [
        observation("2026-12-26T12:01:10+00:00", technology="cellular",
                    metadata={"mcc": "302", "mnc": "720", "tac": "77",
                              "cell_id": "secret-cell", "rat": "GSM",
                              "encryption": "NONE"}),
        observation("2026-12-26T12:00:00+00:00", technology="wifi"),
    ]
    report = build_detailed_report(items)
    timeline = report["event_timeline"]
    assert timeline["event_count"] == 2
    assert timeline["events"][0]["timestamp"] == "2026-12-26T12:00:00+00:00"
    cellular_event = timeline["events"][1]
    assert cellular_event["event_type"] == "cellular_finding"
    assert cellular_event["cellular_findings"][0]["rule_ids"]
    assert cellular_event["sensor_id"].startswith("sensor-")
    assert "secret-cell" not in str(timeline)
    assert "302" not in str(timeline)
    assert "cell_id" not in str(timeline)


def test_event_timeline_keeps_most_recent_events_when_bounded():
    items = [
        observation("2026-12-26T12:00:00+00:00"),
        observation("2026-12-26T12:00:01+00:00"),
        observation("2026-12-26T12:00:02+00:00"),
    ]
    timeline = build_detailed_report(items, timeline_limit=2)["event_timeline"]
    assert timeline["event_count"] == 3
    assert timeline["included_event_count"] == 2
    assert timeline["omitted_event_count"] == 1
    assert timeline["events"][0]["timestamp"] == "2026-12-26T12:00:01+00:00"
    assert timeline["events"][0]["event_id"] == "event-0001"


def test_event_timeline_rejects_zero_limit():
    import pytest
    item = observation("2026-12-26T12:00:00+00:00")
    with pytest.raises(ValueError, match="timeline_limit"):
        build_detailed_report([item], timeline_limit=0)



def test_html_report_is_self_contained_readable_and_escapes_untrusted_text():
    item = observation(
        "2026-12-26T12:00:00+00:00",
        technology="cellular",
        metadata={"mcc": "302", "mnc": "720", "tac": "77",
                  "cell_id": "secret-cell", "rat": "GSM", "encryption": "NONE"},
    )
    report = build_detailed_report([item])
    report["disclaimer"] = "<script>alert('xss')</script>"
    rendered = render_html_report(report)

    assert rendered.startswith("<!doctype html>")
    assert "GEE · Passive RF Investigation Report" in rendered
    assert "Cellular findings" in rendered
    assert "Event timeline" in rendered
    assert "Privacy and sharing" in rendered
    assert "&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;" in rendered
    assert "<script>alert(" not in rendered
    assert "secret-cell" not in rendered
    assert "302" not in rendered


def test_report_validator_accepts_generated_report_and_detects_count_mismatch():
    from copy import deepcopy
    from gee_rf.reporting import validate_detailed_report

    report = build_detailed_report([observation("2026-12-26T12:00:00+00:00")])
    assert validate_detailed_report(report) == []
    broken = deepcopy(report)
    broken["event_timeline"]["omitted_event_count"] = 4
    broken["corroboration_assessment"]["cellular_finding_count"] = 99
    codes = {item["code"] for item in validate_detailed_report(broken)}
    assert "COUNT-TIMELINE-OMITTED" in codes
    assert "COUNT-CELLULAR-FINDINGS" in codes


def test_report_validator_detects_sensitive_fields_and_bad_pseudonyms():
    from gee_rf.reporting import validate_detailed_report

    report = build_detailed_report([observation("2026-12-26T12:00:00+00:00")])
    report["observations"][0]["metadata"]["cell_id"] = "raw-cell-id"
    report["event_timeline"]["events"][0]["sensor_id"] = "original-sensor-name"
    codes = {item["code"] for item in validate_detailed_report(report)}
    assert "PRIVACY-SENSITIVE-FIELD" in codes
    assert "PRIVACY-PSEUDONYM" in codes


def test_report_metadata_coverage_does_not_expose_sensitive_field_names():
    from gee_rf.reporting import validate_detailed_report

    item = observation(
        "2026-12-26T12:00:00+00:00",
        metadata={"mcc": "302", "mnc": "720", "cell_id": "private-cell",
                  "tac": "77", "rat": "LTE", "channel": 12},
    )
    report = build_detailed_report([item])
    fields = report["summary"]["data_quality"]["metadata_field_observation_counts"]
    assert fields == {"channel": 1, "rat": 1}
    assert validate_detailed_report(report) == []


def test_report_redacts_identifiers_embedded_in_free_text_metadata():
    from gee_rf.reporting import validate_detailed_report

    item = observation(
        "2026-12-26T12:00:00+00:00",
        metadata={
            "adapter_note": (
                "subscriber IMSI=302720123456789; contact user@example.com; "
                "near 192.0.2.44; MAC=00:11:22:33:44:55; phone +1 (416) 555-0199"
            ),
            "nested": ["SSID: HomePrivate", "routine scan completed"],
        },
    )
    report = build_detailed_report([item])
    text = str(report)
    for secret in (
        "302720123456789", "user@example.com", "192.0.2.44",
        "00:11:22:33:44:55", "+1 (416) 555-0199",
    ):
        assert secret not in text
    assert "routine scan completed" in text
    assert validate_detailed_report(report) == []


def test_report_sanitizes_hostile_metadata_strings_without_mutating_capture():
    item = observation(
        "2026-12-26T12:00:00+00:00",
        metadata={"note": "cell_id=private-77; <script>alert(1)</script>"},
    )
    report = build_detailed_report([item])
    assert item.metadata["note"] == "cell_id=private-77; <script>alert(1)</script>"
    assert "private-77" not in str(report)
    html = render_html_report(report)
    assert "<script>alert(1)</script>" not in html
    # HTML intentionally omits raw observation metadata entirely.
    assert "alert(1)" not in html
