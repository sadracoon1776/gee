"""Extended passive-observation reporting and privacy-safe serialization."""
from __future__ import annotations

import secrets
import string
from collections import Counter, defaultdict
from datetime import datetime, timezone
from statistics import median
from typing import Any

from .analyzer import Observation, _cell_identity, build_report

_SENSITIVE_KEY_PARTS = (
    "imsi", "tmsi", "imei", "meid", "subscriber", "phone", "msisdn",
    "mac", "bssid", "bluetooth_address", "device_id", "serial",
    "hostname", "host_name", "ip_address", "ipv4", "ipv6",
    "advertising_id", "ssid", "device_name", "owner_name",
    "mac_address", "wifi_mac", "bt_address", "hardware_address",
    "serial_number", "network_name", "ipaddr", "user_name",
    "cell_id", "cellidentity", "mcc", "mnc", "tac", "lac",
    "current_cell", "current_network", "previous_networks",
)


def _report_pseudonym(prefix: str) -> str:
    """Create a per-report label that cannot accidentally resemble numeric IDs."""
    token = "".join(secrets.choice(string.ascii_lowercase) for _ in range(12))
    return f"{prefix}-{token}"


def _is_sensitive_key(key: str) -> bool:
    normalized = "".join(ch for ch in key.lower() if ch.isalnum() or ch == "_")
    return any(part in normalized for part in _SENSITIVE_KEY_PARTS)


def sanitize_metadata(value: Any) -> Any:
    """Recursively remove endpoint, subscriber, and precise cell identifiers."""
    if isinstance(value, dict):
        return {
            key: sanitize_metadata(item)
            for key, item in value.items()
            if not _is_sensitive_key(str(key))
        }
    if isinstance(value, list):
        return [sanitize_metadata(item) for item in value]
    return value


def _signal_stats(values: list[float]) -> dict[str, float | None]:
    if not values:
        return {"min_dbm": None, "max_dbm": None, "mean_dbm": None, "median_dbm": None}
    return {
        "min_dbm": round(min(values), 1),
        "max_dbm": round(max(values), 1),
        "mean_dbm": round(sum(values) / len(values), 1),
        "median_dbm": round(float(median(values)), 1),
    }


def _data_quality_assessment(
    observations: list[Observation],
    *,
    assessed_at: datetime,
    stale_after_seconds: int,
) -> dict[str, Any]:
    """Describe record completeness and freshness without inferring intent."""
    if stale_after_seconds < 0:
        raise ValueError("stale_after_seconds must be non-negative")
    if assessed_at.tzinfo is None:
        raise ValueError("assessed_at must include a timezone")
    reference = assessed_at.astimezone(timezone.utc)
    stale = future = missing_rssi = missing_source = missing_sensor = partial_location = 0
    for item in observations:
        if item.timestamp.tzinfo is None:
            raise ValueError("observation timestamps must include a timezone")
        age = (reference - item.timestamp.astimezone(timezone.utc)).total_seconds()
        if age < 0:
            future += 1
        elif age > stale_after_seconds:
            stale += 1
        if item.rssi_dbm is None:
            missing_rssi += 1
        if not item.source_id or item.source_id.strip().lower() == "unknown":
            missing_source += 1
        if not item.sensor_id or item.sensor_id.strip().lower() == "unknown":
            missing_sensor += 1
        if (item.latitude is None) != (item.longitude is None):
            partial_location += 1
    return {
        "assessed_at": reference.isoformat(),
        "stale_after_seconds": stale_after_seconds,
        "stale_observations": stale,
        "future_dated_observations": future,
        "observations_with_missing_rssi": missing_rssi,
        "observations_with_missing_source_id": missing_source,
        "observations_with_missing_sensor_id": missing_sensor,
        "observations_with_partial_location": partial_location,
        "freshness_note": (
            "Freshness is measured against report generation time. Historical imports "
            "will naturally be stale; staleness describes age, not suspicious activity."
        ),
        "quality_note": (
            "Missing fields and timestamp anomalies describe data completeness only; "
            "they do not establish malicious activity."
        ),
        "observation_count": len(observations),
    }



def _temporal_consistency_assessment(
    observations: list[Observation],
    *,
    gap_threshold_seconds: int,
) -> dict[str, Any]:
    """Summarize capture ordering and cadence per sensor/source stream."""
    if gap_threshold_seconds <= 0:
        raise ValueError("gap_threshold_seconds must be a positive integer")

    streams: dict[tuple[str, str], list[datetime]] = defaultdict(list)
    for item in observations:
        if item.timestamp.tzinfo is None:
            raise ValueError("observation timestamps must include a timezone")
        streams[(item.sensor_id, item.source_id)].append(
            item.timestamp.astimezone(timezone.utc)
        )

    duplicate_timestamps = 0
    out_of_order_transitions = 0
    gap_count = 0
    intervals: list[float] = []
    irregular_intervals = 0
    irregular_streams = 0
    streams_with_intervals = 0

    for captured in streams.values():
        seen: set[datetime] = set()
        for timestamp in captured:
            if timestamp in seen:
                duplicate_timestamps += 1
            seen.add(timestamp)
        out_of_order_transitions += sum(
            right < left for left, right in zip(captured, captured[1:])
        )

        ordered = sorted(captured)
        stream_intervals = [
            (right - left).total_seconds()
            for left, right in zip(ordered, ordered[1:])
        ]
        if stream_intervals:
            streams_with_intervals += 1
            intervals.extend(stream_intervals)
            gap_count += sum(
                interval > gap_threshold_seconds for interval in stream_intervals
            )
        # Cadence variation is meaningful only with at least three intervals.
        if len(stream_intervals) >= 3:
            typical = float(median(stream_intervals))
            tolerance = max(2.0, typical * 0.5)
            unusual = sum(
                abs(interval - typical) > tolerance
                for interval in stream_intervals
            )
            irregular_intervals += unusual
            irregular_streams += unusual > 0

    return {
        "stream_count": len(streams),
        "streams_with_intervals": streams_with_intervals,
        "duplicate_capture_timestamps": duplicate_timestamps,
        "out_of_order_transitions": out_of_order_transitions,
        "gap_threshold_seconds": gap_threshold_seconds,
        "sampling_gaps": gap_count,
        "interval_count": len(intervals),
        "interval_seconds": {
            "min": round(min(intervals), 3) if intervals else None,
            "median": round(float(median(intervals)), 3) if intervals else None,
            "max": round(max(intervals), 3) if intervals else None,
        },
        "irregular_intervals": irregular_intervals,
        "streams_with_irregular_cadence": irregular_streams,
        "note": (
            "Counts are calculated independently for each sensor/source stream. "
            "Out-of-order transitions reflect supplied record order; gaps and "
            "cadence variation may result from scanner scheduling, OS throttling, "
            "device sleep, batching, or import order and are not evidence of "
            "malicious RF activity."
        ),
    }



def _evidence_assessment(
    quality: dict[str, Any],
    temporal: dict[str, Any],
) -> dict[str, Any]:
    """Turn measured quality counters into traceable, non-risk evidence items."""
    findings: list[dict[str, Any]] = []

    def add(rule_id: str, category: str, metric: str, value: int, *,
            confidence: str = "high", threshold: Any = None,
            explanation: str) -> None:
        if value <= 0:
            return
        item: dict[str, Any] = {
            "rule_id": rule_id,
            "category": category,
            "metric": metric,
            "observed_count": value,
            "confidence": confidence,
            "explanation": explanation,
        }
        if threshold is not None:
            item["threshold"] = threshold
        findings.append(item)

    quality_rules = (
        ("DATA-STALE-001", "freshness", "stale_observations",
         "Records exceed the configured age threshold at assessment time."),
        ("DATA-FUTURE-001", "timestamp", "future_dated_observations",
         "Capture timestamps occur after the report assessment time."),
        ("DATA-SIGNAL-001", "completeness", "observations_with_missing_rssi",
         "Signal measurements are absent."),
        ("DATA-SOURCE-001", "completeness", "observations_with_missing_source_id",
         "Source labels are absent or unknown."),
        ("DATA-SENSOR-001", "completeness", "observations_with_missing_sensor_id",
         "Sensor labels are absent or unknown."),
        ("DATA-LOCATION-001", "completeness", "observations_with_partial_location",
         "Only one coordinate component is present."),
    )
    for rule, category, metric, explanation in quality_rules:
        threshold = (
            {"stale_after_seconds": quality["stale_after_seconds"]}
            if rule == "DATA-STALE-001" else None
        )
        add(rule, category, metric, quality[metric], threshold=threshold,
            explanation=explanation)

    temporal_rules = (
        ("TIME-DUPLICATE-001", "duplicate_capture_timestamps",
         "Repeated timestamps occur within the same sensor/source stream.", None, "high"),
        ("TIME-ORDER-001", "out_of_order_transitions",
         "Adjacent records in the supplied sequence move backwards in time.", None, "high"),
        ("TIME-GAP-001", "sampling_gaps",
         "Sorted adjacent samples in a stream exceed the configured gap threshold.",
         {"gap_threshold_seconds": temporal["gap_threshold_seconds"]}, "high"),
        ("TIME-CADENCE-001", "irregular_intervals",
         "Intervals differ materially from their stream median; this heuristic requires at least three intervals per stream.",
         None, "moderate"),
    )
    for rule, metric, explanation, threshold, confidence in temporal_rules:
        add(rule, "temporal", metric, temporal[metric], threshold=threshold,
            confidence=confidence, explanation=explanation)

    return {
        "model": "rule-based evidence summary",
        "finding_count": len(findings),
        "findings": findings,
        "confidence_guide": {
            "high": "The stated data condition is directly counted from supplied records; it is not confidence in malicious intent.",
            "moderate": "The condition uses a cadence heuristic and may reflect ordinary scanner or operating-system behavior.",
        },
        "scope_note": (
            "Evidence items explain data quality and timeline conditions only. "
            "They do not establish a fake cell, malicious operator, or security incident."
        ),
    }


def _cross_observation_correlation(
    observations: list[Observation],
    *,
    persistent_after_seconds: int,
    persistent_min_observations: int,
) -> dict[str, Any]:
    """Correlate complete cellular identities in memory; export aggregates only."""
    if persistent_after_seconds < 0:
        raise ValueError("persistent_after_seconds must be non-negative")
    if persistent_min_observations < 2:
        raise ValueError("correlation_min_observations must be at least 2")

    groups: dict[tuple[str, str, str, str], list[Observation]] = defaultdict(list)
    skipped = 0
    for item in observations:
        if item.technology != "cellular":
            continue
        identity = _cell_identity(item)
        if identity is None:
            skipped += 1
            continue
        groups[identity].append(item)

    ordered_groups = sorted(
        groups.items(),
        key=lambda pair: (
            min(item.timestamp for item in pair[1]),
            pair[0],
        ),
    )
    rendered = []
    for index, (_, items) in enumerate(ordered_groups, start=1):
        ordered = sorted(items, key=lambda item: item.timestamp)
        first = ordered[0].timestamp.astimezone(timezone.utc)
        last = ordered[-1].timestamp.astimezone(timezone.utc)
        span = max(0.0, (last - first).total_seconds())
        sensors = {
            item.sensor_id for item in items
            if item.sensor_id and item.sensor_id.strip().lower() != "unknown"
        }
        signal_values = [
            float(item.rssi_dbm) for item in items if item.rssi_dbm is not None
        ]
        persistent = (
            len(items) >= persistent_min_observations
            and span >= persistent_after_seconds
        )
        rendered.append({
            "group_id": f"cell-group-{index:03d}",
            "observation_count": len(items),
            "first_seen": first.isoformat(),
            "last_seen": last.isoformat(),
            "observed_span_seconds": round(span, 3),
            "distinct_sensor_label_count": len(sensors),
            "persistence": "persistent" if persistent else "transient_or_insufficient_history",
            "signal_strength": _signal_stats(signal_values),
            "interpretation": (
                "Repeated matching scanner-reported cell identity across the observed "
                "time span. Distinct sensor labels are corroboration context, not proof "
                "of independent devices or emitter authenticity."
                if persistent else
                "Insufficient observation count or elapsed span to call this persistent; "
                "a short capture may simply contain limited history."
            ),
        })

    return {
        "group_count": len(rendered),
        "groups": rendered,
        "cellular_observations_without_complete_identity": skipped,
        "persistence_thresholds": {
            "minimum_observations": persistent_min_observations,
            "minimum_span_seconds": persistent_after_seconds,
        },
        "note": (
            "Correlation uses complete cellular identity fields only in memory. "
            "Raw identities and stable identity hashes are not included in this report. "
            "Group labels are report-local and cannot be joined across exports. "
            "Sensor diversity counts distinct supplied labels, not verified independent "
            "receivers; shared feeds, duplicated imports, handovers, scanner errors, and "
            "ordinary network operation can explain repeated observations. Correlation "
            "does not establish malicious activity or cell authenticity."
        ),
    }


def _event_timeline(
    observations: list[Observation],
    cellular_findings: list[dict[str, Any]],
    *,
    sensor_ids: dict[str, str],
    source_ids: dict[str, str],
    limit: int,
) -> dict[str, Any]:
    """Render a bounded chronological event list without raw metadata or IDs."""
    if limit < 1:
        raise ValueError("timeline_limit must be at least 1")

    findings_by_observation: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for finding in cellular_findings:
        key = (str(finding.get("sensor_id", "")), str(finding.get("timestamp", "")))
        findings_by_observation[key].append(finding)

    ordered = sorted(
        observations,
        key=lambda item: (
            item.timestamp.astimezone(timezone.utc),
            item.technology,
            sensor_ids.get(item.sensor_id, "sensor-unknown"),
            source_ids.get(item.source_id, "source-unknown"),
        ),
    )
    events = []
    for item in ordered:
        timestamp = item.timestamp.astimezone(timezone.utc).isoformat()
        matched = findings_by_observation.get((item.sensor_id, item.timestamp.isoformat()), [])
        summaries = []
        for finding in matched:
            summaries.append({
                "level": finding.get("level", "unknown"),
                "triage_score": finding.get("risk_score"),
                "rule_ids": sorted({
                    str(evidence.get("rule_id"))
                    for evidence in finding.get("evidence", [])
                    if evidence.get("rule_id")
                }),
                "summary": "; ".join(finding.get("reasons", [])),
                "confidence": finding.get("confidence", "low"),
            })
        events.append({
            "timestamp": timestamp,
            "event_type": "cellular_finding" if summaries else "observation",
            "technology": item.technology,
            "sensor_id": sensor_ids.get(item.sensor_id, "sensor-unknown"),
            "source_id": source_ids.get(item.source_id, "source-unknown"),
            "signal_dbm": item.rssi_dbm,
            "cellular_findings": summaries,
        })

    omitted = max(0, len(events) - limit)
    selected = events[-limit:]
    for index, event in enumerate(selected, start=1):
        event["event_id"] = f"event-{index:04d}"
    return {
        "event_count": len(events),
        "included_event_count": len(selected),
        "omitted_event_count": omitted,
        "limit": limit,
        "events": selected,
        "note": (
            "Events are ordered by capture timestamp and contain only normalized "
            "technology, pseudonymized labels, signal measurements, and compact "
            "cellular finding summaries. Raw cell identity and scanner metadata are "
            "not included. When the limit is exceeded, the most recent events are "
            "retained; omitted older events remain available in the original capture."
        ),
    }


def _corroboration_assessment(
    cellular_findings: list[dict[str, Any]],
    evidence: dict[str, Any],
    correlation: dict[str, Any],
) -> dict[str, Any]:
    """Summarize report-level evidence dimensions without implying causation."""
    cellular_rule_evidence_count = sum(
        len(finding.get("evidence", [])) for finding in cellular_findings
    )
    data_quality_count = sum(
        item["observed_count"] for item in evidence["findings"]
        if item["category"] in {"freshness", "timestamp", "completeness"}
    )
    timeline_count = sum(
        item["observed_count"] for item in evidence["findings"]
        if item["category"] == "temporal"
    )
    groups = correlation["groups"]
    persistent = sum(group["persistence"] == "persistent" for group in groups)
    multiple_sensor_labels = sum(
        group["distinct_sensor_label_count"] > 1 for group in groups
    )
    return {
        "assessment_scope": "report_level_only",
        "cellular_finding_count": len(cellular_findings),
        "cellular_rule_evidence_count": cellular_rule_evidence_count,
        "data_quality_condition_count": data_quality_count,
        "timeline_condition_count": timeline_count,
        "cellular_identity_group_count": correlation["group_count"],
        "persistent_group_count": persistent,
        "transient_or_insufficient_history_group_count": len(groups) - persistent,
        "groups_with_multiple_sensor_labels": multiple_sensor_labels,
        "interpretation": (
            "This section places cellular rule findings, data quality, timeline "
            "conditions, and repeated-identity observations side by side. It does "
            "not join these dimensions to individual cellular findings, establish "
            "independent receivers, or calculate a combined risk score."
        ),
        "limitations": [
            "Data quality and timeline conditions describe the capture, not emitter intent.",
            "Persistence describes repeated scanner-reported identity, not authenticity.",
            "Distinct sensor labels are not verified independent receivers.",
            "Report-level counts are not causal links to individual cellular findings.",
            "Cellular rule confidence remains low because inputs are scanner-supplied metadata.",
        ],
    }


def build_detailed_report(
    observations: list[Observation],
    *,
    assessed_at: datetime | None = None,
    stale_after_seconds: int = 300,
    gap_threshold_seconds: int = 60,
    correlation_persistent_after_seconds: int = 60,
    correlation_min_observations: int = 3,
    timeline_limit: int = 1000,
) -> dict[str, Any]:
    """Build analysis metrics with pseudonymized IDs and redacted cell identity."""
    report = build_report(observations)
    ordered = sorted(observations, key=lambda item: item.timestamp)
    timestamps = [item.timestamp for item in ordered]
    duration = max(0.0, (timestamps[-1] - timestamps[0]).total_seconds()) if len(timestamps) > 1 else 0.0
    intervals = [(right - left).total_seconds() for left, right in zip(timestamps, timestamps[1:])]
    technology_counts = Counter(item.technology for item in observations)
    sensor_ids = {
        value: _report_pseudonym("sensor")
        for value in {item.sensor_id for item in observations}
    }
    source_ids = {
        value: _report_pseudonym("source")
        for value in {item.source_id for item in observations}
    }
    sensor_counts = Counter(item.sensor_id for item in observations)
    source_counts = Counter(item.source_id for item in observations)
    rssi = [item.rssi_dbm for item in observations if item.rssi_dbm is not None]
    metadata_fields: Counter[str] = Counter()
    for item in observations:
        metadata_fields.update(str(key) for key in item.metadata)

    report["report_version"] = 7
    report["generated_at"] = datetime.now(timezone.utc).isoformat()
    quality_assessment = _data_quality_assessment(
        observations,
        assessed_at=assessed_at or datetime.now(timezone.utc),
        stale_after_seconds=stale_after_seconds,
    )
    temporal_assessment = _temporal_consistency_assessment(
        observations,
        gap_threshold_seconds=gap_threshold_seconds,
    )
    report["evidence_assessment"] = _evidence_assessment(
        quality_assessment, temporal_assessment
    )
    report["summary"]["cross_observation_correlation"] = _cross_observation_correlation(
        observations,
        persistent_after_seconds=correlation_persistent_after_seconds,
        persistent_min_observations=correlation_min_observations,
    )
    report["corroboration_assessment"] = _corroboration_assessment(
        report.get("cellular_findings", []),
        report["evidence_assessment"],
        report["summary"]["cross_observation_correlation"],
    )
    report["event_timeline"] = _event_timeline(
        observations,
        report.get("cellular_findings", []),
        sensor_ids=sensor_ids,
        source_ids=source_ids,
        limit=timeline_limit,
    )

    report["summary"].update({
        "time_range_start": timestamps[0].isoformat() if timestamps else None,
        "time_range_end": timestamps[-1].isoformat() if timestamps else None,
        "duration_seconds": round(duration, 3),
        "average_observations_per_second": round(len(observations) / duration, 3) if duration > 0 else None,
        "interval_seconds": {
            "min": round(min(intervals), 3) if intervals else None,
            "mean": round(sum(intervals) / len(intervals), 3) if intervals else None,
            "max": round(max(intervals), 3) if intervals else None,
        },
        "temporal_consistency": temporal_assessment,
        "technology_counts": dict(sorted(technology_counts.items())),
        "sensor_counts": {
            sensor_ids[key]: count for key, count in sorted(sensor_counts.items())
        },
        "unique_source_pseudonyms": len(source_counts),
        "signal_strength": _signal_stats(rssi),
        "data_quality": {
            "observations_with_rssi": len(rssi),
            "observations_without_rssi": len(observations) - len(rssi),
            "observations_with_location": sum(
                item.latitude is not None and item.longitude is not None for item in observations
            ),
            "observations_without_source_pseudonym": sum(
                not item.source_id or item.source_id == "unknown" for item in observations
            ),
            "metadata_field_observation_counts": dict(sorted(metadata_fields.items())),
            **quality_assessment,
        },
    })

    for rendered, original in zip(report["observations"], observations):
        rendered["sensor_id"] = sensor_ids[original.sensor_id]
        rendered["source_id"] = source_ids[original.source_id]
        rendered["metadata"] = sanitize_metadata(original.metadata)
        # Precise sensor coordinates are useful locally but should not appear in
        # a shareable report by default.
        rendered["latitude"] = None
        rendered["longitude"] = None

    for finding in report.get("cellular_findings", []):
        finding["sensor_id"] = sensor_ids.get(finding.get("sensor_id"), "sensor-unknown")
        finding["source_id"] = source_ids.get(finding.get("source_id"), "source-unknown")
        finding["cell_identity"] = None
        finding["evidence"] = sanitize_metadata(finding.get("evidence", []))
    for item in report.get("mobility", []):
        item["sensor_id"] = sensor_ids.get(item.get("sensor_id"), "sensor-unknown")
        item["source_id"] = source_ids.get(item.get("source_id"), "source-unknown")

    report["privacy"] = {
        "report_metadata_redaction": "enabled",
        "identifier_pseudonymization": "enabled",
        "redacted_field_categories": [
            "subscriber/device identifiers", "MAC/BSSID and Bluetooth addresses",
            "IP addresses and hostnames", "SSID and personal device names",
            "cell identity, PLMN, tracking/location area identifiers",
            "precise sensor coordinates",
        ],
        "note": (
            "Sensor and source IDs are random per-report pseudonyms and cannot be correlated across exports. Raw identifiers "
            "and precise cell identity fields are omitted. Redaction is key-name based "
            "and cannot guarantee removal of identifiers embedded in arbitrary free text."
        ),
    }
    report["disclaimer"] = (
        "Findings are heuristic investigative leads, not proof of a fake tower, "
        "vehicle, or malicious activity. Metrics describe supplied observations; "
        "they do not measure RF airtime or network throughput."
    )
    return report
