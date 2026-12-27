"""Extended passive-observation reporting and privacy-safe serialization."""
from __future__ import annotations

import html
import re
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


_FREE_TEXT_PATTERNS = (
    # Explicitly labelled identifiers embedded in otherwise ordinary strings.
    re.compile(
        r"(?i)\\b(?:imsi|imei|tmsi|meid|iccid|msisdn|subscriber(?:_id)?|"
        r"phone(?:_number)?|cell(?:_id|identity)?|eci|nci|tac|lac|mcc|mnc|"
        r"ssid|bssid|mac(?:_address)?|ip(?:v[46])?)\\s*[:=]\\s*['\\"]?[\\w:.+/-]+"
    ),
    re.compile(r"(?i)\\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\\.[A-Z]{2,}\\b"),
    re.compile(r"(?i)\\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\\b"),
    re.compile(r"(?<![\\w.])(?:\\d{1,3}\\.){3}\\d{1,3}(?![\\w.])"),
    re.compile(r"(?<!\\w)(?:\\+?\\d[\\d(). -]{7,}\\d)(?!\\w)"),
)


def _sanitize_free_text(value: str) -> str:
    """Redact recognizable identifier tokens embedded in metadata text."""
    cleaned = value
    for pattern in _FREE_TEXT_PATTERNS:
        cleaned = pattern.sub("[REDACTED]", cleaned)
    return cleaned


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
    if isinstance(value, str):
        return _sanitize_free_text(value)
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
        metadata_fields.update(
            str(key) for key in item.metadata if not _is_sensitive_key(str(key))
        )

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



def validate_detailed_report(report: dict[str, Any]) -> list[dict[str, str]]:
    """Validate report structure, cross-section counts, chronology, and privacy invariants."""
    issues: list[dict[str, str]] = []

    def add(code: str, path: str, message: str) -> None:
        issues.append({"code": code, "severity": "error", "path": path, "message": message})

    if not isinstance(report, dict):
        return [{"code": "REPORT-TYPE", "severity": "error", "path": "$",
                 "message": "Report must be a JSON object."}]

    summary = report.get("summary")
    if not isinstance(summary, dict):
        add("REPORT-SUMMARY", "summary", "Summary section is missing or invalid.")
        summary = {}
    observations = report.get("observations")
    if not isinstance(observations, list):
        add("REPORT-OBSERVATIONS", "observations", "Observations must be a list.")
        observations = []
    if not isinstance(summary.get("observation_count"), int) or summary["observation_count"] != len(observations):
        add("COUNT-OBSERVATIONS", "summary.observation_count",
            "Observation count does not match the exported observations list.")

    timeline = report.get("event_timeline")
    if not isinstance(timeline, dict):
        add("TIMELINE-SECTION", "event_timeline", "Event timeline is missing or invalid.")
        timeline = {}
    events = timeline.get("events")
    if not isinstance(events, list):
        add("TIMELINE-EVENTS", "event_timeline.events", "Timeline events must be a list.")
        events = []
    total, included, omitted, limit = (
        timeline.get("event_count"), timeline.get("included_event_count"),
        timeline.get("omitted_event_count"), timeline.get("limit")
    )
    if total != len(observations):
        add("COUNT-TIMELINE-TOTAL", "event_timeline.event_count",
            "Timeline total does not match the observation count.")
    if included != len(events):
        add("COUNT-TIMELINE-INCLUDED", "event_timeline.included_event_count",
            "Included-event count does not match the timeline list length.")
    if not all(isinstance(value, int) and value >= 0 for value in (total, included, omitted)):
        add("TIMELINE-COUNTS", "event_timeline", "Timeline counts must be non-negative integers.")
    elif included + omitted != total:
        add("COUNT-TIMELINE-OMITTED", "event_timeline",
            "Included and omitted event counts must sum to the total.")
    if not isinstance(limit, int) or limit < 1 or len(events) > limit:
        add("TIMELINE-LIMIT", "event_timeline.limit",
            "Timeline limit must be positive and cannot be smaller than included events.")

    previous_timestamp: datetime | None = None
    for index, event in enumerate(events):
        path = f"event_timeline.events[{index}]"
        if not isinstance(event, dict):
            add("TIMELINE-EVENT", path, "Timeline event must be an object.")
            continue
        try:
            timestamp = datetime.fromisoformat(str(event.get("timestamp", "")).replace("Z", "+00:00"))
            if timestamp.tzinfo is None:
                raise ValueError
            timestamp = timestamp.astimezone(timezone.utc)
            if previous_timestamp is not None and timestamp < previous_timestamp:
                add("TIMELINE-ORDER", path + ".timestamp", "Timeline events are not chronological.")
            previous_timestamp = timestamp
        except (TypeError, ValueError):
            add("TIMELINE-TIMESTAMP", path + ".timestamp",
                "Timeline timestamp must be a timezone-aware ISO-8601 value.")

    evidence = report.get("evidence_assessment")
    if not isinstance(evidence, dict):
        add("EVIDENCE-SECTION", "evidence_assessment", "Evidence assessment is missing or invalid.")
    else:
        evidence_findings = evidence.get("findings")
        if not isinstance(evidence_findings, list):
            add("EVIDENCE-FINDINGS", "evidence_assessment.findings", "Evidence findings must be a list.")
        elif evidence.get("finding_count") != len(evidence_findings):
            add("COUNT-EVIDENCE", "evidence_assessment.finding_count",
                "Evidence finding count does not match the findings list.")

    findings = report.get("cellular_findings")
    if not isinstance(findings, list):
        add("CELLULAR-FINDINGS", "cellular_findings", "Cellular findings must be a list.")
        findings = []

    correlation = summary.get("cross_observation_correlation")
    groups = []
    if not isinstance(correlation, dict):
        add("CORRELATION-SECTION", "summary.cross_observation_correlation",
            "Cross-observation correlation section is missing or invalid.")
    else:
        groups = correlation.get("groups")
        if not isinstance(groups, list):
            add("CORRELATION-GROUPS", "summary.cross_observation_correlation.groups",
                "Correlation groups must be a list.")
            groups = []
        elif correlation.get("group_count") != len(groups):
            add("COUNT-CORRELATION", "summary.cross_observation_correlation.group_count",
                "Correlation group count does not match the groups list.")

    corroboration = report.get("corroboration_assessment")
    if not isinstance(corroboration, dict):
        add("CORROBORATION-SECTION", "corroboration_assessment",
            "Corroboration assessment is missing or invalid.")
    else:
        if corroboration.get("cellular_finding_count") != len(findings):
            add("COUNT-CELLULAR-FINDINGS", "corroboration_assessment.cellular_finding_count",
                "Corroboration finding count does not match cellular findings.")
        persistent = sum(
            isinstance(group, dict) and group.get("persistence") == "persistent"
            for group in groups
        )
        if corroboration.get("cellular_identity_group_count") != len(groups):
            add("COUNT-CORROBORATION-GROUPS", "corroboration_assessment.cellular_identity_group_count",
                "Corroboration group count does not match correlation groups.")
        if corroboration.get("persistent_group_count") != persistent:
            add("COUNT-CORROBORATION-PERSISTENT", "corroboration_assessment.persistent_group_count",
                "Persistent-group count does not match correlation groups.")
        if corroboration.get("transient_or_insufficient_history_group_count") != len(groups) - persistent:
            add("COUNT-CORROBORATION-TRANSIENT",
                "corroboration_assessment.transient_or_insufficient_history_group_count",
                "Transient-group count does not match correlation groups.")

    def inspect_privacy(value: Any, path: str = "$") -> None:
        if isinstance(value, dict):
            for key, child in value.items():
                child_path = f"{path}.{key}"
                if child is not None and _is_sensitive_key(str(key)):
                    add("PRIVACY-SENSITIVE-FIELD", child_path,
                        "A value remains under a field name designated for redaction.")
                inspect_privacy(child, child_path)
        elif isinstance(value, list):
            for index, child in enumerate(value):
                inspect_privacy(child, f"{path}[{index}]")

    def inspect_pseudonyms(value: Any, path: str = "$") -> None:
        if isinstance(value, dict):
            for key, child in value.items():
                if key in {"sensor_id", "source_id"} and child not in (None, "", "sensor-unknown", "source-unknown"):
                    prefix = "sensor-" if key == "sensor_id" else "source-"
                    suffix = child[len(prefix):] if isinstance(child, str) and child.startswith(prefix) else ""
                    if not suffix or not suffix.isalpha():
                        add("PRIVACY-PSEUDONYM", f"{path}.{key}",
                            "Exported sensor/source label is not a report-local alphabetic pseudonym.")
                inspect_pseudonyms(child, f"{path}.{key}")
        elif isinstance(value, list):
            for index, child in enumerate(value):
                inspect_pseudonyms(child, f"{path}[{index}]")

    inspect_privacy(report)
    inspect_pseudonyms(report)
    return issues


def render_html_report(report: dict[str, Any]) -> str:
    """Render a self-contained, escaped, privacy-redacted HTML investigation report."""
    esc = lambda value: html.escape("—" if value is None else str(value), quote=True)

    def metric(label: str, value: Any) -> str:
        return (
            '<div class="metric"><span>' + esc(label) + '</span><strong>'
            + esc(value) + '</strong></div>'
        )

    def table(headers: list[str], rows: list[list[Any]]) -> str:
        head = "".join("<th>" + esc(value) + "</th>" for value in headers)
        body = "".join(
            "<tr>" + "".join("<td>" + esc(value) + "</td>" for value in row) + "</tr>"
            for row in rows
        )
        if not rows:
            body = '<tr><td colspan="' + str(len(headers)) + '">No records</td></tr>'
        return '<div class="table-wrap"><table><thead><tr>' + head + "</tr></thead><tbody>" + body + "</tbody></table></div>"

    summary = report.get("summary", {})
    signal = summary.get("signal_strength", {})
    technologies = summary.get("technology_counts", {})
    technology_rows = [[name, count] for name, count in sorted(technologies.items())]
    findings = report.get("cellular_findings", [])
    finding_rows = []
    for finding in findings:
        evidence = finding.get("evidence", [])
        evidence_text = "; ".join(
            f"{item.get('rule_id', 'rule')} ({item.get('points', '?')} pts): "
            f"{item.get('interpretation', item.get('explanation', ''))}"
            for item in evidence
        )
        finding_rows.append([
            finding.get("level", "").upper(), finding.get("risk_score"),
            finding.get("confidence"), finding.get("sensor_id"),
            finding.get("source_id"), "; ".join(finding.get("reasons", [])),
            evidence_text,
        ])
    quality = report.get("evidence_assessment", {}).get("findings", [])
    quality_rows = [[
        item.get("rule_id"), item.get("category"), item.get("metric"),
        item.get("observed_count"), item.get("confidence"), item.get("explanation"),
    ] for item in quality]
    timeline = report.get("event_timeline", {})
    timeline_rows = []
    for event in timeline.get("events", []):
        timeline_rows.append([
            event.get("timestamp"), event.get("technology", "").upper(),
            event.get("signal_dbm"), event.get("sensor_id"), event.get("source_id"),
            event.get("event_type"),
        ])
        for item in event.get("cellular_findings", []):
            timeline_rows.append([
                "↳ " + str(item.get("level", "")).upper(),
                ", ".join(item.get("rule_ids", [])), item.get("triage_score"),
                item.get("confidence"), item.get("summary"), "",
            ])
    corroboration = report.get("corroboration_assessment", {})
    limitations = corroboration.get("limitations", [])
    limitation_html = "".join("<li>" + esc(item) + "</li>" for item in limitations)
    privacy = report.get("privacy", {})
    metadata = (
        '<p class="muted">Report version ' + esc(report.get("report_version"))
        + ' · Generated ' + esc(report.get("generated_at")) + '</p>'
    )
    summary_html = "".join([
        metric("Observations", summary.get("observation_count", 0)),
        metric("Cellular findings", len(findings)),
        metric("Unique sources", summary.get("unique_source_pseudonyms", 0)),
        metric("Duration (seconds)", summary.get("duration_seconds")),
        metric("Mean signal (dBm)", signal.get("mean_dbm")),
        metric("Median signal (dBm)", signal.get("median_dbm")),
    ])
    return """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>GEE Passive RF Investigation Report</title>
<style>
:root{color-scheme:light;--ink:#17212b;--muted:#5d6873;--line:#d9e0e6;--panel:#f4f7f9;--accent:#245b78}
*{box-sizing:border-box}body{margin:0;background:#eef2f5;color:var(--ink);font:15px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:1120px;margin:32px auto;padding:0 20px}.sheet{background:white;border:1px solid var(--line);border-radius:12px;padding:28px;box-shadow:0 8px 28px #17212b0d}
h1{margin:0;font-size:28px}h2{font-size:19px;margin:30px 0 10px;border-bottom:1px solid var(--line);padding-bottom:8px}
p{margin:8px 0}.muted{color:var(--muted);font-size:13px}.warning{background:#fff8e8;border-left:4px solid #bd8424;padding:14px;margin:18px 0}
.metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));gap:10px;margin:18px 0}
.metric{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:12px}
.metric span{display:block;color:var(--muted);font-size:12px}.metric strong{font-size:20px;overflow-wrap:anywhere}
.table-wrap{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:13px}th,td{text-align:left;vertical-align:top;padding:9px;border-bottom:1px solid var(--line);overflow-wrap:anywhere}
th{background:var(--panel);font-weight:650}ul{padding-left:22px}.footer{margin-top:30px;padding-top:14px;border-top:1px solid var(--line);color:var(--muted);font-size:12px}
@media print{body{background:white}.sheet{border:0;box-shadow:none;padding:0}main{margin:0;max-width:none}.warning{break-inside:avoid}tr{break-inside:avoid}h2{break-after:avoid}}
</style></head><body><main><article class="sheet">
<header><h1>GEE · Passive RF Investigation Report</h1>""" + metadata + """
<div class="warning"><strong>Interpretation warning.</strong> """ + esc(report.get("disclaimer")) + """</div>
<section><h2>Overview</h2><div class="metrics">""" + summary_html + """</div>
<p><strong>Capture range:</strong> """ + esc(summary.get("time_range_start")) + " to " + esc(summary.get("time_range_end")) + """</p>
""" + table(["Technology", "Observations"], technology_rows) + """</section>
<section><h2>Cellular findings</h2>
""" + table(["Level", "Triage score", "Confidence", "Sensor", "Source", "Finding", "Rule evidence / benign context"], finding_rows) + """
<p class="muted">Scores are weighted triage heuristics, not probabilities. Metadata-only cellular rule confidence is intentionally low.</p></section>
<section><h2>Data-quality and timeline evidence</h2>
""" + table(["Rule", "Category", "Metric", "Count", "Confidence", "Explanation"], quality_rows) + """
<p>""" + esc(report.get("evidence_assessment", {}).get("scope_note")) + """</p></section>
<section><h2>Report-level corroboration</h2>
""" + table(["Measure", "Count"], [
    [key.replace("_", " "), value] for key, value in corroboration.items()
    if key.endswith("_count") or key in ("persistent_group_count", "groups_with_multiple_sensor_labels")
]) + """
<p>""" + esc(corroboration.get("interpretation")) + """</p><ul>""" + limitation_html + """</ul></section>
<section><h2>Event timeline</h2>
<p class="muted">Showing """ + esc(timeline.get("included_event_count", 0)) + " of " + esc(timeline.get("event_count", 0)) + " events; " + esc(timeline.get("omitted_event_count", 0)) + """ older events omitted. """ + esc(timeline.get("note")) + """</p>
""" + table(["Timestamp / event", "Technology / rule IDs", "Signal / score", "Sensor / confidence", "Source / summary", "Type"], timeline_rows) + """</section>
<section><h2>Privacy and sharing</h2><p><strong>Redaction:</strong> """ + esc(privacy.get("report_metadata_redaction")) + """ · <strong>Pseudonymization:</strong> """ + esc(privacy.get("identifier_pseudonymization")) + """</p>
<p>Redacted categories: """ + esc(", ".join(privacy.get("redacted_field_categories", []))) + """</p>
<p>""" + esc(privacy.get("note")) + """</p>
<p class="warning">Review this report before sharing. Redaction is key-name based and cannot guarantee removal of identifiers embedded in arbitrary free text. Keep original captures and local databases access-controlled.</p></section>
<footer class="footer">GEE is a receive-only metadata analysis tool. Findings are investigative leads, not proof of a fake cell, malicious operator, or security incident. Metrics do not measure RF airtime or network throughput.</footer>
</article></main></body></html>"""
