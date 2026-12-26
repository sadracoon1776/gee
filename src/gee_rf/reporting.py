"""Extended passive-observation reporting and privacy-safe serialization."""
from __future__ import annotations

import hashlib
from collections import Counter, defaultdict
from datetime import datetime, timezone
from statistics import median
from typing import Any

from .analyzer import Observation, build_report

_SENSITIVE_KEY_PARTS = (
    "imsi", "tmsi", "imei", "meid", "subscriber", "phone", "msisdn",
    "mac", "bssid", "bluetooth_address", "device_id", "serial",
    "hostname", "host_name", "ip_address", "ipv4", "ipv6",
    "advertising_id", "ssid", "device_name", "owner_name",
    "mac_address", "wifi_mac", "bt_address", "hardware_address",
    "serial_number", "network_name", "ipaddr", "user_name",
    "cell_id", "cellidentity", "mcc", "mnc", "tac", "lac",
)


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


def _pseudonym(kind: str, value: Any) -> str:
    digest = hashlib.sha256(str(value).encode("utf-8")).hexdigest()[:12]
    return f"{kind}-{digest}"


def _signal_stats(values: list[float]) -> dict[str, float | None]:
    if not values:
        return {"min_dbm": None, "max_dbm": None, "mean_dbm": None, "median_dbm": None}
    return {
        "min_dbm": round(min(values), 1),
        "max_dbm": round(max(values), 1),
        "mean_dbm": round(sum(values) / len(values), 1),
        "median_dbm": round(float(median(values)), 1),
    }


def build_detailed_report(observations: list[Observation]) -> dict[str, Any]:
    """Build analysis metrics with pseudonymized IDs and redacted cell identity."""
    report = build_report(observations)
    ordered = sorted(observations, key=lambda item: item.timestamp)
    timestamps = [item.timestamp for item in ordered]
    duration = max(0.0, (timestamps[-1] - timestamps[0]).total_seconds()) if len(timestamps) > 1 else 0.0
    intervals = [(right - left).total_seconds() for left, right in zip(timestamps, timestamps[1:])]
    technology_counts = Counter(item.technology for item in observations)
    sensor_counts = Counter(item.sensor_id for item in observations)
    source_counts = Counter(item.source_id for item in observations)
    rssi = [item.rssi_dbm for item in observations if item.rssi_dbm is not None]
    metadata_fields: Counter[str] = Counter()
    for item in observations:
        metadata_fields.update(str(key) for key in item.metadata)

    report["report_version"] = 3
    report["generated_at"] = datetime.now(timezone.utc).isoformat()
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
        "technology_counts": dict(sorted(technology_counts.items())),
        "sensor_counts": {
            _pseudonym("sensor", key): count for key, count in sorted(sensor_counts.items())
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
        },
    })

    sensor_ids = {item.sensor_id: _pseudonym("sensor", item.sensor_id) for item in observations}
    source_ids = {item.source_id: _pseudonym("source", item.source_id) for item in observations}
    for rendered, original in zip(report["observations"], observations):
        rendered["sensor_id"] = sensor_ids[original.sensor_id]
        rendered["source_id"] = source_ids[original.source_id]
        rendered["metadata"] = sanitize_metadata(original.metadata)
        # Precise sensor coordinates are useful locally but should not appear in
        # a shareable report by default.
        rendered["latitude"] = None
        rendered["longitude"] = None

    for finding in report.get("cellular_findings", []):
        finding["sensor_id"] = sensor_ids.get(finding.get("sensor_id"), _pseudonym("sensor", finding.get("sensor_id")))
        finding["source_id"] = source_ids.get(finding.get("source_id"), _pseudonym("source", finding.get("source_id")))
        finding["cell_identity"] = None
    for item in report.get("mobility", []):
        item["sensor_id"] = sensor_ids.get(item.get("sensor_id"), _pseudonym("sensor", item.get("sensor_id")))
        item["source_id"] = source_ids.get(item.get("source_id"), _pseudonym("source", item.get("source_id")))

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
            "Sensor and source IDs are one-way pseudonyms in this report. Raw identifiers "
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
