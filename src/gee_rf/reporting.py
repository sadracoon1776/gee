"""Extended passive-observation reporting and privacy-safe serialization.

This module never opens sockets or generates network/RF traffic. It analyzes
observations supplied by receive-only scanner adapters or imported JSONL files.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timezone
from statistics import median
from typing import Any, Iterable

from .analyzer import Observation, build_report, classify

# Keys whose values can identify a subscriber, handset, person, or local endpoint.
_SENSITIVE_KEY_PARTS = (
    "imsi", "tmsi", "imei", "meid", "subscriber", "phone", "msisdn",
    "mac", "bssid", "bluetooth_address", "device_id", "serial",
    "hostname", "host_name", "ip_address", "ipv4", "ipv6",
    "advertising_id", "ssid", "device_name", "owner_name",
    "mac_address", "wifi_mac", "bt_address", "hardware_address",
    "serial_number", "network_name", "ipaddr", "user_name",
)


def _is_sensitive_key(key: str) -> bool:
    normalized = "".join(ch for ch in key.lower() if ch.isalnum() or ch == "_")
    return any(part in normalized for part in _SENSITIVE_KEY_PARTS)


def sanitize_metadata(value: Any) -> Any:
    """Recursively remove common endpoint/subscriber identifiers from report data."""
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


def build_detailed_report(observations: list[Observation]) -> dict[str, Any]:
    """Build the standard GEE analysis plus time-series and data-quality metrics."""
    report = build_report(observations)
    ordered = sorted(observations, key=lambda item: item.timestamp)
    timestamps = [item.timestamp for item in ordered]
    duration = (
        max(0.0, (timestamps[-1] - timestamps[0]).total_seconds())
        if len(timestamps) > 1 else 0.0
    )
    intervals = [
        (right - left).total_seconds()
        for left, right in zip(timestamps, timestamps[1:])
    ]
    technology_counts = Counter(item.technology for item in observations)
    sensor_counts = Counter(item.sensor_id for item in observations)
    source_counts = Counter(item.source_id for item in observations)
    rssi = [item.rssi_dbm for item in observations if item.rssi_dbm is not None]
    metadata_fields: Counter[str] = Counter()
    for item in observations:
        metadata_fields.update(str(key) for key in item.metadata)

    report["report_version"] = 2
    report["generated_at"] = datetime.now(timezone.utc).isoformat()
    report["summary"].update({
        "time_range_start": timestamps[0].isoformat() if timestamps else None,
        "time_range_end": timestamps[-1].isoformat() if timestamps else None,
        "duration_seconds": round(duration, 3),
        "average_observations_per_second": (
            round(len(observations) / duration, 3) if duration > 0 else None
        ),
        "interval_seconds": {
            "min": round(min(intervals), 3) if intervals else None,
            "mean": round(sum(intervals) / len(intervals), 3) if intervals else None,
            "max": round(max(intervals), 3) if intervals else None,
        },
        "technology_counts": dict(sorted(technology_counts.items())),
        "sensor_counts": dict(sorted(sensor_counts.items())),
        "unique_source_pseudonyms": len(source_counts),
        "signal_strength": _signal_stats(rssi),
        "data_quality": {
            "observations_with_rssi": len(rssi),
            "observations_without_rssi": len(observations) - len(rssi),
            "observations_with_location": sum(
                item.latitude is not None and item.longitude is not None
                for item in observations
            ),
            "observations_without_source_pseudonym": sum(
                not item.source_id or item.source_id == "unknown"
                for item in observations
            ),
            "metadata_field_observation_counts": dict(sorted(metadata_fields.items())),
        },
    })

    # The analysis engine can use the imported metadata, but reports omit common
    # direct identifiers by default. Sensor/source labels remain local pseudonyms.
    for rendered, original in zip(report["observations"], observations):
        rendered["metadata"] = sanitize_metadata(original.metadata)

    report["privacy"] = {
        "report_metadata_redaction": "enabled",
        "redacted_field_categories": [
            "subscriber/device identifiers", "MAC/BSSID and Bluetooth addresses",
            "IP addresses and hostnames", "SSID and personal device names",
        ],
        "note": (
            "Redaction is key-name based and cannot guarantee removal of identifiers "
            "embedded in arbitrary free text. Keep raw captures local and review "
            "exports before sharing."
        ),
    }
    report["disclaimer"] = (
        "Findings are heuristic investigative leads, not proof of a fake tower, "
        "vehicle, or malicious activity. Metrics describe supplied observations; "
        "they do not measure RF airtime or network throughput."
    )
    return report
