"""Incremental CSV/JSONL ingestion for receive-only scanner observations.

The Android importer preserves RAT-specific signal semantics: only GSM RSSI is
stored in the generic rssi_dbm field. Other cellular measurements remain typed
metadata and are never compared as RSSI.
"""
from __future__ import annotations

import csv
import hashlib
import json
from collections.abc import Iterable, Iterator
from datetime import datetime
from math import isfinite
from typing import Any

from .analyzer import Observation

DEFAULT_MAX_JSONL_LINE_BYTES = 1_048_576
DEFAULT_MAX_JSON_DEPTH = 16
DEFAULT_MAX_JSON_NODES = 10_000
DEFAULT_MAX_JSON_STRING_BYTES = 16_384
DEFAULT_MAX_JSONL_RECORDS = 100_000


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"non-finite JSON number is not allowed: {value}")


def _validate_json_limits(
    value: Any,
    *,
    max_depth: int,
    max_nodes: int,
    max_string_bytes: int,
) -> None:
    """Bound parsed JSON complexity before constructing an Observation."""
    stack = [(value, 0)]
    nodes = 0
    while stack:
        current, depth = stack.pop()
        nodes += 1
        if nodes > max_nodes:
            raise ValueError(f"JSON value exceeds maximum node count ({max_nodes})")
        if depth > max_depth:
            raise ValueError(f"JSON value exceeds maximum nesting depth ({max_depth})")
        if isinstance(current, dict):
            for key, child in current.items():
                if len(key.encode("utf-8")) > max_string_bytes:
                    raise ValueError(f"JSON object key exceeds maximum length ({max_string_bytes} bytes)")
                stack.append((child, depth + 1))
        elif isinstance(current, list):
            stack.extend((child, depth + 1) for child in current)
        elif isinstance(current, str):
            if len(current.encode("utf-8")) > max_string_bytes:
                raise ValueError(f"JSON string exceeds maximum length ({max_string_bytes} bytes)")
        elif isinstance(current, float) and not isfinite(current):
            raise ValueError("JSON numbers must be finite")


def iter_jsonl(
    lines: Iterable[str],
    *,
    max_line_bytes: int = DEFAULT_MAX_JSONL_LINE_BYTES,
    max_depth: int = DEFAULT_MAX_JSON_DEPTH,
    max_nodes: int = DEFAULT_MAX_JSON_NODES,
    max_string_bytes: int = DEFAULT_MAX_JSON_STRING_BYTES,
    max_records: int = DEFAULT_MAX_JSONL_RECORDS,
) -> Iterator[Observation]:
    """Yield validated observations with explicit input-complexity limits."""
    limits = {
        "max_line_bytes": max_line_bytes,
        "max_depth": max_depth,
        "max_nodes": max_nodes,
        "max_string_bytes": max_string_bytes,
        "max_records": max_records,
    }
    for name, value in limits.items():
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise ValueError(f"{name} must be a positive integer")

    record_count = 0
    for line_number, line in enumerate(lines, start=1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        try:
            if len(line.encode("utf-8")) > max_line_bytes:
                raise ValueError(f"JSONL line exceeds maximum size ({max_line_bytes} bytes)")
            record_count += 1
            if record_count > max_records:
                raise ValueError(f"JSONL input exceeds maximum record count ({max_records})")
            raw = json.loads(line, parse_constant=_reject_json_constant)
            if not isinstance(raw, dict):
                raise ValueError("each JSONL line must be an object")
            _validate_json_limits(
                raw, max_depth=max_depth, max_nodes=max_nodes,
                max_string_bytes=max_string_bytes,
            )
            yield Observation.from_dict(raw)
        except (json.JSONDecodeError, ValueError, RecursionError, OverflowError) as exc:
            raise ValueError(f"line {line_number}: {exc}") from exc


_ANDROID_COLUMNS = {
    "scan_time", "radio_type", "registered", "plmn", "cell_id",
    "area_code", "pci", "channel", "signal_dbm", "signal_level",
}
def iter_android_csv(lines: Iterable[str]) -> Iterator[Observation]:
    """Import Cellular Guardian CSV, rejecting malformed row shapes."""
    reader = csv.DictReader(lines)
    if reader.fieldnames is None:
        raise ValueError("CSV is empty; expected a Cellular Guardian header")
    reader.fieldnames[0] = reader.fieldnames[0].lstrip("\ufeff")
    if len(reader.fieldnames) != len(set(reader.fieldnames)):
        raise ValueError("CSV contains duplicate column names")
    missing = _ANDROID_COLUMNS.difference(reader.fieldnames)
    if missing:
        raise ValueError("CSV is missing required columns: " + ", ".join(sorted(missing)))

    for row in reader:
        line_number = reader.line_num
        try:
            if None in row:
                raise ValueError("row has more fields than the header")
            if any(value is None for value in row.values()):
                raise ValueError("row has fewer fields than the header")

            stamp = (row.get("observed_at") or row.get("scan_time") or "").strip()
            parsed = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                raise ValueError("observation timestamp must include a timezone")

            radio = (row.get("radio_type") or "unknown").strip()
            radio_upper = radio.upper()
            plmn = (row.get("plmn") or "").strip()
            cell_id = (row.get("cell_id") or "").strip()
            area = (row.get("area_code") or "").strip()
            registered_raw = (row.get("registered") or "").strip().lower()
            if registered_raw not in {"true", "false"}:
                raise ValueError("registered must be true or false")

            metadata: dict[str, object] = {
                "rat": radio,
                "registered": registered_raw == "true",
            }
            if "-" in plmn:
                metadata["mcc"], metadata["mnc"] = plmn.split("-", 1)
            if cell_id and cell_id.lower() != "unavailable":
                metadata["cell_id"] = cell_id
            if area and area.lower() != "unavailable":
                metadata["tac"] = area
            for column, key in (("pci", "pci"), ("channel", "channel"), ("signal_level", "signal_level")):
                value = (row.get(column) or "").strip()
                if value and value.lower() != "unavailable":
                    metadata[key] = value

            measurement_type = (row.get("signal_measurement_type") or "").strip()
            signal_value = (row.get("signal_value") or row.get("signal_dbm") or "").strip()
            if measurement_type:
                metadata["signal_measurement_type"] = measurement_type
            if signal_value and signal_value.lower() != "unavailable":
                metadata["signal_value_dbm"] = signal_value

            is_rssi = radio_upper == "GSM" or measurement_type.upper() == "RSSI"
            signal = signal_value if is_rssi and signal_value.lower() != "unavailable" else None

            age = (row.get("cell_age_ms") or "").strip()
            if age and age.lower() != "unavailable":
                metadata["cell_age_ms"] = age
            scan_source = (row.get("scan_source") or "").strip()
            if scan_source:
                metadata["scan_source"] = scan_source

            identity_parts = [part for part in (plmn, cell_id, area) if part and part.lower() != "unavailable"]
            identity = ":".join(identity_parts)
            digest = hashlib.sha256(identity.encode("utf-8")).hexdigest()[:12] if identity else str(line_number)
            source_id = f"android-cell-{digest}"
            yield Observation.from_dict({
                "timestamp": parsed.isoformat(),
                "sensor_id": "android-cellular-guardian",
                "source_id": source_id,
                "technology": "cellular",
                "rssi_dbm": signal,
                "metadata": metadata,
            })
        except (TypeError, ValueError) as exc:
            raise ValueError(f"line {line_number}: {exc}") from exc
