"""Incremental CSV/JSONL ingestion for receive-only scanner observations.

The iterators validate and normalize one record at a time. They perform no
network access, scanner control, or RF acquisition.
"""
from __future__ import annotations

import csv
import json
from collections.abc import Iterable, Iterator
from datetime import datetime

from .analyzer import Observation


def iter_jsonl(lines: Iterable[str]) -> Iterator[Observation]:
    """Yield validated observations from a JSONL text stream."""
    for line_number, line in enumerate(lines, start=1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        try:
            raw = json.loads(line)
            if not isinstance(raw, dict):
                raise ValueError("each JSONL line must be an object")
            yield Observation.from_dict(raw)
        except (json.JSONDecodeError, ValueError) as exc:
            raise ValueError(f"line {line_number}: {exc}") from exc


_ANDROID_COLUMNS = {
    "scan_time", "radio_type", "registered", "plmn", "cell_id",
    "area_code", "pci", "channel", "signal_dbm", "signal_level",
}


def iter_android_csv(lines: Iterable[str]) -> Iterator[Observation]:
    """Import Cellular Guardian's exported scan-history CSV format."""
    reader = csv.DictReader(lines)
    if reader.fieldnames is None:
        raise ValueError("CSV is empty; expected a Cellular Guardian header")
    missing = _ANDROID_COLUMNS.difference(reader.fieldnames)
    if missing:
        raise ValueError("CSV is missing required columns: " + ", ".join(sorted(missing)))

    for row in reader:
        line_number = reader.line_num
        try:
            stamp = (row.get("scan_time") or "").strip()
            parsed = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                raise ValueError("scan_time must include a timezone")

            radio = (row.get("radio_type") or "unknown").strip()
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

            signal_raw = (row.get("signal_dbm") or "").strip()
            signal = None if not signal_raw or signal_raw.lower() == "unavailable" else signal_raw
            source_parts = [part for part in (plmn, cell_id, area) if part and part.lower() != "unavailable"]
            source_id = ":".join(source_parts) if source_parts else f"android-cell-row-{line_number}"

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
