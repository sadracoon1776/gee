"""Receive-only RF metadata classification and anomaly scoring.

Scores are heuristic indicators for analyst review, never proof of malicious activity.
No active probing, transmission, subscriber identity processing, or payload inspection
is implemented here.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from math import hypot, isfinite
from typing import Any, Iterable


@dataclass
class Observation:
    timestamp: datetime
    sensor_id: str
    source_id: str
    technology: str
    rssi_dbm: float | None = None
    latitude: float | None = None
    longitude: float | None = None
    bearing_deg: float | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "Observation":
        stamp = raw.get("timestamp")
        if not isinstance(stamp, str):
            raise ValueError("timestamp must be an ISO-8601 string")
        try:
            parsed = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError(f"invalid timestamp: {stamp}") from exc
        if parsed.tzinfo is None:
            raise ValueError("timestamp must include a timezone")
        technology = str(raw.get("technology", "unknown")).lower()
        if technology not in {"cellular", "wifi", "bluetooth", "unknown"}:
            technology = "unknown"
        metadata = raw.get("metadata", {})
        if metadata is None:
            metadata = {}
        if not isinstance(metadata, dict):
            raise ValueError("metadata must be an object")
        latitude = _optional_float(raw.get("latitude"), "latitude")
        longitude = _optional_float(raw.get("longitude"), "longitude")
        bearing = _optional_float(raw.get("bearing_deg"), "bearing_deg")
        if latitude is not None and not -90 <= latitude <= 90:
            raise ValueError("latitude must be between -90 and 90")
        if longitude is not None and not -180 <= longitude <= 180:
            raise ValueError("longitude must be between -180 and 180")
        if bearing is not None and not 0 <= bearing < 360:
            raise ValueError("bearing_deg must be between 0 (inclusive) and 360 (exclusive)")
        return cls(
            timestamp=parsed.astimezone(timezone.utc),
            sensor_id=str(raw.get("sensor_id", "unknown")),
            source_id=str(raw.get("source_id", "unknown")),
            technology=technology,
            rssi_dbm=_optional_float(raw.get("rssi_dbm"), "rssi_dbm"),
            latitude=latitude,
            longitude=longitude,
            bearing_deg=bearing,
            metadata=metadata,
        )


def _optional_float(value: Any, field_name: str) -> float | None:
    """Parse an optional finite number; reject booleans and malformed values."""
    if value is None:
        return None
    if isinstance(value, bool):
        raise ValueError(f"{field_name} must be a finite number")
    try:
        parsed = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field_name} must be a finite number") from exc
    if not isfinite(parsed):
        raise ValueError(f"{field_name} must be a finite number")
    return parsed


def classify(obs: Observation) -> str:
    """Classify an emitter using only explicit scanner-supplied hints."""
    hint = str(obs.metadata.get("device_class", "")).lower()
    if hint in {"vehicle", "car", "moving_platform"}:
        return "possible_vehicle_emitter"
    if hint in {"computer", "pc", "laptop", "desktop"}:
        return "computer_endpoint"
    if obs.technology == "cellular":
        kind = str(obs.metadata.get("kind", "")).lower()
        if kind in {"handset", "ue", "mobile"}:
            return "cellular_handset"
        return "cellular_infrastructure"
    if obs.technology == "wifi":
        kind = str(obs.metadata.get("kind", "")).lower()
        return "wifi_client" if kind in {"client", "station"} else "wifi_access_point"
    if obs.technology == "bluetooth":
        return "bluetooth_device"
    return "unknown_rf_emitter"


def _cell_identity(obs: Observation) -> tuple[str, str, str, str] | None:
    m = obs.metadata
    fields = (m.get("mcc"), m.get("mnc"), m.get("tac", m.get("lac")), m.get("cell_id"))
    normalized = tuple(
        str(value).strip() if value is not None else ""
        for value in fields
    )
    unavailable = {"", "unavailable", "unknown", "none", "null", "n/a"}
    if any(value.lower() in unavailable for value in normalized):
        return None
    return normalized  # type: ignore[return-value]


def analyze_cellular(observations: Iterable[Observation]) -> list[dict[str, Any]]:
    """Score suspicious cell metadata patterns across observations.

    The rules deliberately require combinations of indicators. RSSI alone never
    produces a high-risk finding because legitimate nearby macro/small cells can
    be very strong.
    """
    cells = [o for o in observations if o.technology == "cellular"]
    findings: list[dict[str, Any]] = []
    by_sensor: dict[str, list[Observation]] = defaultdict(list)
    for obs in cells:
        by_sensor[obs.sensor_id].append(obs)

    for sensor_id, items in by_sensor.items():
        items.sort(key=lambda o: o.timestamp)
        seen_networks: set[tuple[str, str]] = set()
        seen_cells: set[tuple[str, str, str, str]] = set()
        previous_timestamp: datetime | None = None
        for obs in items:
            # A long pause separates captures; do not interpret routine roaming
            # between unrelated sessions as a suspicious in-session transition.
            if (
                previous_timestamp is not None
                and (obs.timestamp - previous_timestamp).total_seconds() > 30 * 60
            ):
                seen_networks.clear()
                seen_cells.clear()
            previous_timestamp = obs.timestamp
            m = obs.metadata
            score = 0
            reasons: list[str] = []
            evidence: list[dict[str, Any]] = []
            identity = _cell_identity(obs)

            def record(rule_id: str, points: int, reason: str, observed: Any, interpretation: str) -> None:
                nonlocal score
                score += points
                reasons.append(reason)
                evidence.append({
                    "rule_id": rule_id,
                    "points": points,
                    "confidence": "low",
                    "observed": observed,
                    "interpretation": interpretation,
                })
            network = (
                str(m.get("mcc", "")).strip(),
                str(m.get("mnc", "")).strip(),
            )
            if any(value.lower() in {"", "unavailable", "unknown", "none", "null", "n/a"} for value in network):
                network = ("", "")

            if network != ("", "") and seen_networks and network not in seen_networks:
                record(
                    "CELL-NETWORK-CHANGE", 15,
                    "network identity changed during this sensor session",
                    {"previous_networks": [list(value) for value in sorted(seen_networks)], "current_network": list(network)},
                    "A network identity transition occurred; roaming, handover, or scanner context may explain it.",
                )
            if network != ("", ""):
                seen_networks.add(network)

            if identity and seen_cells and identity not in seen_cells:
                # Identity churn is a weak signal by itself; normal handovers occur.
                record(
                    "CELL-IDENTITY-CHANGE", 5,
                    "new cell identity observed; normal handover is possible",
                    {"previous_cell_count": len(seen_cells), "current_cell": list(identity)},
                    "A new cell identity appeared; ordinary mobility and network reconfiguration are common explanations.",
                )
            if identity:
                seen_cells.add(identity)

            rat = str(m.get("rat", "")).upper()
            encryption = str(m.get("encryption", "")).upper()
            if rat in {"GSM", "2G", "GPRS", "EDGE"}:
                record(
                    "CELL-LEGACY-RAT", 10,
                    "legacy 2G radio technology observed; downgrade context matters",
                    {"rat": rat},
                    "Legacy radio technology was reported; availability varies by operator and region.",
                )
            if encryption in {"NONE", "A5/0", "CLEAR", "UNKNOWN"}:
                record(
                    "CELL-SECURITY-METADATA", 15,
                    "security/encryption metadata is absent, unknown, or indicates clear radio",
                    {"encryption": encryption},
                    "Scanner metadata reports absent, unknown, or clear encryption status; validate what the adapter actually measures.",
                )

            if obs.rssi_dbm is not None and obs.rssi_dbm >= -45:
                record(
                    "CELL-STRONG-SIGNAL", 5,
                    "unusually strong received signal; proximity alone is not proof",
                    {"rssi_dbm": obs.rssi_dbm, "threshold_dbm": -45},
                    "Received signal exceeded the heuristic threshold; proximity, antenna gain, and propagation affect RSSI.",
                )

            if m.get("operator_name") in (None, ""):
                record(
                    "CELL-MISSING-OPERATOR", 3,
                    "operator name missing from scanner metadata",
                    {"operator_name": m.get("operator_name")},
                    "The adapter supplied no operator name; this may be a metadata or permission limitation.",
                )

            score = min(score, 100)
            if score >= 15:
                findings.append({
                    "sensor_id": sensor_id,
                    "timestamp": obs.timestamp.isoformat(),
                    "source_id": obs.source_id,
                    "classification": "cellular_infrastructure",
                    "risk_score": score,
                    "level": _level(score),
                    "cell_identity": list(identity) if identity else None,
                    "rat": rat or None,
                    "reasons": reasons,
                    "evidence": evidence,
                    "confidence": "low",
                    "confidence_explanation": (
                        "Confidence remains low because these indicators are derived from "
                        "scanner-supplied metadata and can have benign explanations. "
                        "Corroborate independently before drawing conclusions."
                    ),
                    "score_semantics": (
                        "risk_score is a weighted triage heuristic, not a probability, "
                        "likelihood, or calibrated measure of malicious activity."
                    ),
                    "caveat": "Heuristic only. Verify against trusted operator data; this is not proof of an IMSI catcher.",
                })
    return findings


def _level(score: int) -> str:
    if score >= 60:
        return "high"
    if score >= 30:
        return "medium"
    return "low"


def mobility_summary(observations: Iterable[Observation]) -> list[dict[str, Any]]:
    """Estimate apparent mobility from repeated sensor-position/RSSI samples.

    Position deltas describe sensor movement, not emitter movement. Emitter motion
    is only labeled as a candidate when bearings are available and vary over time;
    RSSI-only changes are explicitly treated as inconclusive.
    """
    grouped: dict[tuple[str, str], list[Observation]] = defaultdict(list)
    for obs in observations:
        grouped[(obs.sensor_id, obs.source_id)].append(obs)

    results = []
    for (sensor_id, source_id), items in grouped.items():
        items.sort(key=lambda o: o.timestamp)
        if len(items) < 2:
            continue
        bearings = [o.bearing_deg for o in items if o.bearing_deg is not None]
        rssis = [o.rssi_dbm for o in items if o.rssi_dbm is not None]
        sensor_positions = [
            (o.latitude, o.longitude) for o in items
            if o.latitude is not None and o.longitude is not None
        ]
        bearing_span = _angular_span(bearings) if len(bearings) >= 2 else None
        rssi_span = max(rssis) - min(rssis) if len(rssis) >= 2 else None
        sensor_moved = False
        if len(sensor_positions) >= 2:
            sensor_moved = hypot(
                sensor_positions[-1][0] - sensor_positions[0][0],
                sensor_positions[-1][1] - sensor_positions[0][1],
            ) > 0.0001

        if bearing_span is not None and bearing_span >= 20 and not sensor_moved:
            motion = "possible_moving_emitter"
            confidence = "low"
            explanation = "bearing changed while sensor coordinates remained stable; multipath can mimic motion"
        elif sensor_moved:
            motion = "inconclusive_sensor_or_emitter_motion"
            confidence = "low"
            explanation = "sensor position changed; emitter motion cannot be isolated from this data"
        elif rssi_span is not None and rssi_span >= 15:
            motion = "inconclusive_signal_variation"
            confidence = "low"
            explanation = "RSSI varied; obstruction, fading, antenna orientation, or motion may explain it"
        else:
            motion = "no_motion_evidence"
            confidence = "low"
            explanation = "insufficient directional evidence to infer movement"

        results.append({
            "sensor_id": sensor_id,
            "source_id": source_id,
            "samples": len(items),
            "motion": motion,
            "confidence": confidence,
            "bearing_span_deg": round(bearing_span, 1) if bearing_span is not None else None,
            "rssi_span_db": round(rssi_span, 1) if rssi_span is not None else None,
            "explanation": explanation,
        })
    return results


def _angular_span(values: list[float]) -> float:
    normalized = sorted(v % 360 for v in values)
    if len(normalized) < 2:
        return 0.0
    gaps = [normalized[i + 1] - normalized[i] for i in range(len(normalized) - 1)]
    gaps.append(normalized[0] + 360 - normalized[-1])
    return 360 - max(gaps)


def build_report(observations: list[Observation]) -> dict[str, Any]:
    counts: dict[str, int] = defaultdict(int)
    for obs in observations:
        counts[classify(obs)] += 1
    return {
        "summary": {
            "observation_count": len(observations),
            "classification_counts": dict(sorted(counts.items())),
            "mode": "passive_metadata_analysis",
        },
        "cellular_findings": analyze_cellular(observations),
        "mobility": mobility_summary(observations),
        "observations": [
            {
                **asdict(o),
                "timestamp": o.timestamp.isoformat(),
                "classification": classify(o),
            }
            for o in observations
        ],
        "disclaimer": "Findings are heuristic. No result proves a fake tower, vehicle, or malicious activity.",
    }
