# GEE — Passive RF Observatory

GEE is a receive-only analysis toolkit for organizing nearby radio observations and flagging unusual cellular-network behavior. It is designed for lawful defensive monitoring and research.

## Safety boundary

- **Receive-only:** this project does not transmit, jam, impersonate, probe, flood, or deauthenticate devices or networks.
- **Metadata only:** do not collect message contents, call contents, subscriber identifiers, or application payloads.
- **No certainty claims:** an anomaly score is a lead for investigation, not proof of an IMSI catcher or malicious operator.
- **Privacy:** avoid retaining raw device addresses. Use rotating pseudonyms at the sensor edge where possible.

## Current capabilities

- Normalize observations from external, receive-only scanners using a documented JSONL schema.
- Classify cellular infrastructure, cellular handsets (when explicitly identified by a trusted scanner), Wi-Fi access points, Bluetooth devices, and unknown RF emitters.
- Flag cellular observations with suspicious combinations such as unexpected network identity changes, unusually strong cells, missing/weak security metadata, unexpected location-area changes, and abrupt cell identity churn.
- Correlate time-series observations to estimate whether a signal source is stationary or moving. This is a heuristic, not a vehicle identification system.
- Produce JSON reports and human-readable summaries.

## Android live observatory design

The proposed Android architecture uses multiple independent receiver adapters (cellular metadata, Wi-Fi, Bluetooth LE, and optional USB-OTG SDR) feeding one normalized observation pipeline and a local Room/SQLite evidence store. Evidence remains on-device; the Android design has no automatic export or cloud upload. A **Clear Records** action requires explicit confirmation before transactional deletion.

See [docs/ANDROID_LIVE_OBSERVATORY_DESIGN.md](docs/ANDROID_LIVE_OBSERVATORY_DESIGN.md) for the proposed architecture, location semantics, privacy constraints, and implementation sequence. This is a design document, not an implemented or field-verified feature.

## Install

```bash
python -m pip install -e ".[dev]"
```

## Analyze a capture

```bash
gee analyze examples/sample_observations.jsonl --json-out report.json
```

Input is one JSON object per line. See [docs/OBSERVATION_SCHEMA.md](docs/OBSERVATION_SCHEMA.md).

## Important limitations

A passive receiver generally cannot prove that a tower is genuine from signal strength or broadcast metadata alone. Stronger evidence requires independently trusted operator/network data, repeat observations, and corroboration. GPS/RSSI movement estimates are affected by multipath, antenna orientation, terrain, and sensor movement.

GEE currently analyzes imported metadata; it does not configure SDR hardware or perform live cellular protocol decoding. Add hardware adapters only if they remain receive-only, avoid subscriber/payload collection, and comply with local law.

## Development

```bash
pytest
```
