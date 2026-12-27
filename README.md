# GEE — Passive RF Observatory

GEE is a receive-only analysis toolkit for organizing nearby radio observations and flagging unusual cellular-network behavior. It is designed for lawful defensive monitoring and research.

## Safety boundary

- **Receive-only acquisition:** GEE does not generate RF/network traffic, jam, impersonate, probe, flood, or deauthenticate devices or networks. Continuous acquisition belongs in supported, lawful receive-only scanner adapters.
- **Metadata only:** do not collect message contents, call contents, subscriber identifiers, or application payloads.
- **No certainty claims:** an anomaly score is a lead for investigation, not proof of an IMSI catcher or malicious operator.
- **Privacy:** avoid retaining raw device addresses. Use rotating pseudonyms at the sensor edge where possible. Exported analysis reports redact common endpoint and subscriber identifier fields by default.

## Current capabilities

- Normalize observations from external, receive-only scanners using a documented JSONL schema.
- Incrementally parse JSONL input and report malformed record line numbers.
- Persist observations locally in an indexed SQLite database using the standard library. The ingestion command consumes the input iterator directly, without first loading the full capture into RAM.
- Retrieve stored observations in timestamp order with time-range, technology, and row-limit filters.
- Aggregate stored observations directly in SQLite into UTC time windows, with per-technology counts, sensor counts, and RSSI statistics; aggregate output excludes sensor/source identifiers and raw metadata.
- Classify cellular infrastructure, cellular handsets (when explicitly identified by a trusted scanner), Wi-Fi access points, Bluetooth devices, and unknown RF emitters.
- Flag cellular observations with suspicious combinations such as unexpected network identity changes, unusually strong cells, missing/weak security metadata, unexpected location-area changes, and abrupt cell identity churn. Each finding includes stable rule IDs, weighted score contributions, the observed values, benign alternative explanations, and an explicitly low confidence label. The score is a triage heuristic, not a probability.
- Correlate time-series observations to estimate whether a signal source is stationary or moving. This is a heuristic, not a vehicle identification system.
- Correlate repeated cellular observations with report-local group labels, persistence duration, observation counts, distinct sensor-label counts, and signal variation; raw cell identities are used only in memory and never exported. Correlation requires complete identity fields and is explicitly not proof of independent receivers or emitter authenticity.\n- Export self-contained, print-friendly HTML investigation reports with escaped content via `--html-out`; validate report structure, cross-section counts, timeline ordering, pseudonyms, and known sensitive fields before JSON or HTML export.
- Print a readable, bounded event timeline from `gee analyze` (default 50 events, configurable with `--timeline-limit`) and include the same privacy-safe timeline in detailed JSON reports.
- Produce bounded chronological event timelines with pseudonymized sensor/source labels, signal measurements, and compact linked cellular finding summaries; timelines retain the most recent events when capped and omit raw cell identity and scanner metadata.
- Produce detailed JSON reports with a report-level corroboration assessment that places cellular rule findings, data-quality conditions, timeline conditions, and repeated-identity persistence side by side. It explicitly avoids causal joins, independent-receiver claims, and combined risk scores. Reports also include traceable data-quality and timeline evidence (stable rule IDs, measured counts, thresholds, explanations, and qualified confidence labels), observation time range, sample interval and average observation rate, per-technology and per-sensor counts, signal-strength statistics, metadata-field coverage, explicit freshness/completeness checks (stale/future timestamps, missing signal/source/sensor fields, partial coordinates), per-sensor/source temporal checks (duplicate capture times, out-of-order records, sampling gaps, and cadence variation), cellular findings, and mobility assessments.
- Redact common endpoint identifiers (including MAC/BSSID, IP/host, SSID, subscriber/device IDs, and personal device names) from report metadata by default. This is key-name based; inspect exports before sharing because identifiers embedded in arbitrary free text cannot be reliably detected.

The reported observation rate is a rate of scanner-supplied records, **not** RF airtime, network throughput, or transmitted packets. GEE deliberately does not add a traffic generator: that would change the receive-only purpose and safety boundary of this project.

## Android live observatory design

The proposed Android architecture uses multiple independent receiver adapters (cellular metadata, Wi-Fi, Bluetooth LE, and optional USB-OTG SDR) feeding one normalized observation pipeline and a local Room/SQLite evidence store. Evidence remains on-device; the Android design has no automatic export or cloud upload. A **Clear Records** action requires explicit confirmation before transactional deletion.

See [docs/ANDROID_LIVE_OBSERVATORY_DESIGN.md](docs/ANDROID_LIVE_OBSERVATORY_DESIGN.md) for the proposed architecture, location semantics, privacy constraints, and implementation sequence. This is a design document, not an implemented or field-verified feature.

## Install

```bash
python -m pip install -e ".[dev]"
```

## Analyze a capture

```bash
gee analyze examples/sample_observations.jsonl --json-out report.json --html-out report.html
# Print at most 25 recent timeline events in the terminal:
gee analyze examples/sample_observations.jsonl --timeline-limit 25
```

## Stream a capture into the local database

```bash
gee ingest examples/sample_observations.jsonl --db observations.sqlite3
# Or read a scanner's JSONL output from standard input:
scanner-command | gee ingest - --db observations.sqlite3

# Aggregate the stored history without loading observations into Python:
gee summarize-db --db observations.sqlite3 --window-seconds 60
```

The database is local and contains timestamps, local sensor labels, pseudonymous source labels, optional sensor coordinates, and scanner metadata. Protect it as sensitive data. See [docs/LOCAL_STORE.md](docs/LOCAL_STORE.md) for the Python API and [docs/OBSERVATION_SCHEMA.md](docs/OBSERVATION_SCHEMA.md) for the input schema.

The JSON report is privacy-redacted by default; raw captures and local databases should remain access-controlled and be reviewed before sharing.

## Important limitations

A passive receiver generally cannot prove that a tower is genuine from signal strength or broadcast metadata alone. Stronger evidence requires independently trusted operator/network data, repeat observations, and corroboration. GPS/RSSI movement estimates are affected by multipath, antenna orientation, terrain, and sensor movement.

The SQLite ingestion path is incremental. The `summarize-db` command performs grouped time-window aggregation inside SQLite and does not load underlying observations into Python; it does collect the smaller aggregate result set for JSON output. The existing detailed report and anomaly-analysis functions still materialize their selected observations in memory.

GEE currently analyzes imported metadata; it does not configure SDR hardware or perform live cellular protocol decoding. Add hardware adapters only if they remain receive-only, avoid subscriber/payload collection, and comply with local law. Report metrics describe the observations supplied by the scanner; they do not establish emitter identity, RF throughput, or malicious intent.

## Development

```bash
pytest
```
