# Receive-only ingestion interface

The Python package exposes incremental iterators for receive-only scanner data:

- `gee_rf.ingest.iter_jsonl(lines)` reads newline-delimited JSON observations.
- `gee_rf.ingest.iter_android_csv(lines)` imports Cellular Guardian scan-history CSV.

- It yields one normalized `Observation` at a time rather than requiring the
  ingestion adapter itself to build a list.
- Blank lines and lines beginning with `#` are ignored.
- Malformed JSON, non-object records, and schema validation errors include the
  one-based source line number.
- The iterator accepts any text-line iterable, including an open file or stdin.
  It does not open sockets, control scanner hardware, initiate connections, or
  transmit RF/network traffic.

The existing `gee analyze` command still materializes the observations before
analysis because the current anomaly and mobility algorithms compare records
across a complete input set. The iterator is the adapter-facing foundation for
a later bounded-buffer or local-database analysis pipeline; it does not yet
make whole-report analysis constant-memory.

The Android adapter validates the exported column header, requires timezone-aware
scan timestamps and explicit `true`/`false` registration values, and maps radio,
cell identity, channel and signal fields into cellular `Observation` records. It
uses a stable local sensor label and does not infer device/subscriber identities.

Use `gee ingest capture.csv --format android-csv --db observations.sqlite3` to
import an Android export. JSONL remains the default format.

See [OBSERVATION_SCHEMA.md](OBSERVATION_SCHEMA.md) for the normalized record schema.


## Cellular Guardian CSV semantics

The Android CSV format includes the original scan time plus the modem observation
time, cell-data age, scan source, and a typed signal measurement. Signal values
must not be treated as interchangeable across radio technologies: GSM exports
RSSI, LTE exports RSRP, NR exports SS-RSRP, and WCDMA exports RSCP. Only RSSI is
mapped to the generic `rssi_dbm` field used by signal-strength heuristics.
Other measurements remain in metadata as `signal_value_dbm` plus
`signal_measurement_type`.

Older CSV exports did not include the typed fields and labeled every Android
`getDbm()` value as `signal_dbm`. During import, legacy values are treated as
RSSI only for GSM; other RAT values are retained as typed values and excluded
from generic RSSI calculations. The importer rejects rows with missing or extra
fields, duplicate headers, invalid timestamps, and invalid registration flags.
UTF-8 BOMs are accepted.

Cellular source identifiers are pseudonymized during import. Shareable detailed
reports pseudonymize sensor/source IDs, omit precise cell identity and sensor
coordinates, and redact identifier-bearing metadata. Raw captures and local
SQLite data remain the user's responsibility to protect.
