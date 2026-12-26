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
