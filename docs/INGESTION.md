# Receive-only ingestion interface

The Python package exposes `gee_rf.ingest.iter_jsonl(lines)`, an incremental
iterator for newline-delimited JSON records from a receive-only scanner.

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

See [OBSERVATION_SCHEMA.md](OBSERVATION_SCHEMA.md) for the record schema.
