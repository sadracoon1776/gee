# Local observation store

GEE can persist receive-only scanner observations in a local SQLite database
using the standard-library `sqlite3` module.

```python
from gee_rf.ingest import iter_jsonl
from gee_rf.store import ObservationStore

with open("scanner.jsonl", encoding="utf-8") as source:
    with ObservationStore("observations.sqlite3") as store:
        inserted = store.add_many(iter_jsonl(source))
        print(f"Stored {inserted} observations")
```

`add_many` consumes an iterable within a transaction instead of first building
a list. `iter_observations` yields records in timestamp order and supports
`since`, `until`, `technology`, and `limit` filters. Timestamp, technology,
and sensor/source/time indexes support common historical queries.

The database is local. The store performs no network access, scanner control,
active probing, or transmission. Treat the database as sensitive: it contains
observation times, local sensor labels, pseudonymous source labels, location
fields, and scanner metadata. Keep it access-controlled and review exports.

This persistence layer makes ingestion bounded-memory; the existing aggregate
report and anomaly functions still require a selected observation set in memory.
A later streaming aggregation pass can remove that remaining limitation.
