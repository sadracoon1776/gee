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
a list. It is idempotent for exact normalized observations: the fingerprint
includes timestamp, sensor/source labels, technology, signal measurement,
coordinates, bearing, and canonical metadata. Re-importing the same capture
therefore skips exact repeats, while a changed timestamp or measurement remains
a distinct observation. Existing databases are upgraded in place; historical
rows are preserved, including any duplicates already present. The returned
count is the number of newly inserted observations, not the number read.
`iter_observations` yields records in timestamp order and supports
`since`, `until`, `technology`, and `limit` filters. Timestamp, technology,
and sensor/source/time indexes support common historical queries.

For bounded-memory aggregate analysis, `iter_window_summaries(window_seconds)`
executes grouped SQL queries and yields UTC time-window summaries by technology.
Each row includes observation and sensor counts plus RSSI minimum, maximum,
and mean where available. It deliberately omits sensor/source identifiers and
raw metadata. Optional `since`, `until`, and `technology` filters are supported.

```bash
gee summarize-db --db observations.sqlite3 --window-seconds 60
gee summarize-db --db observations.sqlite3 --window-seconds 300 \\
  --since 2026-12-26T00:00:00Z --technology wifi
```

Window sizes must be positive whole seconds. Windows are aligned to UTC Unix
time boundaries; the reported rate is records per configured window, not RF
airtime or network throughput. The command currently collects the aggregate
rows for JSON serialization, but never loads the underlying observations into
Python memory.

The database is local. The store performs no network access, scanner control,
active probing, or transmission. Treat the database as sensitive: it contains
observation times, local sensor labels, pseudonymous source labels, location
fields, and scanner metadata. Keep it access-controlled and review exports.

This persistence layer makes ingestion bounded-memory; the existing aggregate
report and anomaly functions still require a selected observation set in memory.
A later streaming aggregation pass can remove that remaining limitation.


## Database maintenance

Check SQLite integrity without changing observations:

```bash
gee db-check --db observations.sqlite3
```

Create a consistent backup using SQLite's online backup API, including when
the source database is open in WAL mode. The destination must be a new path;
an existing backup is never silently overwritten:

```bash
gee db-backup --db observations.sqlite3 backups/observations-2026-12-26.sqlite3
```

Retention is opt-in. The default command is a read-only preview:

```bash
gee prune-db --db observations.sqlite3 --before 2026-01-01T00:00:00Z
```

Only add `--confirm` when you intentionally want those observations deleted:

```bash
gee prune-db --db observations.sqlite3 --before 2026-01-01T00:00:00Z --confirm
```

The cutoff is exclusive and must include a timezone. Pruning is transactional
and never runs implicitly during ingestion, analysis, or startup. Make and
verify a backup before an intentional retention deletion.


## Data-quality and freshness fields

Detailed reports include missing RSSI, unknown sensor/source labels, partial
coordinates, future-dated records, and records older than the freshness
threshold. The Python API accepts `assessed_at` and `stale_after_seconds`
so repeatable analyses can use a fixed clock. The default threshold is five
minutes relative to report generation time. Historical imports will naturally
be classified as stale; this is a data-age indicator, not a risk score or
evidence of malicious activity. A future-dated record may reflect a scanner
clock problem or timezone error and should be checked against the device clock.


## Temporal consistency checks

Detailed reports group records by sensor/source stream and report duplicate
capture timestamps, out-of-order transitions in the supplied record order,
sampling gaps, and interval cadence variation. The Python API accepts
`gap_threshold_seconds` (default 60; must be positive) to define a sampling
gap. Cadence variation is only evaluated for streams with at least three
intervals and is measured against that stream's median interval.

Independent sources are assessed separately, so simultaneous observations
from different sources are not counted as duplicates. Records are not changed
or reordered in storage. Out-of-order counts describe the input sequence;
sorted intervals are used only to summarize elapsed sampling cadence.
Scanner scheduling, operating-system throttling, device sleep, capture
batching, and import order can all explain gaps or irregular intervals.
These checks describe timeline quality and do not indicate malicious RF
activity.



## Auditable cellular findings

Cellular findings include an `evidence` list. Each entry has a stable
`rule_id`, score contribution, confidence label, observed scanner-supplied
value(s), and an interpretation describing both the signal and a benign
alternative explanation. The finding also includes a confidence explanation
and states explicitly that `risk_score` is a weighted triage heuristic—not a
probability or calibrated likelihood.

Confidence is intentionally capped at **low** for these metadata-only rules.
A larger score means more configured indicators were present; it does not
mean the system has established malicious intent. Validate the scanner adapter,
compare with trusted operator information, and seek independent corroboration.


## Traceable data-quality and timeline evidence

Detailed reports include an `evidence_assessment` section. Each non-zero
quality or temporal condition has a stable rule ID, category, measured count,
plain-language explanation, and relevant configured threshold. Zero-count
conditions are omitted. Confidence labels describe how directly the data
condition is measured: `high` means a direct count of supplied records,
while `moderate` marks the cadence-variation heuristic. These labels are
**not** confidence that a cell is fake or that an incident occurred. The
section's scope note states this limitation explicitly. The evidence summary
does not modify observations or expose raw sensor/source identifiers.



## Cross-observation cellular correlation

Detailed reports group cellular observations only when the scanner supplies a
complete network/location/cell identity tuple. Correlation is performed in
memory; raw identity values and stable hashes are never written to the report.
The report exposes only ephemeral labels such as `cell-group-001`, observation
counts, first/last seen timestamps, elapsed span, signal statistics, and the
count of distinct sensor labels. Groups are ordered deterministically within a
report, but labels cannot be joined across exports.

A group is called `persistent` only when it meets both configurable defaults:
at least three observations and at least 60 seconds between first and last
observation. Otherwise it is `transient_or_insufficient_history`. The API
accepts `correlation_min_observations` (minimum two) and
`correlation_persistent_after_seconds` (zero or greater). Cellular records
with incomplete identity are counted as skipped rather than merged using weak
attributes.

Distinct sensor labels are not verified independent receivers. Shared feeds,
duplicated captures, handovers, scanner errors, and ordinary network operation
can all produce repeated observations. Persistence and cross-sensor presence
are investigative context only, not evidence that a cell is fake or malicious.



## Report-level corroboration assessment

Detailed reports include `corroboration_assessment`, a report-level summary
that places cellular finding counts and rule-evidence counts alongside measured
data-quality conditions, timeline conditions, and repeated-identity persistence
groups. It also counts groups with more than one distinct sensor label.

This is deliberately a side-by-side assessment, not a causal join: exported
cell identities are redacted, and the report does not claim that a timeline or
quality condition belongs to a particular cell finding. It does not calculate
a combined risk score. Persistence is repeated scanner-reported identity, not
proof of authenticity; distinct sensor labels are not verified independent
receivers. Cellular rule confidence remains low, and data-quality/timeline
conditions describe the capture rather than malicious intent.



## Privacy-safe event timeline

Detailed JSON reports include `event_timeline`, a chronological list of
normalized observations. Each event contains its capture timestamp, technology,
per-report sensor/source pseudonyms, and optional signal measurement. If a
cellular rule finding matches that observation's sensor and timestamp, the event
includes a compact summary with rule IDs, level, triage score, and explanation.

The timeline does not include raw scanner metadata, cell identity, precise
coordinates, or original sensor/source identifiers. The default limit is 1,000
events; when exceeded, the most recent events are retained and the report
states how many older events were omitted. Set `timeline_limit` when calling
`build_detailed_report` to change the cap. The original capture remains the
source of truth for omitted events.



### Human-readable CLI timeline

`gee analyze` prints a chronological event timeline after its summary and
cellular findings. Each line shows UTC capture time, technology, available
signal measurement, and per-report pseudonymized sensor/source labels.
Cellular finding lines beneath an event show its rule IDs, triage level, score,
and short explanation.

The terminal timeline defaults to the 50 most recent events. Use
`--timeline-limit N` to change the cap. A non-positive limit is rejected.
The JSON report continues to use its own configurable `timeline_limit`
(default 1,000). Neither view prints raw cell identity or scanner metadata.



## Standalone HTML investigation reports

Use `gee analyze capture.jsonl --html-out report.html` to create a
self-contained HTML report that can be opened locally or printed to PDF from a
browser. It includes an overview, technology counts, cellular findings and
rule evidence, data-quality/timeline conditions, report-level corroboration
limitations, the bounded event timeline, and privacy warnings. No external
fonts, scripts, stylesheets, images, or network requests are required.

The renderer HTML-escapes all report values before insertion. The report uses
the same privacy-redacted data model as JSON output: it does not intentionally
include raw cell identity, precise coordinates, or original sensor/source
identifiers. Redaction remains key-name based, so inspect free text before
sharing. HTML export is opt-in and does not replace the original capture or
JSON report.


## Automated report validation

Every detailed report is validated before JSON or HTML export. Validation checks
observation/timeline totals, bounded timeline arithmetic and chronology, evidence
and correlation list counts, corroboration totals, report-local pseudonym formats,
and non-null values under metadata field names designated for redaction. A
validation error stops the command before either report file is written.

The privacy check detects known sensitive field names and malformed pseudonym
fields, but cannot reliably detect identifiers embedded in arbitrary free text.
Review free-text fields before sharing reports.


## Bounded JSONL ingestion

JSONL ingestion applies conservative defaults before observations enter analysis or
SQLite: a 1 MiB maximum line, nesting depth 16, 10,000 parsed JSON nodes, 16 KiB
maximum string/key size, and 100,000 records. Non-finite JSON numbers (including
overflowed exponent values) are rejected. The `gee ingest` and `gee analyze`
commands expose `--max-records`; the iterator also accepts explicit limits for
applications and tests. Limit violations include the source line number and abort
the import transaction, so a partially parsed capture is not committed.
