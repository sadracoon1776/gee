"""Local SQLite persistence for receive-only observations."""
from __future__ import annotations

import hashlib
import json
import sqlite3
from collections.abc import Iterable, Iterator
from datetime import datetime, timezone
from pathlib import Path

from .analyzer import Observation


def _utc_iso(value: datetime) -> str:
    if value.tzinfo is None:
        raise ValueError("timestamps must include a timezone")
    return value.astimezone(timezone.utc).isoformat()


def _dedupe_key(timestamp, sensor_id, source_id, technology, rssi_dbm,
                latitude, longitude, bearing_deg, metadata_json):
    """Fingerprint the complete normalized observation, not just its identity."""
    payload = [
        timestamp, sensor_id, source_id, technology, rssi_dbm,
        latitude, longitude, bearing_deg, json.loads(metadata_json),
    ]
    canonical = json.dumps(payload, separators=(",", ":"), sort_keys=True, allow_nan=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class ObservationStore:
    """Append-only local observation store with indexed time-series retrieval.

    SQLite is used from the Python standard library. The database stays local;
    this class never opens sockets or controls a scanner.
    """

    def __init__(self, path: str | Path):
        raw_path = str(path)
        self.path = raw_path if raw_path == ":memory:" else str(Path(raw_path).expanduser())
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._connection = sqlite3.connect(self.path, timeout=30)
        self._connection.row_factory = sqlite3.Row
        self._connection.execute("PRAGMA busy_timeout = 30000")
        if self.path != ":memory:":
            self._connection.execute("PRAGMA journal_mode = WAL")
        self._connection.executescript("""
            CREATE TABLE IF NOT EXISTS observations (
                id INTEGER PRIMARY KEY,
                timestamp TEXT NOT NULL,
                sensor_id TEXT NOT NULL,
                source_id TEXT NOT NULL,
                technology TEXT NOT NULL,
                rssi_dbm REAL,
                latitude REAL,
                longitude REAL,
                bearing_deg REAL,
                metadata_json TEXT NOT NULL,
                dedupe_key TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_observations_timestamp
                ON observations(timestamp);
            CREATE INDEX IF NOT EXISTS idx_observations_technology_timestamp
                ON observations(technology, timestamp);
            CREATE INDEX IF NOT EXISTS idx_observations_sensor_source_timestamp
                ON observations(sensor_id, source_id, timestamp);
        """)
        columns = {
            row["name"]
            for row in self._connection.execute("PRAGMA table_info(observations)")
        }
        if "dedupe_key" not in columns:
            self._connection.execute("ALTER TABLE observations ADD COLUMN dedupe_key TEXT")

        # Backfill old databases once; keep historical rows and use a non-unique index.
        missing_keys = self._connection.execute(
            "SELECT id, timestamp, sensor_id, source_id, technology, rssi_dbm, "
            "latitude, longitude, bearing_deg, metadata_json "
            "FROM observations WHERE dedupe_key IS NULL"
        ).fetchall()
        for row in missing_keys:
            key = _dedupe_key(
                row["timestamp"], row["sensor_id"], row["source_id"],
                row["technology"], row["rssi_dbm"], row["latitude"],
                row["longitude"], row["bearing_deg"], row["metadata_json"],
            )
            self._connection.execute(
                "UPDATE observations SET dedupe_key = ? WHERE id = ?",
                (key, row["id"]),
            )
        self._connection.execute(
            "CREATE INDEX IF NOT EXISTS idx_observations_dedupe_key "
            "ON observations(dedupe_key)"
        )
        self._connection.commit()

    def close(self) -> None:
        self._connection.close()

    def __enter__(self) -> "ObservationStore":
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        self.close()

    def add_many(self, observations: Iterable[Observation]) -> int:
        """Append only new exact observations in one atomic transaction.

        The fingerprint includes timestamp, sensor/source labels, technology,
        measurements, coordinates, bearing, and canonical metadata. Re-importing
        the same capture is idempotent; distinct timestamps remain distinct.
        """
        inserted = 0
        with self._connection:
            for item in observations:
                timestamp = _utc_iso(item.timestamp)
                metadata_json = json.dumps(
                    item.metadata, separators=(",", ":"), sort_keys=True, allow_nan=False
                )
                values = (
                    timestamp, item.sensor_id, item.source_id, item.technology,
                    item.rssi_dbm, item.latitude, item.longitude, item.bearing_deg,
                    metadata_json,
                )
                key = _dedupe_key(*values)
                cursor = self._connection.execute(
                    """INSERT INTO observations
                    (timestamp, sensor_id, source_id, technology, rssi_dbm,
                     latitude, longitude, bearing_deg, metadata_json, dedupe_key)
                    SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                    WHERE NOT EXISTS (
                        SELECT 1 FROM observations WHERE dedupe_key = ?
                    )""",
                    (*values, key, key),
                )
                inserted += cursor.rowcount
        return inserted

    def iter_observations(
        self,
        *,
        since: datetime | None = None,
        until: datetime | None = None,
        technology: str | None = None,
        limit: int | None = None,
    ) -> Iterator[Observation]:
        """Yield observations in timestamp order, with optional bounded filters."""
        if limit is not None and limit < 0:
            raise ValueError("limit must be non-negative")
        clauses: list[str] = []
        params: list[object] = []
        if since is not None:
            clauses.append("timestamp >= ?")
            params.append(_utc_iso(since))
        if until is not None:
            clauses.append("timestamp <= ?")
            params.append(_utc_iso(until))
        if technology is not None:
            clauses.append("technology = ?")
            params.append(technology.lower())
        sql = "SELECT * FROM observations"
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY timestamp, id"
        if limit is not None:
            sql += " LIMIT ?"
            params.append(limit)

        cursor = self._connection.execute(sql, params)
        for row in cursor:
            yield Observation(
                timestamp=datetime.fromisoformat(row["timestamp"]),
                sensor_id=row["sensor_id"],
                source_id=row["source_id"],
                technology=row["technology"],
                rssi_dbm=row["rssi_dbm"],
                latitude=row["latitude"],
                longitude=row["longitude"],
                bearing_deg=row["bearing_deg"],
                metadata=json.loads(row["metadata_json"]),
            )

    def integrity_check(self) -> tuple[str, ...]:
        """Run SQLite's read-only structural integrity check."""
        rows = self._connection.execute("PRAGMA integrity_check").fetchall()
        return tuple(str(row[0]) for row in rows)

    def backup(self, destination: str | Path) -> Path:
        """Create a consistent SQLite backup using the online backup API."""
        target = Path(destination).expanduser()
        if self.path != ":memory:" and target.resolve() == Path(self.path).resolve():
            raise ValueError("backup destination must differ from the open database")
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.exists():
            raise FileExistsError(f"backup destination already exists: {target}")
        backup_connection = sqlite3.connect(str(target))
        try:
            self._connection.backup(backup_connection)
            result = tuple(str(row[0]) for row in backup_connection.execute(
                "PRAGMA integrity_check"
            ).fetchall())
            if result != ("ok",):
                raise sqlite3.DatabaseError(
                    "backup integrity check failed: " + "; ".join(result)
                )
        except Exception:
            backup_connection.close()
            target.unlink(missing_ok=True)
            raise
        backup_connection.close()
        return target

    def retention_preview(self, before: datetime) -> int:
        """Count records older than a timezone-aware cutoff without deleting."""
        cutoff = _utc_iso(before)
        row = self._connection.execute(
            "SELECT COUNT(*) AS total FROM observations WHERE timestamp < ?",
            (cutoff,),
        ).fetchone()
        return int(row["total"])

    def prune_before(self, before: datetime, *, confirm: bool = False) -> int:
        """Delete records older than cutoff only after explicit confirmation."""
        if not confirm:
            raise ValueError("retention deletion requires confirm=True")
        cutoff = _utc_iso(before)
        with self._connection:
            cursor = self._connection.execute(
                "DELETE FROM observations WHERE timestamp < ?", (cutoff,)
            )
        return int(cursor.rowcount)

    def count(self) -> int:
        row = self._connection.execute(
            "SELECT COUNT(*) AS total FROM observations"
        ).fetchone()
        return int(row["total"])

    def iter_window_summaries(
        self,
        window_seconds: int,
        *,
        since: datetime | None = None,
        until: datetime | None = None,
        technology: str | None = None,
    ) -> Iterator[dict[str, object]]:
        """Yield aggregate-only UTC time windows without materializing observations.

        Each row contains counts and RSSI summary statistics grouped by time
        window and technology. Sensor/source identifiers and raw metadata are
        deliberately excluded from the returned summaries.
        """
        if isinstance(window_seconds, bool) or not isinstance(window_seconds, int) or window_seconds <= 0:
            raise ValueError("window_seconds must be a positive integer")

        clauses: list[str] = []
        params: list[object] = []
        if since is not None:
            clauses.append("timestamp >= ?")
            params.append(_utc_iso(since))
        if until is not None:
            clauses.append("timestamp <= ?")
            params.append(_utc_iso(until))
        if technology is not None:
            normalized = technology.lower()
            if normalized not in {"cellular", "wifi", "bluetooth", "unknown"}:
                raise ValueError("technology must be cellular, wifi, bluetooth, or unknown")
            clauses.append("technology = ?")
            params.append(normalized)

        epoch_expr = "CAST(strftime('%s', timestamp) AS INTEGER)"
        # SQLite integer division truncates toward zero. Normalize the modulo
        # remainder first so negative epochs use mathematical floor buckets.
        bucket_expr = (
            f"((({epoch_expr} - (({epoch_expr} % ? + ?) % ?)) / ?) * ?)"
        )
        sql = f"""
            SELECT {bucket_expr} AS window_epoch,
                   technology,
                   COUNT(*) AS observation_count,
                   COUNT(rssi_dbm) AS observations_with_rssi,
                   MIN(rssi_dbm) AS min_rssi_dbm,
                   MAX(rssi_dbm) AS max_rssi_dbm,
                   AVG(rssi_dbm) AS mean_rssi_dbm,
                   COUNT(DISTINCT sensor_id) AS sensor_count
            FROM observations
        """
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " GROUP BY window_epoch, technology ORDER BY window_epoch, technology"

        query_params = [
            window_seconds, window_seconds, window_seconds,
            window_seconds, window_seconds, *params,
        ]
        for row in self._connection.execute(sql, query_params):
            epoch = int(row["window_epoch"])
            yield {
                "window_start": datetime.fromtimestamp(epoch, timezone.utc).isoformat(),
                "window_seconds": window_seconds,
                "technology": row["technology"],
                "observation_count": int(row["observation_count"]),
                "observations_with_rssi": int(row["observations_with_rssi"]),
                "min_rssi_dbm": round(row["min_rssi_dbm"], 1) if row["min_rssi_dbm"] is not None else None,
                "max_rssi_dbm": round(row["max_rssi_dbm"], 1) if row["max_rssi_dbm"] is not None else None,
                "mean_rssi_dbm": round(row["mean_rssi_dbm"], 1) if row["mean_rssi_dbm"] is not None else None,
                "sensor_count": int(row["sensor_count"]),
                "observations_per_second": round(row["observation_count"] / window_seconds, 3),
            }
