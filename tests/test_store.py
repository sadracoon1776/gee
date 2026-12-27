from datetime import datetime, timezone
import sqlite3

import pytest

from gee_rf.analyzer import Observation
from gee_rf.store import ObservationStore


def obs(second, technology="wifi", metadata=None):
    return Observation(
        timestamp=datetime(2026, 12, 26, 12, 0, second, tzinfo=timezone.utc),
        sensor_id="sensor-1",
        source_id=f"source-{second}",
        technology=technology,
        rssi_dbm=-55.5,
        latitude=44.3,
        longitude=-78.3,
        bearing_deg=120.0,
        metadata=metadata or {"channel": 6},
    )


def test_store_round_trips_observations_and_counts():
    with ObservationStore(":memory:") as store:
        assert store.add_many(iter([obs(0), obs(1, "bluetooth")])) == 2
        assert store.count() == 2
        result = list(store.iter_observations())
        assert result[0].timestamp == obs(0).timestamp
        assert result[0].metadata == {"channel": 6}
        assert result[1].technology == "bluetooth"


def test_store_filters_by_technology_and_limit():
    with ObservationStore(":memory:") as store:
        store.add_many([obs(0), obs(1, "bluetooth"), obs(2)])
        result = list(store.iter_observations(technology="wifi", limit=1))
        assert len(result) == 1
        assert result[0].source_id == "source-0"


def test_store_rejects_negative_limit():
    with ObservationStore(":memory:") as store:
        with pytest.raises(ValueError, match="limit must be non-negative"):
            list(store.iter_observations(limit=-1))

def test_window_summaries_bucket_and_aggregate_without_identifiers():
    with ObservationStore(":memory:") as store:
        store.add_many([
            obs(0, "wifi"),
            obs(1, "wifi"),
            obs(59, "bluetooth"),
        ])
        # A separate minute is created using a timestamp at the next boundary.
        next_minute = obs(0, "wifi")
        next_minute.timestamp = datetime(2026, 12, 26, 12, 1, 0, tzinfo=timezone.utc)
        next_minute.rssi_dbm = None
        store.add_many([next_minute])

        rows = list(store.iter_window_summaries(60))
        assert len(rows) == 3
        wifi_first = next(
            row for row in rows
            if row["window_start"] == "2026-12-26T12:00:00+00:00"
            and row["technology"] == "wifi"
        )
        assert wifi_first["observation_count"] == 2
        assert wifi_first["observations_with_rssi"] == 2
        assert wifi_first["mean_rssi_dbm"] == -55.5
        assert wifi_first["sensor_count"] == 1
        assert "source_id" not in wifi_first
        assert "sensor_id" not in wifi_first


def test_window_summaries_apply_time_and_technology_filters():
    with ObservationStore(":memory:") as store:
        store.add_many([obs(0, "wifi"), obs(1, "bluetooth"), obs(2, "wifi")])
        rows = list(store.iter_window_summaries(
            60,
            since=datetime(2026, 12, 26, 12, 0, 1, tzinfo=timezone.utc),
            technology="wifi",
        ))
        assert len(rows) == 1
        assert rows[0]["observation_count"] == 1


@pytest.mark.parametrize("window", [0, -1, 1.5, True])
def test_window_summaries_reject_invalid_window_size(window):
    with ObservationStore(":memory:") as store:
        with pytest.raises(ValueError, match="window_seconds"):
            list(store.iter_window_summaries(window))


def test_window_summaries_empty_store_returns_no_rows():
    with ObservationStore(":memory:") as store:
        assert list(store.iter_window_summaries(60)) == []



def test_window_summaries_floor_negative_unix_epochs():
    with ObservationStore(":memory:") as store:
        before_epoch = obs(0)
        before_epoch.timestamp = datetime(1969, 12, 31, 23, 59, 30, tzinfo=timezone.utc)
        boundary = obs(1)
        boundary.timestamp = datetime(1969, 12, 31, 23, 59, 0, tzinfo=timezone.utc)
        earlier = obs(2)
        earlier.timestamp = datetime(1969, 12, 31, 23, 58, 59, tzinfo=timezone.utc)
        store.add_many([before_epoch, boundary, earlier])

        rows = list(store.iter_window_summaries(60))
        assert [(row["window_start"], row["observation_count"]) for row in rows] == [
            ("1969-12-31T23:58:00+00:00", 1),
            ("1969-12-31T23:59:00+00:00", 2),
        ]


def test_add_many_rolls_back_entire_batch_when_iterator_fails():
    def broken_batch():
        yield obs(0)
        raise RuntimeError("capture stream failed")

    with ObservationStore(":memory:") as store:
        with pytest.raises(RuntimeError, match="capture stream failed"):
            store.add_many(broken_batch())
        assert store.count() == 0


def test_add_many_rejects_naive_timestamps_without_local_timezone_guessing():
    invalid = obs(0)
    invalid.timestamp = datetime(2026, 12, 26, 12, 0, 0)

    with ObservationStore(":memory:") as store:
        with pytest.raises(ValueError, match="timezone"):
            store.add_many([invalid])
        assert store.count() == 0


def test_reimporting_exact_observations_is_idempotent():
    original = obs(0, metadata={"channel": 6, "band": "2.4GHz"})
    reordered = obs(0, metadata={"band": "2.4GHz", "channel": 6})
    with ObservationStore(":memory:") as store:
        assert store.add_many([original]) == 1
        assert store.add_many([reordered]) == 0
        assert store.count() == 1


def test_distinct_observation_timestamps_are_not_deduplicated():
    first = obs(0)
    second = obs(0)
    second.timestamp = datetime(2026, 12, 26, 12, 0, 1, tzinfo=timezone.utc)
    with ObservationStore(":memory:") as store:
        assert store.add_many([first, second]) == 2
        assert store.count() == 2


def test_reimport_deduplication_includes_measurement_values():
    first = obs(0)
    second = obs(0)
    second.rssi_dbm = -61.0
    with ObservationStore(":memory:") as store:
        assert store.add_many([first, second]) == 2
        assert store.count() == 2


def test_existing_database_is_upgraded_and_exact_reimport_is_skipped(tmp_path):
    db_path = tmp_path / "legacy.sqlite3"
    original = obs(0)
    metadata_json = '{"channel":6}'
    with sqlite3.connect(db_path) as connection:
        connection.execute(
            """CREATE TABLE observations (
                id INTEGER PRIMARY KEY,
                timestamp TEXT NOT NULL,
                sensor_id TEXT NOT NULL,
                source_id TEXT NOT NULL,
                technology TEXT NOT NULL,
                rssi_dbm REAL,
                latitude REAL,
                longitude REAL,
                bearing_deg REAL,
                metadata_json TEXT NOT NULL
            )"""
        )
        connection.execute(
            """INSERT INTO observations
            (timestamp, sensor_id, source_id, technology, rssi_dbm,
             latitude, longitude, bearing_deg, metadata_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                original.timestamp.isoformat(), original.sensor_id, original.source_id,
                original.technology, original.rssi_dbm, original.latitude,
                original.longitude, original.bearing_deg, metadata_json,
            ),
        )

    with ObservationStore(db_path) as store:
        assert store.count() == 1
        assert store.add_many([original]) == 0
        assert store.count() == 1


def test_integrity_check_reports_ok():
    with ObservationStore(":memory:") as store:
        store.add_many([obs(0)])
        assert store.integrity_check() == ("ok",)


def test_online_backup_restores_all_observations(tmp_path):
    db_path = tmp_path / "source.sqlite3"
    backup_path = tmp_path / "backup.sqlite3"
    with ObservationStore(db_path) as store:
        store.add_many([obs(0), obs(1, "bluetooth")])
        assert store.backup(backup_path) == backup_path
        assert backup_path.exists()
        assert store.integrity_check() == ("ok",)
    with ObservationStore(backup_path) as restored:
        assert restored.integrity_check() == ("ok",)
        assert restored.count() == 2
        assert [item.technology for item in restored.iter_observations()] == [
            "wifi", "bluetooth"
        ]


def test_backup_refuses_to_overwrite_existing_destination(tmp_path):
    db_path = tmp_path / "source.sqlite3"
    backup_path = tmp_path / "existing.sqlite3"
    backup_path.write_text("keep me", encoding="utf-8")
    with ObservationStore(db_path) as store:
        with pytest.raises(FileExistsError, match="already exists"):
            store.backup(backup_path)
    assert backup_path.read_text(encoding="utf-8") == "keep me"


def test_retention_preview_does_not_delete_and_prune_requires_confirmation():
    with ObservationStore(":memory:") as store:
        store.add_many([obs(0), obs(1), obs(2)])
        cutoff = datetime(2026, 12, 26, 12, 0, 2, tzinfo=timezone.utc)
        assert store.retention_preview(cutoff) == 2
        assert store.count() == 3
        with pytest.raises(ValueError, match="confirm=True"):
            store.prune_before(cutoff)
        assert store.count() == 3
        assert store.prune_before(cutoff, confirm=True) == 2
        assert store.count() == 1
        assert list(store.iter_observations())[0].source_id == "source-2"


def test_retention_rejects_naive_cutoff_without_deleting():
    with ObservationStore(":memory:") as store:
        store.add_many([obs(0)])
        with pytest.raises(ValueError, match="timezone"):
            store.retention_preview(datetime(2026, 12, 26, 12, 0, 1))
        assert store.count() == 1
