from datetime import datetime, timezone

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

