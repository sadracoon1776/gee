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
