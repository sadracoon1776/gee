from datetime import datetime, timedelta, timezone

from gee_rf.analyzer import Observation
from gee_rf.cli import main
from gee_rf.store import ObservationStore


def test_ingest_cli_streams_jsonl_into_sqlite(tmp_path, capsys):
    source = tmp_path / "observations.jsonl"
    database = tmp_path / "observations.sqlite3"
    source.write_text(
        '{"timestamp":"2026-12-26T12:00:00Z","sensor_id":"s1",'
        '"source_id":"p1","technology":"wifi","metadata":{"channel":6}}\n'
        '{"timestamp":"2026-12-26T12:00:01Z","sensor_id":"s1",'
        '"source_id":"p2","technology":"bluetooth"}\n',
        encoding="utf-8",
    )

    assert main(["ingest", str(source), "--db", str(database)]) == 0
    output = capsys.readouterr().out
    assert '"inserted_observations": 2' in output
    with ObservationStore(database) as store:
        assert store.count() == 2
        assert len(list(store.iter_observations(technology="wifi"))) == 1


def test_ingest_cli_reports_malformed_line(tmp_path, capsys):
    source = tmp_path / "broken.jsonl"
    database = tmp_path / "observations.sqlite3"
    source.write_text('{"timestamp":"bad"}\n', encoding="utf-8")

    assert main(["ingest", str(source), "--db", str(database)]) == 2
    assert "line 1:" in capsys.readouterr().err
    with ObservationStore(database) as store:
        assert store.count() == 0

def test_summarize_db_cli_emits_aggregate_windows(tmp_path, capsys):
    database = tmp_path / "observations.sqlite3"
    with ObservationStore(database) as store:
        store.add_many([
            Observation(
                timestamp=datetime(2026, 12, 26, 12, 0, 0, tzinfo=timezone.utc) + timedelta(seconds=second),
                sensor_id="sensor-private",
                source_id=f"source-private-{second}",
                technology="wifi",
                rssi_dbm=-60.0 + second,
                metadata={"device_name": "private"},
            )
            for second in (0, 1, 61)
        ])

    assert main(["summarize-db", "--db", str(database), "--window-seconds", "60"]) == 0
    output = capsys.readouterr().out
    assert '"window_count": 2' in output
    assert '"observation_count": 2' in output
    assert "sensor-private" not in output
    assert "source-private" not in output
    assert "device_name" not in output

