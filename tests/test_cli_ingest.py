from datetime import datetime, timezone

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
