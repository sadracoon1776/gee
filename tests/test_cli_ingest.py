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



def test_ingest_cli_imports_android_csv_into_local_store(tmp_path, capsys):
    source = tmp_path / "cellular-history.csv"
    database = tmp_path / "observations.sqlite3"
    source.write_text(
        "scan_time,radio_type,registered,plmn,cell_id,area_code,pci,channel,signal_dbm,signal_level\n"
        '"2026-12-26T12:00:00-0500","LTE",true,"302-720","12345","77","10","66586",-83,3\n'
        '"2026-12-26T12:00:01-0500","NR (5G)",false,"302-720","67890","77","20","635334",-91,2\n',
        encoding="utf-8",
    )

    assert main([
        "ingest", str(source), "--format", "android-csv", "--db", str(database)
    ]) == 0
    assert '"inserted_observations": 2' in capsys.readouterr().out

    with ObservationStore(database) as store:
        rows = list(store.iter_observations(technology="cellular"))
    assert len(rows) == 2
    assert rows[0].source_id.startswith("android-cell-")
    assert rows[0].metadata["registered"] is True
    assert rows[1].metadata["rat"] == "NR (5G)"



def test_analyze_cli_prints_privacy_safe_timeline_and_cellular_evidence(tmp_path, capsys):
    source = tmp_path / "capture.jsonl"
    source.write_text(
        '{"timestamp":"2026-12-26T12:00:01Z","sensor_id":"private-sensor",'
        '"source_id":"private-source","technology":"cellular","rssi_dbm":-40,'
        '"metadata":{"rat":"GSM","encryption":"NONE","mcc":"302",'
        '"mnc":"720","tac":"77","cell_id":"secret-cell"}}\n'
        '{"timestamp":"2026-12-26T12:00:00Z","sensor_id":"private-sensor",'
        '"source_id":"wifi-source","technology":"wifi","rssi_dbm":-60}\n',
        encoding="utf-8",
    )

    assert main(["analyze", str(source), "--timeline-limit", "1"]) == 0
    output = capsys.readouterr().out
    assert "EVENT TIMELINE (1/2 events; 1 older events omitted)" in output
    assert "CELL-LEGACY-RAT" in output
    assert "CELL-SECURITY-METADATA" in output
    assert "secret-cell" not in output
    assert "private-sensor" not in output
    assert "private-source" not in output


def test_analyze_cli_rejects_nonpositive_timeline_limit(tmp_path, capsys):
    source = tmp_path / "capture.jsonl"
    source.write_text("", encoding="utf-8")
    assert main(["analyze", str(source), "--timeline-limit", "0"]) == 2
    assert "timeline_limit" in capsys.readouterr().err



def test_analyze_cli_writes_self_contained_html_report(tmp_path, capsys):
    source = tmp_path / "capture.jsonl"
    output = tmp_path / "report.html"
    source.write_text(
        '{"timestamp":"2026-12-26T12:00:00Z","sensor_id":"private-sensor",'
        '"source_id":"private-source","technology":"cellular","rssi_dbm":-60,'
        '"metadata":{"mcc":"302","mnc":"720","tac":"77","cell_id":"secret-cell"}}\n',
        encoding="utf-8",
    )
    assert main(["analyze", str(source), "--html-out", str(output)]) == 0
    rendered = output.read_text(encoding="utf-8")
    assert "<!doctype html>" in rendered
    assert "Event timeline" in rendered
    assert "secret-cell" not in rendered
    assert "private-sensor" not in rendered
    assert "HTML report written" in capsys.readouterr().out


def test_analyze_cli_blocks_export_when_report_validation_fails(tmp_path, capsys, monkeypatch):
    import gee_rf.cli as cli

    source = tmp_path / "capture.jsonl"
    output = tmp_path / "report.json"
    source.write_text(
        '{"timestamp":"2026-12-26T12:00:00Z","sensor_id":"s1",'
        '"source_id":"p1","technology":"wifi"}\n',
        encoding="utf-8",
    )
    original = cli.build_detailed_report

    def corrupted(*args, **kwargs):
        report = original(*args, **kwargs)
        report["event_timeline"]["included_event_count"] = 999
        return report

    monkeypatch.setattr(cli, "build_detailed_report", corrupted)
    assert cli.main(["analyze", str(source), "--json-out", str(output)]) == 2
    assert not output.exists()
    assert "COUNT-TIMELINE-INCLUDED" in capsys.readouterr().err
