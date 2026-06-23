from portmon.models import Alert, PortEntry, Snapshot
from portmon.storage import SQLiteStorage


def test_saves_and_loads_latest_snapshot(tmp_path) -> None:
    storage = SQLiteStorage(tmp_path / "portmon.db")
    entry = PortEntry(
        protocol="tcp",
        local_address="127.0.0.1",
        port=8000,
        pid=123,
        process_name="python",
        executable="/usr/bin/python",
    )

    saved = storage.save_snapshot(Snapshot(entries=[entry]), label="baseline")
    loaded = storage.latest_snapshot()

    assert saved.id is not None
    assert loaded is not None
    assert loaded.id == saved.id
    assert loaded.label == "baseline"
    assert loaded.entries[0].to_dict() == entry.to_dict()


def test_saves_and_lists_alerts(tmp_path) -> None:
    storage = SQLiteStorage(tmp_path / "portmon.db")
    entry = PortEntry(
        protocol="tcp",
        local_address="0.0.0.0",
        port=5432,
        pid=812,
        process_name="postgres",
        executable="/usr/bin/postgres",
    )
    snapshot = storage.save_snapshot(Snapshot(entries=[entry]), label="diff")
    alert = Alert(
        severity="HIGH",
        title="Sensitive service exposed",
        event_type="database_exposed",
        entry=entry,
        reason="PostgreSQL is listening on all interfaces.",
    )

    count = storage.save_alerts([alert], snapshot_id=snapshot.id)
    alerts = storage.list_alerts()

    assert count == 1
    assert len(alerts) == 1
    assert alerts[0].severity == "HIGH"
    assert alerts[0].entry is not None
    assert alerts[0].entry.port == 5432
