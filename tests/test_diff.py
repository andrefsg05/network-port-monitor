from portmon.alerts import parse_ignore_rules
from portmon.diff import compare_snapshots
from portmon.models import PortEntry, Snapshot


def entry(
    port: int,
    address: str = "127.0.0.1",
    process_name: str = "python",
    pid: int = 100,
    protocol: str = "tcp",
) -> PortEntry:
    return PortEntry(
        protocol=protocol,
        local_address=address,
        port=port,
        pid=pid,
        process_name=process_name,
        executable=f"/usr/bin/{process_name}",
    )


def test_detects_new_port() -> None:
    previous = Snapshot(entries=[])
    current = Snapshot(entries=[entry(8000)])

    alerts = compare_snapshots(previous, current, include_state_alerts=False)

    assert len(alerts) == 1
    assert alerts[0].event_type == "new_port"
    assert alerts[0].severity == "MEDIUM"


def test_detects_closed_port() -> None:
    previous = Snapshot(entries=[entry(5432, process_name="postgres")])
    current = Snapshot(entries=[])

    alerts = compare_snapshots(previous, current, include_state_alerts=False)

    assert len(alerts) == 1
    assert alerts[0].event_type == "port_closed"
    assert alerts[0].severity == "INFO"


def test_detects_process_change_on_same_endpoint() -> None:
    previous = Snapshot(entries=[entry(8000, process_name="python", pid=10)])
    current = Snapshot(entries=[entry(8000, process_name="node", pid=20)])

    alerts = compare_snapshots(previous, current, include_state_alerts=False)

    assert len(alerts) == 1
    assert alerts[0].event_type == "process_changed"
    assert alerts[0].severity == "MEDIUM"
    assert alerts[0].details["previous_process"] == "python"
    assert alerts[0].details["current_process"] == "node"


def test_classifies_sensitive_database_exposure_as_high() -> None:
    previous = Snapshot(entries=[])
    current = Snapshot(
        entries=[entry(5432, address="0.0.0.0", process_name="postgres")]
    )

    alerts = compare_snapshots(previous, current, include_state_alerts=False)

    assert [alert.event_type for alert in alerts] == [
        "new_port",
        "database_exposed",
    ]
    assert alerts[1].severity == "HIGH"
    assert "PostgreSQL" in alerts[1].reason


def test_classifies_suspicious_process_as_critical() -> None:
    previous = Snapshot(entries=[])
    current = Snapshot(entries=[entry(4444, process_name="ncat")])

    alerts = compare_snapshots(previous, current, include_state_alerts=False)

    severities = {alert.event_type: alert.severity for alert in alerts}
    assert severities["suspicious_process"] == "CRITICAL"
    assert severities["reverse_shell_port"] == "CRITICAL"


def test_ignores_configured_endpoint() -> None:
    previous = Snapshot(entries=[])
    current = Snapshot(entries=[entry(3000)])
    ignore_rules = parse_ignore_rules(["127.0.0.1:3000"])

    alerts = compare_snapshots(
        previous,
        current,
        ignore_rules=ignore_rules,
        include_state_alerts=False,
    )

    assert alerts == []
