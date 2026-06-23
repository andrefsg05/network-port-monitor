from __future__ import annotations

from .alerts import IgnoreRule, build_entry_risk_alerts, is_ignored
from .models import Alert, Snapshot


def compare_snapshots(
    previous: Snapshot,
    current: Snapshot,
    ignore_rules: list[IgnoreRule] | None = None,
    include_state_alerts: bool = True,
) -> list[Alert]:
    previous_entries = [
        entry for entry in previous.entries if not is_ignored(entry, ignore_rules)
    ]
    current_entries = [
        entry for entry in current.entries if not is_ignored(entry, ignore_rules)
    ]

    previous_by_endpoint = {
        entry.endpoint_key(): entry for entry in previous_entries
    }
    current_by_endpoint = {entry.endpoint_key(): entry for entry in current_entries}

    previous_keys = set(previous_by_endpoint)
    current_keys = set(current_by_endpoint)
    new_keys = current_keys - previous_keys
    closed_keys = previous_keys - current_keys
    shared_keys = previous_keys & current_keys

    alerts: list[Alert] = []

    for key in sorted(new_keys):
        entry = current_by_endpoint[key]
        alerts.append(
            Alert(
                severity="MEDIUM",
                title="New port opened",
                event_type="new_port",
                entry=entry,
                reason="A new listening port was detected in the current snapshot.",
            )
        )

    for key in sorted(closed_keys):
        entry = previous_by_endpoint[key]
        alerts.append(
            Alert(
                severity="INFO",
                title="Port closed",
                event_type="port_closed",
                entry=entry,
                previous_entry=entry,
                reason="A previously listening service disappeared.",
            )
        )

    changed_keys = set()
    for key in sorted(shared_keys):
        previous_entry = previous_by_endpoint[key]
        current_entry = current_by_endpoint[key]
        if previous_entry.process_key() == current_entry.process_key():
            continue

        changed_keys.add(key)
        alerts.append(
            Alert(
                severity="MEDIUM",
                title="Process changed on listening port",
                event_type="process_changed",
                entry=current_entry,
                previous_entry=previous_entry,
                reason="The same local endpoint is now owned by a different process.",
                details={
                    "previous_process": previous_entry.process_name,
                    "previous_pid": previous_entry.pid,
                    "current_process": current_entry.process_name,
                    "current_pid": current_entry.pid,
                },
            )
        )

    if include_state_alerts:
        risk_keys = current_keys
    else:
        risk_keys = new_keys | changed_keys

    for key in sorted(risk_keys):
        alerts.extend(
            build_entry_risk_alerts(
                current_by_endpoint[key],
                is_new=key in new_keys,
            )
        )

    return alerts
