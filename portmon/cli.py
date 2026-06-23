from __future__ import annotations

import argparse
import json
import sys
import time
from collections.abc import Sequence

from .alerts import (
    SEVERITY_ORDER,
    filter_alerts_by_severity,
    parse_ignore_rules,
)
from .diff import compare_snapshots
from .models import Alert, PortEntry, Snapshot
from .scanner import scan_open_ports
from .storage import DEFAULT_DB_PATH, SQLiteStorage


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not hasattr(args, "handler"):
        parser.print_help()
        return 1

    try:
        return args.handler(args)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--db",
        default=DEFAULT_DB_PATH,
        help="SQLite database path.",
    )
    common.add_argument(
        "--json",
        action="store_true",
        help="Print machine-readable JSON output.",
    )
    common.add_argument(
        "--severity",
        choices=[key.lower() for key in SEVERITY_ORDER],
        help="Show alerts at or above this severity.",
    )
    common.add_argument(
        "--ignore",
        action="append",
        default=[],
        metavar="ADDR:PORT",
        help="Ignore a known endpoint, for example 127.0.0.1:3000 or :3000.",
    )

    parser = argparse.ArgumentParser(
        prog="python -m portmon",
        description="Local network port monitoring and baseline diffing.",
    )
    subparsers = parser.add_subparsers(dest="command")

    scan_parser = subparsers.add_parser(
        "scan", parents=[common], help="List open local listening ports."
    )
    scan_parser.set_defaults(handler=handle_scan)

    baseline_parser = subparsers.add_parser(
        "baseline", parents=[common], help="Save the current port state."
    )
    baseline_parser.set_defaults(handler=handle_baseline)

    diff_parser = subparsers.add_parser(
        "diff", parents=[common], help="Compare current state with the latest snapshot."
    )
    diff_parser.set_defaults(handler=handle_diff)

    watch_parser = subparsers.add_parser(
        "watch", parents=[common], help="Scan repeatedly and alert on changes."
    )
    watch_parser.add_argument(
        "--interval",
        type=int,
        default=10,
        help="Seconds between scans.",
    )
    watch_parser.set_defaults(handler=handle_watch)

    history_parser = subparsers.add_parser(
        "history", parents=[common], help="Show recent snapshots and alerts."
    )
    history_parser.add_argument(
        "--limit",
        type=int,
        default=10,
        help="Maximum snapshots and alerts to show.",
    )
    history_parser.set_defaults(handler=handle_history)

    return parser


def handle_scan(args: argparse.Namespace) -> int:
    ignore_rules = parse_ignore_rules(args.ignore)
    entries = [
        entry for entry in scan_open_ports() if not any(rule.matches(entry) for rule in ignore_rules)
    ]

    if args.json:
        print_json([entry.to_dict() for entry in entries])
    else:
        print(format_entries(entries))
    return 0


def handle_baseline(args: argparse.Namespace) -> int:
    storage = SQLiteStorage(args.db)
    ignore_rules = parse_ignore_rules(args.ignore)
    entries = [
        entry for entry in scan_open_ports() if not any(rule.matches(entry) for rule in ignore_rules)
    ]
    snapshot = storage.save_snapshot(Snapshot(entries=entries), label="baseline")

    if args.json:
        print_json(snapshot.to_dict())
    else:
        print(
            f"Baseline saved: snapshot #{snapshot.id} "
            f"with {len(snapshot.entries)} listening ports."
        )
    return 0


def handle_diff(args: argparse.Namespace) -> int:
    storage = SQLiteStorage(args.db)
    previous = storage.latest_snapshot()
    current = Snapshot(entries=scan_open_ports())

    if previous is None:
        saved = storage.save_snapshot(current, label="baseline")
        if args.json:
            print_json(
                {
                    "message": "No previous snapshot found; current state saved as baseline.",
                    "snapshot": saved.to_dict(),
                    "alerts": [],
                }
            )
        else:
            print(
                "No previous snapshot found. "
                f"Saved current state as baseline #{saved.id}."
            )
        return 0

    ignore_rules = parse_ignore_rules(args.ignore)
    alerts = compare_snapshots(
        previous,
        current,
        ignore_rules=ignore_rules,
        include_state_alerts=True,
    )
    alerts = filter_alerts_by_severity(alerts, args.severity)
    saved = storage.save_snapshot(current, label="diff")
    storage.save_alerts(alerts, snapshot_id=saved.id)

    if args.json:
        print_json(
            {
                "previous_snapshot": previous.to_dict(),
                "current_snapshot": saved.to_dict(),
                "alerts": [alert.to_dict() for alert in alerts],
            }
        )
    else:
        print(format_alerts(alerts))
    return 0


def handle_watch(args: argparse.Namespace) -> int:
    if args.interval <= 0:
        raise ValueError("--interval must be greater than zero")

    storage = SQLiteStorage(args.db)
    previous = storage.latest_snapshot() or storage.save_snapshot(
        Snapshot(entries=scan_open_ports()),
        label="watch",
    )
    ignore_rules = parse_ignore_rules(args.ignore)

    if not args.json:
        print(
            f"Watching for port changes every {args.interval}s "
            f"using snapshot #{previous.id}. Press Ctrl+C to stop."
        )

    try:
        while True:
            time.sleep(args.interval)
            current = Snapshot(entries=scan_open_ports())
            alerts = compare_snapshots(
                previous,
                current,
                ignore_rules=ignore_rules,
                include_state_alerts=False,
            )
            alerts = filter_alerts_by_severity(alerts, args.severity)
            if not alerts:
                continue

            saved = storage.save_snapshot(current, label="watch")
            storage.save_alerts(alerts, snapshot_id=saved.id)
            previous = saved

            if args.json:
                print_json(
                    {
                        "snapshot": saved.to_dict(),
                        "alerts": [alert.to_dict() for alert in alerts],
                    }
                )
            else:
                print(format_alerts(alerts))
    except KeyboardInterrupt:
        if not args.json:
            print("\nStopped.")
        return 0


def handle_history(args: argparse.Namespace) -> int:
    storage = SQLiteStorage(args.db)
    snapshots = storage.list_snapshots(limit=args.limit)
    alerts = filter_alerts_by_severity(
        storage.list_alerts(limit=args.limit),
        args.severity,
    )

    if args.json:
        print_json(
            {
                "snapshots": snapshots,
                "alerts": [alert.to_dict() for alert in alerts],
            }
        )
    else:
        print(format_history(snapshots, alerts))
    return 0


def print_json(payload: object) -> None:
    print(json.dumps(payload, indent=2, sort_keys=True))


def format_entries(entries: list[PortEntry]) -> str:
    if not entries:
        return "Open Ports\n\nNo open listening ports found."

    lines = ["Open Ports", ""]
    for entry in entries:
        endpoint = format_endpoint(entry)
        process = entry.process_name or "unknown"
        pid = entry.pid if entry.pid is not None else "unknown"
        lines.append(
            f"{entry.protocol.upper():<4} {endpoint:<22} "
            f"{entry.status:<8} {process:<16} pid={pid}"
        )
    return "\n".join(lines)


def format_alerts(alerts: list[Alert]) -> str:
    if not alerts:
        return "No changes detected."

    blocks = []
    for alert in alerts:
        entry = alert.entry or alert.previous_entry
        lines = [f"[{alert.severity.upper()}] {alert.title}"]
        if entry:
            lines.append(f"{entry.protocol.upper()} {format_endpoint(entry)}")
            lines.append(f"Process: {entry.process_name or 'unknown'}")
            lines.append(f"PID: {entry.pid if entry.pid is not None else 'unknown'}")
        lines.append(f"Reason: {alert.reason}")
        blocks.append("\n".join(lines))
    return "\n\n".join(blocks)


def format_history(
    snapshots: list[dict[str, object]], alerts: list[Alert]
) -> str:
    lines = ["History", "", "Snapshots"]
    if snapshots:
        for snapshot in snapshots:
            lines.append(
                f"#{snapshot['id']} {snapshot['timestamp']} "
                f"{snapshot['label']} ports={snapshot['entry_count']}"
            )
    else:
        lines.append("No snapshots stored.")

    lines.extend(["", "Alerts"])
    if alerts:
        for alert in alerts:
            entry = alert.entry or alert.previous_entry
            endpoint = format_endpoint(entry) if entry else "unknown"
            lines.append(
                f"#{alert.id} [{alert.severity}] {alert.title} "
                f"{endpoint}"
            )
    else:
        lines.append("No alerts stored.")
    return "\n".join(lines)


def format_endpoint(entry: PortEntry) -> str:
    address = entry.local_address
    if ":" in address and not address.startswith("["):
        address = f"[{address}]"
    return f"{address}:{entry.port}"
