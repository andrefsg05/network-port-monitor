# Network Port Monitor

## Description

Network Port Monitor is a local Python CLI that lists listening TCP and UDP ports, maps each port to the owning process, stores snapshots, and detects changes over time. It is built as a small defensive security project for local monitoring, hardening checks, and blue team portfolio work.

## Key Features

- Scan local listening TCP ports and UDP sockets with process metadata.
- Store baselines and later snapshots in SQLite.
- Detect newly opened ports, closed ports, and process changes on the same endpoint.
- Flag exposed services, sensitive ports, database services bound to all interfaces, suspicious listener names, and common reverse shell ports.
- Run one-off scans or continuous watch mode with terminal or JSON output.
- Ignore known local services such as `127.0.0.1:3000`.

## Tech Stack

- Python 3
- `psutil` for local socket and process inspection
- SQLite for local snapshot and alert storage
- `argparse` for the CLI
- `pytest` for unit tests

## Project Structure and Files

```text
network-port-monitor/
  portmon/
    __init__.py       Package metadata.
    __main__.py       Enables python -m portmon.
    cli.py            CLI commands and output formatting.
    scanner.py        psutil-based local port scanner.
    storage.py        SQLite snapshot and alert storage.
    diff.py           Snapshot comparison logic.
    alerts.py         Detection rules, severities, and ignore parsing.
    models.py         Dataclasses for ports, snapshots, and alerts.
  tests/
    test_diff.py      Unit tests for change detection and alert rules.
    test_storage.py   Unit tests for SQLite persistence.
  README.md
  requirements.txt
  .gitignore
```

## Execution

Install dependencies:

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

List open ports:

```bash
python -m portmon scan
```

Save the current state as a baseline:

```bash
python -m portmon baseline
```

Compare the current state with the latest stored snapshot:

```bash
python -m portmon diff
```

Watch for changes every 10 seconds:

```bash
python -m portmon watch --interval 10
```

Show stored snapshots and alerts:

```bash
python -m portmon history
```

Useful flags:

```bash
python -m portmon scan --json
python -m portmon diff --db data/ports.db
python -m portmon history --severity high
python -m portmon watch --ignore 127.0.0.1:3000
```

Run tests:

```bash
pytest
```

Example scan output:

```text
Open Ports

TCP  127.0.0.1:5432       LISTEN   postgres         pid=812
TCP  0.0.0.0:8000         LISTEN   python           pid=1450
TCP  0.0.0.0:22           LISTEN   sshd             pid=701
```

Example alert output:

```text
[HIGH] New sensitive service exposed
TCP 0.0.0.0:5432
Process: postgres
PID: 812
Reason: PostgreSQL is listening on all interfaces.
```

## Other Details

Detection severities:

- `INFO`: closed port or disappeared service.
- `MEDIUM`: new listening port, all-interface bind, or process change on the same endpoint.
- `HIGH`: sensitive ports such as `22`, `3306`, `5432`, `6379`, `9200`, `27017`, or database services exposed outside localhost.
- `CRITICAL`: suspicious listener names such as `nc`, `ncat`, `netcat`, `socat`, or common reverse shell ports such as `4444` and `1337`.

Limitations:

- Linux is the primary target. Windows and macOS support depends on the process and socket metadata exposed by `psutil`.
- Some process names or executable paths may be unavailable without higher privileges.
- UDP sockets do not have a true `LISTEN` state, so the scanner reports local UDP sockets as listening-style entries.

Ethical note: this tool is defensive and local-only. It does not exploit services, open ports, or perform offensive network activity.
