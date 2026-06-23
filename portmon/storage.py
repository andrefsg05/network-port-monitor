from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from .models import Alert, PortEntry, Snapshot


DEFAULT_DB_PATH = "portmon.db"


class SQLiteStorage:
    def __init__(self, db_path: str | Path = DEFAULT_DB_PATH):
        self.db_path = Path(db_path)
        self._init_db()

    def save_snapshot(
        self, snapshot: Snapshot, label: str = "snapshot"
    ) -> Snapshot:
        entries_json = json.dumps(
            [entry.to_dict() for entry in snapshot.entries],
            sort_keys=True,
        )
        with self._connect() as connection:
            cursor = connection.execute(
                """
                INSERT INTO snapshots (timestamp, label, entries_json)
                VALUES (?, ?, ?)
                """,
                (snapshot.timestamp, label, entries_json),
            )
            snapshot.id = int(cursor.lastrowid)
            snapshot.label = label
        return snapshot

    def latest_snapshot(self, label: str | None = None) -> Snapshot | None:
        query = """
            SELECT id, timestamp, label, entries_json
            FROM snapshots
        """
        params: tuple[object, ...] = ()
        if label:
            query += " WHERE label = ?"
            params = (label,)
        query += " ORDER BY id DESC LIMIT 1"

        with self._connect() as connection:
            row = connection.execute(query, params).fetchone()

        if row is None:
            return None

        return _snapshot_from_row(row)

    def list_snapshots(self, limit: int = 10) -> list[dict[str, object]]:
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT id, timestamp, label, entries_json
                FROM snapshots
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()

        snapshots = []
        for row in rows:
            entries = json.loads(row["entries_json"])
            snapshots.append(
                {
                    "id": row["id"],
                    "timestamp": row["timestamp"],
                    "label": row["label"],
                    "entry_count": len(entries),
                }
            )
        return snapshots

    def save_alerts(
        self, alerts: list[Alert], snapshot_id: int | None = None
    ) -> int:
        if not alerts:
            return 0

        with self._connect() as connection:
            for alert in alerts:
                payload = alert.to_dict()
                payload["snapshot_id"] = snapshot_id
                connection.execute(
                    """
                    INSERT INTO alerts (
                        timestamp,
                        severity,
                        title,
                        event_type,
                        local_address,
                        port,
                        process_name,
                        snapshot_id,
                        payload_json
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        alert.timestamp,
                        alert.severity.upper(),
                        alert.title,
                        alert.event_type,
                        alert.entry.local_address if alert.entry else None,
                        alert.entry.port if alert.entry else None,
                        alert.entry.process_name if alert.entry else None,
                        snapshot_id,
                        json.dumps(payload, sort_keys=True),
                    ),
                )
        return len(alerts)

    def list_alerts(self, limit: int = 20) -> list[Alert]:
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT id, payload_json
                FROM alerts
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()

        alerts = []
        for row in rows:
            payload = json.loads(row["payload_json"])
            payload["id"] = row["id"]
            alerts.append(Alert.from_dict(payload))
        return alerts

    def _connect(self) -> sqlite3.Connection:
        if self.db_path.parent != Path("."):
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(self.db_path)
        connection.row_factory = sqlite3.Row
        return connection

    def _init_db(self) -> None:
        with self._connect() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS snapshots (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    label TEXT NOT NULL,
                    entries_json TEXT NOT NULL
                )
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    title TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    local_address TEXT,
                    port INTEGER,
                    process_name TEXT,
                    snapshot_id INTEGER,
                    payload_json TEXT NOT NULL,
                    FOREIGN KEY(snapshot_id) REFERENCES snapshots(id)
                )
                """
            )


def _snapshot_from_row(row: sqlite3.Row) -> Snapshot:
    entries = [
        PortEntry.from_dict(item) for item in json.loads(row["entries_json"])
    ]
    return Snapshot(
        id=row["id"],
        timestamp=row["timestamp"],
        label=row["label"],
        entries=entries,
    )
