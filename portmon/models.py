from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


def utc_now_iso() -> str:
    """Return a compact UTC timestamp for snapshots and alerts."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


@dataclass
class PortEntry:
    protocol: str
    local_address: str
    port: int
    pid: int | None = None
    process_name: str | None = None
    executable: str | None = None
    status: str = "LISTEN"

    def endpoint_key(self) -> tuple[str, str, int]:
        return (self.protocol.lower(), self.local_address, int(self.port))

    def process_key(self) -> tuple[int | None, str | None, str | None]:
        return (self.pid, self.process_name, self.executable)

    def to_dict(self) -> dict[str, Any]:
        return {
            "protocol": self.protocol.lower(),
            "local_address": self.local_address,
            "port": int(self.port),
            "pid": self.pid,
            "process_name": self.process_name,
            "executable": self.executable,
            "status": self.status,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "PortEntry":
        pid = data.get("pid")
        return cls(
            protocol=str(data.get("protocol", "")).lower(),
            local_address=str(data.get("local_address", "")),
            port=int(data.get("port", 0)),
            pid=int(pid) if pid is not None else None,
            process_name=data.get("process_name"),
            executable=data.get("executable"),
            status=str(data.get("status", "LISTEN")),
        )


@dataclass
class Snapshot:
    entries: list[PortEntry]
    timestamp: str = field(default_factory=utc_now_iso)
    id: int | None = None
    label: str = "snapshot"

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "timestamp": self.timestamp,
            "label": self.label,
            "entries": [entry.to_dict() for entry in self.entries],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Snapshot":
        return cls(
            id=data.get("id"),
            timestamp=str(data.get("timestamp", utc_now_iso())),
            label=str(data.get("label", "snapshot")),
            entries=[PortEntry.from_dict(item) for item in data.get("entries", [])],
        )


@dataclass
class Alert:
    severity: str
    title: str
    reason: str
    event_type: str
    entry: PortEntry | None = None
    previous_entry: PortEntry | None = None
    timestamp: str = field(default_factory=utc_now_iso)
    details: dict[str, Any] = field(default_factory=dict)
    id: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "timestamp": self.timestamp,
            "severity": self.severity.upper(),
            "title": self.title,
            "event_type": self.event_type,
            "entry": self.entry.to_dict() if self.entry else None,
            "previous_entry": self.previous_entry.to_dict()
            if self.previous_entry
            else None,
            "reason": self.reason,
            "details": self.details,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Alert":
        entry_data = data.get("entry")
        previous_data = data.get("previous_entry")
        return cls(
            id=data.get("id"),
            timestamp=str(data.get("timestamp", utc_now_iso())),
            severity=str(data.get("severity", "INFO")).upper(),
            title=str(data.get("title", "")),
            event_type=str(data.get("event_type", "")),
            entry=PortEntry.from_dict(entry_data) if entry_data else None,
            previous_entry=PortEntry.from_dict(previous_data)
            if previous_data
            else None,
            reason=str(data.get("reason", "")),
            details=dict(data.get("details", {})),
        )
