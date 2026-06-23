from __future__ import annotations

from dataclasses import dataclass

from .models import Alert, PortEntry


SEVERITY_ORDER = {
    "INFO": 10,
    "MEDIUM": 20,
    "HIGH": 30,
    "CRITICAL": 40,
}

SENSITIVE_PORTS = {
    22: "SSH",
    3306: "MySQL",
    5432: "PostgreSQL",
    6379: "Redis",
    9200: "Elasticsearch",
    27017: "MongoDB",
}

DATABASE_PORTS = {3306, 5432, 6379, 9200, 27017}
SUSPICIOUS_PROCESSES = {"nc", "ncat", "netcat", "socat"}
REVERSE_SHELL_PORTS = {1337, 4444}
WILDCARD_ADDRESSES = {"0.0.0.0", "::", "*", ""}


@dataclass(frozen=True)
class IgnoreRule:
    address: str | None
    port: int

    def matches(self, entry: PortEntry) -> bool:
        if int(entry.port) != self.port:
            return False
        return self.address is None or entry.local_address == self.address


def parse_ignore_rule(value: str) -> IgnoreRule:
    raw = value.strip()
    if not raw:
        raise ValueError("ignore rule cannot be empty")

    if raw.isdigit():
        return IgnoreRule(address=None, port=int(raw))

    if raw.startswith(":") and raw[1:].isdigit():
        return IgnoreRule(address=None, port=int(raw[1:]))

    if raw.startswith("[") and "]:" in raw:
        address, port_text = raw[1:].split("]:", 1)
        return IgnoreRule(address=address, port=int(port_text))

    if ":" not in raw:
        raise ValueError(f"invalid ignore rule: {value}")

    address, port_text = raw.rsplit(":", 1)
    return IgnoreRule(address=address, port=int(port_text))


def parse_ignore_rules(values: list[str] | None) -> list[IgnoreRule]:
    return [parse_ignore_rule(value) for value in values or []]


def is_ignored(entry: PortEntry, rules: list[IgnoreRule] | None) -> bool:
    return any(rule.matches(entry) for rule in rules or [])


def is_wildcard_address(address: str) -> bool:
    return address in WILDCARD_ADDRESSES


def severity_value(severity: str) -> int:
    return SEVERITY_ORDER[severity.upper()]


def filter_alerts_by_severity(
    alerts: list[Alert], minimum: str | None
) -> list[Alert]:
    if not minimum:
        return alerts
    threshold = severity_value(minimum)
    return [
        alert
        for alert in alerts
        if severity_value(alert.severity) >= threshold
    ]


def build_entry_risk_alerts(entry: PortEntry, is_new: bool = False) -> list[Alert]:
    alerts: list[Alert] = []
    process_name = (entry.process_name or "").lower()
    executable_name = (entry.executable or "").lower().rsplit("/", 1)[-1]
    service_name = SENSITIVE_PORTS.get(int(entry.port))
    wildcard = is_wildcard_address(entry.local_address)
    title_prefix = "New " if is_new else ""

    if process_name in SUSPICIOUS_PROCESSES or executable_name in SUSPICIOUS_PROCESSES:
        alerts.append(
            Alert(
                severity="CRITICAL",
                title=f"{title_prefix}suspicious listening process".strip().capitalize(),
                event_type="suspicious_process",
                entry=entry,
                reason=f"{entry.process_name or 'Unknown process'} is listening for network traffic.",
            )
        )

    if int(entry.port) in REVERSE_SHELL_PORTS:
        alerts.append(
            Alert(
                severity="CRITICAL",
                title=f"{title_prefix}common reverse shell port open".strip().capitalize(),
                event_type="reverse_shell_port",
                entry=entry,
                reason=f"Port {entry.port} is commonly used in simple reverse shell examples.",
            )
        )

    if int(entry.port) in DATABASE_PORTS and wildcard:
        alerts.append(
            Alert(
                severity="HIGH",
                title=f"{title_prefix}sensitive service exposed".strip().capitalize(),
                event_type="database_exposed",
                entry=entry,
                reason=f"{service_name} is listening on all interfaces.",
            )
        )
        return alerts

    if service_name:
        alerts.append(
            Alert(
                severity="HIGH",
                title=f"{title_prefix}sensitive port detected".strip().capitalize(),
                event_type="sensitive_port",
                entry=entry,
                reason=f"{service_name} is listening on {entry.local_address}:{entry.port}.",
            )
        )
        return alerts

    if wildcard:
        alerts.append(
            Alert(
                severity="MEDIUM",
                title=f"{title_prefix}service exposed on all interfaces".strip().capitalize(),
                event_type="wildcard_bind",
                entry=entry,
                reason="The service is bound to all network interfaces.",
            )
        )

    return alerts
