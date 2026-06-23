from __future__ import annotations

import socket

import psutil

from .models import PortEntry


def scan_open_ports() -> list[PortEntry]:
    """Return TCP LISTEN sockets and local UDP sockets with process metadata."""
    try:
        connections = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, PermissionError):
        return []

    entries: list[PortEntry] = []
    for connection in connections:
        protocol = _protocol_from_socket_type(connection.type)
        if protocol is None:
            continue

        local_address = _local_address(connection.laddr)
        if local_address is None:
            continue

        address, port = local_address
        if protocol == "tcp" and connection.status != psutil.CONN_LISTEN:
            continue

        process_name, executable = _process_details(connection.pid)
        entries.append(
            PortEntry(
                protocol=protocol,
                local_address=address,
                port=port,
                pid=connection.pid,
                process_name=process_name,
                executable=executable,
                status="LISTEN",
            )
        )

    return sorted(
        entries,
        key=lambda item: (
            item.protocol,
            item.local_address,
            item.port,
            item.pid or 0,
        ),
    )


def _protocol_from_socket_type(socket_type: int) -> str | None:
    if socket_type == socket.SOCK_STREAM:
        return "tcp"
    if socket_type == socket.SOCK_DGRAM:
        return "udp"
    return None


def _local_address(address: object) -> tuple[str, int] | None:
    if not address:
        return None

    if hasattr(address, "ip") and hasattr(address, "port"):
        return str(address.ip), int(address.port)

    if isinstance(address, tuple) and len(address) >= 2:
        return str(address[0]), int(address[1])

    return None


def _process_details(pid: int | None) -> tuple[str | None, str | None]:
    if pid is None:
        return None, None

    try:
        process = psutil.Process(pid)
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
        return None, None

    try:
        name = process.name()
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
        name = None

    try:
        executable = process.exe()
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
        executable = None

    return name, executable
