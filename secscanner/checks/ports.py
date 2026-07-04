"""Optional lightweight TCP connect scan of common ports.

Only runs when explicitly enabled (``--ports``). Uses plain TCP connect
(no raw sockets, no SYN scanning) so it is safe and needs no privileges.
"""

from __future__ import annotations

import socket

from ..core import Finding, ScanContext, Severity

CHECK = "ports"

# Common ports and whether exposure to the public internet is noteworthy.
COMMON_PORTS = {
    21: ("FTP", Severity.MEDIUM),
    22: ("SSH", Severity.INFO),
    23: ("Telnet", Severity.HIGH),
    25: ("SMTP", Severity.INFO),
    80: ("HTTP", Severity.INFO),
    110: ("POP3", Severity.LOW),
    143: ("IMAP", Severity.LOW),
    443: ("HTTPS", Severity.INFO),
    445: ("SMB", Severity.HIGH),
    3306: ("MySQL", Severity.HIGH),
    3389: ("RDP", Severity.HIGH),
    5432: ("PostgreSQL", Severity.HIGH),
    6379: ("Redis", Severity.HIGH),
    27017: ("MongoDB", Severity.HIGH),
}


def run(ctx: ScanContext) -> None:
    host = ctx.target.host
    for port, (service, sev) in COMMON_PORTS.items():
        ctx.throttle()
        if _is_open(host, port, timeout=min(ctx.timeout, 3.0)):
            ctx.result.add(
                Finding(
                    check=CHECK,
                    title=f"Open port {port}/tcp ({service})",
                    severity=sev,
                    description=f"TCP port {port} ({service}) accepted a connection.",
                    evidence=f"{host}:{port} open",
                    recommendation=(
                        "Confirm this service should be internet-facing; "
                        "firewall or bind to localhost if not."
                    ),
                )
            )


def _is_open(host: str, port: int, timeout: float) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except (socket.timeout, ConnectionRefusedError, OSError):
        return False
