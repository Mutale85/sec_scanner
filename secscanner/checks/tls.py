"""Inspect the TLS certificate and negotiated protocol of an HTTPS target."""

from __future__ import annotations

import datetime as dt
import socket
import ssl

from ..core import Finding, ScanContext, Severity

CHECK = "tls"

# Protocols considered obsolete/insecure if negotiated.
WEAK_PROTOCOLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}


def run(ctx: ScanContext) -> None:
    if ctx.target.scheme != "https":
        ctx.result.add(
            Finding(
                check=CHECK,
                title="Target is not served over HTTPS",
                severity=Severity.MEDIUM,
                description="The target was scanned over plain HTTP; traffic is unencrypted.",
                evidence=ctx.target.url,
                recommendation="Serve the site over HTTPS and redirect HTTP to HTTPS.",
            )
        )
        return

    host, port = ctx.target.host, ctx.target.port
    ctx.throttle()
    context = ssl.create_default_context()
    if not ctx.verify_tls:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

    try:
        with socket.create_connection((host, port), timeout=ctx.timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                proto = ssock.version()
    except ssl.SSLCertVerificationError as exc:
        ctx.result.add(
            Finding(
                check=CHECK,
                title="TLS certificate verification failed",
                severity=Severity.HIGH,
                description="The certificate could not be verified (expired, self-signed, or wrong host).",
                evidence=str(exc),
                recommendation="Install a valid certificate from a trusted CA matching the hostname.",
            )
        )
        return
    except (socket.timeout, OSError) as exc:
        ctx.result.errors.append(f"{CHECK}: could not connect: {exc}")
        return

    if proto in WEAK_PROTOCOLS:
        ctx.result.add(
            Finding(
                check=CHECK,
                title=f"Weak TLS protocol negotiated ({proto})",
                severity=Severity.HIGH,
                description="The server negotiated an obsolete TLS/SSL protocol.",
                evidence=f"Negotiated: {proto}",
                recommendation="Disable TLS 1.1 and below; require TLS 1.2 or 1.3.",
            )
        )

    if cert:
        _check_expiry(ctx, cert)


def _check_expiry(ctx: ScanContext, cert: dict) -> None:
    not_after = cert.get("notAfter")
    if not not_after:
        return
    try:
        expires = dt.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
            tzinfo=dt.timezone.utc
        )
    except ValueError:
        return
    now = dt.datetime.now(dt.timezone.utc)
    days_left = (expires - now).days

    if days_left < 0:
        ctx.result.add(
            Finding(
                check=CHECK,
                title="TLS certificate has expired",
                severity=Severity.HIGH,
                description=f"The certificate expired on {not_after}.",
                evidence=f"notAfter={not_after}",
                recommendation="Renew the certificate immediately.",
            )
        )
    elif days_left < 21:
        ctx.result.add(
            Finding(
                check=CHECK,
                title="TLS certificate expiring soon",
                severity=Severity.MEDIUM,
                description=f"The certificate expires in {days_left} day(s).",
                evidence=f"notAfter={not_after}",
                recommendation="Renew the certificate and automate renewal (e.g. ACME).",
            )
        )
