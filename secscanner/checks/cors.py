"""Detect permissive / misconfigured CORS policies."""

from __future__ import annotations

import requests

from ..core import Finding, ScanContext, Severity
from ._http import base_response

CHECK = "cors"

PROBE_ORIGIN = "https://secscanner-probe.example.com"


def run(ctx: ScanContext) -> None:
    base = base_response(ctx)
    if base is None:
        return

    # First look at whatever the base response already told us.
    acao = base.headers.get("access-control-allow-origin")
    acac = base.headers.get("access-control-allow-credentials", "").lower() == "true"

    if acao == "*" and acac:
        ctx.result.add(
            Finding(
                check=CHECK,
                title="CORS allows any origin with credentials",
                severity=Severity.HIGH,
                description="'Access-Control-Allow-Origin: *' combined with credentials is invalid and dangerous.",
                evidence="ACAO: * ; ACAC: true",
                recommendation="Never combine a wildcard origin with credentialed CORS; echo only trusted origins.",
            )
        )
    elif acao == "*":
        ctx.result.add(
            Finding(
                check=CHECK,
                title="CORS allows any origin",
                severity=Severity.INFO,
                description="'Access-Control-Allow-Origin: *' exposes responses to any site (fine for public data only).",
                evidence="ACAO: *",
                recommendation="Restrict ACAO to trusted origins for any non-public endpoint.",
            )
        )

    # Reflection test: does the server echo an arbitrary Origin back?
    ctx.throttle()
    try:
        resp = requests.get(
            ctx.target.url,
            timeout=ctx.timeout,
            verify=ctx.verify_tls,
            headers={"User-Agent": ctx.user_agent, "Origin": PROBE_ORIGIN},
        )
    except requests.RequestException as exc:
        ctx.result.errors.append(f"{CHECK} probe: {exc}")
        return

    reflected = resp.headers.get("access-control-allow-origin")
    creds = resp.headers.get("access-control-allow-credentials", "").lower() == "true"
    if reflected == PROBE_ORIGIN:
        sev = Severity.HIGH if creds else Severity.MEDIUM
        ctx.result.add(
            Finding(
                check=CHECK,
                title="CORS reflects arbitrary Origin",
                severity=sev,
                description="The server echoed an untrusted Origin into Access-Control-Allow-Origin"
                + (" while allowing credentials." if creds else "."),
                evidence=f"Sent Origin: {PROBE_ORIGIN} -> ACAO: {reflected}"
                + (" ; ACAC: true" if creds else ""),
                recommendation="Validate Origin against an allowlist instead of reflecting it.",
            )
        )
