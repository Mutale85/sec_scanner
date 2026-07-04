"""Detect server/software version disclosure in response headers."""

from __future__ import annotations

import re

from ..core import Finding, ScanContext, Severity
from ._http import base_response

CHECK = "info-disclosure"

# Headers that commonly leak software/version information.
LEAKY_HEADERS = ["server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"]

VERSION_RE = re.compile(r"\d+\.\d+")


def run(ctx: ScanContext) -> None:
    resp = base_response(ctx)
    if resp is None:
        return
    headers = {k.lower(): v for k, v in resp.headers.items()}

    for name in LEAKY_HEADERS:
        value = headers.get(name)
        if not value:
            continue
        has_version = bool(VERSION_RE.search(value))
        sev = Severity.LOW if has_version else Severity.INFO
        ctx.result.add(
            Finding(
                check=CHECK,
                title=f"Software disclosed via '{name}' header",
                severity=sev,
                description="Response header reveals server software"
                + (" and version." if has_version else "."),
                evidence=f"{name}: {value}",
                recommendation=f"Remove or obfuscate the '{name}' header to reduce fingerprinting.",
            )
        )
