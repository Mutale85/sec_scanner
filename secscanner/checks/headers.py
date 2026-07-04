"""Check for missing or weak HTTP security headers."""

from __future__ import annotations

from ..core import Finding, ScanContext, Severity
from ._http import base_response

CHECK = "http-headers"

# header (lowercased) -> (severity if missing, human title, recommendation)
EXPECTED = {
    "content-security-policy": (
        Severity.MEDIUM,
        "Missing Content-Security-Policy",
        "Define a Content-Security-Policy to mitigate XSS and data-injection attacks.",
    ),
    "strict-transport-security": (
        Severity.MEDIUM,
        "Missing Strict-Transport-Security (HSTS)",
        "Send 'Strict-Transport-Security: max-age=31536000; includeSubDomains' over HTTPS.",
    ),
    "x-content-type-options": (
        Severity.LOW,
        "Missing X-Content-Type-Options",
        "Send 'X-Content-Type-Options: nosniff' to stop MIME-type sniffing.",
    ),
    "x-frame-options": (
        Severity.LOW,
        "Missing X-Frame-Options / frame-ancestors",
        "Send 'X-Frame-Options: DENY' or a CSP 'frame-ancestors' directive to prevent clickjacking.",
    ),
    "referrer-policy": (
        Severity.LOW,
        "Missing Referrer-Policy",
        "Send 'Referrer-Policy: no-referrer-when-downgrade' (or stricter) to limit referrer leakage.",
    ),
    "permissions-policy": (
        Severity.INFO,
        "Missing Permissions-Policy",
        "Consider a Permissions-Policy header to restrict powerful browser features.",
    ),
}


def run(ctx: ScanContext) -> None:
    resp = base_response(ctx)
    if resp is None:
        return
    headers = {k.lower(): v for k, v in resp.headers.items()}

    for name, (sev, title, rec) in EXPECTED.items():
        # X-Frame-Options is satisfied by a CSP frame-ancestors directive.
        if name == "x-frame-options" and "frame-ancestors" in headers.get(
            "content-security-policy", ""
        ).lower():
            continue
        if name not in headers:
            ctx.result.add(
                Finding(
                    check=CHECK,
                    title=title,
                    severity=sev,
                    description=f"The response did not include the '{name}' header.",
                    evidence=f"{resp.status_code} {resp.url}",
                    recommendation=rec,
                )
            )

    # Weak HSTS: present but short max-age.
    hsts = headers.get("strict-transport-security", "")
    if hsts:
        max_age = _parse_max_age(hsts)
        if max_age is not None and max_age < 15552000:  # < 180 days
            ctx.result.add(
                Finding(
                    check=CHECK,
                    title="Weak HSTS max-age",
                    severity=Severity.LOW,
                    description="Strict-Transport-Security max-age is short.",
                    evidence=hsts,
                    recommendation="Use max-age of at least 15552000 (180 days), ideally 31536000.",
                )
            )


def _parse_max_age(value: str) -> int | None:
    for part in value.split(";"):
        part = part.strip().lower()
        if part.startswith("max-age="):
            try:
                return int(part.split("=", 1)[1])
            except ValueError:
                return None
    return None
