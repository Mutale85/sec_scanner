"""Check cookie security attributes (Secure, HttpOnly, SameSite)."""

from __future__ import annotations

from ..core import Finding, ScanContext, Severity
from ._http import base_response

CHECK = "cookies"


def run(ctx: ScanContext) -> None:
    resp = base_response(ctx)
    if resp is None:
        return

    # requests folds duplicate Set-Cookie headers; use raw headers when possible.
    raw = resp.raw.headers.getlist("set-cookie") if hasattr(resp.raw, "headers") else []
    if not raw:
        single = resp.headers.get("set-cookie")
        raw = [single] if single else []

    is_https = ctx.target.scheme == "https"
    for cookie in raw:
        name = cookie.split("=", 1)[0].strip()
        attrs = [a.strip().lower() for a in cookie.split(";")[1:]]
        flat = " ".join(attrs)

        if is_https and "secure" not in attrs:
            ctx.result.add(
                Finding(
                    check=CHECK,
                    title=f"Cookie '{name}' missing Secure flag",
                    severity=Severity.MEDIUM,
                    description="Cookie set over HTTPS without the Secure attribute may be sent over HTTP.",
                    evidence=cookie[:200],
                    recommendation="Add the 'Secure' attribute to all cookies on HTTPS sites.",
                )
            )
        if "httponly" not in attrs:
            ctx.result.add(
                Finding(
                    check=CHECK,
                    title=f"Cookie '{name}' missing HttpOnly flag",
                    severity=Severity.LOW,
                    description="Cookie is readable from JavaScript, increasing XSS impact.",
                    evidence=cookie[:200],
                    recommendation="Add 'HttpOnly' to cookies that do not need JS access (e.g. session IDs).",
                )
            )
        if "samesite" not in flat:
            ctx.result.add(
                Finding(
                    check=CHECK,
                    title=f"Cookie '{name}' missing SameSite attribute",
                    severity=Severity.LOW,
                    description="No SameSite attribute set; browser defaults vary and may allow CSRF.",
                    evidence=cookie[:200],
                    recommendation="Set 'SameSite=Lax' (or 'Strict') unless cross-site use is required.",
                )
            )
