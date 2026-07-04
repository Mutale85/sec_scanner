"""Shared HTTP helpers for checks.

Uses the `requests` library. All checks share a single fetch of the base
page (cached on the ScanContext) so a scan makes as few requests as possible.
"""

from __future__ import annotations

from typing import Optional

import requests

from ..core import ScanContext


def get(
    ctx: ScanContext,
    url: str,
    *,
    allow_redirects: bool = True,
    method: str = "GET",
) -> Optional[requests.Response]:
    """Perform a throttled HTTP request, returning None on network failure."""
    ctx.throttle()
    try:
        resp = requests.request(
            method,
            url,
            timeout=ctx.timeout,
            allow_redirects=allow_redirects,
            verify=ctx.verify_tls,
            headers={"User-Agent": ctx.user_agent},
        )
        return resp
    except requests.RequestException as exc:
        ctx.result.errors.append(f"request {method} {url}: {exc}")
        return None


def base_response(ctx: ScanContext) -> Optional[requests.Response]:
    """Fetch (and cache) the target's base URL response."""
    if "base_response" not in ctx.cache:
        ctx.cache["base_response"] = get(ctx, ctx.target.url)
    return ctx.cache["base_response"]
