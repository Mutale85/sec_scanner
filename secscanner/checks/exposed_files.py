"""Probe for a small set of commonly-exposed sensitive files/paths.

This is a light-touch active check: it issues a handful of GET requests for
well-known sensitive paths and reports any that appear to be served. It does
NOT brute-force, fuzz, or crawl.
"""

from __future__ import annotations

from urllib.parse import urljoin

from ..core import Finding, ScanContext, Severity
from ._http import get

CHECK = "exposed-files"

# path -> (severity, description) for things that should not be public.
SENSITIVE_PATHS = {
    "/.git/config": (Severity.HIGH, "Exposed .git repository configuration"),
    "/.env": (Severity.HIGH, "Exposed environment (.env) file"),
    "/.svn/entries": (Severity.MEDIUM, "Exposed Subversion metadata"),
    "/.htaccess": (Severity.MEDIUM, "Exposed .htaccess file"),
    "/backup.zip": (Severity.MEDIUM, "Exposed backup archive"),
    "/config.php.bak": (Severity.MEDIUM, "Exposed PHP config backup"),
    "/phpinfo.php": (Severity.MEDIUM, "Exposed phpinfo() page"),
    "/server-status": (Severity.LOW, "Exposed Apache server-status page"),
}

# Fingerprints that indicate the path is genuinely present (not a soft-404).
FINGERPRINTS = {
    "/.git/config": ["[core]", "repositoryformatversion"],
    "/.env": ["=", "APP_", "DB_", "SECRET", "KEY"],
    "/.svn/entries": ["dir", "svn"],
    "/phpinfo.php": ["phpinfo()", "PHP Version"],
    "/server-status": ["Apache Server Status", "Server uptime"],
}


def run(ctx: ScanContext) -> None:
    base = ctx.target.url.rstrip("/") + "/"

    # Baseline: if a random, certainly-nonexistent path returns 200, this server
    # answers 200 for everything (soft-404). Then a bare 200 proves nothing, so we
    # only trust paths whose body matches a known fingerprint.
    baseline = get(ctx, urljoin(base, "secscanner-nonexistent-a9f3c1e7"))
    soft_404 = baseline is not None and baseline.status_code == 200

    for path, (sev, desc) in SENSITIVE_PATHS.items():
        url = urljoin(base, path.lstrip("/"))
        resp = get(ctx, url)
        if resp is None or resp.status_code != 200:
            continue

        body = resp.text[:4096] if resp.text else ""
        fingerprints = FINGERPRINTS.get(path)
        if fingerprints:
            if not any(fp in body for fp in fingerprints):
                # 200 but content doesn't look like the real file -> likely a soft-404.
                continue
        elif soft_404:
            # No fingerprint to confirm with, and the server 200s everything.
            continue

        ctx.result.add(
            Finding(
                check=CHECK,
                title=desc,
                severity=sev,
                description=f"{path} returned HTTP 200 and looks publicly accessible.",
                evidence=f"GET {url} -> 200 ({len(resp.content)} bytes)",
                recommendation=f"Block public access to {path}; move secrets out of the web root.",
            )
        )
