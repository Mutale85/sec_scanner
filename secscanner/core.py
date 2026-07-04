"""Core data models and the scan orchestrator."""

from __future__ import annotations

import time
from dataclasses import dataclass, field, asdict
from enum import IntEnum
from typing import Callable, Optional
from urllib.parse import urlparse, urlunparse


class Severity(IntEnum):
    """Ordered severity levels. Higher value == more severe."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def from_name(cls, name: str) -> "Severity":
        return cls[name.strip().upper()]

    def __str__(self) -> str:  # pragma: no cover - trivial
        return self.name


@dataclass
class Finding:
    """A single issue (or observation) produced by a check."""

    check: str
    title: str
    severity: Severity
    description: str = ""
    evidence: str = ""
    recommendation: str = ""

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = self.severity.name
        return d


@dataclass
class Target:
    """Normalized description of what is being scanned."""

    raw: str
    url: str
    scheme: str
    host: str
    port: int

    @classmethod
    def parse(cls, raw: str, default_scheme: str = "https") -> "Target":
        raw = raw.strip()
        if "://" not in raw:
            raw_with_scheme = f"{default_scheme}://{raw}"
        else:
            raw_with_scheme = raw
        p = urlparse(raw_with_scheme)
        scheme = p.scheme or default_scheme
        host = p.hostname
        if not host:
            raise ValueError(f"Could not parse a host from target: {raw!r}")
        port = p.port or (443 if scheme == "https" else 80)
        # Rebuild a clean base URL (drop params/query/fragment).
        netloc = host if not p.port else f"{host}:{p.port}"
        url = urlunparse((scheme, netloc, p.path or "/", "", "", ""))
        return cls(raw=raw, url=url, scheme=scheme, host=host, port=port)


@dataclass
class ScanResult:
    """Aggregated output of a scan run."""

    target: Target
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    started_at: float = 0.0
    finished_at: float = 0.0

    @property
    def duration(self) -> float:
        return max(0.0, self.finished_at - self.started_at)

    def add(self, finding: Finding) -> None:
        self.findings.append(finding)

    def counts(self) -> dict[str, int]:
        c = {s.name: 0 for s in Severity}
        for f in self.findings:
            c[f.severity.name] += 1
        return c

    def max_severity(self) -> Optional[Severity]:
        if not self.findings:
            return None
        return max(f.severity for f in self.findings)

    def to_dict(self) -> dict:
        return {
            "target": {
                "raw": self.target.raw,
                "url": self.target.url,
                "host": self.target.host,
                "port": self.target.port,
            },
            "duration_seconds": round(self.duration, 3),
            "counts": self.counts(),
            "findings": [f.to_dict() for f in self.findings],
            "errors": self.errors,
        }


# A check is a callable that receives a ScanContext and appends findings.
CheckFn = Callable[["ScanContext"], None]


@dataclass
class ScanContext:
    """Shared state passed to each check during a scan."""

    target: Target
    result: ScanResult
    timeout: float = 10.0
    rate_limit: float = 0.0  # seconds to sleep between network requests
    user_agent: str = "secscanner/0.1 (+authorized-testing)"
    verify_tls: bool = True
    cache: dict = field(default_factory=dict)
    _last_request: float = 0.0

    def throttle(self) -> None:
        """Enforce the configured delay between outbound requests."""
        if self.rate_limit <= 0:
            return
        elapsed = time.monotonic() - self._last_request
        wait = self.rate_limit - elapsed
        if wait > 0:
            time.sleep(wait)
        self._last_request = time.monotonic()


class Scanner:
    """Runs a set of checks against a target and collects findings."""

    def __init__(
        self,
        checks: list[tuple[str, CheckFn]],
        timeout: float = 10.0,
        rate_limit: float = 0.0,
        verify_tls: bool = True,
    ) -> None:
        self.checks = checks
        self.timeout = timeout
        self.rate_limit = rate_limit
        self.verify_tls = verify_tls

    def scan(self, target: Target) -> ScanResult:
        result = ScanResult(target=target, started_at=time.time())
        ctx = ScanContext(
            target=target,
            result=result,
            timeout=self.timeout,
            rate_limit=self.rate_limit,
            verify_tls=self.verify_tls,
        )
        for name, fn in self.checks:
            try:
                fn(ctx)
            except Exception as exc:  # a failing check must not abort the scan
                result.errors.append(f"{name}: {type(exc).__name__}: {exc}")
        result.finished_at = time.time()
        return result
