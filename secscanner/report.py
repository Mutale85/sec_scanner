"""Render scan results as human-readable text or JSON."""

from __future__ import annotations

import json

from .core import ScanResult, Severity

# ANSI colors per severity (used only when output is a TTY).
COLORS = {
    Severity.CRITICAL: "\033[95m",
    Severity.HIGH: "\033[91m",
    Severity.MEDIUM: "\033[93m",
    Severity.LOW: "\033[94m",
    Severity.INFO: "\033[90m",
}
RESET = "\033[0m"
BOLD = "\033[1m"


def to_json(result: ScanResult, indent: int = 2) -> str:
    return json.dumps(result.to_dict(), indent=indent)


def to_text(result: ScanResult, color: bool = True) -> str:
    def c(text: str, code: str) -> str:
        return f"{code}{text}{RESET}" if color else text

    lines: list[str] = []
    t = result.target
    lines.append(c(f"Security scan report — {t.url}", BOLD))
    lines.append(f"Host: {t.host}:{t.port}    Duration: {result.duration:.2f}s")
    lines.append("")

    findings = sorted(result.findings, key=lambda f: f.severity, reverse=True)
    if not findings:
        lines.append(c("No findings. ", "\033[92m") + "Nothing flagged by the selected checks.")
    else:
        for f in findings:
            code = COLORS.get(f.severity, "")
            lines.append(f"{c(f'[{f.severity.name}]', code)} {c(f.title, BOLD)}  ({f.check})")
            if f.description:
                lines.append(f"    {f.description}")
            if f.evidence:
                lines.append(f"    evidence: {f.evidence}")
            if f.recommendation:
                lines.append(f"    fix: {f.recommendation}")
            lines.append("")

    counts = result.counts()
    summary = "  ".join(
        f"{sev.name}: {counts[sev.name]}" for sev in reversed(Severity) if counts[sev.name]
    )
    lines.append(c("Summary: ", BOLD) + (summary or "no findings"))

    if result.errors:
        lines.append("")
        lines.append(c(f"{len(result.errors)} error(s) during scan:", "\033[93m"))
        for err in result.errors:
            lines.append(f"    - {err}")

    return "\n".join(lines)
