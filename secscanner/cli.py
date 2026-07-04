"""Command-line interface for secscanner."""

from __future__ import annotations

import argparse
import sys

from . import __version__
from .checks import DEFAULT_CHECKS, OPTIONAL_CHECKS, REGISTRY, resolve
from .core import Scanner, Severity, Target
from .report import to_json, to_text

AUTH_NOTICE = (
    "LEGAL NOTICE: Only scan systems you own or are explicitly authorized to test.\n"
    "Unauthorized scanning may be illegal (e.g. CFAA, Computer Misuse Act) and unethical."
)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="secscanner",
        description="Safe, non-destructive web & system security scanner for authorized testing.",
        epilog=AUTH_NOTICE,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("target", nargs="?", help="URL or host to scan, e.g. https://example.com")
    p.add_argument(
        "--authorize",
        action="store_true",
        help="Confirm you are authorized to scan the target (required to run).",
    )
    p.add_argument(
        "--checks",
        help=f"Comma-separated checks to run. Available: {', '.join(REGISTRY)}. "
        f"Default: {', '.join(DEFAULT_CHECKS)}.",
    )
    p.add_argument(
        "--ports",
        action="store_true",
        help=f"Also run the optional port scan ({', '.join(OPTIONAL_CHECKS)}).",
    )
    p.add_argument("--timeout", type=float, default=10.0, help="Per-request timeout in seconds.")
    p.add_argument(
        "--rate-limit",
        type=float,
        default=0.0,
        metavar="SECONDS",
        help="Minimum delay between outbound requests (be polite / avoid tripping WAFs).",
    )
    p.add_argument(
        "--insecure",
        action="store_true",
        help="Do not verify TLS certificates when fetching pages (still reports cert issues).",
    )
    p.add_argument("--json", action="store_true", help="Output machine-readable JSON.")
    p.add_argument("--no-color", action="store_true", help="Disable ANSI colors in text output.")
    p.add_argument(
        "--fail-on",
        choices=[s.name.lower() for s in Severity],
        help="Exit non-zero if any finding is at or above this severity (for CI).",
    )
    p.add_argument("--version", action="version", version=f"secscanner {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.target:
        parser.print_help(sys.stderr)
        return 2

    if not args.authorize:
        print(AUTH_NOTICE, file=sys.stderr)
        print(
            "\nRefusing to scan without authorization. Re-run with --authorize once you "
            "have permission to test this target.",
            file=sys.stderr,
        )
        return 3

    try:
        target = Target.parse(args.target)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    check_names = [c.strip() for c in args.checks.split(",")] if args.checks else None
    try:
        checks = resolve(check_names, include_ports=args.ports)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    scanner = Scanner(
        checks=checks,
        timeout=args.timeout,
        rate_limit=args.rate_limit,
        verify_tls=not args.insecure,
    )

    if not args.json:
        print(f"Scanning {target.url} ...", file=sys.stderr)

    result = scanner.scan(target)

    if args.json:
        print(to_json(result))
    else:
        color = sys.stdout.isatty() and not args.no_color
        print(to_text(result, color=color))

    if args.fail_on:
        threshold = Severity.from_name(args.fail_on)
        top = result.max_severity()
        if top is not None and top >= threshold:
            return 1
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
