"""Registry of available checks.

Each entry maps a short check name to its ``run`` callable. Checks named in
``DEFAULT_CHECKS`` run unless the user narrows the set; ``OPTIONAL_CHECKS``
only run when explicitly requested (e.g. port scanning).
"""

from __future__ import annotations

from . import cookies, cors, exposed_files, headers, info_disclosure, ports, tls

REGISTRY = {
    "headers": headers.run,
    "tls": tls.run,
    "cookies": cookies.run,
    "info": info_disclosure.run,
    "cors": cors.run,
    "files": exposed_files.run,
    "ports": ports.run,
}

DEFAULT_CHECKS = ["headers", "tls", "cookies", "info", "cors", "files"]
OPTIONAL_CHECKS = ["ports"]


def resolve(names: list[str] | None, include_ports: bool = False) -> list[tuple[str, object]]:
    """Return a list of (name, fn) pairs for the requested checks."""
    if names:
        selected = names
    else:
        selected = list(DEFAULT_CHECKS)
        if include_ports:
            selected.append("ports")

    unknown = [n for n in selected if n not in REGISTRY]
    if unknown:
        raise ValueError(f"Unknown check(s): {', '.join(unknown)}. Available: {', '.join(REGISTRY)}")

    return [(name, REGISTRY[name]) for name in selected]
