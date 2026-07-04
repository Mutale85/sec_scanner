# secscanner

A safe, non-destructive **website & system security scanner** for **authorized** testing.

`secscanner` fetches a target with a minimal number of requests and reports common
security weaknesses — missing HTTP hardening, weak TLS, insecure cookies, information
disclosure, CORS misconfiguration, exposed sensitive files, and (optionally) open ports.
It performs only passive and *light* active checks: it does **not** exploit, fuzz, brute
force, crawl, or send destructive payloads.

> ⚠️ **Legal notice.** Only scan systems you own or are explicitly authorized to test.
> Unauthorized scanning may be illegal (e.g. the US CFAA or the UK Computer Misuse Act)
> and unethical. The tool refuses to run without the `--authorize` flag.

## Install

```bash
pip install -r requirements.txt      # just needs `requests`
# or install as a package (provides the `secscanner` command):
pip install -e .
```

## Usage

```bash
# Run the default checks against a site you are authorized to test:
python -m secscanner https://example.com --authorize

# Include the optional TCP port scan:
python -m secscanner example.com --authorize --ports

# Machine-readable output for pipelines:
python -m secscanner https://example.com --authorize --json > report.json

# CI gate: exit non-zero if anything MEDIUM or worse is found:
python -m secscanner https://example.com --authorize --fail-on medium

# Be polite to the target (0.5s between requests) and pick specific checks:
python -m secscanner https://example.com --authorize --rate-limit 0.5 --checks headers,tls,cookies
```

### Key options

| Flag | Purpose |
|------|---------|
| `--authorize` | Required. Confirms you have permission to test the target. |
| `--checks a,b` | Run only the named checks (default: all except `ports`). |
| `--ports` | Also run the optional TCP connect port scan. |
| `--rate-limit S` | Minimum seconds between outbound requests. |
| `--timeout S` | Per-request timeout (default 10s). |
| `--insecure` | Don't verify TLS when fetching pages (cert issues are still reported). |
| `--json` | Emit JSON instead of the text report. |
| `--fail-on LEVEL` | Exit `1` if any finding is at/above `info|low|medium|high|critical`. |

## Checks

| Name | What it looks for | Kind |
|------|-------------------|------|
| `headers` | Missing/weak security headers (CSP, HSTS, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy) | passive |
| `tls` | HTTPS availability, certificate validity/expiry, obsolete TLS protocols | passive |
| `cookies` | Missing `Secure`, `HttpOnly`, `SameSite` attributes | passive |
| `info` | Server/framework version disclosure via response headers | passive |
| `cors` | Wildcard-with-credentials and arbitrary-Origin reflection | light active |
| `files` | A short list of commonly-exposed sensitive paths (`.git/config`, `.env`, backups, …), with soft-404 baselining | light active |
| `ports` *(optional)* | TCP connect scan of common service ports | light active |

## Exit codes

| Code | Meaning |
|------|---------|
| `0` | Scan completed (and below `--fail-on` threshold if set). |
| `1` | A finding met or exceeded `--fail-on`. |
| `2` | Bad usage / arguments. |
| `3` | Refused: `--authorize` not supplied. |

## Design

- **Non-destructive by default.** No exploitation, fuzzing, or crawling.
- **Few requests.** The base page is fetched once and shared across header-based checks.
- **Resilient.** A failing check records an error and never aborts the whole scan.
- **Rate-limitable.** `--rate-limit` throttles every outbound request.
- **Extensible.** Add a module under `secscanner/checks/` exposing `run(ctx)` and register
  it in `secscanner/checks/__init__.py`.

## Development

```bash
python -m unittest discover -s tests -v
```

The test suite runs offline (no network) using fake responses.

## License

MIT
