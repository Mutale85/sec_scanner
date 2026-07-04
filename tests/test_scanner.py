"""Unit tests for secscanner. Run with: python -m unittest discover -s tests"""

import unittest

from requests.structures import CaseInsensitiveDict

from secscanner.checks import cookies, cors, headers, info_disclosure, resolve
from secscanner.core import ScanContext, ScanResult, Scanner, Severity, Target


class FakeResponse:
    """Minimal stand-in for requests.Response used by header-based checks."""

    def __init__(self, headers=None, status_code=200, url="https://example.com/", text=""):
        self.headers = CaseInsensitiveDict(headers or {})
        self.status_code = status_code
        self.url = url
        self.text = text
        self.content = text.encode()
        self.raw = None


def make_ctx(scheme="https", cached_response=None):
    target = Target.parse(f"{scheme}://example.com")
    result = ScanResult(target=target)
    ctx = ScanContext(target=target, result=result)
    if cached_response is not None:
        ctx.cache["base_response"] = cached_response
    return ctx


class TargetParseTest(unittest.TestCase):
    def test_bare_host_defaults_to_https(self):
        t = Target.parse("example.com")
        self.assertEqual(t.scheme, "https")
        self.assertEqual(t.host, "example.com")
        self.assertEqual(t.port, 443)
        self.assertEqual(t.url, "https://example.com/")

    def test_explicit_http_and_port(self):
        t = Target.parse("http://example.com:8080/path")
        self.assertEqual(t.scheme, "http")
        self.assertEqual(t.port, 8080)
        self.assertEqual(t.host, "example.com")

    def test_strips_query_and_fragment(self):
        t = Target.parse("https://example.com/x?a=1#frag")
        self.assertEqual(t.url, "https://example.com/x")

    def test_invalid_raises(self):
        with self.assertRaises(ValueError):
            Target.parse("http://")


class SeverityTest(unittest.TestCase):
    def test_ordering(self):
        self.assertGreater(Severity.HIGH, Severity.LOW)
        self.assertEqual(Severity.from_name("critical"), Severity.CRITICAL)


class HeadersCheckTest(unittest.TestCase):
    def test_missing_headers_flagged(self):
        ctx = make_ctx(cached_response=FakeResponse(headers={}))
        headers.run(ctx)
        titles = {f.title for f in ctx.result.findings}
        self.assertIn("Missing Content-Security-Policy", titles)
        self.assertIn("Missing Strict-Transport-Security (HSTS)", titles)

    def test_present_headers_not_flagged(self):
        good = {
            "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Permissions-Policy": "geolocation=()",
        }
        ctx = make_ctx(cached_response=FakeResponse(headers=good))
        headers.run(ctx)
        titles = {f.title for f in ctx.result.findings}
        # CSP frame-ancestors satisfies X-Frame-Options; nothing above should be flagged.
        self.assertNotIn("Missing Content-Security-Policy", titles)
        self.assertNotIn("Missing X-Frame-Options / frame-ancestors", titles)

    def test_weak_hsts_flagged(self):
        ctx = make_ctx(cached_response=FakeResponse(headers={"Strict-Transport-Security": "max-age=100"}))
        headers.run(ctx)
        self.assertTrue(any(f.title == "Weak HSTS max-age" for f in ctx.result.findings))


class CookiesCheckTest(unittest.TestCase):
    def test_insecure_cookie_flagged(self):
        resp = FakeResponse(headers={"Set-Cookie": "sid=abc; Path=/"})
        ctx = make_ctx(cached_response=resp)
        cookies.run(ctx)
        titles = {f.title for f in ctx.result.findings}
        self.assertIn("Cookie 'sid' missing Secure flag", titles)
        self.assertIn("Cookie 'sid' missing HttpOnly flag", titles)
        self.assertIn("Cookie 'sid' missing SameSite attribute", titles)

    def test_secure_cookie_clean(self):
        resp = FakeResponse(headers={"Set-Cookie": "sid=abc; Secure; HttpOnly; SameSite=Lax"})
        ctx = make_ctx(cached_response=resp)
        cookies.run(ctx)
        self.assertEqual(ctx.result.findings, [])


class InfoDisclosureTest(unittest.TestCase):
    def test_versioned_server_header(self):
        resp = FakeResponse(headers={"Server": "nginx/1.18.0", "X-Powered-By": "PHP"})
        ctx = make_ctx(cached_response=resp)
        info_disclosure.run(ctx)
        sevs = {f.title: f.severity for f in ctx.result.findings}
        self.assertEqual(sevs["Software disclosed via 'server' header"], Severity.LOW)
        self.assertEqual(sevs["Software disclosed via 'x-powered-by' header"], Severity.INFO)


class CorsCheckTest(unittest.TestCase):
    def test_wildcard_with_credentials_high(self):
        resp = FakeResponse(
            headers={
                "Access-Control-Allow-Origin": "*",
                "Access-Control-Allow-Credentials": "true",
            }
        )
        ctx = make_ctx(cached_response=resp)
        # Avoid the live reflection probe: monkeypatch requests.get to raise.
        import secscanner.checks.cors as cors_mod

        orig = cors_mod.requests.get
        cors_mod.requests.get = lambda *a, **k: (_ for _ in ()).throw(
            cors_mod.requests.RequestException("no network in test")
        )
        try:
            cors.run(ctx)
        finally:
            cors_mod.requests.get = orig
        self.assertTrue(
            any(f.title == "CORS allows any origin with credentials" for f in ctx.result.findings)
        )


class RegistryTest(unittest.TestCase):
    def test_resolve_default(self):
        checks = resolve(None)
        names = [n for n, _ in checks]
        self.assertIn("headers", names)
        self.assertNotIn("ports", names)

    def test_resolve_with_ports(self):
        names = [n for n, _ in resolve(None, include_ports=True)]
        self.assertIn("ports", names)

    def test_resolve_unknown_raises(self):
        with self.assertRaises(ValueError):
            resolve(["nope"])


class ScannerTest(unittest.TestCase):
    def test_failing_check_is_captured_not_fatal(self):
        def boom(ctx):
            raise RuntimeError("kaboom")

        def ok(ctx):
            ctx.result.add(
                __import__("secscanner.core", fromlist=["Finding"]).Finding(
                    check="ok", title="fine", severity=Severity.INFO
                )
            )

        scanner = Scanner(checks=[("boom", boom), ("ok", ok)])
        result = scanner.scan(Target.parse("https://example.com"))
        self.assertEqual(len(result.findings), 1)
        self.assertTrue(any("kaboom" in e for e in result.errors))


if __name__ == "__main__":
    unittest.main()
