import http.server
import threading
import unittest
from unittest import mock

from aegis import cli
from aegis.web import check as web


class TestTargets(unittest.TestCase):
    def test_refuses_more_than_one_site(self):
        for bad in ("a.com b.com", "a.com,b.com", "*.example.com", "10.0.0.0/24", "", "ftp://x.com"):
            with self.subTest(bad=bad):
                with self.assertRaises(web.RefusedTarget):
                    web.normalise_target(bad)

    def test_accepts_one_site(self):
        self.assertEqual(web.normalise_target("Example.com"), ("https", "example.com", None))
        self.assertEqual(web.normalise_target("http://localhost:8000/x"), ("http", "localhost", 8000))

    def test_cli_needs_ownership_confirmation(self):
        with mock.patch("sys.stdin.isatty", return_value=False), mock.patch.object(web, "check") as chk:
            rc = cli.main(["check", "web", "example.com"])
        self.assertEqual(rc, 2)
        chk.assert_not_called()


class TestAnalysis(unittest.TestCase):
    def ids(self, fs):
        return {f["id"]: f["status"] for f in fs}

    def test_bare_headers(self):
        r = self.ids(web.analyse_headers({"server": "nginx/1.18.0"}, True))
        self.assertEqual(r["web.hsts"], "fail")
        self.assertEqual(r["web.frames"], "fail")
        self.assertEqual(r["web.versions"], "warn")

    def test_good_headers(self):
        h = {"strict-transport-security": "max-age=31536000", "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
             "x-content-type-options": "nosniff", "referrer-policy": "no-referrer", "server": "cloudflare"}
        self.assertTrue(all(s == "pass" for s in self.ids(web.analyse_headers(h, True)).values()))

    def test_cookies(self):
        r = web.analyse_cookies(["sid=1; Path=/", "ok=1; Secure; HttpOnly; SameSite=Lax"], True)
        self.assertEqual(r[0]["status"], "warn")
        self.assertIn("sid", r[0]["detail"])
        self.assertNotIn("ok (", r[0]["detail"])

    def test_page(self):
        body = ('<meta name="generator" content="WordPress 6.0"><form action="http://x.com/post"></form>'
                '<script src="https://cdn.other.com/a.js"></script><img src="http://x.com/a.png">')
        r = self.ids(web.analyse_page(body, "https://x.com/", "x.com"))
        self.assertEqual(r["web.forms"], "fail")
        self.assertEqual(r["web.mixed"], "fail")
        self.assertEqual(r["web.thirdparty"], "warn")
        self.assertEqual(r["web.generator"], "info")

    def test_email(self):
        r = self.ids(web.analyse_email("x.com", [], [], []))
        self.assertEqual(r["web.spf"], "fail")
        self.assertEqual(r["web.dmarc"], "fail")
        r = self.ids(web.analyse_email("x.com", ["v=spf1 include:_spf.google.com ~all"], ["v=DMARC1; p=reject"], ["mx"]))
        self.assertEqual(r["web.spf"], "pass")
        self.assertEqual(r["web.dmarc"], "pass")
        r = self.ids(web.analyse_email("x.com", ["v=spf1 +all"], ["v=DMARC1; p=none"], []))
        self.assertEqual(r["web.spf"], "fail")
        self.assertEqual(r["web.dmarc"], "warn")
        self.assertEqual(web.analyse_email("x.com", None, None, None)[0]["status"], "unknown")


class _Handler(http.server.BaseHTTPRequestHandler):
    seen = []

    def do_GET(self):
        _Handler.seen.append((self.path, self.headers.get("User-Agent")))
        if self.path == "/":
            self.send_response(200)
            self.send_header("Set-Cookie", "sid=abc; Path=/")
            self.end_headers()
            self.wfile.write(b"<html><form action='/login'></form></html>")
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, *a):
        pass


class TestEndToEnd(unittest.TestCase):
    def test_local_site_requests_are_few_and_named(self):
        srv = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            with mock.patch.object(web, "PAUSE", 0):
                res = web.check("http://localhost:%d" % srv.server_port, "test")
        finally:
            srv.shutdown()
        paths = [p for p, _ in _Handler.seen]
        self.assertEqual(paths, ["/", "/.well-known/security.txt"])
        self.assertTrue(all(ua.startswith("AEGIS-Web/") for _, ua in _Handler.seen))
        ids = {f["id"]: f["status"] for f in res["findings"]}
        self.assertEqual(ids["web.redirect"], "fail")  # plain http, no https
        self.assertEqual(res["attestation"], "test")


if __name__ == "__main__":
    unittest.main()
