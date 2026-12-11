"""Regression tests for the pre-publication review (Codex, 11 Dec 2026). One test per finding where testable."""
import os
import tempfile
import unittest
from unittest import mock

from aegis.host import common, linux, macos
from aegis.web import check as web

FAKE_KEY = "sk-" + "proj-" + "Ab3Cd5Ef7Gh9Ij1Kl3Mn5Op7Qr9St1Uv3Wx5Yz7"


class TestWebFixes(unittest.TestCase):
    def test_1_no_key_in_reported_urls(self):
        body = '<script src="https://cdn.other.com/a.js?key=%s"></script>' % FAKE_KEY
        out = repr(web.analyse_page(body, "https://x.com/", "x.com"))
        self.assertNotIn(FAKE_KEY, out)
        gen = '<meta name="generator" content="Site %s">' % FAKE_KEY
        self.assertNotIn(FAKE_KEY, repr(web.analyse_page(gen, "https://x.com/", "x.com")))

    def test_2_proxy_settings_in_environment_are_ignored(self):
        import importlib
        with mock.patch.dict(os.environ, {"https_proxy": "http://proxy.invalid:1", "http_proxy": "http://proxy.invalid:1",
                                          "HTTPS_PROXY": "http://proxy.invalid:1", "HTTP_PROXY": "http://proxy.invalid:1"}):
            mod = importlib.reload(web)
            proxied = [h for h in mod._OPENER.handlers if getattr(h, "proxies", None)]
        importlib.reload(web)
        self.assertEqual(proxied, [])

    def test_3_option_like_hosts_refused(self):
        for bad in ("+trace", "-x", "a..b", "exa_mple.com", "x" * 64 + ".com"):
            with self.subTest(bad=bad):
                with self.assertRaises(web.RefusedTarget):
                    web.normalise_target(bad)
        self.assertIsNone(web.dig("+trace", "TXT"))

    def test_13_cookie_value_cannot_fake_flags(self):
        r = web.analyse_cookies(["sid=SecureHttpOnlySameSite"], True)
        self.assertEqual(r[0]["status"], "warn")
        r = web.analyse_cookies(["a=1; Secure; HttpOnly; SameSite=Bogus"], True)
        self.assertEqual(r[0]["status"], "warn")
        r = web.analyse_cookies(["a=1; HttpOnly; SameSite=None"], True)
        self.assertIn("Secure", r[0]["detail"])

    def test_14_spf_all_and_double_dmarc(self):
        ids = lambda fs: {f["id"]: f["status"] for f in fs}
        self.assertEqual(ids(web.analyse_email("x.com", ["v=spf1 all"], ["v=DMARC1; p=reject"], []))["web.spf"], "fail")
        r = ids(web.analyse_email("x.com", ["v=spf1 -all"], ["v=DMARC1; p=reject", "v=DMARC1; p=none"], []))
        self.assertEqual(r["web.dmarc"], "fail")
        r = ids(web.analyse_email("x.com", ["v=spf1 -all"], ["v=DMARC1; rua=mailto:a@x.com"], []))
        self.assertEqual(r["web.dmarc"], "fail")
        r = ids(web.analyse_email("x.com", ["v=spf1 -all"], None, []))
        self.assertEqual(r["web.dmarc"], "unknown")

    def test_17_ipv6_authority(self):
        self.assertEqual(web.authority("::1", 8080), "[::1]:8080")
        self.assertEqual(web.normalise_target("http://[::1]:8080/"), ("http", "::1", 8080))


class TestMacFixes(unittest.TestCase):
    def test_6_unexpected_answers_are_unknown(self):
        with mock.patch.object(macos, "run", return_value=(1, "permission denied")):
            self.assertEqual(macos.screenlock()["status"], "unknown")
            self.assertEqual(macos.autologin()["status"], "unknown")
            self.assertEqual(macos.guest()["status"], "unknown")
            self.assertEqual(macos.simple("x", "X", "high", ["fdesetup", "status"], r"FileVault is On", r"FileVault is Off",
                                          "", "", "", [], "")["status"], "unknown")

    def test_6_missing_key_means_default_off(self):
        with mock.patch.object(macos, "run", return_value=(1, "Could not find key 'autoLoginUser' in domain")):
            self.assertEqual(macos.autologin()["status"], "pass")


class TestSSHFixes(unittest.TestCase):
    CFG = "port 2222\npermitrootlogin no\npasswordauthentication yes\nusepam yes\nkbdinteractiveauthentication no\n"

    def test_5_unknown_listeners_still_checks_settings(self):
        with mock.patch.object(common, "run", return_value=(0, self.CFG)), \
                mock.patch.object(common, "_has_match_blocks", return_value=False):
            ids = {f["id"]: f["status"] for f in common.ssh_findings(None, "linux", None)}
        self.assertEqual(ids["ssh.password"], "fail")
        self.assertEqual(ids["ssh.state"], "unknown")

    def test_5_custom_port_detected(self):
        with mock.patch.object(common, "run", return_value=(0, self.CFG)), \
                mock.patch.object(common, "_has_match_blocks", return_value=False):
            ids = {f["id"]: f["status"] for f in common.ssh_findings(None, "linux", [("0.0.0.0", 2222)])}
        self.assertEqual(ids["ssh.password"], "fail")
        with mock.patch.object(common, "run", return_value=(0, self.CFG)):
            ids = {f["id"]: f["status"] for f in common.ssh_findings(None, "linux", [("0.0.0.0", 22)])}
        self.assertEqual(ids, {"ssh.off": "pass"})

    def test_5_match_blocks_reported(self):
        with mock.patch.object(common, "run", return_value=(0, self.CFG)), \
                mock.patch.object(common, "_has_match_blocks", return_value=True):
            ids = {f["id"]: f["status"] for f in common.ssh_findings(True, "linux")}
        self.assertEqual(ids["ssh.match"], "unknown")


class TestLinuxFixes(unittest.TestCase):
    def test_7_unreadable_sysctls_unknown(self):
        with mock.patch.object(linux, "read", return_value=None):
            self.assertEqual(linux.sysctls()["status"], "unknown")

    def test_8_output_only_drop_is_not_inbound_protection(self):
        out_only = """table inet filter {
\tchain output {
\t\ttype filter hook output priority filter; policy accept;
\t\ttcp dport 25 drop
\t}
\tchain input {
\t\ttype filter hook input priority filter; policy accept; # drop later
\t\tct state established accept comment "we drop nothing"
\t}
}"""
        self.assertFalse(linux.nft_blocks_input(out_only))
        good = out_only.replace("hook input priority filter; policy accept;", "hook input priority filter; policy drop;")
        self.assertTrue(linux.nft_blocks_input(good))


class TestFileFixes(unittest.TestCase):
    def test_9_unreadable_files_are_reported(self):
        with tempfile.TemporaryDirectory() as home:
            locked = os.path.join(home, "locked")
            os.mkdir(locked)
            with open(os.path.join(locked, "a.txt"), "w") as fh:
                fh.write("x")
            os.chmod(locked, 0)
            try:
                fs = {f["id"]: f["status"] for f in common.home_findings(home, "linux")}
            finally:
                os.chmod(locked, 0o700)
            if os.geteuid() != 0:  # root can read anything
                self.assertEqual(fs["files.unreadable"], "unknown")


class TestSecondPass(unittest.TestCase):
    def test_key_in_url_path_hidden(self):
        self.assertNotIn(FAKE_KEY, web.safe_url("https://cdn.x.com/%s/a.js" % FAKE_KEY))

    def test_bad_url_does_not_crash(self):
        web.analyse_page('<script src="http://[bad"></script><form action="http://[x"></form>', "https://x.com/", "x.com")

    def test_base_href_and_formaction(self):
        r = {f["id"]: f["status"] for f in web.analyse_page('<base href="http://x.com/"><form action="/a"></form>', "https://x.com/", "x.com")}
        self.assertEqual(r["web.forms"], "fail")
        r = {f["id"]: f["status"] for f in web.analyse_page('<form action="/a"><button formaction="http://x.com/b">', "https://x.com/", "x.com")}
        self.assertEqual(r["web.forms"], "fail")

    def test_truncated_page_not_pass(self):
        r = {f["id"]: f["status"] for f in web.analyse_page("<p>hi</p>", "https://x.com/", "x.com", truncated=True)}
        self.assertEqual(r["web.forms"], "unknown")

    def test_frame_wildcards_fail(self):
        for h in ({"x-frame-options": "ALLOWALL"}, {"content-security-policy": "frame-ancestors *"}):
            r = {f["id"]: f["status"] for f in web.analyse_headers(h, True)}
            self.assertEqual(r["web.frames"], "fail", h)

    def test_header_key_hidden(self):
        self.assertNotIn(FAKE_KEY, repr(web.analyse_headers({"server": "nginx " + FAKE_KEY}, True)))

    def test_spf_all_mid_record(self):
        r = {f["id"]: f["status"] for f in web.analyse_email("x.com", ["v=spf1 all include:e.com"], ["v=DMARC1; p=reject"], [])}
        self.assertEqual(r["web.spf"], "fail")

    def test_partial_sysctl_unknown(self):
        vals = iter(["2"] + [None] * 50)
        with mock.patch.object(linux, "read", side_effect=lambda *a, **k: next(vals)):
            self.assertEqual(linux.sysctls()["status"], "unknown")

    def test_nft_stops_at_chain_end(self):
        t = """table inet f {
\tchain input {
\t\ttype filter hook input priority 0; policy accept;
\t}
\tchain fwd {
\t\ttype filter hook forward priority 0;
\t\tdrop
\t}
}"""
        self.assertFalse(linux.nft_blocks_input(t))

    def test_store_refuses_symlink(self):
        from aegis.core import store
        with tempfile.TemporaryDirectory() as d:
            target = os.path.join(d, "elsewhere")
            os.mkdir(target)
            link = os.path.join(d, "home")
            os.symlink(target, link)
            with mock.patch.dict(os.environ, {"AEGIS_HOME": link}):
                with self.assertRaises(OSError):
                    store.save("host", {"x": 1})
            self.assertEqual(os.listdir(target), [])

    def test_long_screenlock_fails(self):
        with mock.patch.object(macos, "run", return_value=(0, "screenLock delay is 86400 seconds")):
            self.assertEqual(macos.screenlock()["status"], "fail")


class TestThirdPass(unittest.TestCase):
    JWT = "eyJhbGciOiJIUzI1NiJ9." + "eyJzdWIiOiIxMjM0NTY3ODkwIn0." + "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"

    def test_jwt_prefix_not_leaked(self):
        self.assertNotIn("eyJhbGci", web.safe_text("Bearer " + self.JWT, 20))

    def test_frame_ancestors_overrides_xfo(self):
        h = {"x-frame-options": "DENY", "content-security-policy": "frame-ancestors *"}
        self.assertEqual({f["id"]: f["status"] for f in web.analyse_headers(h, True)}["web.frames"], "fail")

    def test_weak_csp_not_pass(self):
        for v in ("upgrade-insecure-requests", "default-src *", "script-src 'self' 'unsafe-inline'"):
            r = {f["id"]: f["status"] for f in web.analyse_headers({"content-security-policy": v}, True)}
            self.assertEqual(r["web.csp"], "warn", v)
        r = {f["id"]: f["status"] for f in web.analyse_headers({"content-security-policy": "default-src 'self'"}, True)}
        self.assertEqual(r["web.csp"], "pass")

    def test_unsafe_referrer(self):
        r = {f["id"]: f["status"] for f in web.analyse_headers({"referrer-policy": "unsafe-url"}, True)}
        self.assertEqual(r["web.referrer"], "fail")

    def test_bad_redirect_and_redirect_cookies(self):
        calls = []
        redirect = {"status": 302, "headers": {"location": "/en/"}, "cookies": ["sid=1"], "body": "", "error": ""}
        bad = {"status": 302, "headers": {"location": "http://[bad"}, "cookies": [], "body": "", "error": ""}
        ok = {"status": 200, "headers": {}, "cookies": [], "body": "", "error": ""}
        fail = {"status": None, "headers": {}, "cookies": [], "body": "", "error": "x"}
        for first, expect in ((redirect, "warn"), (bad, None)):
            seq = iter([first, ok, fail])
            with mock.patch.object(web, "tls_info", return_value={"kind": "connect", "error": "x"}), \
                    mock.patch.object(web, "fetch", side_effect=lambda *a, **k: next(seq, fail)), \
                    mock.patch.object(web, "PAUSE", 0), mock.patch.object(web, "which", return_value=None):
                r = web.check("http://127.0.0.1:8080", "test")
            ids = {f["id"]: f["status"] for f in r["findings"]}
            if expect:
                self.assertEqual(ids["web.cookies"], expect)


class TestFourthPass(unittest.TestCase):
    def test_secure_required_even_without_https_ok(self):
        r = web.analyse_cookies(["session=opaque; HttpOnly; SameSite=Lax"], False)
        self.assertEqual(r[0]["status"], "warn")
        self.assertIn("Secure", r[0]["detail"])


if __name__ == "__main__":
    unittest.main()
