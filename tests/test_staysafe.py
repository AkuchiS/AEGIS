"""Stay safe afterwards: starting point, what changed, schedule instructions, if-hacked card."""
import io
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

from aegis import cli
from aegis.core import staysafe, store
from aegis.core.findings import finding, unknown


def _result(target, *found, part="host", when="2026-12-01 10:00"):
    return {"part": part, "target": target, "when": when, "score": 90, "findings": list(found)}


def _run(argv):
    out = io.StringIO()
    with redirect_stdout(out):
        code = cli.main(argv)
    return code, out.getvalue()


class TestStaySafe(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.env = mock.patch.dict(os.environ, {"AEGIS_HOME": os.path.join(self.tmp.name, "store")})
        self.env.start()

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    def test_baseline_saved_owner_only_and_compared(self):
        bad = finding("mac.firewall", "host", "Firewall", "medium", "fail", "Off.", "w", ["s"], "v")
        good = finding("mac.firewall", "host", "Firewall", "medium", "pass", "On.")
        store.save("host", _result("mac", bad))
        code, out = _run(["baseline"])
        self.assertEqual(code, 0)
        path = os.path.join(store.home(), "host-baseline.json")
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        with mock.patch("aegis.host.check", return_value=_result("mac", good, when="2027-01-01 10:00")):
            code, out = _run(["watch"])
        self.assertIn("Since your starting point (2026-12-01 10:00)", out)
        self.assertIn("Fixed since your starting point: 1", out)
        self.assertIn("aegis schedule", out)
        self.assertNotIn("--help-schedule", out)

    def test_baseline_needs_a_check_first(self):
        code, out = _run(["baseline", "web"])
        self.assertEqual(code, 2)
        self.assertIn("aegis check web <site>", out)

    def test_baseline_refuses_planted_link(self):
        store.save("host", _result("mac"))
        target = os.path.join(self.tmp.name, "victim.txt")
        with open(target, "w") as fh:
            fh.write("keep")
        os.symlink(target, os.path.join(store.home(), "host-baseline.json"))
        store.save_baseline("host", _result("mac"))
        with open(target) as fh:
            self.assertEqual(fh.read(), "keep")
        self.assertFalse(os.path.islink(os.path.join(store.home(), "host-baseline.json")))

    def test_check_that_stops_working_is_reported(self):
        was = finding("mac.firewall", "host", "Firewall", "medium", "pass", "On.")
        now = unknown("mac.firewall", "host", "Firewall", "medium", "no answer", how_to_check="x")
        d = store.diff(_result("mac", was), _result("mac", now))
        self.assertEqual([f["id"] for f in d["now_unchecked"]], ["mac.firewall"])
        from aegis.core import report
        self.assertIn("Could not be checked this time (it could before): 1", report.changes(d))

    def test_other_site_is_not_compared(self):
        a = _result("a.test", part="web")
        a["url"] = "https://a.test"
        b = _result("b.test", part="web")
        b["url"] = "https://b.test"
        self.assertFalse(store.same_target(a, b))
        self.assertTrue(store.same_target(a, dict(a)))

    def test_schedule_prints_only_and_names_this_copy(self):
        text = staysafe.schedule_text(["host", "agent"], system="Darwin")
        self.assertIn("crontab -e", text)
        self.assertIn("watch host", text)
        self.assertIn("watch agent", text)
        self.assertIn("AEGIS_HOME=", text)  # keeps a custom results folder
        self.assertIn("Full Disk Access", text)
        self.assertIn("To stop it", text)
        self.assertNotIn("Full Disk Access", staysafe.schedule_text(["host"], system="Linux"))
        with mock.patch("subprocess.run") as run, mock.patch("os.system") as system:
            _run(["schedule"])
        run.assert_not_called()
        system.assert_not_called()

    def test_hacked_card_per_system_and_lists_found_keys(self):
        mac = staysafe.hacked_card("Darwin")
        linux = staysafe.hacked_card("Linux")
        self.assertIn("LaunchAgents", mac)
        self.assertNotIn("systemctl", mac)
        self.assertIn("systemctl list-timers", linux)
        for text in (mac, linux):
            self.assertIn("Email first", text)
            self.assertIn("authorized_keys", text)
        key = finding("files.keys.open", "host", "Keys", "high", "fail", "~/x.env: OpenAI key", "w", ["s"], "v")
        self.assertIn("~/x.env: OpenAI key", staysafe.hacked_card("Darwin", [key]))
        store.save("host", _result("mac", key))
        out_file = os.path.join(self.tmp.name, "card.md")
        code, out = _run(["hacked", "--out", out_file])
        self.assertEqual(code, 0)
        with open(out_file) as fh:
            self.assertIn("~/x.env: OpenAI key", fh.read())

    def test_failed_save_keeps_old_starting_point(self):
        store.save_baseline("host", _result("mac", when="first"))
        with mock.patch("os.fsync", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                store.save_baseline("host", _result("mac", when="second"))
        self.assertEqual(store.load("host", "baseline")["when"], "first")
        leftovers = [n for n in os.listdir(store.home()) if n.endswith(".tmp")]
        self.assertEqual(leftovers, [])

    def test_refuses_folder_others_can_change(self):
        shared = os.path.join(self.tmp.name, "shared")
        os.mkdir(shared)
        os.chmod(shared, 0o777)
        with mock.patch.dict(os.environ, {"AEGIS_HOME": os.path.join(shared, "store")}):
            with self.assertRaises(OSError):
                store.save("host", _result("mac"))

    def test_refuses_results_folder_that_is_a_link(self):
        real = os.path.join(self.tmp.name, "elsewhere")
        os.mkdir(real, 0o700)
        os.symlink(real, store.home())
        with self.assertRaises(OSError):
            store.save("host", _result("mac"))
        self.assertEqual(os.listdir(real), [])

    def test_load_does_not_follow_planted_link(self):
        store.save("host", _result("mac"))
        secret = os.path.join(self.tmp.name, "other.json")
        with open(secret, "w") as fh:
            fh.write('{"findings": [], "planted": true}')
        last = os.path.join(store.home(), "host-last.json")
        os.unlink(last)
        os.symlink(secret, last)
        self.assertIsNone(store.load("host"))

    def test_checks_that_vanish_are_reported(self):
        hdr = finding("web.csp", "web", "Content rules", "medium", "pass", "Present.")
        page = unknown("web.page", "web", "Home page", "high", "did not answer", how_to_check="x")
        d = store.diff(_result("a", hdr), _result("a", page))
        ids = sorted(f["id"] for f in d["now_unchecked"])
        self.assertEqual(ids, ["web.csp"])
        self.assertIn("Not in this check at all", d["now_unchecked"][0]["detail"])

    def test_schedule_web_names_site_and_confirms(self):
        self.assertIn("Which website?", staysafe.schedule_text(["web"]))
        text = staysafe.schedule_text(["web"], site="example.com")
        self.assertIn("watch web https://example.com --i-own-this", text)
        self.assertIn("you own example.com", text)
        code, out = _run(["schedule", "web", "10.0.0.0/8"])
        self.assertEqual(code, 2)
        self.assertIn("Refused", out)

    def test_schedule_line_is_safe_for_cron(self):
        odd = os.path.join(self.tmp.name, "AEGIS 100% it's")
        with mock.patch.dict(os.environ, {"AEGIS_HOME": odd}):
            line = [l for l in staysafe.schedule_text(["host"]).splitlines() if l.strip().startswith("0 10 1")][0]
        self.assertNotRegex(line, r"(?<!\\)%")  # every % escaped for cron
        self.assertIn("umask 077;", line)
        self.assertIn("watch host --log", line)
        self.assertNotIn(">>", line)  # the shell never opens the log path itself
        self.assertRegex(line, r"&& AEGIS_HOME=.+ \S*python\S* -B -m aegis watch host")  # setting reaches Python
        with mock.patch.dict(os.environ, {"AEGIS_HOME": os.path.join(self.tmp.name, "a\nb")}):
            with self.assertRaises(ValueError):
                staysafe.schedule_text(["host"])

    def test_schedule_uses_relative_home_as_absolute(self):
        with mock.patch.dict(os.environ, {"AEGIS_HOME": "rel/dir"}):
            self.assertTrue(os.path.isabs(store.home()))

    def test_hacked_card_safe_order(self):
        for system in ("Darwin", "Linux"):
            t = staysafe.hacked_card(system)
            self.assertLess(t.index("IT or security team"), t.index("Cut it off"))
            self.assertIn("forwarding rules", t)
            self.assertIn("recovery phone numbers", t)
            self.assertIn("connected apps", t)
            self.assertLess(t.index("Check the copy opens"), t.index("Erase") if "Erase" in t else t.index("erase and"))
            self.assertIn("do not delete yet", t)
        self.assertIn("macOS Recovery", staysafe.hacked_card("Darwin"))

    def test_link_inside_folder_others_control_is_refused(self):
        # AEGIS_HOME = <shared, changeable by anyone>/link/results : the shared folder must stop us
        real = os.path.join(self.tmp.name, "real")
        os.makedirs(os.path.join(real, "results"), 0o700)
        shared = os.path.join(self.tmp.name, "shared")
        os.mkdir(shared)
        os.chmod(shared, 0o777)
        os.symlink(real, os.path.join(shared, "link"))
        with mock.patch.dict(os.environ, {"AEGIS_HOME": os.path.join(shared, "link", "results")}):
            with self.assertRaises(OSError):
                store.save("host", _result("mac"))
        self.assertEqual(os.listdir(os.path.join(real, "results")), [])

    def test_link_owned_by_someone_else_is_not_followed(self):
        real = os.path.join(self.tmp.name, "real")
        os.makedirs(os.path.join(real, "results"), 0o700)
        link = os.path.join(self.tmp.name, "link")
        os.symlink(real, link)
        true_stat = os.stat

        def stat_as_other(path, *a, **k):
            st = true_stat(path, *a, **k)
            if path == "link" and not k.get("follow_symlinks", True):
                return os.stat_result((st.st_mode, st.st_ino, st.st_dev, st.st_nlink, os.getuid() + 12345)
                                      + tuple(st)[5:])
            return st
        with mock.patch.dict(os.environ, {"AEGIS_HOME": os.path.join(link, "results")}):
            with mock.patch("os.stat", side_effect=stat_as_other):
                with self.assertRaises(OSError):
                    store.save("host", _result("mac"))
            store.save("host", _result("mac"))  # the same link, owned by you, is fine
        self.assertIn("host-last.json", os.listdir(os.path.join(real, "results")))

    def test_folder_owned_by_someone_else_is_refused(self):
        with mock.patch("os.getuid", return_value=os.getuid() + 12345):
            with self.assertRaises(OSError):
                store.save("host", _result("mac"))

    def test_log_written_by_aegis_owner_only_never_through_link(self):
        bad = finding("mac.firewall", "host", "Firewall", "medium", "fail", "Off.", "w", ["s"], "v")
        with mock.patch("aegis.host.check", return_value=_result("mac", bad)):
            code, out = _run(["watch", "--log"])
        self.assertEqual((code, out), (0, ""))
        log = os.path.join(store.home(), "watch.log")
        self.assertEqual(os.stat(log).st_mode & 0o777, 0o600)
        with open(log) as fh:
            self.assertIn("aegis watch", fh.read())
        os.unlink(log)
        victim = os.path.join(self.tmp.name, "victim")
        with open(victim, "w") as fh:
            fh.write("keep")
        os.symlink(victim, log)
        with mock.patch("aegis.host.check", return_value=_result("mac", bad)):
            with self.assertRaises(OSError):
                _run(["watch", "--log"])
        with open(victim) as fh:
            self.assertEqual(fh.read(), "keep")

    def test_baseline_agent_message(self):
        code, out = _run(["baseline", "agent"])
        self.assertIn("aegis check agent", out)

    def test_help_lists_new_commands(self):
        code, out = _run(["--help"])
        for word in ("aegis baseline", "aegis schedule", "aegis hacked"):
            self.assertIn(word, out)


if __name__ == "__main__":
    unittest.main()
