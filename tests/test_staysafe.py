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

    def test_help_lists_new_commands(self):
        code, out = _run(["--help"])
        for word in ("aegis baseline", "aegis schedule", "aegis hacked"):
            self.assertIn(word, out)


if __name__ == "__main__":
    unittest.main()
