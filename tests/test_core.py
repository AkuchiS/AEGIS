import os
import tempfile
import unittest

from aegis.core import findings as F
from aegis.core import report, store


def mk(fid, sev, status):
    return F.finding(fid, "host", fid, sev, status, "detail " + fid, why="why", steps=["step"], verify="verify")


class TestFindings(unittest.TestCase):
    def test_unknown_is_never_a_pass(self):
        fs = [F.unknown("a", "host", "A", "high", "no access")]
        self.assertEqual(fs[0]["status"], "unknown")
        self.assertEqual(F.to_fix(fs), [])
        self.assertEqual(len(F.not_checked(fs)), 1)

    def test_order_most_urgent_first(self):
        fs = [mk("low", "low", "fail"), mk("crit", "critical", "warn"), mk("high", "high", "fail"),
              mk("crit2", "critical", "fail")]
        self.assertEqual([f["id"] for f in F.to_fix(fs)], ["crit2", "crit", "high", "low"])

    def test_score_range(self):
        self.assertEqual(F.score([]), 100)
        self.assertEqual(F.score([mk(str(i), "critical", "fail") for i in range(5)]), 0)

    def test_bad_values_rejected(self):
        with self.assertRaises(ValueError):
            F.finding("x", "host", "x", "huge", "fail", "")


class TestReport(unittest.TestCase):
    def setUp(self):
        self.result = {"part": "host", "target": "box", "when": "2026-12-11 10:00", "score": 50,
                       "findings": [mk("a", "high", "fail"), F.unknown("b", "host", "B", "low", "no access",
                                                                       how_to_check="look yourself")]}

    def test_plan_has_steps_verify_and_not_checked(self):
        p = report.plan(self.result)
        self.assertIn("Fix this week", p)
        self.assertIn("**Check it worked:** verify", p)
        self.assertIn("## Not checked", p)
        self.assertIn("look yourself", p)
        self.assertIn("Nothing has been changed", p)

    def test_summary_mentions_unchecked(self):
        self.assertIn("1 could not be checked", report.summary(self.result))


class TestStore(unittest.TestCase):
    def test_save_load_diff_and_permissions(self):
        with tempfile.TemporaryDirectory() as d:
            os.environ["AEGIS_HOME"] = os.path.join(d, "a")
            try:
                store.save("host", {"findings": [mk("a", "high", "fail"), mk("b", "low", "pass")]})
                store.save("host", {"findings": [mk("a", "high", "pass"), mk("b", "low", "fail")]})
                self.assertEqual(os.stat(os.environ["AEGIS_HOME"]).st_mode & 0o777, 0o700)
                self.assertEqual(os.stat(os.path.join(os.environ["AEGIS_HOME"], "host-last.json")).st_mode & 0o777, 0o600)
                d_ = store.diff(store.load("host", "previous"), store.load("host"))
                self.assertEqual([f["id"] for f in d_["fixed"]], ["a"])
                self.assertEqual([f["id"] for f in d_["new_problems"]], ["b"])
            finally:
                del os.environ["AEGIS_HOME"]


if __name__ == "__main__":
    unittest.main()
