"""Every result that needs action says why, how to fix it step by step, and how to check it worked;
every "could not check" result says why it matters and how to check by hand."""
import ast
import glob
import os
import unittest

from aegis.core import findings, report

ROOT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "aegis")
FINDING_ARGS = ("fid", "area", "title", "severity", "status", "detail", "why", "steps", "verify")
UNKNOWN_ARGS = ("fid", "area", "title", "severity", "reason", "why", "how_to_check")


def _calls():
    for path in sorted(glob.glob(os.path.join(ROOT, "**", "*.py"), recursive=True)):
        if path.endswith(os.path.join("core", "findings.py")):
            continue
        with open(path) as fh:
            tree = ast.parse(fh.read())
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            name = getattr(node.func, "id", getattr(node.func, "attr", None))
            if name not in ("finding", "unknown"):
                continue
            names = FINDING_ARGS if name == "finding" else UNKNOWN_ARGS
            args = dict(zip(names, node.args))
            args.update({k.arg: k.value for k in node.keywords})
            yield os.path.relpath(path, ROOT), node.lineno, name, args


def _empty(node):
    return node is None or (isinstance(node, ast.Constant) and not node.value) or \
        (isinstance(node, ast.List) and not node.elts)


def _fid(args):
    node = args.get("fid")
    return node.value if isinstance(node, ast.Constant) else None


class TestEveryResultIsAGuide(unittest.TestCase):
    def test_action_results_have_why_steps_and_check(self):
        gaps = []
        for path, line, name, args in _calls():
            status = args.get("status")
            if name == "finding" and isinstance(status, ast.Constant) and status.value in ("pass", "info"):
                continue
            if name == "unknown":
                need = ("how_to_check",)
            elif isinstance(status, ast.Constant) and status.value == "unknown":
                need = ("steps",)  # a "could not check" result: a way to check by hand, nothing to verify
            else:
                need = ("steps", "verify")
            missing = [k for k in need if _empty(args.get(k))]
            fid = _fid(args)
            if _empty(args.get("why")) and fid is not None and fid not in findings.WHY:
                missing.append("why")
            if missing:
                gaps.append("%s:%d %s %s" % (path, line, fid, missing))
        self.assertEqual(gaps, [], "results without a full guide:\n" + "\n".join(gaps))

    def test_why_table_has_no_stale_names(self):
        used = {_fid(a) for _, _, _, a in _calls()} | {"mac.filevault", "mac.sip", "mac.gatekeeper"}
        self.assertEqual(sorted(set(findings.WHY) - used), [])

    def test_why_table_used_when_none_given(self):
        f = findings.unknown("linux.docker", "host", "Docker control access", "medium", "x")
        self.assertIn("Docker", f["why"])
        f = findings.finding("linux.docker", "host", "t", "medium", "fail", "d", why="own reason")
        self.assertEqual(f["why"], "own reason")

    def test_plan_says_why_for_not_checked(self):
        f = findings.unknown("linux.firewall", "host", "Firewall", "medium", "needs admin rights.",
                             how_to_check="Run `sudo aegis check`.")
        text = report.plan({"target": "t", "part": "host", "when": "now", "score": 90, "findings": [f]})
        self.assertIn("Why it matters: A firewall", text)
        self.assertIn("How to check: Run `sudo aegis check`.", text)


if __name__ == "__main__":
    unittest.main()
