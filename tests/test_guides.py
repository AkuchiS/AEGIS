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
QUIET = ("pass", "info")  # results that need no guide


def _calls(tree):
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = getattr(node.func, "id", getattr(node.func, "attr", None))
        if name not in ("finding", "unknown"):
            continue
        names = FINDING_ARGS if name == "finding" else UNKNOWN_ARGS
        args = dict(zip(names, node.args))
        args.update({k.arg: k.value for k in node.keywords})
        yield node.lineno, name, args


def _empty(node):
    return node is None or (isinstance(node, ast.Constant) and not node.value) or \
        (isinstance(node, ast.List) and not node.elts)


def _quiet(node):
    return isinstance(node, ast.Constant) and node.value in QUIET


def _missing(value, status):
    """True if this argument can end up empty on a result that needs a guide."""
    if isinstance(value, ast.IfExp):
        # allowed only when the empty branch is exactly the branch where the status is pass/info
        same = isinstance(status, ast.IfExp) and ast.dump(status.test) == ast.dump(value.test)
        if _empty(value.body) and not (same and _quiet(status.body)):
            return True
        if _empty(value.orelse) and not (same and _quiet(status.orelse)):
            return True
        return False
    return _empty(value)


def _fid(args):
    node = args.get("fid")
    return node.value if isinstance(node, ast.Constant) else None


def gaps(source, where="<source>"):
    out = []
    for line, name, args in _calls(ast.parse(source)):
        status = args.get("status")
        if name == "finding" and _quiet(status):
            continue
        if name == "unknown":
            need = ("how_to_check",)
        elif isinstance(status, ast.Constant) and status.value == "unknown":
            need = ("steps",)  # a "could not check" result: a way to check by hand, nothing to verify
        else:
            need = ("steps", "verify")
        missing = [k for k in need if _missing(args.get(k), status)]
        fid = _fid(args)
        if _missing(args.get("why"), status) and fid not in findings.WHY:  # computed ids must pass why
            missing.append("why")
        if missing:
            out.append("%s:%d %s %s" % (where, line, fid, missing))
    return out


def _sources():
    for path in sorted(glob.glob(os.path.join(ROOT, "**", "*.py"), recursive=True)):
        if not path.endswith(os.path.join("core", "findings.py")):
            with open(path) as fh:
                yield os.path.relpath(path, ROOT), fh.read()


class TestEveryResultIsAGuide(unittest.TestCase):
    def test_action_results_have_why_steps_and_check(self):
        found = [g for where, src in _sources() for g in gaps(src, where)]
        self.assertEqual(found, [], "results without a full guide:\n" + "\n".join(found))

    def test_scanner_catches_incomplete_results(self):
        bad = [
            'finding(fid, AREA, "t", "high", "fail", "d", steps=["s"], verify="v")',  # computed id, no why
            'unknown(fid, AREA, "t", "low", "r", how_to_check="h")',
            'finding("x.y", AREA, "t", "high", "fail", "d", why="w", steps=["s"] if a else [], verify="v")',
            'finding("x.y", AREA, "t", "high", "fail" if a else "pass", "d", why="w", steps=[] if a else ["s"], '
            'verify="v")',
            'finding("x.y", AREA, "t", "high", "warn", "d", why="w", steps=["s"], verify="")',
            'unknown("x.y", AREA, "t", "low", "r", why="w")',
        ]
        for src in bad:
            self.assertTrue(gaps(src), src)
        good = [
            'finding("x.y", AREA, "t", "high", "unknown" if a else "pass", "d", why="w", '
            'steps=["s"] if a else [], verify="v" if a else "")',
            'finding(fid, AREA, "t", "high", "pass", "d")',
            'unknown(fid, AREA, "t", "low", "r", why=why, how_to_check="h")',
        ]
        for src in good:
            self.assertEqual(gaps(src), [], src)

    def test_why_table_has_no_stale_names(self):
        used = {_fid(a) for _, src in _sources() for _, _, a in _calls(ast.parse(src))}
        used |= {"mac.filevault", "mac.sip", "mac.gatekeeper"}  # passed to macos.simple()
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

    def test_mac_simple_unknown_keeps_why(self):
        from unittest import mock
        from aegis.host import macos
        with mock.patch.object(macos, "run", return_value=(1, "")):
            f = macos.simple("mac.new", "New", "high", ["x"], "on", "off", "", "", "own why", ["s"], "v")
        self.assertEqual((f["status"], f["why"]), ("unknown", "own why"))

    def test_web_recheck_names_the_site(self):
        from unittest import mock
        from aegis.web import check
        page = {"status": None, "error": "timed out", "headers": {}, "cookies": [], "body": ""}
        with mock.patch.object(check, "fetch", return_value=page), mock.patch.object(check, "PAUSE", 0), \
                mock.patch.object(check, "which", return_value=None):
            res = check.check("http://example.test:8080", attestation="test")
        steps = [s for f in res["findings"] if f["id"] == "web.page" for s in f["steps"]]
        self.assertTrue(steps and all("aegis check web http://example.test:8080" in s for s in steps), steps)

    def test_every_unreadable_agent_file_is_listed(self):
        import tempfile
        from aegis.agent import audit
        with tempfile.TemporaryDirectory() as home:
            os.makedirs(os.path.join(home, ".claude"))
            os.makedirs(os.path.join(home, ".cursor"))
            for rel in (".claude/settings.json", ".cursor/mcp.json"):
                with open(os.path.join(home, rel), "w") as fh:
                    fh.write("{not json")
            res = audit.check(home=home, cwd=home)
        f = [x for x in res["findings"] if x["id"] == "agent.unreadable"][0]
        self.assertIn("~/.claude/settings.json", f["detail"])
        self.assertIn("~/.cursor/mcp.json", f["detail"])
        text = report.plan(dict(res, when="now"))
        self.assertIn("~/.cursor/mcp.json", text)


if __name__ == "__main__":
    unittest.main()
