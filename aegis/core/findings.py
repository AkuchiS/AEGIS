"""The one finding format every AEGIS part uses.

A finding answers four questions for the person running AEGIS:
  what is wrong (title, detail), why it matters (why), how to fix it
  (steps, per system) and how to confirm the fix worked (verify).

status is one of:
  pass     checked, looks fine
  fail     checked, a real problem
  warn     checked, worth a look (may be intended)
  unknown  could NOT be checked — never shown as a pass
  info     context only, not scored
"""

SEVERITIES = ("critical", "high", "medium", "low", "info")
STATUSES = ("pass", "fail", "warn", "unknown", "info")
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}  # 0 = most urgent

_PENALTY = {
    "fail": {"critical": 40, "high": 20, "medium": 10, "low": 4, "info": 0},
    "warn": {"critical": 20, "high": 10, "medium": 5, "low": 2, "info": 0},
}


def finding(fid, area, title, severity, status, detail, why="", steps=None,
            verify="", reversible=True):
    """Build one finding. steps: list of plain-language steps (already chosen for this system)."""
    if severity not in SEVERITIES:
        raise ValueError("bad severity %r" % severity)
    if status not in STATUSES:
        raise ValueError("bad status %r" % status)
    return {
        "id": fid,
        "area": area,
        "title": title,
        "severity": severity,
        "status": status,
        "detail": detail,
        "why": why,
        "steps": list(steps or []),
        "verify": verify,
        "reversible": bool(reversible),
    }


def unknown(fid, area, title, severity, reason, why="", how_to_check=""):
    """A check that could not run. Says why, and how the person can check by hand."""
    steps = [how_to_check] if how_to_check else []
    return finding(fid, area, title, severity, "unknown", "Not checked: " + reason, why, steps)


def score(findings):
    """0-100. Only checked items count; unknowns are reported separately, never as passes."""
    s = 100
    for f in findings:
        s -= _PENALTY.get(f["status"], {}).get(f["severity"], 0)
    return max(0, s)


def to_fix(findings):
    """Findings that need action, most urgent first (fail before warn within a severity)."""
    todo = [f for f in findings if f["status"] in ("fail", "warn")]
    todo.sort(key=lambda f: (SEV_RANK[f["severity"]], f["status"] != "fail", f["id"]))
    return todo


def not_checked(findings):
    return [f for f in findings if f["status"] == "unknown"]
