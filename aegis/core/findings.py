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


# Why each check matters, in plain words. Used when a finding does not give its own reason
# (mostly "could not check" results), so every result in a plan says why it is worth a look.
WHY = {
    "host.unsupported": "AEGIS Host only knows how to read macOS and Linux settings so far.",
    "ssh.config": "SSH settings decide whether someone on the network can try passwords or log in as the "
                  "all-powerful root account.",
    "ssh.state": "If remote login is on, anyone who can reach this machine can try to log in.",
    "ssh.match": "Match sections can quietly loosen the SSH rules for some users or addresses.",
    "files.keyperms": "Key and password files that other accounts can read can be copied without you knowing.",
    "files.unreadable": "Keys hidden in folders AEGIS cannot open would not show up in this report.",
    "files.partial": "Keys in the parts that were skipped would not show up in this report.",
    "linux.firewall": "A firewall blocks connections to programs you did not mean to put on the network.",
    "linux.sysctl": "These kernel settings make common attacks (memory tricks, connection floods) harder.",
    "linux.autoupdate": "Most break-ins use flaws that already have a fix; automatic updates apply it for you.",
    "linux.sudo": "Admin commands without a password let any program running as you take over the machine.",
    "linux.docker": "Anyone who can control Docker can take full control of the machine.",
    "net.ports": "Every program waiting for connections from other machines is a door someone can knock on.",
    "net.ports.partial": "Programs AEGIS could not see may be waiting for connections from other machines.",
    "mac.firewall": "A firewall blocks connections to programs you did not mean to put on the network.",
    "mac.updates": "Most break-ins use flaws that already have a fix; automatic updates apply it for you.",
    "mac.autologin": "With automatic login, anyone who turns the Mac on is straight in.",
    "mac.guest": "A guest account lets anyone with the Mac in hand use it without a password.",
    "mac.screenlock": "A screen that locks quickly stops someone using the Mac while you are away from it.",
    "mac.filevault": "Without disk encryption, anyone who takes the Mac can read every file on it.",
    "mac.sip": "System Integrity Protection stops programs, even with admin rights, changing macOS itself.",
    "mac.gatekeeper": "Gatekeeper checks that apps come from a known developer before they first open.",
    "agent.unreadable": "Risky agent settings in a file AEGIS cannot read would not show up in this report.",
    "agent.keys": "Keys saved in agent settings can be read by every plugin and add-on the agent runs.",
    "web.page": "The home page is where cookies, forms and outside scripts are checked.",
    "web.tls": "Encryption (HTTPS) stops people on the same network reading or changing what visitors see.",
    "web.email": "SPF tells other mail servers which machines may send email as your domain.",
    "web.dmarc": "DMARC tells other mail servers what to do with email that pretends to come from your domain "
                 "(let it through, mark it as spam, or reject it).",
    "web.securitytxt": "People who find a problem on your site need a way to tell you before others find it.",
    "web.deeper": "Some problems can only be seen with tests that need proof you own the site.",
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
        "why": why or WHY.get(fid, ""),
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
