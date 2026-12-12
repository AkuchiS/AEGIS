"""AEGIS Host: checks the computer AEGIS runs on. Read-only."""
import os
import platform
import socket
import time

from aegis.core.findings import finding, score


def check(home=None, deep=False):
    home = home or os.path.expanduser("~")
    system = platform.system()
    if system == "Darwin":
        from aegis.host import macos as mod
    elif system == "Linux":
        from aegis.host import linux as mod
    else:
        mod = None
    if mod is None:
        findings = [finding("host.unsupported", "host", "This system", "info", "unknown",
                            "%s is not supported yet. Nothing was checked." % system,
                            steps=["On Windows, open Windows Security and check Firewall & network protection, "
                                   "Virus & threat protection and Device encryption."])]
    else:
        findings = mod.check(home, deep=deep)
    return {
        "part": "host",
        "target": socket.gethostname(),
        "system": system,
        "when": time.strftime("%Y-%m-%d %H:%M"),
        "score": score(findings),
        "findings": findings,
    }
