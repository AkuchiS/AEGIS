"""macOS checks. Read-only: every command here only reads settings."""
import re

from aegis.core.findings import finding, unknown
from aegis.core.run import run
from aegis.host.common import AREA, home_findings, ports_finding, ssh_findings

FW = "/usr/libexec/ApplicationFirewall/socketfilterfw"


def parse_netstat_listeners(text):
    """`netstat -an -p tcp` lines with LISTEN -> [(address, port)]. Mac shows '*.22' or '127.0.0.1.631'."""
    out = []
    for line in text.splitlines():
        if "LISTEN" not in line:
            continue
        cols = line.split()
        if len(cols) < 4:
            continue
        local = cols[3]
        if "." not in local:
            continue
        addr, port = local.rsplit(".", 1)
        if port.isdigit():
            out.append((addr, int(port)))
    return out


def parse_lsof_listeners(text):
    """`lsof -nP -iTCP -sTCP:LISTEN` -> [(address, port)]. NAME column looks like '*:22' or '127.0.0.1:631'."""
    out = []
    for line in text.splitlines()[1:]:
        m = re.search(r"\s(\S+):(\d+) \(LISTEN\)", line)
        if m:
            out.append((m.group(1).strip("[]"), int(m.group(2))))
    return out


def _listeners():
    """Returns (listeners or None, note). An empty answer is treated as 'could not see', never as 'none open'."""
    code, out = run(["netstat", "-an", "-p", "tcp"])
    if code == 0 and out.strip():
        return parse_netstat_listeners(out), ""
    code, out = run(["lsof", "-nP", "-iTCP", "-sTCP:LISTEN"], timeout=20)
    if code == 0 and out.strip():
        return parse_lsof_listeners(out), ("only programs running as you could be seen; "
                                           "run `sudo aegis check` to see all of them")
    return None, "this program was not allowed to list network connections"


def firewall():
    code, out = run([FW, "--getglobalstate"])
    low = (out or "").lower()
    if code != 0 or not re.search(r"firewall is (enabled|disabled)", low):
        return [unknown("mac.firewall", AREA, "Firewall", "medium", (out or "no answer").strip()[:80],
                        how_to_check="System Settings → Network → Firewall.")]
    on = "firewall is enabled" in low
    res = [finding(
        "mac.firewall", AREA, "Firewall", "medium", "pass" if on else "fail",
        "The macOS firewall is %s." % ("on" if on else "off"),
        why="With the firewall off, every app that opens a network port can be reached by other machines.",
        steps=["System Settings → Network → Firewall → turn it on.",
               "Or in Terminal: `sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate on`.",
               "If an app you use stops working from other devices, allow it under Firewall → Options."],
        verify="`/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate` says enabled.")]
    if on:
        code, st = run([FW, "--getstealthmode"])
        if code == 0 and re.search(r"stealth mode is (on|off|enabled|disabled)", st, re.I):
            stealth = re.search(r"stealth mode is (on|enabled)", st, re.I) is not None
            res.append(finding(
                "mac.stealth", AREA, "Firewall stealth mode", "low", "pass" if stealth else "warn",
                "Stealth mode is %s." % ("on" if stealth else "off"),
                why="Stealth mode makes the Mac ignore probes, so it is harder to find on a network.",
                steps=["System Settings → Network → Firewall → Options → turn on stealth mode."],
                verify="`socketfilterfw --getstealthmode` says on."))
    return res


def simple(fid, title, sev, args, good_rx, bad_rx, on_text, off_text, why, steps, verify):
    """Pass only on a recognised good answer, fail only on a recognised bad one; anything else is unknown."""
    code, out = run(args)
    if code != 0 or not out.strip():
        return unknown(fid, AREA, title, sev, (out or "no answer").strip()[:80], why=why, how_to_check=verify)
    if re.search(good_rx, out, re.I):
        return finding(fid, AREA, title, sev, "pass", on_text)
    if re.search(bad_rx, out, re.I):
        return finding(fid, AREA, title, sev, "fail", off_text, why=why, steps=steps, verify=verify)
    return unknown(fid, AREA, title, sev, "unexpected answer: %s" % out.strip()[:80], why=why, how_to_check=verify)


MISSING = object()  # the setting is not recorded (normal when it was never changed)


def defaults(domain, key):
    """Returns the value, MISSING if the key is not recorded, or None if it could not be read."""
    code, out = run(["defaults", "read", domain, key])
    if code == 0:
        return out.strip()
    if code is not None and re.search(r"Could not find key|Domain .* not found|does not exist", out):
        return MISSING
    return None


def updates():
    dom = "/Library/Preferences/com.apple.SoftwareUpdate"
    keys = {"AutomaticDownload": "download updates", "CriticalUpdateInstall": "install security responses and system files",
            "AutomaticallyInstallMacOSUpdates": "install macOS updates"}
    off, unset = [], []
    for k, label in keys.items():
        v = defaults(dom, k)
        if v is None or v is MISSING:
            unset.append(label)
        elif v == "0":
            off.append(label)
    steps = ["System Settings → General → Software Update → the (i) next to Automatic updates.",
             "Turn on everything, especially 'Install Security Responses and system files'."]
    verify = "System Settings → General → Software Update shows automatic updates on."
    if off:
        return finding("mac.updates", AREA, "Automatic security updates", "high", "fail",
                       "Turned off: %s." % ", ".join(off),
                       why="Most break-ins use flaws that Apple has already fixed. Automatic updates close them for you.",
                       steps=steps, verify=verify)
    if unset:
        return unknown("mac.updates", AREA, "Automatic security updates", "high",
                       "the setting for %s is not recorded (often means the default, which is on)." % ", ".join(unset),
                       how_to_check=steps[0])
    return finding("mac.updates", AREA, "Automatic security updates", "high", "pass", "All automatic updates are on.")


def autologin():
    v = defaults("/Library/Preferences/com.apple.loginwindow", "autoLoginUser")
    if v is None:
        return unknown("mac.autologin", AREA, "Automatic login", "high", "the login settings could not be read.",
                       how_to_check="System Settings → Users & Groups → Automatically log in as.")
    if v is not MISSING and v:
        return finding("mac.autologin", AREA, "Automatic login", "high", "fail",
                       "The Mac logs in by itself as '%s'." % v,
                       why="Anyone who switches the Mac on gets straight in, and FileVault protection is weakened.",
                       steps=["System Settings → Users & Groups → Automatically log in as → Off."],
                       verify="`defaults read /Library/Preferences/com.apple.loginwindow autoLoginUser` says it does not exist.")
    return finding("mac.autologin", AREA, "Automatic login", "high", "pass", "Automatic login is off.")


def guest():
    v = defaults("/Library/Preferences/com.apple.loginwindow", "GuestEnabled")
    if v is None:
        return unknown("mac.guest", AREA, "Guest account", "low", "the login settings could not be read.",
                       how_to_check="System Settings → Users & Groups → Guest User.")
    on = v == "1"
    return finding("mac.guest", AREA, "Guest account", "low", "warn" if on else "pass",
                   "The guest account is %s." % ("on" if on else "off"),
                   why="A guest login lets anyone at the keyboard use the Mac.",
                   steps=["System Settings → Users & Groups → Guest User → off."],
                   verify="Guest User shows as off in Users & Groups.")


def screenlock():
    code, out = run(["sysadminctl", "-screenLock", "status"])
    if code != 0 or not re.search(r"screenLock (?:delay is|is off)", out, re.I):
        return unknown("mac.screenlock", AREA, "Password after sleep or screen saver", "medium", out,
                       how_to_check="System Settings → Lock Screen.")
    low = out.lower()
    if "screenlock is off" in low:
        return finding("mac.screenlock", AREA, "Password after sleep or screen saver", "medium", "fail",
                       "The Mac does not ask for a password when it wakes.",
                       why="Anyone passing an unlocked Mac can use it, including your signed-in accounts.",
                       steps=["System Settings → Lock Screen → 'Require password after screen saver begins or display "
                              "is turned off' → Immediately (or within 5 minutes)."],
                       verify="`sysadminctl -screenLock status` shows immediate or a short delay.")
    m = re.search(r"screenlock delay is (.+)$", out, re.I | re.M)
    delay = m.group(1).strip() if m else ""
    secs = 0 if delay.lower().startswith("immediate") else None
    n = re.match(r"(\d+)\s*seconds?", delay, re.I)
    if n:
        secs = int(n.group(1))
    if secs is None:
        return unknown("mac.screenlock", AREA, "Password after sleep or screen saver", "medium",
                       "unexpected answer: %s" % delay[:60], how_to_check="System Settings → Lock Screen.")
    if secs > 300:
        return finding("mac.screenlock", AREA, "Password after sleep or screen saver", "medium", "fail",
                       "The Mac waits %d minutes before asking for a password." % (secs // 60),
                       why="For that long, anyone can use the Mac after it goes to sleep.",
                       steps=["System Settings → Lock Screen → require password after 5 minutes or less."],
                       verify="`sysadminctl -screenLock status` shows immediate or 300 seconds or less.")
    return finding("mac.screenlock", AREA, "Password after sleep or screen saver", "medium", "pass",
                   "Password asked after: %s." % delay)


def check(home, deep=False):
    _, ver = run(["sw_vers", "-productVersion"])
    out = [finding("mac.version", AREA, "macOS version", "info", "info", "macOS %s." % ver.strip())]
    listeners, note = _listeners()
    if listeners is None:
        out.append(unknown("net.ports", AREA, "Network ports others can reach", "medium", note,
                           how_to_check="Run `netstat -an -p tcp | grep LISTEN` in Terminal."))
        ssh_on = None  # unknown
    else:
        out += ports_finding(listeners, "macos")
        if note:
            out.append(unknown("net.ports.partial", AREA, "Ports opened by other users' programs", "low", note,
                               how_to_check="Run `sudo lsof -nP -iTCP -sTCP:LISTEN`."))
        ssh_on = any(p == 22 and not a.startswith("127.") and a != "::1" for a, p in listeners) or None
        if note and not ssh_on:
            ssh_on = None  # sshd runs as root; lsof without sudo can't see it
    # The Remote Login setting is the reliable answer; ports are a cross-check.
    code, o = run(["launchctl", "print-disabled", "system"], timeout=8)
    m = re.search(r'"com\.openssh\.sshd"\s*=>\s*(\w+)', o or "") if code == 0 else None
    if m:
        ssh_on = m.group(1) in ("enabled", "false")  # older macOS prints "false" for not-disabled
    elif ssh_on is False:
        ssh_on = None  # no listener seen and the setting can't be read: don't assume off
    out += firewall()
    out.append(simple("mac.filevault", "Disk encryption (FileVault)", "high", ["fdesetup", "status"],
                      r"FileVault is On", r"FileVault is Off", "FileVault is on.", "FileVault is off.",
                      "Without it, anyone who takes the Mac or its disk can read everything on it.",
                      ["System Settings → Privacy & Security → FileVault → Turn On.",
                       "Save the recovery key somewhere safe that is not this Mac (e.g. your password manager)."],
                      "`fdesetup status` says FileVault is On."))
    out.append(simple("mac.sip", "System Integrity Protection", "high", ["csrutil", "status"],
                      r"status: enabled", r"status: disabled", "System Integrity Protection is on.", "System Integrity Protection is off.",
                      "It stops malware from changing core parts of macOS.",
                      ["Restart into Recovery (hold the power button), open Terminal, run `csrutil enable`, restart."],
                      "`csrutil status` says enabled."))
    out.append(simple("mac.gatekeeper", "Gatekeeper (app checks)", "high", ["spctl", "--status"],
                      r"assessments enabled", r"assessments disabled", "Gatekeeper is on.", "Gatekeeper is off.",
                      "Gatekeeper blocks apps that are not from a known developer or have been tampered with.",
                      ["In Terminal: `sudo spctl --global-enable` (on older macOS: `sudo spctl --master-enable`)."],
                      "`spctl --status` says assessments enabled."))
    out.append(updates())
    out.append(autologin())
    out.append(guest())
    out.append(screenlock())
    out += ssh_findings(ssh_on, "macos", listeners)
    out += home_findings(home, "macos", deep=deep)
    return out
