"""Stay safe afterwards: how to re-check on a schedule, and what to do if you think you were hacked.

Both only PRINT instructions. AEGIS never installs a schedule or changes anything itself.
"""
import os
import platform
import shlex
import sys

from aegis.core import store


def _cron_safe(text):
    """Cron treats % as a line break and ends the entry at a real one: escape the first, refuse the second."""
    if "\n" in text or "\r" in text:
        raise ValueError("a path contains a line break; cron cannot run it safely")
    return text.replace("%", "\\%")


def _command(results):
    """The exact command that runs this copy of AEGIS with this Python and this results folder."""
    pkg_parent = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    return "cd %s && AEGIS_HOME=%s %s -B -m aegis" % (
        shlex.quote(pkg_parent), shlex.quote(results), shlex.quote(os.path.abspath(sys.executable)))


def schedule_text(parts=("host",), system=None, site=None):
    """parts: host / agent / web. A website schedule needs the exact site, and says you own it."""
    system = system or platform.system()
    results = store.home()
    cmd = _command(results)
    jobs = []
    for p in parts:
        if p == "web":
            if not site:
                return ("Which website? e.g. `aegis schedule web https://example.com`.\n"
                        "Only schedule a site you own or have written permission to test.")
            from aegis.web import check as web
            scheme, host, port = web.normalise_target(site)
            jobs.append("%s watch web %s --i-own-this --log" % (
                cmd, shlex.quote("%s://%s" % (scheme, web.authority(host, port)))))
        else:
            jobs.append("%s watch %s --log" % (cmd, p))
    log = os.path.join(results, "watch.log")
    # AEGIS writes the log itself (inside its checked folder), so the shell never opens a file path.
    line = _cron_safe("0 10 1 * * umask 077; " + " ; ".join("(%s)" % j for j in jobs))
    out = ["# Re-check automatically once a month", "",
           "AEGIS does not install this for you. It is one line you add yourself, and one line to remove.", "",
           "1. Open your list of scheduled jobs: `crontab -e` (it opens in a text editor).",
           "2. Add this line at the bottom, then save and close:", "",
           "   " + line, "",
           "   It runs at 10:00 on the 1st of each month (only if the computer is on) and adds the result to",
           "   " + log + ".",
           "3. Check it is saved: `crontab -l` shows the line.", ""]
    if "web" in parts:
        out += ["The website line includes --i-own-this: you are confirming, now, that you own %s or have" % site,
                "written permission to test it. Remove the line if that stops being true.", ""]
    if system == "Darwin":
        out += ["On a Mac: scheduled jobs cannot open protected folders (Documents, Desktop, Mail…). Without",
                "extra access those folders show as \"not checked\" (never as safe). You can add `/usr/sbin/cron`",
                "under System Settings → Privacy & Security → Full Disk Access, but that lets EVERY scheduled job",
                "on this Mac read all your files, so only do it if you trust all of them (`crontab -l` lists yours).", ""]
    out += ["To read the results: `tail -n 40 %s`" % shlex.quote(log),
            "To stop it: `crontab -e` and delete that line."]
    return "\n".join(out)


def hacked_card(system=None, findings=()):
    system = system or platform.system()
    keys = [f for f in findings if f.get("id", "").startswith(("files.keys", "agent.keys"))
            and f.get("status") in ("fail", "warn")]
    out = ["# If you think you have been hacked", "",
           "Do these in order. Take a breath: most of this is changing passwords.", "",
           "0. **Work or school computer or account?** Stop here and call your IT or security team now.",
           "   Do not change, delete or reinstall anything on it yourself.",
           "1. **Cut it off.** Turn off Wi-Fi or unplug the network cable on the computer you are worried about.",
           "   Leave it switched on, and do not delete anything yet: what is on it shows what happened.",
           "2. **Write things down as you go** (or take photos): what you saw, when, and anything odd you find.",
           "   Your bank, the police or a helper may ask for it.",
           "3. **Use a different device you trust** (your phone is fine) for the account steps below.",
           "4. **Email first.** Change your main email password and turn on 2-step sign-in. Then, on the",
           "   provider's own security page (e.g. Google Security Checkup, Apple Account → Sign-In and",
           "   Security, Microsoft account → Security), check and remove anything you did not set up:",
           "   - forwarding rules and filters that send or hide your mail,",
           "   - recovery phone numbers and email addresses,",
           "   - connected apps and devices.",
           "   Whoever controls your email can reset every other password.",
           "5. **Sign out everywhere.** In your Google, Apple, Microsoft and social accounts choose \"sign out",
           "   of all devices\", change those passwords, and do the same checks as step 4.",
           "6. **Money.** Change banking passwords. If you see payments you did not make, phone your bank now.",
           "7. **Keys and tokens.** Make new API keys at each provider and delete the old ones."]
    if keys:
        out.append("   Last time AEGIS found keys here: " + "; ".join(
            f.get("detail", "")[:160] for f in keys[:4]))
    out += ["8. **Look for things that start by themselves** on the worried-about computer (still offline).",
            "   Look and write down; do not delete yet:"]
    if system == "Darwin":
        out += ["   - System Settings → General → Login Items & Extensions",
                "   - `ls -la ~/Library/LaunchAgents /Library/LaunchAgents /Library/LaunchDaemons`",
                "   - `crontab -l`",
                "   - `cat ~/.ssh/authorized_keys` — every line is a key that can log in as you."]
    else:
        out += ["   - `crontab -l` and `sudo ls -la /etc/cron.d /etc/systemd/system`",
                "   - `systemctl list-timers --all`",
                "   - `cat ~/.ssh/authorized_keys` and `sudo cat /root/.ssh/authorized_keys` — every line is a key "
                "that can log in."]
    out += ["9. **Get help, or start clean.** If you are not sure what you found, ask someone you trust who knows",
            "   computers before going further. Starting clean is the only way to be sure, but do it in this order:",
            "   a. Copy the files you need (documents, photos, your password manager's file or export) to an",
            "      external drive. Do not copy programs or settings.",
            "   b. Check the copy opens on a different computer. Do not go on until it does.",
    ]
    if system == "Darwin":
        out.append("   c. Erase and reinstall macOS from macOS Recovery (Apple's guide: \"Reinstall macOS\").")
    else:
        out.append("   c. Download the installer from your distribution's official site on a trusted device, then "
                   "erase and reinstall.")
    out += ["   d. Bring back only your files, never the old programs.",
            "10. **Afterwards:** run `aegis check` and `aegis check agent`, and follow `aegis plan`.", "",
            "Report it: your country's cyber-security reporting service, and the police if money was taken."]
    return "\n".join(out)
