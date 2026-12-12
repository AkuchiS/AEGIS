"""Stay safe afterwards: how to re-check on a schedule, and what to do if you think you were hacked.

Both only PRINT instructions. AEGIS never installs a schedule or changes anything itself.
"""
import os
import platform
import shlex
import sys

from aegis.core import store


def _command():
    """The exact command that runs this copy of AEGIS, for a schedule to call."""
    pkg = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    launcher = os.path.join(os.path.dirname(pkg), "aegis.sh")
    if os.path.isfile(launcher):
        return shlex.quote(launcher)
    return "cd %s && %s -m aegis" % (shlex.quote(os.path.dirname(pkg)), shlex.quote(sys.executable))


def schedule_text(parts=("host",), system=None):
    system = system or platform.system()
    cmd = _command()
    log = os.path.join(store.home(), "watch.log")
    env = "AEGIS_HOME=%s " % shlex.quote(store.home()) if os.environ.get("AEGIS_HOME") else ""
    jobs = " ; ".join("%s%s watch %s" % (env, cmd, p) for p in parts)
    line = "0 10 1 * * (date; %s) >> %s 2>&1" % (jobs, shlex.quote(log))
    out = ["# Re-check automatically once a month", "",
           "AEGIS does not install this for you. It is one line you add yourself, and one line to remove.", "",
           "1. Open your list of scheduled jobs: `crontab -e` (it opens in a text editor).",
           "2. Add this line at the bottom, then save and close:", "",
           "   " + line, "",
           "   It runs at 10:00 on the 1st of each month (only if the computer is on) and adds the result to",
           "   " + log + ".",
           "3. Check it is saved: `crontab -l` shows the line.", ""]
    if system == "Darwin":
        out += ["On a Mac: scheduled jobs cannot open protected folders (Documents, Desktop, Mail…) unless you",
                "add `/usr/sbin/cron` under System Settings → Privacy & Security → Full Disk Access. Without that,",
                "those folders show as \"not checked\" (never as safe).", ""]
    out += ["To read the results: `tail -n 40 %s`" % shlex.quote(log),
            "To stop it: `crontab -e` and delete that line.", "",
            "Website checks (`watch web`) contact your site each time; only schedule sites you own."]
    return "\n".join(out)


def hacked_card(system=None, findings=()):
    system = system or platform.system()
    keys = [f for f in findings if f.get("id", "").startswith(("files.keys", "agent.keys"))
            and f.get("status") in ("fail", "warn")]
    out = ["# If you think you have been hacked", "",
           "Do these in order. Take a breath: most of this is changing passwords.", "",
           "1. **Cut it off.** Turn off Wi-Fi or unplug the network cable on the computer you are worried about.",
           "   Leave it switched on for now.",
           "2. **Use a different device you trust** (your phone is fine) for the next steps.",
           "3. **Email first.** Change your main email password, then turn on 2-step sign-in. Whoever controls",
           "   your email can reset every other password.",
           "4. **Sign out everywhere.** In your Google, Apple, Microsoft and social accounts, choose \"sign out",
           "   of all devices\", then change those passwords too.",
           "5. **Money.** Change banking passwords. If you see payments you did not make, phone your bank now.",
           "6. **Keys and tokens.** Make new API keys at each provider and delete the old ones."]
    if keys:
        out.append("   Last time AEGIS found keys here: " + "; ".join(
            f.get("detail", "")[:160] for f in keys[:4]))
    out += ["7. **Look for things that start by themselves** (on the worried-about computer, still offline):"]
    if system == "Darwin":
        out += ["   - System Settings → General → Login Items & Extensions: remove anything you do not recognise.",
                "   - `ls ~/Library/LaunchAgents /Library/LaunchAgents /Library/LaunchDaemons`",
                "   - `crontab -l`",
                "   - `cat ~/.ssh/authorized_keys` — every line is a key that can log in as you."]
    else:
        out += ["   - `crontab -l` and `sudo ls /etc/cron.d /etc/systemd/system`",
                "   - `systemctl list-timers --all`",
                "   - `cat ~/.ssh/authorized_keys` and `sudo cat /root/.ssh/authorized_keys` — every line is a key "
                "that can log in."]
    out += ["8. **If in doubt, start clean.** Copy your documents and photos (not programs) to a drive, then",
            "   erase and reinstall the system. It is the only way to be sure.",
            "9. **Afterwards:** run `aegis check` and `aegis check agent`, and follow `aegis plan`.", "",
            "Report it: your country's cyber-security reporting service, and the police if money was taken."]
    return "\n".join(out)
