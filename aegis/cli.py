"""AEGIS — one command for prevention-first security checks on systems you own.

  aegis check                      check this computer (read-only)
  aegis check --deep               also search the whole home folder for stray keys (slower)
  aegis check web <site>           passive check of ONE website you own or may test
  aegis plan [host|web]            step-by-step fix plan from the last check (add --out plan.md to save it)
  aegis watch [host|web]           check again and show what changed since last time
  aegis about                      what AEGIS reads, what it never does, how to remove it
  aegis --version

Add --json to `check` for machine-readable output.
Nothing is changed on your system and nothing is sent anywhere, except the website check,
which only contacts the one site you name (and your usual DNS server).
"""
import json
import sys
import time

from aegis import __version__
from aegis.core import report, store

ABOUT = """AEGIS %s

What it reads
  Computer check: system settings (firewall, disk encryption, updates, SSH, sharing),
  the list of open network ports, file permissions, and text files in your home folder
  to spot API keys and passwords left in the open. It reports WHERE and WHAT KIND, never the key.
  Website check: the site's home page, its plain-http address, /.well-known/security.txt,
  one encrypted connection to read the certificate, and the domain's public email (DNS) records.

What it never does
  Change settings or files. Send your data anywhere. Log in to websites, submit forms,
  guess hidden paths or send attack payloads. Check a website you haven't confirmed is yours.

Permissions
  Runs as you. A few Linux items (firewall rules, sudo rules) need `sudo` to be read;
  without it they are marked "not checked", never "pass".

Where it keeps results
  %s (owner-only). Your last two results, so `aegis watch` can show changes.

Remove it
  Delete the AEGIS folder you downloaded, and the results folder above. That's everything.

Licence: MIT. Report a security problem: see SECURITY.md.
"""


def _flag(args, name):
    if name in args:
        args.remove(name)
        return True
    return False


def _opt(args, name):
    if name in args:
        i = args.index(name)
        if i + 1 < len(args):
            v = args[i + 1]
            del args[i:i + 2]
            return v
    return None


def _confirm_ownership(site, args):
    if _flag(args, "--i-own-this"):
        return "Confirmed with --i-own-this by the person running AEGIS at %s." % time.strftime("%Y-%m-%d %H:%M")
    if not sys.stdin.isatty():
        return None
    print("AEGIS will make a few normal, passive requests to %s." % site)
    ans = input("Do you own this site, or have written permission to test it? Type yes to continue: ")
    if ans.strip().lower() == "yes":
        return "Confirmed by typing 'yes' at %s." % time.strftime("%Y-%m-%d %H:%M")
    return None


def _run_web(site, args):
    from aegis.web import check as web
    try:
        web.normalise_target(site)
    except web.RefusedTarget as e:
        print("Refused: %s" % e)
        return None
    att = _confirm_ownership(site, args)
    if not att:
        print("Not checked. AEGIS only checks websites you own or are allowed to test.\n"
              "Run again and confirm, or add --i-own-this.")
        return None
    return web.check(site, att)


def main(argv):
    args = list(argv)
    if not args or args[0] in ("-h", "--help", "help"):
        print(__doc__)
        return 0
    if args[0] in ("--version", "version"):
        print("AEGIS %s" % __version__)
        return 0
    cmd = args.pop(0)
    as_json = _flag(args, "--json")

    if cmd == "about":
        print(ABOUT % (__version__, store.home()))
        return 0

    if cmd in ("check", "watch"):
        part = args.pop(0) if args and args[0] in ("host", "web") else "host"
        if part == "web":
            site = args.pop(0) if args and not args[0].startswith("--") else None
            if not site and cmd == "watch":
                last = store.load("web")
                site = last and (last.get("url") or last["target"])
            if not site:
                print("Which website? e.g. `aegis check web example.com`")
                return 2
            result = _run_web(site, args)
            if result is None:
                return 2
        else:
            from aegis import host
            result = host.check(deep=_flag(args, "--deep"))
        before = store.load(part)
        store.save(part, result)
        if as_json:
            print(json.dumps(result, indent=1))
            return 0
        if cmd == "watch":
            print(report.changes(store.diff(before, result)) if before else
                  "No earlier result to compare with — saved this one as the starting point.")
            print("\nTo do this automatically each month, see `aegis watch --help-schedule`."
                  if "--help-schedule" not in argv else "")
        else:
            print(report.summary(result))
        return 0

    if cmd == "plan":
        part = args.pop(0) if args and args[0] in ("host", "web") else "host"
        result = store.load(part)
        if not result:
            print("No %s check yet. Run `aegis check%s` first." % (part, " web <site>" if part == "web" else ""))
            return 2
        text = report.plan(result)
        out = _opt(args, "--out")
        if out:
            with open(out, "w") as fh:
                fh.write(text)
            print("Plan saved to %s" % out)
        else:
            print(text)
        return 0

    print("Unknown command %r.\n" % cmd)
    print(__doc__)
    return 2
