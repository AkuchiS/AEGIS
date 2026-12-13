"""AEGIS — one command for prevention-first security checks on systems you own.

  aegis check                      check this computer (read-only)
  aegis check --deep               search much more of your home folder for stray keys (up to 30 minutes)
  aegis check web <site>           passive check of ONE website you own or may test
  aegis check agent                check the AI agent setups on this computer (Claude Code, Codex, Cursor…)
  aegis plan [host|web|agent]      step-by-step fix plan from the last check (add --out plan.md to save it)
  aegis watch [host|web|agent]     check again and show what changed since last time
  aegis baseline [host|web|agent]  keep the last check as your starting point; watch compares with it too
  aegis schedule [host|agent|web <site>]  how to re-check automatically each month (installs nothing)
  aegis hacked                     what to do, in order, if you think you have been hacked (add --out to save)
  aegis apply                      preview the fixes AEGIS can make for you (changes nothing)
  aegis apply 1 3 | low-risk | all make the chosen fixes after you type yes (file permissions only)
  aegis undo [run] | --list        put back what one `aegis apply` run changed
  aegis gate "<command>"           would AEGIS let an agent run this? (deny / ask / allow)
  aegis gate --hook                the same, as a Claude Code PreToolUse hook (reads the event on stdin)
  aegis guard [file|-]             screen text for instructions aimed at an AI agent, and for keys
  aegis guard --fence LABEL [file] wrap untrusted text so an agent treats it as data
  aegis about                      what AEGIS reads, what it never does, how to remove it
  aegis --version

Add --json to `check` for machine-readable output.
Exit codes: gate 0 allow, 1 ask, 2 deny; guard 0 allow, 1 flag, 2 quarantine (or keys found).
AEGIS changes none of your settings or files, except when you run `aegis apply` or `aegis undo`, pick
the changes and type yes. Those only take other accounts' access away from files you own in your home
folder (or put it back), and never read what is inside them. Otherwise AEGIS writes only its own
results folder (see `aegis about`) and a file you name with --out. Nothing is sent anywhere, except by the website
checks (check web, watch web), which contact only the one site you name (and your usual DNS server).
The SSH check asks your own SSH server program for its settings; if those name other machines,
your computer may look the names up, as it does whenever SSH starts.
"""
import json
import sys
import time

from aegis import __version__
from aegis.core import report, secrets, store

ABOUT = """AEGIS %s

What it reads
  Computer check: system settings (firewall, disk encryption, updates, SSH, sharing),
  the list of open network ports, file permissions, and text files in your home folder
  to spot API keys and passwords left in the open. It reports WHERE and WHAT KIND, never the key.
  Agent check: the settings files of AI agents (Claude Code, Codex, Cursor and others). Keys found
  in them are reported by place and kind only.
  Website check: the site's home page, its plain-http address, /.well-known/security.txt,
  one encrypted connection to read the certificate, and the domain's public email (DNS) records.

What it never does
  Change your settings or your files, unless you run `aegis apply` and type yes (see below). Send your data anywhere: only `check web` / `watch web` go on the
  network, to the one site you name. (The SSH check asks your own SSH server program for its settings;
  if those name other machines, your computer may look the names up, as it does when SSH starts.) Log in to websites, submit forms, guess hidden paths or send attack
  payloads. Check a website you haven't confirmed is yours. Install a schedule or a hook by itself.

What it writes
  Its own results folder (below), and a file only if you name one with `plan --out` or `hacked --out`.

What it changes, only when you ask
  `aegis apply` shows a numbered list of fixes and changes nothing. `aegis apply <numbers>` then asks you
  to type yes. The only fixes it makes so far: take other accounts' access away from key files, .env
  files, files with keys in them, your SSH folder, and files anyone can edit — only files you own inside
  your home folder. It saves the old permissions first (no backup, no change), never reads what is
  inside a file to make a change, and never changes system settings such as SSH, firewall or network. `aegis undo` puts one run
  back. Every change is written to changes.log in the results folder, with how to undo it by hand.

Permissions
  Runs as you. A few Linux items (firewall rules, sudo rules) need `sudo` to be read;
  without it they are marked "not checked", never "pass".

Where it keeps results
  %s (owner-only). Your last two results and your starting point, so `aegis watch` can
  show changes.

Remove it
  Delete the AEGIS folder you downloaded and the results folder above (if you used `aegis apply`, first
  read its changes.log: it lists each change and how to undo it by hand). If you added them: the AEGIS line
  in `crontab -e`, the AEGIS hook in your Claude Code settings, and any files you saved with --out.
  That's everything.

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


def _gate(args):
    from aegis.agent import gate
    if _flag(args, "--hook"):
        try:
            event = json.loads(sys.stdin.read(5_000_000) or "null")
        except ValueError:
            event = None
        if not isinstance(event, dict):  # can't read the event: ask, never wave it through
            resp = {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "ask",
                                           "permissionDecisionReason": "AEGIS gate could not read this action"}}
        else:
            resp = gate.hook_response(event)
        if resp:
            print(json.dumps(resp))
        return 0
    if args and args[0] == "--":
        args.pop(0)
    command = " ".join(args) if args else ("" if sys.stdin.isatty() else sys.stdin.read(1_000_000))
    if not command.strip():
        print('Which command? e.g. `aegis gate "rm -rf ~/old"`')
        return 2
    decision, reason = gate.check_command(command)
    print("%s — %s" % (decision.upper(), reason))
    return {"allow": 0, "ask": 1, "deny": 2}[decision]


def _guard(args, as_json):
    from aegis.agent import guard
    label = _opt(args, "--fence")
    src = args[0] if args else "-"
    if src == "-":
        text = sys.stdin.read(guard.MAX_TEXT)
    else:
        try:
            with open(src, "r", encoding="utf-8", errors="replace") as fh:
                text = fh.read(guard.MAX_TEXT)
        except OSError as e:
            print("Could not read %s: %s" % (src, e.strerror))
            return 2
    if label:
        clean, n = secrets.redact(text)
        print(guard.fence(clean, label))
        if n:
            print("AEGIS: %d key(s) in the text were replaced with a marker before fencing." % n, file=sys.stderr)
        return 0
    r = guard.scan_text(text)
    keys = guard.scan_output(text)
    r["keys"] = [{"kind": k, "label": lab} for k, lab in keys]
    if as_json:
        print(json.dumps(r, indent=1))
    else:
        print({"allow": "OK — nothing aimed at an AI agent found.",
               "flag": "LOOK — this text may contain instructions aimed at an AI agent.",
               "quarantine": "STOP — this text tries to give an AI agent instructions. Don't pass it on as-is."}[r["action"]])
        for m in r["matches"]:
            print("  • %s%s: %s" % (m["desc"], " (hidden in code)" if m["in_code"] else "", m["snippet"]))
        for k in r["keys"]:
            print("  • Contains a key: %s (value not shown)" % k["label"])
    if r["action"] == "quarantine" or keys:
        return 2
    return 1 if r["action"] == "flag" else 0


def _typed_yes(question):
    """Consent: a person at the keyboard types yes. Never from a pipe, a script or a flag."""
    if not sys.stdin.isatty():
        print("Nothing was changed. AEGIS only makes changes when you are at the keyboard to type yes.")
        return False
    try:
        ans = input(question)
    except EOFError:
        ans = ""
    if ans.strip().lower() != "yes":
        print("Nothing was changed.")
        return False
    return True


def _apply(args):
    import os
    from aegis.host import fix
    if not fix.supported():
        print("Applying fixes is not supported on this system yet. Nothing was changed. `aegis plan` has the steps.")
        return 2
    home = os.path.expanduser("~")
    deep = _flag(args, "--deep")
    try:
        if not args:
            plan, skipped, partial = fix.preview(home, deep=deep)
            print(fix.preview_text(plan, skipped, partial))
            return 0
        items, problem = fix.pick(store.load_doc("apply-plan.json"), args, home)
    except (OSError, fix.NotSupported) as e:
        print("Nothing was changed: %s" % e)
        return 2
    if problem:
        print(problem)
        return 2
    print("AEGIS will make these %d change(s), and nothing else:\n" % len(items))
    for it in items:
        print("  %2d  %s → %s  %s" % (it["n"], fix.show_mode(it["old"], it["is_dir"]),
                                     fix.show_mode(it["new"], it["is_dir"]), it["path"]))
    print("\nThe old permissions are saved first, so `aegis undo` can put them back. File contents are not read.")
    if not _typed_yes("Type yes to make these changes: "):
        return 1
    return fix.apply(items, home, print)


def _undo(args):
    from aegis.host import fix
    if not fix.supported():
        print("Undo is not supported on this system. Nothing was changed.")
        return 2
    if _flag(args, "--list"):
        print(fix.list_runs())
        return 0
    run, problem = fix.find_run(args[0] if args else None)
    if problem:
        print(problem)
        return 2 if args else 0
    print(fix.undo_preview_text(run))
    if run.get("undone"):
        return 0
    if not _typed_yes("\nType yes to put these back: "):
        return 1
    return fix.undo(run["id"], print)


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

    if cmd == "gate":
        return _gate(args)
    if cmd == "guard":
        return _guard(args, as_json)

    if cmd == "watch" and _flag(args, "--log"):  # scheduled run: write to watch.log, not the screen
        import io
        from contextlib import redirect_stdout
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(["watch"] + args)
        store.append_log("\n==== %s · aegis watch %s\n%s" % (time.strftime("%Y-%m-%d %H:%M"), " ".join(args),
                                                             buf.getvalue()))
        return code

    if cmd in ("check", "watch"):
        part = args.pop(0) if args and args[0] in ("host", "web", "agent") else "host"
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
        elif part == "agent":
            from aegis.agent import audit
            result = audit.check()
        else:
            from aegis import host
            result = host.check(deep=_flag(args, "--deep"))
        before = store.load(part)
        if not store.same_target(before, result):
            before = None  # a different site: nothing to compare with
        try:
            store.save(part, result)
        except OSError as e:
            print("Note: this result was not saved (%s), so `plan` and `watch` cannot use it.\n" % e)
        if as_json:
            print(json.dumps(result, indent=1))
            return 0
        if cmd == "watch":
            print(report.changes(store.diff(before, result)) if before else
                  "No earlier result to compare with — saved this one, so next time can be compared.")
            base = store.load(part, "baseline")
            if base and store.same_target(base, result):
                print("\nSince your starting point (%s):" % base.get("when", "?"))
                print(report.changes(store.diff(base, result), since="your starting point"))
            print("\nTo do this automatically each month: `aegis schedule`.")
        else:
            print(report.summary(result))
        return 0

    if cmd == "baseline":
        part = args.pop(0) if args and args[0] in ("host", "web", "agent") else "host"
        result = store.load(part)
        if not result:
            print("No %s check yet. Run `aegis check%s` first." % (
                part, {"web": " web <site>", "agent": " agent"}.get(part, "")))
            return 2
        store.save_baseline(part, result)
        print("Saved the %s check from %s as your starting point. `aegis watch%s` now also shows what changed "
              "since then." % (part, result.get("when", "?"), "" if part == "host" else " " + part))
        return 0

    if cmd == "schedule":
        from aegis.core import staysafe
        parts = [a for a in args if a in ("host", "web", "agent")] or ["host"]
        others = [a for a in args if a not in parts and not a.startswith("--")]
        try:
            print(staysafe.schedule_text(parts, site=others[0] if others else None))
        except ValueError as e:  # includes a refused website target
            print("Refused: %s" % e)
            return 2
        return 0

    if cmd == "hacked":
        from aegis.core import staysafe
        found = []
        for part in ("host", "agent"):
            found += (store.load(part) or {}).get("findings", [])
        text = staysafe.hacked_card(findings=found)
        out = _opt(args, "--out")
        if out:
            with open(out, "w") as fh:
                fh.write(text + "\n")
            print("Card saved to %s" % out)
        else:
            print(text)
        return 0

    if cmd == "apply":
        return _apply(args)
    if cmd == "undo":
        return _undo(args)

    if cmd == "plan":
        part = args.pop(0) if args and args[0] in ("host", "web", "agent") else "host"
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
