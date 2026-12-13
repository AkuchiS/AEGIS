"""Apply fixes for you, with undo — only when you ask, and only the safest kind so far.

What it may change: the permissions of files and folders YOU own inside your home folder, and only to
take other people's access away (key files, .env files, files with keys in them, files anyone can edit).
It never changes what is inside a file, never reads a file to make a change, and never touches system
settings (SSH, firewall, network): those stay as steps in `aegis plan`.

The rules it follows (agreed before it was built):
  read-only unless asked   `aegis check` only looks; changes need `aegis apply`
  preview first            `aegis apply` alone shows exactly what would change and changes nothing
  consent per change       you pick numbers (or low-risk / all) and type yes; nothing else is touched
  backup before change     the old permissions are saved to disk first; if that fails, nothing changes
  undo                     `aegis undo` puts back exactly what one run changed
  lock-out guard           nothing that controls how you get in (SSH, firewall, network) is offered
  check it worked          each change is read back and shown before → after
  never touch secrets      files are never read; only who may open them changes
  plain log                changes.log in the results folder: when, what, why, how to undo
"""
import os
import secrets
import shlex
import stat
import time

from aegis.core import store
from aegis.host import common

PLAN_MINUTES = 60
_RUNS = "apply-runs.json"
_PLAN = "apply-plan.json"
_KEEP_RUNS = 50

# Why each change is offered, in plain words, and how careful to be.
REASONS = {
    "key": ("key or password file other accounts can read", "low"),
    "sshdir": ("your SSH folder lets other accounts in", "low"),
    "env": (".env file other accounts can read", "check first"),
    "keytext": ("file with a key in it that other accounts can read", "check first"),
    "worldwrite": ("file any account or program can change", "check first"),
}
_TAKE = {"key": 0o077, "sshdir": 0o077, "env": 0o077, "keytext": 0o077, "worldwrite": 0o002}


class NotSupported(Exception):
    pass


def supported():
    return hasattr(os, "getuid") and hasattr(os, "fchmod") and os.open in os.supports_dir_fd


def _short(path, home):
    return "~" + path[len(home):] if path.startswith(home + os.sep) else path


def show_mode(mode, is_dir):
    return stat.filemode((stat.S_IFDIR if is_dir else stat.S_IFREG) | mode)


def _inside(path, home):
    """The path is under the home folder and is not itself a link."""
    try:
        real_home = os.path.realpath(home)
        parent = os.path.realpath(os.path.dirname(path))
    except OSError:
        return False
    return (parent == real_home or parent.startswith(real_home + os.sep)) and not os.path.islink(path)


def candidates(home, deep=False):
    """What AEGIS could fix, found fresh. Each item: path, is_dir, dev, ino, old, new, why, risk."""
    home = os.path.abspath(home)
    me = os.getuid()
    wants = {}  # path -> set of reason keys

    for rel in common.KEY_FILES:
        p = os.path.join(home, rel)
        if os.path.lexists(p) and common.others_can_read(p, home):
            wants.setdefault(p, set()).add("key")
    ssh_dir = os.path.join(home, ".ssh")
    try:
        if os.lstat(ssh_dir).st_mode & 0o077:
            wants.setdefault(ssh_dir, set()).add("sshdir")
    except OSError:
        pass
    scan = common.scan_home(home, max_files=10 ** 7, max_seconds=1800, max_depth=40) if deep else \
        common.scan_home(home)
    for p, _mode in scan["env_files"]:
        if common.others_can_read(p, home):
            wants.setdefault(p, set()).add("env")
    for p, env, _kinds in scan["key_hits"]:
        if not env and common.others_can_read(p, home):
            wants.setdefault(p, set()).add("keytext")
    for p in scan["world_writable"]:
        wants.setdefault(p, set()).add("worldwrite")

    items, skipped = [], []
    for p in sorted(wants):
        try:
            st = os.lstat(p)
        except OSError:
            continue
        is_dir = stat.S_ISDIR(st.st_mode)
        if stat.S_ISLNK(st.st_mode) or not (is_dir or stat.S_ISREG(st.st_mode)):
            skipped.append((p, "it is a link or not an ordinary file"))
            continue
        if st.st_uid != me:
            skipped.append((p, "it belongs to another account"))
            continue
        if not _inside(p, home):
            skipped.append((p, "it is outside your home folder"))
            continue
        old = stat.S_IMODE(st.st_mode)
        take = 0
        for r in wants[p]:
            take |= _TAKE[r]
        new = old & ~take
        if new == old:
            continue
        reasons = sorted(wants[p])
        risk = "low" if all(REASONS[r][1] == "low" for r in reasons) else "check first"
        items.append({"path": p, "is_dir": is_dir, "dev": st.st_dev, "ino": st.st_ino, "old": old, "new": new,
                      "why": "; ".join(REASONS[r][0] for r in reasons), "reasons": reasons, "risk": risk})
    items.sort(key=lambda i: (i["risk"] != "low", i["path"]))
    for n, it in enumerate(items, 1):
        it["n"] = n
    return items, skipped, scan.get("partial", "")


def safe_change(old, new):
    """The one kind of change this engine may make: take access away from others, never add any,
    and never change what the owner can do."""
    return new != old and not (new & ~old) and (new & 0o700) == (old & 0o700) and \
        (new & 0o7000) == (old & 0o7000)


# ---------------------------------------------------------------- preview

def preview(home, deep=False):
    if not supported():
        raise NotSupported("Applying fixes is not supported on this system yet.")
    items, skipped, partial = candidates(home, deep=deep)
    plan = {"made": time.strftime("%Y-%m-%d %H:%M"), "made_ts": time.time(), "uid": os.getuid(),
            "home": os.path.abspath(home), "items": items}
    store.save_doc(_PLAN, plan)
    return plan, skipped, partial


def preview_text(plan, skipped, partial):
    home = plan["home"]
    if not plan["items"]:
        out = ["Nothing AEGIS can fix for you right now. Nothing was changed.",
               "`aegis plan` lists everything else, with steps you can follow."]
    else:
        out = ["AEGIS can fix these for you. Nothing has been changed yet.", "",
               " #  Risk         Change                    File or folder — why"]
        for it in plan["items"]:
            out.append("%2d  %-11s  %s → %s  %s — %s" % (
                it["n"], it["risk"], show_mode(it["old"], it["is_dir"]), show_mode(it["new"], it["is_dir"]),
                _short(it["path"], home), it["why"]))
        out += ["",
                "Each change only takes access away from other accounts. Making it never reads or alters what is inside "
                "a file.",
                "\"check first\": a program running as another account (for example a web server) may need this "
                "file.\nIf something stops working afterwards, `aegis undo` puts it back.", "",
                "To make changes: `aegis apply 1 3` (by number), `aegis apply low-risk` or `aegis apply all`.",
                "You will see the list again and type yes before anything changes. This preview lasts %d minutes."
                % PLAN_MINUTES]
    if skipped:
        out += ["", "Not offered (fix these by hand, see `aegis plan`):"]
        out += ["  %s — %s" % (_short(p, home), why) for p, why in skipped[:10]]
        if len(skipped) > 10:
            out.append("  …and %d more" % (len(skipped) - 10))
    if partial:
        out += ["", "Part of your home folder was not searched (%s). `aegis apply --deep` searches more." % partial]
    out += ["", "AEGIS does not change system settings (SSH, firewall, network, updates). Those stay as steps "
                "in `aegis plan`."]
    return "\n".join(out)


def pick(plan, args, home):
    """Choose items from the saved preview. Returns (items, problem)."""
    if not plan:
        return None, "No preview yet. Run `aegis apply` first to see what would change."
    if plan.get("uid") != os.getuid() or plan.get("home") != os.path.abspath(home):
        return None, "That preview was made for another account or home folder. Run `aegis apply` again."
    if time.time() - plan.get("made_ts", 0) > PLAN_MINUTES * 60 or time.time() < plan.get("made_ts", 0):
        return None, "That preview is more than %d minutes old. Run `aegis apply` again." % PLAN_MINUTES
    items = plan.get("items", [])
    if not items:
        return None, "The last preview had nothing to fix."
    words = [w for a in args for w in a.replace(",", " ").split()]
    if words in (["all"], ["low-risk"]):
        chosen = items if words == ["all"] else [i for i in items if i["risk"] == "low"]
        if not chosen:
            return None, "None of the items are low-risk. Pick them by number instead."
        return chosen, None
    nums = set()
    for w in words:
        try:
            if "-" in w:
                a, b = w.split("-", 1)
                lo, hi = int(a), int(b)
                if hi < lo or hi - lo > 1000:
                    raise ValueError
                nums.update(range(lo, hi + 1))
            else:
                nums.add(int(w))
        except ValueError:
            return None, "Did not understand %r. Use numbers from the preview, low-risk, or all." % w
    by_n = {i["n"]: i for i in items}
    missing = sorted(n for n in nums if n not in by_n)
    if missing:
        return None, "No item %s in the preview (it has 1 to %d)." % (", ".join(map(str, missing)), len(items))
    if not nums:
        return None, "Which ones? e.g. `aegis apply 1 3`."
    return [by_n[n] for n in sorted(nums)], None


# ---------------------------------------------------------------- doing it

def _open(path, is_dir):
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | \
        getattr(os, "O_CLOEXEC", 0) | (getattr(os, "O_DIRECTORY", 0) if is_dir else 0)
    return os.open(path, flags)  # opened only to hold on to this exact file; never read


def _same(st, it):
    is_dir = stat.S_ISDIR(st.st_mode)
    return st.st_dev == it["dev"] and st.st_ino == it["ino"] and st.st_uid == os.getuid() and \
        is_dir == it["is_dir"] and (is_dir or stat.S_ISREG(st.st_mode))


def _set(it, want_from, want_to):
    """Change one item from want_from to want_to, holding the file open so it cannot be swapped.
    Returns (result, mode now)."""
    try:
        fd = _open(it["path"], it["is_dir"])
    except OSError as e:
        return "not changed: AEGIS could not open it safely (%s)" % (e.strerror or e), None
    try:
        st = os.fstat(fd)
        if not _same(st, it):
            return "not changed: it is a different file from the one in the preview", None
        now = stat.S_IMODE(st.st_mode)
        if now == want_to:
            return "already so", now
        if now != want_from:
            return "not changed: its permissions changed since (now %s)" % show_mode(now, it["is_dir"]), now
        os.fchmod(fd, want_to)
        after = stat.S_IMODE(os.fstat(fd).st_mode)
        return ("changed" if after == want_to else "did not take (now %s)" % show_mode(after, it["is_dir"])), after
    except OSError as e:
        return "not changed: %s" % (e.strerror or e), None
    finally:
        os.close(fd)


def _load_runs():
    runs = store.load_doc(_RUNS)
    return runs if isinstance(runs, dict) and isinstance(runs.get("runs"), list) else {"runs": []}


def apply(items, home, out):
    """Make the chosen changes. Writes the backup record first; no record, no change.
    `out` is a function that prints a line. Returns an exit code."""
    home = os.path.abspath(home)
    for it in items:
        if not safe_change(it["old"], it["new"]) or not it["path"].startswith(home + os.sep):
            out("Refused: item %s is not a change this engine may make. Nothing was changed." % it.get("n"))
            return 2
    try:
        with store.apply_lock():
            runs = _load_runs()
            run = {"id": time.strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(2),
                   "when": time.strftime("%Y-%m-%d %H:%M"), "home": home, "status": "in progress", "undone": None,
                   "items": [dict(it, result="not yet") for it in items]}
            runs["runs"] = (runs["runs"] + [run])[-_KEEP_RUNS:]
            try:
                store.save_doc(_RUNS, runs)  # the backup: what each one was before
            except OSError as e:
                out("Nothing was changed: AEGIS could not save its backup record first (%s)." % e)
                return 2
            for it in run["items"]:
                it["result"], it["after"] = _set(it, it["old"], it["new"])
            run["status"] = "done"
            try:
                store.save_doc(_RUNS, runs)
            except OSError as e:
                out("Warning: the final record could not be saved (%s). `aegis undo` still works from the "
                    "backup saved before the changes." % e)
    except OSError as e:
        out("Nothing was changed: %s." % e)
        return 2

    changed = [it for it in run["items"] if it["result"] == "changed"]
    out("Run %s — %d of %d changed." % (run["id"], len(changed), len(items)))
    out("")
    for it in run["items"]:
        p = _short(it["path"], home)
        if it["result"] == "changed":
            check = _worked(it, home)
            out("  ✓ %s  %s → %s  %s" % (p, show_mode(it["old"], it["is_dir"]), show_mode(it["after"], it["is_dir"]),
                                         check))
        else:
            out("  – %s  %s" % (p, it["result"]))
    _log(run, "apply", out)
    if changed:
        out("")
        out("To put these back: `aegis undo` (or `aegis undo %s`)." % run["id"])
        out("Run `aegis check` to see the new result.")
    return 0


def _worked(it, home):
    """Check it worked, with the same tests `aegis check` uses."""
    reasons, after, said = it.get("reasons", []), it["after"], []
    if set(reasons) & {"key", "env", "keytext"}:
        r = common.others_can_read(it["path"], home)
        said.append("other accounts can no longer read it" if r is False else
                    "CHECK: other accounts may still read it")
    if "sshdir" in reasons:
        said.append("other accounts can no longer get in" if not after & 0o077 else
                    "CHECK: other accounts may still get in")
    if "worldwrite" in reasons:
        said.append("others can no longer change it" if not after & 0o002 else "CHECK: others may still change it")
    return "(" + "; ".join(said) + ")" if said else ""


def _log(run, what, out):
    lines = []
    for it in run["items"]:
        res = it.get("undo_result") if what == "undo" else it["result"]
        if res != "changed":
            continue
        frm, to = (it["new"], it["old"]) if what == "undo" else (it["old"], it["new"])
        lines.append("%s  %s  %s  %s → %s\n    why: %s\n    undo: %s\n" % (
            time.strftime("%Y-%m-%d %H:%M"), "put back" if what == "undo" else "changed", it["path"],
            show_mode(frm, it["is_dir"]), show_mode(to, it["is_dir"]),
            "undo of run %s" % run["id"] if what == "undo" else it["why"],
            "chmod %o %s" % (frm, shlex.quote(it["path"])) if what == "undo" else
            "aegis undo %s   (or: chmod %o %s)" % (run["id"], frm, shlex.quote(it["path"]))))
    if not lines:
        return
    try:
        store.append_log("== run %s (%s)\n" % (run["id"], what) + "".join(lines), name="changes.log")
    except OSError as e:
        out("Warning: could not add to the change log (%s)." % e)


# ---------------------------------------------------------------- undo

def find_run(run_id=None):
    runs = _load_runs()["runs"]
    if run_id:
        for r in runs:
            if r.get("id") == run_id:
                return r, None
        return None, "No run %s in the record. `aegis undo --list` shows them." % run_id
    for r in reversed(runs):
        if not r.get("undone") and any(i.get("result") in ("changed", "not yet") for i in r.get("items", [])):
            return r, None
    return None, "Nothing to undo: no run of `aegis apply` has changed anything that is not already put back."


def undo_preview_text(run):
    home = run["home"]
    out = ["Run %s (%s) changed these. Undo puts back what each one was before:" % (run["id"], run["when"]), ""]
    for it in run["items"]:
        if it.get("result") in ("changed", "not yet"):
            out.append("  %s  %s → %s" % (_short(it["path"], home), show_mode(it["new"], it["is_dir"]),
                                          show_mode(it["old"], it["is_dir"])))
    if run.get("undone"):
        out += ["", "This run was already undone on %s." % run["undone"]]
    return "\n".join(out)


def undo(run_id, out):
    try:
        with store.apply_lock():
            runs = _load_runs()
            run = next((r for r in runs["runs"] if r.get("id") == run_id), None)
            if run is None:
                out("No run %s in the record. Nothing was changed." % run_id)
                return 2
            if run.get("undone"):
                out("Run %s was already undone on %s. Nothing was changed." % (run_id, run["undone"]))
                return 0
            for it in run["items"]:
                if it.get("result") not in ("changed", "not yet"):
                    it["undo_result"] = "nothing to put back"
                    continue
                if not safe_change(it["old"], it["new"]):
                    it["undo_result"] = "refused: not a change this engine makes"
                    continue
                res, now = _set(it, it["new"], it["old"])
                it["undo_result"] = "as it was already" if res == "already so" else res
            run["undone"] = time.strftime("%Y-%m-%d %H:%M")
            try:
                store.save_doc(_RUNS, runs)
            except OSError as e:
                out("Warning: the record could not be updated (%s)." % e)
    except OSError as e:
        out("Nothing was changed: %s." % e)
        return 2
    home = run["home"]
    for it in run["items"]:
        r = it.get("undo_result")
        if r == "nothing to put back":
            continue
        mark = "✓" if r in ("changed", "as it was already") else "–"
        out("  %s %s  %s" % (mark, _short(it["path"], home),
                             "put back to %s" % show_mode(it["old"], it["is_dir"]) if r == "changed" else r))
    _log(run, "undo", out)
    return 0


def list_runs():
    runs = _load_runs()["runs"]
    if not runs:
        return "No changes have been made by AEGIS."
    out = []
    for r in reversed(runs):
        n = sum(1 for i in r.get("items", []) if i.get("result") == "changed")
        out.append("%s  %s  %d changed%s" % (r["id"], r.get("when", "?"), n,
                                              ("  (undone %s)" % r["undone"]) if r.get("undone") else ""))
    return "\n".join(out)
