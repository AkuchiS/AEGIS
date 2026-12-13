"""Apply fixes for you, with undo — only when you ask, and only the safest kind so far.

What it may change: the permissions of files and folders YOU own inside your home folder, and only to
take other accounts' access away (key files, .env files, your ~/.ssh folder, files anyone can edit).
It finds them by name and permissions only: it never opens a file to read it, and never changes what is
inside one. It never touches system settings (SSH, firewall, network): those stay as steps in `aegis plan`.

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

Limits, stated plainly: every folder on the way must be yours and closed to others, so only a program
running as you (or root) could move a folder or the file in the instant between the last check and
the change — and such a program could change the permissions itself anyway. A second name (hard link)
made in that same instant gets the change too, because it is the same file. A file deleted and re-made
with the same inode between `apply` and a later `undo` cannot always be told apart on Linux.
"""
import errno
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
    "worldwrite": ("file any account or program can change", "check first"),
}
_TAKE = {"key": 0o077, "sshdir": 0o077, "env": 0o077, "worldwrite": 0o002}
# Item results. Only these may have changed the file, so only these can be undone.
DONE, UNSURE, TRYING, NOT_YET = "changed", "changed, could not read back", "in progress", "not yet"
_UNDOABLE = (DONE, UNSURE, TRYING)


class NotSupported(Exception):
    pass


def supported():
    return hasattr(os, "getuid") and hasattr(os, "fchmod") and os.open in os.supports_dir_fd


def safe_text(path):
    """A path as text that cannot forge a log line or move the cursor: control characters escaped."""
    return "".join(c if c.isprintable() else ("\\x%02x" % ord(c) if ord(c) < 256 else "\\u%04x" % ord(c))
                   for c in path)


def _short(path, home):
    return safe_text("~" + path[len(home):] if path.startswith(home + os.sep) else path)


def show_mode(mode, is_dir):
    return stat.filemode((stat.S_IFDIR if is_dir else stat.S_IFREG) | mode)


def _ident(st):
    """What must still match for a file to count as the same one: device, inode, and its change times
    (a write, rename, re-creation or permission change moves ctime)."""
    return {"dev": st.st_dev, "ino": st.st_ino, "ctime": st.st_ctime_ns, "mtime": st.st_mtime_ns,
            "birth": getattr(st, "st_birthtime", None)}


def _shell_path(path):
    """The path written so pasting it into a shell names exactly that file, even with odd characters."""
    if all(c.isprintable() for c in path):
        return shlex.quote(path)
    out = []
    for b in os.fsencode(path):
        c = chr(b)
        out.append(c if 32 <= b < 127 and c not in "\\'" else "\\x%02x" % b)
    return "$'" + "".join(out) + "'"


def _closed_dir(fd, what):
    st = os.fstat(fd)
    if st.st_uid != os.getuid() or st.st_mode & 0o022:
        raise OSError(errno.EPERM, "%s is not a folder only you can change" % what)


def _rel_parts(path, home):
    """The path's pieces below home, or None if it is not a plain path inside home."""
    if not isinstance(path, str) or not path.startswith(home + os.sep) or os.path.normpath(path) != path:
        return None
    parts = path[len(home) + 1:].split(os.sep)
    if any(p in ("", ".", "..") for p in parts):
        return None
    return parts


def _open_in_home(path, home, is_dir):
    """Walk from the home folder one piece at a time and never follow a link on the way, so a folder
    swapped for a link cannot send the change outside home. Returns an open descriptor (never read)."""
    parts = _rel_parts(path, home)
    if parts is None:
        raise OSError("not a plain path inside your home folder")
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    base = os.O_RDONLY | nofollow | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0)
    dflags = base | getattr(os, "O_DIRECTORY", 0)
    fd = os.open(home, dflags & ~nofollow)  # home is already its real path
    try:
        _closed_dir(fd, "your home folder")
        for part in parts[:-1]:
            nfd = os.open(part, dflags, dir_fd=fd)
            os.close(fd)
            fd = nfd
            _closed_dir(fd, "a folder on the way")
        return os.open(parts[-1], dflags if is_dir else base, dir_fd=fd)
    finally:
        os.close(fd)


def candidates(home, deep=False):
    """What AEGIS could fix, found fresh by name and permissions only (no file is opened)."""
    home = os.path.realpath(home)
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
    kw = dict(max_files=10 ** 7, max_seconds=1800, max_depth=40) if deep else {}
    scan = common.scan_home(home, read_text=False, **kw)
    for p, _mode in scan["env_files"]:
        if common.others_can_read(p, home):
            wants.setdefault(p, set()).add("env")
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
        if not is_dir and st.st_nlink != 1:
            skipped.append((p, "it has more than one name (a hard link), so a change would reach the other names too"))
            continue
        if _rel_parts(p, home) is None:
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
        items.append(dict(_ident(st), path=p, is_dir=is_dir, old=old, new=new, reasons=reasons, risk=risk,
                          why="; ".join(REASONS[r][0] for r in reasons)))
    items.sort(key=lambda i: (i["risk"] != "low", i["path"]))
    for n, it in enumerate(items, 1):
        it["n"] = n
    return items, skipped, scan.get("partial", "")


def safe_change(old, new):
    """The one kind of change this engine may make: take access away from others, never add any,
    and never change what the owner can do or the special bits."""
    return isinstance(old, int) and isinstance(new, int) and 0 <= old <= 0o7777 and new != old and \
        not (new & ~old) and (new & 0o700) == (old & 0o700) and (new & 0o7000) == (old & 0o7000)


# ---------------------------------------------------------------- preview

def preview(home, deep=False):
    if not supported():
        raise NotSupported("Applying fixes is not supported on this system yet.")
    items, skipped, partial = candidates(home, deep=deep)
    plan = {"made": time.strftime("%Y-%m-%d %H:%M"), "made_ts": time.time(), "uid": os.getuid(),
            "home": os.path.realpath(home), "items": items}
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
                "Each change only takes access away from other accounts. AEGIS found these by name and "
                "permissions\nonly: it did not open them, and a change never reads or alters what is inside.",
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
    out += ["", "AEGIS does not change system settings (SSH, firewall, network, updates), and does not change "
                "files\nwith keys written inside them: those stay as steps in `aegis plan`."]
    return "\n".join(out)


def pick(plan, args, home):
    """Choose items from the saved preview. Returns (items, problem)."""
    if not plan:
        return None, "No preview yet. Run `aegis apply` first to see what would change."
    if plan.get("uid") != os.getuid() or plan.get("home") != os.path.realpath(home):
        return None, "That preview was made for another account or home folder. Run `aegis apply` again."
    made = plan.get("made_ts", 0)
    if not isinstance(made, (int, float)) or not 0 <= time.time() - made <= PLAN_MINUTES * 60:
        return None, "That preview is more than %d minutes old. Run `aegis apply` again." % PLAN_MINUTES
    items = plan.get("items", [])
    if not items:
        return None, "The last preview had nothing to fix."
    words = [w for a in args for w in a.replace(",", " ").split()]
    if words in (["all"], ["low-risk"]):
        chosen = items if words == ["all"] else [i for i in items if i.get("risk") == "low"]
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
            return None, "Did not understand %r. Use numbers from the preview, low-risk, or all." % safe_text(w)
    by_n = {i.get("n"): i for i in items}
    missing = sorted(n for n in nums if n not in by_n)
    if missing:
        return None, "No item %s in the preview (it has 1 to %d)." % (", ".join(map(str, missing)), len(items))
    if not nums:
        return None, "Which ones? e.g. `aegis apply 1 3`."
    return [by_n[n] for n in sorted(nums)], None


# ---------------------------------------------------------------- doing it

def _matches(st, it, strict):
    is_dir = stat.S_ISDIR(st.st_mode)
    if not (st.st_dev == it["dev"] and st.st_ino == it["ino"] and st.st_uid == os.getuid() and
            is_dir == it["is_dir"] and (is_dir or (stat.S_ISREG(st.st_mode) and st.st_nlink == 1))):
        return False
    if it.get("birth") is not None and getattr(st, "st_birthtime", None) != it["birth"]:
        return False
    if strict:  # before the change: exactly as in the preview
        return st.st_ctime_ns == it["ctime"] and st.st_mtime_ns == it["mtime"]
    # before undo: not edited since, and (if known) nothing about it changed since AEGIS's own change
    return st.st_mtime_ns == it["mtime"] and it.get("after_ctime") in (None, st.st_ctime_ns)


def _change(it, home, frm, to, strict, before_change):
    """Change one item from `frm` to `to`, holding the exact file open so it cannot be swapped.
    `before_change()` runs after every check and just before the change (it saves the record; if it
    raises, nothing is changed). Returns (result, mode now)."""
    try:
        fd = _open_in_home(it["path"], home, it["is_dir"])
    except OSError as e:
        return "not changed: AEGIS could not open it safely (%s)" % (e.strerror or e), None
    try:
        try:
            st = os.fstat(fd)
        except OSError as e:
            return "not changed: %s" % (e.strerror or e), None
        if not _matches(st, it, strict):
            return "not changed: it is not the same file, or it was edited or moved since", None
        now = stat.S_IMODE(st.st_mode)
        if now == to:
            return "already so", now
        if now != frm:
            return "not changed: its permissions changed since (now %s)" % show_mode(now, it["is_dir"]), now
        before_change()
        try:
            os.fchmod(fd, to)
        except OSError as e:
            return "not changed: %s" % (e.strerror or e), None
        try:
            st2 = os.fstat(fd)
        except OSError:
            return UNSURE, None
        after = stat.S_IMODE(st2.st_mode)
        if strict:
            it["after_ctime"] = st2.st_ctime_ns
        return (DONE if after == to else UNSURE), after
    finally:
        os.close(fd)


def _load_runs():
    runs = store.load_doc(_RUNS)
    return runs if isinstance(runs, dict) and isinstance(runs.get("runs"), list) else {"runs": []}


def _open_items(run):
    return [i for i in run.get("items", []) if i.get("result") in _UNDOABLE and not i.get("undone")]


def _trim(runs):
    """Keep every run that still has changes in place (its undo is still needed); drop only finished
    ones, oldest first, beyond the last 50."""
    keep = list(runs)
    while len(keep) > _KEEP_RUNS:
        for i, r in enumerate(keep[:-1]):  # never the run being made now
            if not _open_items(r) and not _unlogged(r):
                del keep[i]
                break
        else:
            break
    return keep


def _unlogged(run):
    return [(i, w) for i in run.get("items", []) for w, done in
            (("apply", i.get("result") in _UNDOABLE and not i.get("logged")),
             ("undo", i.get("undo_result") in (DONE, UNSURE) and not i.get("undo_logged"))) if done]


def _catch_up(runs, out):
    """Write log entries a crash kept from being written; the record on disk is the source of truth."""
    for run in runs["runs"]:
        for it, what in _unlogged(run):
            if _note(run, it, what, out, late=True):
                it["undo_logged" if what == "undo" else "logged"] = True


def _gone(path):
    """True only if the file is confirmed missing (not merely unreachable, e.g. a folder AEGIS cannot open)."""
    try:
        os.lstat(path)
        return False
    except FileNotFoundError:
        return True
    except OSError:
        return False


def _save_quietly(runs, out):
    try:
        store.save_doc(_RUNS, runs)
    except OSError as e:
        out("Warning: the record could not be updated (%s)." % e)


def _log_line(run, it, what, late=False):
    frm, to = (it["new"], it["old"]) if what == "undo" else (it["old"], it["new"])
    p = safe_text(it["path"])
    sp = _shell_path(it["path"])
    return "%s  %s  %s  %s → %s\n    why: %s\n    undo: %s\n" % (
        time.strftime("%Y-%m-%d %H:%M"), "put back" if what == "undo" else "changed", p,
        show_mode(frm, it["is_dir"]), show_mode(to, it["is_dir"]),
        ("undo of run %s" % run["id"] if what == "undo" else it["why"]) +
        (" (written late: AEGIS stopped before logging it; %s)" % (
            "it may not have been changed" if it.get("result") == TRYING else "the change was recorded")
         if late else ""),
        "chmod %o %s" % (frm, sp) if what == "undo" else
        "aegis undo %s   (or: chmod %o %s)" % (run["id"], frm, sp))


def _note(run, it, what, out, late=False):
    try:
        store.append_log(("== run %s (%s)\n" % (run["id"], what)) + _log_line(run, it, what, late),
                         name="changes.log")
        return True
    except (OSError, ValueError) as e:
        out("Warning: could not add to the change log (%s). The record in apply-runs.json has it." % e)
        return False


def apply(items, home, out):
    """Make the chosen changes. Each one is recorded on disk before it happens and after; no record,
    no change. `out` prints a line. Returns 0 if every change was made, 1 if some were not, 2 if none."""
    home = os.path.realpath(home)
    if not supported():
        out("Applying fixes is not supported on this system yet. Nothing was changed.")
        return 2
    for it in items:
        if not safe_change(it.get("old"), it.get("new")) or _rel_parts(it.get("path"), home) is None:
            out("Refused: item %s is not a change this engine may make. Nothing was changed." % it.get("n"))
            return 2
    try:
        with store.apply_lock():
            runs = _load_runs()
            _catch_up(runs, out)
            run = {"id": time.strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(2),
                   "when": time.strftime("%Y-%m-%d %H:%M"), "home": home, "status": "in progress", "undone": None,
                   "items": [dict(it, result=NOT_YET) for it in items]}
            runs["runs"] = _trim(runs["runs"] + [run])
            try:
                store.save_doc(_RUNS, runs)  # the backup: what each one was before
            except OSError as e:
                out("Nothing was changed: AEGIS could not save its backup record first (%s)." % e)
                return 2
            for it in run["items"]:
                def mark(it=it):
                    it["result"] = TRYING
                    store.save_doc(_RUNS, runs)  # if this fails, the change below is not made
                try:
                    it["result"], it["after"] = _change(it, home, it["old"], it["new"], True, mark)
                except OSError as e:
                    it["result"] = "not changed: could not save the record first (%s)" % e
                    out("Stopped: AEGIS could not save its record, so it made no more changes.")
                    break
                try:
                    store.save_doc(_RUNS, runs)
                except OSError as e:
                    out("Stopped: the record of the last change could not be saved (%s). `aegis undo` still "
                        "knows about it." % e)
                    break
                if it["result"] in (DONE, UNSURE) and _note(run, it, "apply", out):
                    it["logged"] = True
            run["status"] = "done"
            try:
                store.save_doc(_RUNS, runs)
            except OSError:
                pass  # every item's own result is already saved
    except OSError as e:
        out("Nothing was changed: %s." % e)
        return 2

    changed = [it for it in run["items"] if it["result"] in (DONE, UNSURE)]
    out("Run %s — %d of %d changed." % (run["id"], len(changed), len(items)))
    out("")
    all_good = True
    for it in run["items"]:
        p = _short(it["path"], home)
        if it["result"] == DONE:
            check, ok = _worked(it, home)
            all_good = all_good and ok
            out("  %s %s  %s → %s  %s" % ("✓" if ok else "!", p, show_mode(it["old"], it["is_dir"]),
                                         show_mode(it["after"], it["is_dir"]), check))
        else:
            if it["result"] != "already so":
                all_good = False
            out("  – %s  %s" % (p, it["result"]))
    if changed:
        out("")
        out("To put these back: `aegis undo` (or `aegis undo %s`)." % run["id"])
        out("Run `aegis check` to see the new result.")
    else:
        return 0 if all(i["result"] == "already so" for i in run["items"]) else 2
    return 0 if all_good else 1


def _worked(it, home):
    """Check it worked, with the same tests `aegis check` uses. Returns (text, ok)."""
    reasons, after, said, ok = it.get("reasons", []), it["after"], [], True
    if set(reasons) & {"key", "env"}:
        r = common.others_can_read(it["path"], home)
        ok = ok and r is False
        said.append("other accounts can no longer read it" if r is False else
                    "CHECK: other accounts may still read it")
    if "sshdir" in reasons:
        ok = ok and not after & 0o077
        said.append("other accounts can no longer get in" if not after & 0o077 else
                    "CHECK: other accounts may still get in")
    if "worldwrite" in reasons:
        ok = ok and not after & 0o002
        said.append("others can no longer change it" if not after & 0o002 else "CHECK: others may still change it")
    return ("(" + "; ".join(said) + ")" if said else ""), ok


# ---------------------------------------------------------------- undo

def find_run(run_id=None):
    runs = _load_runs()["runs"]
    if run_id:
        for r in runs:
            if r.get("id") == run_id:
                return r, None
        return None, "No run %s in the record. `aegis undo --list` shows them." % safe_text(run_id)
    for r in reversed(runs):
        if _open_items(r):
            return r, None
    return None, "Nothing to undo: no run of `aegis apply` has changes that are not already put back."


def undo_preview_text(run):
    home = run["home"]
    todo = _open_items(run)
    if not todo:
        return "Run %s has nothing left to put back%s." % (
            run["id"], (" (undone %s)" % run["undone"]) if run.get("undone") else "")
    out = ["Run %s (%s) changed these. Undo puts back what each one was before:" % (run["id"], run["when"]), ""]
    for it in todo:
        out.append("  %s  %s → %s%s" % (_short(it["path"], home), show_mode(it["new"], it["is_dir"]),
                                        show_mode(it["old"], it["is_dir"]),
                                        "   (AEGIS stopped part-way here, so this one may not have been "
                                        "changed; undo only puts it back if it is as AEGIS would have left it)"
                                        if it.get("result") == TRYING else ""))
    return "\n".join(out)


def undo(run_id, out):
    """Put back one run. Items that could not be reached stay open, so undo can be tried again."""
    try:
        with store.apply_lock():
            runs = _load_runs()
            run = next((r for r in runs["runs"] if r.get("id") == run_id), None)
            if run is None:
                out("No run %s in the record. Nothing was changed." % safe_text(run_id))
                return 2
            _catch_up(runs, out)
            home = run["home"]
            todo = _open_items(run)
            if not todo:
                out("Run %s has nothing left to put back. Nothing was changed." % run_id)
                return 0
            # files before the folders they are in, so a folder put back to "open" never blocks its files
            for it in sorted(todo, key=lambda i: -i["path"].count(os.sep)):
                if not safe_change(it.get("old"), it.get("new")) or _rel_parts(it.get("path"), home) is None:
                    it["undo_result"] = "refused: not a change this engine makes"
                    continue
                if it.get("after_ctime") is None:
                    # AEGIS stopped part-way, or could not read the file back: it cannot tell whether this file
                    # is as AEGIS left it, so it does not open it up again by itself.
                    it["undone"] = True
                    it["undo_result"] = ("not put back automatically: AEGIS cannot tell whether it changed this "
                                         "file. If you want the old permissions back: chmod %o %s"
                                         % (it["old"], _shell_path(it["path"])))
                    _save_quietly(runs, out)
                    continue
                def mark(it=it):
                    it["undo_trying"] = True  # kept apart from results, so a failed retry never loses it
                    store.save_doc(_RUNS, runs)  # if this fails, the change below is not made
                try:
                    res, now = _change(it, home, it["new"], it["old"], False, mark)
                except OSError as e:
                    it["undo_result"] = "not put back: could not save the record first (%s)" % e
                    continue
                if it.get("undo_trying") and res.startswith("not changed: it is not the same file"):
                    # An earlier undo stopped part-way. Look only (no change): is it already back as it was?
                    seen, seen_now = _change(dict(it, after_ctime=None), home, it["old"], it["old"], False,
                                             lambda: None)
                    if seen == "already so":
                        res = DONE  # put back last time; logged below
                    elif seen_now is None and not seen.startswith("not changed: it is not the same file"):
                        it["undo_result"] = seen  # could not look: stays open to try again
                        _save_quietly(runs, out)
                        continue
                if res == DONE:
                    it["undone"], it["undo_result"] = True, res
                elif res == UNSURE:  # may or may not be back: stays open, and is reported as not done
                    it["undo_result"] = res
                elif res == "already so":
                    it["undone"], it["undo_result"] = True, "as it was already"
                elif now is not None:  # it is there, but changed again since: the person's choice, left alone
                    it["undone"], it["undo_result"] = True, "left alone: %s" % res.split(": ", 1)[-1]
                elif _gone(it["path"]):
                    it["undone"], it["undo_result"] = True, "left alone: it is gone"
                elif "not the same file" in res:
                    it["undone"], it["undo_result"] = True, "left alone: it is not the same file any more"
                else:
                    it["undo_result"] = res  # could not reach it: stays open to try again
                try:
                    store.save_doc(_RUNS, runs)
                except OSError as e:
                    out("Warning: the record could not be updated (%s)." % e)
                if it["undo_result"] in (DONE, UNSURE) and _note(run, it, "undo", out):
                    it["undo_logged"] = True
                    try:
                        store.save_doc(_RUNS, runs)
                    except OSError:
                        pass
            if not _open_items(run):
                run["undone"] = time.strftime("%Y-%m-%d %H:%M")
                try:
                    store.save_doc(_RUNS, runs)
                except OSError as e:
                    out("Warning: the record could not be updated (%s)." % e)
    except OSError as e:
        out("Nothing was changed: %s." % e)
        return 2
    left = 0
    for it in todo:
        r = it.get("undo_result", "")
        if not it.get("undone"):
            left += 1
        good = r in (DONE, "as it was already")
        out("  %s %s  %s" % ("✓" if good else "–", _short(it["path"], home),
                             "put back to %s" % show_mode(it["old"], it["is_dir"]) if r == DONE else r))
    if left:
        out("\n%d item(s) could not be put back yet. Run `aegis undo %s` again to retry." % (left, run["id"]))
        return 1
    return 0


def list_runs():
    runs = _load_runs()["runs"]
    if not runs:
        return "No changes have been made by AEGIS."
    out = []
    for r in reversed(runs):
        n = sum(1 for i in r.get("items", []) if i.get("result") in _UNDOABLE)
        left = len(_open_items(r))
        state = ("  (undone %s)" % r["undone"]) if r.get("undone") else \
            ("  (%d still in place)" % left if left else "")
        out.append("%s  %s  %d changed%s" % (r["id"], r.get("when", "?"), n, state))
    return "\n".join(out)
