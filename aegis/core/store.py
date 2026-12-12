"""Keep the last two results (and an optional starting point) on this machine only, so `aegis watch`
can say what changed.

Stored in ~/.aegis (or $AEGIS_HOME), owner-only. Delete that folder to remove every trace.
"""
import json
import os


def home():
    return os.environ.get("AEGIS_HOME") or os.path.join(os.path.expanduser("~"), ".aegis")


def _path(kind, which):
    return os.path.join(home(), "%s-%s.json" % (kind, which))


def _folder():
    d = home()
    if os.path.islink(d):
        raise OSError("refusing to use %s: it is a symbolic link" % d)
    os.makedirs(d, mode=0o700, exist_ok=True)
    if os.path.islink(d) or not os.path.isdir(d):
        raise OSError("refusing to use %s" % d)
    os.chmod(d, 0o700)
    return d


def _write(path, result):
    if os.path.lexists(path):
        os.unlink(path)  # never follow (or write through) a link planted in our folder
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump(result, fh, indent=1)
    return path


def save(kind, result):
    _folder()
    last = _path(kind, "last")
    prev = _path(kind, "previous")
    if os.path.lexists(last):
        if os.path.islink(last):
            os.unlink(last)  # never follow a link planted in our folder
        else:
            os.replace(last, prev)
    return _write(last, result)


def save_baseline(kind, result):
    """Keep this result as the fixed starting point `aegis watch` also compares against."""
    _folder()
    return _write(_path(kind, "baseline"), result)


def load(kind, which="last"):
    try:
        with open(_path(kind, which)) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def same_target(old, new):
    return bool(old and new) and old.get("part") == new.get("part") and \
        (old.get("url") or old.get("target")) == (new.get("url") or new.get("target"))


def diff(old, new):
    """Compare two results by finding id. Returns dict of lists of findings."""
    o = {f["id"]: f for f in (old or {}).get("findings", [])}
    n = {f["id"]: f for f in (new or {}).get("findings", [])}
    bad = ("fail", "warn")
    out = {"new_problems": [], "fixed": [], "still_open": [], "changed_detail": [], "now_unchecked": []}
    for fid, f in n.items():
        was = o.get(fid)
        if f["status"] in bad and (not was or was["status"] not in bad):
            out["new_problems"].append(f)
        elif f["status"] in bad:
            out["still_open"].append(f)
            if was and was.get("detail") != f.get("detail"):
                out["changed_detail"].append(f)
        elif was and was["status"] in bad and f["status"] == "pass":
            out["fixed"].append(f)
        elif f["status"] == "unknown" and was and was["status"] != "unknown":
            out["now_unchecked"].append(f)  # a check that used to work could not run this time
    return out
