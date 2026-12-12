"""Keep the last two results (and an optional starting point) on this machine only, so `aegis watch`
can say what changed.

Stored in ~/.aegis (or $AEGIS_HOME), owner-only. Delete that folder to remove every trace.
"""
import fcntl
import json
import os
import secrets
import stat


def home():
    d = os.environ.get("AEGIS_HOME") or os.path.join(os.path.expanduser("~"), ".aegis")
    return os.path.abspath(os.path.expanduser(d))


def _name(kind, which):
    return "%s-%s.json" % (kind, which)


def _safe_parents(d):
    """Refuse a results folder inside a folder other people can change (they could swap it out)."""
    parent = os.path.dirname(os.path.realpath(d))
    while True:
        st = os.stat(parent)
        if st.st_mode & 0o022 and not st.st_mode & stat.S_ISVTX:
            raise OSError("refusing to use %s: %s can be changed by other users" % (d, parent))
        up = os.path.dirname(parent)
        if up == parent:
            return
        parent = up


def _open_folder(create):
    """Open the results folder once and do everything through that handle, so it can't be swapped mid-way."""
    d = home()
    if create:
        try:
            os.mkdir(d, 0o700)
        except FileExistsError:
            pass
    _safe_parents(d)
    fd = os.open(d, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0))
    st = os.fstat(fd)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid():
        os.close(fd)
        raise OSError("refusing to use %s: not a folder you own" % d)
    if st.st_mode & 0o077:
        os.chmod(fd if os.chmod in os.supports_fd else d, 0o700)
    return fd


def _write(dfd, name, result):
    """Write the whole file under a temporary name, then swap it in. A failure never loses the old file."""
    data = json.dumps(result, indent=1).encode()
    tmp = ".%s.%s.tmp" % (name, secrets.token_hex(6))
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(tmp, flags, 0o600, dir_fd=dfd)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, name, src_dir_fd=dfd, dst_dir_fd=dfd)  # replaces a planted link itself, never its target
    except BaseException:
        try:
            os.unlink(tmp, dir_fd=dfd)
        except OSError:
            pass
        raise


def _locked(dfd):
    fd = os.open(".lock", os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600, dir_fd=dfd)
    fcntl.flock(fd, fcntl.LOCK_EX)
    return fd


def save(kind, result):
    dfd = _open_folder(create=True)
    try:
        lock = _locked(dfd)
        try:
            last, prev = _name(kind, "last"), _name(kind, "previous")
            try:
                st = os.stat(last, dir_fd=dfd, follow_symlinks=False)
            except FileNotFoundError:
                st = None
            if st is not None:
                if stat.S_ISREG(st.st_mode):
                    os.replace(last, prev, src_dir_fd=dfd, dst_dir_fd=dfd)
                else:
                    os.unlink(last, dir_fd=dfd)  # never follow a link planted in our folder
            _write(dfd, last, result)
        finally:
            os.close(lock)
    finally:
        os.close(dfd)
    return os.path.join(home(), _name(kind, "last"))


def save_baseline(kind, result):
    """Keep this result as the fixed starting point `aegis watch` also compares against."""
    dfd = _open_folder(create=True)
    try:
        lock = _locked(dfd)
        try:
            _write(dfd, _name(kind, "baseline"), result)
        finally:
            os.close(lock)
    finally:
        os.close(dfd)
    return os.path.join(home(), _name(kind, "baseline"))


def load(kind, which="last"):
    try:
        dfd = _open_folder(create=False)
    except OSError:
        return None
    try:
        fd = os.open(_name(kind, which), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0), dir_fd=dfd)
        with os.fdopen(fd) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None
    finally:
        os.close(dfd)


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
    for fid, was in o.items():  # checks that were there before and are missing now: coverage lost
        if fid not in n and was["status"] != "info":
            out["now_unchecked"].append(dict(was, detail="Not in this check at all (it was last time)."))
    return out
