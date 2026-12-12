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


def _check_dir(fd, where):
    st = os.fstat(fd)
    if not stat.S_ISDIR(st.st_mode):
        raise OSError("refusing to use %s: not a folder" % where)
    if st.st_uid not in (0, os.getuid()):
        raise OSError("refusing to use %s: owned by another user" % where)
    if st.st_mode & 0o022 and not st.st_mode & stat.S_ISVTX:
        raise OSError("refusing to use %s: other users can change it" % where)
    return st


def _open_folder(create):
    """Walk down to the results folder one folder at a time, refusing links and folders other people
    control, and keep the final folder open so everything after happens inside it."""
    # system links above the folder (like /tmp -> /private/tmp) are resolved once, here; the results
    # folder's own name is never resolved, so a link there is refused when it is opened
    real = os.path.join(os.path.realpath(os.path.dirname(home())), os.path.basename(home()))
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open("/", flags)
    try:
        _check_dir(fd, "/")
        parts = [p for p in real.split(os.sep) if p]
        path = ""
        for k, part in enumerate(parts):
            path += os.sep + part
            last = k == len(parts) - 1
            if last and create:
                try:
                    os.mkdir(part, 0o700, dir_fd=fd)
                except FileExistsError:
                    pass
            nfd = os.open(part, flags, dir_fd=fd)  # fails on a link swapped in since realpath
            os.close(fd)
            fd = nfd
            st = _check_dir(fd, path) if not last else os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid():
            raise OSError("refusing to use %s: not a folder you own" % home())
        if st.st_mode & 0o077:
            os.chmod(fd if os.chmod in os.supports_fd else real, 0o700)
        return fd
    except BaseException:
        os.close(fd)
        raise


def append_log(text):
    """Add text to watch.log in the results folder (owner-only, never through a link)."""
    dfd = _open_folder(create=True)
    try:
        flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open("watch.log", flags, 0o600, dir_fd=dfd)
        with os.fdopen(fd, "a") as fh:
            fh.write(text)
    finally:
        os.close(dfd)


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
