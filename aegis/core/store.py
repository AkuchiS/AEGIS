"""Keep the last two results (and an optional starting point) on this machine only, so `aegis watch`
can say what changed.

Stored in ~/.aegis (or $AEGIS_HOME), owner-only. Delete that folder to remove every trace.
"""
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
    """Follow the results folder's path one piece at a time from /, without trusting the path string:
    every folder passed through must be yours or root's and not changeable by others (unless sticky),
    every link followed must be owned by you or root, and the results folder itself must not be a link.
    The final folder stays open so everything after happens inside it."""
    if not hasattr(os, "getuid") or os.open not in os.supports_dir_fd:
        raise OSError("saving results is not supported on this system yet")
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    me = os.getuid()
    fd = os.open("/", flags)
    try:
        _check_dir(fd, "/")
        done, pending, hops = [], [p for p in home().split(os.sep) if p], 0
        while pending:
            part = pending.pop(0)
            if part == ".":
                continue
            if part == "..":  # go back up by re-walking the already-checked real folders from /
                done = done[:-1]
                os.close(fd)
                fd = os.open("/", flags)
                for name in done:
                    nfd = os.open(name, flags, dir_fd=fd)
                    os.close(fd)
                    fd = nfd
                continue
            where = os.sep + os.sep.join(done + [part])
            final = not pending
            try:
                st = os.stat(part, dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                if not (final and create):
                    raise
                os.mkdir(part, 0o700, dir_fd=fd)
                os.fsync(fd)  # the new folder's name survives a power cut
                st = os.stat(part, dir_fd=fd, follow_symlinks=False)
            if stat.S_ISLNK(st.st_mode):
                if final:
                    raise OSError("refusing to use %s: it is a symbolic link" % where)
                if st.st_uid not in (0, me):
                    raise OSError("refusing to follow %s: a link owned by another user" % where)
                hops += 1
                if hops > 40:
                    raise OSError("refusing to use %s: too many links" % home())
                target = os.readlink(part, dir_fd=fd)
                if target.startswith(os.sep):
                    done = []
                    os.close(fd)
                    fd = os.open("/", flags)
                pending = [p for p in target.split(os.sep) if p] + pending
                continue
            nfd = os.open(part, flags, dir_fd=fd)  # fails if it was swapped for a link meanwhile
            os.close(fd)
            fd = nfd
            done.append(part)
            if final:
                st = os.fstat(fd)
                if not stat.S_ISDIR(st.st_mode) or st.st_uid != me:
                    raise OSError("refusing to use %s: not a folder you own" % home())
                if st.st_mode & 0o077:
                    os.chmod(fd if os.chmod in os.supports_fd else where, 0o700)
            else:
                _check_dir(fd, where)
        return fd
    except BaseException:
        os.close(fd)
        raise


_LOGS = ("watch.log", "changes.log")


def _own_private_file(fd, name):
    """The opened file must be an ordinary file of yours with no other names (a hard link would let a
    write land in some other file). Make it owner-only."""
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_nlink != 1:
        raise OSError("refusing to use %s in the results folder: not an ordinary file of yours with one name" % name)
    if st.st_mode & 0o077:
        os.fchmod(fd, 0o600)
_DOCS = ("apply-plan.json", "apply-runs.json")


def append_log(text, name="watch.log"):
    """Add text to a log in the results folder (owner-only, never through a link). Written and flushed
    to disk before returning, so a log line is never lost to a crash just after."""
    if name not in _LOGS:
        raise ValueError("unknown log %r" % name)
    dfd = _open_folder(create=True)
    try:
        flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(name, flags, 0o600, dir_fd=dfd)
        try:
            _own_private_file(fd, name)
        except BaseException:
            os.close(fd)
            raise
        with os.fdopen(fd, "a") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
    finally:
        os.close(dfd)


def save_doc(name, doc):
    """Save one of AEGIS's own working files (the apply preview, the record of changes made) atomically
    and flushed to disk. Raises OSError if it could not be saved: callers that change anything must stop."""
    if name not in _DOCS:
        raise ValueError("unknown file %r" % name)
    dfd = _open_folder(create=True)
    try:
        lock = _locked(dfd)
        try:
            _write(dfd, name, doc)
            os.fsync(dfd)  # the rename itself must survive a power cut; if it cannot be made durable, stop
        finally:
            os.close(lock)
    finally:
        os.close(dfd)
    return os.path.join(home(), name)


def load_doc(name):
    if name not in _DOCS:
        raise ValueError("unknown file %r" % name)
    try:
        dfd = _open_folder(create=False)
    except OSError:
        return None
    try:
        fd = os.open(name, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0), dir_fd=dfd)
        with os.fdopen(fd) as fh:
            if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
                return None
            return json.load(fh)
    except (OSError, ValueError):
        return None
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
    import fcntl  # only here, so systems without it (Windows) still get AEGIS's "not supported" message
    fd = os.open(".lock", os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600, dir_fd=dfd)
    fcntl.flock(fd, fcntl.LOCK_EX)
    return fd


class apply_lock(object):
    """Only one `aegis apply` or `aegis undo` at a time, so two runs never fight over the same files
    or the record of changes."""
    def __enter__(self):
        import fcntl
        dfd = _open_folder(create=True)
        try:
            self.fd = os.open(".apply.lock", os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600,
                              dir_fd=dfd)
        finally:
            os.close(dfd)
        try:
            fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(self.fd)
            raise OSError("another `aegis apply` or `aegis undo` is running; try again when it has finished")
        return self

    def __exit__(self, *exc):
        os.close(self.fd)
        return False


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
