"""Run local system commands safely: never through a shell, always with a timeout."""
import os
import shutil
import subprocess


def which(name, extra_dirs=("/usr/sbin", "/sbin", "/usr/libexec/ApplicationFirewall")):
    p = shutil.which(name)
    if p:
        return p
    for d in extra_dirs:
        cand = os.path.join(d, name)
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return None


def run(args, timeout=10):
    """Run args (a list). Returns (exit_code, stdout+stderr text) or (None, reason) if it could not run."""
    exe = which(args[0]) if not os.path.isabs(args[0]) else args[0]
    if not exe:
        return None, "%s is not installed" % args[0]
    try:
        p = subprocess.run([exe] + list(args[1:]), capture_output=True, text=True,
                           timeout=timeout, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        return None, "%s took too long" % args[0]
    except OSError as e:
        return None, "%s could not run (%s)" % (args[0], e.strerror or e)
    return p.returncode, (p.stdout or "") + (p.stderr or "")


def read(path, limit=1_000_000):
    """Read a text file, or return None if it can't be read."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read(limit)
    except OSError:
        return None


def is_root():
    return hasattr(os, "geteuid") and os.geteuid() == 0
