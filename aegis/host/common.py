"""Checks shared by every operating system: open network ports, SSH, key files, stray keys."""
import os
import re
import stat
import time

from aegis.core import secrets
from aegis.core.findings import finding, unknown
from aegis.core.run import read, run

AREA = "host"

# Ports where being reachable from the network is a known risk, and what they usually are.
RISKY_PORTS = {
    22: ("SSH (remote login)", "medium"),
    23: ("Telnet (unencrypted remote login)", "high"),
    445: ("Windows/Mac file sharing (SMB)", "medium"),
    548: ("Apple file sharing (AFP)", "medium"),
    2375: ("Docker control without encryption — full control of the machine", "critical"),
    3283: ("Apple Remote Management", "medium"),
    3306: ("MySQL database", "high"),
    3389: ("Windows Remote Desktop", "high"),
    5432: ("PostgreSQL database", "high"),
    5900: ("Screen sharing (VNC)", "medium"),
    6379: ("Redis database", "high"),
    8006: ("Proxmox web admin", "medium"),
    9200: ("Elasticsearch", "high"),
    11434: ("Ollama AI model server (no password by default)", "high"),
    27017: ("MongoDB database", "high"),
}


def classify_address(addr):
    """'all' = every network interface, 'loopback' = this machine only, 'specific' = one network address."""
    a = addr.strip("[]")
    if a in ("*", "0.0.0.0", "::", "0:0:0:0:0:0:0:0", ""):
        return "all"
    if a.startswith("127.") or a in ("::1", "localhost") or a.startswith("::ffff:127."):
        return "loopback"
    return "specific"


def ports_finding(listeners, os_name):
    """listeners: list of (address, port). Returns findings about ports others on the network can reach."""
    reachable = sorted({p for a, p in listeners if classify_address(a) != "loopback"})
    out = []
    if not reachable:
        out.append(finding("net.ports", AREA, "Network ports others can reach", "info", "pass",
                           "No services are listening for other machines."))
        return out
    risky = [(p,) + RISKY_PORTS[p] for p in reachable if p in RISKY_PORTS]
    other = [p for p in reachable if p not in RISKY_PORTS]
    for port, name, sev in risky:
        out.append(finding(
            "net.port.%d" % port, AREA, "%s is open to the network (port %d)" % (name, port), sev, "warn",
            "Port %d accepts connections from other machines." % port,
            why="Anything open to the network can be attacked from it. If your router forwards this port, "
                "the whole internet can reach it.",
            steps=_close_port_steps(port, os_name),
            verify="Run `aegis check` again: this item should be gone, or confirm you meant it to stay open."))
    if other:
        out.append(finding(
            "net.ports.other", AREA, "Other services open to the network", "low", "warn",
            "Ports: %s." % ", ".join(str(p) for p in other[:25]),
            why="Each open port is a door. Ones you don't recognise or use are worth closing.",
            steps=["Find what each port is: " + ("`sudo lsof -nP -iTCP:<port> -sTCP:LISTEN`" if os_name == "macos"
                                                 else "`sudo ss -tlnp 'sport = :<port>'`"),
                   "If you don't need it, turn that app or service off, or set it to listen on 127.0.0.1 only.",
                   "Make sure your router does not forward these ports to this machine."],
            verify="Run `aegis check` again and compare the port list."))
    return out


def _close_port_steps(port, os_name):
    mac = {
        22: "System Settings → General → Sharing → turn off Remote Login (or keep it and fix the SSH items in this plan).",
        445: "System Settings → General → Sharing → turn off File Sharing if you don't use it.",
        548: "System Settings → General → Sharing → turn off File Sharing if you don't use it.",
        3283: "System Settings → General → Sharing → turn off Remote Management if you don't use it.",
        5900: "System Settings → General → Sharing → turn off Screen Sharing if you don't use it.",
        11434: "Quit Ollama, or remove OLLAMA_HOST=0.0.0.0 from its settings so it listens on this Mac only.",
    }
    if os_name == "macos" and port in mac:
        first = mac[port]
    else:
        first = ("Find the program: `sudo lsof -nP -iTCP:%d -sTCP:LISTEN` (Mac) or `sudo ss -tlnp 'sport = :%d'` "
                 "(Linux), then turn it off or set it to listen on 127.0.0.1 only." % (port, port))
    return [first,
            "If it must stay reachable, allow only your own devices: turn on the firewall, or put it behind a VPN "
            "or Cloudflare Access instead of a router port-forward.",
            "Check your router: remove any port-forward to this machine you don't need."]


# ---------------------------------------------------------------- SSH

def parse_sshd(text):
    """Parse `sshd -G` style output (lower-case key, value). First value wins, as in sshd."""
    cfg = {}
    for line in text.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) == 2 and not parts[0].startswith("#"):
            cfg.setdefault(parts[0].lower(), parts[1].strip().lower())
    return cfg


def sshd_effective():
    """Return (config dict, source, ports) for the SSH server's effective settings, or (None, reason, [])."""
    for flag in ("-G", "-T"):
        code, out = run(["sshd", flag], timeout=8)
        if code == 0 and "permitrootlogin" in out.lower():
            ports = [int(p) for p in re.findall(r"(?im)^port\s+(\d+)", out)] or [22]
            return parse_sshd(out), "sshd " + flag, ports
    if not os.path.exists("/etc/ssh/sshd_config"):
        return None, "no SSH server is installed", []
    return None, "could not read the SSH server's settings (try running with sudo)", []


def _has_match_blocks(main="/etc/ssh/sshd_config"):
    """True if any SSH settings file (following Include lines, like sshd does) has a Match section.
    None if part of the settings could not be read. Never raises."""
    import glob as _glob
    seen, todo, unreadable = set(), [main], False
    while todo:
        f = todo.pop()
        if f in seen or len(seen) > 64:
            continue
        seen.add(f)
        t = read(f)
        if t is None:
            unreadable = True
            continue
        if re.search(r"(?im)^\s*Match\s", t):
            return True
        for line in re.findall(r"(?im)^\s*Include\s+(.+)$", t):
            for pat in line.split():
                pat = pat if os.path.isabs(pat) else os.path.join("/etc/ssh", pat)
                try:
                    hits = sorted(_glob.glob(pat))
                except (OSError, ValueError):
                    unreadable = True
                    continue
                if not hits and _glob.has_magic(pat) and not os.access(os.path.dirname(pat) or "/", os.R_OK):
                    unreadable = True
                todo.extend(hits)
    return None if unreadable else False


def ssh_findings(service_on, os_name, listeners=None):
    """service_on: True/False from the system's own setting, or None if unknown.
    listeners: [(address, port)] or None. Unknown is never treated as 'off'."""
    title_pw = "SSH accepts passwords"
    if service_on is False:
        return [finding("ssh.off", AREA, "SSH remote login", "info", "pass", "Remote login (SSH) is switched off.")]
    cfg, src, ports = sshd_effective()
    on = service_on
    if on is None and listeners is not None and cfg is not None:
        on = any(p in ports and classify_address(a) != "loopback" for a, p in listeners)
        if on is False:
            return [finding("ssh.off", AREA, "SSH remote login", "info", "pass",
                            "No SSH server is listening for other machines (ports %s)." % ", ".join(map(str, ports)))]
    if cfg is None:
        if "not installed" in src:
            return [finding("ssh.off", AREA, "SSH remote login", "info", "pass", "No SSH server is installed.")]
        return [unknown("ssh.config", AREA, "SSH server settings", "high", src,
                        how_to_check="Run `sudo sshd -T | grep -Ei 'permitrootlogin|passwordauthentication'`.")]
    out = []
    if on is None:
        out.append(unknown("ssh.state", AREA, "Is remote login (SSH) switched on?", "low",
                           "AEGIS could not confirm it, so the SSH settings below were checked anyway.",
                           how_to_check="Mac: System Settings → General → Sharing → Remote Login. "
                                        "Linux: `systemctl is-active ssh sshd`."))
    match = _has_match_blocks()
    if match is not False:
        out.append(unknown("ssh.match", AREA, "SSH rules for particular users or addresses", "medium",
                           "the settings file has Match sections, which can override the results below for some "
                           "connections." if match else "part of the SSH settings could not be read.",
                           how_to_check="`sudo sshd -G -C user=<name>,addr=<address>` shows the rules for one connection."))
    if os_name == "macos":
        dropin = "sudo nano /etc/ssh/sshd_config.d/010-aegis.conf"
        reload_ = "On a Mac, new connections pick up the change automatically."
    else:
        dropin = "sudo nano /etc/ssh/sshd_config.d/010-aegis.conf (if that folder doesn't exist, add the lines at the TOP of /etc/ssh/sshd_config)"
        reload_ = "Reload SSH: `sudo systemctl reload ssh` (Debian/Ubuntu/Proxmox) or `sudo systemctl reload sshd` (others)."
    pw = cfg.get("passwordauthentication") == "yes"
    kbd = cfg.get("kbdinteractiveauthentication", cfg.get("challengeresponseauthentication")) == "yes" \
        and cfg.get("usepam") == "yes"
    if pw or kbd:
        out.append(finding(
            "ssh.password", AREA, title_pw, "high", "fail",
            "PasswordAuthentication=%s, KbdInteractiveAuthentication=%s (from %s)." % (
                cfg.get("passwordauthentication"), cfg.get("kbdinteractiveauthentication", "?"), src),
            why="Attackers guess SSH passwords all day long. Keys can't be guessed.",
            steps=["First make sure you can log in with an SSH key from your other computer "
                   "(`ssh-copy-id you@this-machine`, then log in without being asked for a password).",
                   "Keep that session open as a safety line.",
                   "Create the file: " + dropin,
                   "Put these two lines in it: `PasswordAuthentication no` and `KbdInteractiveAuthentication no`.",
                   reload_,
                   "Open a NEW terminal and check you can still log in with your key before closing the old one."],
            verify="`sudo sshd -G | grep -Ei 'passwordauthentication|kbdinteractive'` shows `no` for both.",
            reversible=False))
    else:
        out.append(finding("ssh.password", AREA, title_pw, "high", "pass", "Password login is off."))
    root = cfg.get("permitrootlogin", "")
    if root == "yes":
        out.append(finding(
            "ssh.root", AREA, "SSH lets root log in with a password", "high", "fail",
            "PermitRootLogin=yes.",
            why="Root is the one account every attacker tries first.",
            steps=["In the same file as above, add `PermitRootLogin prohibit-password` (keys only) or `no`.",
                   reload_],
            verify="`sudo sshd -G | grep -i permitrootlogin` shows prohibit-password or no.",
            reversible=False))
    else:
        out.append(finding("ssh.root", AREA, "SSH root login", "high", "pass", "PermitRootLogin=%s." % root))
    if cfg.get("permitemptypasswords") == "yes":
        out.append(finding("ssh.empty", AREA, "SSH allows empty passwords", "critical", "fail",
                           "PermitEmptyPasswords=yes.", why="Anyone can log in to an account with no password.",
                           steps=["Add `PermitEmptyPasswords no` to the SSH settings file.", reload_],
                           verify="`sudo sshd -G | grep -i permitemptypasswords` shows no.", reversible=False))
    return out


# ---------------------------------------------------------------- files in the home folder

KEY_FILES = [".ssh/id_rsa", ".ssh/id_ed25519", ".ssh/id_ecdsa", ".ssh/id_dsa", ".aws/credentials",
             ".config/gh/hosts.yml", ".netrc", ".docker/config.json", ".kube/config", ".pgpass",
             ".git-credentials", ".npmrc", ".pypirc", ".config/rclone/rclone.conf"]

SKIP_DIRS = {"Library", ".Trash", ".cache", "node_modules", ".git", ".hg", "venv", ".venv", "env",
             "site-packages", "dist-packages", "__pycache__", ".npm", ".cargo", ".rustup", ".gradle",
             ".m2", "go", ".local", "Pictures", "Movies", "Music", ".docker", ".ollama", ".lmstudio",
             "Applications", ".vscode", ".cursor", ".pyenv", ".nvm", ".bun", ".deno", "snap", ".aegis",
             ".Spotlight-V100", ".fseventsd", "Photos Library.photoslibrary"}
TEXT_EXT = {".py", ".js", ".ts", ".sh", ".zsh", ".bash", ".json", ".yml", ".yaml", ".toml", ".ini", ".cfg",
            ".conf", ".txt", ".md", ".env", ".properties", ".xml", ".rb", ".php", ".go", ".java", ".ps1", ""}


_TESTY = re.compile(r"/(?:tests?|fixtures?|examples?|spec|__tests__|testdata)/|/test_[^/]*$|[._-]test\.[a-z]+$", re.I)


_NOT_ENV = (".lock", ".example", ".sample", ".template", ".dist", ".md", ".bak.example")


def _is_env_name(name):
    if name.endswith(_NOT_ENV):
        return False
    return name == ".env" or name.startswith(".env.") or name.endswith(".env")


def others_can_read(path, home):
    """True if another user could actually open the file: the file must be readable by group/others AND
    every folder on the way to it must let them through. A loose file inside a private folder is not exposed."""
    try:
        m = os.stat(path).st_mode
    except OSError:
        return None  # could not tell
    other_ok = bool(m & 0o004)
    group_ok = bool(m & 0o040)
    d = os.path.dirname(path)
    while True:
        try:
            dm = os.stat(d).st_mode
        except OSError:
            return None
        other_ok = other_ok and bool(dm & 0o001)
        group_ok = group_ok and bool(dm & 0o010)
        if not (other_ok or group_ok):
            return False
        if d == home or d == os.path.dirname(d):
            break
        d = os.path.dirname(d)
    return other_ok or group_ok


def scan_home(home, max_files=40000, max_seconds=25, max_depth=6, max_bytes=512_000, read_text=True):
    """One pass over the home folder. Reads text files to look for key shapes; never keeps values.
    read_text=False looks only at names and permissions and opens no file (used by `aegis apply`)."""
    res = {"env_files": [], "key_hits": [], "world_writable": [], "files": 0, "partial": "", "unreadable": 0}
    try:
        root_dev = os.stat(home).st_dev
    except OSError:
        res["partial"] = "home folder not readable"
        return res
    start = time.time()
    stack = [(home, 0)]
    while stack:
        d, depth = stack.pop()
        try:
            entries = list(os.scandir(d))
        except OSError:
            res["unreadable"] += 1
            continue
        for e in entries:
            if time.time() - start > max_seconds or res["files"] >= max_files:
                res["partial"] = "stopped after %d files / %ds to stay quick" % (res["files"], max_seconds)
                return res
            try:
                if e.is_symlink():
                    continue
                st = e.stat(follow_symlinks=False)
            except OSError:
                res["unreadable"] += 1
                continue
            if stat.S_ISDIR(st.st_mode):
                if e.name in SKIP_DIRS or st.st_dev != root_dev or depth >= max_depth:
                    continue
                if e.name.endswith((".app", ".photoslibrary", ".noindex")):
                    continue
                stack.append((e.path, depth + 1))
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            if st.st_mode & stat.S_IWOTH:
                res["world_writable"].append(e.path)
            env = _is_env_name(e.name)
            ext = os.path.splitext(e.name)[1].lower()
            if not read_text:
                if env:
                    res["files"] += 1
                    res["env_files"].append((e.path, st.st_mode & 0o777))
                continue
            if not env and ext not in TEXT_EXT:
                continue
            if st.st_size > max_bytes:
                continue
            res["files"] += 1
            if env:
                res["env_files"].append((e.path, st.st_mode & 0o777))
            text = read(e.path, max_bytes)
            if text is None:
                res["unreadable"] += 1
                continue
            hits = secrets.find(text)
            if hits and _TESTY.search(e.path):
                hits = [h for h in hits if h[0] != "named"]  # name-only guesses in test code are noise
            if hits:
                res["key_hits"].append((e.path, env, [h[1] for h in hits]))
    return res


_GIT_CACHE = {}


def _in_git_folder(path, home):
    d = os.path.dirname(path)
    seen = []
    while d.startswith(home) and d != home:
        if d in _GIT_CACHE:
            r = _GIT_CACHE[d]
            break
        seen.append(d)
        if os.path.exists(os.path.join(d, ".git")):
            r = True
            break
        d = os.path.dirname(d)
    else:
        r = False
    for s in seen:
        _GIT_CACHE[s] = r
    return r


def _grouped(items, home):
    """'N file(s): folder (kinds, count); ...' — grouped so a long list stays readable."""
    groups = {}
    for p, kinds in items:
        rel = os.path.relpath(p, home).split(os.sep)
        key = "~/" + "/".join(rel[:3]) if len(rel) > 3 else "~/" + "/".join(rel)
        g = groups.setdefault(key, [0, set()])
        g[0] += 1
        g[1].update(kinds)
    parts = ["%s (%d: %s)" % (k, n, ", ".join(sorted(ks))) for k, (n, ks) in
             sorted(groups.items(), key=lambda kv: -kv[1][0])[:8]]
    more = " …and %d more places" % (len(groups) - 8) if len(groups) > 8 else ""
    return "%d file(s): %s%s" % (len(items), "; ".join(parts), more)


def home_findings(home, os_name, deep=False):
    out = []
    # Fixed key files
    loose, cant = [], []
    for rel in KEY_FILES:
        p = os.path.join(home, rel)
        if not os.path.lexists(p):
            continue
        r = others_can_read(p, home)
        if r is None:
            cant.append(p)
        elif r:
            loose.append("%s (%s)" % (p, oct(os.stat(p).st_mode & 0o777)))
    ssh_dir = os.path.join(home, ".ssh")
    try:
        if os.stat(ssh_dir).st_mode & 0o077:
            loose.append("%s/ (folder, %s)" % (ssh_dir, oct(os.stat(ssh_dir).st_mode & 0o777)))
    except OSError:
        pass

    scan = scan_home(home, max_files=10**7, max_seconds=1800, max_depth=40) if deep else scan_home(home)
    loose_env = []
    for p, m in scan["env_files"]:
        r = others_can_read(p, home)
        if r is None:
            cant.append(p)
        elif r:
            loose_env.append("%s (%s)" % (p, oct(m)))
    all_loose = loose + loose_env
    if all_loose:
        out.append(finding(
            "files.keyperms", AREA, "Key and password files other users can read", "high", "fail",
            "%d file(s), e.g. %s" % (len(all_loose), "; ".join(all_loose[:5])),
            why="Other accounts and programs on this machine can read these and copy your keys.",
            steps=["For each file listed: `chmod 600 <file>` (for a folder such as ~/.ssh: `chmod 700 <folder>`).",
                   "This only changes who can read the file; it does not change the file itself."],
            verify="`ls -l <file>` starts with `-rw-------`."))
    elif cant:
        out.append(unknown("files.keyperms", AREA, "Key and password files other users can read", "high",
                           "%d file(s) could not be checked, e.g. %s" % (len(cant), cant[0]),
                           how_to_check="`ls -l <file>` should start with -rw-------."))
    else:
        out.append(finding("files.keyperms", AREA, "Key and password files other users can read", "high", "pass",
                           "Checked %d known key files and %d .env files: all owner-only." % (
                               len(KEY_FILES), len(scan["env_files"]))))

    outside_env = [(p, kinds) for p, env, kinds in scan["key_hits"] if not env]
    exposed, in_git, private = [], [], []
    for p, kinds in outside_env:
        readable_by_others = others_can_read(p, home)
        if readable_by_others is None:
            readable_by_others = True  # can't tell: treat as exposed rather than private
        if _in_git_folder(p, home):
            in_git.append((p, kinds))
        elif readable_by_others:
            exposed.append((p, kinds))
        else:
            private.append((p, kinds))
    steps = ["Open each file and confirm whether it holds a real key (test files and examples are often fake).",
             "Move real keys into one .env file outside any folder you share or put on GitHub, "
             "or into your password manager / keychain, and `chmod 600` that file.",
             "If a file with a real key was ever shared, emailed or pushed online: make a new key at the "
             "provider and delete the old one (rotation). Moving it is not enough."]
    verify = "Run `aegis check` again: the file should no longer be listed."
    if in_git:
        out.append(finding(
            "files.keys.git", AREA, "API keys or passwords inside code folders (git)", "high", "warn",
            _grouped(in_git, home),
            why="Files in a git folder are one `git push` away from being public. AEGIS shows where and what kind — "
                "never the key itself.",
            steps=["Check whether the file is tracked: `git -C <folder> ls-files <file>`. If it is, and the repo was "
                   "ever pushed, treat the key as leaked: rotate it."] + steps[1:] +
                  ["Add the file name to that folder's .gitignore."],
            verify=verify))
    if exposed:
        out.append(finding(
            "files.keys.open", AREA, "API keys or passwords in files other users can read", "high", "fail",
            _grouped(exposed, home),
            why="Other accounts and programs on this machine can copy these keys.",
            steps=steps + ["At minimum, lock the file: `chmod 600 <file>`."], verify=verify))
    if private:
        out.append(finding(
            "files.keys.private", AREA, "API keys or passwords in ordinary files (only you can read them)", "low", "warn",
            _grouped(private, home),
            why="Only your account can read these, so the risk is lower — but they still travel with backups and "
                "copies, and any program you run can read them.",
            steps=steps, verify=verify))
    if not outside_env:
        out.append(finding("files.keys", AREA, "API keys or passwords sitting in ordinary files", "high", "pass",
                           "None found in %d text files checked." % scan["files"]))
    if scan["unreadable"]:
        out.append(unknown("files.unreadable", AREA, "Files and folders AEGIS could not open", "low",
                           "%d item(s) in your home folder could not be read, so they were not checked for keys "
                           "or permissions." % scan["unreadable"],
                           how_to_check="Usually macOS privacy protection (Desktop, Documents, Mail…). Give Terminal "
                                        "Full Disk Access in System Settings → Privacy & Security to include them."))
    if scan["partial"]:
        out.append(unknown("files.partial", AREA, "Part of your home folder was not searched", "low",
                           scan["partial"] + ".",
                           how_to_check="Run `aegis check --deep` to search much more of it (up to 30 minutes). "
                                        "App libraries, caches, media folders and other drives are always skipped."))
    if scan["world_writable"]:
        out.append(finding(
            "files.worldwrite", AREA, "Files any user or program can change", "medium", "warn",
            "%d file(s), e.g. %s" % (len(scan["world_writable"]), ", ".join(scan["world_writable"][:5])),
            why="If a script anyone can edit is later run by you, someone else's code runs as you.",
            steps=["For each file: `chmod o-w <file>`."],
            verify="`ls -l <file>`: the last group of letters has no `w`."))
    return out
