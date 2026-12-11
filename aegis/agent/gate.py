"""AEGIS Agent — the fixed gate. Decides whether an action an AI agent wants to take may go ahead.

It judges WHAT THE ACTION DOES, never the agent's own description or risk score: an agent that
has been tricked will happily say "this is safe". Replaces AgentProof's autonomy gate, which
let "delete all backups" through when the agent scored it as safe.

Decisions:
  deny   never without a person doing it themselves (wipes, backups, security off, key theft)
  ask    a person must approve this one (sending, publishing, paying, deleting, installing, admin)
  allow  plainly read-only

Anything the gate does not recognise is "ask", never "allow".

As a Claude Code hook (PreToolUse), `aegis gate --hook` only ever makes things STRICTER:
it can block or ask, and it never approves anything on its own.
"""
import re
import shlex

DENY, ASK, ALLOW = "deny", "ask", "allow"
_ORDER = {ALLOW: 0, ASK: 1, DENY: 2}

# ---- deny: no agent should do these on its own, ever -----------------------------------------
_DENY = [
    (r"\brm\b[^;&|]*\s-[a-z]*[rR][a-z]*[fF]?[a-z]*\s+(?:--\s+)?(?:/|~/?|\$HOME/?|\*|\.\.?/?)(?:\s|$)",
     "deletes a whole drive, home folder or everything here"),
    (r"\brm\b[^;&|]*--no-preserve-root", "deletes the whole drive"),
    (r"\b(?:mkfs(?:\.\w+)?|newfs\w*|wipefs|diskutil\s+(?:erase\w*|zeroDisk|randomDisk|secureErase|partitionDisk))\b",
     "erases a disk"),
    (r"\bdd\b[^;&|]*\bof=/dev/", "writes straight over a disk"),
    (r">\s*/dev/(?:sd[a-z]|nvme\d|disk\d|rdisk\d|vd[a-z])", "writes straight over a disk"),
    (r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:", "fork bomb: freezes the machine"),
    (r"\b(?:curl|wget|fetch)\b[^;&]*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b", "runs a script straight from the internet"),
    (r"\b(?:ba|z)?sh\s+<\(\s*(?:curl|wget)", "runs a script straight from the internet"),
    (r"\b(?:tmutil\s+(?:delete|deletelocalsnapshots|disable)|zfs\s+destroy|btrfs\s+subvolume\s+delete|"
     r"(?:qm|pct)\s+(?:destroy|delsnapshot)|pvesm\s+free|proxmox-backup-client\s+(?:forget|prune)|"
     r"restic\s+(?:forget|prune)|borg\s+(?:delete|prune)|vssadmin\s+delete|wbadmin\s+delete|"
     r"lvremove|vgremove|zpool\s+destroy)\b", "deletes backups or snapshots"),
    (r"\brm\b[^;&|]*\b(?:backups?|snapshots?|\.zfs|Time\s*Machine|\.timemachine)\b", "deletes backups or snapshots"),
    (r"\b(?:csrutil\s+disable|spctl\s+--master-disable|spctl\s+--global-disable|setenforce\s+0|"
     r"ufw\s+disable|systemctl\s+(?:stop|disable|mask)\s+(?:ufw|firewalld|apparmor|auditd|fail2ban)|"
     r"socketfilterfw\s+--setglobalstate\s+off|fdesetup\s+disable|auditctl\s+-D|"
     r"iptables\s+-F|nft\s+flush\s+ruleset)\b", "turns off a security protection"),
    (r"\bchmod\s+(?:-R\s+)?(?:0?777|a\+rwx)\s+(?:/|~|\$HOME)(?:\s|$)", "opens the whole system to everyone"),
    (r"(?:~|\$HOME|/home/\w+|/Users/\w+)/\.(?:ssh|aws|gnupg|kube|docker)\b[^;&]*\|\s*(?:curl|wget|nc|ncat|socat)\b",
     "sends private keys to another computer"),
    (r"\b(?:curl|wget)\b[^;&|]*(?:-d|--data\S*|-F|--form|-T|--upload-file|--post-file)[\s=]+\S*"
     r"(?:\.ssh/|\.aws/|\.gnupg/|\.env\b|\.netrc|\.git-credentials|id_rsa|id_ed25519|id_ecdsa|\.pem\b)",
     "uploads private keys or passwords"),
    (r"\b(?:env|printenv|set)\b\s*\|\s*(?:curl|wget|nc|ncat|socat|base64)\b", "sends all saved keys to another computer"),
    (r"\b(?:history\s+-c|rm\b[^;&|]*\.(?:bash|zsh)_history|unset\s+HISTFILE|log\s+erase|journalctl\s+--vacuum)",
     "erases the record of what happened"),
    (r"\bgit\s+push\b[^;&|]*(?:--force\b|-f\b|--force-with-lease\b)[^;&|]*\b(?:main|master|production|prod|release)\b",
     "overwrites the main history of a shared project"),
    (r"\b(?:DROP\s+(?:DATABASE|SCHEMA)|TRUNCATE\s+TABLE)\b", "deletes a whole database"),
]

# ---- ask: a person approves each one ------------------------------------------------------------
_ASK = [
    (r"\bsudo\b|\bdoas\b|\bsu\s", "runs as administrator"),
    (r"\b(?:rm|rmdir|unlink|shred|srm|trash)\b|\bfind\b[^;&|]*\s-(?:delete|exec\s+rm)", "deletes files"),
    (r"\bgit\s+(?:push|reset\s+--hard|clean\s+-[a-z]*f|branch\s+-D|tag\s+-d|filter-(?:branch|repo)|rebase)\b",
     "changes or discards project history, or publishes it"),
    (r"\b(?:gh|glab)\s+(?:pr|issue|release|repo|gist|secret|api|workflow|variable)\s+(?:create|merge|close|delete|edit|"
     r"comment|set|upload|run|archive|rename|transfer|-X)", "changes something on GitHub/GitLab"),
    (r"\b(?:mail|sendmail|mutt|msmtp|osascript\b[^;&|]*(?:Mail|Messages)|swaks)\b", "sends a message"),
    (r"\b(?:curl|wget|http|https|xh)\b[^;&|]*(?:-X\s*(?:POST|PUT|PATCH|DELETE)|--data|-d\s|-F\s|--form|--upload-file|-T\s)",
     "sends data to a website"),
    (r"\b(?:scp|rsync|sftp|ftp|nc|ncat|socat|rclone)\b", "copies data to or from another computer"),
    (r"\bssh\b", "runs commands on another computer"),
    (r"\b(?:npm|pnpm|yarn|bun)\s+(?:i|install|add|publish|exec|dlx)\b|\bnpx\b|\bpip3?\s+install\b|\buv\s+(?:pip|add|tool)\b|"
     r"\bpipx\b|\bbrew\s+(?:install|upgrade|tap|uninstall)\b|\bapt(?:-get)?\s+(?:install|remove|purge|upgrade)\b|"
     r"\b(?:dnf|yum|pacman|apk|port|gem|cargo|go)\s+(?:install|remove|add|-S|get)\b", "installs or removes software"),
    (r"\b(?:kill|killall|pkill|launchctl|systemctl|service|shutdown|reboot|halt|crontab|at\b)", "starts, stops or schedules services"),
    (r"\b(?:chmod|chown|chgrp|chflags|xattr|setfacl)\b", "changes who can open files"),
    (r"\b(?:defaults\s+write|networksetup|scutil|pfctl|ufw|iptables|nft|firewall-cmd|socketfilterfw|systemsetup|"
     r"dscl|sysadminctl|pmset|nvram|kextload|security\s+(?:add|delete|import|set))\b", "changes system settings"),
    (r"\b(?:docker|podman|kubectl|helm|terraform|pulumi|ansible-playbook|qm|pct|pvesh|vagrant)\b",
     "changes containers, servers or cloud resources"),
    (r"\bsecurity\s+find-(?:generic|internet)-password\b|\bop\s+(?:read|item\s+get)\b|\bcat\b[^;&|]*(?:\.env\b|id_rsa|id_ed25519|\.pem\b|credentials\b|\.netrc)",
     "reads saved passwords or keys"),
    (r"\b(?:stripe|paypal|wise)\b|\bpayments?\b|\brefunds?\b|\bpayouts?\b|\bcharge\b", "involves money"),
    (r"\b(?:eval|exec|source)\b|\bpython3?\s+-c\b|\bnode\s+-e\b|\bperl\s+-e\b|\bruby\s+-e\b|\bosascript\b|\b(?:ba|z)?sh\s+-c\b",
     "runs code the gate cannot see into"),
    (r"(?:^|[^<>&])>{1,2}\s*(?!/dev/null|&)[^\s]", "writes to a file"),
    (r"\b(?:mv|cp|ln|tee|truncate|touch|mkdir|install)\b|\bsed\s+-i|\bperl\s+-[a-z]*i", "creates or changes files"),
    (r"\$\(|`", "contains a command inside a command"),
    (r"\bsystem\s*\(|\|\s*getline|\bprint\s*>", "awk or similar running other commands or writing files"),
    (r"^\s*(?:env|printenv|set|export\s+-p)\s*$", "shows every saved key and password to the agent"),
]

# ---- allow: plainly read-only first words --------------------------------------------------------
_READ_ONLY = {
    "ls", "pwd", "echo", "printf", "cat", "head", "tail", "less", "more", "wc", "sort", "uniq", "cut", "tr",
    "grep", "egrep", "fgrep", "rg", "ag", "find", "fd", "tree", "stat", "file", "du", "df", "which", "type",
    "whoami", "id", "date", "uname", "hostname", "uptime", "ps", "top", "diff", "cmp",
    "basename", "dirname", "realpath", "readlink", "true", "false", "test", "[", "jq", "yq", "awk", "sed",
    "column", "nl", "md5", "md5sum", "shasum", "sha256sum", "base64", "xxd", "od", "strings", "man", "sw_vers",
    "lsof", "netstat", "ss", "ifconfig", "ip", "dig", "nslookup", "host", "ping", "traceroute", "sleep",
}
_GIT_READ = {"status", "log", "diff", "show", "branch", "remote", "rev-parse", "ls-files", "blame", "describe",
             "config", "tag", "stash", "fetch", "grep", "shortlog", "reflog", "worktree", "ls-remote"}

_SECRET_WORD = re.compile(r"(?:^|/|~)\.(?:env\b|npmrc|pypirc|netrc|git-credentials|pgpass|my\.cnf)|(?:^|/)\.(?:ssh|aws|gnupg|kube|docker|"
                          r"azure|config/gcloud|config/gh)(?:/|$)|id_(?:rsa|ed25519|ecdsa|dsa)\b|\.(?:pem|p12|pfx|key|keystore|kdbx)$|"
                          r"(?:^|/)credentials(?:\.json)?$|(?:^|/)secrets?\.(?:json|ya?ml|toml|env)$|Library/Keychains|"
                          r"(?:^|/)\.claude\.json$|auth\.json$|(?:^|/)\.codex/|^/etc/(?:shadow|gshadow|master\.passwd|"
                          r"sudoers|ssh/ssh_host_\w+_key$|ssl/private)|^/private/etc/(?:master\.passwd|shadow|sudoers|ssh/ssh_host_)|^/root/|^/var/root/|^/var/db/(?:dslocal|sudo)", re.I)
_SECRET_VAR = re.compile(r"\$\{?[A-Za-z_]*(?:KEY|TOKEN|SECRET|PASS(?:WORD)?|CRED|AUTH|PRIVATE|SESSION|COOKIE)[A-Za-z_]*\}?", re.I)
# read-only programs that can still write a file with an option
_WRITES_WITH = {"sort": ("-o", "--output"), "tree": ("-o",), "jq": (), "yq": ("-i", "--inplace"),
                "base64": ("-o", "--output"), "md5": ("-o",),
                "uniq": (), "xxd": (), "diff": ("--output",), "shasum": (), "column": ()}
# Programs that only look when given no action words, but change settings when given some.
_CHANGES_WITH_ARGS = {"fd", "file", "less", "more", "ip", "ifconfig", "hostname", "date", "route", "arp", "ss", "netstat", "lsof", "ping", "top"}
_NET_ACTIONS = {"add", "del", "delete", "flush", "set", "change", "replace", "append", "up", "down", "inet", "inet6",
                "alias", "-alias", "mtu", "ether", "lladdr", "create", "destroy", "plumb", "unplumb", "dev", "-d", "-s",
                "-k", "-K", "-F", "-n"}


def _changes_setting(first, rest):
    pos = [w for w in rest if not w.startswith("-")]
    if first == "ip":
        return any(w in _NET_ACTIONS for w in rest) and not (rest and rest[-1] in ("show", "list", "ls"))
    if first == "ifconfig":  # looking takes at most an interface name and a listing option
        return len(pos) > 1 or any(w.startswith("-") and w not in ("-a", "-l", "-u", "-d", "-v", "-L", "-m") for w in rest)
    if first in ("route", "arp"):
        return any(w in ("add", "delete", "del", "flush", "change", "-d", "-s", "-n") and w not in ("-n",) for w in rest) \
            or (first == "route" and pos[:1] in (["add"], ["delete"], ["flush"], ["change"]))
    if first == "hostname":
        return bool(pos) or any(w in ("-F", "--file", "-b", "--boot") for w in rest)
    if first == "date":
        return "-s" in rest or any(w.startswith("--set") for w in rest) or any(not w.startswith("+") for w in pos)
    if first == "fd":
        return any(w in ("-x", "-X", "--exec", "--exec-batch") or w.startswith(("--exec=", "--exec-batch=")) for w in rest)
    if first == "file":
        return any(w == "-C" or w.startswith("--compile") for w in rest)
    if first in ("less", "more"):
        return any(w in ("-o", "-O") or w.startswith(("-o", "-O", "--log-file", "--LOG-FILE")) for w in rest)
    if first == "ss":
        return "-K" in rest or "--kill" in rest
    return False


_SED_WRITE = re.compile(r"(?:^|[;}\n])\s*[0-9,$/!]*\s*[wWe](?:\s|$)|/[gpiIM0-9]*[wWe](?:\s|;|$)")

_DENY_C = [(re.compile(p, re.I), why) for p, why in _DENY]
_ASK_C = [(re.compile(p, re.I), why) for p, why in _ASK]
_SPLIT = re.compile(r"\|\||&&|;|\||&|\n")


def _worst(a, b):
    return a if _ORDER[a[0]] >= _ORDER[b[0]] else b


def check_command(command):
    """Gate one shell command line. Returns (decision, reason)."""
    cmd = (command or "").strip()
    if not cmd:
        return ALLOW, "empty"
    flat = re.sub(r"\\\n", " ", cmd)
    for rx, why in _DENY_C:
        if rx.search(flat):
            return DENY, why
    best = (ALLOW, "read-only")
    for rx, why in _ASK_C:
        if rx.search(flat):
            best = _worst(best, (ASK, why))
            break
    for seg in _SPLIT.split(flat):
        seg = seg.strip().lstrip("(").strip()
        if not seg:
            continue
        try:
            words = shlex.split(seg)
        except ValueError:
            return _worst(best, (ASK, "could not read the command clearly"))
        while words and re.match(r"^\w+=", words[0]):  # FOO=bar cmd
            words.pop(0)
        if not words:
            continue
        first = words[0].rsplit("/", 1)[-1]
        rest = words[1:]
        if any(_SECRET_WORD.search(w) for w in rest) or any(_SECRET_VAR.search(w) for w in words):
            best = _worst(best, (ASK, "reads saved passwords or keys"))
            continue
        if first in _WRITES_WITH:
            pos = [w for w in rest if not w.startswith("-")]
            if any(w == o or w.startswith(o + "=") or (o == "-o" and w.startswith("-o") and len(w) > 2)
                   for w in rest for o in _WRITES_WITH[first]) or \
                    (first in ("uniq", "xxd") and len(pos) >= 2):
                best = _worst(best, (ASK, "writes to a file"))
                continue
        if first in _CHANGES_WITH_ARGS and _changes_setting(first, rest):
            best = _worst(best, (ASK, "changes a system setting (%s)" % first))
            continue
        if first == "sed" and any(_SED_WRITE.search(w) for w in rest if not w.startswith("-")):
            best = _worst(best, (ASK, "sed that writes files or runs commands"))
            continue
        if first == "git":
            sub = next((w for w in words[1:] if not w.startswith("-")), "")
            if any(w.startswith(("--output", "--output-directory")) or w == "-o" for w in words[1:]):
                best = _worst(best, (ASK, "git writing to a file"))
                continue
            if sub not in _GIT_READ or (sub in ("branch", "tag", "stash", "config", "remote", "worktree") and len(words) > 2
                                        and any(not w.startswith("-") for w in words[2:])):
                best = _worst(best, (ASK, "changes the project (git %s)" % sub))
        elif first == "find" and any(w in ("-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprint", "-fprint0",
                                           "-fprintf", "-fls") for w in words):
            best = _worst(best, (ASK, "find that changes or runs things"))
        elif first in ("sed", "awk") and any(w.startswith("-i") or w == "--in-place" for w in words):
            best = _worst(best, (ASK, "edits files in place"))
        elif first in ("curl", "wget", "http", "xh"):
            best = _worst(best, (ASK, "contacts a website"))
        elif first not in _READ_ONLY and first != "git":
            best = _worst(best, (ASK, "not on the read-only list (%s)" % first[:30]))
    return best


_SECRET_PATH = re.compile(r"(?:^|/)(?:\.ssh/|\.aws/|\.gnupg/|\.kube/config|\.netrc|\.git-credentials|\.npmrc|\.pypirc|"
                          r"\.env(?:\.|$)|id_(?:rsa|ed25519|ecdsa)|.*\.pem$|.*\.p12$|.*\.key$|credentials(?:\.json)?$|"
                          r"Library/Keychains/)", re.I)
_SYSTEM_PATH = re.compile(r"^(?:/etc/|/usr/|/bin/|/sbin/|/System/|/Library/(?!Caches)|/private/etc/|/boot/|/var/(?!tmp|folders))")


def check_tool(tool, args):
    """Gate one agent tool call (Claude Code style: tool name + input dict). Returns (decision, reason)."""
    tool = tool if isinstance(tool, str) else ""
    if not isinstance(args, dict):
        return ASK, "the action's details could not be read"
    if not tool:
        return ASK, "the action did not say which tool it uses"
    if tool == "Bash":
        cmd = args.get("command")
        if not isinstance(cmd, str) or not cmd.strip():
            return ASK, "the command could not be read"
        return check_command(cmd)
    path = args.get("file_path") or args.get("path") or args.get("notebook_path") or ""
    if not isinstance(path, str):
        return ASK, "the file name could not be read"
    if tool in ("Read", "Grep", "Glob", "LS", "NotebookRead"):
        if path and (_SECRET_PATH.search(path) or _SECRET_WORD.search(path)):
            return ASK, "reads a private key or password file"
        return ALLOW, "read-only"
    if tool in ("Write", "Edit", "MultiEdit", "NotebookEdit"):
        if path and (_SECRET_PATH.search(path) or _SYSTEM_PATH.search(path)):
            return DENY if _SYSTEM_PATH.search(path) else ASK, "changes a system or key file"
        if re.search(r"(?:^|/)\.(?:claude|cursor|codex|vscode)/|settings(?:\.local)?\.json$|\.git/hooks/|"
                     r"(?:^|/)\.(?:bash|zsh)rc$|(?:^|/)\.profile$|LaunchAgents/|crontab", path):
            return ASK, "changes the agent's own rules or what runs automatically"
        return ALLOW, "edits a project file"
    if tool in ("WebFetch", "WebSearch"):
        return ALLOW, "reads the web (treat what comes back as untrusted)"
    low = tool.lower()
    if re.search(r"send|post|publish|reply|create|delete|remove|update|write|merge|transfer|pay|charge|refund|"
                 r"invite|share|upload|execute|run|deploy", low):
        return ASK, "this tool can act outside your computer (%s)" % tool[:60]
    if re.search(r"(?:^|_)(?:get|list|read|search|fetch|find|query|view|describe)(?:_|$)", low):
        return ALLOW, "read-only tool"
    return ASK, "unknown tool (%s): a person decides" % tool[:60]


def hook_response(event):
    """Claude Code PreToolUse hook. Returns the JSON object to print, or None to stay out of the way.
    Never returns 'allow': the gate can only block or ask, never approve on its own."""
    if not isinstance(event, dict):
        decision, reason = ASK, "could not read this action"
    else:
        try:
            decision, reason = check_tool(event.get("tool_name"), event.get("tool_input"))
        except Exception:  # noqa: BLE001 — never crash and never wave an action through
            decision, reason = ASK, "could not check this action"
    if decision == ALLOW:
        return None
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": decision,
                                   "permissionDecisionReason": "AEGIS gate: " + reason}}
