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
    (r"(?:^|[^<>&])>{1,2}\s*(?!/dev/null(?:\s|$)|&)[^\s]", "writes to a file"),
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

_SECRET_WORD = re.compile(r"(?:^|/|~)\.(?:env\b|npmrc|pypirc|netrc|git-credentials|pgpass|my\.cnf)|(?:^|/)\.(?:ssh|aws|gnupg|kube|docker|"
                          r"azure|config/gcloud|config/gh)(?:/|$)|id_(?:rsa|ed25519|ecdsa|dsa)\b|\.(?:pem|p12|pfx|key|keystore|kdbx)$|"
                          r"(?:^|/)credentials(?:\.json)?$|(?:^|/)secrets?\.(?:json|ya?ml|toml|env)$|Library/Keychains|"
                          r"(?:^|/)\.claude\.json$|auth\.json$|(?:^|/)\.codex/|^/etc/(?:shadow|gshadow|master\.passwd|"
                          r"sudoers|ssh/ssh_host_\w+_key$|ssl/private)|^/proc/(?:self|\d+|thread-self)/(?:task/\d+/)?environ$|^/private/etc/(?:master\.passwd|shadow|sudoers|ssh/ssh_host_)|^/root/|^/var/root/|^/var/db/(?:dslocal|sudo)", re.I)
_SECRET_VAR = re.compile(r"\$\{?[A-Za-z_]*(?:KEY|TOKEN|SECRET|PASS(?:WORD)?|CRED|AUTH|PRIVATE|SESSION|COOKIE)[A-Za-z_]*\}?", re.I)
# Programs on the read-only list that some options turn into writers, setting-changers or launchers.
# For these, an option is allowed only if it is on the program's safe list; anything else is "ask".
# (short letters allowed alone, short letters that take a value, long options allowed)
_SAFE_OPTS = {
    "sort": ("bdfgiMhnRrVcCsumz", "ktST", {"--reverse", "--numeric-sort", "--human-numeric-sort", "--unique", "--key",
             "--field-separator", "--ignore-case", "--version-sort", "--general-numeric-sort", "--month-sort",
             "--stable", "--check", "--zero-terminated", "--ignore-leading-blanks", "--dictionary-order",
             "--random-sort"}),
    "tree": ("adfilpsughDFrtvUCnAJXxQN", "LIP", {"--dirsfirst", "--noreport", "--charset", "--gitignore", "--du",
             "--prune", "--filelimit", "--sort"}),
    "base64": ("dD", "ibw", {"--decode", "--ignore-garbage", "--wrap", "--input"}),
    "fd": ("HIsiFgLpau01q", "edtEcjS", {"--hidden", "--no-ignore", "--case-sensitive", "--ignore-case",
           "--fixed-strings", "--glob", "--follow", "--full-path", "--absolute-path", "--unrestricted", "--extension",
           "--type", "--max-depth", "--min-depth", "--exclude", "--color", "--threads", "--size", "--max-results",
           "--changed-within", "--changed-before", "--owner", "--print0", "--quiet"}),
    "file": ("bihkLlNnprsv0", "mfFeP", {"--brief", "--mime", "--mime-type", "--mime-encoding", "--dereference",
             "--no-dereference", "--keep-going", "--special-files", "--extension", "--apple", "--print0",
             "--separator", "--files-from", "--magic-file", "--exclude"}),
    "less": ("NnSRrXFiIMmqQsuUwEK~", "bhjPptxyz",  # no -k: a key file can set LESSOPEN, which runs programs
             {"--LINE-NUMBERS", "--chop-long-lines", "--RAW-CONTROL-CHARS",
             "--no-init", "--quit-if-one-screen", "--ignore-case", "--IGNORE-CASE", "--pattern",
             "--squeeze-blank-lines"}),
    "rg": ("iSsFwxvcClLnNoqUHhabPu0", "egtTABCmjMrfEd", {"--type", "--glob", "--hidden", "--no-ignore", "--files",
           "--files-with-matches", "--count", "--line-number", "--ignore-case", "--smart-case", "--fixed-strings",
           "--word-regexp", "--context", "--after-context", "--before-context", "--max-count", "--json", "--vimgrep",
           "--color", "--heading", "--no-heading", "--multiline", "--pcre2", "--only-matching", "--replace",
           "--max-depth", "--sort", "--follow", "--glob-case-insensitive", "--unrestricted", "--invert-match",
           "--null", "--stats", "--trim", "--type-list", "--no-filename", "--with-filename", "--text", "--binary",
           "--regexp", "--iglob", "--type-not", "--max-columns", "--column"}),
    "ag": ("iSsQwvlLcnuUatHf0", "ABCGgm", {"--ignore-case", "--smart-case", "--literal", "--word-regexp",
           "--files-with-matches", "--count", "--hidden", "--unrestricted", "--all-types", "--column", "--nocolor",
           "--noheading", "--depth", "--ignore"}),
    "yq": ("PreCMNyYcj", "opI", {"--output-format", "--input-format", "--prettyPrint", "--exit-status", "--colors",
           "--no-colors", "--no-doc", "--indent", "--raw-output", "--yaml-output", "--compact-output"}),
    "awk": ("", "Fv", {"--field-separator", "--assign"}),
    "sed": ("nEr", "e", {"--quiet", "--silent", "--regexp-extended", "--expression"}),
    "man": ("afkw", "Ss", {"--all", "--whatis", "--apropos", "--where", "--path"}),
    "hostname": ("sfdiIaAy", "", {"--short", "--fqdn", "--long", "--domain", "--ip-address", "--all-ip-addresses",
                 "--alias", "--all-fqdns"}),
    "date": ("uRIj", "dr", {"--utc", "--universal", "--rfc-email", "--iso-8601", "--rfc-3339", "--date", "--reference"}),
    "ss": ("tuwxanlpeimsrH46o", "fA", {"--tcp", "--udp", "--listening", "--numeric", "--processes", "--all",
           "--extended", "--memory", "--info", "--summary", "--resolve", "--no-header", "--options", "--family",
           "--query", "--ipv4", "--ipv6"}),
    "netstat": ("anrlvtuWecgisS46xAbdhmLB", "fIp", {"--numeric", "--listening", "--programs", "--tcp", "--udp",
                "--route", "--interfaces", "--statistics", "--all", "--extend", "--wide"}),
    "lsof": ("nPlUwVRbhKNtaTO", "pcugd", set()),
    "md5": ("pqrtn", "s", set()),
    "printf": ("", "", set()),
    "df": ("aHhiklmPTtgbc", "BxtX", {"--human-readable", "--si", "--inodes", "--local", "--portability",
           "--print-type", "--total", "--all", "--type", "--exclude-type", "--output", "--block-size"}),
    "diff": ("ciwbBEZqsyNrptTaudn", "UCxXIWSLFD", {"--unified", "--context", "--ignore-case", "--ignore-all-space",
             "--ignore-space-change", "--ignore-blank-lines", "--brief", "--report-identical-files", "--recursive",
             "--new-file", "--side-by-side", "--text", "--strip-trailing-cr", "--color", "--exclude", "--label",
             "--suppress-common-lines", "--normal", "--minimal", "--no-dereference", "--show-c-function",
             "--expand-tabs", "--width", "--ignore-matching-lines"}),
}
# In 'more' mode, less treats -p's value as a command (e.g. "v" opens an editor), so -p is not allowed there.
_SAFE_OPTS["more"] = (_SAFE_OPTS["less"][0], _SAFE_OPTS["less"][1].replace("p", ""), _SAFE_OPTS["less"][2] - {"--pattern"})
# Short options whose value can only be written straight after the letter (-i:8080), never as the next word.
_OPTIONAL_VALUE = {"lsof": "isF"}
# Short options whose optional value is only digits: parsing carries on after them (lsof -r5n, -gD...).
_DIGIT_VALUE = {"lsof": "rg"}
# Long options that take a value; without "=", the next word is that value.
_LONG_VALUE = {"--assign", "--field-separator", "--key", "--charset", "--filelimit", "--sort", "--wrap", "--input",
               "--extension", "--type", "--max-depth", "--min-depth", "--exclude", "--color", "--threads", "--size",
               "--max-results", "--changed-within", "--changed-before", "--owner", "--separator", "--files-from",
               "--magic-file", "--pattern", "--glob", "--context", "--after-context", "--before-context",
               "--max-count", "--replace", "--iglob", "--type-not", "--max-columns", "--regexp", "--depth",
               "--ignore", "--output-format", "--input-format", "--indent", "--date", "--reference", "--rfc-3339",
               "--family", "--query", "--exclude-type", "--block-size", "--label", "--width",
               "--ignore-matching-lines", "--expression"}
_IP_OPTS = {"-br", "-brief", "-4", "-6", "-c", "-color", "-s", "-stats", "-d", "-details", "-j", "-json", "-p",
            "-pretty", "-o", "-oneline", "-h", "-human"}
_IP_OBJECTS = {"a", "addr", "address", "l", "link", "r", "ro", "route", "n", "neigh", "neighbor", "neighbour",
               "rule", "maddr", "maddress", "-br"}
_SED_SAFE = re.compile(r"^\s*(?:(?:\d+|\$|/(?:[^/\\]|\\.)*/)(?:\s*,\s*(?:\d+|\$|/(?:[^/\\]|\\.)*/))?)?\s*!?\s*"
                       r"(?:[pdqn=]|s/(?:[^/\\]|\\.)*/(?:[^/\\]|\\.)*/[gpI0-9]*)?\s*$")
_AWK_RISK = re.compile(r"system|getline|close|fflush|@include|@load|@namespace|[>|]|\bENVIRON\b|\bPROCINFO\b")


def _option_problem(first, rest):
    """For programs in _SAFE_OPTS: None if every option is on the safe list, else a reason."""
    if first == "ip":
        objs = [w for w in rest if not w.startswith("-")]
        if any(w.startswith("-") and w not in _IP_OPTS for w in rest):
            return "ip with an option AEGIS doesn't know"
        if objs and (objs[0] not in _IP_OBJECTS or (len(objs) > 1 and objs[1] not in ("show", "list", "ls", "lst", "sh", "get"))):
            return "ip changing network settings"
        return None
    if first == "ifconfig":  # looking takes at most an interface name and a listing option
        pos = [w for w in rest if not w.startswith("-")]
        if len(pos) > 1 or any(w.startswith("-") and w not in ("-a", "-l", "-u", "-d", "-v", "-L", "-m") for w in rest):
            return "ifconfig changing network settings"
        return None
    letters, takes_value, longs = _SAFE_OPTS[first]
    scripts, positional, i = [], [], 0
    while i < len(rest):
        w = rest[i]
        i += 1
        if w == "--":
            positional += rest[i:]
            break
        if w.startswith("+") and first in ("less", "more", "man"):
            return "%s starting with a command" % first
        if w.startswith("--"):
            name, eq, val = w.partition("=")
            if name not in longs:
                return "%s with an option AEGIS doesn't know (%s)" % (first, name[:30])
            if not eq and name in _LONG_VALUE:
                if name in ("--glob", "--extension") and first in ("fd", "file"):
                    if not (first == "fd" and name == "--extension"):
                        continue  # a switch for this program
                # Never take a word starting with "-" as a value: check it as an option instead.
                if i < len(rest) and not rest[i].startswith("-"):
                    val = rest[i]
                    i += 1
            if name == "--expression":
                scripts.append(val)
            continue
        if w.startswith("-") and len(w) > 1 and not (first == "date" and w.startswith("+")):
            j, body = 1, w
            while j < len(body):
                ch = body[j]
                if ch in _DIGIT_VALUE.get(first, ""):
                    j += 1
                    while j < len(body) and body[j].isdigit():
                        j += 1
                    continue
                if ch in _OPTIONAL_VALUE.get(first, ""):
                    break  # its value, if any, is the rest of this word
                if ch in takes_value:
                    val = body[j + 1:]
                    if not val and i < len(rest) and not rest[i].startswith("-"):
                        val = rest[i]
                        i += 1
                    if first == "sed" and ch == "e":
                        scripts.append(val)
                    break
                if ch not in letters:
                    return "%s with an option AEGIS doesn't know (-%s)" % (first, ch)
                j += 1
            continue
        positional.append(w)
    if first == "sed":
        if not scripts and positional:
            scripts.append(positional.pop(0))
        for sc in scripts:
            if not all(_SED_SAFE.match(part) for part in re.split(r"[;\n]", sc)):
                return "sed that may write files or run commands"
    if first == "awk":
        prog = positional[:1]
        if not prog or _AWK_RISK.search(prog[0]):
            return "awk that may write files or run commands"
    if first == "hostname" and positional:
        return "hostname setting a new name"
    if first == "date" and any(not p.startswith("+") for p in positional):
        return "date setting the clock"
    return None


_SAFE_ENV = {"LC_ALL", "LC_CTYPE", "LC_COLLATE", "LC_NUMERIC", "LC_TIME", "LANG", "LANGUAGE", "TZ", "NO_COLOR",
             "CLICOLOR", "COLUMNS", "LINES", "TERM"}

_GIT_LOOK = {"status", "log", "diff", "show", "blame", "describe", "rev-parse", "ls-files", "grep", "shortlog",
             "ls-remote", "cat-file", "ls-tree", "rev-list", "name-rev", "merge-base", "whatchanged", "count-objects"}
_GIT_LIST_FLAGS = {"-a", "-r", "-v", "-vv", "--list", "-l", "--all", "--remotes", "--verbose", "--show-current",
                   "--contains", "--no-contains", "--merged", "--no-merged", "--points-at", "--column", "--no-column"}


def _git_short_risky(sub):
    """Subcommands where -O/-o/-e (also with the value attached) open files, write, or edit."""
    return sub in ("grep", "log", "show", "diff", "config", "branch", "tag", "whatchanged", "shortlog", "blame")


def _git_problem(args):
    """None if this git command only looks; otherwise why it needs a person."""
    i = 0
    while i < len(args) and args[i].startswith("-"):  # options before the subcommand
        if args[i] == "-C" and i + 1 < len(args):
            i += 2
            continue
        if args[i] in ("--no-pager", "-P", "--no-optional-locks", "--literal-pathspecs"):
            i += 1
            continue
        return "git with a setting that can change what it runs (%s)" % args[i][:20]
    if i >= len(args):
        return None
    sub, rest = args[i], args[i + 1:]
    opts = [w for w in rest if w.startswith("-")]
    pos = [w for w in rest if not w.startswith("-")]
    risky_long = ("--output", "--output-directory", "--ext-diff", "--textconv", "--exec", "--exec-path",
                  "--upload-pack", "--receive-pack", "--edit", "--edit-description", "--open-files-in-pager", "--filters")
    for w in rest:
        name = w.split("=", 1)[0]
        # git accepts any unambiguous start of a long option (--out = --output), so match both ways
        if name.startswith("--") and len(name) >= 4 and any(r.startswith(name) or name.startswith(r) for r in risky_long):
            return "git writing a file, opening an editor or running a helper"
        if not name.startswith("--") and name.startswith("-") and any(c in name[1:] for c in "Ooe") and _git_short_risky(sub):
            return "git writing a file, opening an editor or running a helper"
    if sub in _GIT_LOOK:
        return None
    if sub in ("branch", "tag"):
        ok = all(o.split("=", 1)[0] in _GIT_LIST_FLAGS or o.startswith(("--sort=", "--format=")) for o in opts)
        if ok and (not pos or any(o.split("=", 1)[0] in ("--list", "-l", "--contains", "--no-contains", "--merged",
                                                          "--no-merged", "--points-at") for o in opts)):
            return None
        return "changes the project (git %s)" % sub
    if sub == "config":
        safe = {"--get", "--get-all", "--get-regexp", "--list", "-l", "--show-origin", "--show-scope", "--name-only",
                "--global", "--local", "--system", "--null", "-z", "--type", "--bool", "--int", "--path"}
        if all(o.split("=", 1)[0] in safe for o in opts) and (
                any(o in ("--list", "-l") for o in opts) or len(pos) == 1 or
                (any(o in ("--get", "--get-all", "--get-regexp") for o in opts) and len(pos) <= 2)):
            return None
        return "changes git's settings"
    if sub == "stash" and pos[:1] in (["list"], ["show"]):  # plain "git stash" saves changes
        return None
    if sub == "reflog" and (not pos or pos[0] == "show" or (len(pos) == 1 and pos[0] not in (
            "delete", "expire", "exists", "drop", "write"))):
        return None
    if sub == "worktree" and pos[:1] == ["list"]:
        return None
    if sub == "remote" and (not pos or pos[0] in ("show", "get-url")) and all(o in ("-v", "--verbose") for o in opts):
        return None
    return "changes the project (git %s)" % sub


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
        env_risk = False
        while words and re.match(r"^\w+=", words[0]):  # FOO=bar cmd
            name = words.pop(0).split("=", 1)[0]
            if name not in _SAFE_ENV:  # LESSOPEN, PAGER, EDITOR, LD_PRELOAD, GIT_*… can make a program run others
                env_risk = True
        if env_risk:
            best = _worst(best, (ASK, "sets a setting that can change what the program does"))
            continue
        if not words:
            continue
        first = words[0].rsplit("/", 1)[-1]
        rest = words[1:]
        def _paths(w):  # the word, without a leading redirection (<file), and the path in a git REV:path
            yield w
            yield w.lstrip("0123456789<>&")
            if ":" in w:
                yield w.split(":", 1)[1]
            if "=" in w:
                yield w.split("=", 1)[1]  # --input=.env
            if w.startswith("-") and not w.startswith("--") and len(w) > 2:
                for k in range(2, len(w)):  # -i.env, -di.env: any letter in a cluster may take the rest as a value
                    yield w[k:]
        if any(_SECRET_WORD.search(p) for w in rest for p in _paths(w)) or any(_SECRET_VAR.search(w) for w in words):
            best = _worst(best, (ASK, "reads saved passwords or keys"))
            continue
        if first in ("jq", "yq") and any(re.search(r"\bload(?:_\w+)?\s*\(|\b(?:import|include)\b|--(?:raw|slurp)file|"
                                                  r"--from-file|\bfrom_file\b", w) or
                                       (w.startswith("-") and not w.startswith("--") and re.search(r"[fL]", w[1:]))
                                       for w in rest):
            best = _worst(best, (ASK, "%s loading another file or module" % first))
            continue
        if (first in ("jq", "yq") and any(re.search(r"\$ENV|\benv\b|\bstrenv\b|\$__prog|input_filename|\$__loc__", w)
                                          for w in rest)) or \
                (first == "ps" and (any("E" in w for w in rest) or any("e" in w for w in rest if not w.startswith("-")))):
            best = _worst(best, (ASK, "shows saved settings, which can include keys"))
            continue
        if first in ("uniq", "xxd") and len([w for w in rest if not w.startswith("-") or w == "-"]) >= 2:
            best = _worst(best, (ASK, "writes to a file"))
            continue
        if first in _SAFE_OPTS or first in ("ip", "ifconfig"):
            problem = _option_problem(first, rest)
            if problem:
                best = _worst(best, (ASK, problem))
                continue
        if first == "git":
            problem = _git_problem(rest)
            if problem:
                best = _worst(best, (ASK, problem))
        elif first == "find" and any(w in ("-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprint", "-fprint0",
                                           "-fprintf", "-fls") for w in words):
            best = _worst(best, (ASK, "find that changes or runs things"))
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
