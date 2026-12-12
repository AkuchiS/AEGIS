"""AEGIS Agent — check the AI agent setups on this computer. Read-only.

Looks at the settings files of common AI coding and desktop agents (Claude Code, Claude Desktop,
Codex CLI, Cursor, Windsurf, VS Code, Gemini CLI) and reports:
  - keys saved inside those files (where and what kind, never the value), and who can read them
  - "skip all approvals" modes and very broad always-allow rules
  - add-on tool servers (MCP) that download new code every time they start
  - add-on servers reached over plain http
  - the "lethal trifecta": one agent that can read private data, reads outside content AND can send
    things out — the combination prompt-injection attacks need
  - whether a gate (like `aegis gate --hook`) checks actions before they run
"""
import json
import os
import platform
import re
import socket
import time

from aegis.core import secrets
from aegis.core.findings import finding, score, unknown
from aegis.core.run import read
from aegis.host.common import others_can_read

AREA = "agent"
HOME = os.path.expanduser("~")


def _sources(home, cwd):
    mac = platform.system() == "Darwin"
    app = os.path.join(home, "Library", "Application Support") if mac else os.path.join(home, ".config")
    return [
        ("Claude Code", os.path.join(home, ".claude", "settings.json"), "claude-settings"),
        ("Claude Code", os.path.join(home, ".claude", "settings.local.json"), "claude-settings"),
        ("Claude Code", os.path.join(home, ".claude.json"), "claude-state"),
        ("Claude Code (this folder)", os.path.join(cwd, ".claude", "settings.json"), "claude-settings"),
        ("Claude Code (this folder)", os.path.join(cwd, ".claude", "settings.local.json"), "claude-settings"),
        ("Claude Code (this folder)", os.path.join(cwd, ".mcp.json"), "mcp"),
        ("Claude Desktop", os.path.join(app, "Claude", "claude_desktop_config.json"), "mcp"),
        ("Codex CLI", os.path.join(home, ".codex", "config.toml"), "codex"),
        ("Cursor", os.path.join(home, ".cursor", "mcp.json"), "mcp"),
        ("Cursor (this folder)", os.path.join(cwd, ".cursor", "mcp.json"), "mcp"),
        ("Windsurf", os.path.join(home, ".codeium", "windsurf", "mcp_config.json"), "mcp"),
        ("VS Code", os.path.join(app, "Code", "User", "mcp.json"), "vscode"),
        ("VS Code (this folder)", os.path.join(cwd, ".vscode", "mcp.json"), "vscode"),
        ("Gemini CLI", os.path.join(home, ".gemini", "settings.json"), "mcp"),
    ]


# ------------------------------------------------------------------ reading the files

def _toml_servers(text):
    """Just enough TOML for Codex's [mcp_servers.NAME] tables and two top-level keys."""
    try:
        import tomllib  # Python 3.11+
        data = tomllib.loads(text)
        return data.get("mcp_servers") or {}, data
    except ImportError:
        pass
    except ValueError:
        return None, None
    servers, top, cur = {}, {}, None
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip() if not line.strip().startswith(("args", "command", "url")) else line.strip()
        m = re.match(r"^\[mcp_servers\.([\"']?)([^\]\"'.]+)\1\]$", line)
        if m:
            cur = servers.setdefault(m.group(2), {})
            continue
        pm = re.match(r"^\[profiles\.([\"']?)([^\]\"']+)\1\]$", line)
        if pm:
            cur = top.setdefault("profiles", {}).setdefault(pm.group(2), {})
            continue
        if line.startswith("["):
            cur = "other"  # a table AEGIS doesn't need
            continue
        kv = re.match(r"^([A-Za-z_]+)\s*=\s*(.+)$", line)
        if not kv:
            continue
        k, v = kv.group(1), kv.group(2).strip()
        if v.startswith("["):
            val = re.findall(r"\"((?:[^\"\\]|\\.)*)\"|'([^']*)'", v)
            val = [a or b for a, b in val]
        else:
            val = v.strip("\"'")
        if cur is None:
            top[k] = val
        elif isinstance(cur, dict):
            cur[k] = val
    return servers, top


def _servers_from(kind, data):
    """[(name, spec dict)] from one parsed file."""
    out = []
    if not isinstance(data, dict):
        return out
    blocks = []
    if kind in ("mcp", "claude-state", "claude-settings"):
        blocks.append(data.get("mcpServers"))
    if kind == "claude-state":
        for proj in (data.get("projects") or {}).values():
            if isinstance(proj, dict):
                blocks.append(proj.get("mcpServers"))
    if kind == "vscode":
        blocks.append(data.get("servers"))
    for b in blocks:
        if isinstance(b, dict):
            out += [(str(n), s) for n, s in b.items() if isinstance(s, dict)]
    return out


def _jsonc(text):
    """VS Code files allow // and /* */ comments and trailing commas. Strings are left alone."""
    out, i, n, in_str = [], 0, len(text), False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 1
            elif ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
            out.append(ch)
        elif text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
            continue
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
            continue
        else:
            out.append(ch)
        i += 1
    return re.sub(r",(\s*[}\]])", r"\1", "".join(out))


def load(home=HOME, cwd=None):
    """Read every agent settings file that exists. Returns (configs, problems)."""
    cwd = cwd or os.getcwd()
    configs, problems, seen = [], [], set()
    for agent, path, kind in _sources(home, cwd):
        real = os.path.realpath(path)
        if real in seen or not os.path.isfile(path):
            continue
        seen.add(real)
        text = read(path, 20_000_000)
        if text is None:
            problems.append(path)
            continue
        if not text.strip():  # empty file: nothing set up
            configs.append({"agent": agent, "path": path, "kind": kind, "text": "", "data": {}, "servers": []})
            continue
        if kind == "codex":
            servers, data = _toml_servers(text)
            if servers is None:
                problems.append(path)
                continue
            servers = [(n, s) for n, s in servers.items() if isinstance(s, dict)]
        else:
            try:
                data = json.loads(_jsonc(text) if kind == "vscode" else text)
            except ValueError:
                problems.append(path)
                continue
            servers = _servers_from(kind, data)
        configs.append({"agent": agent, "path": path, "kind": kind, "text": text, "data": data, "servers": servers})
    return configs, problems


# ------------------------------------------------------------------ the checks

_PRIVATE = r"gmail|mail|outlook|imap|drive|gdrive|dropbox|onedrive|box\b|notion|obsidian|filesystem|files?\b|" \
           r"postgres|mysql|sqlite|mongo|supabase|database|db\b|slack|discord|teams|imessage|messages|whatsapp|" \
           r"contacts|calendar|1password|bitwarden|keychain|github|gitlab|jira|linear|confluence|salesforce|hubspot|" \
           r"stripe|bank|memory|brain|vault|sheets|docs"
_UNTRUSTED = r"fetch|browser|puppeteer|playwright|chrome|web|search|brave|tavily|exa\b|firecrawl|scrape|crawl|" \
             r"rss|reddit|twitter|x\.com|youtube|gmail|mail|slack|discord|github|gitlab|jira|linear|issues?"
_OUTBOUND = r"gmail|mail|smtp|send|slack|discord|teams|telegram|whatsapp|twilio|sms|post|publish|twitter|" \
            r"github|gitlab|webhook|http|fetch|browser|puppeteer|playwright|chrome|zapier|n8n|make\.com|stripe|" \
            r"social|linkedin|upload"


def _server_text(name, spec):
    parts = [name, str(spec.get("command", "")), " ".join(map(str, spec.get("args") or [])),
             str(spec.get("url", "") or spec.get("serverUrl", "") or spec.get("httpUrl", ""))]
    return " ".join(parts).lower()


def _unpinned(spec):
    cmd = os.path.basename(str(spec.get("command", "")))
    args = [str(a) for a in (spec.get("args") or [])]
    if cmd not in ("npx", "bunx", "pnpx", "uvx", "pipx") and not (cmd in ("pnpm", "yarn") and "dlx" in args):
        return None
    pkgs = [a for a in args if not a.startswith("-") and a not in ("dlx", "run", "exec")]
    if not pkgs:
        return None
    pkg = pkgs[0]
    if cmd in ("uvx", "pipx"):
        m = re.search(r"(?:==|@)(.+)$", pkg)
        ver = m.group(1) if m else ""
    elif pkg.startswith("@"):
        ver = pkg.split("/", 1)[-1].partition("@")[2]
    else:
        ver = pkg.partition("@")[2]
    # Pinned means one exact version. Ranges (^1.0, ~1.2, 1.x, >=2) and tags (latest) still download new code.
    return None if _EXACT.match(ver) else pkg


_EXACT = re.compile(r"^v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")


# Broad = a wildcard over a powerful command, or a whole tool. An exact saved command is not broad.
_BROAD = re.compile(r"^(?:Bash|Bash\(\s*\*\s*\)|Bash\(\*:\*\)|Bash\((?:sudo|curl|wget|rm|ssh|scp|rsync|python3?|node|"
                    r"sh|bash|zsh|eval|git push|git|npm|npx|pip3?|docker|kubectl|chmod|chown|mv|cp)(?::\*| \*|\*)\)|"
                    r"mcp__\*|mcp__[^_]+__\*|Write|Edit|MultiEdit|Write\((?:/|~/?)\*\*\)|Edit\((?:/|~/?)\*\*\))$")


def check(home=HOME, cwd=None):
    configs, problems = load(home, cwd)
    out = []
    if not configs and not problems:
        out.append(finding("agent.none", AREA, "AI agent setups", "info", "info",
                           "No settings files of the AI agents AEGIS knows were found."))
        return _result(out)
    out.append(finding("agent.found", AREA, "AI agent setups found", "info", "info",
                       "; ".join("%s: %s" % (c["agent"], c["path"].replace(home, "~", 1)) for c in configs)))
    if problems:
        out.append(unknown("agent.unreadable", AREA, "Agent settings files AEGIS could not read", "low",
                           "%d file(s): %s" % (len(problems), "; ".join(p.replace(home, "~", 1) for p in problems)),
                           how_to_check="Open each listed file and check it is valid; AEGIS skips files it cannot parse."))

    # 1. keys inside agent settings, and who can read those files
    exposed, private = [], []
    for c in configs:
        hits = secrets.find(c["text"])
        if not hits:
            continue
        readable = others_can_read(c["path"], home)
        kinds = sorted({label for _, label in hits})
        entry = "%s (%s)" % (c["path"].replace(home, "~", 1), ", ".join(kinds[:3]))
        (exposed if readable is not False else private).append(entry)
    if exposed:
        out.append(finding(
            "agent.keys.open", AREA, "Agent settings with keys that other users can read", "high", "fail",
            "; ".join(exposed[:5]),
            why="Anyone else with an account on this computer (or a program running as them) can copy these keys.",
            steps=["`chmod 600 <file>` for each file listed.",
                   "Then rotate the keys: make a new key in that service, update the file, delete the old key."],
            verify="`ls -l <file>` starts with -rw-------, and `aegis check agent` no longer lists it."))
    if private:
        out.append(finding(
            "agent.keys", AREA, "Keys saved inside agent settings", "medium", "warn", "; ".join(private[:5]),
            why="Every agent, plugin and add-on server that can read these files can read the keys. A tricked agent "
                "can be told to print or send them.",
            steps=["Where the tool supports it, keep the key in your system's password store (Keychain, 1Password, "
                   "`pass`) or an environment variable set outside the agent, and refer to it from the settings.",
                   "Give each add-on server its own key with the smallest permissions the service offers."],
            verify="`aegis check agent` no longer lists the file."))
    if not exposed and not private:
        out.append(finding("agent.keys", AREA, "Keys saved inside agent settings", "medium",
                           "unknown" if problems else "pass",
                           "No keys found in %d agent settings file(s)." % len(configs) + (
                               " %d more could not be read." % len(problems) if problems else ""),
                           steps=["Open each file listed under 'Agent settings files AEGIS could not read' and look for "
                                  "lines holding a key or token."] if problems else [],
                           verify="`aegis check agent` no longer lists unreadable files." if problems else ""))

    # 2. approvals switched off, and very broad always-allow rules
    bypass, broad = [], []
    for c in configs:
        d, where = c["data"] if isinstance(c["data"], dict) else {}, c["path"].replace(home, "~", 1)
        if c["kind"] == "claude-settings":
            perms = d.get("permissions") if isinstance(d.get("permissions"), dict) else {}
            if perms.get("defaultMode") == "bypassPermissions" or d.get("skipDangerousModePermissionPrompt") is True:
                bypass.append("%s: approvals skipped (bypassPermissions)" % where)
            for rule in perms.get("allow") or []:
                if isinstance(rule, str) and _BROAD.match(rule.strip()):
                    broad.append("%s: %s" % (where, rule.strip()[:50]))
        if c["kind"] == "codex":
            layers = [("", d)]
            profiles = d.get("profiles") if isinstance(d.get("profiles"), dict) else {}
            active = d.get("profile") if isinstance(d.get("profile"), str) else None
            layers += [(n, p) for n, p in profiles.items() if isinstance(p, dict)]
            for name, layer in layers:
                ap = str(layer.get("approval_policy", d.get("approval_policy", "") if name else ""))
                sb = str(layer.get("sandbox_mode", d.get("sandbox_mode", "") if name else ""))
                label = where if not name else "%s profile '%s'%s" % (where, name, " (the default)" if name == active else "")
                if ap == "never" and sb == "danger-full-access":
                    bypass.append("%s: approval_policy=never with sandbox_mode=danger-full-access" % label)
                elif sb == "danger-full-access":
                    broad.append("%s: sandbox_mode=danger-full-access" % label)
    partial = (" %d settings file(s) could not be read, so this is not a full answer." % len(problems)) if problems else ""
    out.append(finding(
        "agent.bypass", AREA, "Agents set to skip all approvals", "high",
        "fail" if bypass else ("unknown" if problems else "pass"),
        "; ".join(bypass[:5]) if bypass else "No agent is set to skip approvals in its saved settings." + partial,
        why="With approvals off, one malicious web page or email the agent reads can make it run any command.",
        steps=["Remove `\"defaultMode\": \"bypassPermissions\"` (Claude Code) or `approval_policy = \"never\"` "
               "(Codex) from the file listed. Use skip-approval modes only inside a throwaway container or VM."],
        verify="`aegis check agent` shows this as OK."))
    out.append(finding(
        "agent.allow", AREA, "Very broad always-allow rules", "medium",
        "warn" if broad else ("unknown" if problems else "pass"),
        "; ".join(broad[:6]) if broad else "No very broad always-allow rules found." + partial,
        why="A rule like `Bash` or `Bash(curl:*)` lets the agent run that without asking, including when "
            "something it read has tricked it.",
        steps=["Replace each broad rule with exact ones, e.g. `Bash(npm test)` instead of `Bash(npm:*)`.",
               "Keep sending, deleting, installing and admin commands on ask."],
        verify="`aegis check agent` shows this as OK."))

    # 3. add-on servers: unpinned downloads, plain http
    unpinned, plain = [], []
    for c in configs:
        for name, spec in c["servers"]:
            pkg = _unpinned(spec)
            if pkg:
                unpinned.append("%s → %s (%s)" % (name[:30], pkg[:50], c["agent"]))
            url = str(spec.get("url") or spec.get("serverUrl") or spec.get("httpUrl") or "")
            if url.lower().startswith("http://") and not re.match(r"http://(?:localhost|127\.|\[::1\])", url, re.I):
                plain.append("%s (%s)" % (name[:30], c["agent"]))
    n_servers = sum(len(c["servers"]) for c in configs)
    if n_servers or problems:
        out.append(finding(
            "agent.mcp.unpinned", AREA, "Add-on servers that download the newest code every start", "medium",
            "warn" if unpinned else ("unknown" if problems else "pass"),
            "; ".join(unpinned[:6]) if unpinned else "All %d add-on server(s) are pinned or installed locally." % n_servers,
            why="If that package is ever taken over, the next start of your agent runs the attacker's code with "
                "your files and keys.",
            steps=["Pin an exact version you have checked, e.g. `npx -y some-server@1.4.2` "
                   "(or `uvx some-server==1.4.2`).",
                   "Update deliberately, after reading what changed."],
            verify="`aegis check agent` shows this as OK."))
        out.append(finding(
            "agent.mcp.http", AREA, "Add-on servers reached without encryption", "high",
            "fail" if plain else ("unknown" if problems else "pass"),
            "; ".join(plain[:6]) if plain else "No add-on server is reached over plain http.",
            why="Anyone on the network path can read or change what the agent sends and receives.",
            steps=["Use the server's https:// address."], verify="`aegis check agent` shows this as OK."))

    # 4. the lethal trifecta, per agent
    tri, by_agent = [], {}
    for c in configs:  # one agent can load servers from several files (user, project, state)
        fam = c["agent"].split(" (", 1)[0]
        cats = by_agent.setdefault(fam, {"private": set(), "untrusted": set(), "outbound": set()})
        for name, spec in c["servers"]:
            t = _server_text(name, spec)
            for cat, rx in (("private", _PRIVATE), ("untrusted", _UNTRUSTED), ("outbound", _OUTBOUND)):
                if re.search(rx, t):
                    cats[cat].add(name[:25])
    for fam, cats in by_agent.items():
        if all(cats.values()):
            tri.append("%s — private data: %s; outside content: %s; can send out: %s" % (
                fam, ", ".join(sorted(cats["private"])[:3]), ", ".join(sorted(cats["untrusted"])[:3]),
                ", ".join(sorted(cats["outbound"])[:3])))
    if n_servers or problems:
        out.append(finding(
            "agent.trifecta", AREA, "Agent with private data + outside content + a way to send (judged by name)",
            "high", "warn" if tri else ("unknown" if problems else "pass"),
            "; ".join(tri[:3]) if tri else "No single agent's add-on servers combine all three (judged by their names).",
            why="This is the combination prompt-injection needs: a web page or email tells the agent to read your "
                "private data and send it out. AEGIS judges by server names, so check what each one can really do.",
            steps=["Split the work: one agent setup for reading the web or email, another with your private data.",
                   "Or remove the 'send' ability (read-only tokens, no email-send scope) from the agent that reads "
                   "outside content.",
                   "Keep approvals on for every send, post and upload. `aegis gate --hook` can enforce that."],
            verify="`aegis check agent` shows this as OK, or you have confirmed each server's real permissions."))

    # 5. is there a gate in front of actions? (Claude Code hooks)
    gate_state = _gate_state(configs)
    if any(c["agent"].startswith("Claude Code") for c in configs):
        gate_detail = {
            "aegis": "AEGIS's gate checks every shell command before it runs.",
            "other": "A PreToolUse hook covers shell commands, but it is not AEGIS's gate, so AEGIS can't say what it blocks.",
            "none": "No PreToolUse hook checks shell commands in Claude Code.",
            "off": "All hooks are switched off (disableAllHooks), so no gate runs.",
        }[gate_state]
        out.append(finding(
            "agent.gate", AREA, "A check that runs before each agent action", "low",
            {"aegis": "pass", "other": "info", "none": "warn", "off": "warn"}[gate_state], gate_detail,
            why="A hook can block dangerous actions (wiping disks, deleting backups, sending keys) even when the "
                "agent has been tricked or approvals are loose.",
            steps=["Add AEGIS's gate to ~/.claude/settings.json under hooks → PreToolUse, matcher `*`, command "
                   "`/path/to/aegis.sh gate --hook`. It can only block or ask; it never approves anything itself.",
                   "Test it: ask the agent to run `rm -rf ~/nonexistent-test` — it should be stopped."],
            verify="`aegis check agent` shows this as OK."))
    return _result(out)


def _gate_state(configs):
    """'aegis' if an AEGIS gate hook covers Bash, 'other' if some other hook does, else 'none'."""
    state = "none"
    claude = [c for c in configs if c["kind"] == "claude-settings" and isinstance(c["data"], dict)]
    if any(c["data"].get("disableAllHooks") is True for c in claude):
        return "off"
    for c in configs:
        if c["kind"] != "claude-settings" or not isinstance(c["data"], dict):
            continue
        hooks = c["data"].get("hooks")
        entries = hooks.get("PreToolUse") if isinstance(hooks, dict) else None
        for entry in entries if isinstance(entries, list) else []:
            if not isinstance(entry, dict):
                continue
            matcher = str(entry.get("matcher", "") or "")
            covers = matcher in ("", "*", ".*") or re.search(r"(?:^|[|(])\s*Bash\s*(?:$|[|)])", matcher)
            if not covers:
                continue
            for h in entry.get("hooks") or []:
                if isinstance(h, dict) and re.search(r"aegis(?:\.sh)?\b.*\bgate\b.*--hook", str(h.get("command", ""))):
                    return "aegis"
                state = "other"
    return state


def _result(findings):
    return {"part": "agent", "target": socket.gethostname(), "when": time.strftime("%Y-%m-%d %H:%M"),
            "score": score(findings), "findings": findings}
