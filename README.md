# AEGIS

**Prevention is better than cure.** AEGIS looks at systems you own, finds the weak spots,
and gives you a plan to fix them: most urgent first, with exact steps and a way to check
each fix worked. Then it helps you keep it that way.

One download. One command. Nothing to install. Nothing leaves your machine, except the website check, which
talks only to the one site you name (details under "What it needs and what it never does").

```
./aegis.sh check                 # look at this computer (read-only)
./aegis.sh plan                  # step-by-step fix plan, most urgent first
./aegis.sh watch                 # check again later: what's new, what you fixed
./aegis.sh baseline              # keep today's check as your starting point
./aegis.sh schedule              # how to re-check by itself each month (you add one line)
./aegis.sh hacked                # one-page card: what to do, in order, if you were hacked
./aegis.sh apply                 # preview fixes AEGIS can make for you, with undo (changes nothing)
./aegis.sh check web example.com # passive check of ONE website you own
./aegis.sh check agent           # check the AI agent setups on this computer
./aegis.sh gate "rm -rf ~/old"   # would AEGIS let an AI agent run this?
./aegis.sh about                 # what it reads, what it never does, how to remove it
```

## What it does, in three stages

| Stage | What you get |
|---|---|
| **1. Find** | A clear list: **FIX** (a real problem), **LOOK** (may be intended), **OK**, and **??** (could not check). AEGIS never shows something it couldn't check as OK |
| **2. Plan** | `aegis plan` writes a fix list in order of urgency (*Fix today / this week / this month*), with why it matters, the steps for your system, and a "check it worked" command |
| **3. Stay safe** | `aegis watch` shows new problems, what you fixed, and checks that could not run this time. It compares with last time and with your starting point (`aegis baseline`). `aegis schedule` shows the one line that makes it run monthly; AEGIS installs nothing itself. `aegis hacked` is a one-page card for a bad day |

AEGIS changes nothing unless you ask. `aegis apply` can make some fixes for you, with undo — see below.

## Let AEGIS fix it, with undo

So far it only fixes **who can open your files**. It takes other accounts' access away from key files, `.env`
files, your `~/.ssh` folder, and files anyone can edit. It finds them by name and permissions only. It only touches files you own
inside your home folder. It never changes system settings (SSH, firewall, network, updates): those stay as
steps in `aegis plan`.

```
./aegis.sh apply            # numbered preview: each file, before → after, and why. Changes nothing
./aegis.sh apply 1 3        # make fixes 1 and 3 (or: apply low-risk, apply all). You type yes first
./aegis.sh undo             # put back what the last run changed (you type yes first)
./aegis.sh undo --list      # every run, and whether it was undone
```

| Rule | What it does |
|---|---|
| Read-only unless asked | `check`, `plan` and `watch` only look. Changes need `apply` |
| Preview first | `apply` alone shows every change and changes nothing. A preview lasts 60 minutes |
| Your OK for each change | You pick numbers (or `low-risk` / `all`) and type yes at the keyboard. Nothing else is touched. A file that was swapped, edited or re-permissioned since the preview, reached through a link or a folder others can change, or has a second name (hard link) is left alone |
| Backup first | The old permissions are saved before anything changes. If that save fails, nothing changes |
| Undo | `aegis undo` puts back exactly what one run changed, and leaves alone anything edited, moved or re-permissioned since. Every change is saved before and after it is made, so undo works even after a crash. Anything it could not reach stays on the list to try again. If AEGIS stopped part-way and cannot tell whether it changed a file, undo leaves that file as it is and prints the exact command to put it back by hand |
| Lock-out guard | Nothing that controls how you get in (SSH, firewall, network) is offered. It can only ever take access away from *other* accounts, never from you |
| Check it worked | Each change is read back and shown before → after, with the same test `aegis check` uses |
| Never touch secrets | `apply` and `undo` never open a file to read it. Files with keys written inside them are left to you (`aegis plan`) |
| Plain log | `changes.log` in the results folder: when, what, why, and the exact command to undo it by hand |

"check first" items: a program running as another account (for example a web server) may need that file.
If something stops working, `aegis undo` puts it back.

## What it checks today

**This computer (`aegis check`)**

| | macOS | Linux (Debian/Ubuntu/Proxmox, Fedora/RHEL) |
|---|---|---|
| Network ports other machines can reach | ✓ | ✓ |
| Firewall on | ✓ | ✓ (needs `sudo` to read the rules) |
| SSH: password login, root login, empty passwords (real effective settings) | ✓ | ✓ |
| Disk encryption (FileVault), SIP, Gatekeeper | ✓ | — |
| Automatic security updates | ✓ | ✓ (apt, dnf), plus updates waiting |
| Auto-login, guest account, password after sleep | ✓ | — |
| Kernel safety settings | — | ✓ (container-aware) |
| "Run anything without a password" sudo rules | — | ✓ |
| Docker group = root access | — | ✓ |
| Key and password files other users can read (`~/.ssh`, `.env`, cloud logins…) | ✓ | ✓ |
| API keys left in ordinary files, in code folders, or readable by others | ✓ | ✓ |

**A website you own (`aegis check web <site>`):** HTTPS certificate and expiry, http→https redirect, security headers (HSTS, CSP, clickjacking, nosniff, referrer), cookie flags, forms sending data unencrypted, mixed content, outside scripts without integrity checks, software versions shown, `security.txt`, and email-spoofing protection (SPF, DMARC).

**AI agents on this computer (`aegis check agent`)** — reads the settings of Claude Code, Claude Desktop, Codex CLI, Cursor, Windsurf, VS Code and Gemini CLI:

| Check | |
|---|---|
| Keys saved inside agent settings, and whether other users can read them | ✓ (where and what kind, never the key) |
| "Skip all approvals" modes (e.g. `bypassPermissions`, `approval_policy = "never"` with full access) | ✓ |
| Very broad always-allow rules (`Bash`, `Bash(curl:*)`, `mcp__*`…) | ✓ |
| Add-on (MCP) servers that download the newest code at every start | ✓ |
| Add-on servers reached over plain http | ✓ |
| One agent with private data **+** outside content **+** a way to send (the "lethal trifecta") | ✓ judged by server names |
| A gate that checks actions before they run | ✓ Claude Code |

**Agent guard rails you can use today**

| Command | What it does |
|---|---|
| `aegis gate "<command>"` | **deny** (wipes, deleting backups, turning security off, sending keys out), **ask** (sending, publishing, installing, deleting, admin, anything it doesn't recognise) or **allow** (plainly read-only). It judges what the command *does*, never the agent's own claim that it is safe |
| `aegis gate --hook` | The same as a Claude Code `PreToolUse` hook. It can only block or ask — it never approves anything on its own |
| `aegis guard <file>` | Screens text an agent is about to read (web page, email, file) for instructions aimed at it, including look-alike letters and invisible characters. Also flags API keys in text an agent is about to send |
| `aegis guard --fence web <file>` | Wraps untrusted text between random markers, so the agent treats it as data |

To add the gate to Claude Code, put this in `~/.claude/settings.json` (use your own path to `aegis.sh`):

```json
{
  "hooks": {
    "PreToolUse": [
      { "matcher": "*", "hooks": [ { "type": "command", "command": "/path/to/AEGIS/aegis.sh gate --hook" } ] }
    ]
  }
}
```

Detection is best-effort; limiting what an agent may *do* is the control that holds. AEGIS never edits your agent settings for you.

## Install and remove

**Works on:** macOS and Linux, with Python 3.9 or newer (already on macOS and most Linux). Every change is
tested on the latest macOS (its own Python and Python 3.12) and the latest Ubuntu (Python 3.10 and 3.12).
**Not yet:** Windows. On Windows AEGIS says so and checks nothing, rather than pretending.

Nothing to install: no packages, no `pip`, no administrator rights. You need `git` to download it (or use
GitHub's green **Code → Download ZIP** button instead). On a new Mac, the first `python3` or `git` may ask to
install Apple's free Command Line Tools; say yes.

```
git clone https://github.com/AkuchiS/AEGIS
cd AEGIS
./aegis.sh check
```

**Remove:**

1. Delete the `AEGIS` folder you downloaded.
2. Delete `~/.aegis` (your results; or the folder you set in `AEGIS_HOME`). If you used `aegis apply`, keep any
   change you want; to put one back, run `aegis undo` first, or use the command in `~/.aegis/changes.log`.
3. Only if you set them up: delete the AEGIS line from `crontab -e` (from `aegis schedule`), and the AEGIS
   hook from your Claude Code settings (from `aegis gate --hook`).
4. Only if you made them: delete any plan or card files you saved with `plan --out` or `hacked --out`.

That is everything. AEGIS puts nothing anywhere else.

## What it needs and what it never does

- **Runs as you.** It never asks for your password. A few Linux items (firewall rules, sudo rules) can only be read with `sudo`; without it they show as **??**, not OK.
- **Reads, never writes.** The only exceptions: its own results in `~/.aegis`, a file you name with `plan --out` or
  `hacked --out`, and the file permissions you choose to change with `aegis apply` / `aegis undo` after typing yes.
- **Never sends your data anywhere.** Only `check web` and `watch web` go on the network, and only to the one
  site you name (plus your normal DNS server). Every other command makes no network connection of its own.
  One honest edge: the SSH check asks your own SSH server program for its settings, and if those settings name
  other machines by name, your computer may look those names up (DNS), as it does whenever SSH starts.
  A test (`tests/test_sends_nothing.py`) blocks Python's network calls while every other command runs, and
  checks every program AEGIS starts against an exact list of commands that only read local settings.
- **macOS privacy prompts.** Folders such as Documents and Desktop may be shown as "not checked" unless you give
  your terminal Full Disk Access. That is optional; without it those folders are reported, never passed.
- **Website check.** It contacts only the site you name, plus your normal DNS server. It makes about four ordinary requests, one second apart, with the name `AEGIS-Web` so the site owner can see them.
- **Keys and passwords.** It looks for key *shapes* in text files in your home folder and reports **where and what kind**, never the key itself. It skips app libraries, caches and media folders, and stops after about 25 seconds. `--deep` searches much more of your home folder (no file-count cap, deeper folders, up to 30 minutes), but it
still skips the same app libraries, caches and media folders, other drives, and very large files. If it runs
out of time, the report says so under "not checked".
- **Websites you own only.** It asks you to confirm you own the site or have written permission. It refuses lists of sites, wildcards and address ranges. It never logs in, submits forms, guesses hidden paths or sends attack payloads.

## Honest limits

- It finds common, important weak spots. It is not a full audit or a guarantee.
- Key detection uses patterns. It can miss unusual keys and can flag fakes in test files. Check before you act.
- It can't tell yet whether a website's CMS version has known flaws. It shows the version and tells you to update.
- The agent check judges add-on servers by their names and settings. It can't see what a server's token is really allowed to do.
- The gate reads shell commands as text. A determined attacker can hide a command from any text check; that is why anything it can't read clearly is "ask".
- Windows is not supported yet (it says so rather than pretending).
- `aegis apply` only works through folders that are yours and closed to other accounts, so only a program
  already running as you (or root) could move a folder or file in the instant before a change — and such a
  program could change the permissions itself anyway. A second name (hard link) made in that same instant gets
  the change too, because it is the same file. On Linux, a file deleted and re-created in exactly the same place
  between `apply` and a later `undo` cannot always be told apart from the original.

## Part of the AEGIS family

AEGIS is one umbrella. More parts are planned inside it:

| Part | Status |
|---|---|
| **Host** (this computer) | ✓ here |
| **Web** (passive) | ✓ here |
| **Agent** (AI agents: setup check, action gate, text guard) | ✓ here — replaces AEGIS-Guard and AgentProof's gate |
| **Homelab** (Proxmox, containers, Docker) | planned, with ProxSweep for safe updates |
| **Accounts** (2-step sign-in, recovery, connected apps checklist) | planned |
| Guided fixes with consent, backup and undo | ✓ file permissions (`aegis apply`); more kinds planned |

## Tests

```
python3 -m unittest discover -s tests -t .
```

Every key pattern has a test built from an obviously fake key.

MIT licence. To report a security problem, see [SECURITY.md](SECURITY.md).
