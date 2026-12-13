# Changelog


## 0.4.0 — 14 Dec 2026

- New: `aegis apply` — fixes AEGIS can make for you, with undo. So far only file permissions: it takes other
  accounts' access away from key files, `.env` files, `~/.ssh`, and files anyone can edit, inside your home
  folder and only for files you own, found by name and permissions only. It follows the nine agreed rules: read-only unless
  asked, preview first, your OK for each change (typed yes at the keyboard), backup first (no backup, no change),
  undo, lock-out guard (no SSH, firewall or network changes), check it worked, never open a file to read it, and a
  plain `changes.log`.
- New: `aegis undo` puts back one run; `aegis undo --list` shows every run.
- `aegis plan` says when some of its fixes can be made with `aegis apply`.
- README, SECURITY.md, `aegis about` and `--help` describe the one kind of change AEGIS may now make.

## 0.3.0 — 13 Dec 2026

- Every result that needs action now says why it matters, how to fix it step by step, and how to
  check it worked. Every "could not check" result says why it matters and how to check by hand.
  A test (`tests/test_guides.py`) keeps it that way for new checks.
- The fix plan's "Not checked" list shows each item on its own short lines.
- `aegis baseline` keeps a check as your starting point; `aegis watch` compares with it as well as with
  last time, says when a check that used to work could not run, and never compares two different sites.
- `aegis schedule` prints the one line to re-check monthly (with your exact path), and how to remove it.
  AEGIS does not install it.
- `aegis hacked` prints a one-page "if you think you have been hacked" card for macOS or Linux, naming
  keys AEGIS found last time. `--out` saves it.
- Removed the hint to `aegis watch --help-schedule`, which did not exist.
- README: supported systems, full removal steps (results folder, schedule line, agent hook), macOS
  privacy prompts. SECURITY.md: a way to ask for a private contact, and the complete write boundary.
- New test `tests/test_sends_nothing.py`: Python's network calls are blocked while every command except the
  website check runs; every program the computer and agent checks start is recorded and must match an exact
  list of local-only commands; nothing else in AEGIS may start programs.
- README states the one network edge honestly (the SSH check's own name lookups) and that `watch web` also
  contacts your site. `aegis about` now matches the README (what it writes, full removal).
- On Windows AEGIS now says "not supported" and does not crash when saving.
## 0.2.0 — 2026-12-11

- **Agent** part (replaces AEGIS-Guard and AgentProof's autonomy gate):
  - `aegis check agent`: read-only check of AI agent settings (Claude Code, Claude Desktop, Codex CLI,
    Cursor, Windsurf, VS Code, Gemini CLI): keys in settings, skip-approval modes, broad allow rules,
    unpinned and plain-http add-on servers, the "lethal trifecta", and whether a gate is in place.
  - `aegis gate`: decides deny / ask / allow from what an action does. Ignores any risk score the agent
    gives. Unknown actions are "ask". As a Claude Code hook it can only block or ask, never approve.
  - `aegis guard`: injection screening carried over from AEGIS-Guard, now folding look-alike letters,
    full-width forms and invisible characters; a random fence marker per call; key detection on output.

## 0.1.0 — 2026-12-11

First version of the AEGIS umbrella.

- **Core:** one finding format with a "could not check" state, one tested list of key shapes
  (Anthropic, OpenAI, GitHub classic and fine-grained, AWS, Google, Slack, Stripe, Telegram,
  Hugging Face, npm, private keys, JWT/Supabase, plus named assignments), fix plans ordered by
  urgency, and `watch` (what changed since last time).
- **Host:** macOS and Linux checks. These replace `aegis-community` and fix its false passes on
  macOS, its wrong SSH defaults and its passing of folder names to a shell.
- **Web:** passive, ownership-confirmed check of one website: TLS, headers, cookies, forms,
  mixed content, outside scripts, security.txt, SPF and DMARC.
