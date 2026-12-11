# AEGIS

**Prevention is better than cure.** AEGIS looks at systems you own, finds the weak spots,
and gives you a plan to fix them: most urgent first, with exact steps and a way to check
each fix worked. Then it helps you keep it that way.

One download. One command. Nothing to install. Nothing leaves your machine.

```
./aegis.sh check                 # look at this computer (read-only)
./aegis.sh plan                  # step-by-step fix plan, most urgent first
./aegis.sh watch                 # check again later: what's new, what you fixed
./aegis.sh check web example.com # passive check of ONE website you own
./aegis.sh about                 # what it reads, what it never does, how to remove it
```

## What it does, in three stages

| Stage | What you get |
|---|---|
| **1. Find** | A clear list: **FIX** (a real problem), **LOOK** (may be intended), **OK**, and **??** (could not check). AEGIS never shows something it couldn't check as OK |
| **2. Plan** | `aegis plan` writes a fix list in order of urgency (*Fix today / this week / this month*), with why it matters, the steps for your system, and a "check it worked" command |
| **3. Stay safe** | `aegis watch` compares against last time and shows new problems and what you fixed. Run it monthly |

AEGIS never changes your system. A guided "apply this fix for me, with undo" mode is planned. It will always show the change first, ask before each one, back up first, and offer undo.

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

## Install and remove

You need Python 3.9 or newer (already on macOS and most Linux).

```
git clone https://github.com/AkuchiS/AEGIS
cd AEGIS
./aegis.sh check
```

**Remove:** delete the `AEGIS` folder and `~/.aegis` (where your last two results are kept, owner-only). That is everything.

## What it needs and what it never does

- **Runs as you.** It never asks for your password. A few Linux items (firewall rules, sudo rules) can only be read with `sudo`; without it they show as **??**, not OK.
- **Reads, never writes.** The only exceptions: its own results in `~/.aegis`, and a plan file if you ask for one with `plan --out <file>`.
- **Never sends your data anywhere.** The computer check makes no network connections.
- **Website check.** It contacts only the site you name, plus your normal DNS server. It makes about four ordinary requests, one second apart, with the name `AEGIS-Web` so the site owner can see them.
- **Keys and passwords.** It looks for key *shapes* in text files in your home folder and reports **where and what kind**, never the key itself. It skips app libraries, caches and media folders, and stops after about 25 seconds. `--deep` searches everything.
- **Websites you own only.** It asks you to confirm you own the site or have written permission. It refuses lists of sites, wildcards and address ranges. It never logs in, submits forms, guesses hidden paths or sends attack payloads.

## Honest limits

- It finds common, important weak spots. It is not a full audit or a guarantee.
- Key detection uses patterns. It can miss unusual keys and can flag fakes in test files. Check before you act.
- It can't tell yet whether a website's CMS version has known flaws. It shows the version and tells you to update.
- Windows is not supported yet (it says so rather than pretending).

## Part of the AEGIS family

AEGIS is one umbrella. More parts are planned inside it:

| Part | Status |
|---|---|
| **Host** (this computer) | ✓ here |
| **Web** (passive) | ✓ here |
| **Agent** (AI agents: injection guard, action gate, permission audit) | planned, from AEGIS-Guard and AgentProof |
| **Homelab** (Proxmox, containers, Docker) | planned, with ProxSweep for safe updates |
| **Accounts** (2-step sign-in, recovery, connected apps checklist) | planned |
| Guided fixes with consent, backup and undo | planned |

## Tests

```
python3 -m unittest discover -s tests -t .
```

Every key pattern has a test built from an obviously fake key.

MIT licence. To report a security problem, see [SECURITY.md](SECURITY.md).
