"""Linux checks (Debian/Ubuntu/Proxmox, Fedora/RHEL, Alpine). Read-only."""
import glob
import grp
import os
import pwd
import re

from aegis.core.findings import finding, unknown
from aegis.core.run import is_root, read, run, which
from aegis.host.common import AREA, home_findings, ports_finding, ssh_findings


# ---------------------------------------------------------------- ports from /proc (no tools needed)

def _hex_ip(h):
    if len(h) == 8:  # IPv4, little-endian
        b = bytes.fromhex(h)[::-1]
        return ".".join(str(x) for x in b)
    # IPv6: four little-endian 32-bit words
    words = [bytes.fromhex(h[i:i + 8])[::-1].hex() for i in range(0, 32, 8)]
    full = "".join(words)
    if full == "0" * 32:
        return "::"
    if full == "0" * 31 + "1":
        return "::1"
    if full.startswith("00000000000000000000ffff"):
        return "::ffff:" + ".".join(str(x) for x in bytes.fromhex(full[24:]))
    return ":".join(full[i:i + 4] for i in range(0, 32, 4))


def parse_proc_net(text):
    """/proc/net/tcp or tcp6 -> [(address, port)] for LISTEN sockets (state 0A)."""
    out = []
    for line in text.splitlines()[1:]:
        cols = line.split()
        if len(cols) < 4 or cols[3] != "0A":
            continue
        ip_h, port_h = cols[1].split(":")
        out.append((_hex_ip(ip_h), int(port_h, 16)))
    return out


def listeners():
    res = []
    found = False
    for p in ("/proc/net/tcp", "/proc/net/tcp6"):
        t = read(p)
        if t is not None:
            found = True
            res += parse_proc_net(t)
    return res if found else None


# ---------------------------------------------------------------- firewall

def nft_blocks_input(text):
    """True only if a chain hooked on INPUT has policy drop, or a drop/reject rule. Comments are ignored."""
    text = re.sub(r'comment\s+"[^"]*"', "", text)
    text = re.sub(r"(?m)#.*$", "", text)
    chains, cur, depth = [], None, 0
    for line in text.splitlines():  # collect each chain's own lines, up to its matching closing brace
        if cur is None:
            if re.match(r"\s*chain\s+\S+\s*\{\s*$", line):
                cur, depth = [], 1
            continue
        depth += line.count("{") - line.count("}")
        if depth <= 0:
            chains.append("\n".join(cur))
            cur = None
            continue
        cur.append(line)
    for body in chains:
        if not re.search(r"type\s+filter\s+hook\s+input\b", body):
            continue
        if re.search(r"policy\s+drop\b", body):
            return True
        rules = body.split("hook input", 1)[1]
        if re.search(r"(?m)^\s*(?!.*\bpolicy\b).*\b(drop|reject)\b", rules):
            return True
    return False

def firewall():
    pve = os.path.isdir("/etc/pve")
    if not is_root():
        return unknown("linux.firewall", AREA, "Firewall", "medium",
                       "reading firewall rules needs administrator rights.",
                       how_to_check="Run `sudo aegis check`, or `sudo nft list ruleset` / `sudo ufw status` yourself.")
    if pve and which("pve-firewall"):
        code, out = run(["pve-firewall", "status"])
        if code == 0 and "enabled" in out.lower() and "disabled" not in out.lower():
            return finding("linux.firewall", AREA, "Firewall", "medium", "pass", "Proxmox firewall is enabled and running.")
    if which("ufw"):
        code, out = run(["ufw", "status"])
        if code == 0 and "status: active" in out.lower():
            return finding("linux.firewall", AREA, "Firewall", "medium", "pass", "ufw firewall is active.")
    if which("nft"):
        code, out = run(["nft", "list", "ruleset"])
        if code == 0 and nft_blocks_input(out):
            return finding("linux.firewall", AREA, "Firewall", "medium", "pass",
                           "nftables blocks incoming traffic (an input chain drops or rejects).")
    if which("iptables"):
        code, out = run(["iptables", "-S", "INPUT"])
        if code == 0 and re.search(r"-P INPUT (DROP|REJECT)|-j (DROP|REJECT)", out):
            return finding("linux.firewall", AREA, "Firewall", "medium", "pass", "iptables rules that block traffic are loaded.")
    steps = (["Proxmox: Datacenter → Firewall → Options → Firewall: Yes. Add rules allowing your own network to "
              "port 8006 and 22 FIRST, or you can lock yourself out."] if pve else
             ["Debian/Ubuntu: `sudo apt install ufw`, then `sudo ufw allow from <your-network>/24 to any port 22`, "
              "then `sudo ufw enable`.", "Fedora/RHEL: `sudo systemctl enable --now firewalld`."])
    return finding("linux.firewall", AREA, "Firewall", "medium", "fail",
                   "No firewall that blocks incoming traffic was found.",
                   why="Without one, every service that listens on the network is reachable.",
                   steps=steps + ["Keep your current session open until you've checked you can still connect."],
                   verify="Run `sudo aegis check` again.", reversible=False)


# ---------------------------------------------------------------- kernel settings

SYSCTLS = [
    ("kernel.randomize_va_space", {"2"}, "2", "memory layout randomisation (makes exploits harder)"),
    ("net.ipv4.tcp_syncookies", {"1"}, "1", "protection against connection floods"),
    ("kernel.kptr_restrict", {"1", "2"}, "1", "hides kernel addresses from normal users"),
    ("kernel.dmesg_restrict", {"1"}, "1", "hides the kernel log from normal users"),
    ("fs.protected_symlinks", {"1"}, "1", "blocks a common file-link trick"),
    ("fs.protected_hardlinks", {"1"}, "1", "blocks a common file-link trick"),
    ("net.ipv4.conf.all.rp_filter", {"1", "2"}, "2", "drops spoofed network traffic"),
]


def in_container():
    if os.path.exists("/.dockerenv") or os.path.exists("/run/.containerenv"):
        return True
    env = read("/proc/1/environ") or ""
    return "container=" in env


def sysctls():
    weak, missing = [], []
    for key, ok, want, what in SYSCTLS:
        v = read("/proc/sys/" + key.replace(".", "/"))
        if v is None:
            missing.append(key)
            continue
        if v.strip() not in ok:
            weak.append("%s=%s (want %s: %s)" % (key, v.strip(), want, what))
    ctr = in_container()
    if len(missing) == len(SYSCTLS):
        return unknown("linux.sysctl", AREA, "Kernel safety settings", "low", "none of the settings could be read.",
                       how_to_check="`sysctl kernel.randomize_va_space net.ipv4.tcp_syncookies`")
    if not weak and missing:
        return unknown("linux.sysctl", AREA, "Kernel safety settings", "low",
                       "%d settings are safe, but %d could not be read: %s." % (
                           len(SYSCTLS) - len(missing), len(missing), ", ".join(missing)),
                       how_to_check="`sysctl %s`" % " ".join(missing))
    if not weak:
        return finding("linux.sysctl", AREA, "Kernel safety settings", "low", "pass",
                       "All %d checked settings are safe." % len(SYSCTLS))
    return finding("linux.sysctl", AREA, "Kernel safety settings", "low", "warn", "; ".join(weak),
                   why="These are free, low-risk protections built into Linux.",
                   steps=(["This is a container: these settings come from the HOST. Change them on the Proxmox/Docker host."]
                          if ctr else []) +
                         ["Create /etc/sysctl.d/90-aegis.conf with one `key = value` line for each item above.",
                          "Apply with `sudo sysctl --system`."],
                   verify="`sysctl <key>` shows the wanted value.")


# ---------------------------------------------------------------- updates

def updates():
    out = []
    if which("apt-get"):
        code_c, dump = run(["apt-config", "dump", "APT::Periodic::Unattended-Upgrade"])
        if code_c != 0:
            out.append(unknown("linux.autoupdate", AREA, "Automatic security updates", "high",
                               "apt's settings could not be read.",
                               how_to_check="`apt-config dump APT::Periodic::Unattended-Upgrade`"))
            return out
        m = re.search(r'APT::Periodic::Unattended-Upgrade\s+"(\d+)"', dump)
        auto = bool(m and m.group(1) != "0") and os.path.exists("/usr/bin/unattended-upgrade")
        if auto:  # the setting alone does nothing unless the daily job is scheduled
            c1, en = run(["systemctl", "is-enabled", "apt-daily-upgrade.timer"])
            c2, act = run(["systemctl", "is-active", "apt-daily-upgrade.timer"])
            if c1 is None and os.path.exists("/etc/cron.daily/apt-compat"):
                pass  # no systemd: Debian's cron job runs it
            elif not (en.strip() == "enabled" and act.strip() == "active"):
                auto = False
        pve = os.path.isdir("/etc/pve")
        out.append(finding(
            "linux.autoupdate", AREA, "Automatic security updates", "high", "pass" if auto else "fail",
            "unattended-upgrades is %s." % ("on" if auto else "not set up"),
            why="Most break-ins use flaws that already have a fix. Automatic security updates apply them for you.",
            steps=(["On a Proxmox host, schedule ProxSweep instead (it snapshots guests first): "
                    "https://github.com/AkuchiS/ProxSweep"] if pve else []) +
                  ["`sudo apt install unattended-upgrades`", "`sudo dpkg-reconfigure -plow unattended-upgrades` → Yes."],
            verify="`cat /etc/apt/apt.conf.d/20auto-upgrades` shows Unattended-Upgrade \"1\"."))
        code, sim = run(["apt-get", "-s", "-o", "Debug::NoLocking=1", "upgrade"], timeout=30)
        if code == 0:
            inst = [l for l in sim.splitlines() if l.startswith("Inst ")]
            sec = [l for l in inst if "security" in l.lower()]
            if inst:
                out.append(finding(
                    "linux.pending", AREA, "Updates waiting to be installed", "high" if sec else "medium", "warn",
                    "%d waiting, %d of them security fixes (from the last package list download)." % (len(inst), len(sec)),
                    why="Waiting security fixes are known holes.",
                    steps=["`sudo apt update && sudo apt full-upgrade` (on Proxmox: ProxSweep, which snapshots first)."],
                    verify="Run `aegis check` again: none waiting."))
            else:
                out.append(finding("linux.pending", AREA, "Updates waiting to be installed", "medium", "pass",
                                   "None waiting (according to the last package list download)."))
    elif which("dnf"):
        code, out_ = run(["systemctl", "is-enabled", "dnf-automatic-install.timer"])
        code2, out2 = run(["systemctl", "is-enabled", "dnf-automatic.timer"])
        conf = read("/etc/dnf/automatic.conf") or ""
        applies = re.search(r"(?im)^\s*apply_updates\s*=\s*(yes|true|1)\s*$", conf) is not None
        a1, act1 = run(["systemctl", "is-active", "dnf-automatic-install.timer"])
        a2, act2 = run(["systemctl", "is-active", "dnf-automatic.timer"])
        on = (code == 0 and out_.strip() == "enabled" and act1.strip() == "active") or \
             (code2 == 0 and out2.strip() == "enabled" and act2.strip() == "active" and applies)
        out.append(finding("linux.autoupdate", AREA, "Automatic security updates", "high", "pass" if on else "fail",
                           "dnf-automatic is %s." % ("on" if on else "off"),
                           why="Applies fixes for known flaws without you having to remember.",
                           steps=["`sudo dnf install dnf-automatic`", "`sudo systemctl enable --now dnf-automatic-install.timer`"],
                           verify="`systemctl is-enabled dnf-automatic-install.timer` says enabled."))
    else:
        out.append(unknown("linux.autoupdate", AREA, "Automatic security updates", "high",
                           "this system's package manager isn't supported yet.",
                           how_to_check="Check your distribution's guide for automatic security updates."))
    return out


# ---------------------------------------------------------------- sudo and docker

def sudo_nopasswd():
    files = ["/etc/sudoers"] + glob.glob("/etc/sudoers.d/*")
    texts = [(f, read(f)) for f in files if os.path.exists(f)]
    if not texts:
        return finding("linux.sudo", AREA, "Admin commands without a password", "medium", "pass", "No sudo set up.")
    if any(t is None for _, t in texts):
        return unknown("linux.sudo", AREA, "Admin commands without a password", "medium",
                       "the sudo rules need administrator rights to read.",
                       how_to_check="`sudo grep -r NOPASSWD /etc/sudoers /etc/sudoers.d`")
    broad = []
    for f, t in texts:
        for line in t.splitlines():
            s = line.strip()
            if s.startswith("#") or "NOPASSWD" not in s:
                continue
            if re.search(r"NOPASSWD:\s*ALL\b", s):
                broad.append("%s: %s" % (f, s))
    if broad:
        return finding("linux.sudo", AREA, "Admin commands without a password", "medium", "warn",
                       "; ".join(broad[:4]),
                       why="Anything running as that user — including a hijacked AI agent or script — gets full control.",
                       steps=["`sudo visudo -f <file>` and replace ALL with the exact commands that need it."],
                       verify="`sudo grep -r 'NOPASSWD: *ALL' /etc/sudoers /etc/sudoers.d` returns nothing.")
    return finding("linux.sudo", AREA, "Admin commands without a password", "medium", "pass",
                   "No 'run anything without a password' rules.")


def docker():
    sock = "/var/run/docker.sock"
    if not os.path.exists(sock):
        return []
    try:
        st = os.stat(sock)
    except OSError:
        return [unknown("linux.docker", AREA, "Docker control access", "medium", "the Docker socket could not be inspected.",
                        how_to_check="`ls -l /var/run/docker.sock` should show `srw-rw----` owned by root, group docker; "
                                     "`getent group docker` lists who can control Docker.")]
    if st.st_mode & 0o006:
        return [finding("linux.docker", AREA, "Docker control access", "critical", "fail",
                        "Every user on this machine can control Docker (socket mode %s)." % oct(st.st_mode & 0o777),
                        why="Controlling Docker is the same as being root.",
                        steps=["`sudo chmod 660 /var/run/docker.sock` and fix whatever set it open "
                               "(often a `chmod 666` in a setup guide)."],
                        verify="`ls -l /var/run/docker.sock` shows srw-rw----.")]
    members = set()
    if st.st_mode & 0o060:
        try:
            g = grp.getgrgid(st.st_gid)
            members.update(g.gr_mem)
            members.update(u.pw_name for u in pwd.getpwall() if u.pw_gid == st.st_gid)
        except KeyError:
            pass
    if st.st_uid != 0:
        try:
            members.add(pwd.getpwuid(st.st_uid).pw_name)  # the socket's owner controls Docker too
        except KeyError:
            members.add("uid %d" % st.st_uid)
    members.discard("root")
    if not members:
        return [finding("linux.docker", AREA, "Docker control access", "medium", "pass",
                        "Only administrators can control Docker.")]
    members = sorted(members)
    return [finding("linux.docker", AREA, "Docker control access", "medium", "warn",
                    "Users in the docker group: %s." % ", ".join(members),
                    why="Being in the docker group is the same as being root: any program those users run "
                        "(including AI agents) can take over the machine.",
                    steps=["Remove users who don't need it: `sudo gpasswd -d <user> docker`.",
                           "Consider rootless Docker or Podman for day-to-day use."],
                    verify="`getent group docker` lists only the users who need it.")]


def check(home, deep=False):
    out = []
    rel = read("/etc/os-release") or ""
    m = re.search(r'^PRETTY_NAME="?([^"\n]+)', rel, re.M)
    out.append(finding("linux.version", AREA, "System", "info", "info",
                       (m.group(1) if m else "Linux") + (" (Proxmox host)" if os.path.isdir("/etc/pve") else "") +
                       (" (inside a container)" if in_container() else "")))
    lst = listeners()
    if lst is None:
        out.append(unknown("net.ports", AREA, "Network ports others can reach", "medium", "/proc/net is not readable",
                           how_to_check="`sudo ss -tulpn` lists programs waiting for connections."))
    else:
        out += ports_finding(lst, "linux")
    out.append(firewall())
    out.append(sysctls())
    out += updates()
    out.append(sudo_nopasswd())
    out += docker()
    out += ssh_findings(None, "linux", lst)  # decided from the SSH port(s) actually configured
    out += home_findings(home, "linux", deep=deep)
    return out
