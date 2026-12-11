import os
import tempfile
import unittest
from unittest import mock

from aegis.host import common, linux, macos

NETSTAT = """Active Internet connections (including servers)
Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)
tcp4       0      0  *.22                   *.*                    LISTEN
tcp4       0      0  127.0.0.1.631          *.*                    LISTEN
tcp6       0      0  ::1.631                *.*                    LISTEN
tcp4       0      0  10.0.0.5.8080          *.*                    LISTEN
tcp4       0      0  10.0.0.5.51000         1.2.3.4.443            ESTABLISHED
"""

LSOF = """COMMAND   PID USER   FD   TYPE DEVICE SIZE/OFF NODE NAME
ollama    123 me     3u  IPv4 0x1      0t0  TCP *:11434 (LISTEN)
python    456 me     4u  IPv4 0x2      0t0  TCP 127.0.0.1:8000 (LISTEN)
"""

PROC_TCP = """  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1
   1: 0100007F:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2 1
   2: 0100007F:0CEB 0100007F:9C40 01 00000000:00000000 00:00000000 00000000     0        0 3 1
"""
PROC_TCP6 = """  sl  local_address                         remote_address                        st
   0: 00000000000000000000000000000000:1F90 00000000000000000000000000000000:0000 0A 0
   1: 00000000000000000000000001000000:1F91 00000000000000000000000000000000:0000 0A 0
"""


class TestParsers(unittest.TestCase):
    def test_netstat(self):
        self.assertEqual(macos.parse_netstat_listeners(NETSTAT),
                         [("*", 22), ("127.0.0.1", 631), ("::1", 631), ("10.0.0.5", 8080)])

    def test_lsof(self):
        self.assertEqual(macos.parse_lsof_listeners(LSOF), [("*", 11434), ("127.0.0.1", 8000)])

    def test_proc_net(self):
        self.assertEqual(linux.parse_proc_net(PROC_TCP), [("0.0.0.0", 22), ("127.0.0.1", 3306)])
        self.assertEqual(linux.parse_proc_net(PROC_TCP6), [("::", 8080), ("::1", 8081)])

    def test_reachable_ports(self):
        fs = common.ports_finding(macos.parse_netstat_listeners(NETSTAT), "macos")
        ids = {f["id"] for f in fs}
        self.assertIn("net.port.22", ids)
        self.assertIn("net.ports.other", ids)  # 8080 on a LAN address is reachable
        self.assertFalse(any("631" in f["detail"] for f in fs))  # loopback only

    def test_empty_netstat_is_not_a_pass(self):
        with mock.patch.object(macos, "run", side_effect=[(0, ""), (1, "")]):
            lst, note = macos._listeners()
        self.assertIsNone(lst)
        self.assertTrue(note)


class TestSSH(unittest.TestCase):
    def ssh(self, text):
        with mock.patch.object(common, "run", return_value=(0, text)):
            return {f["id"]: f["status"] for f in common.ssh_findings(True, "linux")}

    def test_password_on(self):
        r = self.ssh("permitrootlogin prohibit-password\npasswordauthentication yes\nusepam yes\n"
                     "kbdinteractiveauthentication no\npermitemptypasswords no\n")
        self.assertEqual(r["ssh.password"], "fail")
        self.assertEqual(r["ssh.root"], "pass")

    def test_keyboard_interactive_with_pam_counts_as_password(self):
        r = self.ssh("permitrootlogin no\npasswordauthentication no\nusepam yes\nkbdinteractiveauthentication yes\n")
        self.assertEqual(r["ssh.password"], "fail")

    def test_hardened(self):
        r = self.ssh("permitrootlogin no\npasswordauthentication no\nusepam yes\nkbdinteractiveauthentication no\n")
        self.assertEqual(r["ssh.password"], "pass")
        self.assertEqual(r["ssh.root"], "pass")

    def test_root_yes(self):
        r = self.ssh("permitrootlogin yes\npasswordauthentication no\nkbdinteractiveauthentication no\n")
        self.assertEqual(r["ssh.root"], "fail")

    def test_unreadable_is_unknown(self):
        with mock.patch.object(common, "run", return_value=(255, "permission denied")), \
                mock.patch.object(common.os.path, "exists", return_value=True):
            fs = common.ssh_findings(True, "linux")
        self.assertEqual(fs[0]["status"], "unknown")


class TestHomeScan(unittest.TestCase):
    def test_scan_finds_keys_respects_privacy_and_skips_lockfiles(self):
        with tempfile.TemporaryDirectory() as home:
            os.chmod(home, 0o755)
            os.makedirs(os.path.join(home, "proj", ".git"))
            os.makedirs(os.path.join(home, "private"), mode=0o700)
            os.chmod(os.path.join(home, "private"), 0o700)
            key = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
            for rel, mode in (("proj/settings.py", 0o644), ("notes.txt", 0o644),
                              ("private/conf.json", 0o644), (".env", 0o644), (".env.lock", 0o644)):
                p = os.path.join(home, rel)
                with open(p, "w") as fh:
                    fh.write("token: " + key + "\n" if not rel.endswith(".lock") else "")
                os.chmod(p, mode)
            fs = {f["id"]: f for f in common.home_findings(home, "linux")}
            self.assertIn("files.keys.git", fs)
            self.assertIn("notes.txt", fs["files.keys.open"]["detail"])
            self.assertIn("private", fs["files.keys.private"]["detail"])  # 644 file inside a 700 folder
            self.assertEqual(fs["files.keyperms"]["status"], "fail")  # .env readable by others
            self.assertNotIn(".env.lock", fs["files.keyperms"]["detail"])
            for f in fs.values():
                self.assertNotIn(key, f["detail"])  # never prints the key


if __name__ == "__main__":
    unittest.main()
