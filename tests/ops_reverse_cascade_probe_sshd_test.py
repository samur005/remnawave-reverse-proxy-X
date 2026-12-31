"""Regression: the ephemeral entry probe sshd must authenticate root on
OpenSSH 9.6 (Ubuntu 24.04).

OpenSSH honours PermitRootLogin forced-commands-only only when the accepted
authorized_keys entry itself carries command=. A ForceCommand in sshd_config
does not count: the monitor then refuses root and the unprivileged child,
which already accepted the login, sends MONITOR_REQ_KEYEXPORT (26) while the
monitor is still in pre-auth ("monitor_read: unsupported request: 26").
"""
import glob
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src" / "modules"))
import ops_reverse_cascade as rc

PUB = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGV/d4lJjo+qnbevwYHGx+LV7+f5uf7/Gg0nHzHxNjdS"
JUMP = "9.9.9.9"
ENTRY = "8.8.8.8"
LAB_PORT = 24229


class Recorder:
    def __init__(self):
        self.scripts = []
        self.ssh_port = 22

    def run(self, script, timeout=30):
        self.scripts.append(script)
        if "host_key.pub" in script and "sshd_config" in script:
            return PUB
        if "key.pub" in script:
            return PUB
        return "RWX_PROBE_OK"

    def firewall_mode(self):
        return "iptables"

    def tcp_probe(self, host, port, *, expect_ssh_banner=False):
        return {"ok": True, "detail": "ok"}

    def install_jump_key(self, comment, line):
        pass

    def remove_jump_key(self, comment):
        pass


def entry_script():
    re_, rx, rj = Recorder(), Recorder(), Recorder()
    _j2e, e2e = rc._e2e_jump_probe(
        re_, rx, rj, entry_ip=ENTRY, entry_ssh_port=22, cascade_ssh_port=24223,
        exit_egress="8.8.4.4",
        jump_info={"egressIp": JUMP, "sshPort": 22, "hostPublic": PUB},
    )
    assert e2e["ok"], e2e
    scripts = [s for s in re_.scripts if "sshd_config" in s and "RWX_PROBE_OK" in s]
    assert len(scripts) == 1, re_.scripts
    return scripts[0]


class ProbeConfigTest(unittest.TestCase):
    def test_probe_key_carries_forced_command(self):
        s = entry_script()
        self.assertIn('restrict,command="/bin/echo RWX_PROBE_OK"', s)
        self.assertIn('from="' + JUMP + '"', s)
        self.assertIn("PermitRootLogin forced-commands-only", s)
        self.assertIn("PasswordAuthentication no", s)
        self.assertIn("AllowTcpForwarding no", s)
        self.assertIn("PermitTTY no", s)
        self.assertIn("setsid sh -c 'sleep %d;" % rc.PROBE_SSHD_TTL, s)

    def test_real_cascade_sshd_does_not_log_in_as_root(self):
        cfg = rc.sshd_config("a" * 32, {"sshPort": 24222, "tunnelPort": 24004}, "8.8.4.4")
        self.assertIn("PermitRootLogin no", cfg)
        self.assertIn("AllowUsers rwxcs_", cfg)
        self.assertNotIn("forced-commands-only", cfg)


def _have_sshd():
    return os.geteuid() == 0 and os.path.exists("/usr/sbin/sshd") and shutil.which("ssh")


@unittest.skipUnless(_have_sshd(), "needs root and a real sshd")
class ProbeRealSshdTest(unittest.TestCase):
    def test_generated_probe_accepts_forced_command_login(self):
        self.assertEqual(glob.glob("/tmp/rwx-cascade-entry-probe-*"), [])
        script = entry_script()
        with tempfile.TemporaryDirectory(prefix="rwx-probe-test-") as tmp:
            key = os.path.join(tmp, "key")
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key], check=True)
            pub = " ".join(pathlib.Path(key + ".pub").read_text().split()[:2])
            self.assertIn(PUB, script)
            script = script.replace(PUB, pub)
            script = script.replace("ListenAddress 0.0.0.0", "ListenAddress 127.0.0.1")
            script = script.replace("24223", str(LAB_PORT))  # Port line and the ss listener check
            script = script.replace('from="' + JUMP + '"', 'from="127.0.0.1"')
            dirs = []
            try:
                r = subprocess.run(["sh", "-c", script], capture_output=True, text=True,
                                   timeout=30, stdin=subprocess.DEVNULL)
                self.assertEqual(r.returncode, 0, r.stderr)
                host_pub = " ".join(r.stdout.split()[:2])
                dirs = glob.glob("/tmp/rwx-cascade-entry-probe-*")
                self.assertEqual(len(dirs), 1, dirs)
                ak = pathlib.Path(dirs[0], "ak").read_text()
                self.assertIn('command="/bin/echo RWX_PROBE_OK"', ak)
                kh = os.path.join(tmp, "kh")
                with open(kh, "w") as f:
                    f.write("[127.0.0.1]:%d %s\n" % (LAB_PORT, host_pub))
                c = subprocess.run([
                    "ssh", "-F", "/dev/null", "-i", key, "-p", str(LAB_PORT),
                    "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
                    "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=" + kh,
                    "-o", "GlobalKnownHostsFile=/dev/null", "root@127.0.0.1",
                ], capture_output=True, text=True, timeout=20, stdin=subprocess.DEVNULL)
                self.assertEqual(c.returncode, 0, c.stderr)
                self.assertIn("RWX_PROBE_OK", c.stdout)
                log = subprocess.run(["sh", "-c", "true"], capture_output=True)
                del log
            finally:
                for d in glob.glob("/tmp/rwx-cascade-entry-probe-*"):
                    pidf = os.path.join(d, "sshd.pid")
                    if os.path.exists(pidf):
                        try:
                            os.kill(int(pathlib.Path(pidf).read_text().strip()), 15)
                        except (OSError, ValueError):
                            pass
                    shutil.rmtree(d, ignore_errors=True)

    def test_real_cascade_server_accepts_tunnel_user_on_this_openssh(self):
        ident = "b" * 32
        p = rc._paths(ident)
        with tempfile.TemporaryDirectory(prefix="rwx-real-test-", dir="/var/lib") as tmp:
            os.chmod(tmp, 0o711)  # production: chmod 0711 on the cascade dir
            user = p["user"]
            subprocess.run(["useradd", "-M", "-s", "/usr/sbin/nologin", user], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                host = os.path.join(tmp, "host_key")  # matches sshd_config path suffix
                key = os.path.join(tmp, "client_key")
                for f in (host, key):
                    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", f], check=True)
                spec = {"sshPort": LAB_PORT + 1, "tunnelPort": 24099}
                cfg = rc.sshd_config(ident, spec, "8.8.4.4")
                cfg = cfg.replace(p["dir"] + "/", tmp + "/")
                cfg = cfg.replace("@8.8.4.4", "@127.0.0.1")  # keep UsePAM yes as in production
                with open(tmp + "/authorized_keys", "w") as f:
                    f.write(rc.authorized_key(pathlib.Path(key + ".pub").read_text(), spec, "8.8.4.4").replace('from="8.8.4.4"', 'from="127.0.0.1"'))
                with open(tmp + "/sshd_config", "w") as f:
                    f.write(cfg)
                subprocess.run(["/usr/sbin/sshd", "-t", "-f", tmp + "/sshd_config"], check=True)
                subprocess.run(["/usr/sbin/sshd", "-f", tmp + "/sshd_config"], check=True)
                try:
                    kh = tmp + "/kh"
                    with open(kh, "w") as f:
                        f.write("[127.0.0.1]:%d %s\n" % (spec["sshPort"], " ".join(pathlib.Path(host + ".pub").read_text().split()[:2])))
                    c = subprocess.run([
                        "ssh", "-F", "/dev/null", "-N", "-i", key, "-p", str(spec["sshPort"]),
                        "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
                        "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=" + kh,
                        "-o", "GlobalKnownHostsFile=/dev/null", "-o", "ExitOnForwardFailure=yes",
                        "-R", "127.0.0.1:%d:127.0.0.1:9" % spec["tunnelPort"],
                        "%s@127.0.0.1" % user,
                    ], capture_output=True, text=True, timeout=6, stdin=subprocess.DEVNULL)
                    # -N keeps the session open; timeout means the login and reverse forward succeeded.
                    self.fail("reverse tunnel session ended early: %s %s" % (c.returncode, c.stderr))
                except subprocess.TimeoutExpired:
                    pass
                finally:
                    if os.path.exists(tmp + "/sshd.pid"):
                        os.kill(int(pathlib.Path(tmp + "/sshd.pid").read_text().strip()), 15)
            finally:
                subprocess.run(["userdel", user], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


if __name__ == "__main__":
    unittest.main()
