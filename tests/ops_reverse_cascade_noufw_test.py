import base64
import os
from pathlib import Path
import re
import subprocess
import sys
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"src/modules"),str(ROOT/"tests")]
import ops_bridge as b
import ops_reverse_cascade as c

ID="b"*32
EXIT_IP="132.243.223.75"
SPEC={"entryUuid":"e","exitUuid":"x","sourceHostUuid":"h","clientPort":24443,"bridgePort":24081,
      "tunnelPort":24004,"sshPort":24222,"mode":"reverse","remark":"r","squadUuids":[]}
SSH_COMMENT="rwx-bridge-"+ID+"-exit-tcp"
CLIENT_COMMENT="rwx-bridge-"+ID+"-entry"


class FakeRun(c.CascadeRemote):
    """Captures scripts; answers firewall_mode probes from a canned mode."""
    def __init__(self, mode="iptables", policy="ACCEPT", ufw_marker=False):
        self.scripts=[]; self.mode=mode; self.policy=policy; self.ufw_marker=ufw_marker
    def run(self, script, timeout=25):
        self.scripts.append(script)
        if "MODE:iptables" in script:
            if self.mode=="ufw": return "MODE:ufw\n"
            if self.mode=="ufw-unsupported": return "MODE:ufw-unsupported\n"
            return "POLICY:"+self.policy+"\nMODE:iptables\n"
        if "ufw show added" in script:
            return "1\n" if self.ufw_marker else "0\n"
        if "api.ipify.org" in script:
            return "8.8.8.8\n"
        return ""


class FirewallModeTests(unittest.TestCase):
    def test_modes(self):
        self.assertEqual(FakeRun("ufw").firewall_mode(),"ufw")
        self.assertEqual(FakeRun("iptables").firewall_mode(),"iptables")
        with self.assertRaises(b.BridgeError): FakeRun("iptables",policy="DROP").firewall_mode()
        with self.assertRaises(b.BridgeError): FakeRun("ufw-unsupported").firewall_mode()

    def test_exit_preflight_never_touches_ufw(self):
        r=FakeRun("iptables",policy="DROP")
        self.assertEqual(r.port_preflight(SPEC,"exit",ID),"8.8.8.8")
        joined="\n".join(r.scripts)
        self.assertNotIn("ufw",joined)
        self.assertIn("sport = :24081",joined)

    def test_entry_preflight_without_ufw_checks_ports_and_foreign_rules(self):
        r=FakeRun("iptables")
        self.assertEqual(r.port_preflight(SPEC,"entry",ID),"8.8.8.8")
        joined="\n".join(r.scripts)
        for port in (24443,24004,24222): self.assertIn("sport = :"+str(port),joined)
        self.assertIn("--dport 24222",joined)
        self.assertIn("rwx-cascade-"+ID+"-fw.service",joined)
        self.assertNotIn("ufw status verbose)\nstatus",joined)

    def test_entry_preflight_with_active_ufw_keeps_legacy_checks(self):
        r=FakeRun("ufw")
        calls=[]
        r.preflight=lambda port: calls.append(port) or "8.8.8.8"
        self.assertEqual(r.port_preflight(SPEC,"entry",ID),"8.8.8.8")
        self.assertEqual(calls,[24443,24004,24222])

    def test_ssh_rule_iptables_install_and_remove(self):
        r=FakeRun("iptables")
        r.firewall(24222,EXIT_IP,"tcp",SSH_COMMENT)
        install=r.scripts[-1]
        self.assertIn("systemctl enable rwx-cascade-"+ID+"-fw.service",install)
        self.assertIn("/usr/local/sbin/rwx-cascade-"+ID+"-fw.sh start",install)
        self.assertNotIn("ufw allow",install)
        blobs=re.findall(r"printf '%s' '([A-Za-z0-9+/=]+)' \| base64 -d",install)
        script=base64.b64decode(blobs[0]).decode()
        self.assertIn("-s \"$EXIT/32\" --dport \"$PORT\" -m comment --comment \"$COMMENT\" -j ACCEPT",script)
        self.assertIn("EXIT="+EXIT_IP,script)
        self.assertIn("PORT=24222",script)
        r.firewall(24222,EXIT_IP,"tcp",SSH_COMMENT,delete=True)
        remove=r.scripts[-1]
        self.assertIn("systemctl disable --now rwx-cascade-"+ID+"-fw.service",remove)
        self.assertIn("--comment "+SSH_COMMENT,remove)
        self.assertNotIn("ufw --force delete",remove)

    def test_ssh_rule_with_ufw_uses_legacy_ufw(self):
        r=FakeRun("ufw")
        r.firewall(24222,EXIT_IP,"tcp",SSH_COMMENT)
        self.assertIn("ufw allow from "+EXIT_IP+" to any port 24222 proto tcp comment "+SSH_COMMENT,r.scripts[-1])

    def test_client_port_without_ufw_is_noop(self):
        r=FakeRun("iptables")
        r.firewall(24443,"0.0.0.0/0","tcp",CLIENT_COMMENT)
        r.firewall(24443,"0.0.0.0/0","tcp",CLIENT_COMMENT,delete=True)
        joined="\n".join(r.scripts)
        self.assertNotIn("ufw allow",joined)
        self.assertNotIn("iptables -w 5 -I",joined)

    def test_generated_scripts_parse(self):
        for text in (c.cascade_fw_script(ID,SPEC,EXIT_IP),):
            res=subprocess.run(["sh","-n"],input=text,text=True,capture_output=True)
            self.assertEqual(res.returncode,0,res.stderr)
        r=FakeRun("iptables")
        r.port_preflight(SPEC,"entry",ID); r.port_preflight(SPEC,"exit",ID)
        r.firewall(24222,EXIT_IP,"tcp",SSH_COMMENT); r.firewall(24222,EXIT_IP,"tcp",SSH_COMMENT,delete=True)
        r.firewall_mode(); r.verify_removed([24222],[SSH_COMMENT,CLIENT_COMMENT],ident=ID,side="entry")
        for s in r.scripts:
            res=subprocess.run(["sh","-n"],input=s,text=True,capture_output=True)
            self.assertEqual(res.returncode,0,res.stderr+"\n"+s)

    def test_verify_removed_without_ufw_reports_leftover_marker(self):
        class Left(FakeRun):
            def run(self, script, timeout=25):
                out=super().run(script,timeout)
                if "MARKER_PRESENT" in script: return "MARKER_PRESENT:"+SSH_COMMENT+"\nVERIFY_DONE\n"
                return out
        v=Left("iptables").verify_removed([24222],[SSH_COMMENT],ident=ID,side="entry")
        self.assertFalse(v["firewallMarkersGone"]); self.assertFalse(v["allClean"])
        v=FakeRun("iptables").verify_removed([24222],[SSH_COMMENT],ident=ID,side="entry")
        self.assertTrue(v["firewallMarkersGone"])


def _netns_available():
    if os.geteuid()!=0: return False
    return subprocess.run(["sh","-c","command -v iptables >/dev/null && unshare -n true"],capture_output=True).returncode==0


@unittest.skipUnless(_netns_available(),"needs root, iptables and network namespaces")
class NetnsIptablesTests(unittest.TestCase):
    """Runs the real generated shell against iptables inside a fresh network namespace."""
    def sh(self, script):
        return subprocess.run(["unshare","-n","sh","-c",script],capture_output=True,text=True)

    def test_rules_restrict_only_ssh_port_and_are_removed_exactly(self):
        fw=c.cascade_fw_script(ID,SPEC,EXIT_IP)
        setup=("iptables -P INPUT ACCEPT; "
               "iptables -A INPUT -p tcp --dport 2222 -m comment --comment rwx-mgmt-drop -j DROP; "
               "cat > /tmp/rwx-cs-fw-test.sh <<'EOF'\n"+fw+"EOF\n")
        script=(setup+"sh /tmp/rwx-cs-fw-test.sh start && sh /tmp/rwx-cs-fw-test.sh start && iptables -S INPUT; "
                "echo ---; sh /tmp/rwx-cs-fw-test.sh stop && iptables -S INPUT; rm -f /tmp/rwx-cs-fw-test.sh")
        res=self.sh(script)
        self.assertEqual(res.returncode,0,res.stderr)
        started,stopped=res.stdout.split("---\n")
        rules=[l for l in started.splitlines() if SSH_COMMENT in l]
        self.assertEqual(len(rules),2,started)  # idempotent: second start does not duplicate
        lines=started.splitlines()
        self.assertIn("-s "+EXIT_IP+"/32",lines[1]); self.assertIn("ACCEPT",lines[1])
        self.assertIn("DROP",lines[2]); self.assertIn("--dport 24222",lines[2])
        self.assertNotIn(SSH_COMMENT,stopped)
        self.assertIn("rwx-mgmt-drop",stopped)


if __name__=="__main__": unittest.main()
