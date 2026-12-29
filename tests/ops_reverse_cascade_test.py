import copy
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import subprocess
import uuid
import base64

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"r11-release/host/src/modules"),str(ROOT/"r11-release/host/tests")]
import ops_bridge as b
from ops_bridge_test import FakePanel,E,X,EP,XP,EI,XI,H,S1,S2
import ops_reverse_cascade as c

ID="a"*32
KEY="ssh-ed25519 "+base64.b64encode(b"\0\0\0\x0bssh-ed25519\0\0\0\x20"+b"\x80"*32).decode()
SPEC={"entryUuid":E,"exitUuid":X,"sourceHostUuid":H,"clientPort":9443,"bridgePort":18001,
      "tunnelPort":20022,"sshPort":21001,"mode":"reverse","remark":"Russia → Finland",
      "squadUuids":[S1,S2]}


class RemoteFixture:
    def __init__(self):
        self.rules=set();self.services=set();self.calls=[];self.fail=None
    def mark(self,tag):
        self.calls.append(tag)
        if self.fail==tag: self.fail=None;raise b.BridgeError("simulated failure")
    def factory(self,address,configured_address=None):
        f=self
        class R:
            def port_preflight(self,spec,side,id): return address
            def firewall(self,port,source,proto,comment,delete=False):
                k=(address,port,source,proto,comment)
                if delete: f.rules.discard(k)
                else: f.rules.add(k)
                f.mark("firewall-"+str(delete))
            def validate_config(self,config): f.mark("validate-config")
            def create_exit_key(self,id):
                f.services.add((address,id,"key"));f.mark("key");return KEY
            def prepare_entry(self,id,spec,source_ip,public):
                assert public==KEY and source_ip=="9.9.9.9"
                f.services.add((address,id,"entry"));f.mark("entry");return KEY
            def start_entry(self,id,spec): f.mark("entry-start")
            def start_exit(self,id,spec,entry_ip,host):
                assert entry_ip=="8.8.8.8" and host==KEY
                f.services.add((address,id,"client"));f.mark("client-start")
            def verify_entry(self,id,spec): f.mark("verify-entry")
            def verify_exit(self,id,spec): f.mark("verify-exit")
            def cleanup(self,id,side,spec,entry_ip=None):
                f.services={v for v in f.services if v[:2]!=(address,id)}
                f.mark("cleanup-"+side)
            def probe(self,outbound,expected):
                assert expected=="9.9.9.9"
                if address=="8.8.8.8":
                    server=outbound["settings"]["vnext"][0]
                    assert server["address"]=="127.0.0.1" and server["port"]==SPEC["tunnelPort"]
                    f.mark("tunnel-probe")
                else:
                    assert outbound["settings"]["vnext"][0]["address"]=="8.8.8.8"
                    f.mark("subscription-probe")
        return R()


class Tests(unittest.TestCase):
    def setUp(self):
        self.p=FakePanel();self.rem=RemoteFixture()
        self.tmp=tempfile.TemporaryDirectory();self.dir=Path(self.tmp.name)
        self.old=self.p.state();self.backup=lambda: {"status":"ok","pgRestoreList":True,"backup":{"id":"fixture"}}
        self.wait=patch.object(b,"wait_probe",lambda fn,msg,attempts=4:fn());self.wait.start()
    def tearDown(self):
        self.wait.stop();self.tmp.cleanup()
    def call(self,op,payload):
        return c.dispatch("tunnels.cascade."+op,payload,directory=self.dir,
                          panel_factory=lambda:self.p,remote_factory=self.rem.factory,
                          backup_create=self.backup,experimental=True)
    def create(self):
        p=self.call("plan",SPEC)
        self.assertEqual(p["status"],"ok",p)
        self.assertEqual(self.p.state(),self.old)
        self.assertFalse(self.rem.services);self.assertFalse(self.rem.rules)
        return self.call("apply",{"planId":p["planId"]})
    def test_feature_gate(self):
        self.assertEqual(c.SUPPORTED,c.ACTIONS)
        with self.assertRaises(ValueError):c.dispatch("tunnels.cascade.catalog",{})
    def test_strict_input(self):
        for v in ({"mode":"direct"},{"bridgePort":9443},{"clientPort":2222},{"sshPort":9443},{"tunnelPort":9443},{"sshPort":"1234"},{"entryUuid":X},{"cmd":"not allowed"}):
            with self.assertRaises((ValueError,c.BridgeError)):
                c.validate_spec({**SPEC,**v})
    def test_plan_reject_existing_profile_port(self):
        with self.assertRaises(c.BridgeError):
            c.snapshot(self.p,{**SPEC,"sshPort":443})
    def test_all_old_objects_preserved_and_loopback(self):
        snap=c.snapshot(self.p,SPEC);names=c.cascade_names(ID)
        e=c.build_entry_config(snap,SPEC,names,str(uuid.UUID(int=42)))
        x=c.build_exit_config(snap,SPEC,names)
        for actual,previous,new_tag in ((e,snap["entryProfile"]["config"],names["entryTag"]),(x,snap["exitProfile"]["config"],names["exitTag"])):
            self.assertEqual(actual["inbounds"][:-1],previous["inbounds"])
            self.assertEqual([r for r in actual["routing"]["rules"] if r.get("inboundTag")!=[new_tag]],previous["routing"]["rules"])
        self.assertEqual(x["inbounds"][-1]["listen"],"127.0.0.1")
        self.assertEqual(x["inbounds"][-1]["protocol"],"vless")
        self.assertEqual(e["outbounds"][:-1],snap["entryProfile"]["config"]["outbounds"])
        self.assertEqual(e["outbounds"][-1]["settings"]["vnext"][0]["address"],"127.0.0.1")
        self.assertEqual(e["outbounds"][-1]["settings"]["vnext"][0]["port"],20022)
        self.assertEqual(e["routing"]["rules"][-1],snap["entryProfile"]["config"]["routing"]["rules"][-1])
    def test_success_and_visibility(self):
        r=self.create()
        self.assertEqual(r["status"],"ok",r)
        self.assertTrue(r["tunnelProbe"] and r["vlessProbe"])
        self.assertEqual(self.p.hs[H],self.old[2][H])
        self.assertEqual(len(self.p.us),1)
        self.assertEqual(len(self.rem.rules),2)
        self.assertTrue(all(v[0]=="8.8.8.8" for v in self.rem.rules))
        self.assertIn(("8.8.8.8",21001,"9.9.9.9","tcp","rwx-bridge-"+r["operationId"]+"-exit-tcp"),self.rem.rules)
        h=self.p.hs[r["hostUuid"]]
        self.assertFalse(h["isDisabled"]);self.assertFalse(h["isHidden"])
        self.assertEqual(h["internalSquads"],{"mode":"ALLOW_ONLY","squads":[S1,S2]})
        # Actual CreateInternalSquadCommand max length is 30. The probe
        # squad is cleaned by apply, so inspect POST payloads.
        self.assertTrue(all(len(body["name"])<=30 for method,path,body in self.p.calls
                            if method=="POST" and path=="internal-squads"))
        self.assertEqual(self.rem.calls.count("subscription-probe"),1)
        self.assertEqual(self.rem.calls.count("tunnel-probe"),2)
        status=self.call("status",{"operationId":r["operationId"]})
        self.assertTrue(status["tunnelHealthy"] and status["hostPublished"])
        self.assertEqual(status["checkScope"],"listener_service_only")
        cat=self.call("catalog",{})
        self.assertEqual(len(cat["managedCascades"]),1)
        self.assertNotIn(r["hostUuid"],[h["uuid"] for n in cat["nodes"] for h in n["sources"]])
    def test_failures_roll_back(self):
        for fail in ("validate-config","key","entry","entry-start","firewall-False","client-start","verify-entry","verify-exit","tunnel-probe","subscription-probe"):
            with self.subTest(fail=fail):
                self.p=FakePanel();self.rem=RemoteFixture();self.rem.fail=fail
                self.old=self.p.state()
                r=self.create()
                self.assertEqual(r["rollback"],"complete",r)
                self.assertEqual(self.p.state(),self.old)
                self.assertFalse(self.rem.rules);self.assertFalse(self.rem.services)
    def test_verified_backup_mandatory(self):
        self.backup=lambda:{"status":"error"}
        r=self.create()
        self.assertEqual(r["rollback"],"complete")
        self.assertEqual(self.p.state(),self.old)
        self.assertFalse(self.rem.services)
    def test_lost_publish_rolls_back(self):
        self.p.fail_publish=True
        r=self.create();self.assertEqual(r["rollback"],"complete",r)
        self.assertEqual(self.p.state(),self.old);self.assertFalse(self.rem.services)
    def test_profile_changed_no_overwrite(self):
        self.p.concurrent=True
        r=self.create()
        self.assertEqual(r["rollback"],"manual_required",r)
        self.assertEqual(self.p.ps[XP]["config"]["log"]["loglevel"],"debug")
        self.assertEqual(self.p.hs[H],self.old[2][H])
    def test_plan_single_use_and_stale(self):
        p=self.call("plan",SPEC)
        self.p.ps[EP]["config"]["log"]["loglevel"]="debug"
        r=self.call("apply",{"planId":p["planId"]})
        self.assertEqual(r["status"],"error")
        self.assertEqual(self.call("apply",{"planId":p["planId"]})["status"],"error")
        self.assertFalse(self.rem.services)
    def test_ssh_security_contract(self):
        conf=c.sshd_config(ID,SPEC,"9.9.9.9")
        for value in ("AllowTcpForwarding remote","PermitListen 127.0.0.1:20022","PermitOpen none",
                      "GatewayPorts no","PermitRootLogin no","MaxSessions 0","PasswordAuthentication no",
                      "AllowStreamLocalForwarding no","AllowAgentForwarding no"):
            self.assertIn(value+"\n",conf)
        key=c.authorized_key(KEY,SPEC,"9.9.9.9")
        self.assertIn('restrict,port-forwarding,from="9.9.9.9",permitlisten="127.0.0.1:20022"',key)
        client=c.client_unit(ID,SPEC,"8.8.8.8")
        for value in ("-F /dev/null","StrictHostKeyChecking=yes","ExitOnForwardFailure=yes",
                      "-R 127.0.0.1:20022:127.0.0.1:18001","Restart=always","IdentityAgent=none"):
            self.assertIn(value,client)
        self.assertIn("[8.8.8.8]:21001 "+KEY,c.known_hosts(KEY,SPEC,"8.8.8.8"))
        self.assertLessEqual(len(c._paths(ID)["user"]),32)
        with self.assertRaises(b.BridgeError):c.authorized_key("command=\"evil\" "+KEY,SPEC,"9.9.9.9")
    def test_generated_remote_scripts_parse(self):
        # No SSH; collect concrete scripts and exercise shell syntax only.
        class Capture(c.CascadeRemote):
            def __init__(self):self.scripts=[]
            def run(self,script,timeout=25):
                self.scripts.append(script);return KEY
        cap=Capture()
        cap.validate_config({"log":{}});cap.create_exit_key(ID);cap.prepare_entry(ID,SPEC,"9.9.9.9",KEY)
        cap.start_entry(ID,SPEC);cap.start_exit(ID,SPEC,"8.8.8.8",KEY)
        cap.verify_entry(ID,SPEC);cap.verify_exit(ID,SPEC)
        cap.cleanup(ID,"entry",SPEC,entry_ip="8.8.8.8");cap.cleanup(ID,"exit",SPEC,entry_ip="8.8.8.8")
        for script in cap.scripts:
            r=subprocess.run(["sh","-n"],input=script,text=True,capture_output=True)
            self.assertEqual(r.returncode,0,r.stderr)
            # Never modify primary sshd config or user's authorization.
            self.assertNotIn("/etc/ssh/sshd_config",script)
            self.assertNotIn("systemctl restart ssh",script)
            self.assertNotIn("/root/.ssh",script)

    @unittest.skipUnless(Path("/usr/sbin/sshd").is_file() and Path("/usr/bin/ssh-keygen").is_file(),"local openssh-server unavailable")
    def test_real_openssh_parse_and_effective_restrictions(self):
        # Runs syntax/effective-config checks, does not launch a daemon.
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);key=root/"host_key"
            subprocess.run(["ssh-keygen","-q","-t","ed25519","-N","","-f",str(key)],check=True)
            conf=c.sshd_config(ID,SPEC,"9.9.9.9").replace(c._paths(ID)["dir"],d)
            path=root/"sshd_config";path.write_text(conf)
            check=subprocess.run(["/usr/sbin/sshd","-t","-f",str(path)],capture_output=True,text=True)
            self.assertEqual(check.returncode,0,check.stderr)
            check=subprocess.run(["/usr/sbin/sshd","-T","-f",str(path)],capture_output=True,text=True)
            self.assertEqual(check.returncode,0,check.stderr)
            effective=set(check.stdout.splitlines())
            self.assertTrue({"allowtcpforwarding remote","permitlisten 127.0.0.1:20022",
                "permitopen none","gatewayports no","maxsessions 0","permitrootlogin no",
                "passwordauthentication no","authenticationmethods publickey","allowstreamlocalforwarding no"}<=effective)


if __name__=="__main__":unittest.main()
