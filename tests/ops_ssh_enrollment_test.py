import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"src/modules"))
import ops_bridge as bridge
import ops_daemon as daemon
import ops_ssh_enrollment as ssh

NODE_UUID="11111111-2222-4333-8444-555555555555"
NODE={"uuid":NODE_UUID,"name":"New node","address":"8.8.8.8"}
IP="8.8.8.8"

class EnrollmentTest(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.root=Path(self.temp.name)
        self.old=patch.object(bridge,"RR_DIR",self.root/"rr")
        self.old.start()
        self.key=self.root/"test-host"
        result=subprocess.run(["ssh-keygen","-q","-t","ed25519","-N","","-f",str(self.key)],check=True)
        self.blob=self.key.with_suffix(".pub").read_text().split()[1]
        self.fp=subprocess.check_output(["ssh-keygen","-lf",str(self.key)+".pub"],text=True).split()[1]
        self.args={"nodeUuid":NODE_UUID,"port":22,"resolvedIpv4":IP,"fingerprint":self.fp,"method":"password","credential":"not-a-real-password"}
    def tearDown(self):
        self.old.stop()
        self.temp.cleanup()
    def test_fingerprint_matches_openssh(self):
        self.assertEqual(ssh.ed_key(self.blob),(self.blob,self.fp))
        with self.assertRaises(ssh.EnrollmentError): ssh.ed_key("YWJjZA==")
        with patch.object(ssh,"process",return_value=(0,f"{IP} ssh-ed25519 {self.blob}\n".encode())):
            self.assertEqual(ssh.scan_host(IP,22),(self.blob,self.fp))
        with patch.object(ssh,"process",return_value=(0,f"1.1.1.1 ssh-ed25519 {self.blob}\n".encode())):
            with self.assertRaises(ssh.EnrollmentError): ssh.scan_host(IP,22)
    def test_input_bound_to_registered_node_strict(self):
        self.assertEqual(ssh.parse_payload("ssh.enrollment.apply",self.args),self.args)
        for extra in ({"host":"1.1.1.1"},{"port":True},{"resolvedIpv4":"127.0.0.1"},{"fingerprint":"bad"},{"credential":"x\ny"},{"method":"publickey"},{"nodeUuid":"bad"}):
            with self.subTest(extra=extra),self.assertRaises(ValueError):
                ssh.parse_payload("ssh.enrollment.apply",{**self.args,**extra})
        with self.assertRaises(ValueError): ssh.parse_payload("ssh.enrollment.status",{"nodeUuid":NODE_UUID,"credential":"secret"})
        with patch.object(ssh,"scan_host") as scan,patch.object(ssh,"run_script") as script:
            with self.assertRaises(ssh.EnrollmentError): ssh.apply(NODE,"1.1.1.1",self.args)
            scan.assert_not_called(); script.assert_not_called()
    def test_wrong_fingerprint_never_uses_credential(self):
        with patch.object(ssh,"scan_host",return_value=(self.blob,"SHA256:"+"a"*43)),patch.object(ssh,"run_script") as script:
            with self.assertRaises(ssh.EnrollmentError): ssh.apply(NODE,IP,self.args)
            script.assert_not_called()
            self.assertFalse((bridge.RR_DIR/"ssh").exists())
    def test_known_hosts_never_replaces_existing_pin(self):
        known=ssh.known_file()
        ssh.secure_directory(known.parent)
        ssh.save_known(IP,22,self.blob,known)
        original=known.read_bytes()
        ssh.save_known(IP,22,self.blob,known)
        self.assertEqual(original,known.read_bytes())
        other=self.root/"other"
        subprocess.run(["ssh-keygen","-q","-t","ed25519","-N","","-f",str(other)],check=True)
        blob=Path(str(other)+".pub").read_text().split()[1]
        with self.assertRaises(ssh.EnrollmentError): ssh.save_known(IP,22,blob,known)
        self.assertEqual(original,known.read_bytes())
        (known.parent/"symlink").symlink_to(self.root/"missing")
        with self.assertRaises((OSError,ssh.EnrollmentError)):
            ssh.save_known(IP,22,self.blob,known.parent/"symlink")
    def test_private_key_held_in_anonymous_memory(self):
        before=set(self.root.iterdir())
        with ssh.credentials("key",self.key.read_text(),self.root) as (params,env):
            self.assertEqual(env,{})
            self.assertEqual(set(self.root.iterdir()),before)
            result=subprocess.check_output(["ssh-keygen","-y","-f",params[1]],stderr=subprocess.DEVNULL,text=True)
            self.assertEqual(result.split()[1],self.blob)
            self.assertEqual(os.stat(params[1]).st_mode&0o777,0o600)
        self.assertFalse(Path(params[1]).exists())
    def test_password_askpass_program_has_no_secret(self):
        with ssh.credentials("password","not-a-real-password",self.root) as (params,env):
            path=Path(env["SSH_ASKPASS"])
            self.assertNotIn("not-a-real-password",path.read_text())
            self.assertNotIn("not-a-real-password"," ".join(params))
            self.assertEqual(subprocess.check_output([str(path)],env=env,text=True),"not-a-real-password\n")
    def test_enrollment_persist_and_strict_bridge_use(self):
        scripts=[]
        def fake_run(ip,port,known,options,script,env=None):
            scripts.append((ip,port,known.read_text(),options,script,env))
            return (0,b"RWX_KEY_INSTALLED\n") if "RWX_KEY_INSTALLED" in script else (0,b"ok\n")
        with patch.object(ssh,"scan_host",return_value=(self.blob,self.fp)),patch.object(ssh,"resolved_node",return_value=(NODE,IP)),patch.object(ssh,"run_script",side_effect=fake_run):
            result=ssh.apply(NODE,IP,self.args)
        self.assertTrue(result["verified"])
        self.assertNotIn(self.args["credential"],str(result))
        self.assertEqual(len(scripts),2)
        self.assertEqual(scripts[0][0],IP)
        self.assertIn('restrict,port-forwarding,permitopen="127.0.0.1:2222",from=',scripts[0][4])
        self.assertIn("RWX_BOOTSTRAP_PASSWORD",scripts[0][5])
        self.assertIsNone(scripts[1][5])
        self.assertNotIn(self.args["credential"]," ".join(scripts[0][3]))
        targets=bridge.enrolled_targets(IP,NODE["address"])
        self.assertEqual(len(targets),1)
        key=Path(targets[0]["key"])
        self.assertEqual(key.stat().st_mode&0o777,0o600)
        self.assertEqual((bridge.RR_DIR/"remote-exec"/(IP+"_22.target")).stat().st_mode&0o777,0o600)
        remote=bridge.Remote(IP,NODE["address"])
        self.assertIn("StrictHostKeyChecking=yes",remote.argv)
        self.assertIn("GlobalKnownHostsFile=/dev/null",remote.argv)
        self.assertIn("HostKeyAlgorithms=ssh-ed25519",remote.argv)
        self.assertEqual(remote.argv[-1],"root@"+IP)
        with patch.object(ssh,"scan_host") as scan,patch.object(bridge.Remote,"run",return_value="ok"):
            self.assertTrue(ssh.apply(NODE,IP,self.args)["verified"])
            scan.assert_not_called()
    def test_existing_baget_enrolled_key_is_recognized_without_overwrite(self):
        directory=bridge.RR_DIR/"ssh";ssh.secure_directory(directory)
        key=directory/("rwx-bridge-"+IP)
        key.write_bytes(self.key.read_bytes());os.chmod(key,0o600)
        ssh.save_known(IP,22,self.blob,ssh.known_file())
        ssh.persist_target(NODE,IP,22,key)
        target=bridge.RR_DIR/"remote-exec"/(IP+"_22.target")
        before=(target.read_bytes(),key.read_bytes(),ssh.known_file().read_bytes())
        self.assertIn("HostKeyAlgorithms=ssh-ed25519",bridge.Remote(IP,NODE["address"]).argv)
        with patch.object(bridge.Remote,"run",return_value="ok"),patch.object(ssh,"scan_host") as scan,patch.object(ssh,"run_script") as script:
            result=ssh.apply(NODE,IP,self.args)
            self.assertTrue(result["verified"]);scan.assert_not_called();script.assert_not_called()
        self.assertEqual(before,(target.read_bytes(),key.read_bytes(),ssh.known_file().read_bytes()))
    def test_failed_probe_rolls_back_own_key_only(self):
        scripts=[]
        def fake_run(ip,port,known,options,script,env=None):
            scripts.append(script)
            if "RWX_KEY_INSTALLED" in script: return 0,b"RWX_KEY_INSTALLED\n"
            if "RWX_KEY_REMOVED" in script: return 0,b"RWX_KEY_REMOVED\n"
            return 255,b""
        with patch.object(ssh,"scan_host",return_value=(self.blob,self.fp)),patch.object(ssh,"resolved_node",return_value=(NODE,IP)),patch.object(ssh,"run_script",side_effect=fake_run):
            with self.assertRaises(ssh.EnrollmentError): ssh.apply(NODE,IP,self.args)
        self.assertEqual(len(scripts),3)
        self.assertIn("RWX_KEY_REMOVED",scripts[-1])
        self.assertFalse(bridge.enrolled_targets(IP,NODE["address"]))
        self.assertFalse(list((bridge.RR_DIR/"ssh").glob("remnawave-bridge-*")))
    def test_remote_shell_preserves_unrelated_key(self):
        # Use the exact production script logic, substituting only the root
        # directory/UID check for an isolated non-root test directory.
        marker="remnawave-bridge-"+"b"*24
        pub="ssh-ed25519 "+self.blob+" "+marker
        remote=self.root/"remote-ssh"; remote.mkdir(mode=0o700)
        auth=remote/"authorized_keys"
        auth.write_text("ssh-rsa existing-other-key admin\n")
        os.chmod(auth,0o600)
        def run(script):
            script=script.replace("/root/.ssh",str(remote)).replace('[ "$(id -u)" = 0 ]','[ "$(id -u)" = "'+str(os.getuid())+'" ]').replace('[ "$(stat -c %u "$dir")" = 0 ]','[ "$(stat -c %u "$dir")" = "'+str(os.getuid())+'" ]').replace('[ "$(stat -c %u "$file")" = 0 ]','[ "$(stat -c %u "$file")" = "'+str(os.getuid())+'" ]')
            out=subprocess.run(["sh","-s"],input=script,text=True,capture_output=True,env={**os.environ,"SSH_CONNECTION":"9.9.9.9 33333 8.8.8.8 22"})
            self.assertEqual(out.returncode,0,out.stderr)
            return out.stdout.strip()
        self.assertEqual(run(ssh.install_script(pub,marker)),"RWX_KEY_INSTALLED")
        first=auth.read_text()
        self.assertIn('restrict,port-forwarding,permitopen="127.0.0.1:2222",from="9.9.9.9" '+pub,first)
        self.assertEqual(run(ssh.install_script(pub,marker)),"RWX_KEY_INSTALLED")
        self.assertEqual(first,auth.read_text())
        self.assertEqual((remote/("authorized_keys.rwx-backup."+marker)).read_text(),"ssh-rsa existing-other-key admin\n")
        with auth.open("a") as f: f.write("ssh-ed25519 unrelated-new-key other\n")
        self.assertEqual(run(ssh.remove_script(pub,marker)),"RWX_KEY_REMOVED")
        self.assertIn("existing-other-key",auth.read_text())
        self.assertIn("unrelated-new-key",auth.read_text())
        self.assertNotIn(marker,auth.read_text())
    def _local_runner(self, remote):
        def run(script, connection="9.9.9.9 33333 8.8.8.8 22"):
            script=script.replace("/root/.ssh",str(remote)).replace('[ "$(id -u)" = 0 ]','[ "$(id -u)" = "'+str(os.getuid())+'" ]').replace('[ "$(stat -c %u "$dir")" = 0 ]','[ "$(stat -c %u "$dir")" = "'+str(os.getuid())+'" ]').replace('[ "$(stat -c %u "$file")" = 0 ]','[ "$(stat -c %u "$file")" = "'+str(os.getuid())+'" ]')
            out=subprocess.run(["dash","-s"] if os.path.exists("/bin/dash") else ["sh","-s"],input=script,text=True,capture_output=True,env={**os.environ,"SSH_CONNECTION":connection})
            self.assertEqual(out.returncode,0,out.stderr)
            return out.stdout.strip()
        return run
    def test_permitopen_uses_node_api_port_and_replaces_old_restricted_line(self):
        marker="remnawave-bridge-"+"c"*24
        pub="ssh-ed25519 "+self.blob+" "+marker
        remote=self.root/"remote-ssh2"; remote.mkdir(mode=0o700)
        auth=remote/"authorized_keys"
        # Previously enrolled line without forwarding, plus unrelated keys.
        auth.write_text('ssh-rsa existing-other-key admin\nrestrict,from="9.9.9.9" '+pub+'\nfrom="1.1.1.1",restrict ssh-ed25519 other-key someone\n')
        os.chmod(auth,0o600)
        run=self._local_runner(remote)
        self.assertEqual(run(ssh.install_script(pub,marker,3333)),"RWX_KEY_INSTALLED")
        lines=auth.read_text().splitlines()
        own=[l for l in lines if l.endswith(" "+pub)]
        self.assertEqual(own,['restrict,port-forwarding,permitopen="127.0.0.1:3333",from="9.9.9.9" '+pub])
        self.assertIn("ssh-rsa existing-other-key admin",lines)
        self.assertIn('from="1.1.1.1",restrict ssh-ed25519 other-key someone',lines)
        self.assertEqual(auth.stat().st_mode&0o777,0o600)
        first=auth.read_text()
        self.assertEqual(run(ssh.install_script(pub,marker,3333)),"RWX_KEY_INSTALLED")
        self.assertEqual(first,auth.read_text())
        self.assertFalse(list(remote.glob(".rwx-key-install.*")))
        options=own[0].split(" ")[0].split(",")
        self.assertEqual(options[0],"restrict")
        self.assertNotIn("command=",own[0])
        for forbidden in ("pty","agent-forwarding","X11-forwarding","user-rc"):
            self.assertNotIn(forbidden,options)
    def test_permitopen_port_is_validated_integer(self):
        marker="remnawave-bridge-"+"d"*24
        pub="ssh-ed25519 "+self.blob+" "+marker
        for bad in (True,"2222","2222\"; touch /tmp/x; \"",0,65536,-1,2222.0,None):
            with self.subTest(bad=bad),self.assertRaises(ssh.EnrollmentError):
                ssh.install_script(pub,marker,bad)
        self.assertEqual(ssh.node_api_port({}),2222)
        self.assertEqual(ssh.node_api_port({"port":None}),2222)
        self.assertEqual(ssh.node_api_port({"port":2053}),2053)
        for bad in (True,"2222",0,70000,1.5):
            with self.subTest(bad=bad),self.assertRaises(ssh.EnrollmentError):
                ssh.node_api_port({"port":bad})
    def test_enrollment_passes_registered_node_api_port(self):
        scripts=[]
        def fake_run(ip,port,known,options,script,env=None):
            scripts.append(script)
            return (0,b"RWX_KEY_INSTALLED\n") if "RWX_KEY_INSTALLED" in script else (0,b"ok\n")
        node={**NODE,"port":2443}
        with patch.object(ssh,"scan_host",return_value=(self.blob,self.fp)),patch.object(ssh,"resolved_node",return_value=(node,IP)),patch.object(ssh,"run_script",side_effect=fake_run):
            self.assertTrue(ssh.apply(node,IP,self.args)["verified"])
        self.assertIn('permitopen="127.0.0.1:2443"',scripts[0])
        self.assertIn('restrict,port-forwarding,permitopen="127.0.0.1:2443",from=',scripts[0])
    def test_invalid_node_api_port_never_uses_credential(self):
        node={**NODE,"port":"2222;id"}
        with patch.object(ssh,"scan_host") as scan,patch.object(ssh,"run_script") as script:
            with self.assertRaises(ssh.EnrollmentError): ssh.apply(node,IP,self.args)
            scan.assert_not_called(); script.assert_not_called()

    def test_queue_requires_admin_confirmation_and_never_returns_secret(self):
        ops=daemon.Ops(self.root/"state")
        self.assertFalse(ops.submit("ssh.enrollment.apply",self.args)["ok"])
        self.assertFalse(ops.submit("ssh.enrollment.apply",{**self.args,"host":"invalid"},True)["ok"])
        with patch.object(ssh,"resolved_node",return_value=(NODE,IP)),patch.object(ssh,"apply",return_value={"status":"ok","verified":True}):
            job=ops.submit("ssh.enrollment.apply",self.args,True)["result"]["jobId"]
            self.assertNotIn(self.args["credential"],str(ops.jobs))
            ops.work_one(False)
            self.assertNotIn(self.args["credential"],str(ops.submit("job.status",{"id":job})))
            self.assertTrue(ops.submit("job.status",{"id":job})["result"]["result"]["verified"])
            self.assertNotIn(self.args["credential"],(self.root/"state"/"settings.json").read_text() if (self.root/"state"/"settings.json").exists() else "")
        expired={**self.args,"_receivedAt":time.monotonic()-ssh.QUEUE_TTL-10}
        with patch.object(ssh,"resolved_node") as resolve:
            result=ssh.dispatch("ssh.enrollment.apply",expired)
            self.assertEqual(result["status"],"error")
            self.assertNotIn("credential",expired)
            resolve.assert_not_called()

if __name__=="__main__": unittest.main()
