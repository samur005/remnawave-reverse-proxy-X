import hashlib
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch, Mock

sys.path.insert(0,str(Path(__file__).parents[1]/"src/modules"))
import ops_telegram_backup as tg
import ops_daemon

TOKEN="123456789:abcdefghijklmnopqrstuvwx"
CHAT="-1001234567890"
RECIPIENT="age1"+"q"*58
BACKUP="rwx-20261227T000000Z-aabbccddeeff.tar.gz"
CFG={"token":TOKEN,"chatId":CHAT,"recipient":RECIPIENT,"intervalHours":24,"scheduleEnabled":False}
EXTERNAL={"mode":"external","host":"8.8.8.8","port":1080,"username":"u","password":"secret","nodeUuid":""}
NODE="11111111-2222-4333-8444-555555555555"

class TelegramTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.dir=Path(self.temp.name)
        self.p=patch.object(tg,"STATE_DIR",self.dir/"tg")
        self.p.start()
        self.addCleanup(self.p.stop)
        self.addCleanup(self.temp.cleanup)
        self.age=patch.object(tg.shutil,"which",return_value="/usr/bin/age")
        self.age.start(); self.addCleanup(self.age.stop)
        self.verify=patch.object(tg,"verify_recipient");self.verify.start();self.addCleanup(self.verify.stop)
    def configure(self):
        return tg.dispatch("telegram.configure",dict(CFG))
    def confirm(self):
        self.configure()
        with patch.object(tg,"call",return_value={"chat":{"id":int(CHAT)},"message_id":1}):
            return tg.dispatch("telegram.test",{})
    def test_default_opt_in_and_private_store(self):
        r=tg.dispatch("telegram.status",{})
        self.assertFalse(r["scheduleEnabled"]);self.assertFalse(r["tokenConfigured"])
        r=self.configure()
        self.assertTrue(r["tokenConfigured"]);self.assertNotIn(TOKEN,json.dumps(r))
        self.assertEqual(stat.S_IMODE((tg.STATE_DIR/"config.json").stat().st_mode),0o600)
        self.assertFalse(tg.due())
        self.assertRaises(ValueError,tg.dispatch,"telegram.configure",{**CFG,"scheduleEnabled":True})
    def test_plaintext_is_default_but_requires_explicit_acknowledgement(self):
        r=tg.dispatch("telegram.status",{})
        self.assertFalse(r["encryptionEnabled"])
        self.assertFalse(r["plaintextAcknowledged"])
        cfg={**CFG,"recipient":"","encryptionEnabled":False,"plaintextAcknowledged":False}
        with self.assertRaises(ValueError):
            tg.dispatch("telegram.configure",cfg)
        with self.assertRaises(ValueError):
            tg.dispatch("telegram.configure",{**cfg,"scheduleEnabled":True,"plaintextAcknowledged":True})
        c=tg.dispatch("telegram.configure",{**cfg,"plaintextAcknowledged":True})
        self.assertFalse(c["encryptionEnabled"])
        self.assertTrue(c["plaintextAcknowledged"])
        self.assertFalse(c["verified"])
        self.assertFalse(c["scheduleEnabled"])

    def test_legacy_config_remains_encrypted(self):
        self.configure()
        c=tg.load()
        self.assertTrue(c["encryptionEnabled"])
        c.pop("encryptionEnabled");c.pop("plaintextAcknowledged")
        tg.save(c)
        self.assertTrue(tg.load()["encryptionEnabled"])

    def test_plaintext_send_requires_ack_and_reverification(self):
        self.confirm()
        cfg={**CFG,"recipient":"","encryptionEnabled":False,"plaintextAcknowledged":True}
        c=tg.dispatch("telegram.configure",cfg)
        self.assertFalse(c["verified"])
        source=self.dir/"backup";source.write_bytes(b"SYNTHETIC TEST");source.chmod(0o600)
        entry={"sizeBytes":14,"sha256":hashlib.sha256(b"SYNTHETIC TEST").hexdigest()}
        with patch.object(tg,"call",return_value={"chat":{"id":int(CHAT)},"message_id":1}):
            tg.dispatch("telegram.test",{})
        state=tg.load();paths=[]
        def fake_call(c,method,fields):
            target=Path(fields["document"].split(";")[0][1:]); paths.append(target)
            self.assertEqual(target.read_bytes(),b"SYNTHETIC TEST")
            return {"document":{"file_name":BACKUP,"file_size":14}}
        with patch.object(tg.backup,"_metadata",return_value=entry),patch.object(tg.backup,"resolve_backup",return_value=source),patch.object(tg,"call",side_effect=fake_call):
            self.assertFalse(tg.send_archive(state,BACKUP)["encrypted"])
            state["plaintextAcknowledged"]=False
            with self.assertRaises(ValueError):tg.send_archive(state,BACKUP)
        self.assertFalse(paths[0].exists())

    def test_verification_schedule_and_change_revokes(self):
        self.assertTrue(self.confirm()["verified"])
        status=tg.dispatch("telegram.configure",{**CFG,"token":None,"scheduleEnabled":True})
        self.assertTrue(status["scheduleEnabled"]);self.assertGreater(status["nextAt"],time.time())
        status=tg.dispatch("telegram.configure",{**CFG,"token":None,"chatId":"12345"})
        self.assertFalse(status["verified"]);self.assertFalse(status["scheduleEnabled"])
    def test_proxy_lifecycle_scoped_and_credentials_redacted(self):
        self.confirm()
        s=tg.dispatch("telegram.proxy.save",dict(EXTERNAL))
        self.assertFalse(s["proxy"]["enabled"]);self.assertFalse(s["verified"]);self.assertNotIn("secret",json.dumps(s))
        with patch.object(tg,"request",return_value={}) as r:
            s=tg.dispatch("telegram.proxy.start",{})
            self.assertTrue(s["proxy"]["enabled"])
            self.assertTrue(r.call_args.kwargs["connection_test"])
        s=tg.dispatch("telegram.proxy.stop",{});self.assertFalse(s["proxy"]["enabled"])
        s=tg.dispatch("telegram.proxy.remove",{});self.assertEqual(s["proxy"]["mode"],"direct")
        self.assertFalse(s["proxy"]["passwordConfigured"])
    def test_proxy_failure_does_not_start(self):
        self.configure();tg.dispatch("telegram.proxy.save",dict(EXTERNAL))
        with patch.object(tg,"request",side_effect=ValueError("TLS")):
            self.assertRaises(ValueError,tg.dispatch,"telegram.proxy.start",{})
        self.assertFalse(tg.load()["proxy"]["enabled"])
    def test_invalid_proxy_fields_and_reuse(self):
        self.configure()
        for bad in [{**EXTERNAL,"host":"192.168.1.1"},{**EXTERNAL,"host":"0.0.0.0"},{**EXTERNAL,"host":"http://x"},{**EXTERNAL,"username":"a:b"},{**EXTERNAL,"password":"bad\nline"},{**EXTERNAL,"port":-1}]:
            self.assertRaises(ValueError,tg.dispatch,"telegram.proxy.save",bad)
        tg.dispatch("telegram.proxy.save",dict(EXTERNAL))
        self.assertRaises(ValueError,tg.dispatch,"telegram.proxy.save",{**EXTERNAL,"host":"9.9.9.9","password":None})
        self.assertEqual(tg.load()["proxy"]["password"],"secret")
    def test_ssh_proxy_only_enrolled_checked_and_no_persistent_forwarding(self):
        self.configure()
        config={"mode":"ssh","host":"","port":1080,"username":"","password":"","nodeUuid":NODE}
        with patch.object(tg,"node_remote",return_value=["ssh","-T","root@8.8.8.8"]) as remote:
            s=tg.dispatch("telegram.proxy.save",config)
            self.assertEqual(remote.call_args.args,(NODE,))
            self.assertFalse(s["proxy"]["enabled"])
        self.assertNotIn("ssh",tg.REMOTE_CODE.splitlines()[1])
        self.assertIn("('api.telegram.org',443)",tg.REMOTE_CODE)
    def test_curl_secret_stdin_only_and_chat_match(self):
        c=tg.load();c.update(CFG);c["encryptionEnabled"]=True;c["proxy"]={**EXTERNAL,"enabled":True}
        response=json.dumps({"ok":True,"result":{"chat":{"id":int(CHAT)},"message_id":2}}).encode()
        with patch.object(tg.subprocess,"run",return_value=subprocess.CompletedProcess([],0,response)) as run:
            tg.call(c,"sendMessage",{"text":"test"})
            args=run.call_args.args[0]
            self.assertEqual(args,["curl","--disable","--config","-"])
            body=run.call_args.kwargs["input"].decode()
            self.assertIn(TOKEN,body);self.assertIn("socks5h://8.8.8.8:1080",body)
            self.assertIn('proto = "=https"',body);self.assertNotIn("insecure",body)
            self.assertNotIn(TOKEN,str(run.call_args.kwargs["env"]))
        with patch.object(tg,"request",return_value={"chat":{"id":123},"message_id":1}):
            self.assertRaises(ValueError,tg.call,c,"sendMessage",{"text":"test"})
    def test_no_upload_without_verified_or_oversize_or_bad_digest(self):
        c=tg.load();c.update(CFG);c["encryptionEnabled"]=True
        with patch.object(tg,"call") as call:
            self.assertRaises(ValueError,tg.send_archive,c,BACKUP)
            c["verified"]=True
            with patch.object(tg.backup,"_metadata",return_value={"sizeBytes":tg.MAX_UPLOAD+1}),patch.object(tg.backup,"resolve_backup",return_value=self.dir/"x"):
                self.assertRaises(ValueError,tg.send_archive,c,BACKUP)
            source=self.dir/"backup";source.write_bytes(b"SECRET");source.chmod(0o600)
            with patch.object(tg.backup,"_metadata",return_value={"sizeBytes":6,"sha256":"0"*64}),patch.object(tg.backup,"resolve_backup",return_value=source):
                self.assertRaises(ValueError,tg.send_archive,c,BACKUP)
            call.assert_not_called()
            self.assertEqual(source.read_bytes(),b"SECRET")
    def test_encrypt_then_send_only_ciphertext_and_cleanup(self):
        c=tg.load();c.update(CFG);c["encryptionEnabled"]=True;c["verified"]=True
        source=self.dir/"backup";source.write_bytes(b"SECRET");source.chmod(0o600)
        entry={"sizeBytes":6,"sha256":hashlib.sha256(b"SECRET").hexdigest()}
        paths=[]
        def fake_age(argv,**kwargs):
            self.assertEqual(argv[:2],["age","--encrypt"])
            self.assertEqual(kwargs["stdin"].read(),b"SECRET")
            kwargs["stdout"].write(b"age-encryption.org/v1\nCIPHERTEXT")
            return subprocess.CompletedProcess(argv,0)
        def fake_call(c,method,fields):
            self.assertEqual(method,"sendDocument")
            target=Path(fields["document"].split(";")[0][1:]);paths.append(target)
            self.assertNotEqual(target,source)
            self.assertEqual(target.read_bytes(),b"age-encryption.org/v1\nCIPHERTEXT")
            self.assertEqual(stat.S_IMODE(target.stat().st_mode),0o600)
            self.assertNotIn("SECRET",json.dumps(fields))
            return {"chat":{"id":int(CHAT)},"message_id":3,"document":{"file_name":BACKUP+".age","file_size":target.stat().st_size}}
        with patch.object(tg.backup,"_metadata",return_value=entry),patch.object(tg.backup,"resolve_backup",return_value=source),patch.object(tg.subprocess,"run",side_effect=fake_age),patch.object(tg,"call",side_effect=fake_call):
            self.assertTrue(tg.send_archive(c,BACKUP)["encrypted"])
        self.assertFalse(paths[0].exists());self.assertEqual(source.read_bytes(),b"SECRET")
    def test_failed_encryption_never_calls_telegram(self):
        c=tg.load();c.update(CFG);c["encryptionEnabled"]=True;c["verified"]=True
        source=self.dir/"backup";source.write_bytes(b"SECRET");source.chmod(0o600)
        entry={"sizeBytes":6,"sha256":hashlib.sha256(b"SECRET").hexdigest()}
        with patch.object(tg.backup,"_metadata",return_value=entry),patch.object(tg.backup,"resolve_backup",return_value=source),patch.object(tg.subprocess,"run",return_value=subprocess.CompletedProcess([],1)),patch.object(tg,"call") as call:
            self.assertRaises(ValueError,tg.send_archive,c,BACKUP);call.assert_not_called()
    def test_schedule_advances_before_send_and_never_automatically_retries(self):
        self.confirm();c=tg.load();c["scheduleEnabled"]=True;c["nextAt"]=int(time.time())-1;tg.save(c)
        self.assertTrue(tg.due())
        def fail(state):
            self.assertFalse(tg.due());raise RuntimeError("interrupted")
        with patch.object(tg,"fresh_send",side_effect=fail) as send:
            self.assertEqual(tg.scheduled()["status"],"error")
            self.assertEqual(tg.scheduled()["status"],"skipped")
            self.assertEqual(send.call_count,1)
        self.assertEqual(tg.load()["lastResult"],"error")
    def test_daemon_schedule_only_once_and_confirmed_actions(self):
        ops=ops_daemon.Ops(self.dir/"daemon")
        self.assertFalse(ops.submit("telegram.send",{"backupId":None},False)["ok"])
        self.assertTrue(ops.submit("telegram.status",{})["ok"])
        ops.work_one(False)
        with patch.object(tg,"due",return_value=True),patch.object(tg,"scheduled",return_value={"status":"ok"}) as scheduled:
            ops.schedule();ops.schedule();self.assertEqual(ops.pending.qsize(),1)
            ops.work_one(False);scheduled.assert_called_once();self.assertNotIn("telegram_backup",ops.active_tasks)
    def test_socket_socks5_relay_fake_ssh_and_reject_bad_target(self):
        try:
            s=socket.socket();s.bind(("127.0.0.1",0));s.close()
        except OSError:self.skipTest("local socket unavailable")
        code="import os,sys;os.write(1,b'\\0');x=os.read(0,512);os.write(1,x)"
        def start(sock,user,pw,target):
            sock.sendall(b"\x05\x01\x02");self.assertEqual(tg.recvn(sock,2),b"\x05\x02")
            u=user.encode();p=pw.encode();sock.sendall(b"\x01"+bytes([len(u)])+u+bytes([len(p)])+p)
            self.assertEqual(tg.recvn(sock,2),b"\x01\x00")
            t=target.encode();sock.sendall(b"\x05\x01\x00\x03"+bytes([len(t)])+t+b"\x01\xbb")
        with tg.SocksRelay([sys.executable,"-c",code]) as (url,user,pw):
            with socket.create_connection(("127.0.0.1",int(url.split(":")[-1])),timeout=4) as sock:
                start(sock,user,pw,tg.HOST);self.assertEqual(tg.recvn(sock,10)[:2],b"\x05\x00")
                sock.sendall(b"TLS TEST");self.assertEqual(tg.recvn(sock,8),b"TLS TEST")
        with tg.SocksRelay([sys.executable,"-c",code]) as (url,user,pw):
            with socket.create_connection(("127.0.0.1",int(url.split(":")[-1])),timeout=4) as sock:
                start(sock,user,pw,"example.org")
                try:self.assertEqual(sock.recv(10),b"")
                except ConnectionResetError:pass

if __name__=="__main__":unittest.main()
