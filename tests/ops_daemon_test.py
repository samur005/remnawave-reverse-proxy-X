import importlib.util
import pathlib
import tempfile
import unittest
from unittest.mock import patch
import sys
import types
import queue
import os
import socket
import threading
import http.client
import json

root = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(root/"src/modules"))
import ops_daemon as d

class TestDaemon(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.ops=d.Ops(self.temp.name)
    def tearDown(self):
        self.temp.cleanup()
    def test_default_off_and_capabilities(self):
        self.assertTrue(all(not t["enabled"] for t in self.ops.tasks.values()))
        self.assertNotIn("components.autoheal",self.ops.submit("capabilities",{})["result"]["supportedActions"])
        self.assertFalse(self.ops.submit("shell.exec",{})["ok"])
        self.assertFalse(self.ops.submit([], {})["ok"])
    def test_reverse_cascade_release_gate_is_explicit_and_narrow(self):
        import ops_reverse_cascade as c
        self.assertEqual(c.SUPPORTED, c.ACTIONS)
        supported=self.ops.submit("capabilities",{})["result"]["supportedActions"]
        self.assertTrue(c.ACTIONS <= set(supported))
        self.assertTrue(c.ACTIONS <= d.ASYNC)
        self.assertTrue(all(d.DELEGATES[a] is c.dispatch_registered for a in c.ACTIONS))
        import ops_management_tunnel as m
        self.assertEqual({a for a in supported if a.startswith("tunnels.management.")}, m.SUPPORTED)
        self.assertTrue(m.MUTATING <= d.MUTATE)
        self.assertFalse(m.RUNTIME_WRITER_FENCE_QUALIFIED)
        self.assertFalse(m.AUTO_FAILOVER_ENABLED)
        self.assertFalse(self.ops.submit("tunnels.management.shell", {}, True)["ok"])
        for action in ("tunnels.cascade.apply","tunnels.cascade.recover"):
            self.assertIn(action,d.MUTATE)
            self.assertFalse(self.ops.submit(action, {})["ok"])
        self.assertFalse(self.ops.submit("tunnels.cascade.shell", {}, True)["ok"])
        with self.assertRaises(ValueError):
            c.dispatch_registered("tunnels.cascade.shell", {})
        self.assertTrue(self.ops.pending.empty())
    def test_registered_reverse_apply_dispatch_requires_confirmation(self):
        import ops_reverse_cascade as c
        action="tunnels.cascade.apply"
        payload={"planId":"a"*32}
        with patch.object(c,"dispatch",return_value={"status":"ok"}) as fake:
            self.assertFalse(self.ops.submit(action,payload)["ok"])
            fake.assert_not_called()
            job=self.ops.submit(action,payload,True)["result"]["jobId"]
            self.ops.work_one(False)
            self.assertEqual(self.ops.submit("job.status",{"id":job})["result"]["result"],{"status":"ok"})
            fake.assert_called_once_with(action,payload,experimental=True)
    def test_direct_cascade_gate_and_explicit_confirmation(self):
        import ops_direct_cascade as c
        import ops_reverse_cascade as r
        supported=self.ops.submit("capabilities",{})["result"]["supportedActions"]
        self.assertEqual(c.SUPPORTED,c.ACTIONS)
        self.assertTrue(c.ACTIONS <= set(supported))
        self.assertTrue(r.ACTIONS <= set(supported))
        self.assertTrue(c.ACTIONS <= d.ASYNC)
        self.assertTrue(all(d.DELEGATES[a] is c.dispatch_registered for a in c.ACTIONS))
        import ops_management_tunnel as m
        self.assertEqual({a for a in supported if a.startswith("tunnels.management.")}, m.SUPPORTED)
        self.assertTrue(m.MUTATING <= d.MUTATE)
        self.assertFalse(m.RUNTIME_WRITER_FENCE_QUALIFIED)
        self.assertFalse(m.AUTO_FAILOVER_ENABLED)
        self.assertFalse(self.ops.submit("tunnels.management.shell", {}, True)["ok"])
        self.assertTrue({"tunnels.direct.apply","tunnels.direct.recover"} <= d.MUTATE)
        self.assertFalse(self.ops.submit("tunnels.direct.shell",{},True)["ok"])
        with self.assertRaises(ValueError):
            c.dispatch_registered("tunnels.direct.shell",{})
        for action,payload in (("tunnels.direct.apply",{"planId":"a"*32}),("tunnels.direct.recover",{"operationId":"b"*32})):
            with patch.object(c,"dispatch",return_value={"status":"ok"}) as fake:
                self.assertFalse(self.ops.submit(action,payload)["ok"])
                fake.assert_not_called()
                job=self.ops.submit(action,payload,True)["result"]["jobId"]
                self.ops.work_one(False)
                self.assertEqual(self.ops.submit("job.status",{"id":job})["result"]["result"],{"status":"ok"})
                fake.assert_called_once_with(action,payload,experimental=True)
        self.assertTrue(self.ops.pending.empty())
    def test_confirm_required_and_persist(self):
        self.assertFalse(self.ops.submit("backup.create",{})["ok"])
        self.assertFalse(self.ops.submit("bridge.apply",{"planId":"0"*32})["ok"])
        self.assertFalse(self.ops.submit("bridge.recover",{"operationId":"0"*32})["ok"])
        self.assertFalse(self.ops.submit("automation.update",{"name":"backup_daily","enabled":True})["ok"])
        self.assertTrue(self.ops.submit("automation.update",{"name":"backup_daily","enabled":True},True)["ok"])
        loaded=d.Ops(self.temp.name)
        self.assertTrue(loaded.tasks["backup_daily"]["enabled"])
        self.assertEqual(os.stat(pathlib.Path(self.temp.name)/"settings.json").st_mode&0o777,0o600)
        self.assertFalse(self.ops.submit("automation.update",{"name":"backup_daily","enabled":"true"},True)["ok"])
    def test_async_queue(self):
        with patch.dict(d.DELEGATES,{"ipv6.status":lambda a,p:{"status":"ok"}}):
            job=self.ops.submit("ipv6.status",{})["result"]["jobId"]
            self.assertEqual(self.ops.submit("job.status",{"id":job})["result"]["state"],"queued")
            self.ops.work_one(False)
            item=self.ops.submit("job.status",{"id":job})["result"]
            self.assertEqual(item["state"],"succeeded")
            self.assertEqual(item["result"],{"status":"ok"})
            self.assertFalse(self.ops.submit("job.status",{"id":"../../etc/passwd"})["ok"])
    def test_error_no_secret(self):
        def error(*args): raise RuntimeError("SECRET")
        with patch.dict(d.DELEGATES,{"ipv6.status":error}):
            job=self.ops.submit("ipv6.status",{})["result"]["jobId"]
            self.ops.work_one(False)
            self.assertNotIn("SECRET",json.dumps(self.ops.submit("job.status",{"id":job})))
            self.assertEqual(self.ops.submit("job.status",{"id":job})["result"]["state"],"failed")
    def test_full_queue(self):
        for i in range(32): self.assertTrue(self.ops.submit("ipv6.status",{})["ok"])
        self.assertFalse(self.ops.submit("ipv6.status",{})["ok"])
    def test_schedule_and_prune_success_only(self):
        task="backup_daily"
        self.ops.submit("automation.update",{"name":task,"enabled":True},True)
        calls=[]
        with patch.dict(d.DELEGATES,{"backup.create":lambda a,p:{"status":"ok","pgRestoreList":True},"backup.prune":lambda a,p:calls.append(p)}):
            self.ops.schedule()
            self.ops.work_one(False)
            self.assertEqual(calls,[{"keep":7}])
            self.assertIsNotNone(self.ops.tasks[task]["lastRun"])
            self.ops.schedule()
            self.assertTrue(self.ops.pending.empty())
        self.ops.next_runs[task]=0
        with patch.dict(d.DELEGATES,{"backup.create":lambda a,p:{"status":"error"},"backup.prune":lambda a,p:calls.append(p)}):
            self.ops.schedule(); self.ops.work_one(False)
        self.assertEqual(len(calls),1)
    def test_disabled_queued_task_no_action(self):
        task="checker_monitor"
        self.ops.submit("automation.update",{"name":task,"enabled":True},True)
        self.ops.schedule()
        self.ops.submit("automation.update",{"name":task,"enabled":False},True)
        with patch.dict(d.DELEGATES,{"checker.check":lambda *a: self.fail("disabled task ran")}):
            self.ops.work_one(False)
        self.assertIsNone(self.ops.tasks[task]["lastRun"])
    def test_autoheal_cooldown_and_enabled(self):
        task="component_monitor"
        self.ops.submit("automation.update",{"name":task,"enabled":True},True)
        status={"components":[{"name":"subscription-page","id":"a"*64,"autohealAllowed":True,"health":"unhealthy"},{"name":"remnawave","id":"b"*64,"autohealAllowed":False,"health":"unhealthy"}]}
        with patch.dict(d.DELEGATES,{"components.status":lambda a,p:status}),patch.object(d.ops_components,"dispatch") as heal:
            self.ops.schedule(); self.ops.work_one(False)
            heal.assert_called_once_with("components.autoheal",{"name":"subscription-page","id":"a"*64})
            self.ops.next_runs[task]=0
            self.ops.schedule(); self.ops.work_one(False)
            heal.assert_called_once()
    def test_unix_http_real(self):
        path=pathlib.Path(self.temp.name)/"socket"
        try:
            server=d.LocalServer(path,self.ops)
        except PermissionError:
            if os.environ.get("RWX_REQUIRE_UDS") == "1": raise
            self.skipTest("AF_UNIX unavailable in current sandbox")
        thread=threading.Thread(target=server.serve_forever,daemon=True); thread.start()
        class Client(http.client.HTTPConnection):
            def connect(self):
                self.sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); self.sock.settimeout(4); self.sock.connect(str(path))
        try:
            conn=Client("localhost",timeout=4)
            conn.request("GET","/health")
            self.assertTrue(json.loads(conn.getresponse().read())["ok"]);conn.close()
            conn=Client("localhost",timeout=4)
            conn.request("POST","/execute",body=json.dumps({"action":"capabilities","payload":{}}),headers={"Content-Type":"application/json"})
            self.assertTrue(json.loads(conn.getresponse().read())["ok"]);conn.close()
            conn=Client("localhost",timeout=4)
            conn.request("GET","/download/../../etc/passwd")
            self.assertEqual(conn.getresponse().status,404);conn.close()
        finally:
            server.shutdown(); server.server_close(); thread.join(2)
if __name__=="__main__":unittest.main()
