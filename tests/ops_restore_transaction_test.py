import sys,tempfile,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"src/modules"))
from ops_restore_transaction import Journal,restore_transaction,RestoreTransactionError
class Fake:
    def __init__(self,fail=None):
        self.calls=[];self.names={"panel":1};self.running=True;self.fail=fail
    def mark(self,n):
        self.calls.append(n)
        if n==self.fail:self.fail=None;raise RuntimeError(n)
    def preflight(self):return {"originalOid":1}
    def stage_database(self,stage,ctx):self.mark("stage");self.names[stage]=2;return 2
    def verify_stage(self,*a):self.mark("verify_stage")
    def stop_panel(self,*a):self.mark("stop");self.running=False
    def assert_writers_quiesced(self,*a):self.mark("quiesced");assert not self.running
    def create_verified_safety_backup(self,*a):self.mark("safety");assert not self.running;return "backup"
    def revalidate(self,*a):self.mark("revalidate")
    def cutover(self,stage,target,retained,ctx):
        self.names[retained]=self.names.pop("panel");self.names["panel"]=self.names.pop(stage);self.mark("cutover")
    def start_panel(self,*a):self.running=True;self.mark("start")
    def verify_health(self,ctx,oid):assert self.running and self.names["panel"]==oid;self.mark("health")
    def rollback(self,stage,retained,failed,ctx):
        self.running=False
        if self.names["panel"]==2:self.names[failed]=self.names.pop("panel");self.names["panel"]=self.names.pop(retained)
class Tests(unittest.TestCase):
    def run_case(self,fail=None):
        with tempfile.TemporaryDirectory() as d:
            fake=Fake(fail);j=Journal(Path(d)/"restore.json")
            r=restore_transaction(fake,j,True);self.assertTrue(j.path.exists());return r,fake,j.state
    def test_gate(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(RestoreTransactionError):restore_transaction(Fake(),Journal(Path(d)/"j"),False)
    def test_success(self):
        r,f,j=self.run_case();self.assertEqual(r["status"],"ok");self.assertEqual(f.names["panel"],2);self.assertEqual(f.names[j["retained"]],1)
    def test_each_failure(self):
        for fail in ("stop","quiesced","safety","revalidate","cutover","start","health"):
            with self.subTest(fail=fail):
                r,f,j=self.run_case(fail);self.assertEqual(r["reason"],"restore_failed_original_recovered");self.assertEqual(f.names["panel"],1);self.assertTrue(f.running);self.assertEqual(j["phase"],"rolled_back")
    def test_stage_failure(self):
        for fail in ("stage","verify_stage"):
            r,f,j=self.run_case(fail);self.assertEqual(r["reason"],"stage_failed_live_database_unchanged");self.assertEqual(f.names["panel"],1);self.assertTrue(f.running)
