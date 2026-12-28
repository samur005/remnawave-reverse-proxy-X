from pathlib import Path
import tempfile,sys,unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"src/modules"))
from ops_restore_transaction import Journal,RestoreTransactionError
from ops_restore_coordinator import restore_coordinated

class Fake:
    def __init__(self,fail=None):
        self.fail=fail; self.ingress=True;self.writers=True;self.db="original";self.cache="original";self.calls=[]
    def visit(self,tag):
        self.calls.append(tag)
        if self.fail==tag:
            self.fail=None;raise RuntimeError(tag)
    def preflight(self):return {"originalOid":1}
    def stage_database(self,*a):self.visit("stage");return 2
    def verify_stage(self,*a):self.visit("stage-verify")
    def stop_ingress_then_writers(self,*a):
        self.ingress=self.writers=False;self.visit("stop")
    def assert_writers_quiesced(self,*a):
        assert not self.ingress and not self.writers
    def create_verified_safety_backup(self,*a):self.visit("backup");return "verified-test-backup"
    def revalidate(self,*a):self.visit("revalidate")
    def prepare_empty_cache(self,*a):self.visit("cache-prepare")
    def cutover(self,*a):self.db="candidate";self.visit("db-swap")
    def cutover_cache(self,*a):self.cache="candidate";self.visit("cache-swap")
    def start_writers_without_ingress(self,*a):
        assert not self.ingress;self.writers=True;self.visit("app-start")
    def verify_candidate_health(self,*a):
        assert not self.ingress and self.writers and self.db==self.cache=="candidate"
        self.visit("health")
    def rollback_cache(self,*a):
        assert not self.ingress and not self.writers
        self.cache="original";self.visit("rollback-cache")
    def rollback_database(self,*a):
        assert not self.ingress and not self.writers
        self.db="original";self.visit("rollback-db")
    def verify_original_health(self,*a):
        assert not self.ingress and self.writers and self.db==self.cache=="original"
    def open_ingress(self,*a):
        self.ingress=True;self.visit("open")
    def verify_ingress(self,*a):self.visit("verify-ingress")

class Tests(unittest.TestCase):
    def execute(self,fail=None):
        f=Fake(fail)
        with tempfile.TemporaryDirectory() as d:
            journal=Journal(Path(d)/"journal.json")
            result=restore_coordinated(f,journal,True)
            return result,journal.state,f
    def test_success(self):
        r,j,f=self.execute()
        self.assertEqual(r["status"],"ok")
        self.assertEqual(j["phase"],"completed")
        self.assertEqual(f.db,f.cache);self.assertEqual(f.db,"candidate")
        self.assertTrue(f.ingress)
    def test_precommit_failures_preserve_both(self):
        for fail in ("stop","backup","revalidate","cache-prepare","db-swap","cache-swap","app-start","health"):
            with self.subTest(fail=fail):
                r,j,f=self.execute(fail)
                self.assertEqual(r["reason"],"restore_failed_original_recovered")
                self.assertEqual(f.db,f.cache);self.assertEqual(f.db,"original")
                self.assertTrue(f.ingress);self.assertTrue(f.writers)
    def test_stage_refusal_does_not_stop(self):
        for fail in ("stage","stage-verify"):
            r,j,f=self.execute(fail)
            self.assertEqual(r["reason"],"stage_failed_original_unchanged")
            self.assertNotIn("stop",f.calls)
            self.assertTrue(f.ingress)
    def test_committed_no_rollback(self):
        for fail in ("open","verify-ingress"):
            r,j,f=self.execute(fail)
            self.assertEqual(j["phase"],"committed_ingress_recovery_required")
            self.assertEqual(f.db,f.cache);self.assertEqual(f.db,"candidate")
            self.assertNotIn("rollback-db",f.calls)
    def test_gate(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(RestoreTransactionError):
                restore_coordinated(Fake(),Journal(Path(d)/"journal.json"),False)

from ops_restore_coordinator import recover_coordinated
class Crash(BaseException):pass
class Recoverable(Fake):
    def __init__(self,crash=None):
        super().__init__();self.crash=crash
    def visit(self,tag):
        super().visit(tag)
        if tag==self.crash:
            self.crash=None
            raise Crash(tag)
    def verify_recovery_context(self,context,state):
        assert context=={"originalOid":1}
    def verify_committed_state(self,context,state):
        assert self.db==self.cache=="candidate"
    def verify_recovered_state(self,context,state):
        assert self.db==self.cache=="original"

class RecoveryTests(unittest.TestCase):
    def test_interruption_each_step(self):
        for tag in ("stage","stage-verify","stop","backup","revalidate","cache-prepare","db-swap","cache-swap","app-start","health","open","verify-ingress"):
            with self.subTest(tag=tag),tempfile.TemporaryDirectory() as d:
                f=Recoverable(tag);path=Path(d)/"restore.json"
                with self.assertRaises(Crash):restore_coordinated(f,Journal(path),True)
                result=recover_coordinated(f,Journal(path))
                self.assertEqual(result["status"],"ok")
                self.assertTrue(f.ingress)
                expected="candidate" if tag in ("open","verify-ingress") else "original"
                self.assertEqual(f.db,expected);self.assertEqual(f.cache,expected)
                self.assertEqual(recover_coordinated(f,Journal(path))["status"],"ok")
    def test_corrupt_database_name_refused(self):
        with tempfile.TemporaryDirectory() as d:
            j=Journal(Path(d)/"restore.json");f=Recoverable("db-swap")
            with self.assertRaises(Crash):restore_coordinated(f,j,True)
            j.write("database_cutover_intent",retained="some_other_db")
            with self.assertRaises(RestoreTransactionError):recover_coordinated(f,Journal(j.path))
            self.assertNotIn("rollback-db",f.calls)
    def test_exclusive_journal_creation(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"restore.json";Journal(path).begin({"marker":"first"})
            with self.assertRaises(RestoreTransactionError):Journal(path).begin({"marker":"second"})
            self.assertEqual(Journal(path).load()["marker"],"first")
    def test_unsafe_journal_mode_refused(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"restore.json";Journal(path).begin({"marker":"first"})
            path.chmod(0o644)
            with self.assertRaises(RestoreTransactionError):Journal(path).load()
