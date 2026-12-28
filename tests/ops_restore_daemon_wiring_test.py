import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch
import ops_daemon as daemon
import ops_restore_entry as entry

PTR_ID="rwx-20261227T221100Z-"+"a"*12+".tar.gz"
class DaemonRestoreGuardTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.root=Path(self.temp.name)
        self.ops=daemon.Ops(self.root)
    def tearDown(self):self.temp.cleanup()
    def stage_unfinished(self):
        state=entry._root(self.root);runid="d"*16
        (state/runid).mkdir(mode=0o700)
        entry._write_json(state/"active.json",{"version":1,"runId":runid,"backupId":PTR_ID,
                          "archiveSha256":"a"*64,"inputAborted":False})
    def test_apply_and_recover_are_not_publicly_advertised(self):
        actions=self.ops.submit("capabilities",{})["result"]["supportedActions"]
        self.assertNotIn("backup.restore.apply",actions)
        self.assertNotIn("backup.restore.recover",actions)
        self.assertFalse(self.ops.submit("backup.restore.apply",{"backupId":PTR_ID,"sha256":"a"*64},True)["ok"])
    def test_pending_job_from_before_restore_is_refused_at_execution(self):
        job=self.ops.submit("backup.create",{},True)
        self.assertTrue(job["ok"])
        self.stage_unfinished()
        with patch.dict(daemon.DELEGATES,{"backup.create":lambda *_: self.fail("delegate called during unfinished restore")}):
            self.ops.work_one(block=False)
        status=self.ops.submit("job.status",{"id":job["result"]["jobId"]})["result"]
        self.assertEqual(status["state"],"failed")
    def test_status_survives_unfinished_restore_and_other_mutations_block(self):
        self.stage_unfinished()
        self.assertFalse(self.ops.submit("components.restart",{},True)["ok"])
        status=self.ops.submit("backup.restore.status",{})
        self.assertTrue(status["ok"])
        result=status["result"]
        self.assertTrue(result["recoveryRequired"])
        self.assertFalse(result["applyEnabled"])
        self.assertEqual(result["lastRestorePhase"],"preparing_input")
    def test_status_correlates_queued_restore_before_pointer_exists(self):
        plan="b"*16
        root=entry._root(self.root)
        entry._write_json(root/("plan-"+plan+".json"),{"id":plan,"bootId":entry.LiveAdapter._boot_id(),"expiresMonotonic":__import__("time").monotonic()+300})
        with patch.object(daemon,"SUPPORTED",daemon.SUPPORTED|{"backup.restore.apply"}),patch.object(daemon,"MUTATE",daemon.MUTATE|{"backup.restore.apply"}):
            self.assertFalse(self.ops.submit("backup.restore.apply",{"backupId":PTR_ID,"sha256":"a"*64,"restorePlanId":plan},False)["ok"])
            submitted=self.ops.submit("backup.restore.apply",{"backupId":PTR_ID,"sha256":"a"*64,"restorePlanId":plan},True)
        self.assertTrue(submitted["ok"])
        status=self.ops.submit("backup.restore.status",{"restorePlanId":plan})["result"]
        self.assertEqual(status["lastRestorePhase"],"queued")
        self.assertEqual(status["jobId"],submitted["result"]["jobId"])
        self.assertEqual(status["jobState"],"queued")
        self.assertTrue(status["activeOperation"])
        # A different plan must not inherit the queued state.
        other=self.ops.submit("backup.restore.status",{"restorePlanId":"c"*16})["result"]
        self.assertEqual(other["lastRestorePhase"],"submission_unknown")
        self.assertNotIn("jobId",other)
    def test_scheduler_does_not_queue_while_restore_unfinished(self):
        self.ops.submit("automation.update",{"name":"backup_daily","enabled":True},True)
        self.stage_unfinished()
        self.ops.schedule()
        self.assertTrue(self.ops.pending.empty())

if __name__=="__main__":unittest.main()
