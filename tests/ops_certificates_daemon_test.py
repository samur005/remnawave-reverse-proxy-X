import sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src/modules'))
import ops_daemon as d
import ops_certificates as c
class Test(unittest.TestCase):
    def test_gate_and_explicit_confirmation(self):
        with tempfile.TemporaryDirectory() as state:
            ops=d.Ops(state);action='certificates.apply';payload={'planId':'a'*32}
            self.assertFalse(c.SUPPORTED);self.assertNotIn(action,ops.submit('capabilities',{})['result']['supportedActions']);self.assertFalse(ops.submit(action,payload,True)['ok']);self.assertTrue({'certificates.apply','certificates.recover'}<=d.MUTATE)
            with patch.object(c,'SUPPORTED',frozenset({action})),patch.object(c,'dispatch',return_value={'status':'ok'}) as fake,patch.object(d,'SUPPORTED',d.SUPPORTED|{action}),patch.dict(d.DELEGATES,{action:c.dispatch_registered}):
                self.assertFalse(ops.submit(action,payload)['ok']);fake.assert_not_called();job=ops.submit(action,payload,True)['result']['jobId'];ops.work_one(False);self.assertEqual(ops.submit('job.status',{'id':job})['result']['result'],{'status':'ok'});fake.assert_called_once_with(action,payload,experimental=True)
if __name__=='__main__':unittest.main()
