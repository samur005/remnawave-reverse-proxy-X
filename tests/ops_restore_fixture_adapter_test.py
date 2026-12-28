from pathlib import Path
import tempfile,sys,json,unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"src/modules"))
from ops_restore_fixture_adapter import FixtureAdapter,RestoreTransactionError
IDS={r:str(i)*64 for i,r in enumerate(("database","cache","application","ingress"),1)}
NET="a"*64; TOKEN="b"*16
class FakeDocker:
    def __init__(self):
        self.network={"Id":NET,"Internal":True,"Labels":{"rwx.restore.fixture":TOKEN},"Containers":{v:{} for v in IDS.values()}}
        self.data={}
        for role,key in IDS.items():
            self.data[key]={"Id":key,"Config":{"Labels":{"rwx.restore.fixture":TOKEN,"rwx.restore.role":role}},"NetworkSettings":{"Networks":{"fixture":{"NetworkID":NET}}},"HostConfig":{"RestartPolicy":{"Name":"no"}},"State":{"Running":True}}
        self.data[IDS["cache"]]["Mounts"]=[{"Type":"volume","Name":"test-volume","Destination":"/data","RW":True}]
        self.volume={"Labels":{"rwx.restore.fixture":TOKEN}}
        self.mutations=[]
    def __call__(self,args,**kwargs):
        if args[:2]==["inspect","--type"]:
            return json.dumps([self.network if args[2]=="network" else self.data[args[3]]])
        if args[:2]==["volume","inspect"]:
            return json.dumps([self.volume])
        if args[0] in ("start","stop"):
            self.mutations.append(args);self.data[args[1]]["State"]["Running"]=args[0]=="start";return ""
        raise AssertionError(args)

class Tests(unittest.TestCase):
    def make(self,fake):
        return FixtureAdapter(token=TOKEN,network=NET,containers=IDS,dump="/tmp/fixture.dump",private_directory="/tmp",run=fake)
    def test_selective_stop_order(self):
        f=FakeDocker();a=self.make(f)
        a.stop_ingress_then_writers({})
        self.assertEqual(f.mutations,[["stop",IDS["ingress"]],["stop",IDS["application"]]])
    def test_never_stop_when_network_changed(self):
        f=FakeDocker();a=self.make(f);f.network["Containers"]["e"*64]={}
        with self.assertRaisesRegex(RestoreTransactionError,"unexpected_fixture"):a.stop_ingress_then_writers({})
        self.assertFalse(f.mutations)
    def test_public_port_rejected(self):
        f=FakeDocker();f.data[IDS["application"]]["HostConfig"]["PortBindings"]={"3000/tcp":[]}
        with self.assertRaisesRegex(RestoreTransactionError,"fixture_public"):self.make(f)
    def test_unlabelled_rejected(self):
        f=FakeDocker();f.data[IDS["database"]]["Config"]["Labels"]={}
        with self.assertRaisesRegex(RestoreTransactionError,"label_mismatch"):self.make(f)
    def test_unsafe_restart_rejected(self):
        f=FakeDocker();f.data[IDS["application"]]["HostConfig"]["RestartPolicy"]["Name"]="always"
        with self.assertRaisesRegex(RestoreTransactionError,"restart_policy"):self.make(f)
    def test_cache_volume_not_exclusive_rejected(self):
        f=FakeDocker();f.volume={"Labels":{}}
        with self.assertRaisesRegex(RestoreTransactionError,"cache_volume"):self.make(f)
    def test_wrong_recovery_context_refused(self):
        f=FakeDocker();a=self.make(f)
        with self.assertRaisesRegex(RestoreTransactionError,"context_mismatch"):a.verify_recovery_context({}, {})
        self.assertFalse(f.mutations)
