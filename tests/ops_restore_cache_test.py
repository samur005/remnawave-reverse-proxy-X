from pathlib import Path
import json,sys,unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"src/modules"))
from ops_restore_cache import ReversibleCache,CacheRestoreError

class Fake:
    def __init__(self):
        self.items={1:{"cache:entry":"original-data"},15:{}}
        self.clients=1; self.role="master";self.cluster=0;self.commands=[];self.save="OK";self.aof="0";self.eviction="noeviction";self.saved=0
    def __call__(self,i,*args):
        self.commands.append((i,args));db=self.items[i];c=args[0]
        if c=="INFO":
            return {"replication":f"role:{self.role}\r\n","cluster":f"cluster_enabled:{self.cluster}\r\n","persistence":f"loading:0\r\naof_enabled:{self.aof}\r\nrdb_bgsave_in_progress:0\r\nrdb_last_bgsave_status:ok\r\nrdb_changes_since_last_save:0\r\n","memory":f"maxmemory_policy:{self.eviction}\r\n"}[args[1]]
        if c=="SAVE":
            self.saved+=1
            return self.save
        if c=="CLIENT":return "\n".join(f"id={n}" for n in range(self.clients))
        if c=="GET":return db.get(args[1],"")
        if c=="DBSIZE":return str(len(db))
        if c=="SCAN":return json.dumps(["0",list(db)])
        if c=="TYPE":return "zset" if args[1].endswith("delayed") else "list"
        if c in ("ZCARD","LLEN"):return str(db.get(args[1],0))
        if c=="SET":
            if args[1] in db:return ""
            db[args[1]]=args[2];return "OK"
        if c=="SWAPDB":
            a,b=map(int,args[1:]);self.items[a],self.items[b]=self.items[b],self.items[a];return "OK"
        raise AssertionError(args)
class Tests(unittest.TestCase):
    def setUp(self):
        self.fake=Fake();self.cache=ReversibleCache(self.fake,1,15,"a"*16)
    def test_roundtrip(self):
        self.cache.prepare();self.cache.cutover()
        self.assertNotIn("cache:entry",self.fake.items[1])
        self.assertEqual(self.fake.items[15]["cache:entry"],"original-data")
        self.fake.items[1]["candidate:entry"]="candidate-data"
        self.cache.rollback()
        self.assertEqual(self.fake.items[1]["cache:entry"],"original-data")
        self.assertEqual(self.fake.items[15]["candidate:entry"],"candidate-data")
        self.cache.rollback() # idempotent after crash/retry
        self.assertNotIn("DEL",[c[1][0] for c in self.fake.commands])
        self.assertNotIn("FLUSHDB",[c[1][0] for c in self.fake.commands])
    def test_other_clients(self):
        self.fake.clients=2
        with self.assertRaisesRegex(CacheRestoreError,"external_cache_clients"):self.cache.prepare()
        self.assertEqual(self.fake.items[15],{})
    def test_spare_not_empty(self):
        self.fake.items[15]["existing"]="protected"
        with self.assertRaisesRegex(CacheRestoreError,"cache_spare_not_empty"):self.cache.prepare()
    def test_pending_jobs(self):
        for suffix in ["wait","active","delayed","prioritized","waiting-children","paused"]:
            with self.subTest(suffix=suffix):
                key="bull:job:"+suffix;self.fake.items[1][key]=1
                with self.assertRaisesRegex(CacheRestoreError,"pending_cache_jobs"):self.cache.prepare()
                del self.fake.items[1][key]
    def test_ambiguous_marker_state(self):
        self.cache.prepare();self.fake.items[15][self.cache.key]="unexpected"
        with self.assertRaisesRegex(CacheRestoreError,"ambiguous"):self.cache.cutover()
        self.assertNotIn("SWAPDB",[c[1][0] for c in self.fake.commands])
    def test_replica_and_cluster(self):
        self.fake.role="slave"
        with self.assertRaisesRegex(CacheRestoreError,"standalone"):self.cache.prepare()
        self.fake.role="master";self.fake.cluster=1
        with self.assertRaisesRegex(CacheRestoreError,"cluster"):self.cache.prepare()

    def test_persistence_checkpoint_each_transition(self):
        self.cache.prepare();self.cache.cutover();self.cache.rollback()
        self.assertEqual(self.fake.saved,3)
    def test_checkpoint_failure_never_commits(self):
        self.cache.prepare();self.fake.save="ERR"
        with self.assertRaisesRegex(CacheRestoreError,"cache_checkpoint_failed"):self.cache.cutover()
        self.fake.save="OK";self.cache.rollback()
        self.assertEqual(self.fake.items[1]["cache:entry"],"original-data")
    def test_aof_and_eviction_rejected(self):
        self.fake.aof="1"
        with self.assertRaisesRegex(CacheRestoreError,"unsupported_cache_persistence"):self.cache.persist()
        self.fake.aof="0";self.fake.eviction="allkeys-lru"
        with self.assertRaisesRegex(CacheRestoreError,"unsafe_cache_eviction_policy"):self.cache.persist()
