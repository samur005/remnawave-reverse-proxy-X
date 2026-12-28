from pathlib import Path
import tempfile
import hashlib
import unittest
from unittest.mock import patch
import json

from ops_restore_cache_snapshot import ExternalRDBStore,ExternallySnapshottedCache,migration_snapshot
from ops_restore_transaction import RestoreTransactionError
from ops_restore_cache import ReversibleCache,CacheRestoreError

CID="a"*64;IMAGE="sha256:"+"b"*64;TOKEN="c"*16
RDB=b"REDIS0012synthetic-test-only"
META={"bytes":len(RDB),"sha256":hashlib.sha256(RDB).hexdigest(),"uid":999,"gid":1000,"mode":0o644}

class SnapshotTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.root=Path(self.temp.name)
    def tearDown(self):self.temp.cleanup()
    def make(self,meta=lambda _:META,identity=lambda _:IMAGE,copy=lambda _id,_meta,s:s.write(RDB)):
        return ExternalRDBStore(directory=self.root,container_id=CID,image_id=IMAGE,metadata=meta,identity=identity,copy_bytes=copy)
    def test_external_checkpoint_is_root_private_and_exact(self):
        path=self.make().capture(TOKEN,"candidate")
        rdb,record=ExternalRDBStore.read(path)
        self.assertEqual(rdb.read_bytes(),RDB)
        self.assertEqual(record["sha256"],META["sha256"])
        self.assertEqual(record["containerId"],CID)
        self.assertEqual(record["imageId"],IMAGE)
        self.assertEqual(record["mode"],0o644)
        self.assertEqual(rdb.stat().st_mode&0o777,0o600)
        self.assertEqual(path.stat().st_mode&0o777,0o600)
    def test_tampering_is_refused(self):
        path=self.make().capture(TOKEN,"original")
        rdb,_=ExternalRDBStore.read(path)
        rdb.write_bytes(b"X"*len(RDB))
        with self.assertRaisesRegex(RestoreTransactionError,"digest_mismatch"):ExternalRDBStore.read(path)
    def test_source_change_never_publishes_manifest(self):
        vals=iter((META,{**META,"sha256":"d"*64}))
        with self.assertRaisesRegex(RestoreTransactionError,"changed_during_copy"):
            self.make(meta=lambda _:next(vals)).capture(TOKEN,"prepared")
        self.assertFalse(list(self.root.glob("*.json")))
        self.assertEqual(len(list(self.root.glob("*.rdb"))),1)
    def test_wrong_immutable_image_refuses_before_copy(self):
        with self.assertRaisesRegex(RestoreTransactionError,"identity_changed"):
            self.make(identity=lambda _:"sha256:"+"d"*64,copy=lambda *_:self.fail("copied")).capture(TOKEN,"original")
        self.assertFalse(list(self.root.iterdir()))
    def test_manifest_path_traversal_is_refused(self):
        p=self.make().capture(TOKEN,"original")
        record=json.loads(p.read_bytes());record["file"]="../outside.rdb"
        p.write_text(json.dumps(record))
        with self.assertRaisesRegex(RestoreTransactionError,"invalid_external_cache_manifest"):ExternalRDBStore.read(p)
    def test_cache_snapshot_only_after_persist_returns(self):
        events=[]
        class Store:
            def capture(self,token,phase):
                events.append((token,phase));return self
        c=ExternallySnapshottedCache(lambda *_:"",1,15,TOKEN,store=Store(),phase="candidate")
        with patch.object(ReversibleCache,"persist",side_effect=lambda:events.append("save")):
            c.persist()
        self.assertEqual(events,["save",(TOKEN,"candidate")])
        events.clear()
        with patch.object(ReversibleCache,"persist",side_effect=CacheRestoreError("fixture")):
            with self.assertRaises(CacheRestoreError):c.persist()
        self.assertEqual(events,[])
    def test_migration_snapshot_preserves_pending_data_without_prepare(self):
        events=[]
        class Cache:
            def persist(self):events.append("save")
        class Store:
            def capture(self,t,p):events.append((t,p));return "manifest"
        self.assertEqual(migration_snapshot(Cache(),Store(),TOKEN),"manifest")
        self.assertEqual(events,["save",(TOKEN,"migration_original")])

if __name__=="__main__":unittest.main()
