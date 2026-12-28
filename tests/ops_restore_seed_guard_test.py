import tempfile
from pathlib import Path
import unittest
from ops_restore_seed_guard import SeedGuard,clear_same_operation,require_absent,FILENAME
from ops_restore_transaction import RestoreTransactionError

TOKEN="a"*16;BOOT="00000000-0000-0000-0000-000000000000"
class Cache:
    current=1;spare=15;key="rwx:restore:"+TOKEN
    def __init__(self,state):
        self.data={1:{},15:{}}
        if state=="candidate":self.data[1][self.key]="candidate";self.data[15][self.key]="original"
        elif state=="original":self.data[1][self.key]="original";self.data[15][self.key]="candidate"
    def assert_quiesced(self):pass
    def cutover_state(self):
        pair=self.data[1].get(self.key),self.data[15].get(self.key)
        if pair==("candidate","original"):return "candidate"
        if pair==("original","candidate"):return "original"
        if pair==(None,None):return "unprepared"
        raise RestoreTransactionError("fixture_ambiguous")
    def cmd(self,index,*args):
        d=self.data[index]
        if args[0]=="GET":return d.get(args[1],"")
        if args[0]=="SET":
            if args[1] in d:return ""
            d[args[1]]=args[2];return "OK"
        raise AssertionError(args)
class GuardTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.root=Path(self.temp.name)
    def tearDown(self):self.temp.cleanup()
    def make(self,mode):
        c=Cache(mode);return c,SeedGuard(cache=c,token=TOKEN,mode=mode,boot_id=BOOT,directory=self.root)
    def test_all_modes_preserve_and_remove_exact_guard(self):
        for mode in ("candidate","original","unchanged"):
            c,g=self.make(mode);g.write()
            self.assertEqual((self.root/FILENAME).stat().st_mode&0o777,0o600)
            self.assertEqual(c.data[1][g.key],g.nonce)
            g.verify_after_start_and_remove();require_absent(self.root)
    def test_stock_flush_loss_is_refused_and_file_retained(self):
        c,g=self.make("candidate");g.write();c.data[1].clear()
        with self.assertRaises(RestoreTransactionError):g.verify_after_start_and_remove()
        self.assertTrue((self.root/FILENAME).exists())
        self.assertEqual(c.data[15][c.key],"original")
    def test_foreign_guard_never_overwritten(self):
        c,g=self.make("original");g.write()
        with self.assertRaisesRegex(RestoreTransactionError,"foreign_restore_seed_guard"):
            clear_same_operation(self.root,"b"*16)
        self.assertTrue((self.root/FILENAME).exists())
        clear_same_operation(self.root,TOKEN);require_absent(self.root)
    def test_wrong_mapping_refused_before_guard_file(self):
        c,g=self.make("candidate");c.data[15][c.key]="candidate"
        with self.assertRaises(RestoreTransactionError):g.write()
        require_absent(self.root)
    def test_nonce_missing_with_both_markers_still_refused(self):
        c,g=self.make("candidate");g.write();del c.data[1][g.key]
        with self.assertRaisesRegex(RestoreTransactionError,"nonce_lost"):g.verify_after_start_and_remove()

if __name__=="__main__":unittest.main()
