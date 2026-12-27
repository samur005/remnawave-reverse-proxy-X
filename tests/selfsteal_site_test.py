import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

spec=importlib.util.spec_from_file_location("selfsteal_site",Path(__file__).parent.parent/"src/modules/selfsteal_site.py")
site=importlib.util.module_from_spec(spec);spec.loader.exec_module(site)

class StaticSiteTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.base=Path(self.temp.name)
        self.root=self.base/"html";self.root.mkdir()
        (self.root/"index.html").write_text("<h1>old</h1>")
        self.state=self.base/"state";self.state.mkdir()
        self.root_patch=patch.object(site,"ROOT",self.root)
        self.state_patch=patch.object(site,"STATE",self.state)
        self.root_patch.start();self.state_patch.start()
    def tearDown(self):
        self.root_patch.stop();self.state_patch.stop();self.temp.cleanup()
    def archive(self,files):
        path=self.base/"test.zip"
        with zipfile.ZipFile(path,"w") as z:
            for name,data in files.items(): z.writestr(name,data)
        return path
    def stage(self):
        d=self.base/"stage";d.mkdir();return d
    def test_wrapped_zip(self):
        d=self.stage();site.extract(self.archive({"folder/index.html":"<h1>New</h1>","folder/a.css":"body{}"}),d)
        self.assertEqual((d/"index.html").read_text(),"<h1>New</h1>")
    def test_traversal(self):
        with self.assertRaises(ValueError):site.extract(self.archive({"index.html":"ok","../outside":"evil"}),self.stage())
        self.assertFalse((self.base/"outside").exists())
    def test_password_form(self):
        with self.assertRaises(ValueError):site.extract(self.archive({"index.html":"<input type='password'>"}),self.stage())
    def test_unsupported_upload(self):
        with self.assertRaises(ValueError):site.extract(self.archive({"index.html":"ok","a.php":"abc"}),self.stage())
    def test_symlink(self):
        path=self.base/"symlink.zip";info=zipfile.ZipInfo("link.html");info.create_system=3;info.external_attr=0o120777<<16
        with zipfile.ZipFile(path,"w") as z:z.writestr("index.html","ok");z.writestr(info,"/etc/passwd")
        with self.assertRaises(ValueError):site.extract(path,self.stage())
    def test_mount_inode_preserved_and_backup(self):
        d=self.stage();(d/"index.html").write_text("new");inode=self.root.stat().st_ino
        site.swap_site(d,{"template":"custom"})
        self.assertEqual(self.root.stat().st_ino,inode)
        self.assertEqual((self.root/"index.html").read_text(),"new")
        self.assertEqual((self.state/"previous"/"site"/"index.html").read_text(),"<h1>old</h1>")
        self.assertFalse((self.state/"pending.json").exists())
        self.assertEqual(site.current_meta(),{"template":"custom"})
    def test_rollback_restores_previous(self):
        d=self.stage();(d/"index.html").write_text("new")
        site.swap_site(d,{"template":"custom"})
        with patch.object(site,"ensure_node",return_value="test"):
            import argparse
            site.run(argparse.Namespace(action="rollback"))
        self.assertEqual((self.root/"index.html").read_text(),"<h1>old</h1>")
        self.assertEqual((self.state/"previous"/"site"/"index.html").read_text(),"new")
    def test_recover_interrupted_replacement(self):
        d=self.stage();(d/"index.html").write_text("new")
        site.swap_site(d,{"template":"custom"})
        (self.state/"pending.json").write_text("{}")
        (self.root/"index.html").unlink()
        with patch.object(site,"ensure_node",return_value="test"):
            import argparse
            site.run(argparse.Namespace(action="rollback"))
        self.assertEqual((self.root/"index.html").read_text(),"<h1>old</h1>")
        self.assertFalse((self.state/"pending.json").exists())
    def test_catalog_sources_fixed(self):
        items=site.catalog();self.assertEqual(len(items),189)
        self.assertEqual(len(set(items)),189)
        for k,item in items.items():
            repo,ref=site.SOURCES[item["source"]]
            self.assertEqual((item["repository"],item["ref"]),(repo,ref))
            self.assertEqual(k,item["source"]+":"+item["path"])

if __name__=="__main__":unittest.main()
