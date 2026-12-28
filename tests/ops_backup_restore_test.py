import gzip, io, os, sys, tarfile, tempfile, time, unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"src/modules"))
import ops_backup_checker as backup
import ops_backup_restore as restore

def archive(entries, fmt=tarfile.PAX_FORMAT):
    buf=io.BytesIO()
    with tarfile.open(fileobj=buf,mode="w:gz",format=fmt) as tar:
        for name,body in entries:
            info=tarfile.TarInfo(name); info.size=len(body); info.mtime=1.12345
            tar.addfile(info,io.BytesIO(body))
    buf.seek(0)
    return buf
BASE=[(".env",b"SECRET=hidden"),("docker-compose.yml",b"services: {}"),("remnawave-db.dump",b"PGDMPfake")]
class RestoreTests(unittest.TestCase):
    def collect(self,entries):
        with tempfile.TemporaryDirectory() as d:
            data=restore._collect(archive(entries),Path(d),time.monotonic()+10)
            self.assertEqual(list(Path(d).iterdir()),[Path(d)/"database.dump"])
            return data
    def test_exact_manifest(self):
        self.assertEqual(set(self.collect(BASE)),restore.REQUIRED)
    def test_bad_paths_duplicates_and_missing(self):
        for entries in [BASE+[("../outside",b"a")],BASE+[("/etc/passwd",b"a")],BASE+[(".env",b"a")],BASE[:-1],BASE[:-1]+[("remnawave-db.dump",b"wrong")]]:
            with self.subTest(entries=entries),self.assertRaises(restore.RestoreError): self.collect(entries)
    def test_special_and_pax(self):
        for kind in (tarfile.SYMTYPE,tarfile.LNKTYPE,tarfile.FIFOTYPE,tarfile.CHRTYPE):
            f=io.BytesIO()
            with tarfile.open(fileobj=f,mode="w:gz") as t:
                info=tarfile.TarInfo(".env"); info.type=kind; info.linkname="elsewhere"; t.addfile(info)
            f.seek(0)
            with tempfile.TemporaryDirectory() as d,self.assertRaises(restore.RestoreError):
                restore._collect(f,Path(d),time.monotonic()+5)
        for raw in (b"18 path=../escape\n",b"99 mtime=1\n",b"12 mtime=1\n"):
            with self.assertRaises(restore.RestoreError): restore._safe_pax(raw)
    def test_limits_and_tail(self):
        with patch.object(restore,"MAX_DUMP",4),self.assertRaises(restore.RestoreError): self.collect(BASE)
        raw=gzip.decompress(archive(BASE).read())+b"nonzero"
        with tempfile.TemporaryDirectory() as d,self.assertRaises(restore.RestoreError):
            restore._collect(io.BytesIO(gzip.compress(raw)),Path(d),time.monotonic()+5)
    def test_bounded_process(self):
        with self.assertRaises(restore.RestoreError): restore._run_read_only([sys.executable,"-c","print('x'*100)"],max_output=10)
        with self.assertRaises(restore.RestoreError): restore._run_read_only([sys.executable,"-c","import time;time.sleep(3)"],timeout=.05)
    def test_actual_backup_writer_and_plan(self):
        with tempfile.TemporaryDirectory() as d:
            panel=Path(d)/"panel"; panel.mkdir(mode=0o700)
            dest=panel/"backup"/"panel-ops"
            for name,contents in BASE[:-1]: (panel/name).write_bytes(contents)
            def dump(path): path.write_bytes(b"PGDMPfake");path.chmod(0o600)
            toc={"tocListed":True,"tocEntries":1,"dumpServerMajor":17,"dumpToolMajor":17,"currentServerMajor":17,"samePostgresMajor":True}
            with patch.object(backup,"PANEL_DIR",panel),patch.object(backup,"BACKUP_DIR",dest),patch.object(backup,"_db_size",return_value=1),patch.object(backup,"_dump_database",side_effect=dump),patch.object(restore,"_verify_toc",return_value=toc) as verify:
                entry=backup._create_backup()["backup"]
                result=restore.plan(entry["id"])
                self.assertEqual(result["status"],"ok")
                self.assertTrue(result["sameConfigDatabaseCandidate"])
                self.assertFalse(result["applyEnabled"])
                (panel/".env").write_text("different")
                self.assertFalse(restore.plan(entry["id"])["sameConfigDatabaseCandidate"])
                path=dest/entry["id"]; body=bytearray(path.read_bytes());body[-1]^=1;path.write_bytes(body)
                verify.reset_mock()
                self.assertEqual(restore.plan(entry["id"])["reason"],"checksum_mismatch")
                verify.assert_not_called()
    def test_no_apply(self):
        with self.assertRaises(ValueError): restore.dispatch("backup.restore.apply",{})
        self.assertFalse(restore.dispatch("backup.restore.status",{})["applyEnabled"])
