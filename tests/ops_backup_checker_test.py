import datetime as dt
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import tarfile
import tempfile
import time
import unittest
from unittest.mock import patch, Mock

spec = importlib.util.spec_from_file_location(
    "ops_backup_checker", Path(__file__).parent.parent / "src/modules/ops_backup_checker.py"
)
ops = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ops)


class BackupCheckerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.panel = self.root / "panel"
        self.panel.mkdir(mode=0o700)
        self.backup = self.panel / "backup/panel-ops"
        self.checker = self.root / "checker"
        for name, value in {
            ".env": "POSTGRES_PASSWORD=PRIVATE\n",
            "docker-compose.yml": "services: {}\n",
            "docker-compose.override.yml": "services: {}\n",
            "nginx.conf": "proxy_pass http://localhost;\n",
        }.items():
            (self.panel / name).write_text(value)
        self.addCleanup(patch.stopall)
        patch.object(ops, "PANEL_DIR", self.panel).start()
        patch.object(ops, "BACKUP_DIR", self.backup).start()
        patch.object(ops, "CHECKER_DIR", self.checker).start()
        patch.object(ops, "MIN_FREE_BYTES", 1).start()

    def db_mock(self, fail_restore=False, fail_dump=False):
        def run(command, **kwargs):
            self.assertIn("remnawave-db", command)
            self.assertNotIn("PRIVATE", " ".join(command))
            self.assertEqual(kwargs["stderr"], subprocess.DEVNULL)
            self.assertTrue(kwargs["check"])
            self.assertGreater(kwargs["timeout"], 0)
            if "pg_database_size" in command[-1]:
                return subprocess.CompletedProcess(command, 0, stdout=b"4096\n")
            if "pg_dump" in command[-1]:
                if fail_dump:
                    raise subprocess.CalledProcessError(1, command)
                kwargs["stdout"].write(b"PGDMPtest dump")
            elif command[-2:] == ["pg_restore", "--list"]:
                self.assertEqual(os.lseek(kwargs["stdin"].fileno(), 0, os.SEEK_CUR), 0)
                self.assertEqual(kwargs["stdin"].read(5), b"PGDMP")
                if fail_restore:
                    raise subprocess.CalledProcessError(1, command)
            else:
                self.fail(f"Unexpected command: {command}")
            return subprocess.CompletedProcess(command, 0)
        return patch.object(ops.subprocess, "run", side_effect=run)

    def test_status_is_read_only_when_no_archive(self):
        status = ops.dispatch("backup.status", {})
        self.assertEqual(status["status"], "ok")
        self.assertEqual(status["backups"], [])
        self.assertFalse(self.backup.exists())

    def test_create_real_private_archive_and_verified_metadata(self):
        with self.db_mock() as mock:
            response = ops.dispatch("backup.create", {})
        self.assertEqual(mock.call_count, 3)
        self.assertTrue(response["pgRestoreList"])
        entry = response["backup"]
        path = ops.resolve_backup(entry["id"])
        self.assertEqual(entry["filename"], path.name)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.backup.stat().st_mode), 0o700)
        self.assertEqual(entry["sha256"], hashlib.sha256(path.read_bytes()).hexdigest())
        self.assertEqual(entry["sizeBytes"], path.stat().st_size)
        self.assertNotIn("PRIVATE", json.dumps(response))
        self.assertNotIn(str(path.parent), json.dumps(response))
        with tarfile.open(path, "r:gz") as archive:
            self.assertEqual(set(archive.getnames()), {
                ".env", "docker-compose.yml", "docker-compose.override.yml", "nginx.conf", "remnawave-db.dump",
            })
            self.assertEqual(archive.extractfile("remnawave-db.dump").read(), b"PGDMPtest dump")
            self.assertIn(b"PRIVATE", archive.extractfile(".env").read())
        self.assertEqual(ops.dispatch("backup.list", {})["backups"], [entry])

    def test_failed_restore_is_never_published(self):
        with self.db_mock(fail_restore=True):
            with self.assertRaises(RuntimeError):
                ops.dispatch("backup.create", {})
        self.assertEqual(ops.dispatch("backup.list", {})["backups"], [])
        self.assertFalse(any(self.backup.glob("rwx-*")))
        self.assertFalse(any(self.backup.glob(".pending-*")))

    def test_failed_dump_is_never_published(self):
        with self.db_mock(fail_dump=True):
            with self.assertRaises(RuntimeError):
                ops.dispatch("backup.create", {})
        self.assertEqual(ops.dispatch("backup.status", {})["backups"], [])

    def test_low_disk_space_blocks_dump(self):
        with self.db_mock() as mock, patch.object(ops.shutil, "disk_usage", return_value=Mock(free=0)):
            with self.assertRaisesRegex(RuntimeError, "Insufficient"):
                ops.dispatch("backup.create", {})
        self.assertEqual(mock.call_count, 1)
        self.assertFalse(any(self.backup.glob("rwx-*")))

    def test_unrelated_or_orphan_archive_is_never_pruned(self):
        first = dt.datetime(2025, 1, 1, tzinfo=dt.timezone.utc)
        second = first + dt.timedelta(seconds=1)
        with self.db_mock(), patch.object(ops, "_now", return_value=first):
            old = ops.dispatch("backup.create", {})["backup"]["id"]
        with self.db_mock(), patch.object(ops, "_now", return_value=second):
            new = ops.dispatch("backup.create", {})["backup"]["id"]
        orphan = self.backup / "rwx-20240101T000000Z-000000000000.tar.gz"
        orphan.write_bytes(b"not managed")
        orphan.chmod(0o600)
        other = self.backup / "older-backup.tgz"
        other.write_bytes(b"leave alone")
        result = ops.dispatch("backup.prune", {"keep": 1})
        self.assertEqual(result["removed"], [old])
        self.assertEqual([x["id"] for x in result["backups"]], [new])
        self.assertTrue(orphan.exists())
        self.assertTrue(other.exists())
        self.assertFalse((self.backup / old).exists())
        self.assertFalse((self.backup / (old + ".json")).exists())
        with self.assertRaises(ValueError):
            ops.resolve_backup(orphan.name)

    def test_download_strict_identifier_and_symlink(self):
        with self.db_mock():
            entry = ops.dispatch("backup.create", {})["backup"]
        backup_id = entry["id"]
        with self.assertRaises(ValueError):
            ops.resolve_backup("../.env")
        with self.assertRaises(ValueError):
            ops.resolve_backup("/etc/shadow")
        real_file = self.backup / backup_id
        elsewhere = self.root / "outside"
        real_file.rename(elsewhere)
        real_file.symlink_to(elsewhere)
        with self.assertRaises(ValueError):
            ops.resolve_backup(backup_id)
        self.assertEqual(ops.dispatch("backup.list", {})["backups"], [])
        self.assertTrue(elsewhere.exists())

    def test_config_symlink_and_insecure_backup_dir_rejected(self):
        original = self.panel / "nginx.conf"
        original.unlink()
        original.symlink_to(self.panel / ".env")
        with self.db_mock() as mock:
            with self.assertRaisesRegex(RuntimeError, "safely copy"):
                ops.dispatch("backup.create", {})
        mock.assert_not_called()
        self.backup.chmod(0o777)
        with self.assertRaisesRegex(RuntimeError, "Unsafe"):
            ops.dispatch("backup.status", {})

    def test_invalid_operation_args(self):
        for action, payload in (
            ("backup.create", {"path": "/tmp/x"}),
            ("backup.prune", {"keep": 0}),
            ("backup.prune", {"keep": True}),
            ("backup.prune", {"keep": 91}),
            ("backup.prune", {"keep": 2, "path": "abc"}),
            ("checker.status", {"url": "https://example.com"}),
            ("anything.else", {}),
        ):
            with self.subTest(action=action, payload=payload):
                with self.assertRaises(ValueError):
                    ops.dispatch(action, payload)

    def install_checker(self):
        self.checker.mkdir()
        (self.checker / "docker-compose.yml").write_text("services: {}")

    def test_checker_not_installed_no_network(self):
        with patch.object(ops, "_checker_get") as mock:
            status = ops.dispatch("checker.status", {})
        mock.assert_not_called()
        self.assertEqual(status["status"], "not_installed")
        self.assertFalse(status["installed"])

    def test_checker_counts_actual_results_no_raw_details(self):
        self.install_checker()
        checked = int(time.time()) - 3
        payload = {
            "success": True,
            "data": [
                {"online": True, "lastCheck": checked, "name": "PRIVATE"},
                {"online": False, "lastCheck": checked - 2},
                {"online": False, "lastCheck": 0},
                {"online": "false", "lastCheck": checked},
            ],
        }
        with patch.object(ops, "_checker_get", side_effect=[b"OK", json.dumps(payload).encode()]) as mock:
            result = ops.dispatch("checker.check", {})
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["source"], "scheduled")
        self.assertEqual((result["total"], result["available"], result["unavailable"], result["unknown"]), (4, 1, 1, 2))
        self.assertEqual([x.args[0] for x in mock.call_args_list], ["/health", "/api/v1/public/proxies"])
        self.assertNotIn("PRIVATE", json.dumps(result))
        self.assertIsNotNone(result["lastResultAt"])

    def test_checker_http_failure_and_bad_shape_report_unavailable(self):
        self.install_checker()
        with patch.object(ops, "_checker_get", side_effect=RuntimeError("secret details")):
            result = ops.dispatch("checker.status", {})
        self.assertEqual(result["status"], "unavailable")
        self.assertFalse(result["healthy"])
        self.assertNotIn("secret", json.dumps(result))
        with patch.object(ops, "_checker_get", side_effect=[b"OK", b'{"success":false,"data":[]}']):
            result = ops.dispatch("checker.status", {})
        self.assertEqual(result["status"], "unavailable")
        self.assertTrue(result["healthy"])

    def test_checker_http_bound_and_no_redirect(self):
        conn = Mock()
        response = Mock(status=200)
        response.__enter__ = Mock(return_value=response)
        response.__exit__ = Mock(return_value=False)
        response.read1.return_value = b"123456789"
        conn.getresponse.return_value = response
        with patch.object(ops.http.client, "HTTPConnection", return_value=conn) as connection:
            with self.assertRaisesRegex(RuntimeError, "too large"):
                ops._checker_get("/health", 8)
            connection.assert_called_once_with("127.0.0.1", 2112, timeout=2)
            conn.close.assert_called_once()
            response.status = 302
            with self.assertRaisesRegex(RuntimeError, "unavailable"):
                ops._checker_get("/health", 8)


if __name__ == "__main__":
    unittest.main()
