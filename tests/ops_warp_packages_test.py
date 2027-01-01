import json
from contextlib import ExitStack
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch, Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src/modules'))
import ops_warp_remote as r
import ops_warp as w


class WarpPackagesTest(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.conf = self.root / 'wireguard' / 'warp.conf'
        self.state = self.root / 'packages.json'
        self.db = {}
        self.calls = []
        self.links = []
        self.units = {}
        self.extra_purge = []
        self.purge_fails = False
        self.install_set = {
            'wireguard-tools': 'libwg',
            'libwg': '',
        }
        self.add('libc6')
        self.add('nftables')
        self.stack.enter_context(patch.object(r, 'CONF', self.conf))
        self.stack.enter_context(patch.object(r, 'PKG_STATE', self.state))
        self.stack.enter_context(patch.object(r, 'CGROUP_ROOT', self.root / 'cgroup'))
        self.stack.enter_context(patch.object(r, 'read', side_effect=self.read))
        self.stack.enter_context(patch.object(r, 'atomic_write', side_effect=self.write))
        self.stack.enter_context(patch.object(r, '_pkg_command', side_effect=self.pkg_command))
        self.stack.enter_context(patch.object(r, 'run', side_effect=self.run_command))
        self.stack.enter_context(patch.object(r.shutil, 'which', side_effect=lambda n: '/usr/bin/' + n))

    def add(self, name, depends='', state='installed', provides=''):
        self.db[name] = {'state': state, 'depends': depends, 'provides': provides}

    def read(self, path, mode=0o022):
        return Path(path).read_bytes() if Path(path).exists() else None

    def write(self, path, data, mode=0o644):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_bytes(data)

    def installed(self, name):
        return name in self.db and self.db[name]['state'] == 'installed'

    def pkg_command(self, argv, timeout=30, env=None):
        self.calls.append(list(argv))
        if argv[0] == 'dpkg-query':
            return 0, '\n'.join(
                f"{n}\t{i['state']}\t,{i['depends']}\t{i['provides']}" for n, i in self.db.items()
            )
        if argv[:2] == ['apt-get', '-s'] and argv[2] == 'install':
            return 0, '\n'.join(
                f'Inst {n} (1.0)' for n in self.install_set if not self.installed(n)
            )
        if argv[:2] == ['apt-get', '-s'] and argv[2] == 'purge':
            return 0, '\n'.join(f'Purg {n} [1.0]' for n in [*argv[4:], *self.extra_purge])
        if argv[:2] == ['apt-get', 'purge']:
            if self.purge_fails:
                return 100, ''
            for n in argv[3:]:
                self.db.pop(n, None)
            return 0, ''
        if argv[:3] == ['ip', '-j', '-d']:
            return 0, json.dumps([
                {'ifname': n, 'linkinfo': {'info_kind': 'wireguard'}} for n in self.links
            ])
        raise AssertionError(argv)

    def run_command(self, argv, timeout=8, cwd=None, env=None):
        self.calls.append(list(argv))
        if argv[:2] == ['wg', 'show']:
            return 0, ' '.join(self.links)
        if argv[:2] == ['systemctl', 'list-units']:
            pattern = argv[-1]
            if pattern == r.WG_SLICE and r.WG_SLICE in self.units:
                return 0, f'{r.WG_SLICE} loaded {self.units[r.WG_SLICE]} active Slice'
            if pattern.startswith('wg-quick@'):
                return 0, '\n'.join(
                    f'{n} loaded {st} running Service' for n, st in self.units.items()
                    if n.startswith('wg-quick@')
                )
            return 0, ''
        if argv[:2] == ['systemctl', 'show']:
            return 0, 'ControlGroup=/system.slice/' + r.WG_SLICE
        if argv[:2] == ['systemctl', 'stop']:
            self.units.pop(argv[2], None)
            return 0, ''
        if argv[:2] == ['apt-get', 'update']:
            return 0, ''
        if argv[:2] == ['apt-get', 'install']:
            for n, dep in self.install_set.items():
                if not self.installed(n):
                    self.add(n, dep)
            if self.fail_install:
                return 100, ''
            # Stop the rest of the WARP install so the test can inspect rollback,
            # unless the test wants to preserve the recorded state.
            raise StopInstall()
        if argv[0] in ('modprobe', 'systemctl'):
            return 0, ''
        raise AssertionError(argv)

    fail_install = False

    def record(self, added):
        r._save_pkg_state({'version': 1, 'requested': list(added), 'absentBefore': list(added), 'added': list(added)})

    def purges(self):
        return [c[3:] for c in self.calls if c[:3] == ['apt-get', 'purge', '-y']]

    def do_uninstall(self):
        backup = self.root / 'backups'
        initial = {
            'fingerprint': 'fp', 'installed': True, 'active': True,
            'autostart': True, 'watchdogMinutes': 0, 'hasAccount': True,
            'interface': True, 'guardLoaded': True,
        }
        clean = {**initial, 'installed': False, 'active': False, 'interface': False, 'guardLoaded': False}
        self.conf.parent.mkdir(parents=True, exist_ok=True)
        self.conf.write_bytes(b'config')

        def cleanup(**kwargs):
            self.conf.unlink(missing_ok=True)

        with patch.object(r, 'status', side_effect=[initial, clean]), \
             patch.object(r, 'BACKUP_ROOT', backup), \
             patch.object(r, 'ensure_root_dir', side_effect=lambda p, mode=0o755: Path(p).mkdir(parents=True, exist_ok=True)), \
             patch.object(r, '_cleanup_warp_runtime', side_effect=cleanup):
            return r.uninstall('fp', False, 'a' * 32)

    def do_install(self, wg=False, nft=True):
        pre = {'fingerprint': 'fp', 'ok': True, 'errors': [], 'arch': 'x86_64',
               'wgInstalled': wg, 'nftInstalled': nft, 'pinned': {}}
        with patch.object(r, 'preflight_install', return_value=pre), \
             patch.object(r, 'download_verified', return_value=True) as _, \
             patch.object(r, 'extract_pinned_files'), \
             patch.object(r, '_cleanup_warp_runtime') as cleanup:
            # download_verified normally writes the downloaded files.
            def download(url, expected, dest, max_bytes=0):
                Path(dest).write_bytes(b'data')
                return True
            r.download_verified.side_effect = download
            try:
                r.install('fp', {'active': True, 'autostart': True, 'watchdogMinutes': 0})
            finally:
                self.runtime_cleanup = cleanup

    def test_install_records_only_absent_packages_and_rollback_purges_them(self):
        snapshots = []
        original = r._remove_packages

        def remove(**kw):
            snapshots.append(json.loads(self.state.read_text()))
            return original(**kw)

        self.units[r.WG_SLICE] = 'active'
        with patch.object(r, '_remove_packages', side_effect=remove):
            with self.assertRaises(StopInstall):
                self.do_install()
        self.assertEqual(snapshots[0]['absentBefore'], ['libwg', 'wireguard-tools'])
        self.assertEqual(snapshots[0]['added'], ['libwg', 'wireguard-tools'])
        self.assertEqual(self.purges(), [['libwg', 'wireguard-tools']])
        self.assertTrue(self.installed('nftables'))
        self.assertTrue(self.installed('libc6'))
        self.assertFalse(self.state.exists())
        self.assertNotIn(r.WG_SLICE, self.units)

    def test_partial_apt_failure_rolls_back_only_new_packages(self):
        self.add('libwg')
        self.fail_install = True
        with self.assertRaises(r.WarpError):
            self.do_install()
        self.assertEqual(self.purges(), [['wireguard-tools']])
        self.assertTrue(self.installed('libwg'))

    def test_uninstall_purges_recorded_packages_and_keeps_backup(self):
        self.add('wireguard-tools', 'libwg')
        self.add('libwg')
        self.record(['wireguard-tools', 'libwg'])
        self.units[r.WG_SLICE] = 'active'
        result = self.do_uninstall()
        self.assertEqual(self.purges(), [['libwg', 'wireguard-tools']])
        self.assertEqual(result['packages']['purged'], ['libwg', 'wireguard-tools'])
        self.assertFalse(result['packages']['legacy'])
        expected = self.root / 'backups' / ('uninstall-' + 'a' * 32)
        self.assertEqual(result['backupPath'], str(expected))
        self.assertEqual((expected / 'warp.conf').read_bytes(), b'config')
        self.assertTrue((expected / 'state.json').is_file())
        self.assertNotIn(r.WG_SLICE, self.units)
        self.assertFalse(self.state.exists())
        self.assertFalse(any('autoremove' in c for c in self.calls))

    def test_preexisting_wireguard_is_kept(self):
        self.add('wireguard-tools')
        self.record([])
        result = self.do_uninstall()
        self.assertEqual(self.purges(), [])
        self.assertTrue(self.installed('wireguard-tools'))
        self.assertEqual(result['packages']['purged'], [])

    def test_install_with_existing_tools_records_empty_ownership(self):
        self.add('wireguard-tools')
        saved = []
        original = r._save_pkg_state

        def save(record):
            saved.append(json.loads(json.dumps(record)))
            original(record)

        with patch.object(r, '_save_pkg_state', side_effect=save), \
             patch.object(r, 'WGCF_BIN', self.root / 'wgcf'), \
             patch.object(r, 'WGCF_DIR', self.root / 'opt' / 'wgcf'), \
             patch.object(r, 'WGCF_ACCOUNT', self.root / 'opt' / 'wgcf' / 'account'), \
             patch.object(r, 'ensure_root_dir', side_effect=StopInstall()):
            with self.assertRaises(StopInstall):
                self.do_install(wg=True, nft=True)
        self.assertEqual(saved[0]['added'], [])
        self.assertEqual(self.purges(), [])
        self.assertTrue(self.installed('wireguard-tools'))

    def test_residual_configuration_is_not_claimed(self):
        self.add('wireguard-tools', state='config-files')
        snapshots = []
        original = r._record_installed_packages

        def capture(*args):
            original(*args)
            snapshots.append(json.loads(self.state.read_text()))

        with patch.object(r, '_record_installed_packages', side_effect=capture):
            with self.assertRaises(StopInstall):
                self.do_install()
        self.assertEqual(snapshots[0]['added'], ['libwg'])
        self.assertIn('wireguard-tools', self.db)

    def test_legacy_uninstall_purges_unused_wireguard(self):
        self.add('wireguard-tools')
        result = self.do_uninstall()
        self.assertTrue(result['packages']['legacy'])
        self.assertEqual(result['packages']['purged'], ['wireguard-tools'])
        self.assertTrue(self.installed('nftables'))

    def test_legacy_keeps_wireguard_when_other_interface_exists(self):
        self.add('wireguard-tools')
        self.links = ['wg0']
        result = self.do_uninstall()
        self.assertEqual(self.purges(), [])
        self.assertEqual(result['packages']['kept'], ['wireguard-tools'])
        self.assertIn('wg0', ' '.join(result['packages']['messages']))

    def test_legacy_keeps_wireguard_when_other_config_exists(self):
        self.add('wireguard-tools')
        self.conf.parent.mkdir(parents=True)
        (self.conf.parent / 'other.conf').write_text('other')
        result = self.do_uninstall()
        self.assertEqual(self.purges(), [])
        self.assertEqual(result['packages']['kept'], ['wireguard-tools'])
        self.assertIn('/etc/wireguard', ' '.join(result['packages']['messages']))

    def test_reverse_dependency_keeps_required_package(self):
        self.add('wireguard-tools', 'libwg')
        self.add('libwg')
        self.add('custom-vpn', 'wireguard-tools')
        self.record(['wireguard-tools', 'libwg'])
        result = self.do_uninstall()
        self.assertEqual(self.purges(), [])
        self.assertEqual(result['packages']['kept'], ['libwg', 'wireguard-tools'])

    def test_unexpected_apt_removal_prevents_purge(self):
        self.add('wireguard-tools')
        self.record(['wireguard-tools'])
        self.extra_purge = ['libc6']
        result = self.do_uninstall()
        self.assertEqual(self.purges(), [])
        self.assertEqual(result['packages']['failed'], ['wireguard-tools'])
        self.assertTrue(self.installed('libc6'))

    def test_purge_failure_is_reported_with_backup(self):
        self.add('wireguard-tools')
        self.record(['wireguard-tools'])
        self.purge_fails = True
        result = self.do_uninstall()
        self.assertEqual(result['packages']['failed'], ['wireguard-tools'])
        self.assertTrue(Path(result['backupPath']).is_dir())

    def test_corrupt_record_does_not_fall_back_to_legacy(self):
        self.add('wireguard-tools')
        self.state.write_text('{"version":1,"requested":[],"absentBefore":[],"added":["wireguard-tools"]}')
        result = self.do_uninstall()
        self.assertEqual(self.purges(), [])
        self.assertTrue(result['packages']['failed'])

    def test_slice_with_another_tunnel_is_not_stopped(self):
        self.units[r.WG_SLICE] = 'active'
        self.units['wg-quick@other.service'] = 'active'
        self.assertFalse(r._stop_empty_wg_slice())
        self.assertIn(r.WG_SLICE, self.units)

    def test_slice_with_cgroup_process_is_not_stopped(self):
        self.units[r.WG_SLICE] = 'active'
        cg = self.root / 'cgroup' / 'system.slice' / r.WG_SLICE
        cg.mkdir(parents=True)
        (cg / 'cgroup.procs').write_text('123\n')
        self.assertFalse(r._stop_empty_wg_slice())
        self.assertIn(r.WG_SLICE, self.units)

    def test_interrupted_install_recovery_purges_recorded_packages(self):
        self.add('wireguard-tools')
        self.record(['wireguard-tools'])
        clean = {'installed': False, 'active': False, 'interface': False, 'guardLoaded': False}
        with patch.object(r, '_cleanup_warp_runtime'), patch.object(r, 'status', return_value=clean):
            r.cleanup_partial(False)
        self.assertEqual(self.purges(), [['wireguard-tools']])

    def test_panel_returns_package_cleanup_and_backup(self):
        panel = Mock()
        node = '11111111-1111-4111-8111-111111111111'
        spec = w.parse({'nodeUuid': node, 'operation': 'uninstall', 'active': False,
                        'autostart': False, 'watchdogMinutes': 0, 'domains': [], 'inbounds': []})
        snap = {'remote': {'fingerprint': 'fp'}}
        packages = {'legacy': True, 'purged': [], 'kept': ['wireguard-tools'],
                    'failed': [], 'messages': ['wireguard-tools оставлен']}
        response = {'installed': False, 'active': False, 'guardLoaded': False,
                    'backupPath': '/var/lib/remnawave-warp-backups/uninstall-x',
                    'accountKept': False, 'packages': packages, 'wgSliceStopped': True}
        with patch.object(w, 'STATE_DIR', self.root), \
             patch.object(w.b, 'write_state', side_effect=lambda path, value: Path(path).write_text(json.dumps(value))), \
             patch.object(w.b.ops_backup_checker if hasattr(w.b, 'ops_backup_checker') else w.ops_backup_checker,
                          'dispatch', return_value={'status': 'ok', 'pgRestoreList': True, 'backup': {'id': 'bk'}}), \
             patch.object(w, 'snapshot', return_value=(snap, Mock())), \
             patch.object(w, 'ssh_helper', return_value=response):
            result = w.apply(panel, spec, snap, Mock())
        self.assertEqual(result['status'], 'ok')
        self.assertEqual(result['packages'], packages)
        self.assertTrue(result['wgSliceStopped'])
        self.assertEqual(result['nodeBackupPath'], response['backupPath'])


class StopInstall(Exception):
    pass


if __name__ == '__main__':
    unittest.main()
