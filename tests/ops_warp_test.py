import base64
import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch, Mock

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src/modules'))
import ops_warp as w
import ops_warp_remote as r
import ops_bridge as b
import ops_daemon as daemon

NODE='11111111-1111-4111-8111-111111111111'
IN='22222222-2222-4222-8222-222222222222'
PROF='33333333-3333-4333-8333-333333333333'
KEY=base64.b64encode(b'a'*32).decode()
CONF=f'[Interface]\nPrivateKey = {KEY}\nAddress = 172.16.0.2/32\nMTU = 1280\nTable = off\n[Peer]\nPublicKey = {KEY}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 162.159.192.1:2408\nPersistentKeepalive = 25\n'.encode()
SPEC={'nodeUuid':NODE,'operation':'route-add','active':True,'autostart':True,'watchdogMinutes':5,'domains':['example.com'],'inbounds':[IN]}
DIRECT={'tag':'DIRECT','protocol':'freedom'}
BLOCK={'tag':'BLOCK','protocol':'blackhole'}
RULE={'type':'field','protocol':['bittorrent'],'outboundTag':'BLOCK'}
DEFAULT={'type':'field','network':'tcp,udp','outboundTag':'DIRECT'}
CONFIG={'inbounds':[{'tag':'test','protocol':'vless','port':443}],'outbounds':[DIRECT,BLOCK],'routing':{'rules':[RULE,DEFAULT]}}
CHAIN={'family':'inet','table':'warp_native','name':'warp_native_killswitch','type':'filter','hook':'output','prio':-150,'policy':'accept'}
GUARD_RULE={'family':'inet','table':'warp_native','chain':'warp_native_killswitch','expr':[
 {'match':{'op':'==','left':{'meta':{'key':'mark'}},'right':51888}},
 {'match':{'op':'!=','left':{'meta':{'key':'oifname'}},'right':'warp'}},
 {'counter':{'bytes':123,'packets':4}}, {'drop':None}]}


class WarpRemoteTest(unittest.TestCase):
    def test_strict_valid_config(self):
        self.assertTrue(r.valid_config(CONF))
        for change in (CONF.replace(b'Table = off',b'Table = auto'), CONF+b'PostUp = bad\n',
          CONF.replace(b'Table = off',b'Table = off\nDNS = 8.8.8.8'), CONF.replace(b'172.16.0.2/32',b'::1/128'),
          CONF.replace(b'162.159.192.1:2408',b'8.8.8.8:1234'), CONF.replace(b'0.0.0.0/0',b'0.0.0.0/0, ::/0')):
            self.assertFalse(r.valid_config(change))

    def test_cron_exact(self):
        for i in [5,10,15,30]:
            self.assertEqual(r.watchdog_interval((r.HEADER+r.LINE.format(i)).encode()),i)
        self.assertEqual(r.watchdog_interval(None),0)
        self.assertIsNone(r.watchdog_interval(b'*/1 * * * * root /tmp/evil\n'))
        self.assertFalse(r.valid_watch_config(b'RESTART_COOLDOWN=$(bad)'))
        self.assertFalse(r.valid_watch_config(b'RESTART_COOLDOWN=1'))
        self.assertTrue(r.valid_watch_config(b'RESTART_COOLDOWN=120\nLOG_MAX_LINES=1000\n'))

    def test_only_exact_guard(self):
        baseline=[{'chain':CHAIN},{'rule':GUARD_RULE}]
        self.assertTrue(r.valid_guard(json.dumps({'nftables':baseline})))
        for change in ([{'chain':CHAIN}],baseline+baseline,baseline+[{'rule':GUARD_RULE}]):
            self.assertFalse(r.valid_guard(json.dumps({'nftables':change})))
        bad=copy.deepcopy(baseline);bad[1]['rule']['expr'][0]['match']['right']=1
        self.assertFalse(r.valid_guard(json.dumps({'nftables':bad})))
        bad=copy.deepcopy(baseline);bad[1]['rule']['expr'][-1]={'accept':None}
        self.assertFalse(r.valid_guard(json.dumps({'nftables':bad})))

    def test_service_stale_or_unreviewed_refuses_before_mutation(self):
        with patch.object(r,'status',return_value={'fingerprint':'other','manageable':True}),patch.object(r,'systemctl') as ctl:
            with self.assertRaises(ValueError):r.apply('old',{'active':True,'autostart':True,'watchdogMinutes':0})
            ctl.assert_not_called()
        with patch.object(r,'status',return_value={'fingerprint':'old','manageable':False}),patch.object(r,'systemctl') as ctl:
            with self.assertRaises(ValueError):r.apply('old',{'active':True,'autostart':True,'watchdogMinutes':0})
            ctl.assert_not_called()

    def test_service_stop_disables_watchdog_first(self):
        old={'fingerprint':'old','manageable':True,'active':True,'autostart':True,'watchdogMinutes':5,'guardLoaded':True,'guardActive':True}
        cur={**old,'watchdogMinutes':0}
        final={**cur,'active':False,'autostart':False}
        events=[]
        with patch.object(r,'status',side_effect=[old,cur,final,final]),patch.object(r,'write_cron',side_effect=lambda n,e:events.append(('cron',n,e))),patch.object(r,'systemctl',side_effect=lambda *a:events.append(a)),patch.object(r,'enabled',return_value=True),patch.object(r,'wait_watchdog_idle'):
            self.assertEqual(r.apply('old',{'active':False,'autostart':False,'watchdogMinutes':0}),final)
        self.assertEqual(events,[('cron',0,5),('stop',r.UNIT),('disable',r.UNIT)])

    def test_service_restart_needs_guard(self):
        old={'fingerprint':'old','manageable':True,'active':True,'watchdogMinutes':0,'guardEnabled':False,'guardActive':False,'guardLoaded':False}
        with patch.object(r,'status',return_value=old),patch.object(r,'systemctl') as ctl,patch.object(r,'wait_watchdog_idle'):
            with self.assertRaises(ValueError):r.apply('old',{'active':True,'autostart':True,'watchdogMinutes':0},True)
            ctl.assert_not_called()


class WarpPanelTest(unittest.TestCase):
    def test_valid_plan_input(self):
        self.assertEqual(w.parse(SPEC),SPEC)
        for changes in ({'domains':['domain:example.com']},{'domains':['../example.com']}, {'domains':['1.1.1.1']},
            {'domains':['example.com;bad']},{'domains':['example.com','example.com']},{'inbounds':[IN,IN]},
            {'watchdogMinutes':2},{'active':'true'},{'watchdogMinutes':True},{'operation':'shell'}, {'command':'bad'}):
            with self.assertRaises((ValueError,b.BridgeError)):w.parse({**SPEC,**changes})

    def test_rule_preserves_original_block_and_direct(self):
        original=copy.deepcopy(CONFIG)
        out=w.new_config({'config':CONFIG},['test'],'route-add',['example.com'])
        self.assertEqual(out['routing']['rules'][0],RULE)
        self.assertEqual(out['routing']['rules'][1],{'type':'field','inboundTag':['test'],'domain':['domain:example.com'],'outboundTag':w.TAG})
        self.assertEqual(out['routing']['rules'][2],DEFAULT)
        self.assertEqual(out['outbounds'][:2],CONFIG['outbounds'])
        self.assertEqual(out['outbounds'][-1]['streamSettings']['sockopt']['mark'],51888)
        updated=w.new_config({'config':out},['test'],'route-update',['other.com'])
        self.assertEqual(updated['routing']['rules'][1]['domain'],['domain:other.com'])
        self.assertEqual(updated['routing']['rules'][0],RULE)
        self.assertEqual(w.new_config({'config':updated},[],'route-remove',[]),original)
        self.assertEqual(CONFIG,original)

    def test_conflicts_refused(self):
        for config in ({**CONFIG,'outbounds':[BLOCK,DIRECT]}, {**CONFIG,'routing':{'rules':[DEFAULT,RULE]}},
                       {**CONFIG,'routing':{'rules':[{'type':'field','network':'udp,tcp','outboundTag':'BLOCK'}]}},
                       {**CONFIG,'outbounds':[DIRECT,BLOCK,{'tag':'warp-out'}]}, {**CONFIG,'snippets':['x']}):
            with self.assertRaises(b.BridgeError):w.new_config({'config':config},['test'],'route-add',['example.com'])

    def test_removal_of_modified_or_referenced_outbound_refused(self):
        cfg=w.new_config({'config':CONFIG},['test'],'route-add',['example.com'])
        bad=copy.deepcopy(cfg);bad['outbounds'][-1]['streamSettings']['sockopt']['mark']=42
        with self.assertRaises(b.BridgeError):w.new_config({'config':bad},[],'route-remove',[])
        bad=copy.deepcopy(cfg);bad['outbounds'].append({'tag':'other','proxySettings':{'tag':w.TAG}})
        with self.assertRaises(b.BridgeError):w.new_config({'config':bad},[],'route-remove',[])

    def test_daemon_action_confirmation(self):
        with tempfile.TemporaryDirectory() as d:
            ops=daemon.Ops(d)
            for act in ('warp.apply','warp.recover'):
                self.assertFalse(ops.submit(act,{'planId':'f'*32})['ok'])
            self.assertIn('warp.status',ops.submit('capabilities',{})['result']['supportedActions'])
            self.assertNotIn('warp.shell',ops.submit('capabilities',{})['result']['supportedActions'])

    def test_failed_backup_never_touches_node_or_profile(self):
        snap={'profileUuid':PROF,'oldConfig':CONFIG,'newConfig':CONFIG,'remote':{}}
        panel=Mock();rem=Mock()
        with tempfile.TemporaryDirectory() as d,patch.object(w,'STATE_DIR',Path(d)),patch.object(w.ops_backup_checker,'dispatch',return_value={'status':'error'}),patch.object(w,'snapshot') as fresh,patch.object(w,'ssh_helper') as ssh:
            res=w.apply(panel,SPEC,snap,rem)
            self.assertEqual(res['rollback'],'not_needed')
            fresh.assert_not_called();ssh.assert_not_called();panel.request.assert_not_called()
            self.assertEqual(list(Path(d).iterdir()),[])

    def test_full_queue_plan_apply_and_remove(self):
        row={'uuid':NODE,'name':'Test','address':'test.invalid','isConnected':True,'configProfile':{'activeConfigProfileUuid':PROF,'activeInbounds':[IN]}}
        profile={'uuid':PROF,'name':'Dedicated','config':copy.deepcopy(CONFIG),'inbounds':[{'uuid':IN,'tag':'test'}]}
        panel=Mock()
        panel.node.return_value=row
        panel.nodes.return_value=[row]
        panel.profile.side_effect=lambda *a:copy.deepcopy(profile)
        def request(method, path, body):
            self.assertEqual((method,path),('PATCH','config-profiles'))
            profile['config']=copy.deepcopy(body['config'])
        panel.request.side_effect=request
        remote_state={'manageable':True,'active':True,'autostart':True,'watchdogMinutes':5,'guardActive':True,'guardEnabled':True,'guardLoaded':True,'interface':True,'fingerprint':'test'}
        rem=Mock();rem.run.return_value='8.8.4.4'
        def ssh(remote,action,**kw):
            return {'connected':True} if action=='probe' else copy.deepcopy(remote_state)
        with tempfile.TemporaryDirectory() as d,patch.object(w,'STATE_DIR',Path(d)/'warp'),patch.object(w.b,'Panel',return_value=panel),patch.object(w.b,'resolve_node_address',return_value='192.0.2.1'),patch.object(w.b,'Remote',return_value=rem),patch.object(w,'ssh_helper',side_effect=ssh),patch.object(w.ops_backup_checker,'dispatch',return_value={'status':'ok','pgRestoreList':True,'backup':{'id':'test'}}):
            ops=daemon.Ops(Path(d)/'state')
            def job(action,payload,confirm=False):
                ident=ops.submit(action,payload,confirm)['result']['jobId']
                ops.work_one(False)
                done=ops.submit('job.status',{'id':ident})['result']
                self.assertEqual(done['state'],'succeeded')
                return done['result']
            plan=job('warp.plan',SPEC)
            self.assertEqual(plan['status'],'ok')
            panel.request.assert_not_called()
            self.assertEqual(job('warp.apply',{'planId':plan['planId']},True)['status'],'ok')
            self.assertEqual(w.managed_rule(profile['config'])['domain'],['domain:example.com'])
            spec={**SPEC,'operation':'route-remove','domains':[],'inbounds':[]}
            plan=job('warp.plan',spec)
            self.assertEqual(plan['status'],'ok')
            self.assertEqual(job('warp.apply',{'planId':plan['planId']},True)['status'],'ok')
            self.assertEqual(profile['config'],CONFIG)
            self.assertEqual(panel.request.call_count,2)

    def test_stale_plan_refuses_before_mutation(self):
        with tempfile.TemporaryDirectory() as d,patch.object(w,'STATE_DIR',Path(d)),patch.object(w.b,'Panel'),patch.object(w,'snapshot',return_value=({'changed':True},Mock())),patch.object(w,'apply') as apply:
            ident='a'*32; b.write_state(Path(d)/('plan-'+ident+'.json'),{'id':ident,'created':w.time.time(),'digest':'bad','spec':SPEC})
            result=w.dispatch('warp.apply',{'planId':ident})
            self.assertEqual(result['status'],'error')
            apply.assert_not_called();self.assertFalse((Path(d)/('plan-'+ident+'.json')).exists())




class WarpInstallUninstallTest(unittest.TestCase):
    def test_pins_match_edition_sh(self):
        ed = (Path(__file__).resolve().parents[1] / 'src/modules/edition.sh').read_text('utf-8')
        self.assertIn(f'RWX_WARP_UPSTREAM_VERSION="{r.PINNED_UPSTREAM_VERSION}"', ed)
        self.assertIn(f'RWX_WARP_UPSTREAM_COMMIT="{r.PINNED_UPSTREAM}"', ed)
        self.assertIn(f'RWX_WARP_INSTALL_SH_SHA256="{r.PINNED_INSTALL_SH_SHA256}"', ed)
        self.assertIn(f'RWX_WARP_WGCF_VERSION="{r.PINNED_WGCF_VERSION}"', ed)
        self.assertIn(f'RWX_WARP_WGCF_AMD64_SHA256="{r.PINNED_WGCF_ARCH["x86_64"][1]}"', ed)
        self.assertIn(f'RWX_WARP_WGCF_ARM64_SHA256="{r.PINNED_WGCF_ARCH["aarch64"][1]}"', ed)
        self.assertIn(f'RWX_WARP_WGCF_ARMV7_SHA256="{r.PINNED_WGCF_ARCH["armv7l"][1]}"', ed)

    def test_render_warp_conf_strips_ipv6_and_dns(self):
        profile = (
            f'[Interface]\n'
            f'PrivateKey = {KEY}\n'
            f'Address = 172.16.0.2/32, 2606:4700:110:8a36::2/128\n'
            f'DNS = 1.1.1.1\n'
            f'MTU = 1280\n\n'
            f'[Peer]\n'
            f'PublicKey = {KEY}\n'
            f'AllowedIPs = 0.0.0.0/0, ::/0\n'
            f'Endpoint = engage.cloudflareclient.com:2408\n'
        ).encode('utf-8')
        rendered = r.render_warp_conf(profile)
        self.assertTrue(r.valid_config(rendered))
        self.assertIn(b'Address = 172.16.0.2/32', rendered)
        self.assertNotIn(b'2606:4700', rendered)
        self.assertNotIn(b'DNS', rendered)
        self.assertIn(b'Table = off', rendered)
        self.assertIn(b'Endpoint = 162.159.192.1:2408', rendered)
        self.assertIn(b'PersistentKeepalive = 25', rendered)

    def test_render_warp_conf_rejects_missing_ipv4(self):
        profile = f'[Interface]\nPrivateKey = {KEY}\nAddress = 2606:4700::2/128\nMTU = 1280\n[Peer]\nPublicKey = {KEY}\n'.encode()
        with self.assertRaises(r.WarpError):
            r.render_warp_conf(profile)

    def test_extract_pinned_files_rejects_tampered(self):
        with self.assertRaises(r.WarpError):
            r.extract_pinned_files(b'#!/bin/bash\necho evil\n')

    def test_parse_install_and_uninstall(self):
        inst = {'nodeUuid': NODE, 'operation': 'install', 'active': True, 'autostart': True, 'watchdogMinutes': 5, 'domains': [], 'inbounds': []}
        self.assertEqual(w.parse(inst), inst)
        uninst = {'nodeUuid': NODE, 'operation': 'uninstall', 'active': False, 'autostart': False, 'watchdogMinutes': 0, 'domains': [], 'inbounds': [], 'keepAccount': True}
        self.assertEqual(w.parse(uninst), uninst)
        # Invalid combos
        for bad in (
            {**inst, 'active': False},
            {**inst, 'keepAccount': True},
            {**inst, 'domains': ['example.com'], 'inbounds': [IN]},
            {**uninst, 'active': True},
            {**uninst, 'autostart': True},
            {**uninst, 'watchdogMinutes': 5},
            {**uninst, 'keepAccount': 'yes'},
        ):
            with self.assertRaises(b.BridgeError):
                w.parse(bad)

    def test_uninstall_refused_when_profile_has_warp_route(self):
        cfg_with_warp = copy.deepcopy(CONFIG)
        cfg_with_warp['outbounds'].append(copy.deepcopy(w.OUTBOUND))
        panel = Mock()
        panel.node.return_value = {'uuid': NODE, 'name': 'n1', 'address': '1.2.3.4', 'isDisabled': False, 'isConnected': True,
                                   'configProfile': {'activeConfigProfileUuid': PROF, 'activeInbounds': [IN]}}
        panel.profile.return_value = {'uuid': PROF, 'name': 'p1', 'config': cfg_with_warp}
        spec = w.parse({'nodeUuid': NODE, 'operation': 'uninstall', 'active': False, 'autostart': False, 'watchdogMinutes': 0, 'domains': [], 'inbounds': [], 'keepAccount': False})
        with patch.object(b, 'resolve_node_address', return_value='1.2.3.4'), patch.object(b, 'Remote', return_value=Mock()), \
             patch.object(w, 'ssh_helper', return_value={'installed': True, 'fingerprint': 'fp1'}):
            with self.assertRaises(b.BridgeError) as ctx:
                w.snapshot(panel, spec)
            self.assertIn('маршрут WARP', str(ctx.exception))

    def test_install_plan_apply_and_recover(self):
        with tempfile.TemporaryDirectory() as td:
            panel = Mock()
            panel.node.return_value = {'uuid': NODE, 'name': 'n1', 'address': '1.2.3.4', 'isDisabled': False, 'isConnected': True,
                                       'configProfile': {'activeConfigProfileUuid': PROF, 'activeInbounds': [IN]}}
            panel.profile.return_value = {'uuid': PROF, 'name': 'p1', 'config': copy.deepcopy(CONFIG)}
            remote_status = {'installed': False, 'fingerprint': 'fp0', 'hasAccount': False, 'arch': 'x86_64', 'archSupported': True}
            pre_ok = {'ok': True, 'errors': [], 'arch': 'x86_64', 'freeMb': 2048, 'hasExistingAccount': False, 'wgInstalled': True, 'nftInstalled': True,
                      'fingerprint': 'fp0', 'pinned': {'upstream': r.PINNED_UPSTREAM, 'upstreamVersion': '3.0', 'wgcfVersion': 'v2.3.1'}}
            inst_ok = {'manageable': True, 'active': True, 'guardLoaded': True, 'probe': {'connected': True, 'mode': 'on'}, 'pinned': pre_ok['pinned']}
            def fake_ssh(_rem, action, **_kw):
                if action == 'status': return remote_status
                if action == 'preflight_install': return pre_ok
                if action == 'install': return inst_ok
                raise AssertionError(action)
            with patch.object(w, 'STATE_DIR', Path(td)), \
                 patch.object(b, 'Panel', return_value=panel), \
                 patch.object(b, 'resolve_node_address', return_value='1.2.3.4'), patch.object(b, 'Remote', return_value=Mock()), \
                 patch.object(w, 'ssh_helper', side_effect=fake_ssh), \
                 patch.object(w.ops_backup_checker, 'dispatch', return_value={'status': 'ok', 'pgRestoreList': True, 'backup': {'id': 'bk1'}}):
                plan_res = w.dispatch('warp.plan', {'nodeUuid': NODE, 'operation': 'install', 'active': True, 'autostart': True, 'watchdogMinutes': 5, 'domains': [], 'inbounds': []})
                self.assertEqual(plan_res['status'], 'ok')
                self.assertEqual(plan_res['preflight']['arch'], 'x86_64')
                apply_res = w.dispatch('warp.apply', {'planId': plan_res['planId']})
                self.assertEqual(apply_res['status'], 'ok')
                self.assertEqual(apply_res['probe']['mode'], 'on')

    def test_install_failure_triggers_rollback(self):
        with tempfile.TemporaryDirectory() as td:
            panel = Mock()
            panel.node.return_value = {'uuid': NODE, 'name': 'n1', 'address': '1.2.3.4', 'isDisabled': False, 'isConnected': True,
                                       'configProfile': {'activeConfigProfileUuid': PROF, 'activeInbounds': [IN]}}
            panel.profile.return_value = {'uuid': PROF, 'name': 'p1', 'config': copy.deepcopy(CONFIG)}
            remote_status = {'installed': False, 'fingerprint': 'fp0', 'hasAccount': False, 'arch': 'x86_64', 'archSupported': True}
            pre_ok = {'ok': True, 'errors': [], 'arch': 'x86_64', 'freeMb': 2048, 'hasExistingAccount': False, 'wgInstalled': True, 'nftInstalled': True, 'fingerprint': 'fp0', 'pinned': {}}
            calls = []
            def fake_ssh(_rem, action, **kw):
                calls.append((action, kw))
                if action == 'status': return remote_status
                if action == 'preflight_install': return pre_ok
                if action == 'install': raise b.BridgeError('Cloudflare не подтвердил выход')
                if action == 'cleanup_partial': return {'installed': False, 'active': False, 'interface': False, 'guardLoaded': False}
                raise AssertionError(action)
            with patch.object(w, 'STATE_DIR', Path(td)), \
                 patch.object(b, 'Panel', return_value=panel), \
                 patch.object(b, 'resolve_node_address', return_value='1.2.3.4'), patch.object(b, 'Remote', return_value=Mock()), \
                 patch.object(w, 'ssh_helper', side_effect=fake_ssh), \
                 patch.object(w.ops_backup_checker, 'dispatch', return_value={'status': 'ok', 'pgRestoreList': True, 'backup': {'id': 'bk1'}}):
                plan_res = w.dispatch('warp.plan', {'nodeUuid': NODE, 'operation': 'install', 'active': True, 'autostart': True, 'watchdogMinutes': 5, 'domains': [], 'inbounds': []})
                apply_res = w.dispatch('warp.apply', {'planId': plan_res['planId']})
                self.assertEqual(apply_res['status'], 'error')
                self.assertEqual(apply_res['rollback'], 'complete')
                self.assertTrue(any(a == 'cleanup_partial' and kw == {'preserveAccount': False} for a, kw in calls))

    def test_uninstall_plan_and_apply_keep_account(self):
        with tempfile.TemporaryDirectory() as td:
            panel = Mock()
            panel.node.return_value = {'uuid': NODE, 'name': 'n1', 'address': '1.2.3.4', 'isDisabled': False, 'isConnected': True,
                                       'configProfile': {'activeConfigProfileUuid': PROF, 'activeInbounds': [IN]}}
            panel.profile.return_value = {'uuid': PROF, 'name': 'p1', 'config': copy.deepcopy(CONFIG)}
            remote_status = {'installed': True, 'fingerprint': 'fp1', 'hasAccount': True, 'arch': 'x86_64', 'archSupported': True}
            def fake_ssh(_rem, action, **kw):
                if action == 'status': return remote_status
                if action == 'uninstall':
                    self.assertTrue(kw['keepAccount'])
                    return {'installed': False, 'active': False, 'guardLoaded': False, 'backupPath': '/var/lib/remnawave-warp-backups/uninstall-x', 'accountKept': True}
                raise AssertionError(action)
            with patch.object(w, 'STATE_DIR', Path(td)), \
                 patch.object(b, 'Panel', return_value=panel), \
                 patch.object(b, 'resolve_node_address', return_value='1.2.3.4'), patch.object(b, 'Remote', return_value=Mock()), \
                 patch.object(w, 'ssh_helper', side_effect=fake_ssh), \
                 patch.object(w.ops_backup_checker, 'dispatch', return_value={'status': 'ok', 'pgRestoreList': True, 'backup': {'id': 'bk2'}}):
                plan_res = w.dispatch('warp.plan', {'nodeUuid': NODE, 'operation': 'uninstall', 'active': False, 'autostart': False, 'watchdogMinutes': 0, 'domains': [], 'inbounds': [], 'keepAccount': True})
                self.assertEqual(plan_res['status'], 'ok')
                self.assertTrue(plan_res['keepAccount'])
                apply_res = w.dispatch('warp.apply', {'planId': plan_res['planId']})
                self.assertEqual(apply_res['status'], 'ok')
                self.assertTrue(apply_res['accountKept'])
                self.assertIn('/var/lib/remnawave-warp-backups/', apply_res['nodeBackupPath'])


if __name__=='__main__':unittest.main()
