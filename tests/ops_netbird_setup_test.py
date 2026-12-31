import contextlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).parents[1]/'src/modules'))
import ops_netbird_setup as n

NODE='7e234a94-c8f5-4e16-b25b-698d4ffe8b66'
KEY='one-time-fixture-123456'
OTHER='another-fixture-secret-56789'
CLOUD=n.CLOUD
FIXED_ORIGIN='https://mesh.example.net'
FIXED_IP='8.8.8.8'

def state(installed=False,connected=False,owned=False,route='a'*64,ip=None):
    return {'architecture':'amd64','installed':installed,'version':n.VERSION if installed else None,'managementConnected':connected,'signalConnected':connected,'managementUrl':CLOUD if connected else None,'overlayAddress':ip,'routeHash':route,'dnsHash':'b'*64,'owned':owned,'stale':installed,'conflictingClient':False,'tun':True,'requirements':True}

class Remote:
    def __init__(self,name):self.name=name;self.commands=[];self.state=state();self.fail_join=False;self.changed_route=False;self.origin_fail=False;self.origin_checks=0
    def run(self,s,timeout=30):
        if s==n._INSPECT:return json.dumps(self.state)
        if 'RWX_NB_FIXED_PIN' in s:
            self.origin_checks+=1
            if self.origin_fail:raise n.b.BridgeError('fixture DNS mismatch')
            return 'FIXED_ORIGIN_TARGET_PIN_OK'
        self.commands.append(s)
        if 'dpkg --force-confold --install' in s:
            arch=self.state['architecture']
            self.state=state(True,False,True)
            self.state['architecture']=arch
            return 'INSTALLED'
        if 'netbird up --setup-key-file' in s:
            if self.fail_join:raise n.b.BridgeError('fixture failure')
            self.state=state(True,True,True,'c'*64 if self.changed_route else 'a'*64,'100.64.1.1' if self.name=='panel' else '100.64.1.2')
            return 'JOIN_SUBMITTED'
        if 'dpkg --purge netbird' in s:
            self.state=state(False,False,False)
            return 'PURGED'
        if 'DISCONNECTED' in s:
            self.state=state(True,False,True)
            return 'DISCONNECTED'
        if 'netbird down' in s:
            self.state=state(True,False,True)
            return 'JOIN_FINISHED'
        if 'JOIN_FINISHED' in s:return 'JOIN_FINISHED'
        raise AssertionError('unexpected command')

class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.panel=Remote('panel');self.node=Remote(NODE)
        def target(_p,ident):
            return ({'target':'panel','label':'Panel'},self.panel) if ident=='panel' else ({'target':NODE,'label':'DE','address':'node.netbird.io','ipv4':'8.8.4.4','port':2222},self.node)
        self.start(n,'STATE_DIR',Path(self.tmp.name));self.start(n,'_target',side_effect=target);self.start(n,'Local',return_value=self.panel)
        self.start(n,'INSTALL_RELEASE_VERIFIED',True);self.start(n,'REMOTE_INSTALL_RELEASE_VERIFIED',True);self.start(n,'JOIN_RELEASE_VERIFIED',True);self.start(n,'_panel_health',return_value=True)
        self.start(n.socket,'getaddrinfo',return_value=[(2,1,6,'',('8.8.8.8',443))])
        self.probe=self.start(n.nb,'_probe',side_effect=lambda address,port:{'tcp':'reachable','tls':'server-certificate'})
    def start(self, obj,name,value=None,**kwargs):
        p=patch.object(obj,name,value) if not kwargs else patch.object(obj,name,**kwargs)
        v=p.start();self.addCleanup(p.stop);return v
    def plan(self,join=False,nodes=None,panel=True):
        payload={'includePanel':panel,'nodeUuids':nodes or [],'join':join,'managementUrl':FIXED_ORIGIN if join else CLOUD}
        if join:payload['fixedOriginIp']=FIXED_IP
        return n._plan(None,n.parse_plan(payload))
    def test_strict_payloads_no_unenrolled_or_arbitrary_commands(self):
        for extra in ({'url':'http://evil'},{'nodeUuids':[NODE,NODE]},{'nodeUuids':['../../etc/passwd']},{'join':'yes'},{'includePanel':False,'nodeUuids':[]}):
            spec={'includePanel':True,'nodeUuids':[],'join':False,'managementUrl':CLOUD}|extra
            with self.assertRaises((ValueError,n.b.BridgeError)): n.parse_plan(spec)
        for keys in ({'../../x':KEY},{NODE:KEY,'panel':KEY},{'panel':KEY+'\nmalicious'},{'panel':'short'}):
            with self.assertRaises(ValueError):n.parse_apply({'planId':'a'*32,'setupKeys':keys})
        for url in ('http://api.netbird.io','https://127.0.0.1','https://foo.internal','https://api.netbird.io:444','https://a@api.netbird.io','https://api.netbird.io/path'):
            with self.assertRaises((ValueError,n.b.BridgeError)):n.management_url(url)
    def test_package_script_valid_and_exact(self):
        s=n._install_script('amd64'); self.assertEqual(subprocess.run(['/bin/sh','-n'],input=s,text=True).returncode,0)
        self.assertIn(n.PACKAGES['amd64'][0],s);self.assertIn(n.VERSION,s); self.assertIn('sha256sum -c',s)
        self.assertIn('apt-get -s',s);self.assertIn('dpkg --force-confold --install',s);self.assertNotIn('curl |',s)
        j=n._join_script(KEY,'rwx-test',CLOUD,'a'*32);self.assertEqual(subprocess.run(['/bin/sh','-n'],input=j,text=True).returncode,0)
        self.assertEqual(j.count(KEY),1);self.assertIn('--setup-key-file',j);self.assertNotIn('--setup-key '+KEY,j)
        for arg in ('--disable-dns=true','--disable-client-routes=true','--disable-server-routes=true','--disable-firewall=false'):
            self.assertIn(arg,j)
    def test_arm64_install_gate_is_separate_from_join(self):
        self.assertIn('arm64',n.PACKAGES)
        self.panel.state['architecture']='arm64';self.node.state['architecture']='arm64'
        with patch.object(n,'ARM64_INSTALL_RELEASE_VERIFIED',False),self.assertRaises(n.b.BridgeError):self.plan(nodes=[NODE])
        self.assertEqual(self.panel.commands,[]); self.assertEqual(self.node.commands,[])
        with self.assertRaises(n.b.BridgeError):self.plan(join=True,nodes=[NODE])
        self.panel.state['architecture']='amd64'
        with self.assertRaises(n.b.BridgeError):self.plan(join=True,nodes=[NODE])
        self.panel.state['architecture']='arm64'
        p=self.plan(nodes=[NODE]);self.assertTrue(p['applyEnabled'])
        r=n._apply(None,p['planId'],{});self.assertEqual(r['state'],'completed')
        self.assertTrue(all(x['architecture']=='arm64' and x['routeDnsPreserved'] for x in r['results']))
        for peer in (self.panel,self.node):
            self.assertIn(n.PACKAGES['arm64'][0],peer.commands[0]);self.assertIn('netbird_'+n.VERSION+'_linux_arm64.deb',peer.commands[0])
    def test_plan_and_install_only_selected_hosts(self):
        p=self.plan(nodes=[NODE]);self.assertEqual([x['target'] for x in p['targets']],['panel',NODE]);self.assertTrue(p['applyEnabled'])
        r=n._apply(None,p['planId'],{});self.assertEqual(r['state'],'completed')
        self.assertEqual([x['state'] for x in r['results']],['installed','installed'])
        self.assertEqual(len(self.panel.commands),1);self.assertEqual(len(self.node.commands),1);self.assertTrue(all(x['routeDnsPreserved'] for x in r['results']))
        self.assertNotIn('netbird down',' '.join(self.node.commands));self.assertNotIn('PATCH',' '.join(self.node.commands))
    def test_install_gate_and_join_gate_fail_before_command(self):
        p=self.plan()
        with patch.object(n,'INSTALL_RELEASE_VERIFIED',False),self.assertRaises(n.b.BridgeError):n._apply(None,p['planId'],{})
        q=self.plan(join=True)
        with patch.object(n,'JOIN_RELEASE_VERIFIED',False),self.assertRaises(n.b.BridgeError):n._apply(None,q['planId'],{'panel':KEY})
        self.assertEqual(self.panel.commands,[])
    def test_remote_install_gate_fail_closed(self):
        with patch.object(n,'REMOTE_INSTALL_RELEASE_VERIFIED',False):
            p=self.plan(nodes=[NODE]);self.assertFalse(p['applyEnabled'])
            with self.assertRaises(n.b.BridgeError):n._apply(None,p['planId'],{})
            self.assertEqual(self.panel.commands,[]);self.assertEqual(self.node.commands,[])
            self.assertTrue(self.plan()['applyEnabled'])
    def test_fixed_plan_echo_and_no_legacy_join_even_with_both_gates_mocked(self):
        p=self.plan(join=True,nodes=[NODE])
        self.assertTrue(p['join']);self.assertEqual(p['managementUrl'],FIXED_ORIGIN);self.assertEqual(p['fixedOriginIp'],FIXED_IP)
        self.assertFalse(p['applyEnabled']);self.assertTrue(all(x['needsKey'] for x in p['targets']))
        with patch.object(n,'JOIN_RELEASE_VERIFIED',True),patch.object(n,'FIXED_ORIGIN_JOIN_RELEASE_VERIFIED',True):
            self.assertFalse(n._view(n._load(p['planId']))['applyEnabled'])
            payload={'planId':p['planId'],'setupKeys':{'panel':KEY,NODE:OTHER}}
            with patch.object(n.b,'Panel',return_value=None),patch.object(n,'_lock',return_value=contextlib.nullcontext()),self.assertRaises(n.b.BridgeError):n.dispatch('netbird.setup.apply',payload)
            self.assertNotIn('setupKeys',payload)
        journal=(n.STATE_DIR/(p['planId']+'.json')).read_text();self.assertNotIn(KEY,journal);self.assertNotIn(OTHER,journal)
        self.assertEqual(self.panel.commands,[]);self.assertEqual(self.node.commands,[])
        self.assertEqual(n._load(p['planId'])['state'],'planned')
    def test_fixed_origin_contract_and_rejected_mixed_dns(self):
        base={'includePanel':True,'nodeUuids':[],'join':True,'managementUrl':FIXED_ORIGIN,'fixedOriginIp':FIXED_IP}
        self.assertEqual(n.parse_plan(base)['fixedOriginIp'],FIXED_IP)
        install={'includePanel':True,'nodeUuids':[],'join':False,'managementUrl':CLOUD}
        self.assertNotIn('fixedOriginIp',n.parse_plan(install));self.assertNotIn('fixedOriginIp',self.plan())
        for extra in ({'fixedOriginIp':'127.0.0.1'},{'fixedOriginIp':'169.254.169.254'},{'fixedOriginIp':'10.0.0.1'},{'fixedOriginIp':'192.0.2.1'},{'fixedOriginIp':'100.64.0.2'},{'fixedOriginIp':'224.0.0.1'},{'fixedOriginIp':'8.8.8.8/32'},{'fixedOriginIp':'8.8.4.4'},{'managementUrl':CLOUD},{'managementUrl':'https://mesh.example.net/'},{'managementUrl':'https://mesh.example.net:443'},{'managementUrl':'https://MESH.example.net'},{'managementUrl':'https://foo.internal'},{'managementUrl':'https://a@mesh.example.net'},{'managementUrl':'https://mesh.example.net?x=1'},{'managementUrl':'https://mesh.example.net/path'}):
            with self.subTest(extra=extra),self.assertRaises((ValueError,n.b.BridgeError)):n.parse_plan(base|extra)
        with self.assertRaises(ValueError):n.parse_plan({k:v for k,v in base.items() if k!='fixedOriginIp'})
        with self.assertRaises(ValueError):n.parse_plan(install|{'fixedOriginIp':FIXED_IP})
        for ip in ('10.0.0.1','169.254.169.254','8.8.4.4','2606:4700:4700::1111'):
            rows=[(2,1,6,'',(FIXED_IP,443)),(2,1,6,'',(ip,443))]
            with patch.object(n.socket,'getaddrinfo',return_value=rows),self.assertRaises((ValueError,n.b.BridgeError)):n.parse_plan(base)
        script=n._fixed_target_origin_script(FIXED_ORIGIN,FIXED_IP)
        self.assertEqual(subprocess.run(['/bin/sh','-n'],input=script,text=True).returncode,0)
        body=script.split("<<'RWX_NB_FIXED_PIN'\n",1)[1].rsplit('\nRWX_NB_FIXED_PIN',1)[0]
        for rows,allowed in [([(2,1,6,'',(FIXED_IP,443))],True), ([(2,1,6,'',(FIXED_IP,443)),(2,1,6,'',('127.0.0.1',443))],False), ([(2,1,6,'',('8.8.4.4',443))],False),([],False)]:
            with patch.object(n.socket,'getaddrinfo',return_value=rows),patch.object(sys,'argv',['-',FIXED_ORIGIN[8:],FIXED_IP]),contextlib.redirect_stdout(io.StringIO()) as output:
                if allowed:
                    exec(body,{});self.assertEqual(output.getvalue(),'FIXED_ORIGIN_TARGET_PIN_OK\n')
                else:
                    with self.assertRaises(SystemExit):exec(body,{})
                    self.assertEqual(output.getvalue(),'')
    def test_fixed_target_mismatch_before_plan_mutation(self):
        self.node.origin_fail=True
        before=(self.panel.state.copy(),self.node.state.copy())
        with self.assertRaises(n.b.BridgeError):self.plan(join=True,nodes=[NODE])
        self.assertEqual(self.panel.commands,[]);self.assertEqual(self.node.commands,[])
        self.assertEqual((self.panel.state,self.node.state),before)
        self.assertEqual(list(n.STATE_DIR.glob('*.json')),[])
        self.assertGreaterEqual(self.node.origin_checks,1)
    def test_fixed_catalog_reports_both_gates_hard_closed(self):
        with patch.object(n.nb,'_status',return_value={'nodes':[]}),patch.object(n,'JOIN_RELEASE_VERIFIED',True),patch.object(n,'FIXED_ORIGIN_JOIN_RELEASE_VERIFIED',True),patch.object(n,'CLOUD_JOIN_RELEASE_VERIFIED',False):
            c=n._catalog(None)
            self.assertFalse(c['joinEnabled']);self.assertFalse(c['cloudJoinEnabled']);self.assertFalse(c['fixedOriginJoinEnabled']);self.assertTrue(c['applyEnabled'])
        with patch.object(n.nb,'_status',return_value={'nodes':[]}),patch.object(n,'CLOUD_JOIN_RELEASE_VERIFIED',True):
            c=n._catalog(None)
            self.assertTrue(c['joinEnabled']);self.assertTrue(c['cloudJoinEnabled']);self.assertFalse(c['fixedOriginJoinEnabled'])
    def test_cloud_join_gated_off_by_default_and_works_when_enabled(self):
        self.assertTrue(n.CLOUD_JOIN_RELEASE_VERIFIED)
        self.assertFalse(n.FIXED_ORIGIN_JOIN_RELEASE_VERIFIED)
        with patch.object(n,'CLOUD_JOIN_RELEASE_VERIFIED',False):
            p=n._plan(None,n.parse_plan({'includePanel':True,'nodeUuids':[],'join':True,'managementUrl':CLOUD}))
            self.assertFalse(p['applyEnabled'])
            with self.assertRaises(n.b.BridgeError):
                n._apply(None,p['planId'],{'panel':KEY})
        with patch.object(n,'CLOUD_JOIN_RELEASE_VERIFIED',True):
            p2=n._plan(None,n.parse_plan({'includePanel':True,'nodeUuids':[],'join':True,'managementUrl':CLOUD}))
            self.assertTrue(p2['applyEnabled']);self.assertTrue(p2['targets'][0]['needsKey'])
            res=n._apply(None,p2['planId'],{'panel':KEY})
            self.assertEqual(res['state'],'completed')
            self.assertEqual(res['results'][0]['state'],'connected')
            self.assertEqual(res['results'][0]['overlayAddress'],'100.64.1.1')
            self.assertNotIn(KEY,json.dumps(res))
            self.assertNotIn(KEY,(n.STATE_DIR/(p2['planId']+'.json')).read_text())
            # Idempotent second join: already connected -> needsKey=False
            cmds_before=len(self.panel.commands)
            p3=n._plan(None,n.parse_plan({'includePanel':True,'nodeUuids':[],'join':True,'managementUrl':CLOUD}))
            self.assertFalse(p3['targets'][0]['needsKey'])
            res3=n._apply(None,p3['planId'],{})
            self.assertEqual(res3['state'],'completed')
            self.assertEqual(len(self.panel.commands),cmds_before)
        with self.assertRaises(ValueError):
            n.parse_plan({'includePanel':True,'nodeUuids':[],'join':True,'managementUrl':CLOUD,'fixedOriginIp':FIXED_IP})
    def test_disconnect_positive_negative_ownership_and_idempotency(self):
        # Negative payload checks
        for bad in ({},{'target':'panel'},{'target':'panel','purge':'yes'},{'target':'../x','purge':False},{'target':'panel','purge':False,'extra':1}):
            with self.assertRaises(ValueError): n.parse_disconnect(bad)
        # Idempotent when not installed
        r0=n._disconnect(None,'panel',False)
        self.assertEqual(r0['state'],'disconnected');self.assertFalse(r0['changed']);self.assertEqual(self.panel.commands,[])
        # Refuses stale unowned config when not installed
        self.panel.state['stale']=True
        with self.assertRaises(n.b.BridgeError): n._disconnect(None,'panel',True)
        # Refuses installed client not owned by wizard
        self.panel.state=state(True,True,owned=False,ip='100.64.1.1')
        with self.assertRaises(n.b.BridgeError): n._disconnect(None,'panel',False)
        with self.assertRaises(n.b.BridgeError): n._disconnect(None,'panel',True)
        self.assertEqual(self.panel.commands,[])
        # Positive disconnect (purge=False) on owned connected client
        self.panel.state=state(True,True,owned=True,ip='100.64.1.1')
        r1=n._disconnect(None,'panel',False)
        self.assertEqual(r1['state'],'disconnected');self.assertTrue(r1['changed']);self.assertTrue(r1['routeDnsPreserved']);self.assertTrue(r1['panelHealthy'])
        self.assertFalse(self.panel.state['managementConnected']);self.assertTrue(self.panel.state['installed'])
        # Idempotent second disconnect (purge=False) when already disconnected
        cmds_before=len(self.panel.commands)
        r2=n._disconnect(None,'panel',False)
        self.assertEqual(r2['state'],'disconnected');self.assertFalse(r2['changed']);self.assertEqual(len(self.panel.commands),cmds_before)
        # Positive purge (purge=True) removes owned package and state
        r3=n._disconnect(None,'panel',True)
        self.assertEqual(r3['state'],'purged');self.assertTrue(r3['changed']);self.assertFalse(self.panel.state['installed']);self.assertFalse(self.panel.state['owned'])
        # Idempotent second purge when already purged
        r4=n._disconnect(None,'panel',True)
        self.assertEqual(r4['state'],'purged');self.assertFalse(r4['changed'])
    def test_plan_state_changed_and_stale_fail_before_writes(self):
        p=self.plan();self.panel.state=state(True,False,True)
        with self.assertRaises(n.b.BridgeError):n._apply(None,p['planId'],{})
        self.assertEqual(self.panel.commands,[])
        q=self.plan();r=n._load(q['planId']);r['createdAt']=int(time.time())-n.TTL-1;n._save(r)
        with self.assertRaises(n.b.BridgeError):n._apply(None,q['planId'],{})
    def test_no_reenrollment_of_existing_peers(self):
        self.panel.state=state(True,True,False,ip='100.64.9.9')
        before=self.panel.state.copy()
        with self.assertRaises(n.b.BridgeError):self.plan(join=True)
        self.assertEqual(self.panel.state,before);self.assertEqual(self.panel.commands,[])
    def test_interrupted_recovery_observes_not_mutates(self):
        p=self.plan();rec=n._load(p['planId']);rec['state']='applying';n._save(rec)
        with self.assertRaises(n.b.BridgeError):self.plan()
        self.assertEqual(n._recover(None,p['planId'])['state'],'recovered');self.assertEqual(self.panel.commands,[])


    def test_api_token_storage_auto_key_lifecycle_and_peer_cleanup(self):
        API_TOK='nbp_fixture_secret_token_0123456789ABCDEF'
        for bad in ({},{'token':123},{'token':'short'},{'token':API_TOK+'\n'},{'token':API_TOK,'extra':1}):
            with self.assertRaises(ValueError): n.parse_token_set(bad)
        self.assertFalse(n._token_status()['configured'])
        calls=[]
        def fake_api(method,path,token,body=None):
            calls.append((method,path,body))
            if method=='GET' and path=='/api/groups': return [{'id':'grp-1','name':'All'}]
            if method=='POST' and path=='/api/groups': return {'id':'grp-rwx','name':body['name']}
            if method=='POST' and path=='/api/setup-keys': return {'id':'sk-1','key':KEY}
            if method=='DELETE' and path=='/api/setup-keys/sk-1': return {}
            if method=='GET' and path=='/api/peers': return [{'id':'peer-panel-1','ip':'100.64.1.1','name':'rwx-panel'}]
            if method=='DELETE' and path=='/api/peers/peer-panel-1': return {}
            raise AssertionError((method,path))
        with patch.object(n,'_nb_api',side_effect=fake_api):
            st=n._token_set(API_TOK)
            self.assertTrue(st['configured'])
            self.assertNotIn(API_TOK,json.dumps(st))
            self.assertEqual(oct(n._token_path().stat().st_mode & 0o777),'0o600')
            self.assertTrue(n._token_status()['configured'])
            # Auto-key Cloud join without passing manual setupKeys
            p=n._plan(None,n.parse_plan({'includePanel':True,'nodeUuids':[],'join':True,'managementUrl':CLOUD}))
            res=n._apply(None,p['planId'],{})
            self.assertEqual(res['state'],'completed')
            self.assertEqual(res['results'][0]['peerId'],'peer-panel-1')
            self.assertNotIn(API_TOK,json.dumps(res))
            self.assertNotIn(KEY,json.dumps(res))
            # Verify setup key was revoked/deleted after use
            self.assertTrue(any(m=='DELETE' and pth=='/api/setup-keys/sk-1' for m,pth,_ in calls))
            # Disconnect with purge=True deletes the product-owned peer via API
            dres=n._disconnect(None,'panel',True)
            self.assertEqual(dres['state'],'purged')
            self.assertTrue(dres['peerDeleted'])
            self.assertTrue(any(m=='DELETE' and pth=='/api/peers/peer-panel-1' for m,pth,_ in calls))
            # Clear token
            cleared=n._token_set('')
            self.assertFalse(cleared['configured'])
            self.assertFalse(n._token_path().exists())
    def test_api_token_negative_401_and_429_never_leak_token(self):
        API_TOK='nbp_bad_secret_token_9999999999999999'
        with patch.object(n.urllib.request,'urlopen',side_effect=n.urllib.error.HTTPError(CLOUD+'/api/groups',401,'Unauthorized',{},None)):
            with self.assertRaises(n.b.BridgeError) as cm: n._token_set(API_TOK)
            self.assertNotIn(API_TOK,str(cm.exception))
            self.assertFalse(n._token_path().exists())
        with patch.object(n.urllib.request,'urlopen',side_effect=n.urllib.error.HTTPError(CLOUD+'/api/groups',429,'Too Many Requests',{},None)):
            with self.assertRaises(n.b.BridgeError) as cm: n._nb_api('GET','/api/groups',API_TOK)
            self.assertNotIn(API_TOK,str(cm.exception))

if __name__=='__main__':unittest.main()
