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

def state(installed=False,connected=False,owned=False,route='a'*64,ip=None):
    return {'architecture':'amd64','installed':installed,'version':n.VERSION if installed else None,'managementConnected':connected,'signalConnected':connected,'managementUrl':CLOUD if connected else None,'overlayAddress':ip,'routeHash':route,'dnsHash':'b'*64,'owned':owned,'stale':installed,'conflictingClient':False,'tun':True,'requirements':True}

class Remote:
    def __init__(self,name):self.name=name;self.commands=[];self.state=state();self.fail_join=False;self.changed_route=False
    def run(self,s,timeout=30):
        if s==n._INSPECT:return json.dumps(self.state)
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
        return n._plan(None,n.parse_plan({'includePanel':panel,'nodeUuids':nodes or [],'join':join,'managementUrl':CLOUD}))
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
    def test_join_overlay_and_old_path_checked_secrets_not_persisted(self):
        p=self.plan(join=True,nodes=[NODE]);r=n._apply(None,p['planId'],{'panel':KEY,NODE:OTHER})
        self.assertEqual(r['state'],'completed');self.assertEqual([x['state'] for x in r['results']],['connected','connected'])
        journal=(n.STATE_DIR/(p['planId']+'.json')).read_text();self.assertNotIn(KEY,journal);self.assertNotIn(OTHER,journal)
        self.assertEqual(r['results'][1]['paths']['overlay']['tcp'],'reachable');self.assertTrue(r['results'][1]['publicPathPreserved'])
    def test_overlay_blocked_not_claimed_working(self):
        self.probe.side_effect=lambda address,port:{'tcp':'unreachable' if address.startswith('100.') else 'reachable','tls':'skipped'}
        p=self.plan(join=True,nodes=[NODE]);r=n._apply(None,p['planId'],{'panel':KEY,NODE:OTHER})
        self.assertEqual(r['results'][1]['state'],'connected_overlay_blocked');self.assertTrue(self.node.state['managementConnected'])
    def test_route_regression_down_own_new_peer_and_stop_other_operations(self):
        self.panel.changed_route=True
        p=self.plan(join=True,nodes=[NODE]);r=n._apply(None,p['planId'],{'panel':KEY,NODE:OTHER})
        self.assertEqual(r['state'],'partial');self.assertEqual(r['results'][0]['state'],'failed_disconnected');self.assertTrue(r['results'][0]['routeDnsPreserved']);self.assertEqual(self.node.commands,[])
        self.assertIn('netbird down',self.panel.commands[-1]);self.assertNotIn(KEY,json.dumps(r))
    def test_plan_state_changed_and_stale_fail_before_writes(self):
        p=self.plan();self.panel.state=state(True,False,True)
        with self.assertRaises(n.b.BridgeError):n._apply(None,p['planId'],{})
        self.assertEqual(self.panel.commands,[])
        q=self.plan();r=n._load(q['planId']);r['createdAt']=int(time.time())-n.TTL-1;n._save(r)
        with self.assertRaises(n.b.BridgeError):n._apply(None,q['planId'],{})
    def test_no_reenrollment_of_existing_peers(self):
        self.panel.state=state(True,True,False,ip='100.64.9.9')
        p=self.plan(join=True);self.assertFalse(p['targets'][0]['needsKey']);r=n._apply(None,p['planId'],{})
        self.assertEqual(r['results'][0]['state'],'connected');self.assertEqual(self.panel.commands,[])
    def test_interrupted_recovery_observes_not_mutates(self):
        p=self.plan();rec=n._load(p['planId']);rec['state']='applying';n._save(rec)
        with self.assertRaises(n.b.BridgeError):self.plan()
        self.assertEqual(n._recover(None,p['planId'])['state'],'recovered');self.assertEqual(self.panel.commands,[])

if __name__=='__main__':unittest.main()
