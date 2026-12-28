import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src/modules'))
from ops_bridge_test import FakePanel, U, E, X, EP, XP, EI, XI, H, S1, S2
import ops_bridge as b
import ops_node_install as n

class CaptureRemote:
    def __init__(self):self.commands=[];self.failure=False
    def run(self,s,timeout=25):
        self.commands.append((s,timeout))
        # Syntax-check every generated shell script without executing anything.
        subprocess.run(['sh','-n'],input=s.encode(),check=True,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
        if self.failure: raise b.BridgeError('fixture failure')
        return ''

class NodeInstallTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.path=Path(self.temp.name)
        self.p=FakePanel();self.p.ns[E]['isConnected']=False
        self.p.ps[EP]['config']['inbounds'][0]['streamSettings']['realitySettings'].update({'target':'www.google.com:443','serverNames':['www.google.com']})
        self.p.hs.pop(H);self.p.ps[EP]['name']='Fixture';self.remote=CaptureRemote()
        self.x=n.spec({'nodeUuid':E,'installPackages':True,'activateFirewall':True,'hostRemark':'New host','hostInboundUuid':EI,'squadUuids':[S1,S2]})
        self.pre={'source':'1.1.1.1','sshport':22,'distro':'debian','docker':'yes','firewall':'active','packagesNeeded':False}
    def tearDown(self): self.temp.cleanup()
    def test_strict_payload(self):
        for bad in ({**self.x,'shell':'id'},{**self.x,'installPackages':'true'},{**self.x,'squadUuids':[]},{**self.x,'hostRemark':'\nnew'},{**self.x,'nodeUuid':'not-uuid'}):
            with self.assertRaises((ValueError,b.BridgeError)):n.spec(bad)
        self.assertEqual(n.spec(self.x),self.x)
    def test_profile_requires_supported_transport(self):
        snap=n.snapshot(self.p,self.x);self.assertEqual(snap['inbounds'][0]['port'],443);self.assertFalse(snap['selfsteal'])
        self.p.ps[EP]['config']['inbounds'][0]['streamSettings']['network']='xhttp'
        with self.assertRaises(b.BridgeError):n.snapshot(self.p,self.x)
    def test_online_and_shared_inbound_refused(self):
        self.p.ns[E]['isConnected']=True
        with self.assertRaisesRegex(b.BridgeError,'незапущенной'):n.snapshot(self.p,self.x)
        self.p.ns[E]['isConnected']=False
        self.p.ns[X]['configProfile']=copy.deepcopy(self.p.ns[E]['configProfile'])
        with self.assertRaisesRegex(b.BridgeError,'shared inbound'):n.snapshot(self.p,self.x)
    def test_conflicting_host_name(self):
        self.p.hs[H]={'remark':self.x['hostRemark']}
        with self.assertRaises(b.BridgeError):n.snapshot(self.p,self.x)
    def test_shell_syntax_and_owned_cleanup_active_firewall(self):
        snap=n.snapshot(self.p,self.x);ident='b'*32;body=n.compose(snap,'dummy-secret-not-real',ident)
        parsed=json.loads(body);self.assertEqual(parsed['services']['remnanode']['network_mode'],'host')
        self.assertEqual(parsed['services']['remnanode']['labels']['org.remnawave.node-install'],ident)
        n.install_remote(self.remote,snap,self.pre,self.x,ident,body)
        cmd=self.remote.commands[-1][0]
        self.assertIn('ufw allow from 1.1.1.1 to any port 2222 proto tcp',cmd)
        self.assertNotIn('ufw --force enable',cmd);self.assertNotIn('dummy-secret-not-real',cmd)
        n.rollback_remote(self.remote,{'id':ident,'composeDigest':hashlib.sha256(body.encode()).hexdigest(),'remote':self.pre,'snapshot':snap});cmd=self.remote.commands[-1][0]
        self.assertNotIn('ufw --force disable',cmd);self.assertIn('org.remnawave.node-install',cmd);self.assertIn('sha256sum',cmd)
    def test_fresh_firewall_explicit_ssh_open(self):
        snap=n.snapshot(self.p,self.x);ident='a'*32;body=n.compose(snap,'base64secret',ident)
        pre={**self.pre,'firewall':'inactive'}
        n.install_remote(self.remote,snap,pre,self.x,ident,body); cmd=self.remote.commands[-1][0]
        self.assertLess(cmd.index('ufw allow 22/tcp'),cmd.index('ufw --force enable'))
        n.rollback_remote(self.remote,{'id':ident,'composeDigest':hashlib.sha256(body.encode()).hexdigest(),'remote':pre,'snapshot':snap})
        cmd=self.remote.commands[-1][0];self.assertIn('grep -v',cmd);self.assertIn('ufw --force disable',cmd)
    def test_success_and_rollback_when_publish_reply_lost(self):
        real_request=self.p.request
        def req(method,path,body=None,missing=False):
            if method=='GET' and path=='keygen':return {'secretKey':'QUJDREVGRw=='}
            return real_request(method,path,body,missing=missing)
        self.p.request=req
        def install(*args): self.p.ns[E]['isConnected']=True
        def attempt(fail):
            self.p.ns[E]['isConnected']=False; self.p.fail_publish=fail
            snap=n.snapshot(self.p,self.x);data={'id':'e'*32,'nodeUuid':E,'status':'applying','spec':self.x,'snapshot':snap,'remote':self.pre,'stage':'preflight'}
            path=self.path/'op.json';n.save(path,data)
            with patch.object(n.ops_backup_checker,'dispatch',return_value={'status':'ok','pgRestoreList':True}),patch.object(n,'remote_preflight',return_value=self.pre),patch.object(n,'install_remote',side_effect=install),patch.object(n,'verify_client_listener'),patch.object(n,'rollback_remote'),patch.object(n.b,'Remote',return_value=self.remote):
                result=n.apply(self.p,self.x,snap,self.pre,self.remote,path,data)
            return result,data
        result,data=attempt(False);self.assertEqual(result['status'],'ok',result);self.assertTrue(result['connected']);self.assertIn(EI,b.ids(self.p.squad(S2)['inbounds']));
        self.assertEqual(self.p.host(result['hostUuid'])['internalSquads']['mode'],'ALLOW_ONLY')
        # Reset only fixture state for independent rollback test.
        self.p.hs={};self.p.ss[S2]['inbounds']=[{'uuid':XI}]
        result,data=attempt(True);self.assertEqual(result['status'],'error');self.assertEqual(result['rollback'],'complete',result);self.assertEqual(self.p.hs,{})
        self.assertEqual(b.ids(self.p.squad(S2)['inbounds']),[XI]);self.assertEqual(data['status'],'rolled_back');self.assertIn(E,self.p.ns)
    def test_backup_failure_no_remote_changes(self):
        snap=n.snapshot(self.p,self.x);data={'id':'e'*32,'nodeUuid':E,'status':'applying','spec':self.x,'snapshot':snap,'remote':self.pre,'stage':'preflight'}
        path=self.path/'op.json';n.save(path,data)
        with patch.object(n.ops_backup_checker,'dispatch',return_value={'status':'error'}):r=n.apply(self.p,self.x,snap,self.pre,self.remote,path,data)
        self.assertEqual(r['rollback'],'complete');self.assertEqual(self.remote.commands,[]);self.assertNotIn('remoteStarted',data)
    def test_release_archive_preflight_is_fail_closed(self):
        n.prepare_remote_image(self.remote)
        cmd,timeout=self.remote.commands[-1]
        self.assertIn(n.IMAGE,cmd); self.assertIn(n.IMAGE_ARCHIVE_URL,cmd)
        self.assertIn(n.IMAGE_ARCHIVE_SHA,cmd)
        self.assertIn(n.IMAGE_ID,cmd); self.assertIn(n.IMAGE_CONFIG_ID,cmd)
        self.assertLess(cmd.index("sha256sum -c"),cmd.index("docker load"))
        self.assertNotIn("mkdir /opt/remnanode",cmd);self.assertNotIn("ufw ",cmd)
        self.assertGreaterEqual(timeout,1800)
        snap=n.snapshot(self.p,self.x); ident='b'*32
        body=n.compose(snap,'dummy-secret-not-real',ident)
        self.assertEqual(json.loads(body)['services']['remnanode']['pull_policy'],'never')
        n.install_remote(self.remote,snap,self.pre,self.x,ident,body)
        self.assertNotIn('remnanode pull >/dev/null',self.remote.commands[-1][0])
        self.assertIn('mkdir -m 700 /opt/remnanode',self.remote.commands[-1][0])
        self.assertIn('install -m 600 /dev/null docker-compose.yml',self.remote.commands[-1][0])
        self.assertLess(self.remote.commands[-1][0].index('install -m 600 /dev/null docker-compose.yml'),self.remote.commands[-1][0].index('base64 -d > docker-compose.yml'))

    def test_preflight_has_no_remote_writes(self):
        remote=self.remote
        def run(script,timeout=25):
            CaptureRemote.run(remote,script,timeout)
            return 'source=1.1.1.1\nsshport=22\ndistro=debian\ndocker=yes\ncurl=yes\nfirewall=inactive' if 'source=%s' in script else ''
        remote.run=run
        r=n.remote_preflight(remote,n.snapshot(self.p,self.x),self.x)
        self.assertFalse(r['packagesNeeded']); self.assertEqual(r['firewall'],'inactive')
        self.assertTrue(all('ufw --force' not in s and 'apt-get' not in s for s,_ in remote.commands))

if __name__=='__main__': unittest.main()
