from pathlib import Path
import json
import shlex
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0,str(Path(__file__).parents[1]/'src/modules'))
import ops_netbird_fixed_runtime as rt

ORIGIN='https://mesh.example.net'
PIN='8.8.4.4'
OP='a'*32
INVOCATION='b'*32
KEY='synthetic-regression-key-123456'

def status(state='Connecting',error=rt._JOIN_GUARD_ERROR):
    return {'daemonStatus':state,'management':{'connected':False,'error':error},
            'signal':{'connected':False,'error':''},'netbirdIp':'',
            'peers':{'total':0,'connected':0}}

class FixedFreshJoinTests(unittest.TestCase):
    def classify(self, value):
        return subprocess.run([sys.executable,'-c',rt._JOIN_STATUS_CLASSIFIER],
                              input=json.dumps(value),text=True,capture_output=True)

    def test_exact_fresh_status_and_clean_status(self):
        for v, expected in ((status(),'GUARD'),(status('Idle',''),'Idle'),(status('NeedsLogin',''),'NeedsLogin')):
            r=self.classify(v)
            self.assertEqual((r.returncode,r.stdout.strip()),(0,expected))

    def test_reject_active_stale_and_unknown_status(self):
        bad=[]
        for side in ('management','signal'):
            v=status();v[side]['connected']=True;bad.append(v)
        for key,value in (('netbirdIp','100.64.1.1/16'),('netbirdIpv6','fd00::1/64'),
                          ('peers',{'total':1,'connected':0}),('daemonStatus','Connected')):
            v=status();v[key]=value;bad.append(v)
        for error in ('unapproved control dial','fixed origin missing or invalid',
                      rt._JOIN_GUARD_ERROR+' changed','',None):
            bad.append(status(error=error))
        for key in ('management','signal','peers','netbirdIp'):
            v=status();v.pop(key);bad.append(v)
        v=status();v['signal']['error']='unknown';bad.append(v)
        for v in bad:
            with self.subTest(v=v):
                self.assertNotEqual(self.classify(v).returncode,0)

    def proof(self, root, action, invocation=INVOCATION):
        return subprocess.run([sys.executable,'-c',rt._FRESH_JOIN_PROOF,action,
                               str(root),OP,invocation],text=True,capture_output=True)

    def private_fixture(self, directory):
        root=Path(directory)
        root.chmod(0o700)
        for name in ('etc','state'):
            (root/name).mkdir(mode=0o700)
        cfg=root/'etc/config.json';cfg.write_text('{"synthetic":true}');cfg.chmod(0o600)
        return root

    def test_one_shot_private_proof_and_reject_restart_or_profile_mutation(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=self.private_fixture(tmp)
            self.assertEqual(self.proof(p,'seal').returncode,0)
            self.assertNotEqual(self.proof(p,'check').returncode,0)
            self.assertNotEqual(self.proof(p,'consume','c'*32).returncode,0)
            cfg=p/'etc/config.json';cfg.write_text('{"changed":true}')
            self.assertNotEqual(self.proof(p,'consume').returncode,0)
            cfg.write_text('{"synthetic":true}')
            self.assertEqual(self.proof(p,'consume').returncode,0)
            self.assertEqual(self.proof(p,'check').returncode,0)
            self.assertNotEqual(self.proof(p,'consume').returncode,0)
            self.assertNotEqual(self.proof(p,'seal').returncode,0)

    def test_reject_unsealed_or_legacy_profile_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=self.private_fixture(tmp)
            self.assertNotEqual(self.proof(p,'consume').returncode,0)
            (p/'etc/config.json').unlink()
            (p/'etc/config.json').symlink_to('/nonexistent')
            self.assertNotEqual(self.proof(p,'seal').returncode,0)

    def recover(self, initial, after='Idle', down_ok=True):
        with tempfile.TemporaryDirectory() as tmp:
            flag=Path(tmp)/'down'
            script='set -eu\nfixed=/synthetic\nsocket=unix:///synthetic.sock\n'
            script+='flag='+shlex.quote(str(flag))+'\n'
            script+='join_phase() { if [ -e "$flag" ]; then printf "%s\\n" '+shlex.quote(after)+'; else printf "%s\\n" '+shlex.quote(initial)+'; fi; }\n'
            script+='timeout() { [ ! -e "$flag" ]; printf x > "$flag"; return '+('0' if down_ok else '4')+'; }\n'
            script+=rt._join_recovery_script()+'\nprintf "READY\\n"\n'
            r=subprocess.run(['/bin/sh','-s'],input=script,text=True,capture_output=True)
            return r.returncode,r.stdout.strip(),flag.exists()

    def test_down_only_once_for_exact_guard_then_idle(self):
        self.assertEqual(self.recover('GUARD'),(0,'READY',True))
        self.assertEqual(self.recover('Idle'),(0,'READY',False))
        self.assertEqual(self.recover('NeedsLogin'),(0,'READY',False))
        self.assertEqual(self.recover('UNKNOWN'),(4,'',False))
        self.assertNotEqual(self.recover('GUARD','GUARD')[0],0)
        self.assertNotEqual(self.recover('GUARD',down_ok=False)[0],0)

    def binding_probe(self, writable, readonly, failing=''):
        script='set -eu\nservice=synthetic.service\n'
        script+='systemctl() {\n  case "$*" in\n'
        script+='    "show synthetic.service --all --no-pager -p BindPaths") printf "%s\\n" '+shlex.quote(writable)+'; return '+('3' if failing=='BindPaths' else '0')+' ;;\n'
        script+='    "show synthetic.service --all --no-pager -p BindReadOnlyPaths") printf "%s\\n" '+shlex.quote(readonly)+'; return '+('3' if failing=='BindReadOnlyPaths' else '0')+' ;;\n'
        script+='    *) return 8 ;;\n  esac\n}\n'
        script+=rt._stock_bindings_empty()+'\nprintf "WOULD_MUTATE\\n"\n'
        return subprocess.run(['/bin/sh','-s'],input=script,text=True,capture_output=True)

    def test_inherited_binding_or_query_error_refuses_before_mutation(self):
        r=self.binding_probe('BindPaths=','BindReadOnlyPaths=')
        self.assertEqual((r.returncode,r.stdout.strip()),(0,'WOULD_MUTATE'))
        for writable,readonly,failing in (
            ('BindPaths=/synthetic/stock:/etc/netbird','BindReadOnlyPaths=',''),
            ('BindPaths=','BindReadOnlyPaths=/synthetic/read:/var/lib/netbird',''),
            ('BindPaths=/synthetic/unrelated:/synthetic/target','BindReadOnlyPaths=',''),
            ('','BindReadOnlyPaths=',''),
            ('BindPaths=','',''),
            ('BindPaths=','BindReadOnlyPaths=','BindPaths'),
            ('BindPaths=','BindReadOnlyPaths=','BindReadOnlyPaths'),
            ('BindPaths=\nUnexpected=value','BindReadOnlyPaths=',''),
        ):
            with self.subTest(writable=writable,readonly=readonly,failing=failing):
                r=self.binding_probe(writable,readonly,failing)
                self.assertEqual((r.returncode,r.stdout),(4,''))

    def test_binding_guard_preflight_activation_and_no_reset(self):
        guard=rt._stock_bindings_empty()
        before=rt.preflight_script(ORIGIN,PIN,OP,installed=True)
        absent=rt.preflight_script(ORIGIN,PIN,OP,installed=False)
        activation=rt.activation_script(ORIGIN,PIN,OP)
        self.assertIn(guard,before)
        self.assertNotIn(guard,absent)
        self.assertIn(guard,activation)
        self.assertLess(activation.index(guard),activation.index('mkdir -m700 -- "$fixed"'))
        unit=rt.render_unit(ORIGIN,PIN,OP)
        self.assertNotIn('\nBindPaths=\n',unit)
        self.assertNotIn('\nBindReadOnlyPaths=\n',unit)
        self.assertIn('/proc/$pid/root/etc/netbird',activation)

    def test_rendered_scripts_and_guard_preservation(self):
        act=rt.activation_script(ORIGIN,PIN,OP)
        join=rt.join_script(ORIGIN,PIN,OP,KEY,'rwx-fixture')
        for script in (act,join):
            self.assertEqual(subprocess.run(['/bin/sh','-n'],input=script,text=True).returncode,0)
        self.assertIn('[ ! -e /etc/wiretrustee/config.json ]',act)
        self.assertLess(act.index('python3 - seal'),act.index('FIXED_RUNTIME_ACTIVATED'))
        self.assertIn('/proc/$pid/root/etc/netbird',join)
        self.assertIn('/proc/$pid/root/var/lib/netbird',join)
        self.assertLess(join.index('python3 - consume'),join.index(' down >/dev/null'))
        self.assertLess(join.index(' down >/dev/null'),join.index('python3 - check'))
        self.assertLess(join.index('python3 - check'),join.index('RWX_FIXED_SETUP_KEY'))
        for option in ('--force-relay=true','--allow-remote-jobs=false','--disable-dns=true',
                       '--disable-client-routes=true','--disable-server-routes=true',
                       '--disable-firewall=false','--disable-ipv6=true'):
            self.assertIn(option,join)
        self.assertFalse(rt.CLIENT_ARTIFACT_RELEASE_VERIFIED)

if __name__=='__main__':
    unittest.main()
