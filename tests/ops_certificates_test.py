import copy,json,os,tempfile,unittest,sys,subprocess
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src/modules'))
import ops_certificates as c

D='vpn.example.com'; NEW='new.vpn.example.com'; ISSUE={'kind':'issue','domain':NEW,'source':'standalone','wildcard':False}; RENEW={'kind':'renew','name':D,'force':True}
class Fixture(c.Host):
    def __init__(self,dir):
        super().__init__(dir/'le');self.dir=dir;self.events=[];self.fail=None;self.consumers=[]
        for p in ('live','archive','renewal'):(self.root/p).mkdir(parents=True,mode=0o700)
        self.ca=dir/'ca.pem';self.ca_key=dir/'ca.key'
        self.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout',str(self.ca_key),'-out',str(self.ca),'-days','365','-subj','/CN=Local fixture CA','-addext','basicConstraints=critical,CA:TRUE'])
    def executable(self):return '/usr/bin/certbot'
    def http_dns(self,domains):return {d:['8.8.8.8'] for d in domains}
    def http_port(self,method):
        if self.fail=='port':raise c.Error('fixture port occupied')
    def ingress(self,name):return self.consumers
    def verify_fresh(self,name):
        l=self.root/'live'/name;self.run(['openssl','verify','-CAfile',str(self.ca),'-untrusted',str(l/'chain.pem'),str(l/'cert.pem')])
    def method(self,name):return c.renewal_parameters(self.config(name),self.root,(),())
    def install(self,name,domains,version,days):
        a=self.root/'archive'/name;l=self.root/'live'/name;a.mkdir(mode=0o700,exist_ok=True);l.mkdir(mode=0o700,exist_ok=True)
        key=a/f'privkey{version}.pem';csr=self.dir/'req.csr';ext=self.dir/'ext';cert=a/f'cert{version}.pem';chain=a/f'chain{version}.pem';full=a/f'fullchain{version}.pem'
        ext.write_text('subjectAltName='+','.join('DNS:'+d for d in domains)+'\nbasicConstraints=CA:FALSE\n')
        self.run(['openssl','req','-new','-newkey','rsa:2048','-nodes','-keyout',str(key),'-out',str(csr),'-subj','/CN='+domains[0]])
        self.run(['openssl','x509','-req','-in',str(csr),'-CA',str(self.ca),'-CAkey',str(self.ca_key),'-CAcreateserial','-out',str(cert),'-days',str(days),'-extfile',str(ext)])
        chain.write_bytes(self.ca.read_bytes());full.write_bytes(cert.read_bytes()+chain.read_bytes());key.chmod(0o600)
        for item in c.PEMS:
            link=l/(item+'.pem');link.unlink(missing_ok=True);link.symlink_to(f'../../archive/{name}/{item}{version}.pem')
        conf=self.config(name);conf.write_text(f'archive_dir = {a}\n'+''.join(f'{item} = {l/item}.pem\n' for item in c.PEMS)+f'[renewalparams]\nauthenticator = standalone\nserver = {c.PROD}\nrenew_hook = /usr/bin/docker restart remnawave-nginx\n');conf.chmod(0o600)
    def certbot(self,name,domains,method,stage,work,force=True):
        self.events.append(('stage' if stage else 'production',name,domains,force))
        if self.fail=='stage' and stage:raise c.Error('fixture staging failure')
        if stage:return
        if self.fail=='production':raise c.Error('fixture production failure')
        if self.fail=='not_due':return
        self.install(name,domains,2 if not self.absent(name) else 1,90)
        conf=self.config(name);text=conf.read_text().replace('renew_hook = /usr/bin/docker restart remnawave-nginx','pre_hook = /bin/true\npost_hook = /bin/true\nrenew_hook = /bin/true\nno_directory_hooks = True');conf.write_text(text)
    def activate(self,consumers,expected,recovery=False):
        self.events.append(('activate',recovery,expected['hashes']['fullchain']))
        if self.fail=='activate' and not recovery:raise c.Error('fixture ingress fail')

class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.dir=Path(self.tmp.name);self.host=Fixture(self.dir);self.host.install(D,[D],1,30);self.state=self.dir/'state'
    def tearDown(self):self.tmp.cleanup()
    def call(self,op,payload):return c.dispatch('certificates.'+op,payload,directory=self.state,host_factory=lambda:self.host,experimental=True)
    def registered(self,op,payload):
        real=c.dispatch
        with patch.object(c,'dispatch',side_effect=lambda action,value,**kwargs:real(action,value,directory=self.state,host_factory=lambda:self.host,**kwargs)):
            return c.dispatch_registered('certificates.'+op,payload)
    def execute(self,payload):
        plan=self.call('plan',payload);self.assertEqual(plan['status'],'ok',plan);self.assertFalse(self.host.events)
        return plan,self.call('apply',{'planId':plan['planId']})
    def test_strict_gate_and_schema(self):
        self.assertEqual(c.SUPPORTED,c.ACTIONS)
        self.assertEqual(c.QUALIFIED_METHODS,frozenset({'standalone','webroot'}))
        with self.assertRaises(ValueError):c.dispatch_registered('certificates.unknown',{})
        for patch_ in ({'domain':'http://example.com'},{'domain':'127.0.0.1'},{'domain':'../bad'},{'domain':'evil.local'},{'source':'/tmp/key'},{'wildcard':True},{'cmd':'bad'}):
            with self.assertRaises((ValueError,c.Error)):c.validate_spec({**ISSUE,**patch_})
        for bad in ({'name':'../bad'},{'force':'true'},{'other':'x'}):
            with self.assertRaises((ValueError,c.Error)):c.validate_spec({**RENEW,**bad})
    def test_registered_http_scope_and_unqualified_dns(self):
        import ops_daemon as d
        self.assertTrue(c.ACTIONS <= d.SUPPORTED)
        self.assertTrue({'certificates.apply','certificates.recover'} <= d.MUTATE)
        self.assertTrue(all(d.DELEGATES[action]==c.dispatch_registered for action in c.ACTIONS))
        source={'method':'dns-cloudflare','hooks':[],'credential':'/root/.secrets/certbot/cloudflare.ini','credentialDigest':'fixture','digest':'fixture'}
        with patch.object(self.host,'method',return_value=source):
            catalog=self.registered('catalog',{})
            self.assertFalse(catalog['lineages'][0]['eligible'])
            self.assertEqual(catalog['sources'],[])
            self.assertEqual(self.registered('plan',RENEW)['status'],'error')
            self.assertEqual(self.registered('plan',{'kind':'issue','domain':NEW,'source':D,'wildcard':True})['status'],'error')
        self.assertFalse(self.host.events)
        plan=self.registered('plan',RENEW);self.assertEqual(plan['status'],'ok',plan)
        result=self.registered('apply',{'planId':plan['planId']})
        self.assertEqual(result['status'],'ok',result)
        self.assertTrue(result['stagingVerified'])
    def test_registered_file_bound_restart_and_apply_drift_refused(self):
        mount={'id':'a'*64,'path':'/cert.pem','restart':True}
        self.host.consumers=[mount]
        self.assertEqual(self.registered('plan',RENEW)['status'],'error')
        self.host.consumers=[]
        plan=self.registered('plan',RENEW);self.assertEqual(plan['status'],'ok',plan)
        self.host.consumers=[mount]
        self.assertEqual(self.registered('apply',{'planId':plan['planId']})['status'],'error')
        self.assertFalse(self.host.events)
    def test_registered_recovery_of_unqualified_operation_refused(self):
        ident='a'*32
        self.state.mkdir(mode=0o700)
        c.b.write_state(self.state/('job-'+ident)/'operation.json',{'id':ident,'status':'rollback_failed','stage':'production','snapshot':{'name':D,'domains':[D],'method':{'method':'dns-cloudflare'},'consumers':[]}})
        result=self.registered('recover',{'operationId':ident})
        self.assertEqual(result['status'],'error',result)
        self.assertFalse(self.host.events)
    def test_real_renewal_generated_runtime_fields_canonical_only(self):
        f=self.host.config(D);old=f.read_text()
        canonical={'config_dir':str(self.host.root),'work_dir':'/var/lib/letsencrypt','logs_dir':'/var/log/letsencrypt','http01_port':'80'}
        def write(values):f.write_text(old+''.join(f'{k} = {v}\n' for k,v in values.items()))
        write(canonical);self.assertEqual(self.host.method(D)['method'],'standalone')
        for key,value in [('config_dir','/tmp/untrusted'),('work_dir','/tmp/untrusted'),('logs_dir','/tmp/untrusted'),('http01_port','5002'),('http01_port','080'),('http01_address','127.0.0.1')]:
            write({**canonical,key:value})
            with self.assertRaises(c.Error):self.host.method(D)
        f.write_text(old);self.assertEqual(self.host.method(D)['method'],'standalone')
    def test_real_openssl_lineage_and_bad_key(self):
        info=self.host.lineage(D);self.assertEqual(info['domains'],[D]);self.host.verify_fresh(D)
        k=self.host.root/'archive'/D/'privkey1.pem';k.write_bytes(self.host.ca_key.read_bytes())
        with self.assertRaises(c.Error):self.host.lineage(D)
    def test_catalog_does_not_expose_paths_hooks_secrets(self):
        out=self.call('catalog',{});self.assertEqual(out['lineages'][0]['name'],D);self.assertTrue(out['lineages'][0]['eligible']);self.assertNotIn('privateKey',json.dumps(out));self.assertNotIn('/usr/bin/docker',json.dumps(out));self.assertNotIn(str(self.dir),json.dumps(out))
    def test_renewal_params_rejects_bad_hooks_and_server(self):
        f=self.host.config(D);old=f.read_text()
        for value in ('renew_hook = curl https://evil.example.com','manual_auth_hook = /tmp/hook','server = https://evil.example.com/directory','installer = nginx'):
            f.write_text(old+'\n'+value+'\n')
            with self.assertRaises(c.Error):self.host.method(D)
        f.write_text(old);self.assertEqual(self.host.method(D)['method'],'standalone')
    def test_successful_renewal_preserves_old_archive_hooks_and_activation(self):
        self.host.consumers=[{'id':'a'*64,'path':'/etc/nginx/ssl/vpn/fullchain.pem','restart':True}]
        old=self.host.lineage(D);plan,result=self.execute(RENEW);self.assertTrue(plan['restartRequired']);self.assertEqual(result['status'],'ok',result);self.assertTrue(result['stagingVerified'] and result['changed'] and result['ingressActivated'])
        now=self.host.lineage(D);self.assertGreater(now['expiresAt'],old['expiresAt']);self.assertNotEqual(now['hashes'],old['hashes']);self.assertTrue((self.host.root/'archive'/D/'privkey1.pem').exists());self.assertEqual(self.host.method(D)['hooks'],['renew_hook = /usr/bin/docker restart remnawave-nginx']);self.assertEqual([e[0] for e in self.host.events],['stage','production','activate'])
        backup=self.state/('job-'+result['operationId'])/'backup'/'privkey.pem';self.assertEqual(backup.stat().st_mode&0o777,0o600)
    def test_issue_new_lineage_and_no_ingress_activation(self):
        plan,result=self.execute(ISSUE);self.assertEqual(result['status'],'ok',result);self.assertFalse(plan['restartRequired']);self.assertEqual(self.host.lineage(NEW)['domains'],[NEW]);self.assertEqual(self.host.method(NEW)['hooks'],[]);self.assertEqual([e[0] for e in self.host.events],['stage','production'])
    def test_stage_failure_no_live_change(self):
        before=self.host.lineage(D);self.host.fail='stage';_,result=self.execute(RENEW);self.assertEqual(result['status'],'error');self.assertEqual(result['rollback'],'complete');self.assertEqual(self.host.lineage(D),before);self.assertEqual([e[0] for e in self.host.events],['stage'])
    def test_activation_failure_rolls_back_old_links_conf(self):
        before=self.host.lineage(D);conf=self.host.config(D).read_bytes();self.host.fail='activate';self.host.consumers=[{'id':'a'*64,'path':'/cert.pem','restart':True}]
        _,result=self.execute(RENEW);self.assertEqual(result['status'],'error',result);self.assertEqual(result['rollback'],'complete',result);self.assertEqual(self.host.lineage(D),before);self.assertEqual(self.host.config(D).read_bytes(),conf);self.assertTrue(self.host.events[-1][1])
    def test_not_due_preserves_cert_no_restart(self):
        self.host.fail='not_due';self.host.consumers=[{'id':'a'*64,'path':'/cert.pem','restart':True}];before=self.host.lineage(D)
        _,result=self.execute({**RENEW,'force':False});self.assertEqual(result['status'],'ok',result);self.assertFalse(result['changed']);self.assertEqual(self.host.lineage(D),before);self.assertEqual([e[0] for e in self.host.events],['stage','production'])
    def test_stale_plan_and_collision(self):
        plan=self.call('plan',RENEW);self.host.config(D).write_text(self.host.config(D).read_text()+'\n# changed\n');result=self.call('apply',{'planId':plan['planId']});self.assertEqual(result['rollback'],'not_needed');self.assertFalse(self.host.events)
        self.assertEqual(self.call('plan',{**ISSUE,'domain':D})['status'],'error')
    def test_standalone_occupied_refused_no_stop(self):
        self.host.fail='port';result=self.call('plan',RENEW);self.assertEqual(result['status'],'error');self.assertFalse(self.host.events)
    def test_dns_source_scope_and_wildcard(self):
        source={'method':'dns-cloudflare','hooks':[],'credential':'/root/.secrets/certbot/cloudflare.ini','credentialDigest':'fixture','digest':'fixture'}
        with patch.object(self.host,'method',return_value=source):
            plan=self.call('plan',{'kind':'issue','domain':NEW,'source':D,'wildcard':True});self.assertEqual(plan['status'],'ok',plan);self.assertEqual(plan['domains'],[NEW,'*.'+NEW]);self.assertNotIn('credentials',json.dumps(plan));self.assertNotIn('/root/',json.dumps(plan))
            blocked=self.call('plan',{'kind':'issue','domain':'other.example.net','source':D,'wildcard':False});self.assertEqual(blocked['status'],'error')
    def test_ingress_file_mount_requires_restart_and_unknown_consumer_refused(self):
        ident='a'*64;live=self.host.root/'live'/D
        def probe(mounts,label='/remnawave-nginx'):
            def run(args,**kw):
                if args[:2]==['docker','ps']:return (ident+'\n').encode()
                if args[:2]==['docker','inspect']:return ('\t'.join(map(json.dumps,(ident,label,mounts)))+'\n').encode()
                if args[:2]==['docker','exec']:return b''
                raise AssertionError(args)
            with patch.object(self.host,'run',side_effect=run):return c.Host.ingress(self.host,D)
        file=[{'Type':'bind','Source':str(live/'fullchain.pem'),'Destination':'/etc/nginx/ssl/fullchain.pem'}]
        self.assertTrue(probe(file)[0]['restart']);self.assertFalse(probe([{'Type':'bind','Source':str(live),'Destination':'/etc/nginx/ssl'}])[0]['restart'])
        with self.assertRaises(c.Error):probe(file,'/other-nginx')
    def test_renewal_paths_cannot_target_another_lineage(self):
        f=self.host.config(D);f.write_text(f.read_text().replace(str(self.host.root/'live'/D/'privkey.pem'),'/elsewhere/key.pem'))
        with self.assertRaises(c.Error):self.host.method(D)
    def test_certbot_fixed_args_staging_and_production(self):
        captured=[]
        with patch.object(self.host,'run',side_effect=lambda args,**kw:captured.append(args) or b''):
            for stage in (True,False):c.Host.certbot(self.host,D,[D],{'method':'dns-cloudflare','credential':'/root/.secrets/certbot/cloudflare.ini'},stage,self.dir)
        for args in captured:
            self.assertIn('--no-directory-hooks',args);self.assertIn('--deploy-hook',args);self.assertIn('/bin/true',args);self.assertIn('--dns-cloudflare-credentials',args);self.assertNotIn('shell',args)
        self.assertIn(c.STAGING,captured[0]);self.assertIn('--dry-run',captured[0]);self.assertIn(c.PROD,captured[1]);self.assertNotIn('--dry-run',captured[1]);self.assertEqual(captured[1][captured[1].index('--config-dir')+1],str(self.host.root));self.assertIn('--force-renewal',captured[1])
if __name__=='__main__':unittest.main()
