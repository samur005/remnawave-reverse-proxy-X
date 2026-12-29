import copy,json,tempfile,unittest,sys,uuid
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src/modules'))
import ops_bridge as b
import ops_direct_cascade as d
from ops_bridge_test import FakePanel,E,X,EP,XP,EI,XI,H,S1,S2,U
HX=U(20); ID='b'*32; PRIVATE='A'*43; PUBLIC='B'*43
SPEC={'entryUuid':E,'exitUuid':X,'sourceHostUuid':H,'exitSourceHostUuid':HX,'clientPort':9443,'bridgePort':14443,'mode':'direct','remark':'Direct fixture','squadUuids':[S1,S2]}

def panel():
    p=FakePanel();p.hs[HX]={**p.hs[H],'uuid':HX,'remark':'Exit source','address':'9.9.9.9','inbound':{'configProfileUuid':XP,'configProfileInboundUuid':XI},'nodes':[X]}
    for pid in (EP,XP):p.ps[pid]['config']['inbounds'][0]['streamSettings']['realitySettings'].update(serverNames=['test.example.com'],target='test.example.com:443')
    return p

class Remote:
    def __init__(self):self.rules=set();self.probes=[];self.fail=None
    def factory(self,address,configured_address=None):
        f=self
        class R:
            def preflight(self,port):return address
            def validate_config(self,cfg): assert isinstance(cfg,dict)
            def keypair(self):return PRIVATE,PUBLIC
            def firewall(self,port,source,proto,comment,delete=False):
                k=(address,port,source,proto,comment)
                if delete:f.rules.discard(k)
                else:f.rules.add(k)
            def probe(self,outbound,expected):
                assert expected=='9.9.9.9'
                server=outbound['settings']['vnext'][0]
                assert outbound['streamSettings']['security']=='reality'
                if address=='8.8.8.8':
                    assert server['address']=='9.9.9.9' and server['port']==SPEC['bridgePort']
                    phase='direct'
                else:
                    assert server['address']=='8.8.8.8' and server['port']==SPEC['clientPort']
                    phase='client'
                f.probes.append(phase)
                if f.fail==phase:raise b.BridgeError('fixture probe failure')
        return R()
class Tests(unittest.TestCase):
    def setUp(self):
        self.p=panel();self.remote=Remote();self.old=self.p.state();self.tmp=tempfile.TemporaryDirectory();self.dir=Path(self.tmp.name)
        self.wait=patch.object(b,'wait_probe',lambda fn,msg,attempts=4:fn());self.wait.start()
        self.backup=lambda:{'status':'ok','pgRestoreList':True,'backup':{'id':'fixture'}}
    def tearDown(self):self.wait.stop();self.tmp.cleanup()
    def call(self,op,payload):return d.dispatch('tunnels.direct.'+op,payload,directory=self.dir,panel_factory=lambda:self.p,remote_factory=self.remote.factory,backup_create=self.backup,experimental=True)
    def create(self):
        p=self.call('plan',SPEC);self.assertEqual(p['status'],'ok',p);self.assertEqual(self.p.state(),self.old);self.assertFalse(self.remote.rules)
        return self.call('apply',{'planId':p['planId']})
    def test_strict_gate_and_schema(self):
        self.assertFalse(d.SUPPORTED)
        with self.assertRaises(ValueError):d.dispatch_registered('tunnels.direct.catalog',{})
        for change in ({'mode':'reverse'},{'exitSourceHostUuid':H},{'exitSourceHostUuid':'bad'},{'clientPort':22},{'extra':'bad'},{'squadUuids':[]}):
            with self.assertRaises((ValueError,b.BridgeError)):d.validate_spec({**SPEC,**change})
    def test_secure_keys(self):
        self.assertEqual(d.parse_keypair('PrivateKey: '+PRIVATE+'\nPassword (PublicKey): '+PUBLIC+'\nHash32: ignored'),(PRIVATE,PUBLIC))
        self.assertEqual(d.parse_keypair('PrivateKey: '+PRIVATE+'\nPublicKey: '+PUBLIC),(PRIVATE,PUBLIC))
        with self.assertRaises(b.BridgeError):d.parse_keypair('PrivateKey: '+PRIVATE+'\nPublicKey: '+PRIVATE)
    def test_scoped_configs_preserve_old_routes(self):
        snap=d.snapshot(self.p,SPEC);names=d.direct_names(ID); x=d.build_exit_config(snap,SPEC,names,PRIVATE,'a'*16); e=d.build_entry_config(snap,SPEC,names,U(99),PUBLIC,'a'*16)
        for new,old,tag in [(e,snap['entryProfile']['config'],names['entryTag']),(x,snap['exitProfile']['config'],names['exitTag'])]:
            self.assertEqual(new['inbounds'][:-1],old['inbounds']);self.assertEqual([r for r in new['routing']['rules'] if r.get('inboundTag')!=[tag]],old['routing']['rules'])
        self.assertEqual(e['outbounds'][:-1],snap['entryProfile']['config']['outbounds']);self.assertEqual(x['outbounds'],snap['exitProfile']['config']['outbounds'])
        self.assertEqual(x['inbounds'][-1]['streamSettings']['realitySettings']['privateKey'],PRIVATE)
        self.assertEqual(x['inbounds'][-1]['streamSettings']['security'],'reality')
        self.assertEqual(e['outbounds'][-1]['settings']['vnext'][0]['address'],'9.9.9.9')
        self.assertEqual(e['outbounds'][-1]['streamSettings']['realitySettings']['publicKey'],PUBLIC)
        self.assertEqual([rule['outboundTag'] for rule in e['routing']['rules'] if rule.get('inboundTag')==[names['entryTag']]][-1],names['outboundTag'])
    def test_success_and_status(self):
        result=self.create();self.assertEqual(result['status'],'ok',result);self.assertTrue(result['directProbe'] and result['vlessProbe'])
        self.assertEqual(self.remote.probes,['direct','client','direct']);self.assertEqual(len(self.remote.rules),2)
        self.assertIn(('9.9.9.9',SPEC['bridgePort'],'8.8.8.8','tcp','rwx-bridge-'+result['operationId']+'-exit-tcp'),self.remote.rules)
        self.assertEqual(self.p.hs[H],self.old[2][H]);self.assertEqual(self.p.hs[HX],self.old[2][HX]);self.assertEqual(len(self.p.us),1)
        self.assertEqual(self.p.hs[result['hostUuid']]['internalSquads'],{'mode':'ALLOW_ONLY','squads':[S1,S2]})
        self.assertNotIn(PRIVATE,json.dumps(result));self.assertNotIn(PUBLIC,json.dumps(result))
        status=self.call('status',{'operationId':result['operationId']});self.assertTrue(status['tunnelHealthy'] and status['hostPublished']);self.assertEqual(status['checkScope'],'inter_node_vless_probe')
        self.remote.fail='direct'; degraded=self.call('status',{'operationId':result['operationId']});self.assertEqual(degraded['status'],'warning');self.assertFalse(degraded['tunnelHealthy'])
    def test_backup_failure_no_mutation(self):
        self.backup=lambda:{'status':'ok','pgRestoreList':False}
        result=self.create();self.assertEqual(result['status'],'error');self.assertEqual(result['rollback'],'complete');self.assertEqual(self.p.state(),self.old);self.assertFalse(self.remote.rules);self.assertFalse(self.p.calls)
    def test_probe_failure_rolls_back(self):
        for phase in ('direct','client'):
            self.remote.fail=phase;result=self.create();self.assertEqual(result['status'],'error',result);self.assertEqual(result['rollback'],'complete',result);self.assertEqual(self.p.state(),self.old);self.assertFalse(self.remote.rules)
    def test_lost_publish_reply_rolls_back(self):
        self.p.fail_publish=True;result=self.create();self.assertEqual(result['rollback'],'complete',result);self.assertEqual(self.p.state(),self.old);self.assertFalse(self.remote.rules)
    def test_stale_plan_refuses(self):
        plan=self.call('plan',SPEC);self.p.ps[XP]['config']['log']['loglevel']='debug';result=self.call('apply',{'planId':plan['planId']});self.assertEqual(result['rollback'],'not_needed');self.assertFalse(self.remote.rules);self.assertFalse(self.p.calls)
    def test_catalog_only_normal_sources(self):
        cat=self.call('catalog',{});self.assertEqual(cat['status'],'ok',cat);self.assertEqual([n['sourceCount'] for n in cat['nodes']],[1,1]);self.assertNotIn('fixture-private',json.dumps(cat))
        self.p.ps[XP]['config']['inbounds'][0]['tag']='RWX_DIRECT_VLESS_A';self.p.ps[XP]['inbounds'][0]['tag']='RWX_DIRECT_VLESS_A'
        self.assertEqual(self.call('catalog',{})['nodes'][1]['sourceCount'],0)
        with self.assertRaises(b.BridgeError):d.snapshot(self.p,SPEC)
if __name__=='__main__':unittest.main()
