import copy,json,tempfile,unittest,sys,uuid
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src/modules'))
import ops_bridge as b
import ops_direct_cascade as d
from ops_bridge_test import FakePanel,E,X,EP,XP,EI,XI,H,S1,S2,U
HX=U(20); ID='b'*32; PRIVATE='A'*43; PUBLIC='B'*43
SPEC={'entryUuid':E,'exitUuid':X,'sourceHostUuid':H,'exitSourceHostUuid':HX,'clientPort':9443,'bridgePort':14443,'mode':'direct','remark':'Direct fixture','squadUuids':[S1,S2]}

class DirectPanel(FakePanel):
    def __init__(self):
        super().__init__();self.wrong_ordinary_uuid=False
    def request(self,method,path,body=None,missing=False):
        if path.startswith("subscriptions/by-short-uuid/") and method=="GET":
            self.calls.append((method,path,None))
            short=path.split("/")[2]; user=next(v for v in self.us.values() if v["shortUuid"]==short)
            include_hidden=path.endswith("?withDisabledHosts=true")
            result=[]
            for host in self.hs.values():
                allowed=host.get("internalSquads",{})
                if allowed.get("mode")!="ALLOW_ONLY" or not set(allowed.get("squads",[])).intersection(user["activeInternalSquads"]):continue
                if (host.get("isHidden") or host.get("isDisabled")) and not include_hidden:continue
                vless_uuid=U(999) if self.wrong_ordinary_uuid and user["username"].startswith("rwx_do_") else user["vlessUuid"]
                result.append({"metadata":{"uuid":host["uuid"]},"address":host["address"],"port":host["port"],"protocol":"vless","transport":"tcp","security":"reality","protocolOptions":{"id":vless_uuid,"flow":"xtls-rprx-vision","encryption":"none"},"securityOptions":{"serverName":"test.example","publicKey":"fixture-public","fingerprint":"chrome","shortId":"ab"}})
            return {"resolvedProxyConfigs":result}
        return super().request(method,path,body,missing)

def panel():
    p=DirectPanel();p.hs[HX]={**p.hs[H],'uuid':HX,'remark':'Exit source','address':'9.9.9.9','inbound':{'configProfileUuid':XP,'configProfileInboundUuid':XI},'nodes':[X]}
    for pid in (EP,XP):p.ps[pid]['config']['inbounds'][0]['streamSettings']['realitySettings'].update(serverNames=['test.example.com'],target='test.example.com:443')
    return p

class Remote:
    def __init__(self,p):self.panel=p;self.rules=set();self.probes=[];self.member_credentials=[];self.fail=None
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
                    uid=server['users'][0]['id']
                    user=next(u for u in f.panel.us.values() if u['vlessUuid']==uid)
                    if user['username'].startswith('rwx_do_'):
                        assert user['activeInternalSquads']==[S1]
                        host=next(h for h in f.panel.hs.values() if h.get('internalSquads',{}).get('squads')==SPEC['squadUuids'])
                        assert host['isHidden']==host['isDisabled']
                        phase='ordinary_hidden' if host['isHidden'] else 'ordinary_published'
                        assert all(not u['username'].startswith('rwx_dt_') for u in f.panel.us.values())
                        f.member_credentials.append(uid)
                    else:
                        assert user['username'].startswith('rwx_dt_')
                f.probes.append(phase)
                if f.fail==phase:raise b.BridgeError('fixture probe failure')
        return R()
class Tests(unittest.TestCase):
    def setUp(self):
        self.p=panel();self.remote=Remote(self.p);self.old=self.p.state();self.tmp=tempfile.TemporaryDirectory();self.dir=Path(self.tmp.name)
        self.wait=patch.object(b,'wait_probe',lambda fn,msg,attempts=4:fn());self.wait.start()
        self.backup=lambda:{'status':'ok','pgRestoreList':True,'backup':{'id':'fixture'}}
    def tearDown(self):self.wait.stop();self.tmp.cleanup()
    def call(self,op,payload):return d.dispatch('tunnels.direct.'+op,payload,directory=self.dir,panel_factory=lambda:self.p,remote_factory=self.remote.factory,backup_create=self.backup,experimental=True)
    def create(self):
        p=self.call('plan',SPEC);self.assertEqual(p['status'],'ok',p);self.assertEqual(self.p.state(),self.old);self.assertFalse(self.remote.rules)
        return self.call('apply',{'planId':p['planId']})
    def test_strict_gate_and_schema(self):
        self.assertEqual(d.SUPPORTED,d.ACTIONS)
        with self.assertRaises(ValueError):d.dispatch_registered('tunnels.direct.shell',{})
        with self.assertRaises(ValueError):d.dispatch('tunnels.direct.catalog',{})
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
        self.assertEqual(self.remote.probes,['direct','client','ordinary_hidden','direct','ordinary_published']);self.assertEqual(len(set(self.remote.member_credentials)),1);self.assertEqual(len(self.remote.rules),2)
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
        for phase in ('direct','client','ordinary_hidden','ordinary_published'):
            start=len(self.p.calls);self.remote.fail=phase;result=self.create();self.assertEqual(result['status'],'error',result);self.assertEqual(result['rollback'],'complete',result);self.assertEqual(self.p.state(),self.old);self.assertFalse(self.remote.rules)
            calls=self.p.calls[start:]
            if phase!='ordinary_published':
                self.assertFalse(any(m=='PATCH' and p=='hosts' and b.get('isDisabled') is False for m,p,b in calls))
            else:
                self.assertTrue(any(m=='PATCH' and p=='hosts' and b.get('isDisabled') is False for m,p,b in calls))
                self.assertTrue(any(m=='PATCH' and p=='hosts' and b.get('isDisabled') is True and b.get('isHidden') is True for m,p,b in calls))
    def test_ordinary_member_preexists_attachment_and_wrong_credential_never_publishes(self):
        self.p.wrong_ordinary_uuid=True
        result=self.create();self.assertEqual(result['status'],'error',result);self.assertEqual(result['stage'],'ordinary_member_hidden_probe');self.assertEqual(result['rollback'],'complete')
        self.assertEqual(self.p.state(),self.old);self.assertFalse(self.remote.rules)
        ordinary_create=next(i for i,(m,p,b) in enumerate(self.p.calls) if m=='POST' and p=='users' and b['username'].startswith('rwx_do_'))
        attach=next(i for i,(m,p,b) in enumerate(self.p.calls) if m=='PATCH' and p=='internal-squads')
        self.assertLess(ordinary_create,attach)
        self.assertFalse(any(m=='PATCH' and p=='hosts' and b.get('isDisabled') is False for m,p,b in self.p.calls))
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
