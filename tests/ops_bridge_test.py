import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import uuid
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"src/modules"))
import ops_bridge as b

U=lambda n:str(uuid.UUID(int=n))
E,X,EP,XP,EI,XI,H,S1,S2=map(U,range(1,10))

def cfg(tag):
    return {"log":{"loglevel":"warning"},"inbounds":[{"tag":tag,"port":443,"protocol":"vless","settings":{"clients":[],"decryption":"none"},
        "streamSettings":{"network":"tcp","security":"reality","realitySettings":{"privateKey":"fixture-private","serverNames":["test.example"],"shortIds":["ab"]}}}],
        "outbounds":[{"tag":"DIRECT","protocol":"freedom"},{"tag":"BLOCK","protocol":"blackhole"}],
        "routing":{"rules":[{"domain":["geosite:private"],"outboundTag":"BLOCK"},{"inboundTag":[tag],"domain":["domain:example.org"],"outboundTag":"DIRECT"},{"outboundTag":"DIRECT","inboundTag":[tag]}]}}

class FakePanel:
    def __init__(self):
        self.ns={E:{"uuid":E,"name":"Entry","address":"8.8.8.8","port":2222,"isConnected":True,"configProfile":{"activeConfigProfileUuid":EP,"activeInbounds":[EI]}},
                 X:{"uuid":X,"name":"Exit","address":"9.9.9.9","port":2222,"isConnected":True,"configProfile":{"activeConfigProfileUuid":XP,"activeInbounds":[XI]}}}
        self.ps={EP:{"uuid":EP,"config":cfg("OLD_E"),"inbounds":[{"uuid":EI,"tag":"OLD_E"}]},XP:{"uuid":XP,"config":cfg("OLD_X"),"inbounds":[{"uuid":XI,"tag":"OLD_X"}]}}
        self.hs={H:{"uuid":H,"remark":"old host","address":"8.8.8.8","port":443,"isDisabled":False,"isHidden":False,"inbound":{"configProfileUuid":EP,"configProfileInboundUuid":EI},"nodes":[E],"securityLayer":"DEFAULT"}}
        self.ss={S1:{"uuid":S1,"name":"Pay","inbounds":[{"uuid":EI}],"info":{"membersCount":10}},S2:{"uuid":S2,"name":"Free","inbounds":[{"uuid":XI}],"info":{"membersCount":20}}}
        self.us={};self.counter=30;self.calls=[];self.fail_publish=False;self.fail_profile=False;self.concurrent=False;self.fail_membership=False
    def new(self): self.counter+=1;return U(self.counter)
    def state(self): return copy.deepcopy((self.ns,self.ps,self.hs,self.ss,self.us))
    def nodes(self): return copy.deepcopy(list(self.ns.values()))
    def hosts(self): return copy.deepcopy(list(self.hs.values()))
    def squads(self): return copy.deepcopy(list(self.ss.values()))
    def profile(self,id): return copy.deepcopy(self.ps[id])
    def node(self,id): return copy.deepcopy(self.ns[id])
    def host(self,id): return copy.deepcopy(self.hs.get(id))
    def squad(self,id): return copy.deepcopy(self.ss.get(id))
    def user(self,name): return copy.deepcopy(self.us.get(name))
    def request(self,method,path,body=None,missing=False):
        self.calls.append((method,path,copy.deepcopy(body)))
        if path=="config-profiles" and method=="PATCH":
            id=body["uuid"]; p=self.ps[id]; tags={x["tag"]:x["uuid"] for x in p["inbounds"]};p["config"]=copy.deepcopy(body["config"])
            p["inbounds"]=[{"tag":x["tag"],"uuid":tags.get(x["tag"]) or self.new()} for x in p["config"]["inbounds"]]
            if self.concurrent and id==XP:
                self.concurrent=False;p["config"]["log"]["loglevel"]="debug"
            if self.fail_profile:
                self.fail_profile=False;raise b.BridgeError("fixture API reply lost")
            return self.profile(id)
        if path=="nodes/bulk-actions/profile-modification" and method=="POST":
            self.ns[body["uuids"][0]]["configProfile"]=copy.deepcopy(body["configProfile"]);return True
        if path=="internal-squads" and method=="POST":
            id=self.new();self.ss[id]={"uuid":id,"name":body["name"],"inbounds":[{"uuid":x} for x in body["inbounds"]]};return self.squad(id)
        if path=="internal-squads" and method=="PATCH":
            id=body["uuid"];self.ss[id]["inbounds"]=[{"uuid":x} for x in body["inbounds"]]
            if self.fail_membership:
                self.fail_membership=False;raise b.BridgeError("fixture membership reply lost")
            return self.squad(id)
        if path.startswith("internal-squads/") and method=="DELETE": self.ss.pop(path.split("/")[1],None);return True
        if path=="users" and method=="POST":
            user=copy.deepcopy(body);user.update({"id":self.counter+1,"shortUuid":"fixture_"+str(self.counter+1),"vlessUuid":self.new()});self.us[body["username"]]=user;return self.user(body["username"])
        if path.startswith("users/") and method=="DELETE":
            self.us={k:v for k,v in self.us.items() if v["id"]!=int(path.split("/")[1])};return True
        if path=="hosts" and method=="POST":
            id=self.new();self.hs[id]={**copy.deepcopy(body),"uuid":id};return self.host(id)
        if path=="hosts" and method=="PATCH":
            id=body["uuid"];self.hs[id].update(copy.deepcopy(body))
            if self.fail_publish and body.get("isDisabled") is False:
                self.fail_publish=False;raise b.BridgeError("fixture publish reply lost")
            return self.host(id)
        if path.startswith("hosts/") and method=="DELETE": self.hs.pop(path.split("/")[1],None);return True
        if path.startswith("subscriptions/by-short-uuid/") and method=="GET":
            short=path.split("/")[2]; user=next(v for v in self.us.values() if v["shortUuid"]==short)
            h=next(v for v in self.hs.values() if v.get("internalSquads",{}).get("squads")==user["activeInternalSquads"])
            return {"resolvedProxyConfigs":[{"metadata":{"uuid":h["uuid"]},"address":h["address"],"port":h["port"],"protocol":"vless","transport":"tcp","security":"reality","protocolOptions":{"id":user["vlessUuid"],"flow":"xtls-rprx-vision","encryption":"none"},"securityOptions":{"serverName":"test.example","publicKey":"fixture-public","fingerprint":"chrome","shortId":"ab"}}]}
        raise AssertionError((method,path))

class RemoteFixture:
    def __init__(self,fail_probe=None): self.rules=set();self.probes=[];self.calls=[];self.fail_probe=fail_probe
    def factory(self,address,configured_address=None):
        parent=self
        class R:
            def preflight(self,port): parent.calls.append(("preflight",address,port));return address
            def firewall(self,port,source,proto,comment,delete=False):
                k=(address,port,source,proto,comment)
                if delete: parent.rules.discard(k)
                else: parent.rules.add(k)
                parent.calls.append(("firewall",delete,k))
            def probe(self,outbound,expected):
                parent.probes.append((address,outbound["protocol"],expected))
                if parent.fail_probe==outbound["protocol"]: raise b.BridgeError("probe failed")
        return R()

class TestBridge(unittest.TestCase):
    def setUp(self):
        self.p=FakePanel();self.rem=RemoteFixture();self.spec={"entryUuid":E,"exitUuid":X,"sourceHostUuid":H,"clientPort":8444,"bridgePort":9999,"mode":"direct","remark":"🇷🇺 ⇄ 🇫🇮 Bridge","squadUuids":[S1,S2]}
        self.temp=tempfile.TemporaryDirectory();self.dir=Path(self.temp.name)
        self.j=b.Journal(self.dir/"op.json",{"id":"a"*32,"status":"applying","stage":"preflight","spec":self.spec,"undo":[]});self.j.save()
        self.old=self.p.state();self.backup=lambda:{"status":"ok","pgRestoreList":True,"backup":{"id":"fixture"}}
        self.sleep=patch.object(b.time,"sleep",lambda _:None);self.sleep.start()
    def tearDown(self): self.sleep.stop();self.temp.cleanup()
    def apply(self):
        snap,egress,re,rx=b.preflight(self.p,self.spec,self.rem.factory)
        return b.apply(self.p,self.spec,snap,egress,re,rx,self.j,self.backup,self.rem.factory)
    def test_scoped_config_preserves_exact_existing_routes(self):
        for mode in ('direct','bridge'):
            self.spec['mode']=mode;snap=b.snapshot(self.p,self.spec);e,x=b.build_configs(snap,self.spec,{"entryTag":"NEW_ENTRY","exitTag":"NEW_EXIT","outboundTag":"NEW_OUT"},"secret")
            self.assertEqual(e['inbounds'][:-1],self.p.ps[EP]['config']['inbounds']);self.assertEqual(x['inbounds'][:-1],self.p.ps[XP]['config']['inbounds'])
            self.assertEqual(e['outbounds'][:-1],self.p.ps[EP]['config']['outbounds']);self.assertEqual(x['outbounds'],self.p.ps[XP]['config']['outbounds'])
            for new,old,tag in [(e,snap['entryProfile']['config'],'NEW_ENTRY'),(x,snap['exitProfile']['config'],'NEW_EXIT')]:
                orig=[r for r in new['routing']['rules'] if r.get('inboundTag')!=[tag]]
                self.assertEqual(orig,old['routing']['rules']);self.assertTrue(all(r['inboundTag']==[tag] for r in new['routing']['rules'] if r not in orig))
            self.assertEqual(e['inbounds'][-1]['listen'],'0.0.0.0')
            self.assertEqual(e['routing']['rules'][4]['outboundTag'],'DIRECT' if mode=='direct' else 'NEW_OUT')
    def dns_answer(self,*addresses):
        import socket
        return [(socket.AF_INET,socket.SOCK_STREAM,6,'',(a,0)) for a in addresses]
    def test_unique_public_dns_and_reject_unsafe_results(self):
        with patch.object(b.socket,'getaddrinfo',return_value=self.dns_answer('8.8.8.8','8.8.8.8')) as dns:
            self.assertEqual(b.resolve_node_address('Node.Example.com'), '8.8.8.8')
            self.assertEqual(dns.call_args.args[0],'node.example.com.')
        for answers in [('8.8.8.8','9.9.9.9'),('8.8.8.8','10.0.0.1'),('127.0.0.1',),('100.64.0.1',),('224.0.0.1',),()]:
            with patch.object(b.socket,'getaddrinfo',return_value=self.dns_answer(*answers)):
                with self.assertRaises(b.BridgeError): b.resolve_node_address('node.example.com')
        for value in ('10.0.0.1','::1','https://node.example.com','name','node.local','node.example.com..','node.example.com:22','-node.example.com'):
            with patch.object(b.socket,'getaddrinfo') as dns:
                with self.assertRaises(b.BridgeError): b.resolve_node_address(value)
                dns.assert_not_called()
    def test_domain_name_and_ipv4_are_pinned_to_preview(self):
        self.p.ns[E]['address']='entry.example.com';self.p.ns[X]['address']='exit.example.com'
        def answers(name,*args): return self.dns_answer('8.8.8.8' if name.startswith('entry.') else '9.9.9.9')
        with patch.object(b.socket,'getaddrinfo',side_effect=answers):
            cat=b.catalog(self.p);snap=b.snapshot(self.p,self.spec)
            self.assertEqual(cat['nodes'][0]['address'],'entry.example.com'); self.assertEqual(cat['nodes'][0]['resolvedIpv4'],'8.8.8.8')
            self.assertEqual(snap['entry']['configuredAddress'],'entry.example.com');self.assertEqual(snap['entry']['address'],'8.8.8.8')
            e,_=b.build_configs(snap,self.spec,{'entryTag':'NEW_ENTRY','exitTag':'NEW_EXIT','outboundTag':'NEW_OUT'},'password')
            self.assertEqual(e['outbounds'][-1]['settings']['servers'][0]['address'],'9.9.9.9')
        with patch.object(b.socket,'getaddrinfo',side_effect=lambda name,*a:self.dns_answer('1.1.1.1' if name.startswith('entry.') else '9.9.9.9')):
            self.assertNotEqual(b.digest(snap),b.digest(b.snapshot(self.p,self.spec)))
        with patch.object(b.socket,'getaddrinfo',return_value=self.dns_answer('9.9.9.9')):
            with self.assertRaises(b.BridgeError): b.snapshot(self.p,self.spec)
    def test_hidden_disabled_global_ipv6_source_remains_unchanged(self):
        self.p.hs[H]['isHidden']=True;self.p.hs[H]['isDisabled']=True
        self.p.ps[EP]['config']['inbounds'][0]['listen']='2606:4700:4700::1111'
        old_host=self.p.host(H);old_inbound=copy.deepcopy(self.p.ps[EP]['config']['inbounds'][0])
        cat=b.catalog(self.p);self.assertEqual(cat['nodes'][0]['sourceCount'],1);self.assertTrue(cat['nodes'][0]['sources'][0]['hidden']);self.assertTrue(cat['nodes'][0]['sources'][0]['disabled'])
        r=self.apply();self.assertEqual(r['status'],'ok',r);self.assertEqual(self.p.host(H),old_host)
        self.assertEqual(self.p.ps[EP]['config']['inbounds'][0],old_inbound);self.assertEqual(self.p.ps[EP]['config']['inbounds'][-1]['listen'],'0.0.0.0')
        self.p.ps[EP]['config']['inbounds'][0]['listen']='fd00::1'
        self.assertIsNone(b.source_inbound(self.p.ns[E],self.p.ps[EP],self.p.hs[H]))
    def test_remote_requires_exact_enrollment_and_pins_numeric_connection(self):
        with tempfile.TemporaryDirectory() as d,patch.object(b,'RR_DIR',Path(d)):
            rr=Path(d);(rr/'ssh').mkdir();(rr/'remote-exec').mkdir();key=rr/'ssh/id_ed25519';key.write_text('fixture key');(rr/'ssh/known_hosts').write_text('fixture known hosts')
            with self.assertRaises(b.BridgeError): b.Remote('8.8.8.8','entry.example.com')
            target=rr/'remote-exec/entry.target';target.write_text(f'host=entry.example.com\nport=2200\nuser=root\nkey={key}\n')
            with patch.object(b.socket,'getaddrinfo') as dns:
                remote=b.Remote('8.8.8.8','entry.example.com');dns.assert_not_called() # Connect pin, never lookup again in SSH.
            self.assertEqual(remote.argv[-1],'root@8.8.8.8');self.assertIn('HostKeyAlias=[entry.example.com]:2200',remote.argv);self.assertIn('StrictHostKeyChecking=yes',remote.argv)
            with self.assertRaises(b.BridgeError): b.Remote('8.8.8.8','other.example.com')
            (rr/'remote-exec/direct.target').write_text(f'host=8.8.8.8\nport=22\nuser=root\nkey={key}\n')
            with self.assertRaises(b.BridgeError): b.Remote('8.8.8.8','entry.example.com')
    def test_validate_reject_bad_inputs(self):
        for change in [{"entryUuid":X},{"bridgePort":2222},{"clientPort":"8444"},{"clientPort":65536},{"sourceHostUuid":";rm -rf /"},{"squadUuids":[]},{"squadUuids":[S1,S1]},{"mode":"invalid"},{"remark":"a\n"},{"other":"command"}]:
            with self.assertRaises((ValueError,b.BridgeError)): b.validate_spec({**self.spec,**change})
    def test_catalog_online_exclusive_and_no_secrets(self):
        cat=b.catalog(self.p);self.assertEqual(cat['nodes'][0]['sources'][0]['uuid'],H);self.assertNotIn('fixture-private',json.dumps(cat))
        self.p.ns[X]['isConnected']=False;self.assertEqual(len(b.catalog(self.p)['nodes']),1)
        self.p.ns[X]['configProfile']['activeConfigProfileUuid']=EP;self.assertFalse(b.catalog(self.p)['nodes'])
    def test_preflight_has_no_mutation(self):
        b.preflight(self.p,self.spec,self.rem.factory);self.assertEqual(self.p.state(),self.old);self.assertFalse(self.p.calls);self.assertFalse(self.rem.rules)
    def test_reject_shared_port_and_cascade(self):
        for change in [{'clientPort':443},{'bridgePort':443},{'exitUuid':E}]:
            with self.assertRaises(b.BridgeError): b.snapshot(self.p,{**self.spec,**change})
        self.p.hs[H]['vlessRouteId']=2
        with self.assertRaises(b.BridgeError): b.snapshot(self.p,self.spec)
    def test_full_success(self):
        r=self.apply();self.assertEqual(r['status'],'ok',r);self.assertTrue(r['ssProbe'] and r['vlessProbe']);self.assertEqual(self.p.hs[H],self.old[2][H]);self.assertEqual(len(self.p.hs),2)
        new=self.p.hs[r['hostUuid']];self.assertEqual(new['internalSquads'],{'mode':'ALLOW_ONLY','squads':[S1,S2]});self.assertFalse(new['isDisabled']);self.assertFalse(new['isHidden']);self.assertEqual(new['nodes'],[E]);self.assertEqual(len(self.p.us),1);self.assertTrue(next(iter(self.p.us)).startswith('rwx_ss_'));self.assertEqual(len(self.p.ss),3)
        self.assertEqual(b.ids(self.p.ss[S1]['inbounds']),sorted([EI,r['entryInboundUuid']]))
        self.assertEqual(b.ids(self.p.ss[S2]['inbounds']),sorted([XI,r['entryInboundUuid']]))
        self.assertEqual(len(self.rem.rules),3);self.assertEqual(self.rem.probes,[('8.8.8.8','shadowsocks','9.9.9.9'),('9.9.9.9','vless','9.9.9.9')])
        publish=[i for i,c in enumerate(self.p.calls) if c[1]=='hosts' and c[0]=='PATCH' and c[2].get('isDisabled') is False];membership=[i for i,c in enumerate(self.p.calls) if c[1]=='internal-squads' and c[0]=='PATCH'];self.assertGreater(publish[0],max(membership));self.assertEqual(os.stat(self.j.path).st_mode&0o777,0o600)
        self.assertNotIn('fixture-private',json.dumps(r));self.assertNotIn('rwx_ss_',json.dumps(r))
    def test_ru_bridge_checks_direct_and_ss_separately(self):
        self.spec['mode']='bridge';r=self.apply();self.assertEqual(r['status'],'ok',r);self.assertEqual(r['probeRoute'],'entry');self.assertEqual(r['ruProbe'],'config_only');self.assertEqual(self.rem.probes[-1],('9.9.9.9','vless','8.8.8.8'))
    def assert_rolled(self,r):
        self.assertEqual(r['status'],'error',r);self.assertEqual(r['rollback'],'complete',r);self.assertEqual(self.p.state(),self.old);self.assertFalse(self.rem.rules)
    def test_backup_failure_no_mutation(self):
        self.backup=lambda:{'status':'ok','pgRestoreList':False};self.assert_rolled(self.apply());self.assertFalse(self.p.calls)
    def test_ss_failure_rolls_back(self): self.rem.fail_probe='shadowsocks';self.assert_rolled(self.apply())
    def test_vless_failure_rolls_back(self): self.rem.fail_probe='vless';self.assert_rolled(self.apply())
    def test_unknown_profile_response_rolls_back(self): self.p.fail_profile=True;self.assert_rolled(self.apply())
    def test_membership_reply_lost_rolls_back(self): self.p.fail_membership=True;self.assert_rolled(self.apply())
    def test_publish_reply_lost_hides_then_rolls_back(self):
        self.p.fail_publish=True;self.assert_rolled(self.apply());idx=next(i for i,c in enumerate(self.p.calls) if c[0]=='PATCH' and c[1]=='hosts' and c[2].get('isDisabled') is False);self.assertEqual(self.p.calls[idx+1][2]['isDisabled'],True)
    def test_concurrent_profile_edit_is_never_overwritten(self):
        self.p.concurrent=True;r=self.apply();self.assertEqual(r['rollback'],'manual_required',r);self.assertEqual(self.p.ps[XP]['config']['log']['loglevel'],'debug');self.assertEqual(self.p.hs[H],self.old[2][H]);self.assertEqual(self.j.data['status'],'rollback_failed');self.assertEqual(len([c for c in self.p.calls if c[1]=='config-profiles']),1)
    def test_ufw_port_range_and_unknown_rule(self):
        for rule in ['[ 1] 8000:8500/tcp ALLOW IN Anywhere','[ 1] Anywhere ALLOW IN Anywhere','[ 1] CustomApp ALLOW IN Anywhere','[ 1] 8444/tcp DENY IN Anywhere']:
            with self.assertRaises(b.BridgeError): b.validate_ufw_port(rule,8444)
        b.validate_ufw_port('[ 1] 443/tcp ALLOW IN Anywhere\n[ 2] 8444/tcp (v6) ALLOW IN Anywhere (v6)',8444)
        b.validate_ufw_port('[ 1] OpenSSH ALLOW IN Anywhere',8444,lambda _:'Profile: OpenSSH\nPort:\n  22/tcp\n')
        with self.assertRaises(b.BridgeError): b.validate_ufw_port('[ 1] OpenSSH ALLOW IN Anywhere',8444,lambda _:'Profile: OpenSSH\nPort:\n  8000:8500/tcp\n')
    def test_exact_firewall_numbered_marker(self):
        remote=object.__new__(b.Remote);commands=[];remote.run=lambda script,timeout=25:commands.append(script)
        marker='rwx-bridge-'+'0'*32+'-exit-tcp';remote.firewall(9999,'8.8.8.8','tcp',marker,delete=True)
        self.assertIn('ufw --force delete "$num"',commands[0]);self.assertNotIn('delete allow',commands[0]);self.assertIn('8\\.8\\.8\\.8',commands[0]);self.assertIn('\\1/',commands[0]);self.assertNotIn('\x01',commands[0])
        with tempfile.TemporaryDirectory() as d:
            path=Path(d); state=path/'state';log=path/'log';ufw=path/'ufw'
            ufw.write_text('#!/bin/sh\nif [ "$1" = status ]; then cat "$STATE"; else printf "%s\\n" "$*" >> "$LOG"; sed -i "/# rwx-bridge-/d" "$STATE"; fi\n');ufw.chmod(0o700)
            env={**os.environ,'PATH':str(path)+':'+os.environ['PATH'],'STATE':str(state),'LOG':str(log)}
            for row,ok in [(f'[ 3] 9999/tcp ALLOW IN 8.8.8.8 # {marker}',True),('[ 3] 9999/tcp ALLOW IN 8.8.8.8',False),(f'[ 3] 9999/tcp ALLOW IN 18.8.8.8 # {marker}',False),(f'[ 3] 9999/udp ALLOW IN 8.8.8.8 # {marker}',False),(f'[ 3] 9999/tcp ALLOW IN 8.8.8.8 # {marker}\n[ 4] 9999/tcp ALLOW IN 8.8.8.8 # {marker}',False)]:
                state.write_text(row+'\n');log.unlink(missing_ok=True);p=subprocess.run(['sh','-s'],input=commands[0],text=True,env=env,capture_output=True)
                self.assertEqual(p.returncode==0,ok,(row,p.stderr));self.assertEqual(log.exists(),ok)
                if ok:self.assertEqual(log.read_text().strip(),'--force delete 3')
    def test_plan_and_stale_are_nonmutating(self):
        with patch.object(b,'STATE_DIR',self.dir),patch.object(b,'Panel',lambda:self.p),patch.object(b,'preflight',lambda panel,spec:(b.snapshot(panel,spec),{'entry':'8.8.8.8','exit':'9.9.9.9'},None,None)):
            r=b.dispatch('bridge.plan',self.spec);self.assertEqual(r['status'],'ok',r);self.assertFalse(self.p.calls)
            self.p.ss[S1]['inbounds'].append({'uuid':XI});a=b.dispatch('bridge.apply',{'planId':r['planId']});self.assertEqual(a['status'],'error');self.assertFalse(self.p.calls)
            a=b.dispatch('bridge.apply',{'planId':r['planId']});self.assertEqual(a['status'],'error');self.assertFalse(self.p.calls)

if __name__=='__main__':unittest.main()
