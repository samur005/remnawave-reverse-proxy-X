#!/usr/bin/env python3
"""Real disposable panel and two independent SSH/UFW/Node-X services, no user data."""
import os,sys,json,subprocess,time,secrets,urllib.request,urllib.error,ssl,http.server,threading,copy
from pathlib import Path
assert os.geteuid()==0 and os.environ.get('GITHUB_ACTIONS')=='true' and os.environ.get('RUNNER_ENVIRONMENT')=='github-hosted'
sys.path.insert(0,str(Path(os.environ['RWX_REPO'])/'src/modules'))
import ops_bridge as b, ops_direct_cascade as d, ops_reverse_cascade as r
assert not d.SUPPORTED and not r.SUPPORTED
addrs=['11.50.0.11','11.50.0.12']; names=['rwx-cascade-entry','rwx-cascade-exit']
work=Path('/tmp/rwx-cascade-fixture'); rr=Path('/usr/local/remnawave_reverse')
assert work.is_dir() and not rr.exists()
headers={'X-Forwarded-For':'127.0.0.1','X-Forwarded-Proto':'https','X-Remnawave-Client-Type':'browser','Accept':'application/json'}
opener=urllib.request.build_opener(urllib.request.ProxyHandler({})); token=''
def api(method,path,body=None,auth=True,expect=(200,201,202)):
 h=dict(headers)
 if auth and token:h['Authorization']='Bearer '+token
 if body is not None:h['Content-Type']='application/json'
 req=urllib.request.Request('http://127.0.0.1:3000/api/'+path,data=None if body is None else json.dumps(body).encode(),headers=h,method=method)
 try:x=opener.open(req,timeout=50)
 except urllib.error.HTTPError as ex:x=ex
 with x:
  code=x.code; raw=x.read(16*1024*1024)
 try:j=json.loads(raw)
 except ValueError:j={}
 if code not in expect:raise RuntimeError(f'{method} {path.split("/")[0]} HTTP {code}: {j.get("errorCode",j.get("statusCode","unknown"))}')
 return j.get('response')
def run(args,data=None,timeout=60):
 p=subprocess.run(args,input=data,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout)
 if p.returncode:raise RuntimeError('fixture command failed: '+args[0]+' '+str(p.returncode))
 return p.stdout.decode().strip()
def dx(name,*args,stdin=None,timeout=60):
 assert name in names
 return run(['docker','exec','-i',name,*args],stdin,timeout)
def wait(f,timeout,desc):
 until=time.monotonic()+timeout;last=None
 while time.monotonic()<until:
  try:
   if f():return
  except Exception as e:last=e
  time.sleep(2)
 raise RuntimeError('timeout '+desc+' '+str(last)[:160])
def ok(label,res):
 if res.get('status')!='ok':
  print('FIXTURE_ACTION_FAILURE',label,res.get('stage'),res.get('rollback'),str(res.get('message',''))[:200],flush=True)
  raise RuntimeError(label+' not ok')
 print('FIXTURE_ACTION_OK',label,flush=True);return res

def main():
 global token
 # Internal bridge with explicit synthetic addressing; no node default route.
 for name,addr in zip(names,addrs):
  assert dx(name,'sh','-ec','test -z "$(ip route show default)" && test -z "$(ip -6 route show default)" && true')==''
  assert dx(name,'curl','--max-time','10','-4fsS','https://11.50.0.1:18443')==addr
  assert dx(name,'sh','-ec','ufw status verbose | grep "^Status: active"')=='Status: active'
 print('REAL_TWO_ISOLATED_EGRESS_AND_UFW_OK',flush=True)
 pw='A1a'+secrets.token_hex(24)
 token=api('POST','auth/register',{'username':'fixture_admin','password':pw},False,expect=(201,))['accessToken']
 api_key=api('POST','tokens',{'name':'Fixture cascade token','expiresInDays':1,'scopes':['*']})['token']
 with Path('/opt/remnawave/.env').open('a') as f:f.write('\nREMNAWAVE_API_TOKEN='+api_key+'\n')
 rr.mkdir(mode=0o700)
 for sub in ('ssh','remote-exec'):(rr/sub).mkdir(mode=0o700)
 p=rr/'token';p.write_text(api_key+'\n');p.chmod(0o600)
 kh=rr/'ssh/known_hosts';kh.write_text('\n'.join(addr+' '+dx(name,'cat','/etc/ssh/ssh_host_ed25519_key.pub').split()[0]+' '+dx(name,'cat','/etc/ssh/ssh_host_ed25519_key.pub').split()[1] for addr,name in zip(addrs,names))+'\n');kh.chmod(0o600)
 for ip in addrs:
  key=rr/'ssh'/('rwx-bridge-'+ip);key.write_bytes((work/'panel').read_bytes());key.chmod(0o600)
  dest=rr/'remote-exec'/(ip+'.target');dest.write_text(f'host={ip}\nuser=root\nport=22\nkey={key}\n');dest.chmod(0o600)
 b.PROBE_URL='https://11.50.0.1:18443'
 panel=b.Panel();assert not panel.nodes()
 secret=api('GET','keygen')['secretKey']
 assert isinstance(secret,str) and '\n' not in secret
 nodeimage='ghcr.io/samur005/node-x:3.4.6-x.9-v62-rc1'
 for name in names:
  # secrets passed via stdin only; synthetic and never printed.
  dx(name,'sh','-ec','umask 077; cat >/tmp/fixture.env; docker run -d --name remnanode --network host --cap-add NET_ADMIN --device /dev/net/tun:/dev/net/tun --env-file /tmp/fixture.env -v /var/lib/remnawave:/var/lib/remnawave '+nodeimage+' >/dev/null',stdin=('NODE_PORT=2222\nSECRET_KEY='+secret+'\nSNI_VERIFICATION=true\n').encode(),timeout=90)
 for name in names:
  wait(lambda:dx(name,'sh','-ec','docker inspect -f "{{.State.Running}}" remnanode; ss -H -ltn "sport = :2222"').startswith('true\n'),120,'nested Node-X listening')
 print('ACTUAL_TWO_CURRENT_NODE_X_RUNNING_OK',flush=True)
 profiles=[];nodes=[];hosts=[]
 for i,(ip,name) in enumerate(zip(addrs,names)):
  keys=d.parse_keypair(dx(name,'docker','exec','remnanode','/usr/local/bin/xray','x25519'))
  cfg={'log':{'loglevel':'warning'},'inbounds':[{'tag':'FIXTURE_DIRECT_'+str(i),'listen':'0.0.0.0','port':14443,'protocol':'vless','settings':{'decryption':'none','clients':[]},'streamSettings':{'network':'tcp','security':'reality','realitySettings':{'show':False,'target':'127.0.0.1:4443','xver':0,'privateKey':keys[0],'serverNames':['fixture.example.com'],'shortIds':[secrets.token_hex(8)]}}}],'outbounds':[{'tag':'DIRECT','protocol':'freedom'},{'tag':'BLOCK','protocol':'blackhole'}],'routing':{'rules':[]}}
  profile=api('POST','config-profiles',{'name':'Fixture direct profile '+str(i),'config':cfg});profiles.append(profile)
  inbound=profile['inbounds'][0]['uuid']
  node=api('POST','nodes',{'name':'Fixture direct node '+str(i),'address':ip,'port':2222,'countryCode':'DE','configProfile':{'activeConfigProfileUuid':profile['uuid'],'activeInbounds':[inbound]}});nodes.append(node)
  host=api('POST','hosts',{'remark':'Fixture normal '+str(i),'address':ip,'port':14443,'nodes':[node['uuid']],'inbound':{'configProfileUuid':profile['uuid'],'configProfileInboundUuid':inbound},'securityLayer':'DEFAULT','sni':'fixture.example.com','fingerprint':'chrome'});hosts.append(host)
 squad=api('POST','internal-squads',{'name':'Fixture direct users','inbounds':[x['inbounds'][0]['uuid'] for x in profiles]})
 subscriber=api('POST','users',{'username':'fixture_direct_subscriber','expireAt':'2027-12-31T12:00:00.000Z','trafficLimitBytes':2147483648,'activeInternalSquads':[squad['uuid']]})
 for node,name in zip(nodes,names):
  wait(lambda:panel.node(node['uuid'])['isConnected'] is True and '14443' in dx(name,'ss','-H','-ltn','sport = :14443'),240,'real panel mTLS and Xray '+name)
 print('REAL_RC6_PANEL_CURRENT_NODES_MTLS_XRAY_OK',flush=True)
 cat=ok('direct.catalog',d.dispatch('tunnels.direct.catalog',{},experimental=True));assert len(cat['nodes'])==2 and all(n['sourceCount']==1 and n['sshEnrolled'] for n in cat['nodes'])
 old_profiles=[panel.profile(x['uuid']) for x in profiles];old_hosts=[panel.host(x['uuid']) for x in hosts];old_rules=[dx(n,'ufw','status','numbered') for n in names];old_assign=[b.assignment(panel.node(n['uuid'])) for n in nodes]
 assert any('14443/tcp' in line and '11.50.0.12' in line for line in old_rules[0].splitlines())
 # This account already existed when the cascade wizard began. Its original
 # entry host must really work before mutations, not merely appear in API.
 old_member=panel.user('fixture_direct_subscriber')
 assert old_member and b.ids(old_member['activeInternalSquads'])==[squad['uuid']]
 def existing_probe(host,port,expected):
  current=panel.user('fixture_direct_subscriber')
  assert current and current['vlessUuid']==old_member['vlessUuid'] and b.ids(current['activeInternalSquads'])==[squad['uuid']]
  raw=panel.request('GET','subscriptions/by-short-uuid/'+subscriber['shortUuid']+'/raw')
  outbound=b.user_probe_config(raw,host,addrs[0],port)
  assert outbound['settings']['vnext'][0]['users'][0]['id']==old_member['vlessUuid']
  b.Remote(addrs[1],addrs[1]).probe(outbound,expected)
 b.wait_probe(lambda:existing_probe(hosts[0]['uuid'],14443,addrs[0]),'baseline pre-existing subscriber original direct path not authorized',attempts=6)
 assert [dx(n,'ufw','status','numbered') for n in names]==old_rules
 print('ACTUAL_PREEXISTING_SUBSCRIBER_ORIGINAL_HOST_BASELINE_OK',flush=True)
 spec={'entryUuid':nodes[0]['uuid'],'exitUuid':nodes[1]['uuid'],'sourceHostUuid':hosts[0]['uuid'],'exitSourceHostUuid':hosts[1]['uuid'],'clientPort':9443,'bridgePort':18002,'mode':'direct','remark':'Fixture actual direct VLESS','squadUuids':[squad['uuid']]}
 plan=ok('direct.plan',d.dispatch('tunnels.direct.plan',spec,experimental=True))
 assert [panel.profile(x['uuid'])['config'] for x in profiles]==[p['config'] for p in old_profiles]
 assert [dx(n,'ufw','status','numbered') for n in names]==old_rules
 # First isolate the real rollback path by inducing a single negative probe
 # with a wrong expected IP, then run exact unmodified successful apply.
 original_wait=b.wait_probe
 probe_seen=[]
 def injected_wait(fn,msg,attempts=4):
  # First cross-node datapath is real; reject after successful probe to exercise
  # journal rollback while the exit profile, user and firewall actually exist.
  original_wait(fn,msg,attempts)
  if 'Прямой VLESS REALITY' in msg:
   probe_seen.append(True)
   print('ACTUAL_DIRECT_CROSS_NODE_REALITY_PROBE_BEFORE_INJECTED_ROLLBACK_OK',flush=True)
   raise b.BridgeError('fixture synthetic probe failure after real path')
 b.wait_probe=injected_wait
 try:failed=d.dispatch('tunnels.direct.apply',{'planId':plan['planId']},experimental=True)
 finally:b.wait_probe=original_wait
 assert probe_seen==[True] and failed.get('stage')=='direct_probe' and failed.get('status')=='error' and failed.get('rollback')=='complete', {k:failed.get(k) for k in ('status','stage','message','rollback')}
 # No profiles, old hosts, assignments, or firewall rules left changed.
 assert [panel.profile(x['uuid'])['config'] for x in profiles]==[p['config'] for p in old_profiles]
 assert [panel.host(x['uuid']) for x in hosts]==old_hosts
 assert [b.assignment(panel.node(n['uuid'])) for n in nodes]==old_assign
 assert [dx(n,'ufw','status','numbered') for n in names]==old_rules
 print('ACTUAL_DIRECT_APPLY_REAL_ROLLBACK_PRESERVES_EXISTING_PROFILE_ASSIGNMENT_HOST_UFW_OK',flush=True)
 # The panel API restoring the profile is not a runtime readiness signal.
 # Wait without changing anything: prove original listener, closed temporary
 # ports, identical DB state and UFW, and the exact product remote preflight.
 last_state={}
 def converged():
  state={}
  for i,(name,addr) in enumerate(zip(names,addrs)):
   port=(spec['clientPort'],spec['bridgePort'])[i]
   state[name]={'old_listener':bool(dx(name,'ss','-H','-ltn','sport = :14443',timeout=12)),
      'temporary_port_free':not bool(dx(name,'ss','-H','-lntu','sport = :'+str(port),timeout=12)),
      'old_rules':dx(name,'ufw','status','numbered',timeout=12)==old_rules[i],
      'connected':panel.node(nodes[i]['uuid'])['isConnected'] is True,
      'old_config':panel.profile(profiles[i]['uuid'])['config']==old_profiles[i]['config'],
      'old_host':panel.host(hosts[i]['uuid'])==old_hosts[i],
      'old_assignment':b.assignment(panel.node(nodes[i]['uuid']))==old_assign[i]}
  if all(all(x.values()) for x in state.values()):
   for i,(name,addr) in enumerate(zip(names,addrs)):
    try:
     state[name]['product_preflight']=d.DirectRemote(addr,addr).preflight((spec['clientPort'],spec['bridgePort'])[i])==addr
    except b.BridgeError:
     state[name]['product_preflight']=False
  if state!=last_state:
   print('ROLLBACK_RUNTIME_READINESS',json.dumps(state,sort_keys=True),flush=True)
   last_state.clear();last_state.update(copy.deepcopy(state))
  return all(all(x.values()) and x.get('product_preflight') is True for x in state.values())
 wait(converged,120,'old live listener and closed temporary ports with exact rollback state')
 print('ACTUAL_ROLLBACK_RUNTIME_CONVERGED_ORIGINAL_LISTENER_AND_PREFLIGHT_OK',flush=True)
 plan=ok('direct.plan.after-rollback',d.dispatch('tunnels.direct.plan',spec,experimental=True))
 member_proofs=[]
 def record_member(fn,msg,attempts=4):
  original_wait(fn,msg,attempts)
  if msg.startswith('Обычный участник сквада'):
   member_proofs.append('hidden')
   print('ACTUAL_ORDINARY_MEMBER_AUTHORIZED_ON_HIDDEN_HOST_BEFORE_PUBLICATION_OK',flush=True)
  if msg.startswith('Опубликованная подписка обычного участника'):
   member_proofs.append('published')
   print('ACTUAL_SAME_ORDINARY_MEMBER_AUTHORIZED_ON_PUBLISHED_SUBSCRIPTION_OK',flush=True)
 b.wait_probe=record_member
 try:res=ok('direct.apply',d.dispatch('tunnels.direct.apply',{'planId':plan['planId']},experimental=True))
 finally:b.wait_probe=original_wait
 assert res['directProbe'] and res['vlessProbe'] and res['backupId'] and member_proofs==['hidden','published']
 assert panel.user('rwx_do_'+res['operationId'][:16]) is None
 assert panel.user('rwx_dt_'+res['operationId'][:16]) is None
 assert not any(q.get('name')=='RWX d test '+res['operationId'][:16] for q in panel.squads())
 assert [panel.host(x['uuid']) for x in hosts]==old_hosts
 # A second, genuinely pre-existing ordinary subscriber is independent of
 # product-generated probes. Test the published data path and the original
 # old entry host, using only normal subscription export, no reset.
 b.wait_probe(lambda:existing_probe(res['hostUuid'],spec['clientPort'],addrs[1]),'pre-existing subscriber new direct path not authorized',attempts=6)
 print('ACTUAL_PREEXISTING_ORDINARY_SUBSCRIBER_NORMAL_PUBLISHED_CASCADE_OK',flush=True)
 b.wait_probe(lambda:existing_probe(hosts[0]['uuid'],14443,addrs[0]),'pre-existing subscriber original direct path not authorized',attempts=6)
 # The only allowed new rules are the two operation-owned direct cascade
 # rules; remove them from the comparison, retain all original rules.
 for i,n in enumerate(names):
  before=[line.split(']',1)[-1].strip() for line in old_rules[i].splitlines() if line.lstrip().startswith('[')]
  after=[line.split(']',1)[-1].strip() for line in dx(n,'ufw','status','numbered').splitlines() if line.lstrip().startswith('[')]
  before.sort(); unrelated=[line for line in after if ('rwx-bridge-'+res['operationId']) not in line]
  assert sorted(unrelated)==before
 print('ACTUAL_PREEXISTING_SUBSCRIBER_ORIGINAL_HOST_SURVIVES_OK',flush=True)
 out=ok('direct.status',d.dispatch('tunnels.direct.status',{'operationId':res['operationId']},experimental=True))
 assert out['tunnelHealthy'] and out['hostPublished']
 # Existing profiles still contain and expose original inbounds/outbounds.
 for old,p in zip(old_profiles,profiles):
  new=panel.profile(p['uuid'])['config']; assert new['inbounds'][:-1]==old['config']['inbounds']
  assert new['outbounds'][:len(old['config']['outbounds'])]==old['config']['outbounds']
 print('ACTUAL_DIRECT_VLESS_REALITY_WIZARD_PUBLISHED_SUBSCRIPTION_EXIT_STATUS_OK',flush=True)
 assert not d.SUPPORTED and not r.SUPPORTED
if __name__=='__main__':
 try:main()
 except Exception as exc:
  print('CASCADE_FIXTURE_FAILED',type(exc).__name__,str(exc)[:250],flush=True)
  raise SystemExit(1)
