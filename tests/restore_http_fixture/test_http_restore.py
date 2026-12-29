#!/usr/bin/env python3
import os,sys,pathlib,subprocess,urllib.request,urllib.error,json,time,secrets,socket,hashlib,contextlib
ROOT=pathlib.Path('/opt/remnawave'); HOST=pathlib.Path('/opt/remnawave-maintenance');sys.path.insert(0,str(HOST))
import ops_restore_entry as entry
import ops_backup_checker as backup
import ops_backup_restore as planner
from ops_restore_live import LiveAdapter
from ops_restore_coordinator import restore_coordinated
from ops_restore_transaction import Journal, RestoreTransactionError
from ops_restore_ingress import IngressFence
from ops_restore_live import NAMES, ROLES
if os.environ.get('RWX_VM_RESUME')=='1':
 assert pathlib.Path('/root/.rwx-ci-virgin-vm').is_file() and entry.LIVE_RELEASE_VERIFIED
else: assert not entry.LIVE_RELEASE_VERIFIED # never arm production gate in fixture
headers={'X-Forwarded-For':'127.0.0.1','X-Forwarded-Proto':'https','User-Agent':'Mozilla/5.0 (rwx63 restore HTTP isolated fixture)'}
opener=urllib.request.build_opener(urllib.request.ProxyHandler({}));token='';admin='';api_key=''
def call(path,method='GET',body=None,status=(200,),auth='admin',port=3000):
 h=dict(headers)
 if auth=='admin' and token:h.update({'Authorization':'Bearer '+token,'X-Remnawave-Client-Type':'browser'})
 elif auth=='api' and api_key:h.update({'Authorization':'Bearer '+api_key})
 if path.startswith('/sub/') and port==8081:h['Accept']='text/html,application/xhtml+xml'
 if body is not None:h['Content-Type']='application/json'
 req=urllib.request.Request('http://127.0.0.1:'+str(port)+path, data=None if body is None else json.dumps(body).encode(),headers=h,method=method)
 try:r=opener.open(req,timeout=30)
 except urllib.error.HTTPError as ex:r=ex
 with r:
  raw=r.read(8*1024*1024);code=r.code
 if code not in status:
  try:j=json.loads(raw);safe=j.get('errorCode',j.get('statusCode','unknown'))
  except Exception:safe='unknown'
  raise RuntimeError(f'{method} {path.split("?")[0].split("/sub/")[0]} HTTP {code} expected {status} error {safe}')
 return code,raw

def api(path,method='GET',body=None,status=(200,),auth='admin'):
 _,raw=call('/api'+path,method,body,status,auth);return json.loads(raw).get('response') if raw else None

def shell(args,timeout=120):
 p=subprocess.run(args,cwd=ROOT,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout)
 if p.returncode:
  # Never print raw output/credentials. Only exact command family/return code.
  raise RuntimeError(f'command failure {args[0]} {args[1]} rc {p.returncode}')
 return p.stdout.decode().strip()

def wait(fn,timeout=90,description='condition'):
 end=time.monotonic()+timeout
 while time.monotonic()<end:
  try:
   v=fn()
   if v:return v
  except Exception:pass
  time.sleep(1)
 raise RuntimeError('timeout '+description)

def health(name):
 raw=shell(['docker','inspect','--format','{{.State.Health.Status}}',name]);return raw=='healthy'

def compose_up(names):
 shell(['docker','compose','up','-d','--wait','--wait-timeout','210',*names],timeout=260)

def maint(action,payload=None,confirm=False):
 _,raw=call('/api/maintenance/execute','POST',{'action':action,'payload':payload or {},'confirm':confirm});j=json.loads(raw)
 if not j.get('ok'):raise RuntimeError('maintenance '+action+' refused')
 return j['result'] if 'result' in j else None

def job(action,payload=None,confirm=False):
 result=maint(action,payload,confirm);jobid=result['jobId'];deadline=time.monotonic()+180
 while time.monotonic()<deadline:
  r=maint('job.status',{'id':jobid})
  if r['state']=='succeeded':return r['result']
  if r['state']=='failed':
   print('FIXTURE_JOB_FAILED_ACTION',action,flush=True)
   if action=='backup.create':
    # Root diagnostic only on disposable fixture; refuse to treat an alternate
    # success as an HTTP pass. These messages are fixed source error literals.
    for filename in backup.CONFIG_REQUIRED + backup.CONFIG_OPTIONAL:
     p=ROOT/filename
     if p.exists() or p.is_symlink():
      s=p.lstat()
      print('FIXTURE_CONFIG_MODE',filename,oct(s.st_mode),s.st_uid,s.st_size,flush=True)
      try:
       import tempfile
       with tempfile.TemporaryDirectory(prefix='rwx-ci-config-') as d:backup._copy_config(p,pathlib.Path(d)/filename)
      except Exception as ex: print('FIXTURE_CONFIG_COPY_REFUSED',filename,type(ex).__name__,flush=True)
    try: backup._create_backup()
    except Exception as exc:
     reason=str(exc)
     allowed={'Backup directory unavailable','Unsafe backup directory ownership or permissions','Database backup preflight failed','Cannot safely copy panel configuration','Database dump or pg_restore verification failed','Insufficient free space for a verified backup','Remnawave panel is not installed','A backup operation is already in progress'}
     print('FIXTURE_ROOT_BACKUP_DIAGNOSTIC',reason if reason in allowed else type(exc).__name__,flush=True)
    else: print('FIXTURE_ROOT_BACKUP_DIAGNOSTIC_ROOT_PATH_OK_HTTP_PATH_FAILED',flush=True)
   raise RuntimeError('maintenance task failed: '+action)
  time.sleep(.5)
 raise RuntimeError('maintenance job timed out: '+action)

def connect(host,port):
 try:
  with socket.create_connection((host,port),timeout=1):return True
 except OSError:return False

def valkey(index,*args):
 return shell(['docker','exec','remnawave-redis','valkey-cli','-s','/var/run/valkey/valkey.sock','--raw','-n',str(index),*args],timeout=20)

def db_sql(sql,dbname='postgres'):
 return shell(['docker','exec','remnawave-db','psql','-X','-U','fixture_admin','-d',dbname,'-tAc',sql],timeout=20)

def sub_html(short):
 code,raw=call('/sub/'+short,auth='none',port=8081,status=(200,));return code==200 and len(raw)>100


def socket_call(action,payload=None,confirm=False):
    body=json.dumps({'action':action,'payload':payload or {},'confirm':confirm})
    raw=shell(['curl','-sS','--max-time','10','--unix-socket','/run/remnawave-maintenance/ops.sock','-H','Content-Type: application/json','--data',body,'http://localhost/execute'],timeout=12)
    return json.loads(raw)

def root_job_result(action,payload,confirm,expect):
    request=socket_call(action,payload,confirm)
    assert request.get('ok') and request['result']['jobId']
    jobid=request['result']['jobId']
    until=time.monotonic()+60
    while time.monotonic()<until:
        state=socket_call('job.status',{'id':jobid})['result']
        if state['state'] in ('succeeded','failed'):
            assert state['state']=='succeeded' and state.get('result',{}).get('status')==expect, (state['state'],state.get('result',{}).get('reason'))
            return state.get('result',{})
        time.sleep(.4)
    raise AssertionError('root job timeout')

def assert_denied(action,payload,confirm=False,auth='admin'):
    code,raw=call('/api/maintenance/execute','POST',{'action':action,'payload':payload,'confirm':confirm}, status=(200,400,401,403,404,422,503),auth=auth)
    assert code>=400 or json.loads(raw).get('ok') is False

# Deliberately use an off-project peer namespace, not a Docker project member.
# Baseline FORWARD rules are installed only in the disposable Actions runner.
@contextlib.contextmanager
def external_peer(snapshot):
    ns='rwxci-peer';v='rwxci-host';p='rwxci-guest';bridge=snapshot['network']['bridge']
    net='10.250.254.0/30'
    assert not shell(['ip','netns','list'])
    assert not shell(['ip','route','show',net])
    rules=[(['iptables','-I','FORWARD','1','-i',v,'-o',bridge,'-j','ACCEPT'],['iptables','-D','FORWARD','-i',v,'-o',bridge,'-j','ACCEPT']),(['iptables','-I','FORWARD','1','-i',bridge,'-o',v,'-j','ACCEPT'],['iptables','-D','FORWARD','-i',bridge,'-o',v,'-j','ACCEPT'])]
    installed=[]
    try:
        shell(['ip','netns','add',ns]);shell(['ip','link','add',v,'type','veth','peer','name',p])
        shell(['ip','link','set',p,'netns',ns]);shell(['ip','addr','add','10.250.254.1/30','dev',v]);shell(['ip','link','set',v,'up'])
        shell(['ip','-n',ns,'addr','add','10.250.254.2/30','dev',p]);shell(['ip','-n',ns,'link','set',p,'up']);shell(['ip','-n',ns,'link','set','lo','up'])
        shell(['ip','-n',ns,'route','add',snapshot['network']['subnet'],'via','10.250.254.1'])
        dbip=json.loads(shell(['docker','inspect','remnawave-db']))[0]['NetworkSettings']['Networks']['remnawave-network']['IPAddress']
        # Docker 29 blocks direct routing in raw PREROUTING before FORWARD.
        # Narrow positive-control exception solely for disposable peer's DB port.
        args=['-i',v,'-d',dbip,'-p','tcp','--dport','5432','-j','ACCEPT']
        rules.insert(0,(['iptables','-t','raw','-I','PREROUTING','1',*args],['iptables','-t','raw','-D','PREROUTING',*args]))
        for add,delete in rules: shell(add);installed.append(delete)
        def probe():
            return subprocess.run(['ip','netns','exec',ns,'python3','-c','import socket,sys; socket.create_connection((sys.argv[1],5432),timeout=1).close()',dbip],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=3).returncode==0
        baseline=(probe(),connect(dbip,5432),connect('127.0.0.1',6767))
        print('FIXTURE_PEER_DIRECT_PUBLISHED_POSITIVE_CONTROL',*baseline,flush=True)
        assert all(baseline),'fixture baseline peer/direct/published connection not established'
        print('FIXTURE_EXTERNAL_PEER_BASELINE_ACTUALLY_CONNECTED',flush=True)
        yield probe,dbip
    finally:
        for delete in reversed(installed):shell(delete)
        subprocess.run(['ip','link','del',v],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        subprocess.run(['ip','netns','del',ns],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)

def crash_during_restore(payload,mode,snapshot,vm_proof=None):
    pid=payload['restorePlanId']
    aim='app_start_intent' if mode=='precommit' else 'cutover_committed'
    with external_peer(snapshot) as (probe,dbip):
        jobid=None
        try: response=maint('backup.restore.apply',payload,True);jobid=response.get('jobId');assert jobid
        except (OSError,urllib.error.URLError):pass
        deadline=time.monotonic()+300;seen=False;lastphase=None
        while time.monotonic()<deadline:
            try:
                a=entry._active(entry.STATE_ROOT)
                if a and a[0].get('restorePlanId')==pid and a[2]!=lastphase:
                    lastphase=a[2];print('FIXTURE_ACTUAL_CRASH_OBSERVED_PHASE',mode,lastphase,flush=True)
                if a and a[0].get('restorePlanId')==pid and a[2]==aim:
                    shell(['systemctl','kill','--signal=SIGSTOP','--kill-whom=all','remnawave-maintenance.service'])
                    seen=True;break
                if a and a[0].get('restorePlanId')==pid and a[2] in entry.TERMINAL:break
            except (OSError,ValueError,RestoreTransactionError):pass
            time.sleep(.01)
        if not seen and jobid:
            try:
                j=socket_call('job.status',{'id':jobid})['result'];reason=j.get('result',{}).get('reason')
                if isinstance(reason,str) and __import__('re').fullmatch(r'[a-z0-9_]{1,120}',reason):print('FIXTURE_ACTUAL_CRASH_TARGET_NOT_REACHED',mode,lastphase,reason,flush=True)
            except Exception:pass
        assert seen,'journal target was not observed before operation concluded'
        try:
            ptr,work,phase=entry._active(entry.STATE_ROOT)
            assert ptr['restorePlanId']==pid and phase==aim,'phase changed before actual process freeze'
            receipt=Journal(work/'journal.json').load();context=receipt['context']
            assert entry.maintenance_blocked(entry.STATE_ROOT)
            for r in ROLES:
                conf=json.loads(shell(['docker','inspect',NAMES[r]]))[0]['HostConfig']['RestartPolicy']
                assert conf['Name']=='no'
            assert IngressFence(run=LiveAdapter(workdir=work).run,name=context['fence'],bridge=snapshot['network']['bridge'],subnet=snapshot['network']['subnet']).verify()
            assert not connect('127.0.0.1',6767) and not connect(dbip,5432) and not probe()
            assert not connect('127.0.0.1',8080)
            print('ACTUAL_FROZEN_DAEMON_HOST_DIRECT_EXTERNAL_PEER_FENCE_AND_RESTARTS_OK',mode,flush=True)
            # The active restore lock is held by the real frozen daemon.
            try:
                with entry.non_restore_guard(entry.STATE_ROOT):raise AssertionError('unexpected maintenance permit during restore')
            except RestoreTransactionError:pass
            print('ACTUAL_MAINTENANCE_LOCK_REFUSED_DURING_RESTORE',mode,flush=True)
            if vm_proof is not None:
                # Only nested QEMU fixture. Preserve synthetic correlation data privately;
                # disable automatic start for one boot so harness proves Docker restart
                # policies, then enable/start exact service to run real auto_recovery.
                assert pathlib.Path('/root/.rwx-ci-virgin-vm').is_file()
                assert not shell(['ip','route','show','default'])
                assert shell(['systemd-detect-virt','--vm']) in ('kvm','qemu')
                assert receipt['safetyBackupId'] and backup._metadata(receipt['safetyBackupId'])['sha256']
                vm_proof.update(payload=payload,mode=mode,bootId=LiveAdapter._boot_id(),phase=aim)
                fd=os.open('/root/.rwx-ci-reboot-proof.json',os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_WRONLY,0o600)
                with os.fdopen(fd,'w') as out:json.dump(vm_proof,out,sort_keys=True);out.flush();os.fsync(out.fileno())
                shell(['systemctl','disable','remnawave-maintenance.service'])
                os.sync()
                print('RWX_VM_HARD_POWER_NOW_'+mode,flush=True)
                # Host CI SIGKILLs the whole QEMU machine; no simulated reboot.
                time.sleep(900)
                raise RuntimeError('VM host did not power cycle')
        finally:
            shell(['systemctl','kill','--signal=SIGKILL','--kill-whom=all','remnawave-maintenance.service'])
        print('ACTUAL_RESTORE_DAEMON_SIGKILL_AT_DURABLE_PHASE',mode,aim,flush=True)
        # Real systemd automatic restart invokes production auto_recover.
        expect='rolled_back' if mode=='precommit' else 'completed'
        def recovered():
            a=entry._active(entry.STATE_ROOT)
            return a and a[0].get('restorePlanId')==pid and a[2]==expect and not entry.maintenance_blocked(entry.STATE_ROOT)
        wait(recovered,240,'actual automatic daemon crash recovery '+mode)
        wait(lambda:socket_call('capabilities').get('ok'),60,'automatic daemon recovered')
        for r in ROLES:
            conf=json.loads(shell(['docker','inspect',NAMES[r]]))[0]['HostConfig']['RestartPolicy']
            assert conf['Name']==context['restartPolicies'][r]
        assert probe() and connect(dbip,5432) and connect('127.0.0.1',6767)
        assert not IngressFence(run=LiveAdapter(workdir=work).run,name=context['fence'],bridge=snapshot['network']['bridge'],subnet=snapshot['network']['subnet'])._table()
        print('ACTUAL_RECOVERED_KERNEL_FENCE_RELEASE_AND_RESTART_POLICY_REENTRY',mode,flush=True)
        return receipt

def main():
    global admin,api_key,token
    assert os.environ.get('GITHUB_ACTIONS')=='true'
    assert os.environ.get('RUNNER_ENVIRONMENT')=='github-hosted'
    assert os.environ.get('GITHUB_REPOSITORY')=='samur005/remnawave-reverse-proxy-X'
    assert os.environ.get('GITHUB_REF')=='refs/heads/qualification/restore-rc7'
    assert os.geteuid()==0 and (ROOT/'.rwx-ci-disposable').is_file()
    assert not entry.LIVE_RELEASE_VERIFIED
    compose_up(['remnawave-db','remnawave-redis','remnawave'])
    wait(lambda:api('/auth/status',auth='none'),90,'actual API')
    pw='A1a'+secrets.token_hex(24)
    token=api('/auth/register','POST',{'username':'fixture_admin','password':pw},(201,),'none')['accessToken']
    api_key=api('/tokens','POST',{'name':'Fixture subpage token','expiresInDays':1,'scopes':['*']},(200,201))['token']
    with (ROOT/'.env').open('a') as f:f.write('\nREMNAWAVE_API_TOKEN='+api_key+'\n')
    compose_up(['remnawave-subscription-page','remnawave-nginx'])
    wait(lambda:health('remnawave-subscription-page'),90,'subscription page')
    assert call('/api/auth/status',auth='none',port=8080)[0]==200
    caps=maint('capabilities')['supportedActions']
    assert 'backup.create' in caps and 'backup.restore.apply' not in caps
    assert 'backup.restore.cache.apply' not in caps
    invalid={'backupId':'rwx-20261229T000000Z-000000000000.tar.gz','sha256':'0'*64,'restorePlanId':'0'*16}
    assert_denied('backup.restore.apply',invalid,True)
    assert_denied('backup.restore.apply',invalid,True,auth='none')
    assert_denied('backup.restore.cache.apply',{},True)
    print('HTTP_CLOSED_HOST_AND_UNAUTHENTICATED_AND_CACHE_MIGRATION_REJECTED',flush=True)
    squad=api('/internal-squads')['internalSquads'][0]
    def create(name):
        return api('/users','POST',{'username':name,'expireAt':'2030-12-31T12:00:00.000Z','trafficLimitBytes':2147483648,'activeInternalSquads':[squad['uuid']]},(200,201),'api')
    before=create('fixture_before_backup')
    short=before['shortUuid'];assert sub_html(short)
    print('FIXTURE_USER_AND_ACTUAL_SUBPAGE_OK',flush=True)
    b=job('backup.create',{},True)
    assert b.get('status')=='ok' and b.get('pgRestoreList') is True
    bid=b['backup']['id'];sha=b['backup']['sha256']
    plan=job('backup.restore.plan',{'backupId':bid})
    assert plan['sameConfigDatabaseCandidate'] and not plan['applyEnabled'] and 'restorePlanId' not in plan
    after=create('fixture_after_backup')
    assert after['id']!=before['id'] and api('/users/'+str(after['id']),auth='api')['username']=='fixture_after_backup'
    sentinel='rwx-ci-only-'+secrets.token_hex(16)
    assert valkey(1,'SET','rwx-fixture-original',sentinel)=='OK'
    assert db_sql("SELECT count(*) FROM users")=='2'
    assert valkey(1,'GET','rwx-fixture-original')==sentinel
    time.sleep(12)
    # ONLY a disposable test precondition. The release source and real user
    # installations retain their closed gates. This synthetic attestation
    # exercises marker matching/refusal, and is not host qualification proof.
    host=HOST/'ops_restore_entry.py'; original=host.read_text()
    assert original.count('LIVE_RELEASE_VERIFIED=False')==1
    host.write_text(original.replace('LIVE_RELEASE_VERIFIED=False','LIVE_RELEASE_VERIFIED=True',1))
    # Test-only process imports the changed gate from installed module; restart
    # daemon so its actual dispatch table registers the actions.
    shell(['systemctl','restart','remnawave-maintenance.service'])
    wait(lambda:socket_call('capabilities').get('ok'),30,'test daemon')
    assert 'backup.restore.apply' not in maint('capabilities')['supportedActions']
    root=entry._root(entry.STATE_ROOT)
    adapter=LiveAdapter(workdir=root)
    snapshot,_,_=adapter._inventory();adapter._seed_guard_prerequisite(snapshot)
    marker={'version':entry.ADAPTER_VERSION,'installationFingerprint':'0'*64,'configFingerprint':entry._fingerprint(adapter._live_digests()),'verifiedChecks':sorted(entry.QUALIFICATION)}
    with entry._lock(entry.STATE_ROOT,True):entry._write_json(root/'qualified.json',marker)
    assert 'backup.restore.apply' not in maint('capabilities')['supportedActions']
    marker['installationFingerprint']=entry._fingerprint(snapshot)
    with entry._lock(entry.STATE_ROOT,True):entry._write_json(root/'qualified.json',marker)
    assert 'backup.restore.apply' in maint('capabilities')['supportedActions']
    assert 'backup.restore.cache.apply' not in maint('capabilities')['supportedActions']
    print('HTTP_ACTUAL_DAEMON_MARKER_MISSING_AND_WRONG_ID_FAIL_CLOSED_TEST_FIXTURE_MATCH_OK',flush=True)
    plan=job('backup.restore.plan',{'backupId':bid})
    pid=plan['restorePlanId']
    assert plan['sameConfigDatabaseCandidate'] and plan['applyEnabled']
    assert plan['sha256']==sha and len(pid)==16
    payload={'backupId':bid,'sha256':sha,'restorePlanId':pid}
    assert_denied('backup.restore.apply',payload,False)
    assert_denied('backup.restore.apply',payload,True,auth='none')
    bad=dict(payload,sha256='0'*64)
    r=root_job_result('backup.restore.apply',bad,True,'error')
    assert r['reason']=='restore_plan_expired_or_changed'
    assert (root/('plan-'+pid+'.json')).is_file()
    s=maint('backup.restore.status',{'restorePlanId':pid})
    # Prior refused request must be visible as such; it must not consume ticket.
    assert s['lastRestorePhase']=='request_refused'
    print('HTTP_EXPLICIT_CONFIRMATION_AND_ARCHIVE_BINDING_REFUSED_NO_TICKET_CONSUMED',flush=True)
    oldoid=db_sql('SELECT oid FROM pg_database WHERE datname=current_database()')
    crash_mode=os.environ.get('RWX_CRASH_MODE','none')
    assert crash_mode in ('none','precommit','postcommit')
    vm_proof=None
    if os.environ.get('RWX_VM_CASE')==crash_mode and crash_mode in ('precommit','postcommit'):
        vm_proof={'oldoid':oldoid,'sentinel':sentinel,'short':short,'beforeId':str(before['id']),'afterId':str(after['id']),'pw':pw,'apiKey':api_key}
    if crash_mode=='precommit':
        crash_receipt=crash_during_restore(payload,crash_mode,snapshot,vm_proof)
        assert db_sql('SELECT oid FROM pg_database WHERE datname=current_database()')==oldoid
        assert valkey(1,'GET','rwx-fixture-original')==sentinel and db_sql('SELECT count(*) FROM users')=='2'
        token=api('/auth/login','POST',{'username':'fixture_admin','password':pw},(200,201),'none')['accessToken']
        assert api('/users/'+str(after['id']),auth='api')['username']=='fixture_after_backup' and sub_html(short)
        print('ACTUAL_PRECOMMIT_DAEMON_CRASH_ROLLBACK_ORIGINAL_OID_USERS_CACHE_SUBSCRIPTION_OK',flush=True)
        # Recovery intentionally retained candidate cache DB15 and stage for audit.
        # A new restore must refuse until approved independent retained-data review;
        # do not erase the spare DB to manufacture a successful second apply.
        assert int(valkey(15,'DBSIZE'))>0
        plan=job('backup.restore.plan',{'backupId':bid});pid=plan['restorePlanId']
        assert plan['applyEnabled'] and plan['sha256']==sha
        payload={'backupId':bid,'sha256':sha,'restorePlanId':pid}
        denied=job('backup.restore.apply',payload,True)
        assert denied.get('status')=='error' and denied.get('reason')=='cache_logical_database_not_exclusive'
        assert entry._active(entry.STATE_ROOT)[2]=='input_aborted' and not entry.maintenance_blocked(entry.STATE_ROOT)
        assert db_sql('SELECT oid FROM pg_database WHERE datname=current_database()')==oldoid
        assert valkey(1,'GET','rwx-fixture-original')==sentinel and db_sql('SELECT count(*) FROM users')=='2'
        assert sub_html(short) and int(valkey(15,'DBSIZE'))>0
        print('ACTUAL_SECOND_RESTORE_REFUSED_RETAINED_NONEMPTY_SPARE_CACHE_NO_DATA_CHANGED',flush=True)
        with entry._lock(entry.STATE_ROOT,True):(root/'qualified.json').unlink()
        assert 'backup.restore.apply' not in maint('capabilities')['supportedActions']
        print('HTTP_PRECOMMIT_CRASH_RECOVERY_AND_RETAINED_DATA_GUARD_DISPOSABLE_COMPLETE',flush=True)
        return 0
    elif crash_mode=='postcommit':
        crash_receipt=crash_during_restore(payload,crash_mode,snapshot,vm_proof)
        assert db_sql('SELECT oid FROM pg_database WHERE datname=current_database()')==str(crash_receipt['stagedOid'])
        assert valkey(15,'GET','rwx-fixture-original')==sentinel and db_sql('SELECT count(*) FROM users')=='1'
        print('ACTUAL_POSTCOMMIT_DAEMON_CRASH_RECOVERED_CANDIDATE_WITHOUT_ROLLBACK',flush=True)
    # Real web admin dispatch. The app may close in the middle of sending a
    # response; durable correlator, not a second apply, resolves its outcome.
    if crash_mode!='postcommit':
        try:response=maint('backup.restore.apply',payload,True);assert response.get('jobId')
        except (OSError,urllib.error.URLError) as exc:
            print('HTTP_SUBMIT_CONNECTION_DROPPED_CORRELATE_DURABLE_STATUS_ONLY',type(exc).__name__,flush=True)
    deadline=time.monotonic()+300
    phases=set()
    while time.monotonic()<deadline:
        status=socket_call('backup.restore.status',{'restorePlanId':pid})['result']
        phase=status.get('lastRestorePhase')
        if phase not in phases:
            phases.add(phase)
            print('HTTP_RESTORE_PHASE',phase,flush=True)
        if phase=='completed':break
        if phase in ('rolled_back','stage_failed','stage_abandoned','input_aborted'):raise AssertionError('restore rejected '+str(phase))
        time.sleep(.35)
    else:
        raise AssertionError('restore did not complete: '+str(sorted(str(x) for x in phases)))
    pointer,work,phase=entry._active(entry.STATE_ROOT)
    assert pointer['restorePlanId']==pid and pointer['archiveSha256']==sha and phase=='completed'
    receipt=Journal(work/'journal.json').load()
    assert receipt['phase']=='completed'
    assert str(receipt['context']['originalOid'])==oldoid
    assert db_sql('SELECT oid FROM pg_database WHERE datname=current_database()')==str(receipt['stagedOid'])
    assert db_sql("SELECT oid FROM pg_database WHERE datname='"+receipt['retained']+"'")==oldoid
    assert valkey(15,'GET','rwx-fixture-original')==sentinel
    assert valkey(1,'GET','rwx-fixture-original')==''
    assert db_sql('SELECT count(*) FROM users')=='1'
    assert not entry.maintenance_blocked(entry.STATE_ROOT)
    token=api('/auth/login','POST',{'username':'fixture_admin','password':pw},(200,201),'none')['accessToken']
    assert api('/users/'+str(before['id']),auth='api')['username']=='fixture_before_backup'
    assert call('/api/users/by-username/fixture_after_backup',status=(404,),auth='api')[0]==404
    assert sub_html(short) and call('/api/auth/status',auth='none',port=8080)[0]==200
    assert maint('backup.restore.status',{'restorePlanId':pid})['lastRestorePhase']=='completed'
    print('HTTP_ACTUAL_DB_SWAP_RETAINED_OLD_DB_AND_CACHE_RESTORED_PRODUCT_INGRESS_AND_SUBSCRIPTION_OK',flush=True)
    shell(['systemctl','restart','remnawave-maintenance.service'])
    wait(lambda:socket_call('capabilities').get('ok'),30,'restarted daemon')
    assert maint('backup.restore.status',{'restorePlanId':pid})['lastRestorePhase']=='completed'
    assert maint('backup.restore.status',{'restorePlanId':pid})['recoveryRequired'] is False
    r=root_job_result('backup.restore.apply',payload,True,'error')
    assert r['reason']=='restore_plan_already_used'
    assert db_sql('SELECT oid FROM pg_database WHERE datname=current_database()')==str(receipt['stagedOid'])
    print('HTTP_RESTART_DURABLE_PLAN_STATUS_AND_REPLAY_REFUSAL_OK',flush=True)
    # Explicit negative marker recheck, completion never arms a real host.
    with entry._lock(entry.STATE_ROOT,True): (root/'qualified.json').unlink()
    assert 'backup.restore.apply' not in maint('capabilities')['supportedActions']
    print('HTTP_RESTORE_E2E_DISPOSABLE_TEST_ONLY_COMPLETE',flush=True)
    return 0

if __name__=='__main__':
    try:sys.exit(main())
    except Exception as e:
        print('HTTP_RESTORE_FIXTURE_FAILED',type(e).__name__,__import__('traceback').extract_tb(e.__traceback__)[-1].lineno,flush=True)
        if isinstance(e,RuntimeError):
            reason=str(e)
            if __import__('re').fullmatch(r'(GET|POST) /(?:api/[a-zA-Z0-9_/-]+)? HTTP [0-9]{3} expected \([0-9, ]+\) error [a-zA-Z0-9_-]+',reason):print('FIXTURE_SAFE_HTTP_FAILURE',reason,flush=True)
        # Only redacted fixed tokens or final phase; no raw error, path,
        # private archive, auth data, environment or config dump.
        sys.exit(1)
