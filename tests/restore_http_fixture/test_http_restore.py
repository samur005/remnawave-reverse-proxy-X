#!/usr/bin/env python3
import os,sys,pathlib,subprocess,urllib.request,urllib.error,json,time,secrets,socket,hashlib,contextlib
ROOT=pathlib.Path('/opt/remnawave'); HOST=pathlib.Path('/opt/remnawave-maintenance');sys.path.insert(0,str(HOST))
import ops_restore_entry as entry
import ops_backup_checker as backup
import ops_backup_restore as planner
from ops_restore_live import LiveAdapter
from ops_restore_coordinator import restore_coordinated
from ops_restore_transaction import Journal
assert not entry.LIVE_RELEASE_VERIFIED # never arm production gate in fixture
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

def main():
    global admin,api_key,token
    assert os.environ.get('GITHUB_ACTIONS')=='true'
    assert os.environ.get('RUNNER_ENVIRONMENT')=='github-hosted'
    assert os.environ.get('GITHUB_REPOSITORY')=='samur005/remnawave-reverse-proxy-X'
    assert os.environ.get('GITHUB_REF')=='refs/heads/qualification/restore-http-rwx63'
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
    # Real web admin dispatch. The app may close in the middle of sending a
    # response; durable correlator, not a second apply, resolves its outcome.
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
