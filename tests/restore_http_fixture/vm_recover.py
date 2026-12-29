#!/usr/bin/env python3
# Resume only the isolated nested CI VM after controller killed QEMU.
import os,sys,pathlib,json,time,hashlib
os.environ['RWX_VM_RESUME']='1'
import test_http_restore as t
from ops_restore_live import ROLES,NAMES,LiveAdapter
from ops_restore_transaction import Journal
import ops_restore_entry as entry,ops_backup_checker as backup
def main():
    assert os.geteuid()==0
    assert t.shell(['systemd-detect-virt','--vm']) in ('kvm','qemu')
    assert pathlib.Path('/root/.rwx-ci-virgin-vm').is_file()
    assert t.shell(['hostname'])=='rwx-ci-restore-vm'
    assert not t.shell(['ip','route','show','default'])
    assert not any((p/'device').exists() for p in pathlib.Path('/sys/class/net').iterdir())
    proof=entry._read_json(pathlib.Path('/root/.rwx-ci-reboot-proof.json'))
    assert entry.LIVE_RELEASE_VERIFIED # synthetic guest only
    assert LiveAdapter._boot_id()!=proof['bootId']
    t.wait(lambda:t.shell(['docker','info','--format','{{.ServerVersion}}']),90,'docker after hard reboot')
    ptr,work,phase=entry._active(entry.STATE_ROOT)
    assert ptr['restorePlanId']==proof['payload']['restorePlanId'] and phase==proof['phase']
    assert entry.maintenance_blocked(entry.STATE_ROOT)
    j=Journal(work/'journal.json');before=j.load();ctx=before['context']
    assert str(ctx['originalOid'])==proof['oldoid']
    for role in ROLES:
        info=json.loads(t.shell(['docker','inspect',NAMES[role]]))[0]
        assert not info['State']['Running'] and info['HostConfig']['RestartPolicy']['Name']=='no'
    assert all(not t.connect('127.0.0.1',p) for p in (3000,3001,3010,6767,8080,8081))
    print('ACTUAL_NEW_KERNEL_BOOT_ALL_FIVE_CONTAINERS_RESTART_FENCED_AND_INGRESS_CLOSED_OK',proof['mode'],flush=True)
    adapter=LiveAdapter(workdir=work)
    adapter._seed_guard_prerequisite(ctx['installation'])
    safety=backup._metadata(before['safetyBackupId']);archive=backup.resolve_backup(before['safetyBackupId'])
    assert backup._digest(archive)==safety['sha256']
    print('ACTUAL_RETAINED_VERIFIED_SAFETY_ARCHIVE_AND_PERSISTENT_SEED_PREREQUISITE_OK',proof['mode'],flush=True)
    # Exact installed service resumes automatically on start, not a second apply.
    t.shell(['systemctl','enable','--now','remnawave-maintenance.service'])
    expected='rolled_back' if proof['mode']=='precommit' else 'completed'
    t.wait(lambda:entry._active(entry.STATE_ROOT)[2]==expected and not entry.maintenance_blocked(entry.STATE_ROOT),240,'actual boot recovery')
    t.wait(lambda:t.socket_call('capabilities').get('ok'),60,'real socket after reboot')
    for role in ROLES:
        info=json.loads(t.shell(['docker','inspect',NAMES[role]]))[0]
        assert info['State']['Running'] and info['HostConfig']['RestartPolicy']['Name']==ctx['restartPolicies'][role]
    if proof['mode']=='precommit':
        assert t.db_sql('SELECT oid FROM pg_database WHERE datname=current_database()')==proof['oldoid']
        assert t.valkey(1,'GET','rwx-fixture-original')==proof['sentinel']
        assert t.db_sql('SELECT count(*) FROM users')=='2'
    else:
        assert t.db_sql('SELECT oid FROM pg_database WHERE datname=current_database()')==str(before['stagedOid'])
        assert t.db_sql("SELECT oid FROM pg_database WHERE datname='"+before['retained']+"'")==proof['oldoid']
        assert t.valkey(15,'GET','rwx-fixture-original')==proof['sentinel'] and t.valkey(1,'GET','rwx-fixture-original')==''
        assert t.db_sql('SELECT count(*) FROM users')=='1'
    t.token=t.api('/auth/login','POST',{'username':'fixture_admin','password':proof['pw']},(200,201),'none')['accessToken']
    t.api_key=proof['apiKey']
    assert t.api('/users/'+proof['beforeId'],auth='api')['username']=='fixture_before_backup'
    if proof['mode']=='precommit':assert t.api('/users/'+proof['afterId'],auth='api')['username']=='fixture_after_backup'
    else:assert t.call('/api/users/'+proof['afterId'],auth='api',status=(404,))[0]==404
    assert t.sub_html(proof['short']) and t.call('/api/auth/status',auth='none',port=8080)[0]==200
    assert t.maint('backup.restore.status',{'restorePlanId':proof['payload']['restorePlanId']})['lastRestorePhase']==expected
    print('ACTUAL_HARD_REBOOT_DB_CACHE_SUBSCRIPTION_AND_RESTART_POLICY_RECOVERY_OK',proof['mode'],flush=True)
    # Remove fixture marker. Also restore local host source gate to release value.
    with entry._lock(entry.STATE_ROOT,True):(work.parent/'qualified.json').unlink()
    assert 'backup.restore.apply' not in t.maint('capabilities')['supportedActions']
    host=t.HOST/'ops_restore_entry.py';raw=host.read_text()
    assert raw.count('LIVE_RELEASE_VERIFIED=True')==1
    host.write_text(raw.replace('LIVE_RELEASE_VERIFIED=True','LIVE_RELEASE_VERIFIED=False',1))
    t.shell(['systemctl','restart','remnawave-maintenance.service'])
    t.wait(lambda:t.socket_call('capabilities').get('ok'),30,'closed daemon')
    assert 'backup.restore.apply' not in t.maint('capabilities')['supportedActions']
    print('RWX_VM_REAL_HARD_REBOOT_PASS_'+proof['mode'],flush=True)
if __name__=='__main__':
    try:main()
    except Exception as e:
        print('VM_RECOVERY_FIXTURE_FAILED',type(e).__name__,__import__('traceback').extract_tb(e.__traceback__)[-1].lineno,flush=True)
        sys.exit(1)
