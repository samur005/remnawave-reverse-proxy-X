"""Managed archive -> durable restore journal -> concrete live adapter.

The write actions are deliberately absent from the shipped capability set until
this exact implementation has passed real-host qualification and the release
gate has been reviewed. Root-only recovery remains available for an existing,
validated unfinished journal; never require a working browser/API for recovery.
"""
from __future__ import annotations

import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import time

import ops_backup_checker as backup
import ops_backup_restore as planner
from ops_restore_transaction import RestoreTransactionError, Journal
from ops_restore_coordinator import restore_coordinated,recover_coordinated
from ops_restore_live import LiveAdapter

STATE_ROOT=Path("/var/lib/remnawave-maintenance")
ADAPTER_VERSION="restore-live-v2"
LIVE_RELEASE_VERIFIED=False
WRITES=frozenset({"backup.restore.apply","backup.restore.recover"})
TERMINAL=frozenset({"completed","rolled_back","stage_failed","stage_abandoned","input_aborted"})
HEX16=re.compile(r"[a-f0-9]{16}\Z")
SHA=re.compile(r"[a-f0-9]{64}\Z")
TICKET_TTL=300
QUALIFICATION={"exactTopology","kernelFence","negativeHostAndPeerTraffic","daemonRestartAndReboot","crashRollback","realAppAndIngress","maintenanceGuard","retainedSafetyArchive","persistentSeedGuard","restartPolicyReentry","postCommitFenceReentry"}

def reject(reason):
    raise RestoreTransactionError(reason)

def _private_dir(path):
    s=path.lstat()
    if not stat.S_ISDIR(s.st_mode) or s.st_mode&0o077 or s.st_uid!=os.geteuid():
        reject("unsafe_restore_state_directory")

def _mkdir(path):
    path.mkdir(mode=0o700,exist_ok=True)
    _private_dir(path)

def _read_json(path,limit=65536):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        if not stat.S_ISREG(s.st_mode) or s.st_uid!=os.geteuid() or s.st_mode&0o077 or s.st_nlink!=1 or s.st_size>limit:reject("unsafe_restore_state_file")
        raw=f.read(limit+1)
        if len(raw)>limit:reject("unsafe_restore_state_file")
    try:
        result=json.loads(raw)
        if not isinstance(result,dict):raise ValueError
        return result
    except (ValueError,TypeError):
        reject("invalid_restore_state_file")

def _write_json(path,payload,*,exclusive=False):
    # Must be called under the shared host maintenance lock exclusively.
    if path.exists() or path.is_symlink():
        if exclusive:reject("restore_state_collision")
        _read_json(path)
    tmp=path.with_name("."+path.name+"-"+secrets.token_hex(8))
    try:
        fd=os.open(tmp,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        with os.fdopen(fd,"w") as f:
            json.dump(payload,f,sort_keys=True,separators=(",",":"));f.flush();os.fsync(f.fileno())
        if exclusive:
            try:os.link(tmp,path)
            except FileExistsError:reject("restore_state_collision")
            tmp.unlink()
        else:os.replace(tmp,path)
        backup._sync_directory(path.parent)
    finally:
        tmp.unlink(missing_ok=True)

def _root(state_root):
    root=Path(state_root)/"restore"
    _private_dir(Path(state_root))
    _mkdir(root)
    return root

@contextlib.contextmanager
def _lock(state_root,exclusive):
    # All maintenance delegates (including automation) use a shared lock;
    # restore uses exclusive. The lock is also the root CLI boundary.
    base=Path(state_root)
    _private_dir(base)
    path=base/"restore-operation.lock"
    fd=os.open(path,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
    try:
        s=os.fstat(fd)
        if not stat.S_ISREG(s.st_mode) or s.st_uid!=os.geteuid() or s.st_mode&0o077 or s.st_nlink!=1:
            reject("unsafe_restore_lock")
        try:fcntl.flock(fd,(fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)|fcntl.LOCK_NB)
        except BlockingIOError:reject("restore_or_maintenance_operation_busy")
        yield
    finally:
        os.close(fd)

def _pointer(root,path):
    obj=_read_json(path)
    fields={"version","runId","backupId","archiveSha256","inputAborted"}
    if obj.get("version")==2:fields=fields|{"restorePlanId"}
    if set(obj)!=fields or obj.get("version") not in (1,2):reject("invalid_restore_pointer")
    if obj["version"]==2 and (not isinstance(obj["restorePlanId"],str) or not HEX16.fullmatch(obj["restorePlanId"])):
        reject("invalid_restore_pointer")
    if not isinstance(obj["runId"],str) or not HEX16.fullmatch(obj["runId"]):reject("invalid_restore_pointer")
    backup._valid_id(obj["backupId"])
    if not isinstance(obj["archiveSha256"],str) or not SHA.fullmatch(obj["archiveSha256"]) or type(obj["inputAborted"]) is not bool:reject("invalid_restore_pointer")
    work=root/obj["runId"]
    _private_dir(work)
    return obj,work

def _phase(ptr,work,*,historical=False):
    j=work/"journal.json"
    if ptr["inputAborted"]:
        if j.exists() or j.is_symlink():reject("aborted_restore_has_journal")
        return "input_aborted"
    if j.exists() or j.is_symlink():return Journal(j).load()["phase"]
    # A previous operation no longer active cannot have mutated a database
    # without Journal.begin. An active pointer tracks archive preparation
    # even before the verified-input manifest has been published.
    if historical:return "input_aborted"
    return "verified_input" if (work/"verified-input.json").exists() else "preparing_input"

def _active(state_root):
    """Read only, and never create directories when checking availability."""
    base=Path(state_root);_private_dir(base)
    root=base/"restore"
    if not root.exists() and not root.is_symlink():return None
    _private_dir(root)
    path=root/"active.json"
    if not path.exists() and not path.is_symlink():return None
    ptr,work=_pointer(root,path)
    return ptr,work,_phase(ptr,work)

def _history(state_root,plan_id):
    if not isinstance(plan_id,str) or not HEX16.fullmatch(plan_id):reject("invalid_restore_plan_id")
    root=Path(state_root)/"restore"
    active=_active(state_root)
    if active and active[0].get("restorePlanId")==plan_id:return active,True
    if not root.exists() and not root.is_symlink():return None,False
    _private_dir(root)
    path=root/("operation-"+plan_id+".json")
    if not path.exists() and not path.is_symlink():return None,False
    ptr,work=_pointer(root,path)
    if ptr.get("restorePlanId")!=plan_id:reject("restore_history_identity_mismatch")
    return (ptr,work,_phase(ptr,work,historical=True)),False

def _write_operation(root,ptr):
    # All callers own the exclusive host lock. The active pointer is
    # authoritative; the per-plan record correlates later reconnects even
    # after another operation becomes active.
    _write_json(root/"active.json",ptr)
    if ptr.get("version")==2:
        _write_json(root/("operation-"+ptr["restorePlanId"]+".json"),ptr)


def maintenance_blocked(state_root=STATE_ROOT):
    try:
        active=_active(state_root)
        if not active:return False
        marker=active[1]/"external-write-risk"
        return active[2] not in TERMINAL or marker.exists() or marker.is_symlink()
    except (OSError,ValueError,RestoreTransactionError):
        return True

@contextlib.contextmanager
def non_restore_guard(state_root=STATE_ROOT):
    with _lock(state_root,False):
        if maintenance_blocked(state_root):reject("unfinished_restore_blocks_maintenance")
        yield

def _fingerprint(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(",",":")).encode()).hexdigest()

def availability(state_root=STATE_ROOT):
    if LIVE_RELEASE_VERIFIED is not True:
        return {"applyEnabled":False,"restoreRehearsed":False,"reason":"live_adapter_not_qualified"}
    try:
        if os.geteuid()!=0 or maintenance_blocked(state_root):reject("unsafe_or_unfinished_restore")
        base=Path(state_root)
        root=base/"restore";_private_dir(root)
        marker=_read_json(root/"qualified.json")
        if (set(marker)!={"version","installationFingerprint","configFingerprint","verifiedChecks"}
            or marker["version"]!=ADAPTER_VERSION or set(marker["verifiedChecks"])!=QUALIFICATION
            or not isinstance(marker["installationFingerprint"],str) or not SHA.fullmatch(marker["installationFingerprint"])
            or not isinstance(marker["configFingerprint"],str) or not SHA.fullmatch(marker["configFingerprint"])):
            reject("missing_host_qualification")
        adapter=LiveAdapter(workdir=root)
        snapshot,_,_=adapter._inventory()
        adapter._seed_guard_prerequisite(snapshot)
        if marker["installationFingerprint"]!=_fingerprint(snapshot) or marker["configFingerprint"]!=_fingerprint(adapter._live_digests()):
            reject("host_qualification_outdated")
        return {"applyEnabled":True,"restoreRehearsed":True,"reason":"host_qualified_same_config_only"}
    except (OSError,ValueError,TypeError,RestoreTransactionError):
        return {"applyEnabled":False,"restoreRehearsed":False,"reason":"host_not_qualified"}

def status(state_root=STATE_ROOT,*,plan_id=None):
    result={"status":"ok",**availability(state_root)}
    try:
        if plan_id is not None:
            record,is_active=_history(state_root,plan_id)
            if not record:
                # A consumed ticket may indicate a submission interrupted
                # in the tiny gap before its active pointer was published.
                # Never report success/failure of a different restoration.
                root=Path(state_root)/"restore"
                used=root/("used-plan-"+plan_id+".json")
                pending=root/("plan-"+plan_id+".json")
                if used.exists() or used.is_symlink():
                    _read_json(used);phase="submission_unknown"
                elif pending.exists() or pending.is_symlink():
                    ticket=_read_json(pending)
                    if ticket.get("id")!=plan_id or type(ticket.get("expiresMonotonic")) not in (int,float):
                        reject("invalid_restore_plan_status")
                    # An unconsumed expired/old-boot ticket cannot run even
                    # if a prior HTTP response or queue entry was lost.
                    phase="plan_expired_no_operation" if ticket.get("bootId")!=LiveAdapter._boot_id() or time.monotonic()>ticket["expiresMonotonic"] else "plan_not_submitted"
                else:phase="submission_unknown"
                result.update(restorePlanId=plan_id,lastRestorePhase=phase,activeOperation=False,
                              recoveryRequired=maintenance_blocked(state_root),applyEnabled=False)
                return result
        else:
            record=_active(state_root);is_active=bool(record)
        if record:
            ptr,work,phase=record
            result.update(lastRestorePhase=phase,backupId=ptr["backupId"],recoveryRequired=phase not in TERMINAL,
                          activeOperation=is_active,restorePlanId=ptr.get("restorePlanId"))
            if (work/"external-write-risk").exists() or (work/"external-write-risk").is_symlink():
                result.update(status="error",applyEnabled=False,reason="possible_external_writes_manual_review",recoveryRequired=True)
    except (OSError,ValueError,TypeError,RestoreTransactionError):
        result.update(status="error",applyEnabled=False,reason="restore_state_unreadable",recoveryRequired=True)
    return result

def _copy_verified_input(backup_id,sha,work):
    # Fresh verification at apply time; no plan cache or untrusted extraction.
    backup._valid_id(backup_id)
    if not isinstance(sha,str) or not SHA.fullmatch(sha):reject("invalid_restore_digest")
    deadline=time.monotonic()+planner.VALIDATION_TIMEOUT
    archived=work/"source.tar.gz"
    with backup._backup_lock():
        path=backup.resolve_backup(backup_id);meta=backup._metadata(backup_id)
        if meta["sha256"]!=sha:reject("restore_plan_digest_changed")
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,"rb") as src:
            st=os.fstat(src.fileno())
            if (not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid() or st.st_mode&0o077 or st.st_nlink!=1
                or st.st_size!=meta["sizeBytes"] or not 1<=st.st_size<=planner.MAX_ARCHIVE):
                reject("invalid_managed_backup")
            if shutil.disk_usage(work).free<st.st_size+backup.MIN_FREE_BYTES:reject("insufficient_restore_space")
            count=0;h=hashlib.sha256()
            with archived.open("xb") as target:
                os.fchmod(target.fileno(),0o600)
                while True:
                    planner._check(deadline); part=src.read(planner.CHUNK)
                    if not part:break
                    count+=len(part)
                    if count>st.st_size:reject("archive_changed")
                    h.update(part);target.write(part)
                target.flush();os.fsync(target.fileno())
            now=os.fstat(src.fileno())
            if ((st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns)!=(now.st_dev,now.st_ino,now.st_size,now.st_mtime_ns,now.st_ctime_ns)
                or count!=st.st_size or h.hexdigest()!=sha):
                reject("archive_changed")
    with archived.open("rb") as src:
        entries=planner._collect(src,work,deadline)
    dump=work/"database.dump"
    with dump.open("rb") as src:os.fsync(src.fileno())
    toc=planner._verify_toc(dump)
    if toc.get("samePostgresMajor") is not True:reject("postgres_archive_version_mismatch")
    configs={}
    for name in sorted(set(backup.CONFIG_REQUIRED)|set(backup.CONFIG_OPTIONAL)):
        digest,state=planner._current_config_digest(name)
        entry=entries.get(name)
        if state=="unsafe" or (entry is None and state!="missing") or (entry is not None and (state!="present" or digest!=entry["digest"])):
            reject("restore_config_not_identical")
        configs[name]=digest
    manifest={"backupId":backup_id,"archiveSha256":sha,"dumpSha256":entries["remnawave-db.dump"]["digest"],"configs":configs,"runId":work.name}
    _write_json(work/"verified-input.json",manifest)
    backup._sync_directory(work)
    return dump,configs,manifest

def create_plan_ticket(backup_id,sha,state_root=STATE_ROOT):
    # Caller holds the non-restore shared lock while creating a plan. The
    # one-use ticket is bound to the exact archive checksum and current boot.
    if LIVE_RELEASE_VERIFIED is not True or availability(state_root).get("applyEnabled") is not True:
        reject("restore_apply_not_enabled")
    backup._valid_id(backup_id)
    if not isinstance(sha,str) or not SHA.fullmatch(sha):reject("invalid_restore_digest")
    root=_root(state_root);token=secrets.token_hex(8)
    path=root/("plan-"+token+".json")
    if path.exists() or path.is_symlink():reject("restore_plan_collision")
    until=time.monotonic()+TICKET_TTL
    _write_json(path,{"version":1,"id":token,"backupId":backup_id,"sha256":sha,
                     "bootId":LiveAdapter._boot_id(),"expiresMonotonic":until},exclusive=True)
    return token

def _consume_ticket(root,plan_id,backup_id,sha):
    if not isinstance(plan_id,str) or not HEX16.fullmatch(plan_id):reject("invalid_restore_plan_id")
    path=root/("plan-"+plan_id+".json")
    consumed=root/("used-plan-"+plan_id+".json")
    if consumed.exists() or consumed.is_symlink():reject("restore_plan_already_used")
    try:record=_read_json(path)
    except OSError:reject("restore_plan_not_found")
    if (set(record)!={"version","id","backupId","sha256","bootId","expiresMonotonic"} or record["version"]!=1
        or record["id"]!=plan_id or record["backupId"]!=backup_id or record["sha256"]!=sha
        or record["bootId"]!=LiveAdapter._boot_id()
        or type(record["expiresMonotonic"]) not in (int,float)
        or not time.monotonic()<=record["expiresMonotonic"]<=time.monotonic()+TICKET_TTL+1):
        reject("restore_plan_expired_or_changed")
    # Exclusive host lock serializes all restores. Mark consumed before any
    # archive extraction or database mutation. A failed operation requires a
    # new read-only verification and explicit confirmation, not auto retry.
    os.replace(path,consumed);backup._sync_directory(root)

def apply(backup_id,sha,state_root=STATE_ROOT,*,plan_id=None):
    with _lock(state_root,True):
        if availability(state_root).get("applyEnabled") is not True:reject("restore_apply_not_enabled")
        root=_root(state_root)
        if maintenance_blocked(state_root):reject("unfinished_restore_blocks_maintenance")
        _consume_ticket(root,plan_id,backup_id,sha)
        runid=secrets.token_hex(8)
        work=root/runid
        work.mkdir(mode=0o700,exist_ok=False);_private_dir(work)
        ptr={"version":2,"runId":runid,"backupId":backup_id,"archiveSha256":sha,"inputAborted":False,"restorePlanId":plan_id}
        _write_operation(root,ptr)
        journal=Journal(work/"journal.json")
        try:
            dump,configs,manifest=_copy_verified_input(backup_id,sha,work)
            identity={k:v for k,v in manifest.items() if k!="configs"}
            adapter=LiveAdapter(workdir=work,dump=dump,config_digests=configs,input_identity=identity)
            # verified-input manifest is private and digest-bound to the
            # original managed archive; rehash the staged dump before any SQL.
            with dump.open("rb") as f:
                if hashlib.file_digest(f,"sha256").hexdigest()!=manifest["dumpSha256"]:reject("verified_dump_changed")
            return restore_coordinated(adapter,journal,verified=True)
        except Exception:
            # No journal existed => coordinator did not reach any mutation.
            # Otherwise retain the exact unfinished phase for explicit recovery.
            if not journal.path.exists() and not journal.path.is_symlink():
                ptr["inputAborted"]=True;_write_operation(root,ptr)
            raise

def recover(state_root=STATE_ROOT,*,expected_plan_id=None):
    with _lock(state_root,True):
        if expected_plan_id is not None and (not isinstance(expected_plan_id,str) or not HEX16.fullmatch(expected_plan_id)):
            reject("invalid_restore_plan_id")
        active=_active(state_root)
        if not active:
            if expected_plan_id is not None:reject("restore_recovery_plan_changed")
            return {"status":"ok","reason":"no_unfinished_restore"}
        ptr,work,phase=active
        if expected_plan_id is not None and ptr.get("restorePlanId")!=expected_plan_id:reject("restore_recovery_plan_changed")
        if (work/"external-write-risk").exists() or (work/"external-write-risk").is_symlink():
            return {"status":"error","reason":"possible_external_writes_manual_review","recoveryRequired":True}
        if phase in TERMINAL:return {"status":"ok","reason":"restore_already_terminal"}
        if phase in ("preparing_input","verified_input"):
            # Journal.begin happens before any DB mutation; missing journal
            # while the pointer exists means only private input was copied.
            ptr["inputAborted"]=True;_write_operation(work.parent,ptr)
            return {"status":"ok","reason":"original_untouched_input_retained"}
        journal=Journal(work/"journal.json")
        state=journal.load()
        manifest=_read_json(work/"verified-input.json")
        if set(manifest)!={"backupId","archiveSha256","dumpSha256","configs","runId"} or manifest["backupId"]!=ptr["backupId"] or manifest["archiveSha256"]!=ptr["archiveSha256"] or manifest["runId"]!=ptr["runId"] or not isinstance(manifest["dumpSha256"],str) or not SHA.fullmatch(manifest["dumpSha256"]):reject("restore_input_identity_mismatch")
        identity={k:v for k,v in manifest.items() if k!="configs"}
        if (state.get("context") or {}).get("configs")!=manifest["configs"]:reject("restore_input_config_mismatch")
        adapter=LiveAdapter(workdir=work,input_identity=identity)
        result=recover_coordinated(adapter,journal)
        if result.get("reason")=="original_untouched_stage_retained":
            journal.write("stage_abandoned")
        return result

def auto_recover(state_root=STATE_ROOT):
    # A service restart after an approved restore is recovery, not a second
    # restore request. Never attempt the feature while its release gate is
    # off, or override a durable possible-external-write incident.
    if LIVE_RELEASE_VERIFIED is not True:return None
    try:
        active=_active(state_root)
        if not active or active[2] in TERMINAL:return None
        marker=active[1]/"external-write-risk"
        if marker.exists() or marker.is_symlink():return None
        return recover(state_root)
    except (OSError,ValueError,TypeError,RestoreTransactionError,planner.RestoreError):
        return {"status":"error","reason":"automatic_recovery_refused","recoveryRequired":True}

SUPPORTED=WRITES if LIVE_RELEASE_VERIFIED else frozenset()

def execute(action,payload,state_root=STATE_ROOT):
    if action not in SUPPORTED:raise ValueError("Restore write action is not released")
    try:
        if action=="backup.restore.apply" and isinstance(payload,dict) and set(payload)=={"backupId","sha256","restorePlanId"}:
            return apply(payload["backupId"],payload["sha256"],state_root,plan_id=payload["restorePlanId"])
        if action=="backup.restore.recover" and isinstance(payload,dict) and set(payload)=={"restorePlanId"}:
            return recover(state_root,expected_plan_id=payload["restorePlanId"])
        raise ValueError("Invalid restore mutation request")
    except (RestoreTransactionError,planner.RestoreError) as exc:
        reason=str(exc)
        if not re.fullmatch(r"[a-z0-9_]{1,120}",reason):reason="restore_operation_refused"
        return {"status":"error","reason":reason,"recoveryRequired":maintenance_blocked(state_root)}

def dispatch(action,payload):
    return execute(action,payload)

def _cli():
    import argparse
    parser=argparse.ArgumentParser(description="Local root restore recovery; no arbitrary paths.")
    sub=parser.add_subparsers(dest="action",required=True)
    sub.add_parser("status")
    r=sub.add_parser("recover");r.add_argument("--confirm-recovery",action="store_true",required=True)
    a=sub.add_parser("apply");a.add_argument("backup_id");a.add_argument("sha256");a.add_argument("plan_id");a.add_argument("--confirm-restore",action="store_true",required=True)
    args=parser.parse_args()
    if os.geteuid()!=0:parser.error("root required")
    try:
        value=status() if args.action=="status" else recover() if args.action=="recover" else apply(args.backup_id,args.sha256,plan_id=args.plan_id)
        print(json.dumps(value,sort_keys=True))
    except (RestoreTransactionError,planner.RestoreError,ValueError,OSError):
        # Never print an exception containing deployment paths, archive data,
        # environment variables, credentials or command diagnostics.
        print(json.dumps({"status":"error","reason":"restore_operation_refused_or_failed","recoveryRequired":maintenance_blocked()}))
        raise SystemExit(1)

if __name__=="__main__":_cli()
