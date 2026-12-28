"""Experimental, unexposed restore lifecycle. Not enabled in shipping planner."""
import json,os,secrets
class RestoreTransactionError(RuntimeError): pass
class Journal:
    """Atomic, durable root-private recovery state. External single-writer
    restore lock is mandatory for each operation and recovery attempt."""
    def __init__(self,path):self.path=path;self.state={}
    def _sync_directory(self):
        fd=os.open(self.path.parent,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(fd)
        finally:os.close(fd)
    def begin(self,value):
        self.state=dict(value,phase="prepared")
        self._persist(exclusive=True)
    def load(self):
        import stat
        fd=os.open(self.path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,"rb") as stream:
            st=os.fstat(stream.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid() or st.st_mode&0o077 or st.st_nlink!=1 or st.st_size>65536:
                raise RestoreTransactionError("unsafe_restore_journal")
            try: value=json.load(stream)
            except (ValueError,TypeError) as exc:raise RestoreTransactionError("invalid_restore_journal") from exc
        if not isinstance(value,dict) or not isinstance(value.get("phase"),str):
            raise RestoreTransactionError("invalid_restore_journal")
        self.state=value
        return dict(value)
    def write(self,phase,**fields):
        self.state.update(fields,phase=phase)
        self._persist()
    def _persist(self,exclusive=False):
        temp=self.path.with_name("."+self.path.name+"-"+secrets.token_hex(8))
        try:
            fd=os.open(temp,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
            with os.fdopen(fd,"w") as out:
                json.dump(self.state,out,sort_keys=True);out.flush();os.fsync(out.fileno())
            if exclusive:
                try:os.link(temp,self.path)
                except FileExistsError:raise RestoreTransactionError("previous_restore_journal_exists") from None
                temp.unlink()
            else:os.replace(temp,self.path)
            self._sync_directory()
        finally:temp.unlink(missing_ok=True)

def restore_transaction(adapter,journal,verified):
    if not verified: raise RestoreTransactionError("isolated_restore_not_verified")
    context=adapter.preflight();suffix=secrets.token_hex(8)
    stage,retained,failed=("rwx_stage_"+suffix,"rwx_old_"+suffix,"rwx_failed_"+suffix)
    journal.begin({"version":1,"context":context,"stage":stage,"retained":retained,"failed":failed})
    stopped=False
    try:
        journal.write("stage_intent");target=adapter.stage_database(stage,context)
        journal.write("stage_ready",stagedOid=target);adapter.verify_stage(stage,target,context)
        journal.write("stop_intent");stopped=True;adapter.stop_panel(context);adapter.assert_writers_quiesced(context)
        journal.write("safety_backup_intent");safety=adapter.create_verified_safety_backup(context)
        journal.write("safety_backup_verified",safetyBackupId=safety)
        adapter.assert_writers_quiesced(context);adapter.revalidate(context)
        journal.write("cutover_intent");adapter.cutover(stage,target,retained,context)
        journal.write("start_intent");adapter.start_panel(context);adapter.verify_health(context,target)
        journal.write("completed")
        return {"status":"ok","originalRetained":True,"safetyBackupId":safety}
    except Exception:
        if stopped:
            journal.write("rollback_intent")
            try:
                adapter.rollback(stage,retained,failed,context)
                adapter.start_panel(context);adapter.verify_health(context,context["originalOid"])
                journal.write("rolled_back")
                return {"status":"error","reason":"restore_failed_original_recovered"}
            except Exception:
                journal.write("recovery_required")
                return {"status":"error","reason":"manual_recovery_required"}
        journal.write("stage_failed")
        return {"status":"error","reason":"stage_failed_live_database_unchanged"}
