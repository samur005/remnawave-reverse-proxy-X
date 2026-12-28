"""Experimental coordinated PostgreSQL/Valkey restore. Not exposed to HTTP.

The concrete adapter must verify the exact installation, quiesce all API and
queue writers, preserve an immutable archive, use private DB/cache namespaces,
and support journalled recovery. Ingress MUST remain closed until the restored
application has been verified; no user traffic may reach a candidate that
could be rolled back.
"""
from __future__ import annotations

import secrets
from ops_restore_transaction import RestoreTransactionError

def restore_coordinated(adapter, journal, verified):
    if verified is not True:
        raise RestoreTransactionError("full_restore_not_verified")
    context = adapter.preflight()
    suffix = secrets.token_hex(8)
    stage, retained, failed = ("rwx_stage_"+suffix, "rwx_old_"+suffix, "rwx_failed_"+suffix)
    # Optional binding for adapters that need the journal's exact operation
    # token before cache preparation (including rollback before cutover).
    bind=getattr(adapter,"bind_operation",None)
    if callable(bind):bind(suffix,context)
    journal.begin({"version":2,"context":context,"stage":stage,"retained":retained,"failed":failed,"cacheToken":suffix})
    stopped=False
    cache_prepared=False
    db_intent=False
    cache_intent=False
    try:
        journal.write("stage_intent")
        target=adapter.stage_database(stage,context)
        journal.write("stage_ready",stagedOid=target)
        adapter.verify_stage(stage,target,context)
        journal.write("quiesce_intent")
        stopped=True
        adapter.stop_ingress_then_writers(context)
        adapter.assert_writers_quiesced(context)
        journal.write("safety_backup_intent")
        backup=adapter.create_verified_safety_backup(context)
        journal.write("safety_backup_verified",safetyBackupId=backup)
        adapter.revalidate(context)
        adapter.assert_writers_quiesced(context)
        journal.write("cache_prepare_intent")
        adapter.prepare_empty_cache(suffix,context)
        cache_prepared=True
        journal.write("cache_prepared")
        adapter.assert_writers_quiesced(context)
        journal.write("database_cutover_intent")
        db_intent=True
        adapter.cutover(stage,target,retained,context)
        journal.write("database_cutover_verified")
        journal.write("cache_cutover_intent")
        cache_intent=True
        adapter.cutover_cache(suffix,context)
        journal.write("cache_cutover_verified")
        journal.write("app_start_intent")
        adapter.start_writers_without_ingress(context)
        adapter.verify_candidate_health(context,target)
        # Once the administrator-facing service becomes externally reachable,
        # newly issued or renewed subscriptions must NEVER be silently rolled
        # back. Mark the commit point durably before accepting new requests.
        journal.write("cutover_committed")
    except Exception:
        if not stopped:
            journal.write("stage_failed")
            return {"status":"error","reason":"stage_failed_original_unchanged"}
        journal.write("rollback_intent",databaseCutoverAttempted=db_intent,cacheCutoverAttempted=cache_intent,cachePrepared=cache_prepared)
        try:
            adapter.stop_ingress_then_writers(context)
            adapter.assert_writers_quiesced(context)
            if cache_intent:
                adapter.rollback_cache(suffix,context)
            # If cache prepare failed before swap intent, no swap was ever
            # attempted. Preserve partial markers; never guess or delete.
            if db_intent:
                adapter.rollback_database(stage,retained,failed,context)
            adapter.start_writers_without_ingress(context)
            adapter.verify_original_health(context,context["originalOid"])
            journal.write("rollback_committed")
        except Exception:
            journal.write("recovery_required")
            return {"status":"error","reason":"manual_recovery_required"}
        try:
            adapter.open_ingress(context)
            adapter.verify_ingress(context)
            journal.write("rolled_back")
            return {"status":"error","reason":"restore_failed_original_recovered"}
        except Exception:
            return {"status":"error","reason":"rollback_ingress_recovery_required"}
    # A failure after commit intent is NOT an automatic DB rollback. It is
    # impossible to know whether a client has already made a live change.
    try:
        adapter.open_ingress(context)
        adapter.verify_ingress(context)
        journal.write("completed")
        return {"status":"ok","originalDatabaseRetained":True,"originalCacheRetained":True,"safetyBackupId":backup}
    except Exception:
        journal.write("committed_ingress_recovery_required")
        return {"status":"error","reason":"restore_committed_ingress_recovery_required","originalDatabaseRetained":True,"originalCacheRetained":True}

# These phases are written BEFORE the associated mutation. On crash the
# mutation may or may not have happened. Recovery never infers success from
# the journal alone: adapter must verify identifiers, DB OIDs and markers.
_DB_INTENT_PHASES = {
    "database_cutover_intent", "database_cutover_verified",
    "cache_cutover_intent", "cache_cutover_verified", "app_start_intent",
}
_CACHE_INTENT_PHASES = {"cache_cutover_intent", "cache_cutover_verified", "app_start_intent"}
_PRE_QUIESCE_PHASES = {"prepared", "stage_intent", "stage_ready", "stage_failed"}
_PRE_COMMIT_PHASES = _DB_INTENT_PHASES | {
    "quiesce_intent", "safety_backup_intent", "safety_backup_verified",
    "cache_prepare_intent", "cache_prepared",
}
_POST_COMMIT_PHASES = {"cutover_committed", "committed_ingress_recovery_required", "completed"}

def recover_coordinated(adapter, journal):
    """Explicit crash recovery, only while holding the same host lock.

    No destructive guesswork: an adapter must prove that the journal belongs
    to this exact installation, with unchanged container identities and
    ingress isolation. It must also verify persistent cache marker mappings.
    """
    import re
    state=journal.load()
    phase=state["phase"]
    token=state.get("cacheToken")
    if state.get("version")!=2 or not isinstance(token,str) or not re.fullmatch(r"[a-f0-9]{16}",token):
        raise RestoreTransactionError("invalid_restore_journal")
    for field,prefix in (("stage","rwx_stage_"),("retained","rwx_old_"),("failed","rwx_failed_")):
        if state.get(field)!=prefix+token:
            raise RestoreTransactionError("invalid_restore_journal")
    context=state.get("context")
    if not isinstance(context,dict) or type(context.get("originalOid")) is not int or context["originalOid"]<=0:
        raise RestoreTransactionError("invalid_restore_journal")
    # Verify installation, not merely a matching service name. No traffic or
    # credentials may be read here beyond what is necessary for verification.
    adapter.verify_recovery_context(context,state)
    if phase in _PRE_QUIESCE_PHASES:
        return {"status":"ok","reason":"original_untouched_stage_retained"}
    if phase in _POST_COMMIT_PHASES:
        # Never roll back past this boundary; clients might have written.
        if phase=="completed":
            return {"status":"ok","reason":"already_completed"}
        adapter.verify_committed_state(context,state)
        adapter.open_ingress(context)
        adapter.verify_ingress(context)
        journal.write("completed")
        return {"status":"ok","reason":"committed_ingress_recovered"}
    if phase=="rolled_back":
        return {"status":"ok","reason":"already_rolled_back"}
    if phase=="rollback_committed":
        adapter.verify_recovered_state(context,state)
        adapter.open_ingress(context);adapter.verify_ingress(context)
        journal.write("rolled_back")
        return {"status":"ok","reason":"rollback_ingress_recovered"}
    if phase in {"rollback_intent","recovery_required"}:
        db=state.get("databaseCutoverAttempted")
        cache=state.get("cacheCutoverAttempted")
        if type(db) is not bool or type(cache) is not bool:
            raise RestoreTransactionError("unknown_recovery_intent")
    elif phase in _PRE_COMMIT_PHASES:
        db=phase in _DB_INTENT_PHASES
        cache=phase in _CACHE_INTENT_PHASES
    else:
        raise RestoreTransactionError("unknown_recovery_phase")
    if db and (type(state.get("stagedOid")) is not int or state["stagedOid"]<=0 or state["stagedOid"]==context["originalOid"]):
        raise RestoreTransactionError("invalid_staged_identity")
    journal.write("rollback_intent",databaseCutoverAttempted=db,cacheCutoverAttempted=cache)
    try:
        adapter.stop_ingress_then_writers(context)
        adapter.assert_writers_quiesced(context)
        if cache:adapter.rollback_cache(token,context)
        if db:adapter.rollback_database(state["stage"],state["retained"],state["failed"],context)
        adapter.start_writers_without_ingress(context)
        adapter.verify_original_health(context,context["originalOid"])
        journal.write("rollback_committed")
    except Exception:
        journal.write("recovery_required")
        return {"status":"error","reason":"manual_recovery_required"}
    adapter.open_ingress(context)
    adapter.verify_ingress(context)
    journal.write("rolled_back")
    return {"status":"ok","reason":"original_recovered"}
