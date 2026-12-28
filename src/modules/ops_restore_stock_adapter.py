"""Alternative stock-cache restore adapter prototype, NOT wired/qualified.

Default LiveAdapter still requires persistent /data. The stock path retains
independent immutable external RDB files for each checkpoint and still rejects
any replacement container identity. It cannot auto-restore an unknown
recreated production cache: postcommit writes may be authoritative.
"""
from __future__ import annotations

from ops_restore_live import LiveAdapter, reject
from ops_restore_cache_snapshot import ExternalRDBStore,ExternallySnapshottedCache

STOCK_EXTERNAL_RELEASE_VERIFIED=False

class StockExternalAdapter(LiveAdapter):
    stock_external=True

    def __init__(self,*args, qualification_only=False, **kwargs):
        # Read-only topology/migration planning may use this class, but no
        # operation can mutate the stock layout until separate real tests.
        self.qualification_only=qualification_only
        super().__init__(*args,**kwargs)

    @staticmethod
    def _gate():
        if STOCK_EXTERNAL_RELEASE_VERIFIED is not True:reject("stock_cache_external_restore_not_qualified")
    def _assert_data_fence(self,context):
        self._gate()
        return super()._assert_data_fence(context)
    def _set_running(self,role,on):
        self._gate()
        return super()._set_running(role,on)
    def _restart(self,role,policy):
        self._gate()
        return super()._restart(role,policy)
    def stage_database(self,stage,context):
        self._gate()
        return super().stage_database(stage,context)
    def preflight(self):
        if STOCK_EXTERNAL_RELEASE_VERIFIED is not True:
            reject("stock_cache_external_restore_not_qualified")
        return super().preflight()

    def verify_recovery_context(self,context,state):
        if STOCK_EXTERNAL_RELEASE_VERIFIED is not True:
            reject("stock_cache_external_restore_not_qualified")
        return super().verify_recovery_context(context,state)

    def stop_ingress_then_writers(self,context):
        if STOCK_EXTERNAL_RELEASE_VERIFIED is not True:
            reject("stock_cache_external_restore_not_qualified")
        return super().stop_ingress_then_writers(context)

    def _store(self):
        installation=self.context["installation"]
        return ExternalRDBStore(directory=self.workdir,container_id=installation["ids"]["cache"],image_id=installation["images"]["cache"])

    def _snapshot_cache(self,token,phase):
        plain=self._cache(token)
        return ExternallySnapshottedCache(plain.run,plain.current,plain.spare,token,store=self._store(),phase=phase)

    def prepare_empty_cache(self,token,context):
        if STOCK_EXTERNAL_RELEASE_VERIFIED is not True:reject("stock_cache_external_restore_not_qualified")
        self.assert_writers_quiesced(context)
        plain=self._cache(token)
        for i in range(16):
            if i!=plain.current and plain._count(i)!=0:reject("cache_logical_database_not_exclusive")
        # Save an unmodified exact original RDB outside the container layer
        # even if pending jobs later cause prepare() to refuse the operation.
        plain.persist()
        self._store().capture(token,"original")
        self._snapshot_cache(token,"prepared").prepare()

    def cutover_cache(self,token,context):
        if STOCK_EXTERNAL_RELEASE_VERIFIED is not True:reject("stock_cache_external_restore_not_qualified")
        self.assert_writers_quiesced(context)
        self._snapshot_cache(token,"candidate").cutover()

    def rollback_cache(self,token,context):
        if STOCK_EXTERNAL_RELEASE_VERIFIED is not True:reject("stock_cache_external_restore_not_qualified")
        self.assert_writers_quiesced(context)
        self._snapshot_cache(token,"rolled_back").rollback()
