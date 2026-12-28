"""Concrete *isolated Docker fixture* adapter for the restore coordinator.

Not a production adapter. No Compose project, public port, existing unlabelled
container or external network may be stopped or modified by this adapter.
All container IDs and the internal network must be from the same test token.
"""
from __future__ import annotations
import hashlib,json,os,re,subprocess,time
from pathlib import Path
from ops_restore_postgres import PostgreSQL
from ops_restore_cache import ReversibleCache
from ops_restore_transaction import RestoreTransactionError

CID=re.compile(r"[a-f0-9]{64}\Z")
TOKEN=re.compile(r"[a-f0-9]{16}\Z")
SERVICES=("database","cache","application","ingress")

def _call(args,*,timeout=30,stdin=None,stdout=subprocess.PIPE):
    p=subprocess.run(["docker",*args],stdin=stdin or subprocess.DEVNULL,stdout=stdout,stderr=subprocess.DEVNULL,timeout=timeout,check=True)
    return p.stdout.decode() if p.stdout is not None else ""

class FixtureAdapter:
    def __init__(self, *, token, network, containers, dump, private_directory, run=_call):
        if not isinstance(token,str) or not TOKEN.fullmatch(token) or not isinstance(network,str) or not CID.fullmatch(network):
            raise RestoreTransactionError("invalid_fixture_identity")
        if set(containers)!=set(SERVICES) or len(set(containers.values()))!=4 or any(not isinstance(x,str) or not CID.fullmatch(x) for x in containers.values()):
            raise RestoreTransactionError("invalid_fixture_containers")
        self.token,self.network,self.ids,self.run=token,network,dict(containers),run
        self.dump,self.directory=Path(dump),Path(private_directory)
        self.pg=PostgreSQL(self.ids["database"],"postgres","postgres")
        self.target=None
        self._assert_identity()

    def _inspect(self,kind,id):
        body=json.loads(self.run(["inspect","--type",kind,id]))
        if not isinstance(body,list) or len(body)!=1 or body[0].get("Id")!=id:
            raise RestoreTransactionError("fixture_identity_changed")
        return body[0]

    def _assert_identity(self):
        net=self._inspect("network",self.network)
        if net.get("Internal") is not True or net.get("Labels",{}).get("rwx.restore.fixture")!=self.token:
            raise RestoreTransactionError("fixture_network_not_private")
        if not set((net.get("Containers") or {}).keys())<=set(self.ids.values()):
            raise RestoreTransactionError("unexpected_fixture_network_member")
        for role,id in self.ids.items():
            obj=self._inspect("container",id)
            labels=obj.get("Config",{}).get("Labels") or {}
            if labels.get("rwx.restore.fixture")!=self.token or labels.get("rwx.restore.role")!=role:
                raise RestoreTransactionError("fixture_container_label_mismatch")
            host=obj.get("HostConfig") or {}
            if host.get("PortBindings") or host.get("PublishAllPorts") or host.get("Privileged"):
                raise RestoreTransactionError("fixture_public_or_privileged")
            nets=(obj.get("NetworkSettings") or {}).get("Networks") or {}
            if set(n.get("NetworkID") for n in nets.values())!={self.network}:
                raise RestoreTransactionError("fixture_container_network_changed")
            if role in ("application","ingress") and host.get("RestartPolicy",{}).get("Name") not in ("","no",None):
                raise RestoreTransactionError("fixture_restart_policy_unsafe")
            if role=="cache":
                # RDB must survive container restart. Require a dedicated
                # fixture-labelled named Docker volume mounted at /data.
                volumes=[m for m in obj.get("Mounts",[]) if m.get("Destination")=="/data" and m.get("Type")=="volume" and m.get("RW") is True]
                if len(volumes)!=1:
                    raise RestoreTransactionError("cache_mount_not_persistent")
                vol=json.loads(self.run(["volume","inspect",volumes[0]["Name"]]))
                if len(vol)!=1 or vol[0].get("Labels",{}).get("rwx.restore.fixture")!=self.token:
                    raise RestoreTransactionError("cache_volume_not_fixture_owned")

    def _running(self,role):
        return self._inspect("container",self.ids[role]).get("State",{}).get("Running") is True

    def _set_running(self,role,running):
        self._assert_identity()
        if self._running(role)!=running:
            self.run(["start" if running else "stop",self.ids[role]],timeout=50)
        if self._running(role)!=running:
            raise RestoreTransactionError("fixture_container_state_not_verified")

    def _context(self):
        return {"fixtureToken":self.token,"network":self.network,"containers":self.ids,"originalOid":self.pg.oid("postgres")}

    def preflight(self):
        self._assert_identity()
        if not all(self._running(r) for r in SERVICES):
            raise RestoreTransactionError("fixture_not_running")
        if not self.dump.is_file() or self.dump.is_symlink() or self.dump.stat().st_mode&0o077:
            raise RestoreTransactionError("fixture_dump_not_private")
        return self._context()

    def verify_recovery_context(self,context,state):
        self._assert_identity()
        if context.get("fixtureToken")!=self.token or context.get("network")!=self.network or context.get("containers")!=self.ids:
            raise RestoreTransactionError("fixture_recovery_context_mismatch")
        self.target=state.get("stagedOid")

    def stage_database(self,stage,context):
        self._assert_identity()
        self.target=self.pg.stage(stage,self.dump)
        return self.target

    def verify_stage(self,stage,target,context):
        if self.pg.oid(stage)!=target or self.pg.sessions(stage):
            raise RestoreTransactionError("fixture_stage_invalid")

    def stop_ingress_then_writers(self,context):
        self._set_running("ingress",False)
        self._set_running("application",False)

    def assert_writers_quiesced(self,context):
        self._assert_identity()
        if self._running("application") or self._running("ingress") or self.pg.sessions("postgres"):
            raise RestoreTransactionError("fixture_writers_not_quiescent")

    def create_verified_safety_backup(self,context):
        self.assert_writers_quiesced(context)
        target=self.directory/"original.dump"
        fd=os.open(target,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,"wb") as stream:
            self.run(["exec",self.ids["database"],"pg_dump","-w","-U","postgres","-Fc","-d","postgres"],stdout=stream,timeout=180)
            stream.flush();os.fsync(stream.fileno())
        with target.open("rb") as stream:
            if "TOC Entries:" not in self.run(["exec","-i",self.ids["database"],"pg_restore","--list"],stdin=stream):
                raise RestoreTransactionError("fixture_safety_backup_invalid")
        with target.open("rb") as stream:
            digest=hashlib.file_digest(stream,"sha256").hexdigest()
        return digest

    def revalidate(self,context):
        self._assert_identity()
        if self._context()!=context:
            raise RestoreTransactionError("fixture_identity_changed")

    def _cache(self,token):
        def run(index,*args):
            mode="--json" if args[0]=="SCAN" else "--raw"
            return self.run(["exec",self.ids["cache"],"valkey-cli",mode,"-n",str(index),*args]).strip()
        return ReversibleCache(run,0,15,token)

    def prepare_empty_cache(self,token,context):
        self.assert_writers_quiesced(context);self._cache(token).prepare()

    def cutover(self,stage,target,retained,context):
        self.assert_writers_quiesced(context)
        self.pg.cutover(stage,target,retained,context["originalOid"])

    def cutover_cache(self,token,context):
        self.assert_writers_quiesced(context);self._cache(token).cutover()

    def rollback_cache(self,token,context):
        self.assert_writers_quiesced(context);self._cache(token).rollback()

    def rollback_database(self,stage,retained,failed,context):
        self.assert_writers_quiesced(context)
        self.pg.rollback(retained,failed,context["originalOid"],self.target)

    def start_writers_without_ingress(self,context):
        if self._running("ingress"):
            raise RestoreTransactionError("fixture_ingress_not_closed")
        self._set_running("application",True)

    def _health(self,expected):
        self._assert_identity()
        if self.pg.oid("postgres")!=expected or not self._running("application"):
            raise RestoreTransactionError("fixture_app_wrong_db")
        for _ in range(80):
            try:
                self.run(["exec",self.ids["application"],"curl","-fsS","--max-time","2","http://127.0.0.1:3001/health"])
                return
            except (subprocess.SubprocessError,OSError):
                time.sleep(2)
        raise RestoreTransactionError("fixture_app_health_failed")

    def verify_candidate_health(self,context,target):
        if self._running("ingress"):raise RestoreTransactionError("fixture_ingress_not_closed")
        self._health(target)

    def verify_original_health(self,context,expected):
        self.verify_candidate_health(context,expected)

    def verify_committed_state(self,context,state):
        self._health(state["stagedOid"])
        if self._cache(state["cacheToken"]).cutover_state()!="candidate":
            raise RestoreTransactionError("fixture_cache_mapping_mismatch")

    def verify_recovered_state(self,context,state):
        self._health(context["originalOid"])
        if state.get("cacheCutoverAttempted") and self._cache(state["cacheToken"]).cutover_state()!="original":
            raise RestoreTransactionError("fixture_cache_mapping_mismatch")

    def open_ingress(self,context):
        self._set_running("ingress",True)

    def verify_ingress(self,context):
        if not self._running("ingress") or not self._running("application"):
            raise RestoreTransactionError("fixture_ingress_not_running")
