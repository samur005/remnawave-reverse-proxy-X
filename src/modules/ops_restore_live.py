"""Concrete, narrowly supported Remnawave Docker restore adapter (not enabled).

Only the exact five-container nginx layout is admitted. Unknown topology,
non-exclusive DB/cache, arbitrary mounts, unverified fence or config changes
fail closed. No Docker compose up/down/recreate, no volume deletion, no global
firewall modification. This module is a candidate for real-host qualification.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import selectors
import shutil
import stat
import subprocess
import tempfile
import time
from urllib.parse import urlsplit,unquote

import ops_backup_checker as backup
import ops_backup_restore as planner
from ops_restore_transaction import RestoreTransactionError
from ops_restore_postgres import PostgreSQL, ident
from ops_restore_cache import ReversibleCache
from ops_restore_ingress import IngressFence
from ops_restore_seed_guard import SeedGuard,clear_same_operation,require_absent,DIRECTORY as SEED_GUARD_DIR,CONTAINER_DIRECTORY as SEED_GUARD_TARGET,IMAGE_LABEL,IMAGE_VALUE

CID=re.compile(r"[a-f0-9]{64}\Z")
IMAGE=re.compile(r"sha256:[a-f0-9]{64}\Z")
HEX16=re.compile(r"[a-f0-9]{16}\Z")
BOOT_ID=re.compile(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\Z")
ROLES=("database","cache","application","subscription","ingress")
NAMES=dict(zip(ROLES,("remnawave-db","remnawave-redis","remnawave","remnawave-subscription-page","remnawave-nginx")))
NET_NAME="remnawave-network"
PROJECT_DIR="/opt/remnawave"
PORT_MAP={"database":{"5432/tcp":[{"HostIp":"127.0.0.1","HostPort":"6767"}]},
          "cache":{},
          "application":{"3000/tcp":[{"HostIp":"127.0.0.1","HostPort":"3000"}],"3001/tcp":[{"HostIp":"127.0.0.1","HostPort":"3001"}]},
          "subscription":{"3010/tcp":[{"HostIp":"127.0.0.1","HostPort":"3010"}]},
          "ingress":{}}
RESTARTS={"always","unless-stopped","no"}
MAX_LOGICAL_DUMP=1024**3
MEASUREMENT_TIMEOUT=180

def reject(reason):
    raise RestoreTransactionError(reason)

def run(argv,*,timeout=60,input_bytes=None,stdin=None,max_output=8*1024**2):
    # Fixed command callers only, with bounded output and redacted stderr.
    # No shell interpolation of credentials or container/env values.
    if input_bytes is not None and stdin is not None:reject("invalid_command_input")
    try:
        if input_bytes is not None:
            with tempfile.TemporaryFile() as f:
                f.write(input_bytes); f.seek(0)
                data=planner._run_read_only(argv,f,timeout=timeout,max_output=max_output)
        else:
            data=planner._run_read_only(argv,stdin,timeout=timeout,max_output=max_output)
        return data.decode("utf-8","strict")
    except (planner.RestoreError, OSError, UnicodeError):
        reject("host_command_failed")

def measure_dump(container_id, dump):
    """Bounded pg_restore output count only; no SQL executed and no data saved.

    Compressed archive bytes alone are a poor upper bound for a staging
    database. Count the uncompressed logical data stream first, using a fixed
    immutable container ID. Never retain or log the emitted SQL.
    """
    if not isinstance(container_id,str) or not CID.fullmatch(container_id):reject("invalid_container_id")
    proc=None
    started=time.monotonic()
    try:
        with dump.open("rb") as src:
            proc=subprocess.Popen(["docker","exec","-i",container_id,"pg_restore","--data-only","--file=-"],
                                  stdin=src,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
            count=0
            with selectors.DefaultSelector() as sel:
                sel.register(proc.stdout,selectors.EVENT_READ)
                while True:
                    left=MEASUREMENT_TIMEOUT-(time.monotonic()-started)
                    if left<=0 or not sel.select(left):reject("restore_dump_measurement_timed_out")
                    raw=os.read(proc.stdout.fileno(),min(65536,MAX_LOGICAL_DUMP+1-count))
                    if not raw:break
                    count+=len(raw)
                    if count>MAX_LOGICAL_DUMP:reject("restore_dump_expansion_limit")
            if proc.wait(timeout=max(0.1,MEASUREMENT_TIMEOUT-(time.monotonic()-started)))!=0 or count<=0:
                reject("restore_dump_measurement_failed")
            return count
    except (OSError,subprocess.SubprocessError):
        reject("restore_dump_measurement_failed")
    finally:
        if proc is not None:
            if proc.poll() is None:proc.kill();proc.wait()
            if proc.stdout is not None:proc.stdout.close()

def _env(obj):
    out={}
    for line in obj.get("Config",{}).get("Env",[]) or []:
        if not isinstance(line,str) or "=" not in line:reject("invalid_runtime_env")
        k,v=line.split("=",1)
        if k in out:reject("duplicate_runtime_env")
        out[k]=v
    return out

def _dict(x):
    if not isinstance(x,dict):reject("invalid_docker_metadata")
    return x

def _one(raw):
    try:
        items=json.loads(raw)
        if not isinstance(items,list) or len(items)!=1 or not isinstance(items[0],dict):raise ValueError
        return items[0]
    except (ValueError,TypeError):
        reject("invalid_docker_metadata")

def _private_directory(path):
    s=path.lstat()
    if not stat.S_ISDIR(s.st_mode) or s.st_mode&0o077 or s.st_uid!=os.geteuid():reject("unsafe_restore_workdir")

def _sha(path):
    with path.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()

class LiveAdapter:
    stock_external=False
    def __init__(self, *, workdir, dump=None, config_digests=None, input_identity=None, run_command=run, pg_factory=PostgreSQL, measure=measure_dump):
        self.workdir=Path(workdir)
        _private_directory(self.workdir)
        self.dump=Path(dump) if dump else None
        self.config_digests=config_digests
        self.input_identity=input_identity
        self.run=run_command
        self.pg_factory=pg_factory
        self.measure=measure
        self.target=None
        self.pg=None
        self.context=None
        self.mutation_attempted=False
        self.recovery_mode=False
        self.operation_token=None
        self.postcommit_resume=False

    def _docker(self,args,**kwargs):
        return self.run(["docker",*args],**kwargs)

    def _container(self,name):
        obj=_one(self._docker(["inspect","--type","container",name]))
        if not isinstance(obj.get("Id"),str) or not CID.fullmatch(obj["Id"]):reject("invalid_container_id")
        if CID.fullmatch(name) and obj["Id"]!=name:reject("container_identity_changed")
        return obj

    def _net(self):
        net=_one(self._docker(["inspect","--type","network",NET_NAME]))
        nid=net.get("Id")
        if (net.get("Name")!=NET_NAME or not isinstance(nid,str) or not CID.fullmatch(nid)
            or net.get("Driver")!="bridge" or net.get("Scope")!="local"
            or net.get("EnableIPv6") is not False or net.get("Ingress") or net.get("Internal") is not False
            or net.get("ConfigOnly")
            or net.get("Options") not in ({},None)):
            reject("unsupported_restore_network")
        labels=_dict(net.get("Labels") or {})
        if labels.get("com.docker.compose.network")!=NET_NAME:reject("network_not_compose_owned")
        configs=(net.get("IPAM") or {}).get("Config",[])
        if len(configs)!=1 or not isinstance(configs[0],dict):reject("unsupported_restore_network")
        subnet=configs[0].get("Subnet")
        try:
            n=ipaddress.IPv4Network(subnet)
            if str(n)!=subnet or not n.is_private or not 16<=n.prefixlen<=28:raise ValueError
        except (ValueError,TypeError):reject("unsupported_restore_network")
        bridge="br-"+nid[:12]
        try:
            gateway=ipaddress.IPv4Address(configs[0]["Gateway"])
            if gateway not in n:raise ValueError
            links=json.loads(self.run(["ip","-j","-d","link","show","dev",bridge]))
            addresses=json.loads(self.run(["ip","-j","address","show","dev",bridge]))
            if (len(links)!=1 or links[0].get("ifname")!=bridge or
                (links[0].get("linkinfo") or {}).get("info_kind")!="bridge" or len(addresses)!=1 or addresses[0].get("ifname")!=bridge):
                raise ValueError
            ipv4=[(a.get("local"),a.get("prefixlen")) for a in addresses[0].get("addr_info",[]) if a.get("family")=="inet"]
            if ipv4!=[(str(gateway),n.prefixlen)]:raise ValueError
        except (ValueError,TypeError,KeyError):reject("host_bridge_identity_not_verified")
        return net, {"id":nid,"bridge":bridge,"subnet":subnet}

    def _volume(self, obj, destinations):
        mounts=[m for m in obj.get("Mounts",[]) if m.get("Destination") in destinations and m.get("Type")=="volume" and m.get("RW") is True]
        if len(mounts)!=1:reject("nonpersistent_restore_volume")
        m=mounts[0]
        vname=m.get("Name")
        if not isinstance(vname,str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}",vname):reject("invalid_restore_volume")
        vol=_one(self._docker(["volume","inspect",vname]))
        if (vol.get("Name")!=vname or vol.get("Driver")!="local" or vol.get("Scope")!="local"
            or vol.get("Options") not in ({},None)
            or not isinstance(vol.get("Mountpoint"),str)
            or vol.get("Mountpoint")!=m.get("Source")):
            reject("unsupported_restore_volume")
        return {"name":vname,"source":vol["Mountpoint"],"destination":m["Destination"]}

    def _volume_members(self,volume):
        ids=self._docker(["ps","-aq","--no-trunc","--filter","volume="+volume["name"]]).splitlines()
        if any(not CID.fullmatch(i) for i in ids) or len(ids)!=len(set(ids)):reject("invalid_volume_inventory")
        return set(ids)

    def _inventory(self):
        net, network=self._net()
        objs={role:self._container(name) for role,name in NAMES.items()}
        ids={r:o["Id"] for r,o in objs.items()}
        if len(set(ids.values()))!=len(ROLES):reject("duplicate_container_identity")
        if not set((net.get("Containers") or {}).keys())<=set(ids.values())- {ids["ingress"]}:
            reject("unexpected_project_network_member")
        project=None
        images={}
        restarts={}
        for role,o in objs.items():
            cfg=_dict(o.get("Config") or {})
            labels=_dict(cfg.get("Labels") or {})
            p=labels.get("com.docker.compose.project")
            if (not isinstance(p,str) or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,62}",p)
                or project not in (None,p) or labels.get("com.docker.compose.project.working_dir")!=PROJECT_DIR
                or labels.get("com.docker.compose.service")!=NAMES[role]
                or labels.get("com.docker.compose.oneoff","False") not in ("False","false")
                or o.get("Name")!="/"+NAMES[role]):
                reject("unexpected_compose_service")
            project=p
            img=o.get("Image")
            if not isinstance(img,str) or not IMAGE.fullmatch(img): reject("unbound_container_image")
            images[role]=img
            h=_dict(o.get("HostConfig") or {})
            if h.get("Privileged") or h.get("PublishAllPorts") or h.get("PidMode")=="host" or h.get("IpcMode")=="host":
                reject("unsafe_container_isolation")
            if set(h.get("CapAdd") or []) & {"NET_ADMIN","SYS_ADMIN","SYS_MODULE","ALL"}:
                reject("unsafe_container_capabilities")
            if (h.get("PortBindings") or {})!=PORT_MAP[role]: reject("unexpected_published_ports")
            mode=h.get("NetworkMode")
            if mode!=("host" if role=="ingress" else NET_NAME):reject("unexpected_container_network_mode")
            nets=(o.get("NetworkSettings") or {}).get("Networks") or {}
            expected={"host"} if role=="ingress" else {NET_NAME}
            if set(nets)!=expected:reject("unexpected_container_networks")
            if role!="ingress" and nets[NET_NAME].get("NetworkID")!=network["id"]:reject("container_network_changed")
            restart=h.get("RestartPolicy") or {}
            if restart.get("Name") not in RESTARTS or restart.get("MaximumRetryCount",0)!=0:reject("unsupported_restart_policy")
            restarts[role]=restart["Name"]
            # Arbitrary sibling host access (Docker socket, root mount, network
            # namespaces) could defeat the isolation boundary.
            for m in o.get("Mounts",[]):
                path=m.get("Source") or ""
                if path in ("/","/var/run","/run","/proc","/sys","/var/lib/docker","/var/run/docker.sock","/run/docker.sock"):
                    reject("unsafe_host_mount")
        if (net.get("Labels") or {}).get("com.docker.compose.project")!=project:reject("network_project_mismatch")
        members=self._docker(["ps","-aq","--no-trunc","--filter","label=com.docker.compose.project="+project]).splitlines()
        if set(members)!=set(ids.values()):reject("unexpected_project_containers")
        # All members, including stopped containers, must be the fixed four
        # service roles (a stale/sidecar container may later restart).
        netmembers=self._docker(["ps","-aq","--no-trunc","--filter","network="+NET_NAME]).splitlines()
        allowed=set(ids.values())-{ids["ingress"]}
        if not set(netmembers)<=allowed:reject("unexpected_project_network_member")
        dbvol=self._volume(objs["database"],{"/var/lib/postgresql","/var/lib/postgresql/data"})
        if self._volume_members(dbvol)!={ids["database"]}:reject("shared_database_or_cache_volume")
        cache_layer_root=None
        if self.stock_external:
            # Separate unreleased prototype ONLY for the verified stock shape:
            # no /data mount, no tmpfs, no read-only container layer.
            cache_obj=objs["cache"];host=cache_obj.get("HostConfig") or {}
            if (any(m.get("Destination")=="/data" or str(m.get("Destination","")).startswith("/data/") for m in cache_obj.get("Mounts",[]))
                or host.get("ReadonlyRootfs") or host.get("Tmpfs")):
                reject("cache_not_stock_writable_layer")
            cache_layer_root=self._docker(["info","--format","{{.DockerRootDir}}"]).strip()
            if not isinstance(cache_layer_root,str) or not re.fullmatch(r"/[a-zA-Z0-9._/-]{2,255}",cache_layer_root) or ".." in Path(cache_layer_root).parts:
                reject("unknown_cache_layer_storage")
            cv=None
        else:
            cv=self._volume(objs["cache"],{"/data"})
            if self._volume_members(cv)!={ids["cache"]}:reject("shared_database_or_cache_volume")
        env=_env(objs["database"])
        database_role=env.get("POSTGRES_USER","postgres")
        original=env.get("POSTGRES_DB","postgres")
        try:ident(database_role);ident(original)
        except ValueError:reject("unsupported_database_role")
        ap=_env(objs["application"])
        try:
            u=urlsplit(ap["DATABASE_URL"])
            if u.scheme not in ("postgresql","postgres") or u.hostname!=NAMES["database"] or u.port!=5432 or unquote(u.username or "")!=database_role or unquote(u.path)!="/"+original:
                raise ValueError
        except (ValueError,KeyError):reject("external_database_not_supported")
        if ap.get("APP_PORT","3000")!="3000" or ap.get("METRICS_PORT","3001")!="3001":reject("unknown_app_ports")
        idx=ap.get("REDIS_DB","1")
        if not isinstance(idx,str) or not re.fullmatch(r"0|[1-9]|1[0-5]",idx):reject("unsupported_cache_db")
        idx=int(idx)
        if ap.get("REDIS_PASSWORD") or ap.get("REDIS_USERNAME"):reject("unsupported_authenticated_cache")
        socket=ap.get("REDIS_SOCKET")
        cache_details={"index":idx,"spare":15 if idx!=15 else 14,"socket":False}
        volumes={"database":dbvol}
        if cv is not None:volumes["cache"]=cv
        if self.stock_external:cache_details["externalSnapshotRequired"]=True
        if socket:
            if socket!="/var/run/valkey/valkey.sock" or ap.get("REDIS_HOST") or ap.get("REDIS_PORT"):reject("unsupported_cache_socket")
            left=self._volume(objs["application"],{"/var/run/valkey"});right=self._volume(objs["cache"],{"/var/run/valkey"})
            if left!=right or self._volume_members(left)!={ids["application"],ids["cache"]}:reject("shared_cache_socket")
            cache_details["socket"]=True
            volumes["socket"]=left
        elif ap.get("REDIS_HOST")!=NAMES["cache"] or ap.get("REDIS_PORT","6379")!="6379":
            reject("external_cache_not_supported")
        sub=_env(objs["subscription"])
        if sub.get("REMNAWAVE_PANEL_URL")!="http://remnawave:3000" or sub.get("APP_PORT","3010")!="3010":reject("unsupported_subscription_backend")
        # The installed app may share a cache Unix socket volume. Prevent
        # arbitrary container-side access to that data/mount, including
        # bind-mounting the physical Docker volume instead of its name.
        all_ids=self._docker(["ps","-aq","--no-trunc"]).splitlines()
        if any(not CID.fullmatch(i) for i in all_ids):reject("invalid_container_inventory")
        # The durable attestation is a root-only control boundary, not just
        # a cache data file. No other container (including project siblings)
        # may bind the directory or any of its descendants/ancestors.
        guard_path=Path(SEED_GUARD_DIR)
        protected=[Path(v["source"]) for v in volumes.values()]+[guard_path]
        for service_role,obj in objs.items():
            for m in obj.get("Mounts",[]):
                src=m.get("Source")
                if not isinstance(src,str) or not src.startswith("/"):continue
                p=Path(src)
                if p==guard_path or p in guard_path.parents or guard_path in p.parents:
                    if not (service_role=="application" and p==guard_path and m.get("Type")=="bind"
                            and m.get("Destination")==str(SEED_GUARD_TARGET) and m.get("RW") is False):
                        reject("unexpected_restore_seed_guard_access")
        for cid in set(all_ids)-set(ids.values()):
            obj=self._container(cid)
            h=obj.get("HostConfig") or {}
            mode=h.get("NetworkMode","") or ""
            if h.get("Privileged") or h.get("PidMode")=="host" or mode.startswith("container:") or set(h.get("CapAdd") or []) & {"NET_ADMIN","SYS_ADMIN","SYS_MODULE","ALL"}:reject("unsafe_external_container")
            for m in obj.get("Mounts",[]):
                src=m.get("Source")
                if isinstance(src,str) and src.startswith("/"):
                    p=Path(src)
                    if any(p==q or p in q.parents or q in p.parents for q in protected):reject("unexpected_external_data_access")
                    if p in {Path("/var/run/docker.sock"),Path("/run/docker.sock"),Path("/var/run"),Path("/run"),Path("/sys"),Path("/proc"),Path("/")}:reject("unsafe_external_host_access")
        snapshot={"ids":ids,"images":images,"network":network,"project":project,
                  "volumes":volumes,"database":{"role":database_role,"name":original},"cache":cache_details}
        if self.stock_external:snapshot["cacheLayerRoot"]=cache_layer_root
        return snapshot,restarts,objs

    def _live_digests(self):
        config={}
        for name in sorted(set(backup.CONFIG_REQUIRED)|set(backup.CONFIG_OPTIONAL)):
            digest,state=planner._current_config_digest(name)
            if state=="unsafe" or (name in backup.CONFIG_REQUIRED and state!="present"):reject("unsafe_current_config")
            config[name]=digest
        return config

    def _bind(self,context, *, require_initial=False):
        snapshot,restarts,objs=self._inventory()
        if snapshot!=context.get("installation") or self._live_digests()!=context.get("configs") or self.input_identity!=context.get("input"):
            reject("installation_changed_since_restore_plan")
        original=context.get("restartPolicies")
        if not isinstance(original,dict) or set(original)!=set(ROLES) or any(x not in RESTARTS for x in original.values()):
            reject("invalid_restart_policy_journal")
        for r in ROLES:
            if restarts[r] not in ({original[r]} if require_initial else {original[r],"no"}):reject("unexpected_restart_policy_change")
        self.context=context
        self.pg=self.pg_factory(snapshot["ids"]["database"],snapshot["database"]["role"],snapshot["database"]["name"])
        return restarts,objs

    def _fence(self,context):
        network=context["installation"]["network"]
        return IngressFence(run=self.run,name=context["fence"],bridge=network["bridge"],subnet=network["subnet"])

    def _id(self,role):
        return self.context["installation"]["ids"][role]

    def _running(self,role):
        state=self._container(self._id(role)).get("State") or {}
        if state.get("Restarting") or state.get("Paused"):reject("unexpected_container_transition")
        return state.get("Running") is True

    def _set_running(self,role,on):
        if self._running(role)!=on:
            cmd=["start",self._id(role)] if on else ["stop","--time","20",self._id(role)]
            self._docker(cmd,timeout=60)
        if self._running(role)!=on:reject("container_state_not_verified")

    def _restart(self,role,policy):
        if policy not in RESTARTS:reject("invalid_restart_policy_journal")
        current=(self._container(self._id(role)).get("HostConfig") or {}).get("RestartPolicy") or {}
        if current.get("Name")!=policy:
            self._docker(["update","--restart",policy,self._id(role)])
        result=(self._container(self._id(role)).get("HostConfig") or {}).get("RestartPolicy") or {}
        if result.get("Name")!=policy or result.get("MaximumRetryCount",0)!=0:reject("restart_policy_not_verified")

    def _disable_restarts(self,context):
        # No DB/cache/app may auto-start after kernel reboot erases a temporary
        # nft table. Persist Docker restart=no on ALL five container IDs before
        # manipulating persistent data. Early journal rollback also handles a
        # crash partway through this loop.
        for r in ("ingress","subscription","application","database","cache"):
            self._restart(r,"no")
        restarts,_=self._bind(context)
        if any(v!="no" for v in restarts.values()):reject("restart_fence_not_verified")

    def bind_operation(self,token,context):
        if not isinstance(token,str) or not HEX16.fullmatch(token):reject("invalid_restore_seed_guard_token")
        self.operation_token=token

    def _seed_guard_prerequisite(self,installation=None):
        installation=self.context["installation"] if installation is None else installation
        app=self._container(installation["ids"]["application"])
        mounts=[m for m in app.get("Mounts",[]) if m.get("Destination")==str(SEED_GUARD_TARGET)]
        if (len(mounts)!=1 or mounts[0].get("Type")!="bind" or mounts[0].get("Source")!=str(SEED_GUARD_DIR)
            or mounts[0].get("RW") is not False):
            reject("restore_seed_guard_readonly_mount_missing")
        # Never allow /run/tmpfs, arbitrary overlay storage, or a redirected
        # state directory to masquerade as a durable host checkpoint.
        _private_directory(Path(SEED_GUARD_DIR).parent)
        _private_directory(Path(SEED_GUARD_DIR))
        fstype=self.run(["findmnt","-n","-o","FSTYPE","--target",str(SEED_GUARD_DIR)],timeout=10,max_output=128).strip()
        if fstype not in {"ext4","xfs","btrfs","zfs","f2fs"}:
            reject("restore_seed_guard_storage_not_verified")
        image=installation["images"]["application"]
        label_template='{{index .Config.Labels "'+IMAGE_LABEL+'"}}'
        if self._docker(["image","inspect","--format",label_template,image]).strip()!=IMAGE_VALUE:
            reject("restore_seed_guard_image_not_qualified")

    def _expected_seed_mapping(self,context,expected_oid=None):
        if not self.operation_token:reject("restore_seed_guard_operation_token_missing")
        cache=self._cache(self.operation_token)
        mapping=cache.cutover_state()
        oid=self.pg.oid(self.pg.database)
        if expected_oid is not None and oid!=expected_oid:
            reject("restore_seed_guard_database_mapping_changed")
        if oid==context["originalOid"]:
            # The cache is always prepared before database cutover intent.
            # Once mutation was possible, missing transaction markers on the
            # restored original cannot be treated as an unmodified cache.
            if mapping=="original":mode="original"
            elif mapping=="unprepared" and not self.mutation_attempted:mode="unchanged"
            else:reject("restore_seed_guard_cache_mapping_changed")
        elif oid==self.target and mapping=="candidate":
            mode="candidate"
        else:reject("restore_seed_guard_database_mapping_changed")
        return cache,mode

    def _guarded_seed_start(self,context):
        self._assert_data_fence(context)
        self._seed_guard_prerequisite()
        if self._running("application"):
            # Never mistake an unexpected precommit writer restart for a
            # guarded startup. Only durable-COMMIT recovery may reuse a live
            # app, and its exact cache/DB markers must still verify.
            if not self.postcommit_resume:reject("restore_app_unexpectedly_running")
            require_absent(SEED_GUARD_DIR)
            self._expected_seed_mapping(context)
            self._wait("application")
            self._expected_seed_mapping(context)
            return
        cache,mode=self._expected_seed_mapping(context)
        guard=SeedGuard(cache=cache,token=self.operation_token,mode=mode,boot_id=self._boot_id(),directory=SEED_GUARD_DIR)
        guard.write()
        self._set_running("application",True)
        self._wait("application")
        guard.verify_after_start_and_remove()

    def _cache(self,token):
        details=self.context["installation"]["cache"]
        base=["exec",self._id("cache"),"valkey-cli"]
        base+=["-s","/var/run/valkey/valkey.sock"] if details["socket"] else ["-h","127.0.0.1","-p","6379"]
        def command(index,*args):
            mode="--json" if args[0]=="SCAN" else "--raw"
            return self._docker(base+[mode,"-n",str(index),*args],timeout=45).strip()
        cache=ReversibleCache(command,details["index"],details["spare"],token)
        if cache.cmd(details["index"],"CONFIG","GET","dir").splitlines()!=["dir","/data"]:
            reject("cache_data_dir_not_persistent")
        file=cache.cmd(details["index"],"CONFIG","GET","dbfilename").splitlines()
        if file!=["dbfilename","dump.rdb"]:reject("unsupported_cache_checkpoint_filename")
        return cache

    def _wait(self,role, *, require_health=True):
        # Probe state/health inside the exact container; host loopback
        # endpoints are intentionally fenced until durable commit.
        for _ in range(90):
            o=self._container(self._id(role))
            state=o.get("State") or {}
            if not state.get("Running"):reject("container_not_running")
            h=(state.get("Health") or {}).get("Status")
            if not require_health or h=="healthy":return
            if h not in ("starting","unhealthy"):reject("container_healthcheck_unavailable")
            time.sleep(2)
        reject("container_health_check_timed_out")

    def _assert_data_fence(self,context):
        restarts,_=self._bind(context)
        if any(x!="no" for x in restarts.values()):reject("restart_fence_not_verified")
        self._fence(context).verify()

    @staticmethod
    def _boot_id():
        try:value=Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        except OSError:reject("host_boot_identity_unavailable")
        if not BOOT_ID.fullmatch(value):reject("host_boot_identity_unavailable")
        return value

    @staticmethod
    def _disk_info(path):
        try:return os.stat(path).st_dev,shutil.disk_usage(path).free
        except OSError:reject("restore_storage_unavailable")
    def _storage_preflight(self,context,dbsize,logical,stored,cache_usage):
        if any(type(n) is not int or n<=0 for n in (dbsize,logical,stored,cache_usage)) or logical>MAX_LOGICAL_DUMP:
            reject("invalid_restore_space_estimate")
        # Remaining free space (archive and extracted input already written):
        # conservative physical staging growth, safety dump+archive+copy, and
        # reserve on the actual DB/cache filesystem(s), not only the workdir.
        p=context["installation"]["volumes"]
        work_dev,work_free=self._disk_info(self.workdir)
        db_dev,db_free=self._disk_info(p["database"]["source"])
        cache_path=p["cache"]["source"] if not self.stock_external else context["installation"]["cacheLayerRoot"]
        cache_dev,cache_free=self._disk_info(cache_path)
        margin=backup.MIN_FREE_BYTES*2
        staging=max(dbsize*3,logical*6)
        safety=max(dbsize*3,logical*2,stored*3)
        if self.stock_external:safety+=cache_usage*6 # original + prepare/swap/rollback durable copies
        # Redis SAVE writes a new temporary RDB while the previous RDB and
        # retained logical cache coexist. Reserve using observed used_memory,
        # not compressed on-disk RDB size.
        required={}
        for dev,free,amount in ((work_dev,work_free,safety),(db_dev,db_free,staging),
                                (cache_dev,cache_free,cache_usage*2)):
            amount_so_far,lowest_free=required.get(dev,(0,free))
            required[dev]=(amount_so_far+amount,min(lowest_free,free))
        if any(free<amount+margin for amount,free in required.values()):
            reject("insufficient_restore_space")
    def preflight(self):
        if not self.dump or self.dump.parent!=self.workdir or not isinstance(self.input_identity,dict):reject("missing_verified_archive_dump")
        s=self.dump.lstat()
        if not stat.S_ISREG(s.st_mode) or s.st_uid!=os.geteuid() or s.st_mode&0o077 or s.st_nlink!=1:reject("unsafe_verified_dump")
        snapshot,restarts,objs=self._inventory()
        configs=self._live_digests()
        if configs!=self.config_digests:reject("config_changed_or_differs_from_archive")
        if not all((o.get("State") or {}).get("Running") is True for o in objs.values()):reject("project_not_fully_running")
        if any((objs[r].get("State",{}).get("Health") or {}).get("Status")!="healthy" for r in ROLES if r!="ingress"):
            reject("project_not_healthy")
        context={"installation":snapshot,"restartPolicies":restarts,"configs":configs,"input":self.input_identity,"bootId":self._boot_id(),"seedGuardVersion":IMAGE_VALUE,"fence":"rwx_restore_"+secrets.token_hex(8)}
        self._bind(context,require_initial=True)
        self._seed_guard_prerequisite()
        require_absent(SEED_GUARD_DIR)
        if self._fence(context)._table():reject("fence_already_exists")
        original=self.pg.oid(self.pg.database)
        if type(original) is not int or original<=0:reject("original_database_not_found")
        context["originalOid"]=original
        self.context=context
        dbsize=backup._db_size()
        logical=self.measure(snapshot["ids"]["database"],self.dump)
        c=self._cache("0"*16)
        info=dict(line.split(":",1) for line in c.cmd(c.current,"INFO","memory").splitlines() if ":" in line)
        usage=info.get("used_memory","")
        if not usage.isdecimal() or int(usage)<=0:reject("cache_memory_estimate_unavailable")
        self._storage_preflight(context,dbsize,logical,s.st_size,int(usage))
        actual=c.current
        # Other active logical DBs are not covered by this transaction.
        for i in range(16):
            if i!=actual and c._count(i)!=0:reject("cache_logical_database_not_exclusive")
        return context

    def _exposure_marker_present(self):
        path=self.workdir/"external-write-risk"
        # Any object at this fixed, root-private location requires manual
        # review; never follow, open or erase a possibly damaged marker.
        return path.exists() or path.is_symlink()

    def verify_recovery_context(self,context,state):
        self._bind(context)
        if self._exposure_marker_present():reject("restore_fence_lost_possible_external_writes")
        self._fence(context) # validates journal fence name and topology
        if not isinstance(context.get("bootId"),str) or not BOOT_ID.fullmatch(context["bootId"]):reject("invalid_restore_boot_identity")
        self.target=state.get("stagedOid")
        if context.get("seedGuardVersion")!=IMAGE_VALUE:reject("restore_seed_guard_journal_not_qualified")
        self.bind_operation(state.get("cacheToken"),context)
        self.recovery_mode=True
        phase=state.get("phase")
        self.mutation_attempted=(phase in {"database_cutover_intent","database_cutover_verified","cache_cutover_intent",
            "cache_cutover_verified","app_start_intent"} or
            (phase in {"rollback_intent","recovery_required"} and state.get("databaseCutoverAttempted") is True))

    def stage_database(self,stage,context):
        self._bind(context,require_initial=True)
        self.target=self.pg.stage(stage,self.dump)
        return self.target

    def verify_stage(self,stage,target,context):
        self._bind(context,require_initial=True)
        if self.pg.oid(stage)!=target or self.pg.sessions(stage):reject("staged_database_not_verified")

    def _seal_uncertain_exposure(self,context):
        # If a firewall disappeared or changed *after* possible cutover,
        # cannot safely assume no external write reached the candidate. Never
        # automatically swap/rename to the old DB in that uncertain state.
        # Independently try to seal every exact known service; do not leave
        # candidate or data writers running just because one stop fails.
        marked=self._exposure_marker_present()
        if not marked:
            try:
                path=self.workdir/"external-write-risk"
                fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
                with os.fdopen(fd,"wb") as out:
                    out.write(b"automatic rollback refused: possible external candidate writes\n")
                    out.flush();os.fsync(out.fileno())
                backup._sync_directory(self.workdir);marked=True
            except OSError:
                # Do not recreate an absent firewall if the durable hazard
                # marker cannot be recorded. Stop all exact services below.
                pass
        if marked:
            try:self._fence(context).ensure()
            except Exception:pass
        for r in ("ingress","subscription","application","database","cache"):
            try:self._restart(r,"no")
            except Exception:pass
        for r in ("ingress","subscription","application","database","cache"):
            try:self._set_running(r,False)
            except Exception:pass
        reject("restore_fence_lost_possible_external_writes")

    def stop_ingress_then_writers(self,context):
        policies,_=self._bind(context)
        if self._exposure_marker_present():reject("restore_fence_lost_possible_external_writes")
        fence=self._fence(context)
        if self.mutation_attempted:
            try:exists=bool(fence._table())
            except Exception:self._seal_uncertain_exposure(context)
            if exists:
                try:fence.verify()
                except Exception:self._seal_uncertain_exposure(context)
            else:
                # A normal host reboot erases a temporary nft table. Before
                # any cutover we persist restart=no on ALL five containers.
                # Recovery may reinstall the fence only when it can prove a
                # changed boot ID AND all those exact containers remain down.
                safe_reboot=(self.recovery_mode and self._boot_id()!=context.get("bootId")
                    and all(v=="no" for v in policies.values()) and not any(self._running(r) for r in ROLES))
                if not safe_reboot:self._seal_uncertain_exposure(context)
        fence.ensure()
        self._disable_restarts(context)
        for r in ("ingress","subscription","application"):
            self._set_running(r,False)
        if not self.operation_token:reject("restore_seed_guard_operation_token_missing")
        clear_same_operation(SEED_GUARD_DIR,self.operation_token)
        # Recovery after Docker/host reboot: the disabled DB and cache can be
        # started now only with the verified network fence in place.
        self._assert_data_fence(context)
        for r in ("database","cache"):
            self._set_running(r,True)
            self._wait(r)

    def assert_writers_quiesced(self,context):
        self._assert_data_fence(context)
        if any(self._running(r) for r in ("ingress","subscription","application")):
            reject("project_writers_not_stopped")
        if self.pg.sessions(self.pg.database):reject("external_database_sessions_present")
        self._cache("0"*16).assert_quiesced()

    def create_verified_safety_backup(self,context):
        self.assert_writers_quiesced(context)
        result=backup._create_backup()
        entry=result.get("backup") or {}
        if result.get("status")!="ok" or result.get("pgRestoreList") is not True:
            reject("safety_backup_not_verified")
        bid=backup._valid_id(entry.get("id"))
        # Preserve a second durable copy outside managed retention/pruning.
        destination=self.workdir/"safety.tar.gz"
        with backup._backup_lock():
            source=backup.resolve_backup(bid)
            expected=backup._metadata(bid)
            if expected.get("sha256")!=entry.get("sha256"):reject("safety_backup_changed")
            if shutil.disk_usage(self.workdir).free<expected["sizeBytes"]+backup.MIN_FREE_BYTES:reject("insufficient_safety_copy_space")
            fd=os.open(source,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
            out=os.open(destination,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,"rb") as src,os.fdopen(out,"wb") as target:
                st=os.fstat(src.fileno())
                if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid() or st.st_mode&0o077 or st.st_nlink!=1 or st.st_size!=expected["sizeBytes"]:reject("safety_backup_changed")
                remaining=expected["sizeBytes"]
                while remaining:
                    data=src.read(min(remaining,1024*1024))
                    if not data:reject("safety_backup_changed")
                    target.write(data);remaining-=len(data)
                if src.read(1):reject("safety_backup_changed")
                target.flush();os.fsync(target.fileno())
            if _sha(destination)!=expected["sha256"]:reject("safety_copy_digest_mismatch")
            backup._sync_directory(self.workdir)
        return bid

    def revalidate(self,context):
        self._assert_data_fence(context)
        if self.pg.oid(self.pg.database)!=context["originalOid"]:reject("original_database_changed")
        installation=context["installation"]
        cache_path=installation["cacheLayerRoot"] if self.stock_external else installation["volumes"]["cache"]["source"]
        for path in (installation["volumes"]["database"]["source"],cache_path):
            if self._disk_info(path)[1]<backup.MIN_FREE_BYTES:reject("restore_storage_reserve_lost")

    def prepare_empty_cache(self,token,context):
        self.assert_writers_quiesced(context)
        c=self._cache(token)
        for i in range(16):
            if i!=c.current and c._count(i)!=0:reject("cache_logical_database_not_exclusive")
        c.prepare()

    def cutover(self,stage,target,retained,context):
        self.mutation_attempted=True
        self.assert_writers_quiesced(context)
        self.pg.cutover(stage,target,retained,context["originalOid"])

    def cutover_cache(self,token,context):
        self.assert_writers_quiesced(context)
        self._cache(token).cutover()

    def rollback_cache(self,token,context):
        self.assert_writers_quiesced(context)
        self._cache(token).rollback()

    def rollback_database(self,stage,retained,failed,context):
        self.assert_writers_quiesced(context)
        self.pg.rollback(retained,failed,context["originalOid"],self.target)

    def start_writers_without_ingress(self,context):
        self._assert_data_fence(context)
        if self._running("ingress"):reject("ingress_still_running")
        # Do not let the stock startup seeder silently FLUSHDB the
        # candidate marker or the original live cache on rollback.
        self._guarded_seed_start(context)
        self._assert_data_fence(context)
        self._set_running("subscription",True)
        self._wait("subscription")
        self._assert_data_fence(context)

    def _verify_app(self,context,expected):
        self._assert_data_fence(context)
        if self._running("ingress") or self.pg.oid(self.pg.database)!=expected:
            reject("candidate_mapping_or_ingress_not_safe")
        self._wait("application")
        self._wait("subscription")
        self._docker(["exec",self._id("application"),"curl","-fsS","--max-time","3","http://127.0.0.1:3001/health"],max_output=4096)
        self._assert_data_fence(context)
        # Recheck the exact transaction markers immediately before the
        # coordinator writes a durable commit/rollback phase.
        self._expected_seed_mapping(context,expected)

    def verify_candidate_health(self,context,target):self._verify_app(context,target)
    def verify_original_health(self,context,expected):self._verify_app(context,expected)

    def _recheck_after_committed_crash(self,context,expected):
        # This recovery path NEVER changes a DB mapping. External writes may
        # already have landed after durable commit. If the exact original
        # restart policies and live ingress are already restored, verify
        # without closing service again or moving the committed data.
        policies,_=self._bind(context)
        fence=self._fence(context)
        exists=bool(fence._table())
        if not exists:
            if policies==context["restartPolicies"] and all(self._running(r) for r in ROLES):
                if self.pg.oid(self.pg.database)!=expected:reject("committed_database_mapping_changed")
                self.verify_ingress(context)
                return
            # A missing fence with mixed restored restart policies can mean
            # the committed panel already accepted traffic or ordinary
            # startup cleared its active cache. Do NOT re-fence/restart
            # a partially live committed installation or guess its state.
            # Only the exact pre-release reboot geometry (all five stopped,
            # all restart=no, changed boot ID) can safely resume fenced.
            safe_reboot=(self.recovery_mode and self._boot_id()!=context.get("bootId")
                and all(v=="no" for v in policies.values()) and not any(self._running(r) for r in ROLES))
            if not safe_reboot:reject("committed_ingress_state_requires_manual_review")
        fence.ensure()
        self._disable_restarts(context)
        self._set_running("ingress",False)
        for r in ("database","cache"):
            self._set_running(r,True);self._wait(r)
        if self.pg.oid(self.pg.database)!=expected:reject("committed_database_mapping_changed")
        self.postcommit_resume=True
        try:self.start_writers_without_ingress(context)
        finally:self.postcommit_resume=False
        self._verify_app(context,expected)

    def verify_committed_state(self,context,state):
        self._recheck_after_committed_crash(context,state["stagedOid"])
        if self._cache(state["cacheToken"]).cutover_state()!="candidate":reject("committed_cache_mapping_changed")

    def verify_recovered_state(self,context,state):
        self._recheck_after_committed_crash(context,context["originalOid"])
        if state.get("cacheCutoverAttempted") and self._cache(state["cacheToken"]).cutover_state()!="original":reject("original_cache_mapping_changed")

    def open_ingress(self,context):
        # ONLY coordinator after durable cutover_committed/rollback_committed.
        # All writers are healthy already. Preserve the exact old restart
        # policies. Failures here must never trigger automatic DB rollback.
        policies,_=self._bind(context)
        require_absent(SEED_GUARD_DIR)
        if not self._fence(context)._table() and policies==context["restartPolicies"] and all(self._running(r) for r in ROLES):
            # Durable commit already occurred (method caller is coordinator).
            # Idempotent after crash between release and journal completion.
            self.verify_ingress(context)
            return
        self._fence(context).verify()
        self._set_running("ingress",True)
        self._docker(["exec",self._id("ingress"),"nginx","-t"],timeout=20,max_output=4096)
        for r in ("database","cache","application","subscription","ingress"):
            self._restart(r,context["restartPolicies"][r])
        self._bind(context,require_initial=True)
        self._fence(context).release()

    def verify_ingress(self,context):
        self._bind(context,require_initial=True)
        require_absent(SEED_GUARD_DIR)
        if self._fence(context)._table() or not all(self._running(r) for r in ROLES):
            reject("project_ingress_not_restored")
        self.run(["curl","--noproxy","*","-fsS","--max-time","5","http://127.0.0.1:3001/health"],max_output=4096)
