"""Read-only prerequisite plan: stock cache -> named persistent /data.

No create/recreate/stop/volume mutation, no Compose writes. A private temporary
preview file is parsed by Docker Compose and removed. The normalized diff must
be EXACTLY the cache /data mount and one named local volume; socket volume and
all other deployment settings remain unchanged. Actual migration remains off.
"""
from __future__ import annotations
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile

import ops_backup_checker as backup
from ops_restore_live import PROJECT_DIR,run,reject
from ops_restore_stock_adapter import StockExternalAdapter
from ops_restore_transaction import RestoreTransactionError

SERVICE="remnawave-redis"
KEY="rwx-cache-data"
NAME="remnawave-cache-data-rwx"
TARGET="/data"
SOCKET="/var/run/valkey"
MIGRATION_RELEASE_VERIFIED=False

def _safe_read(path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        if not stat.S_ISREG(s.st_mode) or s.st_uid!=os.geteuid() or s.st_mode&0o022 or not 1<=s.st_size<=backup.MAX_CONFIG:
            reject("unsafe_cache_migration_compose")
        raw=f.read(backup.MAX_CONFIG+1)
        if len(raw)!=s.st_size:reject("cache_migration_compose_changed")
        return raw,stat.S_IMODE(s.st_mode)

def proposed_base(raw):
    try:text=raw.decode("utf8","strict")
    except UnicodeError:reject("unsupported_cache_migration_yaml")
    if "\r" in text or "\t" in text or not text.endswith("\n"):reject("unsupported_cache_migration_yaml")
    lines=text.splitlines(keepends=True)
    service=[i for i,l in enumerate(lines) if l.rstrip()=="  "+SERVICE+":"]
    if len(service)!=1 or not any(l.rstrip()=="services:" for l in lines[:service[0]]):reject("unsupported_cache_migration_service")
    start=service[0]
    end=next((i for i in range(start+1,len(lines)) if re.match(r"^(?:[^ #\n]| {2}[^ #\n])",lines[i])),len(lines))
    vol=[i for i in range(start+1,end) if lines[i].rstrip()=="    volumes:"]
    if len(vol)!=1:reject("unsupported_cache_migration_service_volumes")
    v=vol[0]
    ve=next((i for i in range(v+1,end) if re.match(r"^ {4}[^ #\n]",lines[i])),end)
    # Exact standard socket line. Other syntax is refused or must be verified
    # by stronger independent normalization, not guessed from a grep.
    socket=re.compile(r"^      - (?P<q>['\"]?)[a-zA-Z0-9][a-zA-Z0-9_.-]*:/var/run/valkey(?::rw)?(?P=q)\s*(?:#.*)?\n$")
    if sum(bool(socket.fullmatch(l)) for l in lines[v+1:ve])!=1:reject("stock_cache_socket_mount_not_found")
    if any(re.search(r":/data(?::|['\"\s])",l) for l in lines[v+1:ve]):reject("cache_data_mount_already_present")
    lines.insert(ve,"      - "+KEY+":"+TARGET+"\n")
    top=[i for i,l in enumerate(lines) if l.rstrip()=="volumes:"]
    if len(top)!=1:reject("unsupported_cache_migration_volume_catalog")
    vi=top[0]
    vend=next((i for i in range(vi+1,len(lines)) if re.match(r"^[^ #\n]",lines[i])),len(lines))
    if any(re.match(r"^  "+re.escape(KEY)+r"\s*:",l) for l in lines[vi+1:vend]):reject("cache_volume_name_already_present")
    lines[vend:vend]=["  "+KEY+":\n","    name: "+NAME+"\n","    driver: local\n"]
    return "".join(lines).encode()

def verify_normalized_diff(before,after):
    try:
        # Never compare only handpicked fields. Remove exactly the one newly
        # admitted mount and top-level volume from a deep copy; all remaining
        # normalized data including environment, image, ports, networks,
        # socket mounts, healthcheck, restart policy must equal before.
        original=copy.deepcopy(before);candidate=copy.deepcopy(after)
        old_service=original["services"][SERVICE];new_service=candidate["services"][SERVICE]
        old_mounts=old_service["volumes"];mounts=new_service["volumes"]
        if any(m.get("target")==TARGET for m in old_mounts):raise ValueError
        added=[m for m in mounts if m.get("target")==TARGET]
        if len(added)!=1:raise ValueError
        m=added[0]
        if (set(m)-{"type","source","target","read_only","volume"} or m.get("type")!="volume" or m.get("source")!=KEY
            or m.get("target")!=TARGET or m.get("read_only") not in (False,None) or m.get("volume") not in ({},None)):
            raise ValueError
        if sum(x.get("target")==SOCKET and x.get("type")=="volume" and x.get("read_only") in (False,None) for x in old_mounts)!=1:
            raise ValueError
        mounts.remove(m)
        if KEY in original.get("volumes",{}):raise ValueError
        volume=candidate["volumes"].pop(KEY)
        if (set(volume)-{"name","driver","external"} or volume.get("name")!=NAME or volume.get("driver")!="local"
            or volume.get("external") not in (False,None)):
            raise ValueError
        if original!=candidate:raise ValueError
    except (ValueError,TypeError,KeyError,AttributeError):reject("cache_migration_diff_not_exact")
    return True

def _compose(root,project,files,run_command):
    args=["docker","compose","--project-directory",str(root),"--project-name",project]
    for f in files:args+=["-f",str(f)]
    try:
        body=json.loads(run_command(args+["config","--format","json"],timeout=60,max_output=8*1024**2))
        if not isinstance(body,dict):raise ValueError
        return body
    except (ValueError,TypeError):reject("cache_migration_compose_validation_failed")

def plan(state_root=Path("/var/lib/remnawave-maintenance"), *, run_command=run):
    # No live mutation or privileged cache command in this plan. A stock shape
    # is recognized only by the explicitly separate read-only adapter.
    with tempfile.TemporaryDirectory(prefix=".rwx-cache-plan-",dir=state_root) as tmp:
        adapter=StockExternalAdapter(workdir=Path(tmp),qualification_only=True,run_command=run_command)
        snapshot,_,_=adapter._inventory()
        root=Path(PROJECT_DIR);base=root/"docker-compose.yml"
        files=[base]
        overrides=[root/n for n in ("docker-compose.override.yml","docker-compose.override.yaml") if (root/n).exists() or (root/n).is_symlink()]
        if len(overrides)>1:reject("ambiguous_cache_migration_override")
        files.extend(overrides)
        before_contents={f:_safe_read(f)[0] for f in files}
        candidate=proposed_base(before_contents[base])
        before=_compose(root,snapshot["project"],files,run_command)
        fd,p=tempfile.mkstemp(prefix=".rwx-cache-preview-",suffix=".yml",dir=root)
        preview=Path(p)
        try:
            with os.fdopen(fd,"wb") as target:
                os.fchmod(target.fileno(),0o600);target.write(candidate);target.flush();os.fsync(target.fileno())
            after=_compose(root,snapshot["project"],[preview,*files[1:]],run_command)
            verify_normalized_diff(before,after)
            if any(_safe_read(path)[0]!=raw for path,raw in before_contents.items()):reject("cache_migration_compose_changed")
        finally:preview.unlink(missing_ok=True)
        existing=run_command(["docker","volume","ls","--format","{{.Name}}"],timeout=20).splitlines()
        if NAME in existing:reject("cache_migration_target_volume_exists")
        return {"status":"ok","cache":snapshot["cache"],"preserveSocketVolume":True,
                "requiresMaintenanceDowntime":True,"freshBackupRequired":True,
                "externalRdbCheckpointRequired":True,"originalContainerSnapshotRequired":True,
                "beforeComposeSha256":hashlib.sha256(before_contents[base]).hexdigest(),
                "afterComposeSha256":hashlib.sha256(candidate).hexdigest(),
                "newNamedVolume":NAME,
                "applyEnabled":False,"reason":"cache_durable_migration_requires_real_rehearsal",
                "steps":["confirm_downtime","verified_backup","quiesce_all_writers_and_disable_restarts",
                         "external_rdb_and_original_container_image_snapshot","seed_new_named_volume",
                         "verify_exact_compose_diff","recreate_only_cache_with_restarts_disabled",
                         "verify_all_logical_databases_and_socket","durable_commit_then_restore_ingress"]}
