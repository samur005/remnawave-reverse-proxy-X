"""External immutable RDB checkpoint for stock cache containers.

Prototype prerequisite only. No weakening of the persistent-volume restore
gate, no automatic recreation/recovery of a live cache. Every checkpoint
captures all logical databases (including queued jobs), with exact SHA and
source RDB verifier, to a root-private host directory outside Docker layers.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import selectors
import shutil
import stat
import subprocess
import time

from ops_restore_cache import ReversibleCache
from ops_restore_transaction import RestoreTransactionError

CID=re.compile(r"[a-f0-9]{64}\Z")
IMAGE=re.compile(r"sha256:[a-f0-9]{64}\Z")
SHA=re.compile(r"[a-f0-9]{64}\Z")
TOKEN=re.compile(r"[a-f0-9]{16}\Z")
PHASES=frozenset({"original","prepared","candidate","rolled_back","migration_original"})
MAX_RDB=1024**3
COPY_TIMEOUT=180
RESERVE=128*1024**2

def reject(reason):raise RestoreTransactionError(reason)

def _sync(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)

def _private(path):
    s=path.lstat()
    if not stat.S_ISDIR(s.st_mode) or s.st_uid!=os.geteuid() or s.st_mode&0o077:reject("unsafe_external_cache_directory")

def _meta_run(id):
    # All arguments fixed, no shell interpolation or secrets. valkey-check-rdb
    # confirms integrity; stdout contains only size/owner/mode and SHA-256.
    script='test -f /data/dump.rdb && test ! -L /data/dump.rdb && valkey-check-rdb /data/dump.rdb >/dev/null 2>&1 && stat -c "%s %u %g %a" /data/dump.rdb && sha256sum /data/dump.rdb'
    try:
        p=subprocess.run(["docker","exec",id,"sh","-ec",script],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=60,check=True)
        if len(p.stdout)>1024:reject("cache_rdb_metadata_unsupported")
        lines=p.stdout.decode("ascii").splitlines()
        if len(lines)!=2:raise ValueError
        size,uid,gid,mode=lines[0].split()
        digest,path=lines[1].split()
        if path!="/data/dump.rdb" or not SHA.fullmatch(digest) or not re.fullmatch(r"[0-7]{3,4}",mode):raise ValueError
        result={"bytes":int(size),"uid":int(uid),"gid":int(gid),"mode":int(mode,8),"sha256":digest}
        if not 1<=result["bytes"]<=MAX_RDB or not 0<=result["uid"]<=2**31-1 or not 0<=result["gid"]<=2**31-1 or result["mode"]&0o022:
            raise ValueError
        return result
    except (OSError,ValueError,TypeError,UnicodeError,subprocess.SubprocessError):reject("cache_rdb_metadata_or_integrity_failed")

def _identity(id):
    try:
        p=subprocess.run(["docker","inspect","--type","container","--format","{{.Id}} {{.Image}}",id],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=20,check=True)
        actual,image=p.stdout.decode("ascii").split()
        if actual!=id or not IMAGE.fullmatch(image):raise ValueError
        return image
    except (OSError,ValueError,UnicodeError,subprocess.SubprocessError):reject("cache_container_identity_changed")

def _copy_run(id,expected,stream):
    """Stream exact bounded bytes, not a tar or user-controlled path."""
    proc=None;start=time.monotonic();count=0;h=hashlib.sha256()
    try:
        proc=subprocess.Popen(["docker","exec",id,"cat","/data/dump.rdb"],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
        with selectors.DefaultSelector() as sel:
            sel.register(proc.stdout,selectors.EVENT_READ)
            while True:
                left=COPY_TIMEOUT-(time.monotonic()-start)
                if left<=0 or not sel.select(left):reject("cache_rdb_copy_timeout")
                chunk=os.read(proc.stdout.fileno(),min(65536,expected["bytes"]+1-count))
                if not chunk:break
                count+=len(chunk)
                if count>expected["bytes"]:reject("cache_rdb_changed_during_copy")
                stream.write(chunk);h.update(chunk)
        if (proc.wait(timeout=max(0.1,COPY_TIMEOUT-(time.monotonic()-start)))!=0
            or count!=expected["bytes"] or h.hexdigest()!=expected["sha256"]):
            reject("cache_rdb_copy_digest_mismatch")
    except (OSError,subprocess.SubprocessError):reject("cache_rdb_copy_failed")
    finally:
        if proc is not None:
            if proc.poll() is None:proc.kill();proc.wait()
            if proc.stdout is not None:proc.stdout.close()

class ExternalRDBStore:
    def __init__(self, *, directory, container_id, image_id, metadata=_meta_run, identity=_identity, copy_bytes=_copy_run):
        self.directory=Path(directory);_private(self.directory)
        if not isinstance(container_id,str) or not CID.fullmatch(container_id) or not isinstance(image_id,str) or not IMAGE.fullmatch(image_id):
            reject("invalid_external_cache_identity")
        self.container_id=container_id;self.image_id=image_id
        self.metadata=metadata;self.identity=identity;self.copy_bytes=copy_bytes

    def _assert_identity(self):
        if self.identity(self.container_id)!=self.image_id:reject("cache_container_identity_changed")

    @staticmethod
    def _valid_metadata(meta):
        if (not isinstance(meta,dict) or set(meta)!={"bytes","sha256","uid","gid","mode"}
            or type(meta["bytes"]) is not int or not 1<=meta["bytes"]<=MAX_RDB
            or not isinstance(meta["sha256"],str) or not SHA.fullmatch(meta["sha256"])
            or any(type(meta[x]) is not int or not 0<=meta[x]<=2**31-1 for x in ("uid","gid"))
            or type(meta["mode"]) is not int or not 0<=meta["mode"]<=0o777 or meta["mode"]&0o022):
            reject("cache_rdb_metadata_unsupported")
        return meta

    def capture(self, token, phase):
        # Caller must hold the operation lock, quiesce all cache clients, and
        # synchronously SAVE before calling. This method never mutates Valkey.
        if not isinstance(token,str) or not TOKEN.fullmatch(token) or phase not in PHASES:
            reject("invalid_external_cache_checkpoint")
        _private(self.directory);self._assert_identity()
        expected=dict(self._valid_metadata(self.metadata(self.container_id)))
        if shutil.disk_usage(self.directory).free<expected["bytes"]+RESERVE:reject("insufficient_external_cache_space")
        suffix=secrets.token_hex(8)
        stem="cache-"+token+"-"+phase+"-"+suffix
        target=self.directory/(stem+".rdb");manifest=self.directory/(stem+".json")
        fd=os.open(target,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        # Keep partial private files on error; no manifest is published and
        # they can never authorize automatic recovery.
        with os.fdopen(fd,"wb") as stream:
            self.copy_bytes(self.container_id,expected,stream)
            stream.flush();os.fsync(stream.fileno())
        self._assert_identity()
        if self._valid_metadata(self.metadata(self.container_id))!=expected:reject("cache_rdb_changed_during_copy")
        record={"version":1,"token":token,"phase":phase,"containerId":self.container_id,
                "imageId":self.image_id,"file":target.name,**expected}
        self.verify_file(target,record)
        _sync(self.directory)  # RDB entry durable before publishing metadata.
        temp=manifest.with_name("."+manifest.name+"-"+secrets.token_hex(8))
        try:
            fd=os.open(temp,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,"w") as out:
                json.dump(record,out,sort_keys=True,separators=(",",":"));out.flush();os.fsync(out.fileno())
            try:os.link(temp,manifest)
            except FileExistsError:reject("external_cache_checkpoint_collision")
            temp.unlink()
            _sync(self.directory)
        finally:temp.unlink(missing_ok=True)
        return manifest

    @staticmethod
    def verify_file(path,record):
        if (not isinstance(record,dict) or set(record)!={"version","token","phase","containerId","imageId","file","bytes","sha256","uid","gid","mode"}
            or record["version"]!=1 or not isinstance(record["token"],str) or not TOKEN.fullmatch(record["token"])
            or record["phase"] not in PHASES or not isinstance(record["containerId"],str) or not CID.fullmatch(record["containerId"])
            or not isinstance(record["imageId"],str) or not IMAGE.fullmatch(record["imageId"])
            or record["file"]!=path.name or not re.fullmatch(r"cache-"+record["token"]+"-"+record["phase"]+r"-[a-f0-9]{16}\.rdb",path.name)):
            reject("invalid_external_cache_manifest")
        expected=ExternalRDBStore._valid_metadata({k:record[k] for k in ("bytes","sha256","uid","gid","mode")})
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,"rb") as f:
            s=os.fstat(f.fileno())
            if not stat.S_ISREG(s.st_mode) or s.st_uid!=os.geteuid() or s.st_mode&0o077 or s.st_nlink!=1 or s.st_size!=expected["bytes"]:
                reject("unsafe_external_cache_snapshot")
            if hashlib.file_digest(f,"sha256").hexdigest()!=expected["sha256"]:reject("external_cache_snapshot_digest_mismatch")
        return expected

    @staticmethod
    def read(manifest):
        manifest=Path(manifest);_private(manifest.parent)
        fd=os.open(manifest,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,"rb") as f:
            s=os.fstat(f.fileno())
            if not stat.S_ISREG(s.st_mode) or s.st_uid!=os.geteuid() or s.st_mode&0o077 or s.st_nlink!=1 or not 1<=s.st_size<=4096:
                reject("unsafe_external_cache_manifest")
            try:record=json.load(f)
            except (ValueError,TypeError):reject("invalid_external_cache_manifest")
        if not isinstance(record,dict) or not isinstance(record.get("file"),str) or Path(record["file"]).name!=record["file"]:
            reject("invalid_external_cache_manifest")
        path=manifest.parent/record["file"]
        if manifest.name!=path.with_suffix(".json").name:reject("invalid_external_cache_manifest")
        ExternalRDBStore.verify_file(path,record)
        return path,record

class ExternallySnapshottedCache(ReversibleCache):
    """Optional future stock-cache primitive; externally persist each intent."""
    def __init__(self, run, current, spare, token, *, store, phase):
        if phase not in PHASES:reject("invalid_external_cache_checkpoint")
        super().__init__(run,current,spare,token)
        self.store,self.token,self.phase=store,token,phase
        self.last_manifest=None
    def persist(self):
        super().persist()
        # SAVE and marker verification have completed on the exact container;
        # publish copy before the coordinator can advance its journal.
        self.last_manifest=self.store.capture(self.token,self.phase)

def migration_snapshot(cache,store,token):
    # Preserve *all* data and queue keys before any proposed cache migration.
    # No flush, no pending-job deletion and no mutation of Compose/container.
    cache.persist()
    return store.capture(token,"migration_original")
