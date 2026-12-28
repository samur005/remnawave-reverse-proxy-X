"""Short-lived root-owned restore-only seeder attestation.

Called ONLY by a coordinator after quiesce, verified fence and disabled
Docker restart policies. Ordinary backend startup never sees this file.
Unverified/stale/foreign markers cause a refusal, not an unsafe FLUSHDB.
"""
from __future__ import annotations
import json
import os
from pathlib import Path
import re
import secrets
import stat
import time
from ops_restore_transaction import RestoreTransactionError

# Separate from the daemon's volatile /run socket and RuntimeDirectory.
# An interrupted seed attestation must survive a daemon stop and a host reboot.
DIRECTORY=Path("/var/lib/remnawave-maintenance/restore-seed")
CONTAINER_DIRECTORY=Path("/run/remnawave-restore-seed")
FILENAME="restore-cache-seed.json"
IMAGE_LABEL="io.remnawave.restore-cache-seed-guard"
IMAGE_VALUE="v2"
TTL=600
HEX16=re.compile(r"[a-f0-9]{16}\Z")
HEX32=re.compile(r"[a-f0-9]{32}\Z")
BOOT_ID=re.compile(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\Z")
FIELDS={"version","operationToken","nonce","cacheDb","spareDb","mode","bootId","expiresAtMs"}
MODES={"candidate","original","unchanged"}

def reject(reason):raise RestoreTransactionError(reason)

def _directory(path):
    s=path.lstat()
    if not stat.S_ISDIR(s.st_mode) or s.st_uid!=os.geteuid() or s.st_mode&0o077:
        reject("restore_seed_guard_directory_unsafe")

def _sync(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)

def _read(path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        if not stat.S_ISREG(s.st_mode) or s.st_uid!=os.geteuid() or s.st_mode&0o077 or s.st_nlink!=1 or not 1<=s.st_size<=4096:
            reject("restore_seed_guard_file_unsafe")
        try:v=json.load(f)
        except (ValueError,TypeError):reject("restore_seed_guard_file_invalid")
    if (not isinstance(v,dict) or set(v)!=FIELDS or v["version"]!=1
        or not isinstance(v["operationToken"],str) or not HEX16.fullmatch(v["operationToken"])
        or not isinstance(v["nonce"],str) or not HEX32.fullmatch(v["nonce"])
        or type(v["cacheDb"]) is not int or type(v["spareDb"]) is not int
        or not 0<=v["cacheDb"]<=15 or not 0<=v["spareDb"]<=15 or v["cacheDb"]==v["spareDb"]
        or v["mode"] not in MODES or not isinstance(v["bootId"],str) or not BOOT_ID.fullmatch(v["bootId"])
        or type(v["expiresAtMs"]) is not int):
        reject("restore_seed_guard_file_invalid")
    return v

def require_absent(directory=DIRECTORY):
    directory=Path(directory);_directory(directory)
    path=directory/FILENAME
    if path.exists() or path.is_symlink():reject("previous_restore_seed_guard_present")

def clear_same_operation(directory,token):
    directory=Path(directory);_directory(directory)
    if not isinstance(token,str) or not HEX16.fullmatch(token):reject("invalid_restore_seed_guard_token")
    path=directory/FILENAME
    if not path.exists() and not path.is_symlink():return
    if _read(path)["operationToken"]!=token:reject("foreign_restore_seed_guard")
    path.unlink();_sync(directory)

class SeedGuard:
    def __init__(self, *, cache,token,mode,boot_id,directory=DIRECTORY):
        self.cache=cache;self.directory=Path(directory);self.path=self.directory/FILENAME
        if not isinstance(token,str) or not HEX16.fullmatch(token) or mode not in MODES or not isinstance(boot_id,str) or not BOOT_ID.fullmatch(boot_id):
            reject("invalid_restore_seed_guard_context")
        if type(cache.current) is not int or type(cache.spare) is not int or not 0<=cache.current<=15 or not 0<=cache.spare<=15 or cache.current==cache.spare or cache.key!="rwx:restore:"+token:
            reject("invalid_restore_seed_guard_mapping")
        self.token,self.mode,self.boot_id=token,mode,boot_id
        self.nonce=secrets.token_hex(16);self.key="rwx:restore-seed:"+self.nonce
        self.record=None
    def _mapping(self):
        required="unprepared" if self.mode=="unchanged" else self.mode
        if self.cache.cutover_state()!=required:reject("restore_seed_guard_cache_mapping_changed")
    def write(self):
        _directory(self.directory)
        clear_same_operation(self.directory,self.token)
        self.cache.assert_quiesced();self._mapping()
        if self.cache.cmd(self.cache.current,"SET",self.key,self.nonce,"NX","EX",str(TTL)).strip()!="OK":
            reject("restore_seed_guard_nonce_not_created")
        if self.cache.cmd(self.cache.current,"GET",self.key).strip()!=self.nonce:
            reject("restore_seed_guard_nonce_not_verified")
        record={"version":1,"operationToken":self.token,"nonce":self.nonce,"cacheDb":self.cache.current,
                "spareDb":self.cache.spare,"mode":self.mode,"bootId":self.boot_id,
                "expiresAtMs":int(time.time()*1000)+TTL*1000}
        tmp=self.directory/("."+FILENAME+"-"+secrets.token_hex(8))
        try:
            fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,"w") as out:
                json.dump(record,out,sort_keys=True,separators=(",",":"));out.flush();os.fsync(out.fileno())
            # Root-private directory and host exclusive restore lock enforce
            # a single writer. Recheck absence, then atomically replace to
            # avoid a crash leaving a published hardlinked marker (nlink=2).
            require_absent(self.directory)
            os.replace(tmp,self.path);_sync(self.directory)
        finally:tmp.unlink(missing_ok=True)
        self.record=record
    def verify_after_start_and_remove(self):
        # The real seeder must have preserved both mapping markers and the
        # exact one-time attestation; stock FLUSHDB would delete the nonce.
        if self.record is None or _read(self.path)!=self.record:reject("restore_seed_guard_attestation_changed")
        if int(time.time()*1000)>self.record["expiresAtMs"]:reject("restore_seed_guard_expired")
        self._mapping()
        if self.cache.cmd(self.cache.current,"GET",self.key).strip()!=self.nonce:
            reject("restore_seed_guard_nonce_lost_after_start")
        # Remove file before enabling original restart policies/ingress. TTL
        # nonce may expire naturally; never flush or delete unrelated keys.
        self.path.unlink();_sync(self.directory)
