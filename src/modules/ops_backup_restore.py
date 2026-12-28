"""Read-only restore preparation for managed local R8 archives.
No external upload, arbitrary path, restore SQL, or live apply endpoint.
"""
from __future__ import annotations
import gzip, hashlib, os, re, selectors, shutil, stat, subprocess, tarfile, tempfile, time
from pathlib import Path
import ops_backup_checker as backup

SUPPORTED=frozenset({"backup.restore.status","backup.restore.plan","backup.restore.cache.plan"})
REQUIRED=frozenset(backup.CONFIG_REQUIRED)|{"remnawave-db.dump"}
ALLOWED=REQUIRED|frozenset(backup.CONFIG_OPTIONAL)
MAX_ARCHIVE=4*1024**3
MAX_DUMP=2*1024**3
MAX_TOTAL=MAX_DUMP+6*backup.MAX_CONFIG+1024*1024
MAX_PAX=8192
MAX_TAR_PADDING=1024*1024
CHUNK=1024*1024
VALIDATION_TIMEOUT=180

class RestoreError(RuntimeError): pass
def reject(reason): raise RestoreError(reason)
def _check(deadline):
    if time.monotonic()>deadline: reject("validation_timed_out")

class BoundedTar:
    def __init__(self, source, deadline):
        self.gz=gzip.GzipFile(fileobj=source,mode="rb")
        self.total=0; self.deadline=deadline
    def close(self): self.gz.close()
    def read(self,n,*,exact=True):
        _check(self.deadline)
        if n<0 or n>CHUNK or self.total+n>MAX_TOTAL: reject("archive_too_large")
        out=self.gz.read(n); self.total+=len(out)
        if exact and len(out)!=n: reject("invalid_archive")
        return out
    def data(self,size,destination=None):
        h=hashlib.sha256(); first=b""; remaining=size
        while remaining:
            part=self.read(min(CHUNK,remaining))
            if not first: first=part[:5]
            h.update(part)
            if destination is not None: destination.write(part)
            remaining-=len(part)
        if any(self.read((-size)%512)): reject("invalid_archive")
        return h.hexdigest(),first
    def finish(self):
        if any(self.read(512)): reject("invalid_archive")
        tail=0
        while True:
            part=self.read(min(CHUNK,MAX_TAR_PADDING+1-tail),exact=False)
            if not part: return
            tail+=len(part)
            if any(part) or tail>MAX_TAR_PADDING: reject("invalid_archive")

def _safe_pax(raw):
    if not raw: reject("invalid_archive")
    pos=0; keys=set()
    while pos<len(raw):
        m=re.match(rb"([1-9][0-9]{0,4}) ",raw[pos:])
        if not m: reject("invalid_archive")
        n=int(m.group(1))
        if n<=len(m.group(0)) or pos+n>len(raw): reject("invalid_archive")
        field=raw[pos+len(m.group(0)):pos+n]
        entry=re.fullmatch(rb"(mtime|ctime|atime)=(-?[0-9]{1,20}(?:\.[0-9]{1,20})?)\n",field)
        if not entry or entry.group(1) in keys: reject("invalid_archive")
        keys.add(entry.group(1)); pos+=n

def _collect(source,stage,deadline):
    """Fixed manifest; never extract supplied paths, only private DB dump."""
    t=BoundedTar(source,deadline); entries={}; pax=False
    try:
        while True:
            raw=t.read(512)
            if not any(raw):
                if pax: reject("invalid_archive")
                t.finish(); break
            try: info=tarfile.TarInfo.frombuf(raw,"utf-8","strict")
            except (tarfile.TarError,UnicodeError,ValueError): reject("invalid_archive")
            if info.type==tarfile.XHDTYPE:
                if pax or info.name!="././@PaxHeader" or not 1<=info.size<=MAX_PAX: reject("invalid_archive")
                _safe_pax(t.read(info.size))
                if any(t.read((-info.size)%512)): reject("invalid_archive")
                pax=True; continue
            pax=False
            if (info.type not in (tarfile.REGTYPE,tarfile.AREGTYPE) or info.linkname or
                info.name not in ALLOWED or info.name in entries or info.size<0): reject("invalid_manifest")
            limit=MAX_DUMP if info.name=="remnawave-db.dump" else backup.MAX_CONFIG
            if info.size>limit: reject("archive_too_large")
            if info.name=="remnawave-db.dump":
                if shutil.disk_usage(stage).free<info.size+backup.MIN_FREE_BYTES: reject("insufficient_space")
                with (stage/"database.dump").open("xb") as f:
                    os.fchmod(f.fileno(),0o600); sha,first=t.data(info.size,f)
                if first!=b"PGDMP": reject("invalid_database_dump")
            else: sha,_=t.data(info.size)
            entries[info.name]={"sizeBytes":info.size,"digest":sha}
        if not REQUIRED.issubset(entries): reject("invalid_manifest")
        return entries
    except (OSError,EOFError,ValueError,tarfile.TarError): reject("invalid_archive")
    finally: t.close()

def _run_read_only(argv,stdin=None,*,timeout=60,max_output=8*1024**2):
    start=time.monotonic(); proc=None
    try:
        proc=subprocess.Popen(argv,stdin=stdin if stdin is not None else subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
        result=bytearray()
        with selectors.DefaultSelector() as sel:
            sel.register(proc.stdout,selectors.EVENT_READ)
            while True:
                left=timeout-(time.monotonic()-start)
                if left<=0 or not sel.select(left): reject("postgres_check_unavailable")
                part=os.read(proc.stdout.fileno(),min(65536,max_output+1-len(result)))
                if not part: break
                result.extend(part)
                if len(result)>max_output: reject("postgres_check_unavailable")
        if proc.wait(timeout=max(0.1,timeout-(time.monotonic()-start)))!=0: reject("postgres_check_unavailable")
        return bytes(result)
    except (OSError,subprocess.SubprocessError,ValueError): reject("postgres_check_unavailable")
    finally:
        if proc is not None:
            if proc.poll() is None: proc.kill(); proc.wait()
            if proc.stdout is not None: proc.stdout.close()

def _verify_toc(dump):
    cmd=backup._compose_db()
    with dump.open("rb") as src: body=_run_read_only(cmd+["pg_restore","--list"],src)
    entry=re.search(rb"(?m)^;\s*TOC Entries:\s*([0-9]{1,8})\s*$",body)
    source=re.search(rb"(?m)^;\s*Dumped from database version:\s*([0-9]{1,3})(?:\.[0-9]+)?\b",body)
    producer=re.search(rb"(?m)^;\s*Dumped by pg_dump version:\s*([0-9]{1,3})(?:\.[0-9]+)?\b",body)
    if not entry or int(entry.group(1))<1: reject("invalid_database_toc")
    current=None
    try:
        raw=_run_read_only(cmd+["sh","-c",'exec psql -X -U "${POSTGRES_USER:-postgres}" -d "${POSTGRES_DB:-postgres}" -tAc "SHOW server_version_num"'],timeout=30,max_output=256).strip()
        if re.fullmatch(rb"[0-9]{5,8}",raw): current=int(raw)//10000
    except RestoreError: pass
    major=int(source.group(1)) if source else None
    tool=int(producer.group(1)) if producer else None
    compatible=major==current and tool==current if None not in (major,tool,current) else None
    return {"tocListed":True,"tocEntries":int(entry.group(1)),"dumpServerMajor":major,"dumpToolMajor":tool,"currentServerMajor":current,"samePostgresMajor":compatible}

def _current_config_digest(name):
    p=backup.PANEL_DIR/name
    try:
        fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,"rb") as f:
            s=os.fstat(f.fileno())
            if not stat.S_ISREG(s.st_mode) or s.st_uid!=os.geteuid() or s.st_mode&0o022 or s.st_size>backup.MAX_CONFIG: return None,"unsafe"
            body=f.read(backup.MAX_CONFIG+1)
            if len(body)>backup.MAX_CONFIG or len(body)!=s.st_size: return None,"unsafe"
        return hashlib.sha256(body).hexdigest(),"present"
    except FileNotFoundError: return None,"missing"
    except OSError: return None,"unsafe"

def _hash(f,deadline,size):
    h=hashlib.sha256(); count=0
    while True:
        _check(deadline); part=f.read(CHUNK)
        if not part: break
        count+=len(part)
        if count>size: reject("checksum_mismatch")
        h.update(part)
    if count!=size: reject("checksum_mismatch")
    return h.hexdigest()

def plan(backup_id):
    backup._valid_id(backup_id)
    deadline=time.monotonic()+VALIDATION_TIMEOUT
    try:
        with backup._backup_lock():
            path=backup.resolve_backup(backup_id); meta=backup._metadata(backup_id)
            fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
            with os.fdopen(fd,"rb") as f:
                s=os.fstat(f.fileno())
                if (not stat.S_ISREG(s.st_mode) or s.st_uid!=os.geteuid() or s.st_mode&0o077
                    or s.st_nlink!=1 or s.st_size!=meta["sizeBytes"] or not 1<=s.st_size<=MAX_ARCHIVE): reject("invalid_managed_backup")
                if _hash(f,deadline,s.st_size)!=meta["sha256"]: reject("checksum_mismatch")
                f.seek(0)
                with tempfile.TemporaryDirectory(prefix=".restore-check-",dir=backup.BACKUP_DIR) as tmp:
                    entries=_collect(f,Path(tmp),deadline); now=os.fstat(f.fileno())
                    if (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)!=(now.st_dev,now.st_ino,now.st_size,now.st_mtime_ns,now.st_ctime_ns): reject("archive_changed")
                    f.seek(0)
                    if _hash(f,deadline,s.st_size)!=meta["sha256"]: reject("archive_changed")
                    toc=_verify_toc(Path(tmp)/"database.dump")
            configs=[]
            for name in sorted(ALLOWED-{"remnawave-db.dump"}):
                digest,state=_current_config_digest(name); entry=entries.get(name)
                change=("unknown" if state=="unsafe" else "keep" if not entry else
                        "add" if state=="missing" else "same" if entry["digest"]==digest else "replace")
                configs.append({"name":name,"archived":entry is not None,"current":state,"change":change})
            _check(deadline)
            candidate=all(c["change"]=="same" or (c["change"]=="keep" and c["current"]=="missing") for c in configs) and toc["samePostgresMajor"] is True
            return {"status":"ok","backupId":backup_id,"createdAt":meta["createdAt"],"sha256":meta["sha256"],"archiveBytes":meta["sizeBytes"],
                    "archiveSha256Verified":True,"manifestValid":True,"dumpBytes":entries["remnawave-db.dump"]["sizeBytes"],
                    "files":[{"name":n,"sizeBytes":i["sizeBytes"]} for n,i in sorted(entries.items())],
                    "configChanges":configs,**toc,"sameConfigDatabaseCandidate":candidate,"applyEnabled":False,
                    "restoreRehearsed":False,"reason":"isolated_full_restore_not_verified"}
    except RestoreError as exc: return {"status":"error","reason":str(exc),"applyEnabled":False}
    except (OSError,RuntimeError,ValueError): return {"status":"error","reason":"invalid_managed_backup","applyEnabled":False}

def dispatch(action,payload):
    if action=="backup.restore.status" and isinstance(payload,dict) and set(payload) in (set(),{"restorePlanId"}):
        # Imported lazily to avoid planner/adapter import cycle.
        import ops_restore_entry
        return ops_restore_entry.status(plan_id=payload.get("restorePlanId"))
    if action=="backup.restore.cache.plan" and payload=={}:
        import ops_restore_cache_migration_plan
        from ops_restore_transaction import RestoreTransactionError
        try:return ops_restore_cache_migration_plan.plan()
        except RestoreTransactionError as exc:
            # Only fixed safe diagnostic tokens; no Compose output or paths.
            key=str(exc)
            if not re.fullmatch(r"[a-z0-9_]{1,120}",key):key="cache_migration_plan_unavailable"
            return {"status":"error","applyEnabled":False,"reason":key}
        except Exception:
            return {"status":"error","applyEnabled":False,"reason":"cache_migration_plan_unavailable"}
    if action=="backup.restore.plan" and isinstance(payload,dict) and set(payload)=={"backupId"}:
        result=plan(payload["backupId"])
        if result.get("status")=="ok":
            import ops_restore_entry
            qualified=ops_restore_entry.availability()
            can_apply=qualified.get("applyEnabled") is True and result.get("sameConfigDatabaseCandidate") is True
            result["applyEnabled"]=can_apply
            result["restoreRehearsed"]=qualified.get("restoreRehearsed") is True
            if can_apply:
                try:
                    result["restorePlanId"]=ops_restore_entry.create_plan_ticket(result["backupId"],result["sha256"])
                    result["restorePlanExpiresInSeconds"]=ops_restore_entry.TICKET_TTL
                    result["reason"]="host_qualified_same_config_only"
                except Exception:
                    result["applyEnabled"]=False
                    result["reason"]="restore_plan_ticket_unavailable"
        return result
    raise ValueError("Invalid restore request")
