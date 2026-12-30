"""Disposable cold-fleet exclusion proof, never a production fence authority.

This lab's sole writer container is the exact released backend with two API,
two processor and one scheduler process. It uses dedicated runtime DB/cache
credentials, a private network, and no external Node-X or subscription traffic.
Hot automatic fallback is out of scope: stopping API disables subscription
fetch during this cold window. The actual backend writer-fence gate stays shut.

No generic host or database target, arbitrary shell/payload, real marker or
route mutation can be supplied. Do not copy this journal to product IPC.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time

PG="rwx-fence-pg"
CACHE="rwx-fence-cache"
APP="rwx-fence-backend"
APP_IP="10.239.31.10"
RUNTIME="fence_runtime"
OWNER="fence_owner"
IMAGE="ghcr.io/samur005/backend-x:3.4.11-x.37-v63-rc11-panel-ip"
IMAGE_IDS={"sha256:69d9dc75d197259d18aa6858f84e315e9d861f02b4e289c1662d6c640977dd8b",
           "sha256:e7cd90e48ba1b4c874694d11896f55363eca6b574c11b982c7c5636115b1122d"}
ROLES={"remnawave-api":("api",2,"/opt/app/dist/app.js"),
       "remnawave-jobs":("processor",2,"/opt/app/dist/processors.js"),
       "remnawave-scheduler":("scheduler",1,"/opt/app/dist/scheduler.js")}
HEX=re.compile(r"[0-9a-f]{48}")
class Refused(Exception):pass
def require(ok,reason="cold-fleet lab refused"):
    if not ok:raise Refused(reason)
def run(args, timeout=30):
    # Don't print raw command/options or stderr which could include a secret.
    p=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,timeout=timeout)
    require(p.returncode==0)
    return p.stdout.strip()
def docker(*a,timeout=30):return run(["docker",*a],timeout)
def private_json(root,name):
    d=root.lstat()
    require(stat.S_ISDIR(d.st_mode) and d.st_uid==0 and stat.S_IMODE(d.st_mode)==0o700)
    fd=os.open(root/name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        d=os.fstat(fd)
        require(stat.S_ISREG(d.st_mode) and d.st_uid==0 and stat.S_IMODE(d.st_mode)==0o600 and d.st_nlink==1 and 0<d.st_size<=65536)
        data=os.read(fd,65537);require(len(data)==d.st_size)
        end=os.fstat(fd);require(end.st_mtime_ns==d.st_mtime_ns)
        return json.loads(data)
    finally:os.close(fd)
class Fence:
    def __init__(self,root):
        require(os.geteuid()==0 and os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted")
        require(root.parent==Path("/tmp") and root.name.startswith("rwx-cold-fence.") and not root.is_symlink())
        self.root=root
        self.cfg=private_json(root,"config.json")
        require(set(self.cfg)=={"cacheOwner","cacheRuntime"} and all(isinstance(v,str) and HEX.fullmatch(v) for v in self.cfg.values()))
    def pg(self,sql):
        return docker("exec",PG,"psql","-U",OWNER,"-d","postgres","-At","-v","ON_ERROR_STOP=1","-c",sql)
    def redis(self,*args):
        return docker("exec","-e","VALKEYCLI_AUTH="+self.cfg["cacheOwner"],CACHE,"valkey-cli","--user",OWNER,"-n","1","--raw",*args)
    def app(self):
        obj=json.loads(docker("inspect",APP))[0]
        require(obj["Image"] in IMAGE_IDS and obj["Config"]["Image"]==IMAGE)
        return obj
    def pm2(self):
        return json.loads(docker("exec",APP,"pm2","jlist"))
    def inventory(self):
        app=self.app();require(app["State"]["Running"] and app["State"]["Pid"]>1)
        entries=self.pm2()
        require(len(entries)==5,"unexpected PM2 process count")
        observed=[]
        for name,(role,count,script) in ROLES.items():
            matching=[x for x in entries if x.get("name")==name]
            require(len(matching)==count,"unexpected PM2 role count")
            digest=docker("exec",APP,"sha256sum",script).split()[0]
            require(re.fullmatch(r"[0-9a-f]{64}",digest))
            for item in matching:
                e=item["pm2_env"];pid=item["pid"]
                actual_role=e.get("INSTANCE_TYPE") or e.get("env",{}).get("INSTANCE_TYPE")
                require(actual_role==role and e["pm_exec_path"]==script and e["status"]=="online" and isinstance(pid,int) and pid>1,"unexpected PM2 role/path/status")
                proc=docker("exec",APP,"cat",f"/proc/{pid}/stat")
                start=proc.rsplit(") ",1)[1].split()[19];require(start.isdigit())
                observed.append({"role":role,"pid":pid,"startTicks":start,"entrypointDigest":digest})
        require(len({x["pid"] for x in observed})==5)
        return {"container":app["Id"],"image":app["Image"],"workers":observed}
    def pg_clients(self):
        rows=self.pg("SELECT DISTINCT coalesce(host(client_addr),'local') FROM pg_stat_activity WHERE usename='fence_runtime' AND backend_type='client backend' ORDER BY 1")
        unknown=self.pg("SELECT count(*) FROM pg_stat_activity WHERE backend_type='client backend' AND usename NOT IN ('fence_runtime','fence_owner')")
        require(unknown=="0")
        return rows.splitlines()
    def cache_clients(self):
        raw=self.redis("CLIENT","LIST")
        clients=[]
        for line in raw.splitlines():
            fields=dict(x.split("=",1) for x in line.split() if "=" in x)
            user=fields.get("user")
            require(user in (RUNTIME,OWNER))
            if user==RUNTIME:
                clients.append(fields["addr"].rsplit(":",1)[0])
        return clients
    def check_live_clients(self):
        # Both data systems must have actual connected runtime clients. A
        # different source is a hard refusal, not a process we may adopt.
        pcs=self.pg_clients();rcs=self.cache_clients()
        require(pcs and rcs and set(pcs)=={APP_IP} and set(rcs)=={APP_IP},"runtime client source inventory incomplete or unexpected")
    def queue_snapshot(self):
        meta=sorted(set(self.redis("--scan","--pattern","bull:*:meta").splitlines()))
        require(meta,"actual runtime queue metadata absent from Redis DB 1")
        result={"meta":meta}
        for suffix,command in [("active","LLEN"),("wait","LLEN"),("paused","LLEN"),("delayed","ZCARD"),("prioritized","ZCARD")]:
            keys=self.redis("--scan","--pattern",f"bull:*:{suffix}").splitlines()
            for key in sorted(set(keys)):
                require(key.startswith("bull:") and key.endswith(":"+suffix) and len(key)<=256)
                value=self.redis(command,key);require(value.isdigit())
                result[key]=int(value)
        return result
    def user_digest(self):
        value=self.pg("SELECT encode(sha256(convert_to(row_to_json(u)::text,'UTF8')),'hex') FROM public.users u WHERE username='rwx_fence_subscriber'")
        require(re.fullmatch(r"[0-9a-f]{64}",value))
        return value
    def write(self,value):
        # Private durable lab journal, independent of any product marker.
        tmp=self.root/"journal.tmp"
        fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        try:
            data=json.dumps(value,sort_keys=True,separators=(",",":")).encode()
            with os.fdopen(fd,"wb",closefd=False) as f:f.write(data);f.flush();os.fsync(fd)
        finally:os.close(fd)
        os.replace(tmp,self.root/"journal.json")
        parent=os.open(self.root,os.O_RDONLY|os.O_DIRECTORY);os.fsync(parent);os.close(parent)
    def read(self):return private_json(self.root,"journal.json")
    def probe(self):
        require(not (self.root/"journal.json").exists())
        inv=self.inventory();self.check_live_clients()
        print("ACTUAL_FIVE_BACKEND_PROCESSES_AND_RUNTIME_CLIENT_INVENTORY_OK",flush=True)
        print("ACTUAL_RUNTIME_QUEUE_DB1_META_COUNT",len(self.queue_snapshot()["meta"]),flush=True)
        return inv
    def stop_pm2(self,name):
        require(name in ROLES)
        docker("exec",APP,"pm2","stop",name,timeout=45)
    def drained(self):
        # Do not delete or discard jobs; wait for real workers to finish.
        consecutive=0
        for _ in range(45):
            q=self.queue_snapshot()
            busy=sum(n for k,n in q.items() if k.endswith((":active",":wait",":prioritized")))
            if busy==0:
                consecutive+=1
                if consecutive>=3:return
            else:consecutive=0
            time.sleep(1)
        raise Refused("worker drain uncertain; no cold authority")
    def close(self):
        inv=self.probe()
        journal={"phase":"prepared","inventory":inv,"beforeUser":self.user_digest()}
        self.write(journal)
        # Stop real producers first, while actual workers remain available.
        # Stop is graceful at the process supervisor, and an uncertain active
        # job count prevents this lab from asserting exclusion.
        self.stop_pm2("remnawave-scheduler");self.stop_pm2("remnawave-api")
        entries=self.pm2()
        require(all(x["pm2_env"]["status"]=="stopped" if x["name"]!="remnawave-jobs" else x["pm2_env"]["status"]=="online" for x in entries))
        self.drained()
        self.stop_pm2("remnawave-jobs")
        app=self.app()
        if app["State"]["Running"]:
            require(all(x["pm2_env"]["status"]=="stopped" for x in self.pm2()))
            docker("stop","-t","30",APP,timeout=45)
        require(not self.app()["State"]["Running"] and self.app()["State"]["Pid"]==0)
        q=self.queue_snapshot()
        require(not any(n for k,n in q.items() if k.endswith(":active")))
        # Dedicated credentials are the actual exclusion boundary, not a
        # boolean or synthetic process report. Revoke new login and terminate
        # already-open sessions. Redis ACL changes alone do not disconnect.
        self.pg("ALTER ROLE fence_runtime NOLOGIN")
        self.pg("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename='fence_runtime' AND pid<>pg_backend_pid()")
        require(self.redis("ACL","SETUSER",RUNTIME,"off","resetpass","-@all","resetkeys","resetchannels")=="OK")
        self.redis("CLIENT","KILL","USER",RUNTIME)
        require(self.user_digest()==journal["beforeUser"])
        require(self.queue_snapshot()==q)
        journal.update(phase="closed",queue=q)
        self.write(journal)
        self.verify()
    def verify(self):
        j=self.read();require(j.get("phase")=="closed")
        app=self.app()
        require(app["Id"]==j["inventory"]["container"] and app["Image"]==j["inventory"]["image"] and not app["State"]["Running"] and app["State"]["Pid"]==0)
        require(self.pg("SELECT rolcanlogin FROM pg_roles WHERE rolname='fence_runtime'")=="f")
        require(self.pg_clients()==[] and self.cache_clients()==[])
        acl=[line for line in self.redis("ACL","LIST").splitlines() if line.startswith("user fence_runtime ")]
        require(len(acl)==1 and "off" in acl[0].split() and "on" not in acl[0].split())
        require(self.queue_snapshot()==j["queue"] and self.user_digest()==j["beforeUser"])
        print("REAL_COLD_FLEET_EXCLUSION_VERIFIED_NO_PRODUCT_ROUTE_AUTHORITY",flush=True)
    def reopen(self):
        # Explicit controlled fixture operation only. There is no implicit
        # recovery from prepared/unknown journal, no production signal.
        self.verify()
        j=self.read()
        self.write({**j,"phase":"reopening"})
        self.pg("ALTER ROLE fence_runtime LOGIN")
        require(self.redis("ACL","SETUSER",RUNTIME,"on",">"+self.cfg["cacheRuntime"],"~*","&*","+@all")=="OK")
        docker("start",APP)
        self.write({**j,"phase":"reopened"})
        print("EXPLICIT_COLD_FLEET_REOPEN_REQUESTED",flush=True)

def main():
    require(len(sys.argv)==3 and sys.argv[2] in ("probe","close","verify","reopen-explicit"))
    f=Fence(Path(sys.argv[1]))
    {"probe":f.probe,"close":f.close,"verify":f.verify,"reopen-explicit":f.reopen}[sys.argv[2]]()
if __name__=="__main__":
    try:main()
    except (Refused,OSError,ValueError,KeyError,subprocess.SubprocessError) as e:
        print("Cold-fleet lab refused or uncertain; no management authority granted"+(": "+str(e) if isinstance(e,Refused) else ""),file=sys.stderr)
        sys.exit(1)
