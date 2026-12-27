#!/usr/bin/env python3
"""Root-only host maintenance, exposed solely over a protected Unix socket."""
import datetime as dt
import http.server
import json
import os
from pathlib import Path
import queue
import re
import socketserver
import stat
import threading
import time
import uuid

import ops_components
import ops_backup_checker
import ops_netbird
import ops_bridge
import ops_ssh_enrollment
import ops_node_install

MAX_REQUEST = 32 * 1024
MAX_RESPONSE = 1024 * 1024
MAX_ARCHIVE = 4 * 1024**3
BACKUP_ID = re.compile(r"rwx-\d{8}T\d{6}Z-[a-f0-9]{12}\.tar\.gz\Z")
SOCKET = Path("/run/remnawave-maintenance/ops.sock")
STATE_DIR = Path("/var/lib/remnawave-maintenance")
TASKS = {
    "backup_daily": (86400, "backup.create"),
    "checker_monitor": (300, "checker.check"),
    "component_monitor": (900, "components.status"),
    "netbird_monitor": (300, "netbird.check"),
    "ipv6_monitor": (900, "ipv6.status"),
    "certificate_monitor": (3600, "certificates.status"),
    "update_monitor": (21600, "updates.check"),
}
MODULES = (ops_components, ops_backup_checker, ops_netbird, ops_bridge, ops_ssh_enrollment, ops_node_install)
DELEGATES = {action: module.dispatch for module in MODULES for action in module.SUPPORTED if action != "components.autoheal"}
CONTROL = {"capabilities", "automation.status", "automation.update", "job.status"}
SUPPORTED = set(DELEGATES) | CONTROL
MUTATE = {"components.restart", "backup.create", "backup.prune", "checker.check", "netbird.join", "netbird.migrate", "certificates.renew", "updates.apply", "automation.update", "bridge.apply", "bridge.recover", "ssh.enrollment.apply", "nodeinstall.apply", "nodeinstall.recover"}
ASYNC = set(DELEGATES)
TASK_RESULT_KEYS = {"status", "installed", "healthy", "checkedAt", "total", "available", "unavailable", "unknown", "updateAvailable", "installedVersion", "remoteVersion", "internetReachability", "pgRestoreList"}
def iso(ts=None):
    return dt.datetime.fromtimestamp(time.time() if ts is None else ts, dt.timezone.utc).isoformat()
def ok(value):
    return {"ok": True, "result": value}
def fail(message):
    return {"ok": False, "error": message}
def result_summary(value):
    if not isinstance(value, dict):
        return {"status": "unknown"}
    out = {k: v for k, v in value.items() if k in TASK_RESULT_KEYS and isinstance(v, (str, bool, int, float, type(None)))}
    if "managementConnected" in value:  # NetBird
        installed = value.get("installed") is True
        connected = value.get("managementConnected") is True
        out["managementConnected"] = connected
        out["status"] = "not_installed" if not installed else "ok" if connected else "warning"
        out["nodes"] = len(value.get("nodes", [])) if isinstance(value.get("nodes"), list) else 0
    if isinstance(value.get("certificates"),list):
        count = sum(1 for c in value["certificates"] if isinstance(c,dict) and isinstance(c.get("daysRemaining"),(int,float)) and c["daysRemaining"] <= 14)
        out["expiringCertificates"] = count
        if count: out["status"] = "warning"
    if isinstance(value.get("components"),list) and "eventsStatus" in value:
        count = sum(1 for c in value["components"] if isinstance(c,dict) and (c.get("health") == "unhealthy" or c.get("status") == "exited"))
        out["unhealthyComponents"] = count
        if count: out["status"] = "warning"
    if value.get("updateAvailable") is True: out["status"] = "warning"
    if "enabled" in value and "internetReachability" in value:
        out["enabled"] = value.get("enabled") is True
        if value.get("enabled") is False: out["status"] = "warning"
    return out
class Ops:
    def __init__(self, state_dir=STATE_DIR):
        self.state_dir = Path(state_dir)
        self.lock = threading.RLock()
        self.pending = queue.Queue(maxsize=32)
        self.jobs = {}
        self.tasks = {name: {"name": name, "enabled": False, "intervalSeconds": interval, "lastRun": None, "lastResult": None} for name, (interval, _) in TASKS.items()}
        self.cooldowns = {}
        self.next_runs = {}
        self.active_tasks = set()
        self.state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        self._load()
    def _load(self):
        path = self.state_dir / "settings.json"
        if not path.exists():
            return
        try:
            if path.stat().st_size > MAX_REQUEST:
                return
            data = json.loads(path.read_text())
            for name, val in data.get("tasks", {}).items():
                if name in self.tasks and isinstance(val, dict):
                    for key in ("enabled", "lastRun", "lastResult"):
                        if key in val:
                            self.tasks[name][key] = val[key]
                    self.tasks[name]["enabled"] = self.tasks[name]["enabled"] is True
                    if self.tasks[name]["enabled"]:
                        self.next_runs[name] = time.monotonic() + TASKS[name][0]
            self.cooldowns = {k: v for k, v in data.get("cooldowns", {}).items() if isinstance(k,str) and isinstance(v,(int,float))}
        except (OSError, ValueError, TypeError, AttributeError):
            for task in self.tasks.values():
                task["enabled"] = False
    def _save(self):
        path = self.state_dir / "settings.json"
        temp = self.state_dir / (".settings-" + uuid.uuid4().hex)
        try:
            fd = os.open(temp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            with os.fdopen(fd,"w") as f:
                json.dump({"tasks":self.tasks,"cooldowns":self.cooldowns}, f)
                f.flush()
                os.fsync(f.fileno())
            os.replace(temp,path)
        finally:
            temp.unlink(missing_ok=True)
    def submit(self, action, payload, confirm=False):
        if not isinstance(action,str) or action not in SUPPORTED:
            return fail("Unsupported action")
        if not isinstance(payload,dict) or len(payload)>16:
            return fail("Invalid payload")
        if action in MUTATE and confirm is not True:
            return fail("Confirmation required")
        if action == "capabilities":
            return ok({"supportedActions": sorted(SUPPORTED)})
        if action == "automation.status":
            with self.lock:
                return ok({"tasks":[dict(t) for t in self.tasks.values()]})
        if action == "automation.update":
            name, enabled = payload.get("name"), payload.get("enabled")
            if set(payload) != {"name","enabled"} or not isinstance(name,str) or name not in TASKS or type(enabled) is not bool:
                return fail("Invalid automation setting")
            with self.lock:
                old = self.tasks[name]["enabled"]
                self.tasks[name]["enabled"] = enabled
                try:
                    self._save()
                except OSError:
                    self.tasks[name]["enabled"] = old
                    return fail("Could not save setting")
                if enabled:
                    self.next_runs[name] = time.monotonic()
                else:
                    self.next_runs.pop(name,None)
                return ok(dict(self.tasks[name]))
        if action == "job.status":
            ident = payload.get("id")
            if not isinstance(ident,str) or not re.fullmatch(r"[a-f0-9]{32}",ident):
                return fail("Invalid job ID")
            with self.lock:
                job = self.jobs.get(ident)
                return ok(dict(job)) if job else fail("Unknown job")
        if action in ops_ssh_enrollment.SUPPORTED:
            try: payload=ops_ssh_enrollment.parse_payload(action,payload)
            except (TypeError,ValueError): return fail("Invalid SSH enrollment payload")
            if action=="ssh.enrollment.apply":
                payload["_receivedAt"]=time.monotonic()
        with self.lock:
            self._prune_jobs()
            if len(self.jobs)>=128 or self.pending.full():
                return fail("Maintenance queue is full")
            ident = uuid.uuid4().hex
            self.jobs[ident] = {"id":ident,"state":"queued","createdAt":iso()}
            self.pending.put_nowait((ident,action,payload,None))
            return ok({"jobId":ident})
    def _prune_jobs(self):
        finished = [j for j in self.jobs.values() if j["state"] in ("succeeded","failed")]
        for job in sorted(finished,key=lambda j:j["createdAt"])[:-64]:
            self.jobs.pop(job["id"],None)
    def schedule(self):
        now = time.monotonic()
        with self.lock:
            for name, (interval, action) in TASKS.items():
                if self.tasks[name]["enabled"] and now >= self.next_runs.get(name,now) and name not in self.active_tasks and not self.pending.full():
                    self.next_runs[name] = now + interval
                    self.active_tasks.add(name)
                    self.pending.put_nowait((None,action,{},name))
    def _scheduled(self, task, action):
        result = DELEGATES[action](action,{})
        if task == "backup_daily" and isinstance(result,dict) and result.get("status") == "ok" and result.get("pgRestoreList") is True:
            DELEGATES["backup.prune"]("backup.prune",{"keep":7})
        if task == "component_monitor" and isinstance(result,dict):
            for c in result.get("components",[]):
                if not isinstance(c,dict) or not c.get("autohealAllowed") or c.get("health") != "unhealthy":
                    continue
                name, ident = c.get("name"),c.get("id")
                if not isinstance(name,str) or not isinstance(ident,str):
                    continue
                with self.lock:
                    if not self.tasks[task]["enabled"] or time.time()-self.cooldowns.get(name,0)<21600:
                        continue
                    self.cooldowns[name]=time.time()
                    self._save()
                # Module rechecks name, immutable ID and unhealthy immediately before restart.
                ops_components.dispatch("components.autoheal",{"name":name,"id":ident})
        return result_summary(result)
    def work_one(self, block=True):
        ident,action,payload,task = self.pending.get(block=block,timeout=1 if block else None)
        try:
            if task:
                with self.lock:
                    enabled = self.tasks[task]["enabled"]
                if enabled:
                    try:
                        summary = self._scheduled(task,action)
                    except Exception:
                        summary = {"status":"error","message":"Maintenance check failed"}
                    with self.lock:
                        self.tasks[task]["lastRun"] = iso()
                        self.tasks[task]["lastResult"] = summary
                        self._save()
                return
            with self.lock:
                self.jobs[ident]["state"]="running"
            try:
                result=DELEGATES[action](action,payload)
                if len(json.dumps(result).encode())>MAX_RESPONSE//2:
                    raise ValueError("Result too large")
                update={"state":"succeeded","result":result}
            except ValueError:
                update={"state":"failed","error":"Invalid request or unsupported configuration"}
            except Exception:
                update={"state":"failed","error":"Host operation failed"}
            with self.lock:
                self.jobs[ident].update(update)
        finally:
            if action=="ssh.enrollment.apply":
                payload.pop("credential",None)
            with self.lock:
                if task:
                    self.active_tasks.discard(task)
            self.pending.task_done()
    def serve_worker(self):
        while True:
            try: self.work_one()
            except queue.Empty: pass
            except Exception: pass
    def serve_scheduler(self):
        while True:
            try: self.schedule()
            except Exception: pass
            time.sleep(2)

class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    def setup(self):
        super().setup()
        self.connection.settimeout(30)
    def log_message(self,*args): pass
    def json_response(self,status,value):
        body=json.dumps(value,separators=(",",":")).encode()
        if len(body)>MAX_RESPONSE:
            status=500
            body=b'{"ok":false,"error":"Response too large"}'
        self.send_response(status)
        self.send_header("Content-Type","application/json")
        self.send_header("Content-Length",str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def do_POST(self):
        if self.path!="/execute":
            return self.json_response(404,fail("Unknown path"))
        try:
            length=int(self.headers.get("Content-Length","-1"))
            if not 0<length<=MAX_REQUEST:
                return self.json_response(413,fail("Invalid size"))
            if self.headers.get("Transfer-Encoding"):
                return self.json_response(400,fail("Invalid transfer encoding"))
            val=json.loads(self.rfile.read(length))
            if not isinstance(val,dict) or set(val)-{"action","payload","confirm"}:
                raise ValueError()
        except (ValueError,TypeError):
            return self.json_response(400,fail("Invalid JSON"))
        out=self.server.ops.submit(val.get("action"),val.get("payload",{}),val.get("confirm",False))
        return self.json_response(200,out)
    def do_GET(self):
        if self.path=="/health":
            return self.json_response(200,ok({"status":"ok"}))
        prefix="/download/"
        ident=self.path[len(prefix):] if self.path.startswith(prefix) else ""
        if not BACKUP_ID.fullmatch(ident):
            return self.json_response(404,fail("Unknown backup"))
        try:
            p=ops_backup_checker.resolve_backup(ident)
            fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
            f=os.fdopen(fd,"rb")
            st=os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode) or not 0<st.st_size<=MAX_ARCHIVE:
                f.close()
                raise ValueError()
        except (OSError,ValueError):
            return self.json_response(404,fail("Unknown backup"))
        with f:
            self.send_response(200)
            self.send_header("Content-Type","application/gzip")
            self.send_header("Content-Disposition",f'attachment; filename="{ident}"')
            self.send_header("Content-Length",str(st.st_size))
            self.end_headers()
            while chunk:=f.read(64*1024): self.wfile.write(chunk)

class LocalServer(socketserver.ThreadingMixIn,socketserver.UnixStreamServer):
    daemon_threads=True
    request_queue_size=16
    def __init__(self,path,ops):
        self.ops=ops
        self.slots=threading.BoundedSemaphore(16)
        super().__init__(str(path),Handler)
    def process_request(self,request,address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try: super().process_request(request,address)
        except Exception:
            self.slots.release()
            raise
    def process_request_thread(self,request,address):
        try: super().process_request_thread(request,address)
        finally: self.slots.release()

def main():
    os.umask(0o077)
    if os.geteuid()!=0: raise SystemExit("Service requires root")
    SOCKET.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    if SOCKET.exists():
        if not stat.S_ISSOCK(SOCKET.lstat().st_mode): raise SystemExit("Unexpected socket path")
        SOCKET.unlink()
    ops=Ops()
    with LocalServer(SOCKET,ops) as server:
        SOCKET.chmod(0o600)
        threading.Thread(target=ops.serve_worker,daemon=True).start()
        threading.Thread(target=ops.serve_scheduler,daemon=True).start()
        try: server.serve_forever()
        finally: SOCKET.unlink(missing_ok=True)
if __name__=="__main__": main()
