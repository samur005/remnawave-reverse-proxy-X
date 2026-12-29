"""Private, opt-in Telegram backup delivery and Telegram-only ephemeral SOCKS5.

No action changes host VPN routes or opens a public listening socket. SSH mode
uses a fixed TLS TCP relay over the enrolled root key: forwarding permissions
remain restricted, and the node never receives bot credentials in clear text.
"""
from __future__ import annotations

import contextlib
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import select
import shlex
import shutil
import socket
import stat
import subprocess
import tempfile
import threading
import time

import ops_backup_checker as backup
import ops_bridge as bridge

STATE_DIR = Path("/var/lib/remnawave-maintenance/telegram-backup")
TOKEN = re.compile(r"[0-9]{5,16}:[A-Za-z0-9_-]{20,100}\Z")
CHAT = re.compile(r"-?[1-9][0-9]{0,18}\Z")
AGE = re.compile(r"age1[023456789acdefghjklmnpqrstuvwxyz]{58}\Z")
INTERVALS = (6,12,24,48,168)
MAX_UPLOAD = 48 * 1024 * 1024
HOST = "api.telegram.org"
SUPPORTED = frozenset({
    "telegram.status", "telegram.configure", "telegram.test", "telegram.send", "telegram.age.install",
    "telegram.proxy.save", "telegram.proxy.start", "telegram.proxy.stop", "telegram.proxy.remove",
    "telegram.proxy.test"
})
MUTATING = SUPPORTED - {"telegram.status"}
DEFAULT_PROXY = {"mode":"direct","enabled":False,"host":"","port":1080,"username":"","password":"","nodeUuid":""}
DEFAULT = {"token":"","chatId":"","recipient":"","intervalHours":24,"scheduleEnabled":False,
           "nextAt":None,"verified":False,"lastResult":None,"lastAt":None,"proxy":DEFAULT_PROXY,
           "encryptionEnabled":False,"plaintextAcknowledged":False}
ENV = {"PATH":"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin","LANG":"C","HOME":"/root"}


def require(ok, message="Некорректная или неподдерживаемая настройка."):
    if not ok: raise ValueError(message)


def safe_dir():
    STATE_DIR.mkdir(mode=0o700,parents=True,exist_ok=True)
    s=STATE_DIR.lstat()
    require(stat.S_ISDIR(s.st_mode) and s.st_uid==os.geteuid() and not s.st_mode&0o077)


def load():
    safe_dir()
    path=STATE_DIR/"config.json"
    if not path.exists() and not path.is_symlink():
        return {**DEFAULT,"proxy":dict(DEFAULT_PROXY)}
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        require(stat.S_ISREG(s.st_mode) and s.st_uid==os.geteuid() and not s.st_mode&0o077 and s.st_size<16384)
        item=json.load(f)
    # Existing releases only allowed encrypted exports. Never silently downgrade them.
    if isinstance(item,dict) and set(item)==set(DEFAULT)-{"encryptionEnabled","plaintextAcknowledged"}:
        item.update(encryptionEnabled=True,plaintextAcknowledged=False)
    require(isinstance(item,dict) and set(item)==set(DEFAULT) and isinstance(item["proxy"],dict) and set(item["proxy"])==set(DEFAULT_PROXY))
    validate_config(item, allow_blank=True)
    validate_proxy(item["proxy"], persisted=True)
    require(type(item["verified"]) is bool and type(item["proxy"]["enabled"]) is bool)
    require(item["nextAt"] is None or type(item["nextAt"]) is int and item["nextAt"]>=0)
    return item


def save(item):
    safe_dir()
    bridge.write_state(STATE_DIR/"config.json",item)


def validate_config(c,allow_blank=False):
    require(type(c["encryptionEnabled"]) is bool and type(c["plaintextAcknowledged"]) is bool)
    for k,pattern in (("token",TOKEN),("chatId",CHAT)):
        require(isinstance(c[k],str) and (bool(pattern.fullmatch(c[k])) or allow_blank and c[k]==""))
    require(isinstance(c["recipient"],str) and (bool(AGE.fullmatch(c["recipient"])) or
            (not c["encryptionEnabled"] or allow_blank) and c["recipient"]==""))
    if c["encryptionEnabled"]:
        require(not c["plaintextAcknowledged"])
    else:
        require(c["plaintextAcknowledged"] or allow_blank and not c["token"] and not c["chatId"],
                "Подтвердите риск отправки архива без шифрования.")
    require(type(c["intervalHours"]) is int and c["intervalHours"] in INTERVALS and type(c["scheduleEnabled"]) is bool)


def validate_proxy(p,persisted=False):
    require(p["mode"] in ("direct","external","ssh"))
    require(type(p["port"]) is int and 1<=p["port"]<=65535)
    for k in ("host","username","password","nodeUuid"):
        require(isinstance(p[k],str) and len(p[k].encode())<=255 and not any(ord(ch)<32 or ord(ch)==127 for ch in p[k]))
    if p["mode"]=="external":
        try: ip=ipaddress.ip_address(p["host"])
        except ValueError: raise ValueError("Укажите IPv4 SOCKS5-прокси.") from None
        require(isinstance(ip,ipaddress.IPv4Address) and (ip.is_global or str(ip)=="127.0.0.1") and not ip.is_multicast)
        require(not p["nodeUuid"] and ":" not in p["username"] and (bool(p["username"])==bool(p["password"])))
    elif p["mode"]=="ssh":
        bridge.uid(p["nodeUuid"])
        require(not p["host"] and not p["username"] and not p["password"])
    else:
        require(not any(p[k] for k in ("host","username","password","nodeUuid")))


def public_state(c):
    p=c["proxy"]
    return {"status":"ok","tokenConfigured":bool(c["token"]),"chatId":c["chatId"],"recipient":c["recipient"],
            "intervalHours":c["intervalHours"],"scheduleEnabled":c["scheduleEnabled"],"nextAt":c["nextAt"],
            "verified":c["verified"],"lastResult":c["lastResult"],"lastAt":c["lastAt"],
            "ageInstalled":bool(shutil.which("age")),"encryptionEnabled":c["encryptionEnabled"],
            "plaintextAcknowledged":c["plaintextAcknowledged"],
            "proxy":{k:p[k] for k in ("mode","enabled","host","port","username","nodeUuid")} | {"passwordConfigured":bool(p["password"])}}


def node_remote(ident):
    row=bridge.Panel().node(bridge.uid(ident))
    require(isinstance(row,dict) and row.get("uuid")==ident and not row.get("isDisabled") and not row.get("proxyUrl"))
    address=bridge.resolve_node_address(row.get("address"))
    # Remote checks enrolled target and pinned host keys. Explicit SSH options
    # below also disable forwarding, agent, local ssh configuration and TTY.
    r=bridge.Remote(address,row["address"])
    require("-F" in r.argv and "HostKeyAlgorithms=ssh-ed25519" in r.argv,"Требуется заново подтвердить SSH-ключ через панель.")
    return r.argv[:-1]+["-F","/dev/null","-T","-o","ForwardAgent=no","-o","ClearAllForwardings=yes","-o","ServerAliveInterval=10","-o","ServerAliveCountMax=2",r.argv[-1]]


# The only executable remote operation. No input controls DNS name, port, or code.
REMOTE_CODE = r"""
import os,socket,select,sys,time
s=socket.create_connection(('api.telegram.org',443),timeout=10)
s.settimeout(35)
os.write(1,b'\0')
end=time.monotonic()+210
openin=True
while time.monotonic()<end:
    readable=select.select(([0] if openin else [])+[s],[],[],min(35,max(0,end-time.monotonic())))[0]
    if not readable: break
    if 0 in readable:
        data=os.read(0,65536)
        if data: s.sendall(data)
        else:
            openin=False
            try:s.shutdown(socket.SHUT_WR)
            except OSError:pass
    if s in readable:
        data=s.recv(65536)
        if not data:break
        view=memoryview(data)
        while view:view=view[os.write(1,view):]
s.close()
"""


def recvn(sock,n):
    value=b""
    while len(value)<n:
        part=sock.recv(n-len(value))
        if not part:raise OSError("closed")
        value+=part
    return value


class SocksRelay:
    """One-use authenticated SOCKS5 listener on a random loopback port."""
    def __init__(self,argv):
        self.argv=argv
        self.user=secrets.token_hex(16)
        self.password=secrets.token_hex(24)
        self.listener=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
        self.listener.bind(("127.0.0.1",0)); self.listener.listen(1); self.listener.settimeout(30)
        self.port=self.listener.getsockname()[1]
        self.proc=None
        self.conn=None
        self.stop=threading.Event()
        self.thread=threading.Thread(target=self.worker,daemon=True)
    def __enter__(self):
        self.thread.start()
        return (f"socks5h://127.0.0.1:{self.port}",self.user,self.password)
    def worker(self):
        try:
            self.conn,_=self.listener.accept()
            with self.conn as sock:
                sock.settimeout(35)
                ver,n=recvn(sock,2); require(ver==5 and n>0 and b"\x02" in recvn(sock,n))
                sock.sendall(b"\x05\x02")
                ver,n=recvn(sock,2); require(ver==1)
                user=recvn(sock,n); n=recvn(sock,1)[0]; pw=recvn(sock,n)
                require(hmac.compare_digest(user,self.user.encode()) and hmac.compare_digest(pw,self.password.encode()))
                sock.sendall(b"\x01\x00")
                require(recvn(sock,4)==b"\x05\x01\x00\x03")
                require(recvn(sock,recvn(sock,1)[0]).lower()==HOST.encode() and recvn(sock,2)==b"\x01\xbb")
                if self.stop.is_set(): return
                self.proc=subprocess.Popen(self.argv+["exec python3 -c "+shlex.quote(REMOTE_CODE)],
                    stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,bufsize=0,env=ENV)
                require(select.select([self.proc.stdout],[],[],15)[0] and self.proc.stdout.read(1)==b"\x00")
                sock.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
                end=time.monotonic()+195
                while not self.stop.is_set() and time.monotonic()<end:
                    rs=select.select([sock,self.proc.stdout],[],[],2)[0]
                    if sock in rs:
                        data=sock.recv(65536)
                        if not data:break
                        view=memoryview(data)
                        while view:
                            view=view[os.write(self.proc.stdin.fileno(),view):]
                    if self.proc.stdout in rs:
                        data=os.read(self.proc.stdout.fileno(),65536)
                        if not data:break
                        sock.sendall(data)
        except (OSError,ValueError,TypeError,subprocess.SubprocessError): pass
        finally:
            self.cleanup()
    def cleanup(self):
        if self.proc:
            try:
                self.proc.terminate()
                self.proc.wait(timeout=2)
            except (OSError,subprocess.TimeoutExpired):
                try:self.proc.kill();self.proc.wait(timeout=2)
                except (OSError,subprocess.TimeoutExpired):pass
            for f in (self.proc.stdin,self.proc.stdout):
                if f:
                    try:f.close()
                    except OSError:pass
    def __exit__(self,*_):
        self.stop.set()
        try:self.listener.close()
        except OSError:pass
        if self.conn:
            try:self.conn.shutdown(socket.SHUT_RDWR)
            except OSError:pass
        self.cleanup();self.thread.join(timeout=3)


@contextlib.contextmanager
def proxy(p):
    if p["mode"]=="direct":
        yield ("","","");return
    require(p["enabled"],"Прокси остановлен. Запустите его или выберите прямое подключение.")
    if p["mode"]=="external":
        yield (f"socks5h://{p['host']}:{p['port']}",p["username"],p["password"]);return
    with SocksRelay(node_remote(p["nodeUuid"])) as relay:
        yield relay


def curl_value(s):
    # curl config double-quoted fields: only the fixed labels and escaped
    # values are written into stdin, never args, logs, or the environment.
    return '"' + str(s).replace("\\","\\\\").replace('"','\\"').replace("\n","\\n").replace("\r","\\r") + '"'


def request(p, url, fields=None, method=None, connection_test=False):
    require(shutil.which("curl"),"curl не установлен.")
    require(url.startswith("https://"+HOST+"/"))
    with proxy(p) as (endpoint,user,pw):
        config=["url = "+curl_value(url),"proxy = "+curl_value(endpoint),"noproxy = "+curl_value(""),
                 'proto = "=https"',"connect-timeout = 12","max-time = 180","max-filesize = 65536","silent","show-error"]
        if user:config.append("proxy-user = "+curl_value(user+":"+pw))
        if connection_test:
            config+=["head","output = "+curl_value("/dev/null"),'write-out = "%{http_code}"']
        else:
            require(method in ("sendMessage","sendDocument"))
            for k,v in (fields or {}).items():
                config.append(("form" if k=="document" else "form-string")+" = "+curl_value(k+"="+v))
        try:
            res=subprocess.run(["curl","--disable","--config","-"],input=("\n".join(config)+"\n").encode(),
                  stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=185,check=False,env=ENV)
            require(res.returncode==0 and len(res.stdout)<=65536,"Не удалось подключиться к Telegram.")
            if connection_test:
                require(re.fullmatch(rb"[234][0-9]{2}",res.stdout) and res.stdout!=b"407","Telegram недоступен через этот маршрут.")
                return {}
            answer=json.loads(res.stdout)
            require(isinstance(answer,dict) and answer.get("ok") is True and isinstance(answer.get("result"),dict),"Telegram отклонил запрос.")
            return answer["result"]
        except (subprocess.SubprocessError,OSError,json.JSONDecodeError):
            raise ValueError("Не удалось подключиться к Telegram.") from None


def call(c,method,fields):
    result=request(c["proxy"],f"https://{HOST}/bot{c['token']}/{method}",{"chat_id":c["chatId"],**fields},method)
    require(str((result.get("chat") or {}).get("id"))==c["chatId"] and type(result.get("message_id")) is int,
            "Telegram не подтвердил точного получателя.")
    return result


def verify_recipient(recipient):
    # The age CLI checks the full Bech32 checksum and public key type.
    try:
        r=subprocess.run(["age","--encrypt","--recipient",recipient],input=b"rwx test",stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL,timeout=8,check=False,env=ENV)
    except (OSError,subprocess.SubprocessError):raise ValueError("Шифрование age недоступно.") from None
    require(r.returncode==0,"Публичный ключ age недействителен.")


def require_ready(c,verified=True):
    validate_config(c)
    if c["encryptionEnabled"]:
        require(shutil.which("age"),"Установите age для шифрования архива.")
        verify_recipient(c["recipient"])
    require(not verified or c["verified"],"Сначала отправьте и проверьте тестовое сообщение.")
    require(c["proxy"]["mode"]=="direct" or c["proxy"]["enabled"],"Прокси остановлен.")


def send_archive(c,ident):
    require_ready(c)
    entry=backup._metadata(ident)
    source=backup.resolve_backup(ident)
    require(entry["sizeBytes"]<MAX_UPLOAD-4096,"Архив слишком большой для Telegram Bot API (48 МиБ).")
    # Open with O_NOFOLLOW; hash the opened file and recheck metadata, do not
    # depend solely on pathname or stale metadata before age reads from stdin.
    fd=os.open(source,os.O_RDONLY|os.O_NOFOLLOW)
    with os.fdopen(fd,"rb") as plain:
        s=os.fstat(plain.fileno())
        require(stat.S_ISREG(s.st_mode) and s.st_uid==os.geteuid() and not s.st_mode&0o077 and s.st_size==entry["sizeBytes"])
        require(hashlib.file_digest(plain,"sha256").hexdigest()==entry["sha256"],"Контрольная сумма бэкапа неверна.")
        plain.seek(0)
        with tempfile.TemporaryDirectory(prefix="rwx-tg-",dir=STATE_DIR) as tmp:
            encrypted=c["encryptionEnabled"]
            filename=ident+(".age" if encrypted else "")
            out=Path(tmp)/filename
            with os.fdopen(os.open(out,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600),"wb") as destination:
                if encrypted:
                    try:res=subprocess.run(["age","--encrypt","--recipient",c["recipient"]],stdin=plain,stdout=destination,stderr=subprocess.DEVNULL,timeout=90,check=False,env=ENV)
                    except (OSError,subprocess.SubprocessError):raise ValueError("Не удалось зашифровать архив.") from None
                    require(res.returncode==0,"Шифрование age не удалось.")
                else:
                    # A separate, explicitly authorised mode; never fall back from age failures.
                    # Copy the already verified file descriptor, not a mutable pathname.
                    left=entry["sizeBytes"]
                    while left:
                        chunk=plain.read(min(left,1024*1024))
                        require(bool(chunk),"Архив изменился во время чтения.")
                        destination.write(chunk);left-=len(chunk)
                    require(not plain.read(1),"Архив изменился во время чтения.")
            require(0<out.stat().st_size<=MAX_UPLOAD,"Файл превышает лимит Telegram.")
            with out.open("rb") as f:
                if encrypted:require(f.read(len(b"age-encryption.org/v1"))==b"age-encryption.org/v1")
                else:require(out.stat().st_size==entry["sizeBytes"] and hashlib.file_digest(f,"sha256").hexdigest()==entry["sha256"],"Архив изменился во время чтения.")
            receipt=call(c,"sendDocument",{"document":"@"+str(out)+";type=application/octet-stream;filename="+filename,
                "caption":"Зашифрованный резервный архив Remnawave X" if encrypted else "Резервный архив Remnawave X (без шифрования)","protect_content":"true"})
            doc=receipt.get("document")
            require(isinstance(doc,dict) and doc.get("file_name")==filename and
                    type(doc.get("file_size")) is int and doc["file_size"]==out.stat().st_size,
                    "Telegram не подтвердил имя и размер файла.")
    return {"status":"ok","backupId":ident,"encrypted":c["encryptionEnabled"]}


def fresh_send(c,ident=None):
    require_ready(c)
    if ident is None:
        r=backup.dispatch("backup.create",{})
        require(r.get("status")=="ok" and r.get("pgRestoreList") is True,"Резервная копия не прошла проверку.")
        ident=(r.get("backup") or {}).get("id")
    return send_archive(c,ident)


def set_result(c, result):
    c["lastResult"]=result
    c["lastAt"]=int(time.time())
    save(c)


def due(now=None):
    try:
        c=load()
        return c["scheduleEnabled"] and c["verified"] and type(c["nextAt"]) is int and c["nextAt"]<=int(time.time() if now is None else now)
    except (OSError,ValueError,TypeError):return False


def scheduled():
    c=load()
    now=int(time.time())
    if not c["scheduleEnabled"] or not c["verified"] or type(c["nextAt"]) is not int or c["nextAt"]>now:return {"status":"skipped"}
    # Persist the next run BEFORE any network action. Do not retry unknown
    # Telegram deliveries on restart; save the local backup regardless.
    c["nextAt"]=now+c["intervalHours"]*3600;save(c)
    try:r=fresh_send(c);set_result(c,"ok");return r
    except Exception:set_result(c,"error");return {"status":"error"}


def reset_verification(c):
    c["verified"]=False;c["scheduleEnabled"]=False;c["nextAt"]=None


def dispatch(action,payload):
    require(action in SUPPORTED and isinstance(payload,dict))
    c=load()
    if action=="telegram.status":
        require(not payload);return public_state(c)
    if action=="telegram.configure":
        legacy={"token","chatId","recipient","intervalHours","scheduleEnabled"}
        require(set(payload) in (legacy,legacy|{"encryptionEnabled","plaintextAcknowledged"}))
        # Legacy clients always require age. A newer client must explicitly request plaintext.
        if set(payload)==legacy:payload={**payload,"encryptionEnabled":True,"plaintextAcknowledged":False}
        t=payload["token"] if payload["token"] is not None else c["token"]
        new={**c,**payload,"token":t}
        validate_config(new)
        if new["encryptionEnabled"] and shutil.which("age"):verify_recipient(new["recipient"])
        changed=any(new[k]!=c[k] for k in ("token","chatId","recipient","encryptionEnabled","plaintextAcknowledged"))
        if changed:
            require(not new["scheduleEnabled"],"После смены получателя сначала выполните тест.")
            reset_verification(new)
        if new["scheduleEnabled"]:
            require_ready(new);new["nextAt"]=int(time.time())+new["intervalHours"]*3600
        else:new["nextAt"]=None
        save(new);return public_state(new)
    if action=="telegram.age.install":
        require(not payload)
        if shutil.which("age"):return public_state(c)
        require(Path("/usr/bin/apt-get").is_file() and Path("/etc/debian_version").is_file(),"Поддерживаются только Debian/Ubuntu; установите age вручную.")
        try:
            args=["/usr/bin/apt-get","--no-install-recommends","--no-remove","--no-upgrade","install","age"]
            env={**ENV,"DEBIAN_FRONTEND":"noninteractive"}
            # Refuse a package solve that upgrades/removes anything already
            # installed, rather than doing those changes as a side effect.
            plan=subprocess.run([args[0],"-s",*args[1:]],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
               stderr=subprocess.DEVNULL,timeout=35,check=False,env=env)
            require(plan.returncode==0 and len(plan.stdout)<65536,"Не удалось проверить план apt.")
            require(not re.search(rb"(?m)^(?:Remv|Purg) |^Inst [^ ]+ \[",plan.stdout),
                    "Установка age требует обновления/удаления существующих пакетов; выполните вручную.")
            r=subprocess.run([args[0],"-y",*args[1:]],
               stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=180,
               check=False,env=env)
            require(r.returncode==0 and shutil.which("age"),"Не удалось установить age; проверьте apt.")
        except (OSError,subprocess.SubprocessError):raise ValueError("Не удалось установить age.") from None
        return public_state(c)
    if action=="telegram.proxy.save":
        require(set(payload)=={"mode","host","port","username","password","nodeUuid"})
        old=c["proxy"]
        keep=all(payload[k]==old[k] for k in ("mode","host","port","username","nodeUuid"))
        pw=payload["password"] if payload["password"] is not None else old["password"] if keep else ""
        p={**payload,"password":pw,"enabled":False}
        validate_proxy(p)
        if p["mode"]=="ssh":node_remote(p["nodeUuid"]) # validate enrollment only
        c["proxy"]=p;reset_verification(c);save(c);return public_state(c)
    if action in ("telegram.proxy.start","telegram.proxy.stop","telegram.proxy.remove","telegram.proxy.test"):
        require(not payload)
        p=c["proxy"]
        if action=="telegram.proxy.start":
            require(p["mode"]!="direct")
            if p["mode"]=="ssh":node_remote(p["nodeUuid"])
            candidate={**p,"enabled":True}
            request(candidate,"https://"+HOST+"/",connection_test=True)
            c["proxy"]=candidate
        elif action=="telegram.proxy.stop":p["enabled"]=False
        elif action=="telegram.proxy.remove":c["proxy"]=dict(DEFAULT_PROXY)
        else:
            request(p,"https://"+HOST+"/",connection_test=True)
            return {"status":"ok","reachable":True}
        reset_verification(c);save(c);return public_state(c)
    if action=="telegram.test":
        require(not payload);require_ready(c,verified=False)
        call(c,"sendMessage",{"text":"Remnawave X: тест уведомлений резервного копирования. Данные не отправляются.","protect_content":"true"})
        c["verified"]=True;save(c);return public_state(c)
    if action=="telegram.send":
        require(set(payload)=={"backupId"} and (payload["backupId"] is None or isinstance(payload["backupId"],str) and backup.ID_RE.fullmatch(payload["backupId"])))
        try:r=fresh_send(c,payload["backupId"]);set_result(c,"ok");return r
        except Exception:set_result(c,"error");raise
    raise ValueError("Unsupported action")
