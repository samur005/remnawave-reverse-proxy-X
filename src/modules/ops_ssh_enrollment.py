"""One-time, admin-approved root SSH enrollment for an existing panel node.

Only the registered node's public IPv4 can be contacted; the operator must
independently verify its Ed25519 host fingerprint BEFORE entering credentials.
The bootstrap password or unencrypted private key is transient memory only:
never written, placed in argv, returned in API results, or logged.
A dedicated root-only key is restricted to the panel's observed egress IP
and may only forward TCP to the node's own API port on loopback (reserve
SSH management tunnel); it is installed idempotently; existing rr targets and host keys aren't replaced.
"""
from __future__ import annotations

import base64
import contextlib
import fcntl
import hashlib
import os
from pathlib import Path
import re
import secrets
import stat
import struct
import subprocess
import tempfile
import time

import ops_bridge as bridge

SUPPORTED = {"ssh.enrollment.status", "ssh.enrollment.inspect", "ssh.enrollment.apply"}
FINGERPRINT = re.compile(r"SHA256:[A-Za-z0-9+/]{43}\Z")
KEY_MARKER = "remnawave-bridge-"
CRED_MAX = 12 * 1024
QUEUE_TTL = 120
SAFE_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C", "LC_ALL": "C"}

class EnrollmentError(Exception):
    """Fixed public diagnostic, never exceptions derived from credential or SSH output."""


def require(condition, message):
    if not condition:
        raise EnrollmentError(message)


def parse_payload(action, payload):
    """Validate before queueing and again at execution. No arbitrary host/command."""
    if not isinstance(payload, dict):
        raise ValueError("Invalid payload")
    fields = {
        "ssh.enrollment.status": {"nodeUuid"},
        "ssh.enrollment.inspect": {"nodeUuid", "port"},
        "ssh.enrollment.apply": {"nodeUuid", "port", "resolvedIpv4", "fingerprint", "method", "credential"},
    }
    if action not in fields or set(payload) != fields[action]:
        raise ValueError("Invalid payload")
    result = {"nodeUuid": bridge.uid(payload["nodeUuid"])}
    if action != "ssh.enrollment.status":
        result["port"] = bridge.portnum(payload["port"])
    if action == "ssh.enrollment.apply":
        ip = bridge.public_ip(payload["resolvedIpv4"])
        fp = payload["fingerprint"]
        method = payload["method"]
        credential = payload["credential"]
        if not ip or not isinstance(fp,str) or not FINGERPRINT.fullmatch(fp):
            raise ValueError("Invalid verified target")
        if method not in ("password", "key") or not isinstance(credential,str) or not credential or "\0" in credential:
            raise ValueError("Invalid credential")
        if len(credential.encode()) > CRED_MAX:
            raise ValueError("Credential too large")
        if method == "password" and ("\n" in credential or "\r" in credential or len(credential.encode()) > 1024):
            raise ValueError("Invalid password")
        if method == "key" and not credential.lstrip().startswith("-----BEGIN "):
            raise ValueError("Invalid private key")
        result.update(resolvedIpv4=ip, fingerprint=fp, method=method, credential=credential)
    return result


def resolved_node(node_uuid):
    node = bridge.Panel().node(node_uuid)
    require(isinstance(node,dict) and node.get("uuid") == node_uuid, "Нода не найдена или изменена.")
    address = node.get("address")
    ip = bridge.resolve_node_address(address)
    return node, ip


def process(argv, *, data=None, timeout=16, extra_env=None):
    """Never expose subprocess stdout/stderr/argv on failure (including secrets)."""
    try:
        out = subprocess.run(argv, input=data, stdin=subprocess.DEVNULL if data is None else None,
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=False,
                             timeout=timeout, env={**SAFE_ENV, **(extra_env or {})})
        return out.returncode, out.stdout if len(out.stdout) <= 64 * 1024 else b""
    except (OSError, subprocess.SubprocessError):
        return 255, b""


def ed_key(blob):
    if not isinstance(blob,str) or not re.fullmatch(r"[A-Za-z0-9+/]+={0,2}",blob):
        raise EnrollmentError("Некорректный ключ Ed25519 сервера.")
    try:
        raw = base64.b64decode(blob,validate=True)
    except ValueError:
        raise EnrollmentError("Некорректный ключ Ed25519 сервера.") from None
    require(len(raw)==51 and raw[:19] == struct.pack("!I",11)+b"ssh-ed25519"+struct.pack("!I",32),
            "Некорректный ключ Ed25519 сервера.")
    return base64.b64encode(raw).decode(), "SHA256:" + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")


def scan_host(ip, port):
    rc, output = process(["ssh-keyscan", "-T", "8", "-p", str(port), "-t", "ed25519", ip], timeout=12)
    require(rc == 0, "SSH-порт недоступен или сервер не предлагает ключ Ed25519.")
    keys=set()
    for line in output.decode("ascii", "ignore").splitlines():
        bits=line.split()
        if len(bits)==3 and bits[0] == host_id(ip,port) and bits[1]=="ssh-ed25519":
            keys.add(ed_key(bits[2]))
    require(len(keys)==1, "Не удалось получить однозначный ключ Ed25519 сервера.")
    return next(iter(keys))


def host_id(ip,port):
    return ip if port==22 else f"[{ip}]:{port}"


def secure_directory(path):
    path.mkdir(mode=0o700,parents=True,exist_ok=True)
    st=path.lstat()
    require(stat.S_ISDIR(st.st_mode) and not path.is_symlink() and st.st_uid==os.geteuid() and not (st.st_mode&0o022),
            "Небезопасный локальный каталог SSH.")


def open_private(path, flags, *, public=False):
    fd=os.open(path,flags|os.O_NOFOLLOW,0o600)
    st=os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid() or st.st_mode & (0o022 if public else 0o077):
        os.close(fd)
        raise EnrollmentError("Небезопасный локальный файл SSH.")
    return fd


def known_file():
    return bridge.RR_DIR/"ssh/known_hosts"


def check_known(ip,port,blob, path):
    """Do not overwrite existing pins (including hashed entries)."""
    require(not path.is_symlink(),"Небезопасный локальный файл known_hosts.")
    if not path.exists():
        return False
    # Match according to OpenSSH itself; do not parse host globs by hand.
    fd=open_private(path,os.O_RDONLY,public=True)
    os.close(fd)
    rc,out=process(["ssh-keygen","-F",host_id(ip,port),"-f",str(path)])
    require(rc in (0,1),"Не удалось проверить сохранённые ключи хоста.")
    found=False
    for line in out.decode("utf-8","replace").splitlines():
        if line.startswith("#"): continue
        parts=line.split()
        if parts and parts[0].startswith("@"):
            raise EnrollmentError("Сохранена особая политика known_hosts; настройте SSH вручную через rr.")
        if len(parts)>=3 and parts[1] == "ssh-ed25519":
            require(ed_key(parts[2])[0] == blob,"Ключ SSH изменился. Не удаляйте старый отпечаток без проверки через rr.")
            found=True
    return found


def save_known(ip,port,blob,path):
    fd=open_private(path,os.O_RDWR|os.O_CREAT|os.O_APPEND,public=True)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX)
        if not check_known(ip,port,blob,path):
            end=os.lseek(fd,0,os.SEEK_END)
            if end:
                os.lseek(fd,-1,os.SEEK_END)
                if os.read(fd,1)!=b"\n": os.write(fd,b"\n")
            os.write(fd,(host_id(ip,port)+" ssh-ed25519 "+blob+"\n").encode())
            os.fsync(fd)
    finally:
        os.close(fd)


def existing_status(node,ip):
    targets=bridge.enrolled_targets(ip,node.get("address"))
    if not targets:
        return {"status":"ok","enrolled":False,"resolvedIpv4":ip}
    if len(targets)!=1:
        return {"status":"error","enrolled":False,"resolvedIpv4":ip,"message":"Найдено несколько SSH-целей. Исправьте их в rr."}
    try:
        remote=bridge.Remote(ip,node.get("address"))
        verified=remote.run("set -eu\n[ \"$(id -u)\" = 0 ]\nprintf 'ok\\n'\n", timeout=12)=="ok"
    except bridge.BridgeError:
        verified=False
    return {"status":"ok" if verified else "error","enrolled":True,"verified":verified,
            "resolvedIpv4":ip,"message":"SSH root проверен." if verified else "Цель уже сохранена, но SSH root не подтверждён. Проверьте rr и сохранённый ключ."}


def inspect(node,ip,port):
    result=existing_status(node,ip)
    if result.get("enrolled") or result["status"]!="ok": return result
    key,fp=scan_host(ip,port)
    check_known(ip,port,key,known_file())
    return {"status":"ok","enrolled":False,"resolvedIpv4":ip,"port":port,"fingerprint":fp,"algorithm":"ssh-ed25519"}


def ssh_argv(ip, port, known):
    return ["ssh","-F","/dev/null","-T","-p",str(port),"-o","ConnectTimeout=8",
            "-o","StrictHostKeyChecking=yes","-o","UserKnownHostsFile="+str(known),
            "-o","GlobalKnownHostsFile=/dev/null","-o","HostKeyAlgorithms=ssh-ed25519",
            "-o","UpdateHostKeys=no","-o","ClearAllForwardings=yes","-o","IdentitiesOnly=yes"]


def key_options(key):
    return ["-i",str(key),"-o","BatchMode=yes","-o","PreferredAuthentications=publickey",
            "-o","PasswordAuthentication=no","-o","KbdInteractiveAuthentication=no"]


@contextlib.contextmanager
def credentials(method,credential,folder):
    """The password is transient child process environment, never command args.
    A private key is held in an anonymous Linux memfd (mode 0600), not a file."""
    if method=="password":
        ask=folder/"askpass"
        fd=os.open(ask,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o700)
        with os.fdopen(fd,"w") as f: f.write("#!/bin/sh\nprintf '%s\\n' \"$RWX_BOOTSTRAP_PASSWORD\"\n")
        yield (["-o","BatchMode=no","-o","PreferredAuthentications=password",
                "-o","PubkeyAuthentication=no","-o","KbdInteractiveAuthentication=no",
                "-o","NumberOfPasswordPrompts=1"],
               {"SSH_ASKPASS":str(ask),"SSH_ASKPASS_REQUIRE":"force","DISPLAY":"rwx",
                "RWX_BOOTSTRAP_PASSWORD":credential})
    else:
        require(hasattr(os,"memfd_create"),"Система не поддерживает безопасный временный ключ. Используйте пароль или rr.")
        fd=os.memfd_create("rwx-ssh-credential",os.MFD_CLOEXEC)
        try:
            os.fchmod(fd,0o600)
            content=credential.replace("\r\n","\n").rstrip("\n").encode()+b"\n"
            os.write(fd,content)
            os.lseek(fd,0,os.SEEK_SET)
            # ssh closes inherited fds; refer to the still-open parent fd.
            yield key_options(f"/proc/{os.getpid()}/fd/{fd}"),{}
        finally:
            os.close(fd)


def run_script(ip,port,known,options,script,env=None):
    return process(ssh_argv(ip,port,known)+options+["root@"+ip,"sh -s"],data=script.encode(),
                   timeout=25,extra_env=env)


DEFAULT_NODE_API_PORT = 2222


def node_api_port(node):
    """The node's API port (as used by the management tunnel); default 2222."""
    value = node.get("port") if isinstance(node, dict) else None
    if value is None:
        return DEFAULT_NODE_API_PORT
    try:
        return bridge.portnum(value)
    except ValueError:
        raise EnrollmentError("Некорректный порт API ноды; подключение не выполнено.") from None


def install_script(pub, marker, api_port=DEFAULT_NODE_API_PORT):
    # pub and marker are generated/validated locally and not request fields.
    require(re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/=]+ "+re.escape(marker),pub),"Некорректный служебный ключ.")
    require(type(api_port) is int and 1 <= api_port <= 65535,"Некорректный порт API ноды.")
    return '''set -eu
[ "$(id -u)" = 0 ]
umask 077
set -f
set -- $SSH_CONNECTION
src=$1
case "$src" in *[!0-9.]*|'') exit 1;; esac
dir=/root/.ssh
[ ! -L "$dir" ]
[ -d "$dir" ] || mkdir -m 700 "$dir"
[ -d "$dir" ]
[ "$(stat -c %u "$dir")" = 0 ]
[ $((0$(stat -c %a "$dir") & 022)) -eq 0 ]
file=$dir/authorized_keys
[ ! -L "$file" ]
[ -e "$file" ] || : > "$file"
[ -f "$file" ] && [ "$(stat -c %u "$file")" = 0 ]
[ $((0$(stat -c %a "$file") & 022)) -eq 0 ]
[ ! -L "$dir/.rwx-bridge-enrollment.lock" ]
exec 9>"$dir/.rwx-bridge-enrollment.lock"
flock -x 9
line='restrict,port-forwarding,permitopen="127.0.0.1:'''+str(api_port)+'''",from="'$src'" '''+pub+''''
if ! grep -Fxq -- "$line" "$file"; then
    backup="$file.rwx-backup.'''+marker+'''"
    [ ! -e "$backup" ] && [ ! -L "$backup" ]
    cp -p -- "$file" "$backup"
# Drop an older line of this same dedicated key (e.g. without permitopen)
# so it cannot shadow the new options; other keys are kept unchanged.
tmp=$(mktemp "$dir/.rwx-key-install.XXXXXX")
trap 'rm -f -- "$tmp"' EXIT HUP INT TERM
awk -v key='''+"'"+pub+"'"+''' 'substr($0,length($0)-length(key),1)==" " && substr($0,length($0)-length(key)+1)==key { next } { print }' "$file" > "$tmp"
chmod --reference="$file" "$tmp"
mv -f -- "$tmp" "$file"
trap - EXIT HUP INT TERM
    if [ -s "$file" ] && [ -n "$(tail -c 1 "$file")" ]; then printf '\\n' >> "$file"; fi
    printf '%s\\n' "$line" >> "$file"
fi
printf 'RWX_KEY_INSTALLED\\n'
'''


def remove_script(pub, marker):
    require(re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/=]+ "+re.escape(marker),pub),"Некорректный служебный ключ.")
    return '''set -eu
[ "$(id -u)" = 0 ]
umask 077
dir=/root/.ssh
file=$dir/authorized_keys
[ ! -L "$dir" ] && [ ! -L "$file" ]
[ -f "$file" ] && [ "$(stat -c %u "$file")" = 0 ]
[ $((0$(stat -c %a "$file") & 022)) -eq 0 ]
[ ! -L "$dir/.rwx-bridge-enrollment.lock" ]
exec 9>"$dir/.rwx-bridge-enrollment.lock"
flock -x 9
tmp=$(mktemp "$dir/.rwx-key-rollback.XXXXXX")
trap 'rm -f -- "$tmp"' EXIT HUP INT TERM
awk -v key='''+"'"+pub+"'"+''' 'substr($0,length($0)-length(key),1)==" " && substr($0,length($0)-length(key)+1)==key { next } { print }' "$file" > "$tmp"
chmod --reference="$file" "$tmp"
mv -f -- "$tmp" "$file"
printf 'RWX_KEY_REMOVED\\n'
'''


def persist_target(node,ip,port,key):
    directory=bridge.RR_DIR/"remote-exec"
    secure_directory(directory)
    require(not bridge.enrolled_targets(ip,node.get("address")),"SSH-цель уже существует; она не будет заменена.")
    path=directory/(ip+"_"+str(port)+".target")
    label=bridge.label(node.get("name"),32).replace("\\","")
    target=f"host={ip}\nport={port}\nuser=root\nkey={key}\nlabel={label}\n"
    panel_address=bridge.fqdn(node.get("address"))
    if panel_address:
        # Keep rr's panel-domain lookups compatible while the SSH transport
        # itself uses the numeric, independently pinned IPv4 target.
        target+=f"panel_address={panel_address}\n"
    tmp=directory/(".new-"+secrets.token_hex(16))
    try:
        fd=open_private(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL)
        with os.fdopen(fd,"w") as f:
            f.write(target)
            f.flush()
            os.fsync(f.fileno())
        # Never overwrite rr's existing target, including concurrent creation.
        os.link(tmp,path,follow_symlinks=False)
        if len(bridge.enrolled_targets(ip,node.get("address"))) != 1:
            if path.exists() and path.stat().st_ino==tmp.stat().st_ino:
                path.unlink()
            raise EnrollmentError("Одновременно появилась другая SSH-цель. Новая регистрация отменена.")
        # Link is the commit point. A subsequent directory fsync failure is
        # not treated as rollback: deleting an installed key with a visible
        # target would leave an invalid rr record.
        try:
            fd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY)
            try: os.fsync(fd)
            finally: os.close(fd)
        except OSError: pass
    finally:
        tmp.unlink(missing_ok=True)


def apply(node,ip,args):
    port=args["port"]
    api_port=node_api_port(node)
    require(ip==args["resolvedIpv4"],"IP ноды изменился. Повторите проверку отпечатка; подключение не выполнено.")
    result=existing_status(node,ip)
    if result.get("enrolled") or result["status"]!="ok": return result
    blob,fp=scan_host(ip,port)
    require(fp==args["fingerprint"],"Отпечаток SSH не совпадает. Пароль/ключ не отправлен на ноду.")
    secure_directory(bridge.RR_DIR)
    sshdir=bridge.RR_DIR/"ssh"
    secure_directory(sshdir)
    known=known_file()
    check_known(ip,port,blob,known)
    target_lock=sshdir/".rwx-bridge-enroll.lock"
    lockfd=open_private(target_lock,os.O_WRONLY|os.O_CREAT)
    try:
        fcntl.flock(lockfd,fcntl.LOCK_EX)
        require(not bridge.enrolled_targets(ip,node.get("address")),"SSH-цель уже существует; она не будет заменена.")
        check_known(ip,port,blob,known)
        marker=KEY_MARKER+secrets.token_hex(12)
        key=sshdir/marker
        require(not key.exists() and not key.is_symlink() and not Path(str(key)+".pub").exists(),"Конфликт имени служебного ключа.")
        # All scratch contents contain only our generated dedicated key or public
        # host pin/askpass program. The operator's key is anonymous memory only.
        with tempfile.TemporaryDirectory(prefix=".rwx-enroll-",dir=sshdir) as folder_name:
            folder=Path(folder_name)
            temp_known=folder/"known_hosts"
            fd=open_private(temp_known,os.O_WRONLY|os.O_CREAT|os.O_EXCL)
            with os.fdopen(fd,"w") as f: f.write(host_id(ip,port)+" ssh-ed25519 "+blob+"\n")
            committed=False
            attempted=False
            try:
                rc,_=process(["ssh-keygen","-q","-t","ed25519","-N","","-C",marker,"-f",str(key)])
                require(rc==0,"Не удалось создать служебный SSH-ключ.")
                os.chmod(key,0o600)
                public_file=Path(str(key)+".pub")
                os.chmod(public_file,0o600)
                pub=public_file.read_text().strip()
                bits=pub.split()
                require(len(bits)==3 and bits[0]=="ssh-ed25519" and bits[2]==marker,"Некорректный созданный ключ.")
                ed_key(bits[1])
                with credentials(args["method"],args["credential"],folder) as (auth,env):
                    try:
                        # Reconfirm the panel address immediately before root SSH.
                        _,current=resolved_node(args["nodeUuid"])
                        require(current==ip,"IP ноды изменился; повторите проверку.")
                        attempted=True
                        rc,out=run_script(ip,port,temp_known,auth,install_script(pub,marker,api_port),env)
                        require(rc==0 and out.strip()==b"RWX_KEY_INSTALLED","Не удалось установить ключ: проверьте доступ root и пароль/ключ SSH.")
                        rc,out=run_script(ip,port,temp_known,key_options(key),"set -eu\n[ \"$(id -u)\" = 0 ]\nprintf 'ok\\n'\n")
                        require(rc==0 and out.strip()==b"ok","Служебный ключ не прошёл проверку root.")
                        save_known(ip,port,blob,known)
                        persist_target(node,ip,port,key)
                        committed=True
                    except Exception as e:
                        if attempted:
                            # Roll back solely our new public key, never restore
                            # the entire backup (someone may have added another).
                            rc,out=run_script(ip,port,temp_known,auth,remove_script(pub,marker),env)
                            if rc!=0 or out.strip()!=b"RWX_KEY_REMOVED":
                                raise EnrollmentError("Доступ не подтверждён. Удалите строку "+marker+" из authorized_keys, если она появилась. Локальный служебный ключ удалён.") from None
                        if isinstance(e,EnrollmentError): raise
                        raise EnrollmentError("Не удалось сохранить SSH-цель; служебный ключ убран.") from None
                return {"status":"ok","enrolled":True,"verified":True,"resolvedIpv4":ip,"port":port,"fingerprint":fp}
            finally:
                if not committed:
                    key.unlink(missing_ok=True)
                    Path(str(key)+".pub").unlink(missing_ok=True)
    finally:
        os.close(lockfd)


def dispatch(action,payload):
    # Queue metadata is internal and never in public payload/result.
    try:
        received=payload.pop("_receivedAt",None)
        args=parse_payload(action,payload)
        if action=="ssh.enrollment.apply":
            require(isinstance(received,float) and time.monotonic()-received<=QUEUE_TTL,
                    "Запрос просрочен; повторите проверку и ввод SSH данных.")
        node,ip=resolved_node(args["nodeUuid"])
        if action=="ssh.enrollment.status": return existing_status(node,ip)
        if action=="ssh.enrollment.inspect": return inspect(node,ip,args["port"])
        return apply(node,ip,args)
    except EnrollmentError as e:
        return {"status":"error","message":str(e)}
    except bridge.BridgeError as e:
        return {"status":"error","message":str(e)}
    except (OSError,ValueError,TypeError):
        return {"status":"error","message":"Не удалось настроить SSH. Проверьте ноду и сервис панели."}
    finally:
        if action=="ssh.enrollment.apply":
            payload.pop("credential",None)
