"""Gated fixed-origin custom NetBird side-by-side runtime.

Not a released installer artifact. Only internal wizard code may invoke the
renderers. Public payloads never supply paths, service names, scripts or URLs.
"""
from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import re
import shlex
from urllib.parse import urlsplit

CLIENT_SHA256 = '849016d34b85a1989fd3afcb26911b0ca8e6a54b08acd340f56458f61d619e86'
CLIENT_SOURCE = '5412ed40e27b86ed111447a6a50dabe74169cce3'
CLIENT_UPSTREAM = 'dbbf6a730b75af45b6b62b0805b5ed6b14f14048'
CLIENT_ARTIFACT_RELEASE_VERIFIED = False
VERSION = '0.86.1'
OP = re.compile(r'[a-f0-9]{32}\Z')


@dataclass(frozen=True)
class RuntimePaths:
    marker: str = '/var/lib/remnawave-netbird-wizard/install-v1'
    fixed: str = '/var/lib/remnawave-netbird-wizard/fixed-origin-v1'
    artifact: str = '/var/lib/remnawave-netbird-wizard-artifacts/netbird-rwx-0.86.1-amd64'
    stock: str = '/usr/bin/netbird'
    socket: str = '/var/run/netbird.sock'
    service: str = 'netbird.service'
    dropin: str = '/etc/systemd/system/netbird.service.d/99-rwx-fixed-origin.conf'
    # Internal fixture-only fields, inaccessible via wizard payloads.
    network_namespace: str = ''
    ca_file: str = ''


DEFAULT = RuntimePaths()


def _validate(paths,origin,pin,operation):
    if not isinstance(paths,RuntimePaths) or not OP.fullmatch(operation):
        raise ValueError('Invalid fixed runtime identity')
    for p in (paths.marker,paths.fixed,paths.artifact,paths.stock,paths.socket,paths.dropin,paths.network_namespace,paths.ca_file):
        if p and (not re.fullmatch(r'/[A-Za-z0-9/_.-]+',p) or '..' in p.split('/') or '//' in p):
            raise ValueError('Invalid internal runtime path')
    if not re.fullmatch(r'[a-z0-9-]+\.service',paths.service):
        raise ValueError('Invalid internal service')
    if not paths.fixed.startswith(paths.marker.rsplit('/',1)[0]+'/') or paths.fixed==paths.marker:
        raise ValueError('Invalid fixed runtime location')
    try:
        host=urlsplit(origin).hostname
        ip=ipaddress.IPv4Address(pin)
    except (ValueError,TypeError):raise ValueError('Invalid fixed origin') from None
    if not host or not re.fullmatch(r'[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?',host) or origin!='https://'+host or str(ip)!=pin or not ip.is_global or ip.is_private or ip.is_multicast or ip.is_reserved:
        raise ValueError('Invalid fixed origin')
    labels=host.split('.')
    if len(host)>253 or len(labels)<2 or any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',part) for part in labels) or labels[-1].isdigit() or host=='netbird.io' or host.endswith(('.netbird.io','.localhost','.local','.internal','.test','.invalid','.example','.onion')):
        raise ValueError('Invalid self-hosted origin')
    deny=('0.0.0.0/8','10.0.0.0/8','100.64.0.0/10','127.0.0.0/8','169.254.0.0/16','172.16.0.0/12','192.0.0.0/24','192.0.2.0/24','192.168.0.0/16','192.88.99.0/24','198.18.0.0/15','198.51.100.0/24','203.0.113.0/24','224.0.0.0/4','240.0.0.0/4')
    if any(ip in ipaddress.IPv4Network(net) for net in deny):raise ValueError('Invalid public origin IP')
    return host


def _variables(paths,operation):
    q=shlex.quote
    return f'''set -eu
umask 077
[ "$(id -u)" = 0 ]
marker={q(paths.marker)}
fixed={q(paths.fixed)}
artifact={q(paths.artifact)}
stock={q(paths.stock)}
socket={q('unix://'+paths.socket)}
service={q(paths.service)}
drop={q(paths.dropin)}
dropdir={q(paths.dropin.rsplit('/',1)[0])}
op={q(operation)}
sha={CLIENT_SHA256}
'''


def _artifact_check():
    return '''[ -d "$(dirname "$artifact")" ] && [ ! -L "$(dirname "$artifact")" ] || exit 4
[ "$(stat -c '%u:%a' "$(dirname "$artifact")")" = 0:700 ]
[ -f "$artifact" ] && [ ! -L "$artifact" ] || exit 4
case "$(stat -c '%u:%a:%h' "$artifact")" in 0:600:1|0:700:1) ;; *) exit 4 ;; esac
printf '%s  %s\\n' "$sha" "$artifact" | sha256sum -c - >/dev/null
[ -e /sys/fs/cgroup/cgroup.controllers ]
command -v systemctl >/dev/null && command -v systemd-run >/dev/null && command -v python3 >/dev/null
'''


def _wait_exact_daemon(executable):
    # Type=simple can report active before execve. Require the exact
    # executable and responding Unix RPC socket, with bounded startup wait.
    # No substitute executable, bypass or weaker policy on timeout.
    return f'''wanted={executable}
ready=0
for attempt in $(seq 1 12); do
  if systemctl is-active --quiet "$service"; then
    pid=$(systemctl show "$service" -p MainPID --value)
    case "$pid" in
      ''|0|*[!0-9]*) ;;
      *) if [ "$(readlink "/proc/$pid/exe" 2>/dev/null || :)" = "$wanted" ] && [ -S "${{socket#unix://}}" ] && timeout 1 "$wanted" --daemon-addr "$socket" status --json >/dev/null 2>&1; then
           ready=1
           break
         fi ;;
    esac
  fi
  sleep .25
done
[ "$ready" = 1 ]
[ "$(systemctl show "$service" -p MainPID --value)" = "$pid" ]
[ "$(readlink "/proc/$pid/exe")" = "$wanted" ]
'''


def _stock_disconnected():
    return '''[ -f "$marker" ] && [ ! -L "$marker" ]
[ "$(stat -c '%u:%a' "$marker")" = 0:600 ]
[ "$(stat -c '%u:%a' "$(dirname "$marker")")" = 0:700 ] && [ ! -L "$(dirname "$marker")" ]
[ "$(cat "$marker")" = remnawave-netbird-v1 ]
[ "$(dpkg-query -W -f='${Version}' netbird)" = 0.86.1 ]
[ -f "$stock" ] && [ ! -L "$stock" ]
'''+_wait_exact_daemon('"$stock"')+'''[ -z "$(systemctl show "$service" -p DropInPaths --value)" ]
timeout 10 "$stock" --daemon-addr "$socket" status --json | python3 -c 'import json,sys; v=json.load(sys.stdin); assert v.get("management",{}).get("connected") is False and v.get("signal",{}).get("connected") is False'
'''



def _stock_bindings_empty():
    # The supported stock unit does not define bind mounts. Effective inherited
    # bindings could alias the private destinations; never clear or override them.
    # Require successful, exact property output, including the empty assignment.
    return '''stock_bind_paths=$(systemctl show "$service" --all --no-pager -p BindPaths) || exit 4
[ "$stock_bind_paths" = BindPaths= ] || exit 4
stock_readonly_bind_paths=$(systemctl show "$service" --all --no-pager -p BindReadOnlyPaths) || exit 4
[ "$stock_readonly_bind_paths" = BindReadOnlyPaths= ] || exit 4
'''

def _clean_slot():
    return '''[ ! -e "$fixed" ] && [ ! -L "$fixed" ]
[ ! -e "$dropdir" ] && [ ! -L "$dropdir" ]
[ ! -L "$(dirname "$dropdir")" ]
'''


def preflight_script(origin,pin,operation,paths=DEFAULT,installed=False):
    _validate(paths,origin,pin,operation)
    return _variables(paths,operation)+_artifact_check()+_clean_slot()+(_stock_disconnected()+_stock_bindings_empty() if installed else '')+"printf 'FIXED_RUNTIME_PREFLIGHT_OK\\n'\n"


GUARD = r"""#!/usr/bin/python3
# Invoked from actual daemon unit before every start. No credentials.
import json,os,secrets,select,socket,ssl,subprocess,sys,tempfile,time
from pathlib import Path

def canary(path):
    path=Path(path)
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as tcp:
        tcp.bind(('127.0.0.1',0));port=tcp.getsockname()[1];tcp.listen(8)
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as udp:
            udp.bind(('127.0.0.1',port));udp.settimeout(2)
            # Independently prove both loopback listeners function outside the
            # restricted daemon cgroup before declaring readiness.
            with socket.create_connection(('127.0.0.1',port),timeout=2):pass
            c,_=tcp.accept();c.close()
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:s.sendto(b'baseline',('127.0.0.1',port))
            assert udp.recvfrom(64)[0]==b'baseline'
            (path/'events').write_text('')
            (path/'ready').write_text(json.dumps({'port':port,'netns':os.readlink('/proc/self/ns/net')}))
            end=time.monotonic()+15
            while time.monotonic()<end:
                for s in select.select([tcp,udp],[],[],0.1)[0]:
                    if s is tcp:c,_=tcp.accept();c.close()
                    else:udp.recvfrom(65535)
                    with (path/'events').open('a') as out:out.write('packet\n')

def guard(host,pin):
    # Unit-local real TLS proof, then real denied TCP/UDP loopback proof.
    # Do not infer enforcement merely from systemd declaring an IPAddressDeny.
    with socket.create_connection((pin,443),timeout=4) as raw:
        with ssl.create_default_context().wrap_socket(raw,server_hostname=host):pass
    with tempfile.TemporaryDirectory(prefix='rwx-fixed-guard.',dir='/run') as temp:
        p=Path(temp);unit='rwx-netbird-canary-'+secrets.token_hex(8)+'.service'
        subprocess.run(['systemd-run','--quiet','--collect','--unit='+unit,'--property=RuntimeMaxSec=15','--property=NetworkNamespacePath=/proc/'+str(os.getpid())+'/ns/net','/usr/bin/python3',__file__,'canary',temp],check=True,timeout=5,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            for _ in range(40):
                if (p/'ready').exists() and (p/'events').exists():break
                time.sleep(.1)
            ready=json.loads((p/'ready').read_text())
            if ready.get('netns')!=os.readlink('/proc/self/ns/net'):raise RuntimeError('Canary namespace differs')
            port=int(ready['port'])
            if not 1<=port<=65535:raise RuntimeError('Invalid canary')
            subprocess.run(['systemctl','is-active','--quiet',unit],check=True,timeout=3)
            try:s=socket.create_connection(('127.0.0.1',port),timeout=1)
            except OSError:pass
            else:s.close();raise RuntimeError('Fixed NetBird cgroup permits forbidden loopback TCP')
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
                try:s.sendto(b'forbidden',('127.0.0.1',port))
                except OSError:pass
            time.sleep(.5)
            subprocess.run(['systemctl','is-active','--quiet',unit],check=True,timeout=3)
            if (p/'events').read_text()!='':raise RuntimeError('Fixed NetBird cgroup permits forbidden loopback packets')
        finally:
            subprocess.run(['systemctl','stop',unit],check=False,timeout=4,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    print('FIXED_RUNTIME_ACTUAL_TLS_AND_EGRESS_GUARD_PASS',flush=True)

if len(sys.argv)==3 and sys.argv[1]=='canary':canary(sys.argv[2])
elif len(sys.argv)==4 and sys.argv[1]=='guard':guard(sys.argv[2],sys.argv[3])
else:raise SystemExit(2)
"""


def render_unit(origin,pin,operation,paths=DEFAULT):
    host=_validate(paths,origin,pin,operation)
    p=paths.fixed
    extra=''
    if paths.network_namespace:extra+=f'NetworkNamespacePath={paths.network_namespace}\n'
    if paths.ca_file:extra+=f'Environment=SSL_CERT_FILE={paths.ca_file}\n'
    # Unit-local mounts, no global DNS/route/firewall edits. Userspace bind
    # proxy preserves relay traffic without widening denied loopback/raw.
    return f'''[Service]
Type=exec
ExecStart=
ExecStart={p}/netbird --daemon-addr unix://{paths.socket} --log-file {p}/logs/client.log service run --config {p}/etc/config.json
IPAddressAllow=
IPAddressDeny=
IPAddressAllow={pin}/32
IPAddressDeny=any
BindPaths={p}/etc:/etc/netbird {p}/state:/var/lib/netbird {p}/logs:/var/log/netbird
BindReadOnlyPaths={p}/hosts:/etc/hosts
BindReadOnlyPaths={p}/resolv.conf:/etc/resolv.conf
BindReadOnlyPaths={p}/nsswitch.conf:/etc/nsswitch.conf
Environment=HOME={p}/home
Environment=RWX_NB_FIXED_HOST={host}
Environment=RWX_NB_FIXED_IP={pin}
Environment=NB_FORCE_RELAY=true
Environment=NB_WG_KERNEL_DISABLED=true
Environment=GODEBUG=netdns=go
{extra}ProtectControlGroups=yes
NoNewPrivileges=yes
CapabilityBoundingSet=~CAP_SYS_ADMIN CAP_BPF CAP_SYS_MODULE CAP_SYS_PTRACE CAP_NET_RAW
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
ExecStartPre=/usr/bin/python3 {p}/guard.py guard {host} {pin}
'''


def _owned_runtime():
    return '''[ -d "$fixed" ] && [ ! -L "$fixed" ] && [ "$(stat -c '%u:%a' "$fixed")" = 0:700 ]
[ -f "$fixed/operation" ] && [ ! -L "$fixed/operation" ] && [ "$(stat -c '%u:%a' "$fixed/operation")" = 0:600 ] && [ "$(cat "$fixed/operation")" = "$op" ]
[ -f "$drop" ] && [ ! -L "$drop" ] && [ ! -L "$dropdir" ]
[ -f "$fixed/drop.sha" ] && [ ! -L "$fixed/drop.sha" ]
[ "$(sha256sum "$drop" | cut -d' ' -f1)" = "$(cat "$fixed/drop.sha")" ]
'''


def _verify_active():
    return _wait_exact_daemon('"$fixed/netbird"')+'''printf '%s  %s\\n' "$sha" "$fixed/netbird" | sha256sum -c - >/dev/null
[ "$(systemctl show "$service" -p DropInPaths --value)" = "$drop" ]
systemctl show "$service" -p IPAddressDeny --value | grep -Eq '(^| )((0\\.0\\.0\\.0/0)|(any))( |$)'
systemctl show "$service" -p IPAddressDeny --value | grep -Eq '(^| )((::/0)|(any))( |$)'
cgroup=$(systemctl show "$service" -p ControlGroup --value)
[ -n "$cgroup" ] && grep -Fxq "0::$cgroup" "/proc/$pid/cgroup"
'''



# Qualification only: these proofs are created solely by a fresh activation.
# The stale retry is cancelled only before the one and only enrollment attempt.
_JOIN_GUARD_ERROR = 'fixed origin mode requires force relay, disabled DNS/routes and remote jobs'
_JOIN_STATUS_CLASSIFIER = r"""import json,sys
s=json.load(sys.stdin)
m=s.get('management',{}); q=s.get('signal',{}); peers=s.get('peers',{})
if (m.get('connected') is not False or q.get('connected') is not False
    or s.get('netbirdIp') != '' or s.get('netbirdIpv6','') != ''
    or peers.get('total') != 0 or peers.get('connected') != 0
    or q.get('error') != ''):
    raise SystemExit(4)
error=m.get('error')
if error == 'fixed origin mode requires force relay, disabled DNS/routes and remote jobs' and s.get('daemonStatus') == 'Connecting':
    print('GUARD')
elif error == '' and s.get('daemonStatus') in ('Idle','NeedsLogin'):
    print(s['daemonStatus'])
else:
    raise SystemExit(4)
"""

_FRESH_JOIN_PROOF = r"""import hashlib,os,re,stat,sys
from pathlib import Path
action,root,operation,invocation=sys.argv[1:]
if action not in ('seal','consume','check') or not re.fullmatch('[a-f0-9]{32}',operation) or not re.fullmatch('[a-f0-9]{32}',invocation) or invocation == '0'*32:
    raise SystemExit(4)
p=Path(root)
def checked(path, directory=False):
    st=path.lstat()
    if st.st_uid!=os.geteuid() or st.st_mode & 0o077 or (not stat.S_ISDIR(st.st_mode) if directory else not stat.S_ISREG(st.st_mode)) or (not directory and st.st_nlink!=1):
        raise SystemExit(4)
    return st
checked(p,True)
checked(p/'etc'/'config.json')
h=hashlib.sha256()
for dirname in ('etc','state'):
    base=p/dirname
    checked(base,True)
    children=sorted(base.rglob('*'))
    if len(children)>1024:
        raise SystemExit(4)
    for child in children:
        isdir=stat.S_ISDIR(child.lstat().st_mode)
        st=checked(child,isdir)
        if st.st_size>16*1024*1024:
            raise SystemExit(4)
        rel=str(child.relative_to(p)).encode()
        h.update(len(rel).to_bytes(4,'big')+rel+st.st_mode.to_bytes(4,'big'))
        if not isdir:
            with child.open('rb') as f:
                h.update(st.st_size.to_bytes(8,'big'))
                for block in iter(lambda:f.read(65536),b''):
                    h.update(block)
proof=(operation+'\n'+invocation+'\n'+h.hexdigest()+'\n').encode()
ready=p/'join-ready'; used=p/'join-attempted'
if action=='seal':
    if os.path.lexists(used):
        raise SystemExit(4)
    fd=os.open(ready,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as f:
        f.write(proof)
else:
    checked(ready)
    if ready.read_bytes()!=proof:
        raise SystemExit(4)
    # mkdir is atomic: repeated/concurrent attempts fail closed, even if an
    # earlier command failed or was interrupted after claiming this marker.
    if action=='consume':
        os.mkdir(used,0o700)
    else:
        checked(used,True)
"""


def _join_status_function():
    return f'''join_phase() {{
  status=$(timeout 10 env -i HOME="$fixed/home" PATH=/usr/sbin:/usr/bin:/sbin:/bin "$fixed/netbird" --daemon-addr "$socket" status --json 2>/dev/null) || return 4
  printf '%s' "$status" | python3 -c {shlex.quote(_JOIN_STATUS_CLASSIFIER)}
}}
'''


def _fresh_join_proof(action):
    if action not in ('seal','consume','check'):
        raise ValueError('Invalid fresh join proof action')
    return f'''# Require the exact same live private mount namespace and invocation.
[ "$(stat -Lc '%d:%i' "$fixed/etc")" = "$(stat -Lc '%d:%i' "/proc/$pid/root/etc/netbird")" ]
[ "$(stat -Lc '%d:%i' "$fixed/state")" = "$(stat -Lc '%d:%i' "/proc/$pid/root/var/lib/netbird")" ]
[ ! -e "/proc/$pid/root/etc/wiretrustee/config.json" ] && [ ! -L "/proc/$pid/root/etc/wiretrustee/config.json" ]
[ "$(systemctl show "$service" -p MainPID --value)" = "$pid" ]
invocation=$(systemctl show "$service" -p InvocationID --value)
python3 - {action} "$fixed" "$op" "$invocation" <<'RWX_FRESH_JOIN_PROOF'
{_FRESH_JOIN_PROOF}
RWX_FRESH_JOIN_PROOF
'''

def activation_script(origin,pin,operation,paths=DEFAULT):
    host=_validate(paths,origin,pin,operation)
    unit=render_unit(origin,pin,operation,paths)
    # Roll back ordinary activation failures only when exact owned files can
    # be proved. Interrupt/recovery remains read-only if ownership is uncertain.
    return _variables(paths,operation)+_artifact_check()+_stock_disconnected()+_clean_slot()+_stock_bindings_empty()+f'''created=0
complete=0
undo() {{
  rc=$?
  trap - EXIT
  if [ "$complete" = 0 ] && [ "$created" = 1 ]; then
    if [ -f "$drop" ] && [ ! -L "$drop" ] && [ -f "$fixed/drop.sha" ] && [ "$(sha256sum "$drop" | cut -d' ' -f1)" = "$(cat "$fixed/drop.sha")" ]; then
      systemctl stop "$service" || exit 9
      rm -- "$drop"; rmdir -- "$dropdir" || exit 9
      systemctl daemon-reload && systemctl start "$service" || exit 9
      ( {_stock_disconnected()} )
    elif [ -e "$drop" ] || [ -L "$drop" ]; then exit 9
    fi
    if [ -d "$dropdir" ] && [ ! -L "$dropdir" ]; then rmdir -- "$dropdir" || exit 9; fi
    [ ! -L "$fixed" ] && [ "$(stat -c '%u:%a' "$fixed")" = 0:700 ] || exit 9
    rm -rf -- "$fixed"
  fi
  exit "$rc"
}}
trap undo EXIT
mkdir -m700 -- "$fixed"; created=1
printf '%s\\n' "$op" > "$fixed/operation"
install -m700 "$artifact" "$fixed/netbird"
printf '%s  %s\\n' "$sha" "$fixed/netbird" | sha256sum -c - >/dev/null
mkdir -m700 "$fixed/etc" "$fixed/state" "$fixed/logs" "$fixed/home"
# Upstream service run can import an existing Wiretrustee identity on startup.
# Never activate a purportedly fresh slot if that legacy source exists.
[ ! -e /etc/wiretrustee/config.json ] && [ ! -L /etc/wiretrustee/config.json ]
printf '127.0.0.1 localhost\\n::1 localhost\\n%s %s\\n' {shlex.quote(pin)} {shlex.quote(host)} > "$fixed/hosts"
printf 'nameserver %s\\noptions attempts:1 timeout:1\\n' {shlex.quote(pin)} > "$fixed/resolv.conf"
printf 'passwd: files\\ngroup: files\\nshadow: files\\nhosts: files dns\\nnetworks: files\\nprotocols: files\\nservices: files\\n' > "$fixed/nsswitch.conf"
cat > "$fixed/guard.py" <<'RWX_FIXED_GUARD'
{GUARD}
RWX_FIXED_GUARD
chmod 700 "$fixed/guard.py"
cat > "$fixed/unit" <<'RWX_FIXED_UNIT'
{unit}RWX_FIXED_UNIT
sha256sum "$fixed/unit" | cut -d' ' -f1 > "$fixed/drop.sha"
mkdir -m755 -- "$dropdir"
( set -C; cat "$fixed/unit" > "$drop" )
chmod 644 "$drop"
systemctl daemon-reload
systemctl restart "$service"
'''+_verify_active()+_join_status_function()+'''phase=
for attempt in $(seq 1 4); do
  phase=$(join_phase) && break
  sleep .25
done
case "$phase" in GUARD|Idle|NeedsLogin) ;; *) exit 4 ;; esac
'''+_fresh_join_proof('seal')+'''complete=1
printf 'FIXED_RUNTIME_ACTIVATED\\n'
'''


def rollback_script(origin,pin,operation,paths=DEFAULT):
    _validate(paths,origin,pin,operation)
    return _variables(paths,operation)+'''# Stop only the exact operation-owned custom unit. Stock configuration
# was never mounted into the custom daemon; original stock state retained.
'''+'''[ -d "$fixed" ] && [ ! -L "$fixed" ] && [ "$(stat -c '%u:%a' "$fixed")" = 0:700 ]
[ -f "$fixed/operation" ] && [ ! -L "$fixed/operation" ] && [ "$(cat "$fixed/operation")" = "$op" ]
phase="$fixed/rollback"
if [ -e "$drop" ] || [ -L "$drop" ]; then
'''+_owned_runtime()+'''  [ ! -L "$phase" ]
  printf '%s\\n' "$op" > "$phase"
  systemctl stop "$service"
  rm -- "$drop"; rmdir -- "$dropdir"
else
  [ -f "$phase" ] && [ ! -L "$phase" ] && [ "$(cat "$phase")" = "$op" ]
  if [ -d "$dropdir" ] && [ ! -L "$dropdir" ]; then rmdir -- "$dropdir"; fi
  [ ! -e "$dropdir" ] && [ ! -L "$dropdir" ]
fi
systemctl daemon-reload
systemctl start "$service"
'''+_stock_disconnected()+'''rm -rf -- "$fixed"
printf 'FIXED_RUNTIME_ROLLED_BACK\\n'
'''



def _join_recovery_script():
    return '''phase=$(join_phase)
case "$phase" in
  GUARD)
    # The upstream WaitForReady Status aborts before SetConfig/Login when
    # the fresh retry loop holds this exact (pre-dial) policy error.
    # Stop only this operation's newly sealed, unused private runtime.
    timeout 25 env -i HOME="$fixed/home" PATH=/usr/sbin:/usr/bin:/sbin:/bin "$fixed/netbird" --daemon-addr "$socket" down >/dev/null 2>&1
    [ "$(join_phase)" = Idle ]
    ;;
  Idle|NeedsLogin) ;;
  *) exit 4 ;;
esac
'''

def join_script(origin,pin,operation,key,hostname,paths=DEFAULT):
    _validate(paths,origin,pin,operation)
    if not isinstance(key,str) or not re.fullmatch(r'[A-Za-z0-9_-]{12,128}',key) or not re.fullmatch(r'[a-z0-9-]{1,63}',hostname):
        raise ValueError('Invalid setup key or hostname')
    return _variables(paths,operation)+_owned_runtime()+_verify_active()+_join_status_function()+_fresh_join_proof('consume')+_join_recovery_script()+_fresh_join_proof('check')+f'''d="$fixed/key-$op"
[ ! -e "$d" ] && [ ! -L "$d" ]
mkdir -m700 "$d"
trap 'rm -rf -- "$d"' EXIT
trap 'exit 1' HUP INT TERM
cat > "$d/key" <<'RWX_FIXED_SETUP_KEY'
{key}
RWX_FIXED_SETUP_KEY
chmod 600 "$d/key"
timeout 55 env -i HOME="$fixed/home" PATH=/usr/sbin:/usr/bin:/sbin:/bin "$fixed/netbird" --daemon-addr "$socket" up --setup-key-file "$d/key" --hostname {shlex.quote(hostname)} --management-url {shlex.quote(origin)} --force-relay=true --allow-remote-jobs=false --disable-dns=true --disable-client-routes=true --disable-server-routes=true --disable-firewall=false --disable-ipv6=true >/dev/null 2>&1
printf 'FIXED_JOIN_SUBMITTED\\n'
'''
