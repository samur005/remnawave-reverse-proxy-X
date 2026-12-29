"""Bounded NetBird install/enrolment. Never migrate Remnawave node addresses.

Only pinned known release packages, pre-enrolled SSH hosts, and setup-key-file
registration. The plan/result journal contains no credential and no command.
Existing peers are never re-registered or disconnected by the wizard.
"""
from __future__ import annotations

import contextlib
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import socket
import stat
import subprocess
import time
from urllib.parse import urlsplit

import ops_bridge as b
import ops_netbird as nb

SUPPORTED = {'netbird.setup.catalog', 'netbird.setup.plan', 'netbird.setup.apply', 'netbird.setup.status', 'netbird.setup.recover'}
MUTATING = {'netbird.setup.apply', 'netbird.setup.recover'}
# AMD64 package install passed in an isolated Debian systemd root-host VM.
# Live management enrollment and ACL path remain separately gated.
# Target-side public DNS preflight below is defense in depth, NOT a binding
# of daemon management, signal, relay or STUN/TURN outbound connections.
INSTALL_RELEASE_VERIFIED = True
REMOTE_INSTALL_RELEASE_VERIFIED = True
JOIN_RELEASE_VERIFIED = False
STATE_DIR = Path('/var/lib/remnawave-maintenance/netbird-setup')
TTL = 300
MAX_NODES = 3
VERSION = '0.86.1'
# Cross-check official GitHub release v0.86.1 digest and NetBird Packages index.
# https://github.com/netbirdio/netbird/releases/tag/v0.86.1
PACKAGES = {
    'amd64': ('47dcf7ed896bcc85e1536a5313a87ac82411ad7ec95d5d33a46f61eff21c2e82', 16460338),
    'arm64': ('48aae8b74161a1fa3b4982f1e55e020bc14eba4b2e5fea8af4ce9143cf282ded', 15056596),
}
CLOUD = 'https://api.netbird.io'
ID = re.compile(r'[a-f0-9]{32}\Z')
KEY = re.compile(r'[A-Za-z0-9_-]{12,128}\Z')
MARKER = '/var/lib/remnawave-netbird-wizard/install-v1'


def require(c, message):
    if not c:
        raise b.BridgeError(message)


def uuid(v):
    if not isinstance(v, str) or not nb._uuid(v) or nb._uuid(v) != v.lower():
        raise ValueError('Invalid node UUID')
    return nb._uuid(v)


def _origin_host(value):
    if not isinstance(value, str) or not 1 <= len(value) <= 253 or not value.isascii():
        raise ValueError('Invalid management URL')
    try:
        url = urlsplit(value)
        host = b.fqdn(url.hostname)
        if (url.scheme != 'https' or url.username or url.password or url.port not in (None,443)
                or url.path not in ('','/') or url.query or url.fragment or not host):
            raise ValueError('Invalid management origin')
        origin = 'https://' + host
        require(value.lower().rstrip('/') in (origin, origin + ':443'), 'Некорректный адрес NetBird.')
        return host
    except (OSError,ValueError,TypeError):
        raise ValueError('Invalid management origin') from None


def _public_management_ip(ip):
    # Disallow transition/translation and scoped addresses across supported
    # host Python versions as well as non-global and mixed-family DNS answers.
    return (ip.is_global and not ip.is_multicast and not ip.is_reserved
            and not ip.is_private and not ip.is_loopback and not ip.is_link_local
            and not ip.is_unspecified and not getattr(ip,'scope_id',None)
            and not getattr(ip,'ipv4_mapped',None) and not getattr(ip,'sixtofour',None)
            and not getattr(ip,'teredo',None)
            and not (ip.version==6 and (ip in ipaddress.ip_network('64:ff9b::/96')
                 or ip in ipaddress.ip_network('64:ff9b:1::/48')
                 or ip in ipaddress.ip_network('2002::/16'))))


def management_url(value):
    host = _origin_host(value)
    try:
        ips = {ipaddress.ip_address(i[4][0]) for i in socket.getaddrinfo(host,443,0,socket.SOCK_STREAM)}
        require(ips and all(_public_management_ip(i) for i in ips), 'Адрес NetBird должен разрешаться только в публичные IP.')
        return 'https://' + host
    except (OSError,ValueError,TypeError):
        raise ValueError('Invalid management origin') from None


def _target_origin_script(origin):
    # Read-only DNS lookup from the target itself. Never treat this as an
    # egress guarantee: the NetBird daemon resolves independently and consumes
    # management-advertised endpoints. JOIN_RELEASE_VERIFIED must stay false.
    host = _origin_host(origin)
    return f'''set -eu
timeout 10 env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin python3 - {shlex.quote(host)} <<'RWX_NB_ORIGIN'
import ipaddress,socket,sys
host=sys.argv[1]
ips={{ipaddress.ip_address(i[4][0]) for i in socket.getaddrinfo(host,443,0,socket.SOCK_STREAM)}}
def public(ip):
    return (ip.is_global and not ip.is_multicast and not ip.is_reserved
            and not ip.is_private and not ip.is_loopback and not ip.is_link_local
            and not ip.is_unspecified and not getattr(ip,'scope_id',None)
            and not getattr(ip,'ipv4_mapped',None) and not getattr(ip,'sixtofour',None)
            and not getattr(ip,'teredo',None)
            and not (ip.version==6 and (ip in ipaddress.ip_network('64:ff9b::/96')
                 or ip in ipaddress.ip_network('64:ff9b:1::/48')
                 or ip in ipaddress.ip_network('2002::/16'))))
if not ips or not all(public(ip) for ip in ips):
    sys.exit(1)
print('ORIGIN_PUBLIC')
RWX_NB_ORIGIN
'''


def _target_origin_check(target,origin):
    try:
        result=target.run(_target_origin_script(origin),timeout=15)
    except Exception:
        raise b.BridgeError('На целевом сервере не подтверждён публичный адрес управления NetBird.') from None
    require(result=='ORIGIN_PUBLIC','На целевом сервере не подтверждён публичный адрес управления NetBird.')


def parse_plan(payload):
    if set(payload) != {'includePanel','nodeUuids','join','managementUrl'}:
        raise ValueError('Invalid NetBird setup plan')
    if type(payload['includePanel']) is not bool or type(payload['join']) is not bool or not isinstance(payload['nodeUuids'],list) or len(payload['nodeUuids'])>MAX_NODES:
        raise ValueError('Invalid NetBird target list')
    nodes = [uuid(v) for v in payload['nodeUuids']]
    if len(set(nodes)) != len(nodes) or not (payload['includePanel'] or nodes):
        raise ValueError('Duplicate/empty target list')
    origin = management_url(payload['managementUrl']) if payload['join'] else CLOUD
    if not payload['join'] and payload['managementUrl'] != CLOUD:
        raise ValueError('Unexpected management URL for installation only')
    return {'includePanel':payload['includePanel'],'nodeUuids':nodes,'join':payload['join'],'managementUrl':origin}


def parse_apply(payload):
    if set(payload) != {'planId','setupKeys'} or not isinstance(payload['planId'],str) or not ID.fullmatch(payload['planId']) or not isinstance(payload['setupKeys'],dict) or len(payload['setupKeys'])>MAX_NODES+1:
        raise ValueError('Invalid NetBird setup apply')
    keys={}
    for key,value in payload['setupKeys'].items():
        target=key if key=='panel' else uuid(key)
        if target in keys or not isinstance(value,str) or not KEY.fullmatch(value):
            raise ValueError('Invalid one-time setup key')
        keys[target]=value
    if len(set(keys.values()))!=len(keys):
        raise ValueError('Use one distinct setup key per target')
    return payload['planId'],keys


def parse_ident(payload):
    if set(payload)!={'planId'} or not isinstance(payload['planId'],str) or not ID.fullmatch(payload['planId']):
        raise ValueError('Invalid NetBird setup identifier')
    return payload['planId']


def _mkdir_private(path):
    if not path.exists():
        path.mkdir(mode=0o700,parents=True,exist_ok=True)
    st=path.lstat()
    require(stat.S_ISDIR(st.st_mode) and not path.is_symlink() and st.st_uid==0 and not (st.st_mode&0o077), 'Небезопасный каталог NetBird setup.')


@contextlib.contextmanager
def _lock():
    _mkdir_private(STATE_DIR)
    # CLI module uses this same lock, so it cannot change the network during
    # an install/join. Never use a lock within the purge-able netbird folder.
    lock_path=nb.RR_DIR/'netbird.lock'
    fd=os.open(lock_path,os.O_CREAT|os.O_NOFOLLOW|os.O_RDWR,0o600)
    try:
        st=os.fstat(fd)
        require(stat.S_ISREG(st.st_mode) and st.st_uid==0 and not(st.st_mode&0o022), 'Небезопасная блокировка NetBird.')
        try: fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError: raise b.BridgeError('Другая операция NetBird выполняется.') from None
        yield
    finally:
        os.close(fd)


def _save(record):
    path=STATE_DIR/(record['planId']+'.json')
    tmp=STATE_DIR/('.tmp-'+secrets.token_hex(16))
    fd=os.open(tmp,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
    try:
        with os.fdopen(fd,'w') as f:
            json.dump(record,f,separators=(',',':'),ensure_ascii=False);f.flush();os.fsync(f.fileno())
        os.replace(tmp,path)
        d=os.open(STATE_DIR,os.O_DIRECTORY|os.O_RDONLY);os.fsync(d);os.close(d)
    finally:tmp.unlink(missing_ok=True)


def _load(ident):
    require(ID.fullmatch(ident), 'Неверный ID плана.')
    data=b.read_private(STATE_DIR/(ident+'.json'),128*1024)
    require(data is not None, 'План не найден или недоступен.')
    rec=json.loads(data)
    require(isinstance(rec,dict) and rec.get('planId')==ident, 'План повреждён.')
    return rec


def _record_paths():
    if not STATE_DIR.exists():return []
    paths=sorted(p for p in STATE_DIR.glob('*.json') if ID.fullmatch(p.stem))
    require(len(paths)<=256,'Слишком много журналов NetBird; нужна проверка обслуживания.')
    return paths

def _pending(exclude=None):
    records=[]
    for path in _record_paths():
        if ID.fullmatch(path.stem) and path.stem!=exclude:
            r=_load(path.stem)
            if r.get('state')=='applying' or r.get('state')=='partial' and any(v.get('state')=='recovery_required' for v in r.get('results',[])): records.append(path.stem)
    return records


# System inspection is fixed code passed over stdin, never an arbitrary user
# shell command. Only sanitized values return; netbird output may contain
# peer/account details, so we parse inside the inspected machine.
_INSPECT_CODE = r'''
import json,os,subprocess,re,hashlib,stat,ipaddress
from pathlib import Path

def run(a,timeout=8):
    try:
        p=subprocess.run(a,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=timeout,check=False)
        return p.stdout.decode('utf-8','replace').strip() if p.returncode==0 and len(p.stdout)<1048576 else ''
    except (OSError,subprocess.SubprocessError):return ''

def data(a):
    try:return json.loads(run(a))
    except (TypeError,ValueError):return None
arch=run(['dpkg','--print-architecture'])
pkg=run(['dpkg-query','-W','-f=${db:Status-Status}|${Version}','netbird']).split('|')
installed=len(pkg)==2 and pkg[0]=='installed'
version=pkg[1] if installed and re.fullmatch(r'[0-9A-Za-z.+:~_-]{1,60}',pkg[1]) else None
status=data(['netbird','status','--json']) if installed else {}
status=status if isinstance(status,dict) else {}
management=status.get('management') if isinstance(status.get('management'),dict) else {}
signal=status.get('signal') if isinstance(status.get('signal'),dict) else {}
connected=management.get('connected') is True
signalConnected=signal.get('connected') is True
mgmt=management.get('url') if isinstance(management.get('url'),str) and re.fullmatch(r'https://[A-Za-z0-9.-]+(?::443)?/?',management['url']) else None
if mgmt: mgmt='https://'+mgmt.split('://',1)[1].split(':',1)[0].rstrip('/').lower()
addrs=data(['ip','-j','-4','addr','show','dev','wt0'])
overlay=None
if isinstance(addrs,list):
    for iface in addrs:
        for a in iface.get('addr_info',[]):
            try:
                x=ipaddress.IPv4Address(a.get('local'))
                if x in ipaddress.ip_network('100.64.0.0/10'):overlay=str(x);break
            except (TypeError,ValueError):pass
# Compare all non-overlay routes in the main table. The client's exclusively
# owned wt0 routes are expected, but existing default/public routes must stay.
routes=[]
for fam in ('-4','-6'):
    rows=data(['ip','-j',fam,'route','show','table','main'])
    if not isinstance(rows,list): routes=None;break
    for r in rows:
        if not isinstance(r,dict):continue
        if r.get('dev')=='wt0' and r.get('dst')!='default':continue
        routes.append([fam,{k:r[k] for k in ('dst','gateway','dev','prefsrc','metric','table','protocol','type','scope','multipath') if k in r}])
routeHash=hashlib.sha256(json.dumps(sorted(routes,key=lambda v:json.dumps(v,sort_keys=True)),sort_keys=True).encode()).hexdigest() if routes is not None else None
try:dnsHash=hashlib.sha256(Path('/etc/resolv.conf').read_bytes()).hexdigest()
except OSError:dnsHash=None
p=Path('/var/lib/remnawave-netbird-wizard/install-v1')
owned=False
try:
    st=p.lstat(); dst=p.parent.lstat()
    owned=stat.S_ISREG(st.st_mode) and stat.S_ISDIR(dst.st_mode) and st.st_uid==dst.st_uid==0 and not(st.st_mode&0o077) and not(dst.st_mode&0o077) and p.read_text().strip()=='remnawave-netbird-v1'
except OSError:pass
# A missing package plus old configuration or any previous unmanaged binary
# is intentionally unsupported. Do not silently adopt or re-register it.
stale=False
for d in ('/var/lib/netbird','/etc/netbird'):
    p=Path(d)
    try: stale=stale or p.is_symlink() or (p.is_dir() and any(p.iterdir())) or (p.exists() and not p.is_dir())
    except OSError:stale=True
other=bool(run(['dpkg-query','-W','-f=${db:Status-Status}','wiretrustee'])=='installed')
bin_exists=bool(run(['sh','-c','command -v netbird']))
try:tun=stat.S_ISCHR(Path('/dev/net/tun').stat().st_mode)
except OSError:tun=False
requirements=all(run(['sh','-c','command -v '+cmd]) for cmd in ('curl','sha256sum','dpkg','dpkg-deb','apt-get','ip','timeout','systemctl','mktemp'))
print(json.dumps(dict(architecture=arch,installed=installed,version=version,managementConnected=connected,signalConnected=signalConnected,managementUrl=mgmt,overlayAddress=overlay,routeHash=routeHash,dnsHash=dnsHash,owned=owned,stale=stale,conflictingClient=other or (bin_exists and not installed),tun=tun,requirements=requirements)))
'''
_INSPECT='set -eu\n[ "$(id -u)" = 0 ]\npython3 -c '+shlex.quote(_INSPECT_CODE)+'\n'


class Local:
    def run(self, script, timeout=30):
        try:
            p=subprocess.run(['/bin/sh','-s'],input=script.encode(),stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=timeout,check=False)
        except (OSError,subprocess.SubprocessError): raise b.BridgeError('Локальная операция NetBird не завершилась.') from None
        require(p.returncode==0 and len(p.stdout)<=65536,'Локальная операция NetBird не прошла.')
        return p.stdout.decode('utf-8','replace').strip()


def _inspect(target):
    value=json.loads(target.run(_INSPECT,timeout=35))
    require(isinstance(value,dict) and all(type(value.get(k)) is bool for k in ('installed','managementConnected','signalConnected','owned','stale','conflictingClient','tun','requirements')),'Некорректный статус клиента NetBird.')
    for key in ('routeHash','dnsHash'):
        require(isinstance(value.get(key),str) and re.fullmatch('[a-f0-9]{64}',value[key]), 'Не удалось зафиксировать текущие маршруты/DNS.')
    return value


def _node(panel,ident):
    row=panel.node(ident)
    require(isinstance(row,dict) and row.get('uuid')==ident and not row.get('proxyUrl'),'Нода не найдена или использует API-прокси.')
    addr=row.get('address'); ip=b.resolve_node_address(addr)
    require(b.public_ip(ip), 'Нужен проверенный публичный IPv4 ноды.')
    return {'target':ident,'label':b.label(row.get('name')),'address':addr,'ipv4':ip,'port':b.portnum(row.get('port') or 2222)}, b.Remote(ip,addr)


def _target(panel,ident):
    if ident=='panel':return {'target':'panel','label':'Панель'},Local()
    return _node(panel,ident)


def _safe_view(state):
    return {k:state.get(k) for k in ('architecture','installed','version','managementConnected','signalConnected','managementUrl','overlayAddress','owned')}


def _blocking(state,join,origin):
    require(state['requirements'] and state['tun'],'На сервере нет TUN либо необходимых системных утилит.')
    require(not state['conflictingClient'],'Обнаружен сторонний Wiretrustee/NetBird клиент.')
    if not state['installed']:
        require(state['architecture'] in PACKAGES,'Нет проверенного пакета для этой архитектуры.')
        require(state['architecture']=='amd64','Пакет ARM64 ещё не прошёл проверку установки на реальном хосте.')
        require(not state['stale'] and not state['owned'],'Обнаружена прежняя конфигурация NetBird; нужна ручная проверка.')
    if join and state['installed']:
        if state['managementConnected']:
            require(state['managementUrl']==origin and state.get('overlayAddress'),'Установленный NetBird подключён к другому адресу управления либо не имеет overlay IP.')
        else:
            require(state['owned'] and state['version']==VERSION,'Установленный клиент не создан этим мастером либо не подключён; используйте rr.')


def _plan(panel,spec):
    require(not _pending(), 'Есть незавершённая операция NetBird. Сначала проверьте её.')
    local=_inspect(Local())
    if spec['join'] and spec['managementUrl']!=CLOUD:
        require(local['managementConnected'] and local['managementUrl']==spec['managementUrl'], 'Для первичной самостоятельной установки self-hosted management используйте rr; мастер может добавлять ноды к уже подключённому адресу.')
    if spec['join'] and spec['nodeUuids'] and not spec['includePanel']:
        require(local['managementConnected'] and local['managementUrl']==spec['managementUrl'] and local['overlayAddress'],'Сначала подключите панель к той же сети NetBird.')
    rows=[]
    for ident in (['panel'] if spec['includePanel'] else [])+spec['nodeUuids']:
        identity,target=_target(panel,ident); state=local if ident=='panel' else _inspect(target)
        _blocking(state,spec['join'],spec['managementUrl'])
        if spec['join'] and not state['managementConnected']:
            _target_origin_check(target,spec['managementUrl'])
        rows.append(dict(identity, before=state, install=not state['installed'], needsKey=spec['join'] and not state['managementConnected']))
    ident=secrets.token_hex(16)
    record={'planId':ident,'createdAt':int(time.time()),'state':'planned','spec':spec,'targets':rows,'results':[]}
    _save(record)
    return _view(record)


def _install_script(architecture):
    digest,size=PACKAGES[architecture]
    name=f'netbird_{VERSION}_linux_{architecture}.deb'
    source=f'https://github.com/netbirdio/netbird/releases/download/v{VERSION}/{name}'
    mirror=f'https://pkgs.netbird.io/debian/pool/{name}'
    # Never use an existing netbird source config or run remote install scripts.
    # Explicit exact package metadata check; simulation refuses any additional
    # package mutation. The actual dpkg call can only change this one package.
    return f'''set -eu
umask 077
[ "$(id -u)" = 0 ]
[ "$(dpkg --print-architecture)" = {architecture} ]
[ "$(dpkg-query -W -f='${{db:Status-Status}}' netbird 2>/dev/null || true)" != installed ]
[ "$(dpkg-query -W -f='${{db:Status-Status}}' wiretrustee 2>/dev/null || true)" != installed ]
for d in /var/lib/netbird /etc/netbird; do
  [ ! -L "$d" ]; [ ! -e "$d" ] || {{ [ -d "$d" ] && [ -z "$(ls -A "$d")" ]; }}
done
[ ! -e {MARKER} ] && [ ! -L {MARKER} ]
[ -c /dev/net/tun ]
d=$(mktemp -d /var/tmp/rwx-netbird.XXXXXXXX)
trap 'rm -rf -- "$d"' EXIT HUP INT TERM
p="$d/{name}"
verified() {{ [ "$(stat -c %s "$p")" = {size} ] && echo '{digest}  '"$p" | sha256sum -c - >/dev/null; }}
fetch() {{ curl --proto '=https' --proto-redir '=https' -fLsS --connect-timeout 8 --max-time 50 --max-filesize {size} "$1" -o "$p" >/dev/null 2>&1 && verified; }}
fetch {source} || {{ rm -f "$p"; fetch {mirror}; }}
[ "$(dpkg-deb -f "$p" Package)" = netbird ]
[ "$(dpkg-deb -f "$p" Version)" = {VERSION} ]
[ "$(dpkg-deb -f "$p" Architecture)" = {architecture} ]
sim=$(LC_ALL=C apt-get -s --no-install-recommends --no-remove --no-upgrade install "$p" 2>/dev/null)
[ "$(printf '%s\n' "$sim" | grep -c '^Inst ')" = 1 ]
printf '%s\n' "$sim" | grep -Eq '^Inst netbird([[:space:]]|:)' 
printf '%s\n' "$sim" | awk '/^(Remv|Purg) / {{exit 1}} /^Conf / && $2 !~ /^netbird(:[A-Za-z0-9_-]+)?$/ {{exit 1}}'
[ ! -L /var/lib/remnawave-netbird-wizard ]; install -d -m 700 /var/lib/remnawave-netbird-wizard
[ "$(stat -c '%u:%a' /var/lib/remnawave-netbird-wizard)" = 0:700 ]
# No package upgrades, no install deps or apt source writes.
DEBIAN_FRONTEND=noninteractive dpkg --force-confold --install "$p" >/dev/null 2>&1
[ "$(dpkg-query -W -f='${{db:Status-Status}}|${{Version}}' netbird)" = 'installed|{VERSION}' ]
[ ! -e {MARKER} ] && [ ! -L {MARKER} ]
( set -C; printf '%s\n' 'remnawave-netbird-v1' > {MARKER} )
chmod 600 {MARKER}
[ "$(netbird version 2>/dev/null)" = {VERSION} ]
systemctl is-active --quiet netbird
printf 'INSTALLED\n'
'''


def _join_script(key,hostname,origin,operation):
    require(ID.fullmatch(operation) and KEY.fullmatch(key) and re.fullmatch(r'[a-z0-9-]{1,63}',hostname),'Неверные данные присоединения.')
    # Script itself and credential are provided only on guarded command stdin.
    # The key is not passed to argv, environment, journal or stdout.
    fq=shlex.quote('https://' + _origin_host(origin)); marker=MARKER.rsplit('/',1)[0]+'/join-'+operation
    origin_guard=_target_origin_script(origin)
    return f'''set -eu
umask 077
[ "$(id -u)" = 0 ]
[ "$(stat -c '%u:%a' {MARKER})" = 0:600 ] && [ ! -L {MARKER} ]
[ "$(cat {MARKER})" = remnawave-netbird-v1 ]
[ "$(dpkg-query -W -f='${{Version}}' netbird)" = {VERSION} ]
if timeout 10 netbird status --json 2>/dev/null | python3 -c 'import json,sys; v=json.load(sys.stdin); sys.exit(0 if v.get("management",{{}}).get("connected") is True else 1)' >/dev/null 2>&1; then exit 6; fi
# Recheck before creating the marker or key. This is still only preflight.
{origin_guard}[ ! -e {marker} ] && [ ! -L {marker} ]
( set -C; printf '%s\n' {operation} > {marker} )
chmod 600 {marker}
[ -d /run ] && [ ! -L /run ]
d=$(mktemp -d /run/rwx-netbird-key.XXXXXXXX)
trap 'rm -rf -- "$d"' EXIT HUP INT TERM
cat > "$d/key" <<'RWX_SETUP_KEY'
{key}
RWX_SETUP_KEY
chmod 600 "$d/key"
# Disable every route/DNS altering option used by the existing CLI. Keep
# NetBird firewall enabled and do not reconfigure a previously live peer.
v6=''; [ "$(sysctl -n net.ipv6.conf.all.disable_ipv6 2>/dev/null || true)" = 1 ] && v6='--disable-ipv6=true'
# shellcheck disable=SC2086
timeout 55 env -i HOME=/root PATH=/usr/sbin:/usr/bin:/sbin:/bin netbird up --setup-key-file "$d/key" --hostname {hostname} --management-url {fq} --disable-dns=true --disable-client-routes=true --disable-server-routes=true --block-inbound=false --disable-firewall=false $v6 >/dev/null 2>&1
# Explicitly check daemon registration later, not merely command exit.
printf 'JOIN_SUBMITTED\n'
'''


def _finish_join_script(operation,down=False):
    require(ID.fullmatch(operation),'Неверный ID операции.')
    p=MARKER.rsplit('/',1)[0]+'/join-'+operation
    # Rollback must prove that this exact operation reached the fresh join
    # step. A concurrent already-connected refusal must never down that peer.
    return f'''set -eu
[ ! -L {MARKER} ] && [ "$(stat -c '%u:%a' {MARKER})" = 0:600 ] && [ "$(cat {MARKER})" = remnawave-netbird-v1 ]
[ ! -L {p} ] && [ "$(stat -c '%u:%a' {p})" = 0:600 ] && [ "$(cat {p})" = {operation} ]
{"timeout 20 netbird down >/dev/null 2>&1" if down else ":"}
rm -- {p}
printf "JOIN_FINISHED\\n"
'''

def _wait_join(target,origin):
    deadline=time.monotonic()+35
    while True:
        state=_inspect(target)
        if state['managementConnected'] and state['signalConnected'] and state['managementUrl']==origin and state.get('overlayAddress'):
            return state
        if time.monotonic()>=deadline:
            raise b.BridgeError('Клиент не подтвердил management/signal и overlay адрес.')
        time.sleep(2)


def _same_routes(a,before):
    return a.get('routeHash')==before.get('routeHash') and a.get('dnsHash')==before.get('dnsHash')


def _panel_health():
    raw=nb._run(['docker','exec','remnawave','curl','-fsS','--max-time','5','http://127.0.0.1:3001/health'],8)
    return nb._json_text(raw).get('status')=='ok'

def _check_path(row,overlay):
    paths={'public':nb._probe(row.get('ipv4'),row.get('port')),'overlay':nb._probe(overlay,row.get('port')) if overlay else dict(nb._SKIPPED)}
    return paths


def _can_apply(spec):
    return INSTALL_RELEASE_VERIFIED and (not spec['nodeUuids'] or REMOTE_INSTALL_RELEASE_VERIFIED) and (not spec['join'] or JOIN_RELEASE_VERIFIED)

def _apply(panel,ident,keys):
    record=_load(ident)
    require(_can_apply(record['spec']),'Этот режим установки NetBird ещё не прошёл квалификацию на реальном хосте.')
    require(record.get('state')=='planned' and 0<=time.time()-record['createdAt']<=TTL and not _pending(ident),'План истёк либо существует незавершённая операция.')
    require(set(keys)=={r['target'] for r in record['targets'] if r['needsKey']},'Для каждой выбранной новой регистрации нужен отдельный setup-key.')
    spec=record['spec']; origin=management_url(spec['managementUrl']) if spec['join'] else CLOUD
    # Re-read all target identities and preflight before any writes. A later
    # host-key mismatch also fails in Remote.run rather than trying another IP.
    resolved=[]
    for planned in record['targets']:
        identity,target=_target(panel,planned['target'])
        require(all(planned.get(k)==v for k,v in identity.items()),'Нода изменилась после плана.')
        state=_inspect(target); _blocking(state,spec['join'],origin)
        # Compare immutable eligibility fields; no changes if another operator
        # installed or joined while the confirmation modal was open.
        require(all(state.get(k)==planned['before'].get(k) for k in ('architecture','installed','version','managementConnected','managementUrl','owned','stale')),'Состояние клиента изменилось после плана.')
        if planned['needsKey']:
            _target_origin_check(target,origin)
        resolved.append((planned,target,state))
    require(_panel_health(),'Панель не прошла проверку здоровья до операции.')
    record['state']='applying';_save(record)
    for planned,target,before in resolved:
        row={'target':planned['target'],'label':planned['label'],'state':'started','routeDnsPreserved':None}
        public_before=nb._probe(planned['ipv4'],planned['port']) if planned['target']!='panel' else None
        record['results'].append(row);_save(record)
        attempted_join=False; installed_now=False
        try:
            if planned['target']!='panel' and spec['join']:
                local=_inspect(Local())
                require(local['managementConnected'] and local['managementUrl']==origin and local.get('overlayAddress'),'Сначала требуется подключённая панель.')
            if planned['install']:
                require(target.run(_install_script(before['architecture']),timeout=140)=='INSTALLED','Не подтверждена установка пакета.')
                installed_now=True
            current=_inspect(target)
            require(current['installed'] and (not planned['install'] or current['owned'] and current['version']==VERSION),'Не подтверждён установленный пакет.')
            if planned['needsKey']:
                # Bind to the exact plan identity. Do not down/re-register an
                # existing client; script refuses concurrent connected state.
                attempted_join=True
                row['state']='joining';_save(record)
                key=keys.pop(planned['target'])
                try: target.run(_join_script(key,'rwx-panel' if planned['target']=='panel' else 'rwx-'+planned['target'],origin,ident),timeout=65)
                finally: del key
                current=_wait_join(target,origin)
            row['routeDnsPreserved']=_same_routes(current,before)
            require(row['routeDnsPreserved'],'После подключения изменились прежние маршруты или DNS.')
            row.update(_safe_view(current))
            if planned['target']!='panel':
                row['paths']=_check_path(planned,current.get('overlayAddress') if spec['join'] else None)
                row['publicPathBaseline']=public_before.get('tcp')
                row['publicPathPreserved']=(row['paths']['public']['tcp']=='reachable') if public_before.get('tcp')=='reachable' else None
                require(row['publicPathPreserved'] is not False,'Прежний публичный путь управления перестал отвечать.')
            row['panelHealthy']=_panel_health()
            require(row['panelHealthy'],'Панель перестала отвечать на проверку здоровья.')
            row['state']='connected' if spec['join'] and current['managementConnected'] else 'installed'
            if spec['join'] and planned['target']!='panel' and row['paths']['overlay']['tcp']!='reachable':
                # Keep the new peer, no address/routing PATCH: ACL/firewall may
                # need separate action. This is warning, not a success claim.
                row['state']='connected_overlay_blocked'
            row['changed']=installed_now or attempted_join
            if attempted_join:target.run(_finish_join_script(ident),timeout=15)
        except Exception:
            row['state']='failed'
            row['reason']='Операция не подтверждена; рабочий маршрут панели не менялся.'
            if attempted_join and not before['managementConnected']:
                try:
                    # Only a setup-owned previously disconnected peer may be
                    # taken down after a failed enrollment. Never purge or
                    # revoke an existing account automatically.
                    target.run(_finish_join_script(ident,down=True),timeout=30)
                    state=_inspect(target)
                    row.update(_safe_view(state));row['routeDnsPreserved']=_same_routes(state,before)
                    if planned['target']!='panel':
                        row['paths']=_check_path(planned,None)
                        row['publicPathPreserved']=(row['paths']['public']['tcp']=='reachable') if public_before.get('tcp')=='reachable' else None
                    row['panelHealthy']=_panel_health()
                    row['state']='failed_disconnected' if not state['managementConnected'] and row['routeDnsPreserved'] and row['panelHealthy'] and row.get('publicPathPreserved') is not False else 'recovery_required'
                except Exception:row['state']='recovery_required'
            if not attempted_join:
                try:
                    state=_inspect(target);row.update(_safe_view(state));row['routeDnsPreserved']=_same_routes(state,before)
                    row['panelHealthy']=_panel_health()
                    if not row['routeDnsPreserved'] or not row['panelHealthy']:row['state']='recovery_required'
                except Exception:row['state']='recovery_required'
            _save(record)
            # Never continue a multi-node enrollment after an unverified
            # action; preserve not-yet-started hosts and keys.
            break
        _save(record)
    record['state']='completed' if len(record['results'])==len(record['targets']) and all(r['state'] in ('installed','connected','connected_overlay_blocked') for r in record['results']) else 'partial'
    _save(record)
    return _view(record)


def _view(record):
    # Explicit safe fields; never expose raw snapshots or setup key material.
    targets=[]
    for r in record['targets']:
        targets.append({'target':r['target'],'label':r['label'],'install':r['install'],'needsKey':r['needsKey'],'packageVersion':VERSION if r['install'] else r['before']['version'],'state':_safe_view(r['before'])})
    return {'status':'ok' if record['state'] in ('planned','completed') and not any(r['state']=='connected_overlay_blocked' for r in record['results']) else 'warning','planId':record['planId'],'state':record['state'],'expiresAt':record['createdAt']+TTL,'applyEnabled':_can_apply(record['spec']) and record['state']=='planned' and time.time()<=record['createdAt']+TTL,'managementUrl':record['spec']['managementUrl'],'join':record['spec']['join'],'targets':targets,'results':record['results']}


def _catalog(panel):
    status=nb._status(); rows=[]
    for n in status['nodes']:
        try:
            row=panel.node(n['uuid']); addr=row.get('address'); ip=b.resolve_node_address(addr)
            eligible=not row.get('proxyUrl') and bool(b.public_ip(ip)) and len(b.enrolled_targets(ip,addr))==1
        except Exception: eligible=False
        rows.append({'uuid':n['uuid'],'name':n['name'],'sshEnrolled':eligible})
    pending=_pending()
    recent=[]
    for p in _record_paths():
        r=_load(p.stem)
        if r['state']!='planned':recent.append({k:r[k] for k in ('planId','createdAt','state')})
    recent=sorted(recent,key=lambda r:r['createdAt'],reverse=True)[:5]
    return {'recentOperations':recent,'status':'ok','version':VERSION,'applyEnabled':INSTALL_RELEASE_VERIFIED,'joinEnabled':JOIN_RELEASE_VERIFIED,'remoteInstallEnabled':REMOTE_INSTALL_RELEASE_VERIFIED,'panel':_safe_view(_inspect(Local())),'nodes':rows,'pendingOperations':pending}


def _recover(panel,ident):
    record=_load(ident)
    require(record.get('state')=='applying' or record.get('state')=='partial' and any(v.get('state')=='recovery_required' for v in record.get('results',[])),'Операция не требует проверки после прерывания.')
    # Explicitly inspect all known targets. Never re-send a key, force a new
    # join, or change the panel's node addresses in recovery.
    results=[]
    for planned in record['targets']:
        identity,target=_target(panel,planned['target'])
        require(all(planned.get(k)==v for k,v in identity.items()),'Нода изменилась после плана.')
        state=_inspect(target)
        row={'target':planned['target'],'label':planned['label'],'state':'recovered_observed','routeDnsPreserved':_same_routes(state,planned['before']),**_safe_view(state)}
        if planned['target']!='panel':row['paths']=_check_path(planned,state.get('overlayAddress'))
        row['panelHealthy']=_panel_health()
        if not row['routeDnsPreserved'] or not row['panelHealthy']:row['state']='recovery_required'
        results.append(row)
    record['results']=results;record['state']='recovered' if all(r['state']!='recovery_required' for r in results) else 'partial';_save(record)
    return _view(record)


def dispatch(action,payload):
    if action not in SUPPORTED or not isinstance(payload,dict):raise ValueError('Invalid NetBird setup action')
    with _lock():
        panel=b.Panel() if (action=='netbird.setup.catalog' or action=='netbird.setup.plan' and payload.get('nodeUuids') or action in MUTATING) else None
        if action=='netbird.setup.catalog':
            if payload: raise ValueError('Unexpected fields')
            return _catalog(panel)
        if action=='netbird.setup.plan':return _plan(panel,parse_plan(payload))
        if action=='netbird.setup.status':return _view(_load(parse_ident(payload)))
        if action=='netbird.setup.recover':return _recover(panel,parse_ident(payload))
        ident,keys=parse_apply(payload)
        try:return _apply(panel,ident,keys)
        finally: keys.clear();payload.pop('setupKeys',None)
