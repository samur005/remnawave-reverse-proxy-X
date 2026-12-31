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
import urllib.error
import urllib.request
from urllib.parse import urlsplit

import ops_bridge as b
import ops_netbird as nb
import ops_netbird_fixed_runtime as fixed_runtime

SUPPORTED = {'netbird.setup.catalog', 'netbird.setup.plan', 'netbird.setup.apply', 'netbird.setup.status', 'netbird.setup.recover', 'netbird.setup.disconnect', 'netbird.setup.token.status', 'netbird.setup.token.set'}
MUTATING = {'netbird.setup.apply', 'netbird.setup.recover', 'netbird.setup.disconnect', 'netbird.setup.token.set'}
# AMD64 package install passed in an isolated Debian systemd root-host VM.
# Live management enrollment and ACL path remain separately gated.
INSTALL_RELEASE_VERIFIED = True
REMOTE_INSTALL_RELEASE_VERIFIED = True
# Actual pinned ARM64 .deb installed locally and over authenticated pinned SSH
# on disposable native aarch64 systemd hosts. Enrollment remains separate.
ARM64_INSTALL_RELEASE_VERIFIED = True
JOIN_RELEASE_VERIFIED = False
# Separate release gate for official NetBird Cloud (https://api.netbird.io) join.
# Keep False on main until explicit release approval.
CLOUD_JOIN_RELEASE_VERIFIED = True
FIXED_ORIGIN_JOIN_RELEASE_VERIFIED = False
# Candidate artifact provenance only; not a released or installed package.
FIXED_CLIENT_UPSTREAM_COMMIT = 'dbbf6a730b75af45b6b62b0805b5ed6b14f14048'
FIXED_CLIENT_PROOF_SOURCE = '5412ed40e27b86ed111447a6a50dabe74169cce3'
FIXED_CLIENT_PROOF_SHA256 = '849016d34b85a1989fd3afcb26911b0ca8e6a54b08acd340f56458f61d619e86'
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
API_TOKEN = re.compile(r'[A-Za-z0-9._-]{16,256}\Z')
AUTO_GROUP = 'rwx-nodes'
MARKER = '/var/lib/remnawave-netbird-wizard/install-v1'


def require(c, message):
    if not c:
        raise b.BridgeError(message)


def uuid(v):
    if not isinstance(v, str) or not nb._uuid(v) or nb._uuid(v) != v.lower():
        raise ValueError('Invalid node UUID')
    return nb._uuid(v)


def management_url(value):
    if not isinstance(value, str) or not 1 <= len(value) <= 253 or not value.isascii():
        raise ValueError('Invalid management URL')
    try:
        url = urlsplit(value)
        host = url.hostname
        # Cloud and public self-hosted HTTPS origins only, no paths/credentials,
        # IP literals, redirects, metadata, or private DNS destinations.
        if url.scheme != 'https' or url.username or url.password or url.port not in (None,443) or url.path not in ('','/') or url.query or url.fragment or not b.fqdn(host) or not host:
            raise ValueError('Invalid management origin')
        origin = 'https://' + host.lower()
        require(value.lower().rstrip('/') in (origin, origin + ':443'), 'Некорректный адрес NetBird.')
        ips = {ipaddress.ip_address(i[4][0]) for i in socket.getaddrinfo(host,443,0,socket.SOCK_STREAM)}
        require(ips and all(i.is_global and not i.is_multicast and not getattr(i,'ipv4_mapped',None) for i in ips), 'Адрес NetBird должен разрешаться только в публичные IP.')
        return origin
    except (OSError,ValueError,TypeError):
        raise ValueError('Invalid management origin') from None


FIXED_BOGONS = tuple(ipaddress.ip_network(x) for x in (
    '0.0.0.0/8','10.0.0.0/8','100.64.0.0/10','127.0.0.0/8','169.254.0.0/16',
    '172.16.0.0/12','192.0.0.0/24','192.0.2.0/24','192.168.0.0/16','192.88.99.0/24',
    '198.18.0.0/15','198.51.100.0/24','203.0.113.0/24','224.0.0.0/4','240.0.0.0/4',
))


def _fixed_origin(value,literal,resolve=True):
    if not isinstance(value,str) or not value.isascii() or len(value)>253 or not isinstance(literal,str) or not literal.isascii():
        raise ValueError('Invalid fixed NetBird management origin')
    try:
        url=urlsplit(value);host=b.fqdn(url.hostname)
        ip=ipaddress.IPv4Address(literal)
        if (not host or value!='https://'+host or url.username or url.password or url.port or url.path or url.query or url.fragment
                or host=='netbird.io' or host.endswith('.netbird.io') or str(ip)!=literal
                or not ip.is_global or ip.is_multicast or ip.is_reserved or ip.is_private or any(ip in n for n in FIXED_BOGONS)):
            raise ValueError('Only approved canonical fixed self-hosted TLS and public IPv4')
        if resolve:
            ips={ipaddress.ip_address(i[4][0]) for i in socket.getaddrinfo(host,443,0,socket.SOCK_STREAM)}
            require(ips=={ip},'DNS адреса управления NetBird не совпадает с одобренным фиксированным IPv4.')
        return value,literal
    except (OSError,ValueError,TypeError):
        raise ValueError('Invalid fixed NetBird management origin') from None


def _fixed_target_origin_script(origin,ip):
    # Read-only defense in depth before saving plans. Never considered actual
    # daemon connection binding; the custom runtime later pins every dial.
    _fixed_origin(origin,ip,resolve=False)
    host=urlsplit(origin).hostname
    return f'''set -eu
timeout 10 env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin python3 - {shlex.quote(host)} {shlex.quote(ip)} <<'RWX_NB_FIXED_PIN'
import ipaddress,socket,sys
host,ip=sys.argv[1:]
expected=ipaddress.IPv4Address(ip)
ips={{ipaddress.ip_address(i[4][0]) for i in socket.getaddrinfo(host,443,0,socket.SOCK_STREAM)}}
if ips!={{expected}}:sys.exit(1)
print('FIXED_ORIGIN_TARGET_PIN_OK')
RWX_NB_FIXED_PIN
'''


def _fixed_target_origin_check(target,origin,ip):
    try:result=target.run(_fixed_target_origin_script(origin,ip),timeout=15)
    except Exception:raise b.BridgeError('DNS на целевом сервере не совпадает с фиксированным публичным IPv4 NetBird.') from None
    require(result=='FIXED_ORIGIN_TARGET_PIN_OK','DNS на целевом сервере не совпадает с фиксированным публичным IPv4 NetBird.')


def parse_plan(payload):
    fields={'includePanel','nodeUuids','join','managementUrl'}
    if type(payload.get('join')) is not bool:
        raise ValueError('Invalid NetBird setup plan')
    is_cloud = payload.get('managementUrl') == CLOUD
    expected_fields = fields if (not payload['join'] or is_cloud) else (fields | {'fixedOriginIp'})
    if set(payload) != expected_fields:
        raise ValueError('Invalid NetBird setup plan')
    if type(payload['includePanel']) is not bool or not isinstance(payload['nodeUuids'],list) or len(payload['nodeUuids'])>MAX_NODES:
        raise ValueError('Invalid NetBird target list')
    nodes=[uuid(v) for v in payload['nodeUuids']]
    if len(set(nodes))!=len(nodes) or not (payload['includePanel'] or nodes):
        raise ValueError('Duplicate/empty target list')
    result={'includePanel':payload['includePanel'],'nodeUuids':nodes,'join':payload['join'],'managementUrl':CLOUD}
    if payload['join']:
        if is_cloud:
            result['managementUrl']=management_url(CLOUD)
        else:
            origin,ip=_fixed_origin(payload['managementUrl'],payload['fixedOriginIp'])
            result.update(managementUrl=origin,fixedOriginIp=ip)
    elif payload['managementUrl']!=CLOUD:
        raise ValueError('Unexpected management URL for installation only')
    return result


def parse_disconnect(payload):
    if set(payload) != {'target','purge'} or type(payload.get('purge')) is not bool:
        raise ValueError('Invalid NetBird setup disconnect')
    raw=payload['target']
    target='panel' if raw=='panel' else uuid(raw)
    return target, payload['purge']


def parse_token_set(payload):
    if set(payload) != {'token'} or not isinstance(payload.get('token'), str):
        raise ValueError('Invalid NetBird API token payload')
    tok = payload['token']
    if tok != '' and not API_TOKEN.fullmatch(tok):
        raise ValueError('Invalid NetBird API token format')
    return tok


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


def _token_path():
    return STATE_DIR / 'api-token.json'


def _owned_peers_path():
    return STATE_DIR / 'owned-peers.json'


def _write_private_json(path, obj):
    tmp = path.parent / ('.tmp-' + secrets.token_hex(16))
    fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        with os.fdopen(fd, 'w') as f:
            json.dump(obj, f, separators=(',', ':'), ensure_ascii=False)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        d = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY)
        os.fsync(d)
        os.close(d)
    finally:
        tmp.unlink(missing_ok=True)


def _read_private_json(path):
    raw = b.read_private(path, 64 * 1024)
    if raw is None:
        return None
    try:
        val = json.loads(raw)
        return val if isinstance(val, dict) else None
    except (ValueError, TypeError):
        return None


def _load_token():
    data = _read_private_json(_token_path())
    tok = data.get('token') if isinstance(data, dict) else None
    return tok if isinstance(tok, str) and API_TOKEN.fullmatch(tok) else None


def _token_status():
    data = _read_private_json(_token_path())
    tok = data.get('token') if isinstance(data, dict) else None
    configured = isinstance(tok, str) and bool(API_TOKEN.fullmatch(tok))
    return {
        'status': 'ok',
        'configured': configured,
        'updatedAt': data.get('updatedAt') if configured and isinstance(data.get('updatedAt'), int) else None,
        'expiresAt': None,
    }


def _nb_api(method, path, token, body=None):
    require(isinstance(path, str) and path.startswith('/api/'), 'Некорректный путь NetBird API.')
    headers = {'Authorization': 'Token ' + token, 'Accept': 'application/json'}
    data = None
    if body is not None:
        data = json.dumps(body, separators=(',', ':')).encode('utf-8')
        headers['Content-Type'] = 'application/json'
    req = urllib.request.Request(CLOUD + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            raw = resp.read(256 * 1024)
            if not raw:
                return {}
            return json.loads(raw.decode('utf-8', 'replace'))
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403):
            raise b.BridgeError('Токен NetBird API отклонён сервером.') from None
        if exc.code == 429:
            raise b.BridgeError('Превышен лимит запросов NetBird API; повторите позже.') from None
        raise b.BridgeError(f'Ошибка NetBird API (HTTP {exc.code}).') from None
    except (urllib.error.URLError, OSError, ValueError, TypeError):
        raise b.BridgeError('Не удалось связаться с NetBird API.') from None


def _token_set(token):
    path = _token_path()
    if token == '':
        if path.exists() and not path.is_symlink():
            path.unlink(missing_ok=True)
        return {'status': 'ok', 'configured': False, 'updatedAt': None, 'expiresAt': None}
    # Verify token works before persisting it; never include token in errors.
    groups = _nb_api('GET', '/api/groups', token)
    require(isinstance(groups, list), 'Некорректный ответ NetBird API при проверке токена.')
    now = int(time.time())
    _write_private_json(path, {'token': token, 'updatedAt': now})
    return {'status': 'ok', 'configured': True, 'updatedAt': now, 'expiresAt': None}


def _nb_ensure_group(token, name=AUTO_GROUP):
    groups = _nb_api('GET', '/api/groups', token)
    require(isinstance(groups, list), 'Не удалось получить группы NetBird.')
    for g in groups:
        if isinstance(g, dict) and g.get('name') == name and isinstance(g.get('id'), str) and g['id']:
            return g['id']
    created = _nb_api('POST', '/api/groups', token, {'name': name, 'peers': []})
    gid = created.get('id') if isinstance(created, dict) else None
    require(isinstance(gid, str) and bool(gid), 'Не удалось создать группу NetBird.')
    return gid


def _nb_create_setup_key(token, target_id, group_id):
    short = secrets.token_hex(4)
    label = 'rwx-panel-' + short if target_id == 'panel' else 'rwx-' + target_id[:8] + '-' + short
    created = _nb_api('POST', '/api/setup-keys', token, {
        'name': label,
        'type': 'one-off',
        'expires_in': 3600,
        'revoked': False,
        'auto_groups': [group_id],
        'usage_limit': 1,
        'ephemeral': False,
    })
    kid = created.get('id') if isinstance(created, dict) else None
    kval = created.get('key') if isinstance(created, dict) else None
    require(isinstance(kid, str) and bool(kid) and isinstance(kval, str) and bool(KEY.fullmatch(kval)), 'NetBird API не вернул корректный одноразовый ключ.')
    return kid, kval


def _nb_revoke_setup_key(token, key_id):
    if not token or not key_id or not re.fullmatch(r'[A-Za-z0-9_-]{1,128}', str(key_id)):
        return False
    try:
        _nb_api('DELETE', f'/api/setup-keys/{key_id}', token)
        return True
    except b.BridgeError:
        try:
            _nb_api('PUT', f'/api/setup-keys/{key_id}', token, {'revoked': True, 'auto_groups': []})
            return True
        except b.BridgeError:
            return False


def _nb_find_peer_id(token, overlay_ip):
    if not token or not overlay_ip:
        return None
    try:
        peers = _nb_api('GET', '/api/peers', token)
        if not isinstance(peers, list):
            return None
        for p in peers:
            if isinstance(p, dict) and p.get('ip') == overlay_ip and isinstance(p.get('id'), str) and p['id']:
                return p['id']
    except b.BridgeError:
        return None
    return None


def _nb_delete_peer(token, peer_id):
    if not token or not peer_id or not re.fullmatch(r'[A-Za-z0-9_-]{1,128}', str(peer_id)):
        return False
    try:
        _nb_api('DELETE', f'/api/peers/{peer_id}', token)
        return True
    except b.BridgeError:
        return False


def _record_owned_peer(target_id, peer_id, overlay_ip):
    if not peer_id:
        return
    data = _read_private_json(_owned_peers_path()) or {}
    data[target_id] = {'peerId': peer_id, 'overlayAddress': overlay_ip, 'updatedAt': int(time.time())}
    _write_private_json(_owned_peers_path(), data)


def _pop_owned_peer(target_id):
    path = _owned_peers_path()
    data = _read_private_json(path) or {}
    entry = data.pop(target_id, None)
    if entry is not None:
        _write_private_json(path, data)
    return entry if isinstance(entry, dict) else None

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
        require(state['architecture']=='amd64' or state['architecture']=='arm64' and ARM64_INSTALL_RELEASE_VERIFIED,'Пакет ARM64 ещё не прошёл проверку установки на реальном хосте.')
        require(not state['stale'] and not state['owned'],'Обнаружена прежняя конфигурация NetBird; нужна ручная проверка.')
    if join:
        require(state['architecture']=='amd64','Подключение NetBird на ARM64 ещё не прошло отдельную проверку.')
    if join and state['installed']:
        if state['managementConnected']:
            require(state['managementUrl']==origin and state.get('overlayAddress'),'Установленный NetBird подключён к другому адресу управления либо не имеет overlay IP.')
        else:
            require(state['owned'] and state['version']==VERSION,'Установленный клиент не создан этим мастером либо не подключён; используйте rr.')


def _plan(panel,spec):
    require(not _pending(), 'Есть незавершённая операция NetBird. Сначала проверьте её.')
    local=_inspect(Local())
    cloud_join=_is_cloud_join(spec)
    if spec['join'] and not cloud_join:
        # A stock connected peer is never adopted as a fixed-policy custom
        # peer. Initial candidate requires a disconnected panel selected;
        # remote-only join and actual mutation remain unqualified.
        require(spec['includePanel'] and not local['managementConnected'],'Для фиксированного подключения требуется отдельная квалификация уже подключённой панели.')
    rows=[]
    for ident in (['panel'] if spec['includePanel'] else [])+spec['nodeUuids']:
        identity,target=_target(panel,ident); state=local if ident=='panel' else _inspect(target)
        _blocking(state,spec['join'],spec['managementUrl'])
        if spec['join'] and not cloud_join:
            require(not state['managementConnected'],'Уже подключённый клиент NetBird нельзя переключать этим мастером.')
            _fixed_target_origin_check(target,spec['managementUrl'],spec['fixedOriginIp'])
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
    fq=shlex.quote(origin); marker=MARKER.rsplit('/',1)[0]+'/join-'+operation
    return f'''set -eu
umask 077
[ "$(id -u)" = 0 ]
[ "$(stat -c '%u:%a' {MARKER})" = 0:600 ] && [ ! -L {MARKER} ]
[ "$(cat {MARKER})" = remnawave-netbird-v1 ]
[ "$(dpkg-query -W -f='${{Version}}' netbird)" = {VERSION} ]
if timeout 10 netbird status --json 2>/dev/null | python3 -c 'import json,sys; v=json.load(sys.stdin); sys.exit(0 if v.get("management",{{}}).get("connected") is True else 1)' >/dev/null 2>&1; then exit 6; fi
[ ! -e {marker} ] && [ ! -L {marker} ]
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


def _disconnect_script(purge=False):
    # Strictly requires the wizard-owned marker before touching netbird or its files.
    purge_block = '''
DEBIAN_FRONTEND=noninteractive dpkg --purge netbird >/dev/null 2>&1
for d in /var/lib/netbird /etc/netbird /var/lib/remnawave-netbird-wizard; do
  [ ! -L "$d" ] && rm -rf -- "$d"
done
printf 'PURGED\n'
''' if purge else '''
printf 'DISCONNECTED\n'
'''
    return f'''set -eu
umask 077
[ "$(id -u)" = 0 ]
[ ! -L {MARKER} ] && [ "$(stat -c '%u:%a' {MARKER})" = 0:600 ] && [ "$(cat {MARKER})" = remnawave-netbird-v1 ]
timeout 20 netbird down >/dev/null 2>&1 || true
systemctl stop netbird >/dev/null 2>&1 || true
{purge_block}'''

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


def _is_cloud_join(spec):
    return bool(spec.get('join') and spec.get('managementUrl') == CLOUD)


def _cloud_join_enabled():
    return CLOUD_JOIN_RELEASE_VERIFIED


def _can_apply(spec):
    install_ok=INSTALL_RELEASE_VERIFIED and (not spec['nodeUuids'] or REMOTE_INSTALL_RELEASE_VERIFIED)
    if not spec['join']:
        return install_ok
    return install_ok and (_cloud_join_enabled() if _is_cloud_join(spec) else _fixed_join_enabled())


def _fixed_join_enabled():
    return JOIN_RELEASE_VERIFIED and FIXED_ORIGIN_JOIN_RELEASE_VERIFIED and fixed_runtime.CLIENT_ARTIFACT_RELEASE_VERIFIED


def _fixed_paths(target):
    # Fixed constants only; no path accepted in public payload.
    return fixed_runtime.DEFAULT

def _apply(panel,ident,keys):
    record=_load(ident)
    spec=record['spec']
    cloud_join=_is_cloud_join(spec)
    if spec['join']:
        if cloud_join:
            require(_cloud_join_enabled(),'Подключение к NetBird Cloud пока не открыто для релиза.')
        else:
            require(_fixed_join_enabled(),'Фиксированное подключение NetBird пока не прошло квалификацию установки и восстановления.')
    require(_can_apply(spec),'Этот режим установки NetBird ещё не прошёл квалификацию на реальном хосте.')
    require(record.get('state')=='planned' and 0<=time.time()-record['createdAt']<=TTL and not _pending(ident),'План истёк либо существует незавершённая операция.')
    required_targets={r['target'] for r in record['targets'] if r['needsKey']}
    require(set(keys)<=required_targets,'Передан лишний setup-key для цели, не требующей регистрации.')
    missing_targets=required_targets-set(keys)
    stored_token=_load_token() if (cloud_join and required_targets) else None
    if missing_targets:
        require(cloud_join and bool(stored_token),'Для каждой выбранной новой регистрации нужен отдельный setup-key либо сохранённый API-токен NetBird.')
    auto_group_id=_nb_ensure_group(stored_token) if missing_targets else None
    if not spec['join']:
        origin,pin=CLOUD,None
    elif cloud_join:
        origin,pin=management_url(CLOUD),None
    else:
        origin,pin=_fixed_origin(spec['managementUrl'],spec['fixedOriginIp'])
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
        if spec['join'] and not cloud_join:
            require(not state['managementConnected'] and not state['signalConnected'],'Уже подключённый клиент нельзя переключать.')
            _fixed_target_origin_check(target,origin,pin)
            require(target.run(fixed_runtime.preflight_script(origin,pin,ident,_fixed_paths(planned['target']),state['installed']),timeout=25)=='FIXED_RUNTIME_PREFLIGHT_OK','Не подтверждена готовность фиксированного клиента.')
        resolved.append((planned,target,state))
    require(_panel_health(),'Панель не прошла проверку здоровья до операции.')
    record['state']='applying';_save(record)
    for planned,target,before in resolved:
        row={'target':planned['target'],'label':planned['label'],'state':'started','routeDnsPreserved':None}
        public_before=nb._probe(planned['ipv4'],planned['port']) if planned['target']!='panel' else None
        record['results'].append(row);_save(record)
        attempted_join=False; installed_now=False; activated=False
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
                auto_key_id=None
                if planned['target'] in keys:
                    key=keys.pop(planned['target'])
                else:
                    auto_key_id,key=_nb_create_setup_key(stored_token,planned['target'],auto_group_id)
                hostname='rwx-panel' if planned['target']=='panel' else 'rwx-'+planned['target']
                try:
                    if cloud_join:
                        require(target.run(_join_script(key,hostname,origin,ident),timeout=65)=='JOIN_SUBMITTED','Не подтверждено подключение клиента NetBird.')
                    else:
                        paths=_fixed_paths(planned['target'])
                        require(target.run(fixed_runtime.activation_script(origin,pin,ident,paths),timeout=65)=='FIXED_RUNTIME_ACTIVATED','Не подтверждён запуск фиксированного клиента.')
                        activated=True
                        require(target.run(fixed_runtime.join_script(origin,pin,ident,key,hostname,paths),timeout=65)=='FIXED_JOIN_SUBMITTED','Не подтверждено подключение фиксированного клиента.')
                finally:
                    del key
                    if auto_key_id and stored_token:
                        _nb_revoke_setup_key(stored_token,auto_key_id)
                current=_wait_join(target,origin)
                if cloud_join:
                    require(target.run(_finish_join_script(ident,down=False),timeout=25)=='JOIN_FINISHED','Не удалось завершить маркер подключения NetBird.')
                    if stored_token and current.get('overlayAddress'):
                        peer_id=_nb_find_peer_id(stored_token,current.get('overlayAddress'))
                        if peer_id:
                            _record_owned_peer(planned['target'],peer_id,current.get('overlayAddress'))
                            row['peerId']=peer_id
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
            # The operation marker remains to identify this exact side-by-side runtime.
        except Exception:
            row['state']='failed'
            row['reason']='Операция не подтверждена; рабочий маршрут панели не менялся.'
            if attempted_join and not before['managementConnected']:
                try:
                    # Only a setup-owned previously disconnected peer may be
                    # taken down after a failed enrollment. Never purge or
                    # revoke an existing account automatically.
                    if cloud_join:
                        require(target.run(_finish_join_script(ident,down=True),timeout=35)=='JOIN_FINISHED','Не подтверждён откат подключения NetBird.')
                    elif activated:
                        require(target.run(fixed_runtime.rollback_script(origin,pin,ident,_fixed_paths(planned['target'])),timeout=50)=='FIXED_RUNTIME_ROLLED_BACK','Не подтверждён откат фиксированного клиента.')
                    else:
                        # Activation can fail after a transport interruption.
                        # Require a clean original slot; never infer rollback.
                        require(target.run(fixed_runtime.preflight_script(origin,pin,ident,_fixed_paths(planned['target']),True),timeout=25)=='FIXED_RUNTIME_PREFLIGHT_OK','Не подтверждён исходный клиент.')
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
    return {'status':'ok' if record['state'] in ('planned','completed') and not any(r['state']=='connected_overlay_blocked' for r in record['results']) else 'warning','planId':record['planId'],'state':record['state'],'expiresAt':record['createdAt']+TTL,'applyEnabled':_can_apply(record['spec']) and record['state']=='planned' and time.time()<=record['createdAt']+TTL,'managementUrl':record['spec']['managementUrl'],'join':record['spec']['join'],**({'fixedOriginIp':record['spec']['fixedOriginIp']} if record['spec']['join'] and 'fixedOriginIp' in record['spec'] else {}),'targets':targets,'results':record['results']}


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
    return {'recentOperations':recent,'status':'ok','version':VERSION,'applyEnabled':INSTALL_RELEASE_VERIFIED,'joinEnabled':_cloud_join_enabled() or _fixed_join_enabled(),'cloudJoinEnabled':_cloud_join_enabled(),'tokenConfigured':bool(_load_token()),'fixedOriginJoinEnabled':_fixed_join_enabled(),'remoteInstallEnabled':REMOTE_INSTALL_RELEASE_VERIFIED,'panel':_safe_view(_inspect(Local())),'nodes':rows,'pendingOperations':pending}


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


def _disconnect(panel,target_id,purge):
    require(not _pending(),'Есть незавершённая операция NetBird. Сначала проверьте её.')
    identity,target=_target(panel,target_id)
    before=_inspect(target)
    op_id=secrets.token_hex(16)
    if not before['installed']:
        require(not before['stale'],'Обнаружена сторонняя конфигурация NetBird; мастер её не удаляет.')
        panel_ok=_panel_health()
        row={'target':identity['target'],'label':identity['label'],'state':'purged' if purge else 'disconnected','changed':False,'routeDnsPreserved':True,'panelHealthy':panel_ok,**_safe_view(before)}
        record={'planId':op_id,'createdAt':int(time.time()),'state':'completed','spec':{'includePanel':target_id=='panel','nodeUuids':[] if target_id=='panel' else [target_id],'join':False,'managementUrl':CLOUD,'disconnect':True,'purge':purge},'targets':[dict(identity,before=before,install=False,needsKey=False)],'results':[row]}
        _save(record)
        return {'status':'ok' if panel_ok else 'warning','operationId':op_id,'target':identity['target'],'purge':purge,'state':row['state'],'changed':False,'routeDnsPreserved':True,'panelHealthy':panel_ok,'panel':_safe_view(before)}
    require(before['owned'],'Установленный клиент NetBird не принадлежит мастеру; отключение через мастер запрещено.')
    if not purge and not before['managementConnected'] and not before['signalConnected']:
        panel_ok=_panel_health()
        row={'target':identity['target'],'label':identity['label'],'state':'disconnected','changed':False,'routeDnsPreserved':True,'panelHealthy':panel_ok,**_safe_view(before)}
        record={'planId':op_id,'createdAt':int(time.time()),'state':'completed','spec':{'includePanel':target_id=='panel','nodeUuids':[] if target_id=='panel' else [target_id],'join':False,'managementUrl':CLOUD,'disconnect':True,'purge':False},'targets':[dict(identity,before=before,install=False,needsKey=False)],'results':[row]}
        _save(record)
        return {'status':'ok' if panel_ok else 'warning','operationId':op_id,'target':identity['target'],'purge':False,'state':'disconnected','changed':False,'routeDnsPreserved':True,'panelHealthy':panel_ok,'panel':_safe_view(before)}
    expected='PURGED' if purge else 'DISCONNECTED'
    require(target.run(_disconnect_script(purge),timeout=90)==expected,'Не подтверждено отключение клиента NetBird.')
    after=_inspect(target)
    require(not after['managementConnected'] and not after['signalConnected'],'Клиент NetBird остался подключённым после отключения.')
    if purge:
        require(not after['installed'] and not after['owned'],'Пакет NetBird не был полностью удалён.')
    route_ok=_same_routes(after,before)
    panel_ok=_panel_health()
    state_label='purged' if purge else 'disconnected'
    row={'target':identity['target'],'label':identity['label'],'state':state_label,'changed':True,'routeDnsPreserved':route_ok,'panelHealthy':panel_ok,**_safe_view(after)}
    record={'planId':op_id,'createdAt':int(time.time()),'state':'completed' if route_ok and panel_ok else 'partial','spec':{'includePanel':target_id=='panel','nodeUuids':[] if target_id=='panel' else [target_id],'join':False,'managementUrl':CLOUD,'disconnect':True,'purge':purge},'targets':[dict(identity,before=before,install=False,needsKey=False)],'results':[row]}
    _save(record)
    peer_deleted=False
    if purge:
        owned_entry=_pop_owned_peer(target_id)
        tok=_load_token()
        if owned_entry and owned_entry.get('peerId') and tok:
            peer_deleted=_nb_delete_peer(tok,owned_entry['peerId'])
    require(route_ok,'После отключения NetBird изменились маршруты или DNS.')
    require(panel_ok,'Панель перестала отвечать на проверку здоровья.')
    return {'status':'ok','operationId':op_id,'target':identity['target'],'purge':purge,'state':state_label,'changed':True,'peerDeleted':peer_deleted,'routeDnsPreserved':route_ok,'panelHealthy':panel_ok,'panel':_safe_view(after)}


def dispatch(action,payload):
    if action not in SUPPORTED or not isinstance(payload,dict):raise ValueError('Invalid NetBird setup action')
    with _lock():
        needs_panel=(
            action=='netbird.setup.catalog'
            or (action=='netbird.setup.plan' and bool(payload.get('nodeUuids')))
            or (action=='netbird.setup.disconnect' and payload.get('target')!='panel')
            or action in {'netbird.setup.apply','netbird.setup.recover'}
        )
        panel=b.Panel() if needs_panel else None
        if action=='netbird.setup.catalog':
            if payload: raise ValueError('Unexpected fields')
            return _catalog(panel)
        if action=='netbird.setup.plan':return _plan(panel,parse_plan(payload))
        if action=='netbird.setup.status':return _view(_load(parse_ident(payload)))
        if action=='netbird.setup.recover':return _recover(panel,parse_ident(payload))
        if action=='netbird.setup.token.status':
            if payload: raise ValueError('Unexpected fields')
            return _token_status()
        if action=='netbird.setup.token.set':
            tok=parse_token_set(payload)
            try: return _token_set(tok)
            finally: del tok; payload.pop('token',None)
        if action=='netbird.setup.disconnect':
            target_id,purge=parse_disconnect(payload)
            return _disconnect(panel,target_id,purge)
        ident,keys=parse_apply(payload)
        try:return _apply(panel,ident,keys)
        finally: keys.clear();payload.pop('setupKeys',None)
