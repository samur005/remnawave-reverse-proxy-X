"""Fixed SSH-side WARP Native inspector and service/watchdog manager.

Only the already-installed, audited distillium WARP release is writable.
Never run an Internet-delivered installer, change DNS, firewall policy, other
WireGuard units, register an account, or expose WireGuard private keys.
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time

CONF = Path('/etc/wireguard/warp.conf')
CRON = Path('/etc/cron.d/warp-native')
WATCH_CONFIG = Path('/opt/warp-native/config.env')
UNIT = 'wg-quick@warp.service'
GUARD = 'warp-native-killswitch.service'
PINNED_UPSTREAM = '0e72d8e594c6c22aecf2e0842c2730eb470e1a71'
PINNED_FILES = {
    '/opt/warp-native/warp-killswitch.sh': 'b61a104ec96037a17f330407867e88f97961289e60621b201a15de9aa31b2fff',
    '/etc/systemd/system/warp-native-killswitch.service': 'a35611006e3d990bdb93558d0e0eaf0b34c46f04829f4ec1cf1feed3a04620c3',
    '/etc/systemd/system/nftables.service.d/warp-native-killswitch.conf': 'ba2712d469975efebfb406e7e433485f65967762745b97718f232ff04046f418',
    '/etc/systemd/system/wg-quick@warp.service.d/warp-native-killswitch.conf': '746139bc2cbf0fc326dac995b6eef22b983bc8e22fd1617920b9d9a8c349cf2d',
    '/opt/warp-native/warp-watchdog.sh': 'd8828ffc52e92d50ceb20e485f40614ed1dcb97a72db798099095d12c13412f2',
}
INTERVALS = (0, 5, 10, 15, 30)
MAX = 64 * 1024
HEADER = '# warp-native watchdog — checks WARP tunnel health\n'
LINE = '*/{} * * * * root /opt/warp-native/warp-watchdog.sh\n'


def require(c):
    if not c: raise ValueError('Unsafe or changed WARP Native installation.')


def read(path, mode=0o022):
    try:
        # All files and ancestors must be root-owned not writable by
        # non-root, and never symlinked. Avoid sourcing any .env content.
        for parent in path.parents:
            s=parent.lstat()
            # / is expected to be a directory too.
            require(stat.S_ISDIR(s.st_mode) and s.st_uid == 0 and not s.st_mode & 0o022)
        fd=os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd,'rb') as f:
            s=os.fstat(f.fileno())
            require(stat.S_ISREG(s.st_mode) and s.st_uid==0 and not s.st_mode & mode and s.st_size<=MAX)
            data=f.read(MAX+1); require(len(data)<=MAX)
            return data
    except FileNotFoundError:
        return None


def sha(value):
    return hashlib.sha256(value).hexdigest() if value is not None else None


def valid_config(raw):
    # Reject all executable wg-quick hooks, DNS manipulation and default
    # table changes. Parse without ever returning a private key to the caller.
    if not raw: return False
    try:
        sections={}; group=None
        for line in raw.decode('ascii').splitlines():
            line=line.strip()
            if not line or line.startswith('#'):continue
            if line in ('[Interface]', '[Peer]'):
                group=line; require(group not in sections); sections[group]={}; continue
            require(group and '=' in line)
            k,v=(s.strip() for s in line.split('=',1))
            require(k not in sections[group] and v); sections[group][k]=v
        i=sections['[Interface]']; p=sections['[Peer]']
        require(set(i)=={'PrivateKey','Address','MTU','Table'})
        require(set(p)=={'PublicKey','AllowedIPs','Endpoint','PersistentKeepalive'})
        require(i['Table']=='off' and 1280<=int(i['MTU'])<=1500)
        require(ipaddress.ip_interface(i['Address']).version==4)
        require(p['AllowedIPs']=='0.0.0.0/0' and p['Endpoint']=='162.159.192.1:2408' and p['PersistentKeepalive']=='25')
        for k in (i['PrivateKey'], p['PublicKey']):
            require(len(base64.b64decode(k,validate=True))==32)
        return True
    except (ValueError, KeyError, UnicodeError, TypeError):
        return False


def watchdog_interval(raw):
    if raw is None: return 0
    return next((n for n in INTERVALS[1:] if raw==(HEADER+LINE.format(n)).encode()), None)


def valid_watch_config(raw):
    if raw is None: return True
    try:
        vals={}
        for line in raw.decode('ascii').splitlines():
            line=line.strip()
            if not line or line.startswith('#'): continue
            key, value=line.split('=',1)
            require(key in ('RESTART_COOLDOWN','LOG_MAX_LINES') and key not in vals and re.fullmatch(r'[0-9]{1,6}',value))
            vals[key]=int(value)
        return 60<=vals.get('RESTART_COOLDOWN',120)<=86400 and 100<=vals.get('LOG_MAX_LINES',1000)<=100000
    except (UnicodeError, ValueError): return False


def run(argv, timeout=8):
    try:
        p=subprocess.run(argv,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=timeout,check=False)
        return p.returncode, p.stdout.decode('utf-8','replace')[:MAX].strip()
    except (OSError,subprocess.SubprocessError): return 255, ''


def active(unit): return run(['systemctl','is-active',unit])[1]=='active'
def enabled(unit): return run(['systemctl','is-enabled',unit])[1]=='enabled'
def systemctl(*args):
    require(run(['systemctl',*args],timeout=45)[0]==0)


def valid_guard(data):
    """Actual loaded rule, not just an active/exited systemd status."""
    try:
        chain=rules=0
        for row in json.loads(data)['nftables']:
            if 'metainfo' in row: continue
            if 'chain' in row:
                x=row['chain']
                require(x['family']=='inet' and x['table']=='warp_native' and x['name']=='warp_native_killswitch' and x['type']=='filter' and x['hook']=='output' and x['prio']==-150 and x['policy']=='accept')
                chain+=1
            elif 'rule' in row:
                x=row['rule'];require(x['family']=='inet' and x['table']=='warp_native' and x['chain']=='warp_native_killswitch')
                expr=[v for v in x['expr'] if 'counter' not in v]
                require(expr==[
                    {'match':{'op':'==','left':{'meta':{'key':'mark'}},'right':51888}},
                    {'match':{'op':'!=','left':{'meta':{'key':'oifname'}},'right':'warp'}},
                    {'drop':None},
                ])
                rules+=1
            else: require(False)
        return chain==1 and rules==1
    except (ValueError,KeyError,TypeError): return False


def reviewed_units():
    # A custom unit or extra drop-in may run arbitrary commands during a
    # restart. Permit only the distribution unit plus reviewed WARP drop-in.
    rc,raw=run(['systemctl','show',UNIT,'-p','FragmentPath','-p','DropInPaths'])
    if rc!=0:return False
    values=dict(line.split('=',1) for line in raw.splitlines() if '=' in line)
    rc2,guard=run(['systemctl','show',GUARD,'-p','FragmentPath','-p','DropInPaths'])
    if rc2!=0:return False
    gv=dict(line.split('=',1) for line in guard.splitlines() if '=' in line)
    return (gv.get('FragmentPath')=='/etc/systemd/system/warp-native-killswitch.service' and not gv.get('DropInPaths') and
        values.get('FragmentPath') in ('/lib/systemd/system/wg-quick@.service','/usr/lib/systemd/system/wg-quick@.service')
        and values.get('DropInPaths','').split()==['/etc/systemd/system/wg-quick@warp.service.d/warp-native-killswitch.conf'])


def status():
    require(os.geteuid()==0)
    conf=read(CONF,0o077); cron=read(CRON); watch=read(WATCH_CONFIG)
    files={p:sha(read(Path(p))) for p in PINNED_FILES}
    installed=conf is not None
    state={'installed':installed,'configurationSafe':valid_config(conf),
           'active':active(UNIT),'autostart':enabled(UNIT),'guardActive':active(GUARD),'guardEnabled':enabled(GUARD),
           'guardLoaded':valid_guard(run(['nft','-j','list','chain','inet','warp_native','warp_native_killswitch'])[1]),
           'interface':run(['wg','show','warp','public-key'])[0]==0,
           'watchdogMinutes':watchdog_interval(cron), 'cronActive':active('cron.service'),
           'reviewedFiles':files==PINNED_FILES and reviewed_units(),'watchConfigSafe':valid_watch_config(watch)}
    # fingerprint includes only hashes/booleans, not the underlying secrets.
    state['staticFingerprint']=sha(json.dumps({'conf':sha(conf),'watch':sha(watch),'files':files},sort_keys=True).encode())
    state['fingerprint']=sha(json.dumps({**state,'cron':sha(cron)},sort_keys=True).encode())
    state['manageable']=(installed and state['configurationSafe'] and state['reviewedFiles'] and state['watchConfigSafe'] and
        state['watchdogMinutes'] in INTERVALS and (state['active']==state['interface']))
    return state


def probe():
    s=status()
    require(s['active'] and s['guardLoaded'] and s['guardActive'] and s['interface'])
    rc,out=run(['curl','-4fsS','--interface','warp','--connect-timeout','4','--max-time','10','https://www.cloudflare.com/cdn-cgi/trace'],12)
    mode=re.search(r'(?m)^warp=(on|plus)$',out) if rc==0 else None
    return {'connected':bool(mode),'mode':mode[1] if mode else 'unknown'}


def write_cron(minutes, expected):
    require(minutes in INTERVALS and watchdog_interval(read(CRON))==expected)
    if minutes==0:
        CRON.unlink(missing_ok=True)
        return
    fd,p=tempfile.mkstemp(prefix='.rwx-warp-',dir=CRON.parent)
    try:
        with os.fdopen(fd,'wb') as f:
            os.fchmod(f.fileno(),0o644)
            f.write((HEADER+LINE.format(minutes)).encode()); f.flush(); os.fsync(f.fileno())
        require(watchdog_interval(read(CRON))==expected)
        os.replace(p,CRON)
    finally:
        Path(p).unlink(missing_ok=True)


def wait_watchdog_idle():
    # A cron invocation may already be running. Never race it with a stop or
    # restart. pgrep excludes itself; the helper source is provided on stdin.
    for _ in range(10):
        rc,_=run(['pgrep','-f','/opt/warp-native/warp-watchdog.sh'])
        if rc==1:return
        require(rc==0)
        time.sleep(2)
    require(False)


def apply(expected, target, restart=False):
    """Change only autostart, runtime and the exact upstream watchdog entry.
    Intermediate stop is fail-closed (guard remains loaded)."""
    old=status()
    require(old['fingerprint']==expected and old['manageable'])
    require(set(target)=={'active','autostart','watchdogMinutes'} and type(target['active']) is bool and type(target['autostart']) is bool and type(target['watchdogMinutes']) is int and target['watchdogMinutes'] in INTERVALS and type(restart) is bool)
    require(not target['watchdogMinutes'] or (target['active'] and old['cronActive']))
    # Disable exact existing watchdog BEFORE any intentional stop/restart.
    if old['watchdogMinutes'] and (not target['active'] or restart or old['watchdogMinutes']!=target['watchdogMinutes']):
        write_cron(0,old['watchdogMinutes'])
    if not target['active'] or restart: wait_watchdog_idle()
    now=status()
    if target['active']:
        require(now['guardEnabled'] and now['guardActive'] and now['guardLoaded'])
        if not now['active']: systemctl('start',UNIT)
        elif restart: systemctl('restart',UNIT)
        require(probe()['connected'])
    elif now['active']:
        # The kill-switch unit has no PartOf= relationship with this service.
        # Never stop/disable it; marked traffic must remain fail-closed.
        require(now['guardActive'] and now['guardLoaded'])
        systemctl('stop',UNIT)
    if enabled(UNIT)!=target['autostart']:
        systemctl('enable' if target['autostart'] else 'disable',UNIT)
    now=status()
    if now['watchdogMinutes']!=target['watchdogMinutes']:
        write_cron(target['watchdogMinutes'], now['watchdogMinutes'])
    final=status()
    require(all(final[k]==v for k,v in target.items()) and final['guardLoaded'] and final['guardActive'])
    return final


if __name__=='__main__':
    try:
        payload=json.loads(base64.b64decode(sys.argv[1],validate=True))
        action=payload.pop('action')
        if action=='status' and not payload:result=status()
        elif action=='probe' and not payload:result=probe()
        elif action=='apply' and set(payload)=={'expected','target','restart'}:result=apply(**payload)
        else: raise ValueError()
        print(json.dumps(result,separators=(',',':')))
    except Exception:
        # Never return stdout from systemctl, wg or the config.
        print('{"error":"WARP preflight/service action failed"}')
        sys.exit(1)
