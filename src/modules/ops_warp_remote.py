"""Fixed SSH-side WARP Native inspector, installer, uninstaller and service manager.

Only the pinned, audited distillium/warp-native v3.0 release and pinned wgcf
v2.3.1 binary are accepted, verified by exact SHA256 before any file is written
or executed. Never pipe curl to sh, change DNS, alter firewall policy outside
the exact inet warp_native kill-switch table, touch other WireGuard units, or
expose WireGuard private keys or WARP account credentials.
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time

CONF = Path('/etc/wireguard/warp.conf')
CRON = Path('/etc/cron.d/warp-native')
WATCH_CONFIG = Path('/opt/warp-native/config.env')
WGCF_DIR = Path('/opt/warp-native/wgcf')
WGCF_ACCOUNT = WGCF_DIR / 'wgcf-account.toml'
WGCF_BIN = Path('/usr/local/bin/wgcf')
WARP_BIN = Path('/usr/local/bin/warp')
BACKUP_ROOT = Path('/var/lib/remnawave-warp-backups')
UNIT = 'wg-quick@warp.service'
GUARD = 'warp-native-killswitch.service'

PINNED_UPSTREAM = '0e72d8e594c6c22aecf2e0842c2730eb470e1a71'
PINNED_UPSTREAM_VERSION = '3.0'
PINNED_INSTALL_SH_URL = (
    'https://raw.githubusercontent.com/distillium/warp-native/'
    '0e72d8e594c6c22aecf2e0842c2730eb470e1a71/install.sh'
)
PINNED_INSTALL_SH_SHA256 = 'afd6db07d6739d0ff5b077f2787ebc6acf1ce83dcb5ffb9023e1a01b778c56c6'
PINNED_WGCF_VERSION = 'v2.3.1'
PINNED_WGCF_ARCH = {
    'x86_64': ('amd64', '4fb7a136aa470ece11d17949c7db07b040ec9c604742dc8680bcf1889f85d0c8'),
    'aarch64': ('arm64', '710ab2d8ac145d81a4cf0c11bdb0e05914f77ae2a45f67b87e718d84b4cb7301'),
    'arm64': ('arm64', '710ab2d8ac145d81a4cf0c11bdb0e05914f77ae2a45f67b87e718d84b4cb7301'),
    'armv7l': ('armv7', 'de57cf6cdc8678cb15ae1cde75dacca39959e30a3a27482a14b9828da2308f03'),
}
WGCF_URL_TMPL = 'https://github.com/ViRb3/wgcf/releases/download/v2.3.1/wgcf_2.3.1_linux_{arch}'
MIRROR_PREFIXES = ('', 'https://gh-proxy.com/', 'https://ghfast.top/', 'https://ghproxy.net/')
WARP_ENDPOINT_V4 = '162.159.192.1:2408'
MIN_FREE_DISK_MB = 150

PINNED_FILES = {
    '/opt/warp-native/warp-killswitch.sh': 'b61a104ec96037a17f330407867e88f97961289e60621b201a15de9aa31b2fff',
    '/etc/systemd/system/warp-native-killswitch.service': 'a35611006e3d990bdb93558d0e0eaf0b34c46f04829f4ec1cf1feed3a04620c3',
    '/etc/systemd/system/nftables.service.d/warp-native-killswitch.conf': 'ba2712d469975efebfb406e7e433485f65967762745b97718f232ff04046f418',
    '/etc/systemd/system/wg-quick@warp.service.d/warp-native-killswitch.conf': '746139bc2cbf0fc326dac995b6eef22b983bc8e22fd1617920b9d9a8c349cf2d',
    '/opt/warp-native/warp-watchdog.sh': 'd8828ffc52e92d50ceb20e485f40614ed1dcb97a72db798099095d12c13412f2',
}
HEREDOC_FILES = {
    '/opt/warp-native/warp-killswitch.sh': ('KILLSWITCH_EOF', 0o755),
    '/etc/systemd/system/warp-native-killswitch.service': ('KILLSWITCH_SERVICE_EOF', 0o644),
    '/etc/systemd/system/nftables.service.d/warp-native-killswitch.conf': ('NFTABLES_DROPIN_EOF', 0o644),
    '/etc/systemd/system/wg-quick@warp.service.d/warp-native-killswitch.conf': ('WARP_DEPENDENCY_EOF', 0o644),
    '/opt/warp-native/warp-watchdog.sh': ('WATCHDOG_EOF', 0o755),
}
DEFAULT_WATCH_CONFIG = (
    '# warp-native watchdog configuration\n'
    '# Edited values take effect on next cron run\n\n'
    '# Cooldown between restarts in seconds (default: 120)\n'
    'RESTART_COOLDOWN=120\n\n'
    '# Max log lines before rotation (default: 1000)\n'
    'LOG_MAX_LINES=1000\n'
).encode('ascii')

INTERVALS = (0, 5, 10, 15, 30)
MAX = 64 * 1024
HEADER = '# warp-native watchdog — checks WARP tunnel health\n'
LINE = '*/{} * * * * root /opt/warp-native/warp-watchdog.sh\n'
BACKUP_ID_RE = re.compile(r'^[a-f0-9]{32}\Z')
PKG_STATE = Path('/var/lib/remnawave-warp-packages.json')
PKG_NAME = re.compile(r'^[a-z0-9][a-z0-9+.-]*(?::[a-z0-9][a-z0-9.-]*)?\Z')
WG_SLICE = r'system-wg\x2dquick.slice'
CGROUP_ROOT = Path('/sys/fs/cgroup')


class WarpError(ValueError):
    """Curated, secret-free error message safe to return to the panel."""


def require(c, message='Unsafe or changed WARP Native installation.'):
    if not c:
        raise WarpError(message)


def read(path, mode=0o022):
    try:
        # All files and ancestors must be root-owned not writable by
        # non-root, and never symlinked. Avoid sourcing any .env content.
        for parent in path.parents:
            s = parent.lstat()
            require(stat.S_ISDIR(s.st_mode) and s.st_uid == 0 and not s.st_mode & 0o022)
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, 'rb') as f:
            s = os.fstat(f.fileno())
            require(stat.S_ISREG(s.st_mode) and s.st_uid == 0 and not s.st_mode & mode and s.st_size <= MAX)
            data = f.read(MAX + 1)
            require(len(data) <= MAX)
            return data
    except FileNotFoundError:
        return None


def sha(value):
    return hashlib.sha256(value).hexdigest() if value is not None else None


def sha_file(path, max_bytes=32 * 1024 * 1024):
    h = hashlib.sha256()
    total = 0
    with open(path, 'rb') as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            total += len(chunk)
            require(total <= max_bytes, 'Превышен допустимый размер загруженного файла.')
            h.update(chunk)
    require(total > 0, 'Загруженный файл пуст.')
    return h.hexdigest()


def ensure_root_dir(path, mode=0o755):
    path.mkdir(parents=True, mode=mode, exist_ok=True)
    os.chown(path, 0, 0)
    os.chmod(path, mode)


def atomic_write(path, data, mode=0o644):
    if not path.parent.exists():
        ensure_root_dir(path.parent, 0o700 if path.parent in (WGCF_DIR, BACKUP_ROOT) else 0o755)
    fd, tmp = tempfile.mkstemp(prefix='.rwx-warp-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as f:
            os.fchown(f.fileno(), 0, 0)
            os.fchmod(f.fileno(), mode)
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        Path(tmp).unlink(missing_ok=True)


def valid_config(raw):
    # Reject all executable wg-quick hooks, DNS manipulation and default
    # table changes. Parse without ever returning a private key to the caller.
    if not raw:
        return False
    try:
        sections = {}
        group = None
        for line in raw.decode('ascii').splitlines():
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            if line in ('[Interface]', '[Peer]'):
                group = line
                require(group not in sections)
                sections[group] = {}
                continue
            require(group and '=' in line)
            k, v = (s.strip() for s in line.split('=', 1))
            require(k not in sections[group] and v)
            sections[group][k] = v
        i = sections['[Interface]']
        p = sections['[Peer]']
        require(set(i) == {'PrivateKey', 'Address', 'MTU', 'Table'})
        require(set(p) == {'PublicKey', 'AllowedIPs', 'Endpoint', 'PersistentKeepalive'})
        require(i['Table'] == 'off' and 1280 <= int(i['MTU']) <= 1500)
        require(ipaddress.ip_interface(i['Address']).version == 4)
        require(p['AllowedIPs'] == '0.0.0.0/0' and p['Endpoint'] == WARP_ENDPOINT_V4 and p['PersistentKeepalive'] == '25')
        for k in (i['PrivateKey'], p['PublicKey']):
            require(len(base64.b64decode(k, validate=True)) == 32)
        return True
    except (ValueError, KeyError, UnicodeError, TypeError):
        return False


def render_warp_conf(raw_profile):
    """Parse wgcf-profile.conf and render deterministic IPv4-only warp.conf."""
    require(isinstance(raw_profile, bytes) and 0 < len(raw_profile) <= MAX, 'Некорректный профиль wgcf.')
    sections = {}
    group = None
    for line in raw_profile.decode('utf-8', 'strict').splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        if line in ('[Interface]', '[Peer]'):
            group = line
            sections[group] = {}
            continue
        if not group or '=' not in line:
            continue
        k, v = (s.strip() for s in line.split('=', 1))
        sections[group].setdefault(k, []).append(v)
    iface = sections.get('[Interface]') or {}
    peer = sections.get('[Peer]') or {}
    priv = (iface.get('PrivateKey') or [''])[0]
    pub = (peer.get('PublicKey') or [''])[0]
    mtu_raw = (iface.get('MTU') or ['1280'])[0]
    mtu = int(mtu_raw)
    require(1280 <= mtu <= 1500, 'Некорректный MTU в профиле wgcf.')
    ipv4_addr = None
    for addr_entry in iface.get('Address') or []:
        for part in addr_entry.split(','):
            part = part.strip()
            if not part:
                continue
            try:
                net = ipaddress.ip_interface(part)
            except ValueError:
                continue
            if net.version == 4:
                ipv4_addr = str(net)
                break
        if ipv4_addr:
            break
    require(ipv4_addr is not None, 'В профиле wgcf отсутствует IPv4-адрес.')
    rendered = (
        '[Interface]\n'
        f'PrivateKey = {priv}\n'
        f'Address = {ipv4_addr}\n'
        f'MTU = {mtu}\n'
        'Table = off\n\n'
        '[Peer]\n'
        f'PublicKey = {pub}\n'
        'AllowedIPs = 0.0.0.0/0\n'
        f'Endpoint = {WARP_ENDPOINT_V4}\n'
        'PersistentKeepalive = 25\n'
    ).encode('ascii')
    require(valid_config(rendered), 'Сгенерированный warp.conf не прошёл проверку безопасности.')
    return rendered


def extract_pinned_files(install_sh_bytes):
    """Extract the 5 audited scripts/units from verified install.sh without executing it."""
    require(sha(install_sh_bytes) == PINNED_INSTALL_SH_SHA256, 'Контрольная сумма install.sh не совпадает с закреплённой.')
    src = install_sh_bytes.decode('utf-8', 'strict')
    extracted = {}
    for path, (marker, mode) in HEREDOC_FILES.items():
        m = re.search("<<'" + re.escape(marker) + "'\n(.*?)\n" + re.escape(marker) + "\n", src, re.S)
        require(m is not None, f'Не найден блок {marker} в проверенном релизе.')
        body = (m.group(1) + '\n').encode('utf-8')
        require(sha(body) == PINNED_FILES[path], f'Контрольная сумма извлечённого файла {path} не совпадает.')
        extracted[path] = (body, mode)
    return extracted


def download_verified(url, expected_sha, dest, max_bytes=32 * 1024 * 1024):
    """Download an HTTPS artifact and verify its exact SHA256 before returning."""
    for prefix in MIRROR_PREFIXES:
        target_url = prefix + url
        dest.unlink(missing_ok=True)
        rc, _ = run([
            'curl', '-fsSL', '--connect-timeout', '15', '--max-time', '120',
            '--proto', '=https', '--proto-redir', '=https',
            '-o', str(dest), target_url,
        ], timeout=130)
        if rc == 0 and dest.is_file():
            try:
                if sha_file(dest, max_bytes=max_bytes) == expected_sha:
                    return True
            except WarpError:
                pass
        dest.unlink(missing_ok=True)
    return False


def watchdog_interval(raw):
    if raw is None:
        return 0
    return next((n for n in INTERVALS[1:] if raw == (HEADER + LINE.format(n)).encode()), None)


def valid_watch_config(raw):
    if raw is None:
        return True
    try:
        vals = {}
        for line in raw.decode('ascii').splitlines():
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            key, value = line.split('=', 1)
            require(key in ('RESTART_COOLDOWN', 'LOG_MAX_LINES') and key not in vals and re.fullmatch(r'[0-9]{1,6}', value))
            vals[key] = int(value)
        return 60 <= vals.get('RESTART_COOLDOWN', 120) <= 86400 and 100 <= vals.get('LOG_MAX_LINES', 1000) <= 100000
    except (UnicodeError, ValueError):
        return False


def run(argv, timeout=8, cwd=None, env=None):
    try:
        p = subprocess.run(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
            cwd=cwd,
            env=env,
            check=False,
        )
        return p.returncode, p.stdout.decode('utf-8', 'replace')[:MAX].strip()
    except (OSError, subprocess.SubprocessError):
        return 255, ''


def active(unit):
    return run(['systemctl', 'is-active', unit])[1] == 'active'


def enabled(unit):
    return run(['systemctl', 'is-enabled', unit])[1] == 'enabled'


def systemctl(*args):
    require(run(['systemctl', *args], timeout=45)[0] == 0, f'Команда systemctl {args[0]} завершилась ошибкой.')


def valid_guard(data):
    """Actual loaded rule, not just an active/exited systemd status."""
    try:
        chain = rules = 0
        for row in json.loads(data)['nftables']:
            if 'metainfo' in row:
                continue
            if 'chain' in row:
                x = row['chain']
                require(x['family'] == 'inet' and x['table'] == 'warp_native' and x['name'] == 'warp_native_killswitch' and x['type'] == 'filter' and x['hook'] == 'output' and x['prio'] == -150 and x['policy'] == 'accept')
                chain += 1
            elif 'rule' in row:
                x = row['rule']
                require(x['family'] == 'inet' and x['table'] == 'warp_native' and x['chain'] == 'warp_native_killswitch')
                expr = [v for v in x['expr'] if 'counter' not in v]
                require(expr == [
                    {'match': {'op': '==', 'left': {'meta': {'key': 'mark'}}, 'right': 51888}},
                    {'match': {'op': '!=', 'left': {'meta': {'key': 'oifname'}}, 'right': 'warp'}},
                    {'drop': None},
                ])
                rules += 1
            else:
                require(False)
        return chain == 1 and rules == 1
    except (ValueError, KeyError, TypeError):
        return False


def reviewed_units():
    # A custom unit or extra drop-in may run arbitrary commands during a
    # restart. Permit only the distribution unit plus reviewed WARP drop-in.
    rc, raw = run(['systemctl', 'show', UNIT, '-p', 'FragmentPath', '-p', 'DropInPaths'])
    if rc != 0:
        return False
    values = dict(line.split('=', 1) for line in raw.splitlines() if '=' in line)
    rc2, guard = run(['systemctl', 'show', GUARD, '-p', 'FragmentPath', '-p', 'DropInPaths'])
    if rc2 != 0:
        return False
    gv = dict(line.split('=', 1) for line in guard.splitlines() if '=' in line)
    return (
        gv.get('FragmentPath') == '/etc/systemd/system/warp-native-killswitch.service'
        and not gv.get('DropInPaths')
        and values.get('FragmentPath') in ('/lib/systemd/system/wg-quick@.service', '/usr/lib/systemd/system/wg-quick@.service')
        and values.get('DropInPaths', '').split() == ['/etc/systemd/system/wg-quick@warp.service.d/warp-native-killswitch.conf']
    )


def status():
    require(os.geteuid() == 0, 'Требуются права root на ноде.')
    conf = read(CONF, 0o077)
    cron = read(CRON)
    watch = read(WATCH_CONFIG)
    files = {p: sha(read(Path(p))) for p in PINNED_FILES}
    installed = conf is not None
    machine = os.uname().machine
    state = {
        'installed': installed,
        'configurationSafe': valid_config(conf),
        'active': active(UNIT),
        'autostart': enabled(UNIT),
        'guardActive': active(GUARD),
        'guardEnabled': enabled(GUARD),
        'guardLoaded': valid_guard(run(['nft', '-j', 'list', 'chain', 'inet', 'warp_native', 'warp_native_killswitch'])[1]),
        'interface': run(['wg', 'show', 'warp', 'public-key'])[0] == 0,
        'watchdogMinutes': watchdog_interval(cron),
        'cronActive': active('cron.service'),
        'reviewedFiles': files == PINNED_FILES and reviewed_units(),
        'watchConfigSafe': valid_watch_config(watch),
        'hasAccount': WGCF_ACCOUNT.is_file() and not WGCF_ACCOUNT.is_symlink(),
        'arch': machine,
        'archSupported': machine in PINNED_WGCF_ARCH,
    }
    # fingerprint includes only hashes/booleans, not the underlying secrets.
    state['staticFingerprint'] = sha(json.dumps({'conf': sha(conf), 'watch': sha(watch), 'files': files}, sort_keys=True).encode())
    state['fingerprint'] = sha(json.dumps({**state, 'cron': sha(cron)}, sort_keys=True).encode())
    state['manageable'] = (
        installed
        and state['configurationSafe']
        and state['reviewedFiles']
        and state['watchConfigSafe']
        and state['watchdogMinutes'] in INTERVALS
        and (state['active'] == state['interface'])
    )
    return state


def probe():
    s = status()
    require(s['active'] and s['guardLoaded'] and s['guardActive'] and s['interface'], 'Интерфейс WARP или kill-switch не активен.')
    rc, out = run(['curl', '-4fsS', '--interface', 'warp', '--connect-timeout', '4', '--max-time', '10', 'https://www.cloudflare.com/cdn-cgi/trace'], 12)
    mode = re.search(r'(?m)^warp=(on|plus)$', out) if rc == 0 else None
    return {'connected': bool(mode), 'mode': mode[1] if mode else 'unknown'}


def write_cron(minutes, expected):
    require(minutes in INTERVALS and watchdog_interval(read(CRON)) == expected)
    if minutes == 0:
        CRON.unlink(missing_ok=True)
        return
    fd, p = tempfile.mkstemp(prefix='.rwx-warp-', dir=CRON.parent)
    try:
        with os.fdopen(fd, 'wb') as f:
            os.fchmod(f.fileno(), 0o644)
            f.write((HEADER + LINE.format(minutes)).encode())
            f.flush()
            os.fsync(f.fileno())
        require(watchdog_interval(read(CRON)) == expected)
        os.replace(p, CRON)
    finally:
        Path(p).unlink(missing_ok=True)


def wait_watchdog_idle():
    # A cron invocation may already be running. Never race it with a stop or
    # restart. pgrep excludes itself; the helper source is provided on stdin.
    for _ in range(10):
        rc, _ = run(['pgrep', '-f', '/opt/warp-native/warp-watchdog.sh'])
        if rc == 1:
            return
        require(rc == 0)
        time.sleep(2)
    require(False, 'Watchdog не завершился вовремя.')


def apply(expected, target, restart=False):
    """Change only autostart, runtime and the exact upstream watchdog entry.
    Intermediate stop is fail-closed (guard remains loaded)."""
    old = status()
    require(old['fingerprint'] == expected and old['manageable'])
    require(
        set(target) == {'active', 'autostart', 'watchdogMinutes'}
        and type(target['active']) is bool
        and type(target['autostart']) is bool
        and type(target['watchdogMinutes']) is int
        and target['watchdogMinutes'] in INTERVALS
        and type(restart) is bool
    )
    require(not target['watchdogMinutes'] or (target['active'] and old['cronActive']))
    # Disable exact existing watchdog BEFORE any intentional stop/restart.
    if old['watchdogMinutes'] and (not target['active'] or restart or old['watchdogMinutes'] != target['watchdogMinutes']):
        write_cron(0, old['watchdogMinutes'])
    if not target['active'] or restart:
        wait_watchdog_idle()
    now = status()
    if target['active']:
        require(now['guardEnabled'] and now['guardActive'] and now['guardLoaded'])
        if not now['active']:
            systemctl('start', UNIT)
        elif restart:
            systemctl('restart', UNIT)
        require(probe()['connected'])
    elif now['active']:
        # The kill-switch unit has no PartOf= relationship with this service.
        # Never stop/disable it; marked traffic must remain fail-closed.
        require(now['guardActive'] and now['guardLoaded'])
        systemctl('stop', UNIT)
    if enabled(UNIT) != target['autostart']:
        systemctl('enable' if target['autostart'] else 'disable', UNIT)
    now = status()
    if now['watchdogMinutes'] != target['watchdogMinutes']:
        write_cron(target['watchdogMinutes'], now['watchdogMinutes'])
    final = status()
    require(all(final[k] == v for k, v in target.items()) and final['guardLoaded'] and final['guardActive'])
    return final


def preflight_install(watchdog_minutes=5):
    """Read-only preflight before installing pinned distillium WARP Native v3.0."""
    require(type(watchdog_minutes) is int and watchdog_minutes in INTERVALS, 'Некорректный интервал watchdog.')
    s = status()
    machine = s['arch']
    errors = []
    arch_ok = machine in PINNED_WGCF_ARCH
    if not arch_ok:
        errors.append(f'Архитектура {machine} не поддерживается закреплённым wgcf {PINNED_WGCF_VERSION}.')

    existing_markers = [CONF, CRON, *[Path(p) for p in PINNED_FILES]]
    no_existing = not any(p.exists() or p.is_symlink() for p in existing_markers)
    if not no_existing:
        errors.append('WARP Native или его файлы уже присутствуют на ноде.')

    iface_free = run(['ip', 'link', 'show', 'warp'])[0] != 0 and not s['active']
    if not iface_free:
        errors.append('Интерфейс warp или служба wg-quick@warp уже активны.')

    st = os.statvfs('/')
    free_mb = (st.f_bavail * st.f_frsize) // (1024 * 1024)
    disk_ok = free_mb >= MIN_FREE_DISK_MB
    if not disk_ok:
        errors.append(f'Недостаточно свободного места на диске: {free_mb} МБ (нужно не менее {MIN_FREE_DISK_MB} МБ).')

    wg_kernel = Path('/sys/module/wireguard').is_dir() or run(['modprobe', '-n', 'wireguard'])[0] == 0
    if not wg_kernel:
        errors.append('Ядро ноды не поддерживает WireGuard (модуль wireguard недоступен).')

    nft_kernel = (
        Path('/sys/module/nf_tables').is_dir()
        or run(['modprobe', '-n', 'nf_tables'])[0] == 0
        or run(['nft', 'list', 'tables'])[0] == 0
    )
    if not nft_kernel:
        errors.append('Ядро ноды не поддерживает nftables (требуется для kill-switch).')

    systemd_ok = run(['systemctl', '--version'])[0] == 0
    if not systemd_ok:
        errors.append('systemd недоступен на ноде.')

    curl_ok = shutil.which('curl') is not None
    if not curl_ok:
        errors.append('На ноде не установлен curl.')

    wg_installed = shutil.which('wg') is not None and shutil.which('wg-quick') is not None
    nft_installed = shutil.which('nft') is not None
    apt_ok = shutil.which('apt-get') is not None
    pkg_ok = (wg_installed and nft_installed) or apt_ok
    if not pkg_ok:
        errors.append('Отсутствуют wireguard-tools или nftables, и apt-get недоступен.')

    ipv4_route = bool(run(['ip', '-4', 'route', 'show', 'default'])[1])
    if not ipv4_route:
        errors.append('Отсутствует маршрут IPv4 по умолчанию (WARP Native использует IPv4 endpoint 162.159.192.1:2408).')

    cron_ok = watchdog_minutes == 0 or s['cronActive']
    if not cron_ok:
        errors.append('Служба cron.service не активна; отключите watchdog или запустите cron.')

    return {
        'ok': not errors,
        'errors': errors,
        'arch': machine,
        'wgcfArch': PINNED_WGCF_ARCH[machine][0] if arch_ok else None,
        'freeMb': free_mb,
        'hasExistingAccount': s['hasAccount'],
        'wgInstalled': wg_installed,
        'nftInstalled': nft_installed,
        'fingerprint': s['fingerprint'],
        'pinned': {
            'upstream': PINNED_UPSTREAM,
            'upstreamVersion': PINNED_UPSTREAM_VERSION,
            'installShSha256': PINNED_INSTALL_SH_SHA256,
            'wgcfVersion': PINNED_WGCF_VERSION,
            'wgcfSha256': PINNED_WGCF_ARCH[machine][1] if arch_ok else None,
        },
        'checks': {
            'arch': arch_ok,
            'noExistingInstall': no_existing,
            'noConflictingInterface': iface_free,
            'freeDisk': disk_ok,
            'kernelWireguard': wg_kernel,
            'kernelNftables': nft_kernel,
            'systemd': systemd_ok,
            'curl': curl_ok,
            'packages': pkg_ok,
            'ipv4DefaultRoute': ipv4_route,
            'cron': cron_ok,
        },
    }


def _cleanup_warp_runtime(preserve_account=False, remove_wgcf=True, remove_wg_dir=False):
    """Best-effort deterministic removal of WARP runtime, units and files."""
    CRON.unlink(missing_ok=True)
    try:
        wait_watchdog_idle()
    except WarpError:
        pass
    run(['systemctl', 'disable', '--now', UNIT], timeout=30)
    if run(['ip', 'link', 'show', 'warp'])[0] == 0:
        if run(['wg-quick', 'down', 'warp'], timeout=20)[0] != 0:
            run(['ip', 'link', 'delete', 'warp'], timeout=15)
    run(['systemctl', 'disable', '--now', GUARD], timeout=30)
    run(['nft', 'delete', 'table', 'inet', 'warp_native'], timeout=15)

    for unit_path in (
        '/etc/systemd/system/warp-native-killswitch.service',
        '/etc/systemd/system/wg-quick@warp.service.d/warp-native-killswitch.conf',
        '/etc/systemd/system/nftables.service.d/warp-native-killswitch.conf',
    ):
        Path(unit_path).unlink(missing_ok=True)
    for drop_dir in (
        Path('/etc/systemd/system/wg-quick@warp.service.d'),
        Path('/etc/systemd/system/nftables.service.d'),
    ):
        try:
            drop_dir.rmdir()
        except OSError:
            pass
    run(['systemctl', 'daemon-reload'], timeout=30)
    run(['systemctl', 'reset-failed', UNIT, GUARD], timeout=15)

    CONF.unlink(missing_ok=True)
    if remove_wg_dir:
        try:
            CONF.parent.rmdir()
        except OSError:
            pass
    WARP_BIN.unlink(missing_ok=True)
    if remove_wgcf:
        WGCF_BIN.unlink(missing_ok=True)

    opt_dir = Path('/opt/warp-native')
    if opt_dir.exists():
        if preserve_account and WGCF_ACCOUNT.is_file() and not WGCF_ACCOUNT.is_symlink():
            for child in list(opt_dir.iterdir()):
                if child == WGCF_DIR:
                    for sub in list(WGCF_DIR.iterdir()):
                        if sub != WGCF_ACCOUNT:
                            if sub.is_dir() and not sub.is_symlink():
                                shutil.rmtree(sub, ignore_errors=True)
                            else:
                                sub.unlink(missing_ok=True)
                else:
                    if child.is_dir() and not child.is_symlink():
                        shutil.rmtree(child, ignore_errors=True)
                    else:
                        child.unlink(missing_ok=True)
            os.chmod(WGCF_DIR, 0o700)
            os.chmod(WGCF_ACCOUNT, 0o600)
        else:
            shutil.rmtree(opt_dir, ignore_errors=True)


def _pkg_command(argv, timeout=30, env=None):
    """Like run(), but does not truncate the package database listing."""
    try:
        p = subprocess.run(
            argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, timeout=timeout,
            env=env if env is not None else {**os.environ, 'LC_ALL': 'C'}, check=False,
        )
        return p.returncode, p.stdout.decode('utf-8', 'replace').strip('\n')
    except (OSError, subprocess.SubprocessError):
        return 255, ''


def _base_pkg(name):
    return name.split(':', 1)[0]


def _valid_pkg(name):
    require(isinstance(name, str) and PKG_NAME.fullmatch(name) and name.split(':', 1)[0][-1:].isalnum(),
            'Некорректное имя пакета в записи установки WARP.')
    return name


def _dependency_groups(value):
    groups = []
    for group in value.split(','):
        alternatives = []
        for alt in group.split('|'):
            parts = alt.strip().split()
            if parts:
                alternatives.append(_base_pkg(parts[0]))
        if alternatives:
            groups.append(alternatives)
    return groups


def _dpkg():
    rc, out = _pkg_command([
        'dpkg-query', '-W',
        '-f=${binary:Package}\t${db:Status-Status}\t${Pre-Depends},${Depends}\t${Provides}\n',
    ])
    require(rc == 0 and out, 'Не удалось прочитать базу установленных пакетов dpkg.')
    result = {}
    for line in out.splitlines():
        fields = line.split('\t')
        require(len(fields) == 4, 'Не удалось разобрать базу установленных пакетов dpkg.')
        name, state, depends, provides = fields
        result[name] = {
            'state': state,
            'present': state not in ('not-installed', 'config-files', ''),
            'depends': _dependency_groups(depends),
            'provides': [a for group in _dependency_groups(provides) for a in group],
        }
    return result


def _pkg_blocks_ownership(info):
    # Residual configuration from a previously removed package belongs to the
    # user; purging it later would delete that earlier configuration.
    return bool(info and (info['present'] or info['state'] == 'config-files'))


def _resolve_pkg(name, db):
    if name in db:
        return name
    _valid_pkg(name)
    matches = [n for n in db if _base_pkg(n) == _base_pkg(name)]
    if len(matches) == 1:
        return matches[0]
    return name


def _apt_names(out, verbs):
    names = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] in verbs:
            names.append(_valid_pkg(parts[1]))
    return names


def _save_pkg_state(record):
    data = json.dumps(record, sort_keys=True).encode('utf-8')
    require(len(data) <= MAX, 'Слишком большая запись пакетов WARP.')
    atomic_write(PKG_STATE, data, 0o600)


def _load_pkg_state():
    raw = read(PKG_STATE, 0o077)
    if raw is None:
        return None
    try:
        record = json.loads(raw)
    except (ValueError, UnicodeError):
        raise WarpError('Запись пакетов установки WARP повреждена.') from None
    require(isinstance(record, dict) and record.get('version') == 1,
            'Запись пакетов установки WARP повреждена.')
    for key in ('requested', 'absentBefore', 'added'):
        require(isinstance(record.get(key), list), 'Запись пакетов установки WARP повреждена.')
        for name in record[key]:
            _valid_pkg(name)
    require(set(record['added']) <= set(record['absentBefore']),
            'Запись пакетов установки WARP повреждена.')
    return record


def _provides(info_name, info, dep):
    return _base_pkg(info_name) == dep or dep in info['provides']


def _closure(roots, db, allowed):
    """Packages in allowed that are reachable from roots through dependencies."""
    found = set()
    stack = [r for r in allowed if any(_base_pkg(r) == _base_pkg(root) for root in roots)]
    while stack:
        name = stack.pop()
        if name in found:
            continue
        found.add(name)
        info = db.get(name)
        if not info:
            continue
        for group in info['depends']:
            for dep in group:
                for other in allowed:
                    if other not in found and other in db and _provides(other, db[other], dep):
                        stack.append(other)
    return found


def _record_installed_packages(record, before, planned, requested):
    after = _dpkg()
    new = {n for n, info in after.items() if info['present'] and not _pkg_blocks_ownership(before.get(n))}
    owned = (set(planned) & new) | _closure(requested, after, new)
    owned = {_valid_pkg(n) for n in owned}
    record['absentBefore'] = sorted(set(record['absentBefore']) | owned)
    record['added'] = sorted(owned)
    _save_pkg_state(record)


def _systemd_rows(pattern):
    rc, out = run(['systemctl', 'list-units', '--all', '--plain', '--no-legend', '--no-pager', pattern])
    require(rc == 0, 'Не удалось проверить службы systemd.')
    rows = []
    for line in out.splitlines():
        parts = line.lstrip('●* ').split()
        if len(parts) >= 3:
            rows.append((parts[0], parts[2]))
    return rows


def _other_wg_usage():
    """Return reasons why another WireGuard setup may still need wireguard-tools."""
    reasons = []
    directory = CONF.parent
    if directory.is_dir():
        if any(p.name != CONF.name and p.name.endswith('.conf') for p in directory.iterdir()):
            reasons.append('другие конфигурации в /etc/wireguard')

    interfaces = set()
    rc, out = _pkg_command(['ip', '-j', '-d', 'link', 'show'])
    require(rc == 0, 'Не удалось проверить сетевые интерфейсы.')
    for link in json.loads(out):
        if (link.get('linkinfo') or {}).get('info_kind') == 'wireguard':
            interfaces.add(link.get('ifname'))
    net = Path('/sys/class/net')
    if net.is_dir():
        for dev in net.iterdir():
            try:
                if 'DEVTYPE=wireguard' in (dev / 'uevent').read_text().splitlines():
                    interfaces.add(dev.name)
            except FileNotFoundError:
                pass
    if shutil.which('wg'):
        rc, out = run(['wg', 'show', 'interfaces'])
        if rc == 0:
            interfaces.update(out.split())
    interfaces.discard('warp')
    interfaces.discard(None)
    if interfaces:
        reasons.append('другие интерфейсы WireGuard: ' + ', '.join(sorted(interfaces)))

    others = set()
    for unit, state in _systemd_rows('wg-quick@*.service'):
        if unit not in (UNIT, 'wg-quick@.service') and state in ('active', 'activating', 'deactivating', 'reloading'):
            others.add(unit)
    for root in ('/etc/systemd/system', '/run/systemd/system'):
        for link in Path(root).glob('*.wants/wg-quick@*.service'):
            if link.name not in (UNIT, 'wg-quick@.service'):
                others.add(link.name)
        for link in Path(root).glob('*.requires/wg-quick@*.service'):
            if link.name not in (UNIT, 'wg-quick@.service'):
                others.add(link.name)
    if others:
        reasons.append('другие службы WireGuard: ' + ', '.join(sorted(others)))
    return reasons


def _stop_empty_wg_slice():
    """Stop only an empty implicit wg-quick slice; never stop another tunnel."""
    try:
        rows = _systemd_rows(WG_SLICE)
        state = next((st for unit, st in rows if unit == WG_SLICE), None)
        if state is None:
            return True
        for unit, st in _systemd_rows('wg-quick@*.service'):
            if st in ('active', 'activating', 'deactivating', 'reloading'):
                return False
        for unit, st in _systemd_rows(r'system-wg\x2dquick-*.slice'):
            if st in ('active', 'activating', 'deactivating', 'reloading'):
                return False

        rc, out = run(['systemctl', 'show', WG_SLICE, '-p', 'ControlGroup'])
        if rc != 0:
            return False
        paths = [
            CGROUP_ROOT / 'system.slice' / WG_SLICE,
            CGROUP_ROOT / 'systemd' / 'system.slice' / WG_SLICE,
        ]
        cg = out.split('=', 1)[1].strip() if '=' in out else ''
        if cg:
            paths.extend([CGROUP_ROOT / cg.lstrip('/'), CGROUP_ROOT / 'systemd' / cg.lstrip('/')])
        for path in paths:
            if not path.is_dir():
                continue
            if any(child.is_dir() for child in path.iterdir()):
                return False
            procs = path / 'cgroup.procs'
            if procs.exists() and procs.read_text().strip():
                return False

        if state != 'inactive':
            rc, _ = run(['systemctl', 'stop', WG_SLICE], timeout=30)
            if rc != 0:
                return False
        if state == 'failed':
            run(['systemctl', 'reset-failed', WG_SLICE], timeout=15)
        return not any(unit == WG_SLICE and st != 'inactive' for unit, st in _systemd_rows(WG_SLICE))
    except Exception:
        return False


def _protect_dependents(candidates, db):
    """Keep candidates required by any installed package that will remain."""
    candidates = set(candidates)
    if not candidates:
        return candidates
    present = {n for n, info in db.items() if info['present']}
    providers = {}
    for n in present:
        for dep in {_base_pkg(n), *db[n]['provides']}:
            providers.setdefault(dep, set()).add(n)
    while True:
        remaining = present - candidates
        blocked = set()
        for name in remaining:
            for group in db[name]['depends']:
                available = set()
                for dep in group:
                    available.update(providers.get(dep, ()))
                if available & candidates and not available & remaining:
                    blocked.update(available & candidates)
        if not blocked:
            return candidates
        candidates -= blocked


def _remove_packages(allow_legacy=False):
    result = {'legacy': False, 'purged': [], 'kept': [], 'failed': [], 'messages': []}
    candidates = []
    try:
        record = _load_pkg_state()
    except Exception:
        result['failed'] = ['unknown']
        result['messages'].append('Не удалось прочитать запись пакетов установки WARP; пакеты оставлены.')
        return result

    try:
        if record is None:
            if not allow_legacy:
                return result
            result['legacy'] = True
            if not shutil.which('dpkg-query'):
                result['kept'] = ['wireguard-tools'] if shutil.which('wg') else []
                result['messages'].append('Старая установка WARP: dpkg недоступен, пакеты не удалялись.')
                return result
            candidates = ['wireguard-tools']
        else:
            candidates = list(record['added'])
            if not candidates:
                PKG_STATE.unlink(missing_ok=True)
                return result

        db = _dpkg()
        candidates = sorted({_resolve_pkg(n, db) for n in candidates})
        candidates = [n for n in candidates if n in db and (db[n]['present'] or (
            record is not None and db[n]['state'] == 'config-files'))]

        selected = set(candidates)
        if selected:
            # Preserve WireGuard tools whenever another tunnel now uses them.
            wg_roots = [n for n in selected if _base_pkg(n) in ('wireguard-tools', 'wireguard')]
            if wg_roots:
                try:
                    usage = _other_wg_usage()
                except Exception:
                    usage = ['не удалось проверить другие подключения WireGuard']
                if usage:
                    # Keep nftables-only dependencies removable only if safe;
                    # protecting all shared dependencies is safer.
                    wg_only = _closure(wg_roots, db, selected)
                    selected -= wg_only
                    result['messages'].append(
                        ('Установка создана предыдущей версией без записи пакетов. ' if record is None else '')
                        + 'wireguard-tools оставлен: ' + '; '.join(usage) + '.'
                    )

        protected = _protect_dependents(selected, db)
        if protected != selected:
            result['messages'].append('Часть пакетов оставлена: они нужны другим установленным пакетам.')
        selected = protected

        if selected:
            env = {**os.environ, 'DEBIAN_FRONTEND': 'noninteractive', 'LC_ALL': 'C'}
            ordered = sorted(selected)
            rc, sim = _pkg_command(['apt-get', '-s', 'purge', '-y', *ordered], timeout=120, env=env)
            removals = {_resolve_pkg(n, db) for n in _apt_names(sim, ('Remv', 'Purg'))}
            changes = _apt_names(sim, ('Inst',))
            if rc != 0 or changes or not removals <= selected:
                result['failed'] = ordered
                result['messages'].append(
                    'Пакеты не удалены: проверка apt не подтвердила удаление только пакетов, добавленных WARP.'
                )
                selected = set()
            else:
                purge_rc, _ = _pkg_command(['apt-get', 'purge', '-y', *ordered], timeout=180, env=env)
                after = _dpkg()
                gone = {n for n in selected if n not in after or after[n]['state'] == 'not-installed'}
                result['purged'] = sorted(gone)
                remaining = sorted(selected - gone)
                if remaining or purge_rc != 0:
                    result['failed'] = remaining or ordered
                    if not remaining:
                        result['messages'].append('apt-get purge завершился с ошибкой, хотя пакеты уже отсутствуют.')
                    else:
                        result['messages'].append('Не удалось полностью удалить пакеты: ' + ', '.join(remaining) + '.')
                selected = set(remaining)

        result['kept'] = sorted(set(candidates) - set(result['purged']) - set(result['failed']))
        if result['purged']:
            result['messages'].insert(0, 'Удалены пакеты: ' + ', '.join(result['purged']) + '.')
        if record is not None:
            if result['failed']:
                # Keep only unresolved packages for diagnostics; recovery may retry.
                record['added'] = sorted(n for n in result['failed'] if n in record['absentBefore'])
                _save_pkg_state(record)
            else:
                PKG_STATE.unlink(missing_ok=True)
        return result
    except Exception:
        known_failed = set(result['failed'])
        result['failed'] = sorted((known_failed | (set(candidates) - set(result['purged']) - set(result['kept']))) or ({'unknown'} if not result['purged'] else set()))
        result['messages'].append('Не удалось завершить удаление пакетов WARP Native.')
        return result


def install(expected, target):
    """Install pinned distillium/warp-native v3.0 + wgcf v2.3.1 deterministically."""
    require(
        set(target) == {'active', 'autostart', 'watchdogMinutes'}
        and target['active'] is True
        and type(target['autostart']) is bool
        and type(target['watchdogMinutes']) is int
        and target['watchdogMinutes'] in INTERVALS,
        'Некорректные параметры установки WARP.',
    )
    pre = preflight_install(target['watchdogMinutes'])
    require(pre['fingerprint'] == expected, 'Состояние ноды изменилось перед установкой.')
    require(pre['ok'], '; '.join(pre['errors']) or 'Проверка перед установкой не прошла.')

    had_wg_dir = CONF.parent.is_dir()
    had_account = WGCF_ACCOUNT.is_file() and not WGCF_ACCOUNT.is_symlink()
    had_wgcf = WGCF_BIN.is_file() and not WGCF_BIN.is_symlink()
    wgcf_arch, wgcf_sha = PINNED_WGCF_ARCH[pre['arch']]

    # Phase 1: download and verify ALL pinned artifacts before touching the system.
    with tempfile.TemporaryDirectory(prefix='.rwx-warp-dl-') as tmpdir:
        os.chmod(tmpdir, 0o700)
        install_sh_path = Path(tmpdir) / 'install.sh'
        wgcf_tmp_path = Path(tmpdir) / 'wgcf'
        require(
            download_verified(PINNED_INSTALL_SH_URL, PINNED_INSTALL_SH_SHA256, install_sh_path, max_bytes=256 * 1024),
            'Не удалось загрузить или проверить SHA256 релиза distillium/warp-native v3.0.',
        )
        extracted = extract_pinned_files(install_sh_path.read_bytes())
        require(
            download_verified(WGCF_URL_TMPL.format(arch=wgcf_arch), wgcf_sha, wgcf_tmp_path, max_bytes=32 * 1024 * 1024),
            f'Не удалось загрузить или проверить SHA256 бинарного файла wgcf {PINNED_WGCF_VERSION}.',
        )
        wgcf_bytes = wgcf_tmp_path.read_bytes()

    # Phase 2: mutate system state with full rollback on any failure.
    pkg_tracking = False
    try:
        # Never inherit package ownership from an earlier installation.
        PKG_STATE.unlink(missing_ok=True)
        missing_pkgs = []
        if not pre['wgInstalled']:
            missing_pkgs.append('wireguard-tools')
        if not pre['nftInstalled']:
            missing_pkgs.append('nftables')
        record = {'version': 1, 'requested': missing_pkgs, 'absentBefore': [], 'added': []}
        _save_pkg_state(record)
        pkg_tracking = True
        if missing_pkgs:
            env = {**os.environ, 'DEBIAN_FRONTEND': 'noninteractive'}
            require(run(['apt-get', 'update', '-qq'], timeout=120, env=env)[0] == 0, 'Не удалось обновить индекс пакетов apt.')
            before = _dpkg()
            rc, sim = _pkg_command(
                ['apt-get', '-s', 'install', '-y', '--no-install-recommends', *missing_pkgs],
                timeout=120, env={**env, 'LC_ALL': 'C'},
            )
            require(rc == 0, f'Не удалось определить зависимости пакетов: {", ".join(missing_pkgs)}.')
            planned = []
            for name in _apt_names(sim, ('Inst',)):
                name = _resolve_pkg(name, before)
                if name not in planned and not _pkg_blocks_ownership(before.get(name)):
                    planned.append(name)
            record['absentBefore'] = sorted(set(planned) | {
                n for n in missing_pkgs if not _pkg_blocks_ownership(before.get(n))
            })
            # Provisional record survives an interrupted apt installation.
            record['added'] = list(planned)
            _save_pkg_state(record)
            try:
                installed_rc = run(['apt-get', 'install', '-y', '--no-install-recommends', *missing_pkgs], timeout=180, env=env)[0]
            finally:
                _record_installed_packages(record, before, planned, missing_pkgs)
            require(
                installed_rc == 0,
                f'Не удалось установить пакеты: {", ".join(missing_pkgs)}.',
            )
        if not Path('/sys/module/wireguard').is_dir():
            run(['modprobe', 'wireguard'], timeout=15)

        atomic_write(WGCF_BIN, wgcf_bytes, 0o755)
        ensure_root_dir(Path('/opt/warp-native'), 0o755)
        ensure_root_dir(WGCF_DIR, 0o700)
        ensure_root_dir(Path('/opt/warp-native/logs'), 0o755)

        if not WGCF_ACCOUNT.is_file():
            rc, _ = run([str(WGCF_BIN), 'register', '--accept-tos'], timeout=60, cwd=str(WGCF_DIR))
            if rc != 0 and not WGCF_ACCOUNT.is_file():
                time.sleep(2)
                run([str(WGCF_BIN), 'register', '--accept-tos'], timeout=60, cwd=str(WGCF_DIR))
            require(WGCF_ACCOUNT.is_file() and not WGCF_ACCOUNT.is_symlink(), 'Регистрация аккаунта WARP через wgcf не удалась.')
        os.chown(WGCF_ACCOUNT, 0, 0)
        os.chmod(WGCF_ACCOUNT, 0o600)

        profile_path = WGCF_DIR / 'wgcf-profile.conf'
        profile_path.unlink(missing_ok=True)
        require(
            run([str(WGCF_BIN), 'generate'], timeout=30, cwd=str(WGCF_DIR))[0] == 0 and profile_path.is_file(),
            'Генерация WireGuard-профиля через wgcf не удалась.',
        )
        warp_conf_bytes = render_warp_conf(profile_path.read_bytes())
        profile_path.unlink(missing_ok=True)

        ensure_root_dir(CONF.parent, 0o755)
        atomic_write(CONF, warp_conf_bytes, 0o600)
        atomic_write(WATCH_CONFIG, DEFAULT_WATCH_CONFIG, 0o644)

        for path_str, (body, mode) in extracted.items():
            atomic_write(Path(path_str), body, mode)

        systemctl('daemon-reload')
        systemctl('enable', '--now', GUARD)
        require(
            valid_guard(run(['nft', '-j', 'list', 'chain', 'inet', 'warp_native', 'warp_native_killswitch'])[1]),
            'Kill-switch nftables не подтвердил правило mark 51888.',
        )
        systemctl('start', UNIT)

        # Wait up to 15s for WireGuard handshake, then confirm Cloudflare WARP trace.
        for _ in range(15):
            _, hs = run(['wg', 'show', 'warp', 'latest-handshakes'])
            parts = hs.split()
            if len(parts) >= 2 and parts[1].isdigit() and int(parts[1]) > 0:
                break
            time.sleep(1)

        probe_res = {'connected': False, 'mode': 'unknown'}
        for attempt in range(4):
            try:
                probe_res = probe()
                if probe_res.get('connected'):
                    break
            except WarpError:
                pass
            if attempt < 3:
                time.sleep(2)
        require(probe_res.get('connected') is True, 'Cloudflare не подтвердил выход через интерфейс warp (warp=on/plus).')

        if enabled(UNIT) != target['autostart']:
            systemctl('enable' if target['autostart'] else 'disable', UNIT)
        if target['watchdogMinutes'] > 0:
            write_cron(target['watchdogMinutes'], 0)

        final = status()
        require(
            final['manageable']
            and final['active']
            and final['interface']
            and final['guardLoaded']
            and final['autostart'] == target['autostart']
            and final['watchdogMinutes'] == target['watchdogMinutes'],
            'Постпроверка установки WARP Native не подтвердила целевое состояние.',
        )
        return {**final, 'probe': probe_res, 'pinned': pre['pinned']}
    except Exception:
        _cleanup_warp_runtime(preserve_account=had_account, remove_wgcf=not had_wgcf, remove_wg_dir=not had_wg_dir)
        if pkg_tracking:
            _remove_packages(allow_legacy=False)
        _stop_empty_wg_slice()
        raise


def uninstall(expected, keep_account=False, backup_id=''):
    """Back up WARP config/account (root-only) and remove all WARP Native artifacts."""
    require(type(keep_account) is bool, 'Некорректный параметр keepAccount.')
    require(isinstance(backup_id, str) and BACKUP_ID_RE.fullmatch(backup_id), 'Некорректный идентификатор бэкапа.')
    old = status()
    require(old['fingerprint'] == expected, 'Состояние ноды изменилось перед удалением.')
    require(old['installed'], 'WARP Native не установлен на ноде.')

    ensure_root_dir(BACKUP_ROOT, 0o700)
    backup_dir = BACKUP_ROOT / ('uninstall-' + backup_id)
    ensure_root_dir(backup_dir, 0o700)
    for src, name, mode in (
        (CONF, 'warp.conf', 0o600),
        (WGCF_ACCOUNT, 'wgcf-account.toml', 0o600),
        (WATCH_CONFIG, 'config.env', 0o644),
        (CRON, 'warp-native.cron', 0o644),
    ):
        if src.is_file() and not src.is_symlink():
            data = read(src, 0o077 if mode == 0o600 else 0o022)
            if data is not None:
                atomic_write(backup_dir / name, data, mode)
    meta = {
        'active': old['active'],
        'autostart': old['autostart'],
        'watchdogMinutes': old['watchdogMinutes'],
        'keepAccount': keep_account,
        'hadAccount': old['hasAccount'],
        'timestamp': int(time.time()),
    }
    atomic_write(backup_dir / 'state.json', json.dumps(meta, sort_keys=True).encode('utf-8'), 0o600)

    other_wg = any(p.name != 'warp.conf' for p in CONF.parent.iterdir()) if CONF.parent.is_dir() else False
    _cleanup_warp_runtime(preserve_account=keep_account, remove_wgcf=True, remove_wg_dir=not other_wg)
    packages = _remove_packages(allow_legacy=True)
    slice_stopped = _stop_empty_wg_slice()

    final = status()
    require(
        not final['installed']
        and not final['active']
        and not final['interface']
        and not final['guardLoaded']
        and final['watchdogMinutes'] == 0,
        'Постпроверка удаления WARP Native не подтвердила чистое состояние.',
    )
    return {
        **final,
        'backupPath': str(backup_dir),
        'accountKept': bool(keep_account and final['hasAccount']),
        'packages': packages,
        'wgSliceStopped': slice_stopped,
    }


def cleanup_partial(preserve_account=False):
    """Recovery helper for an interrupted install operation."""
    require(type(preserve_account) is bool)
    other_wg = any(p.name != 'warp.conf' for p in CONF.parent.iterdir()) if CONF.parent.is_dir() else False
    _cleanup_warp_runtime(preserve_account=preserve_account, remove_wgcf=True, remove_wg_dir=not other_wg)
    packages = _remove_packages(allow_legacy=False)
    _stop_empty_wg_slice()
    require(not packages['failed'], 'Не удалось удалить пакеты, установленные вместе с WARP Native.')
    final = status()
    require(not final['installed'] and not final['active'] and not final['interface'] and not final['guardLoaded'])
    return final


if __name__ == '__main__':
    try:
        payload = json.loads(base64.b64decode(sys.argv[1], validate=True))
        action = payload.pop('action')
        if action == 'status' and not payload:
            result = status()
        elif action == 'probe' and not payload:
            result = probe()
        elif action == 'apply' and set(payload) == {'expected', 'target', 'restart'}:
            result = apply(**payload)
        elif action == 'preflight_install' and set(payload) == {'watchdogMinutes'}:
            result = preflight_install(payload['watchdogMinutes'])
        elif action == 'install' and set(payload) == {'expected', 'target'}:
            result = install(**payload)
        elif action == 'uninstall' and set(payload) == {'expected', 'keepAccount', 'backupId'}:
            result = uninstall(payload['expected'], payload['keepAccount'], payload['backupId'])
        elif action == 'cleanup_partial' and set(payload) == {'preserveAccount'}:
            result = cleanup_partial(payload['preserveAccount'])
        else:
            raise WarpError('Неизвестное действие WARP.')
        print(json.dumps(result, separators=(',', ':')))
    except WarpError as e:
        # Only curated, secret-free messages are emitted.
        print(json.dumps({'error': str(e)}, separators=(',', ':')))
        sys.exit(0 if locals().get('action') in ('preflight_install', 'install', 'uninstall', 'cleanup_partial') else 1)
    except Exception:
        # Never return stdout from systemctl, wg or the config.
        print('{"error":"WARP preflight/service action failed"}')
        sys.exit(1)
