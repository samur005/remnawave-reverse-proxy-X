"""Experimental, not registered in the shipping host-daemon action table.

A reverse cascade is a separate, additive VLESS client inbound -> VLESS
outbound over an authenticated loopback-only reverse SSH transport -> exit.
Never reuse or change an existing manually managed tunnel.
"""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import time
import uuid

import ops_backup_checker
import ops_bridge as b

# Deliberately separate feature gate until real integration/rollback passed.
ACTIONS = frozenset({"tunnels.cascade.catalog", "tunnels.cascade.plan",
                     "tunnels.cascade.apply", "tunnels.cascade.status",
                     "tunnels.cascade.recover",
                     "tunnels.cascade.remove.plan", "tunnels.cascade.remove.apply",
                     "tunnels.cascade.jump.plan", "tunnels.cascade.jump.apply"})
PANEL_JUMP_ID = "panel"
PANEL_JUMP_NAME = "Панель (текущий сервер)"
PANEL_CONFIGURED_ADDR = "__panel__"
OPTIONAL_SPEC_KEYS = frozenset({"jumpUuid"})
SUPPORTED = ACTIONS
STATE_DIR = Path("/var/lib/remnawave-maintenance/cascades")
PLAN_TTL = 300
SPEC_KEYS = frozenset({"entryUuid", "exitUuid", "sourceHostUuid", "clientPort",
                       "bridgePort", "tunnelPort", "sshPort", "mode", "remark", "squadUuids"})
ID = re.compile(r"[0-9a-f]{32}\Z")
require = b.require
BridgeError = b.BridgeError


def validate_jump_uuid(value, entry_uuid, exit_uuid):
    if value is None or value == "":
        return None
    if not isinstance(value, str):
        raise ValueError("Invalid jumpUuid")
    if value == PANEL_JUMP_ID:
        return PANEL_JUMP_ID
    ju = b.uid(value)
    require(ju != entry_uuid and ju != exit_uuid,
            "Промежуточный узел должен отличаться от входной и выходной нод.")
    return ju


def validate_spec(payload):
    if not isinstance(payload, dict):
        raise ValueError("Invalid cascade payload")
    keys = set(payload)
    if not (SPEC_KEYS <= keys <= (SPEC_KEYS | OPTIONAL_SPEC_KEYS)):
        raise ValueError("Invalid cascade payload")
    if payload["mode"] != "reverse":
        raise ValueError("Only reverse SSH mode is available in this experimental module")
    old_spec = {k: v for k, v in payload.items() if k not in ("tunnelPort", "sshPort", "jumpUuid")}
    old_spec["mode"] = "direct"  # validates common fields; not transport mode
    spec = b.validate_spec(old_spec)
    spec["mode"] = "reverse"
    for key in ("tunnelPort", "sshPort"):
        port = b.portnum(payload[key])
        require(1024 <= port <= 65535 and port != 2222, "Некорректный порт туннеля.")
        spec[key] = port
    require(len({spec["clientPort"], spec["bridgePort"], spec["tunnelPort"], spec["sshPort"]}) == 4,
            "Четыре порта каскада должны различаться.")
    spec["jumpUuid"] = validate_jump_uuid(payload.get("jumpUuid"), spec["entryUuid"], spec["exitUuid"])
    return spec


def resolve_jump_node(panel, jump_uuid, entry_uuid, exit_uuid):
    ju = validate_jump_uuid(jump_uuid, entry_uuid, exit_uuid)
    if ju is None:
        return None
    if ju == PANEL_JUMP_ID:
        return {"uuid": PANEL_JUMP_ID, "name": PANEL_JUMP_NAME,
                "address": None, "configuredAddress": PANEL_CONFIGURED_ADDR, "isPanel": True}
    nodes = panel.nodes()
    jn = next((n for n in nodes if n.get("uuid") == ju), None)
    require(jn is not None, "Промежуточная нода не найдена в панели.")
    require(jn.get("isConnected") is True and jn.get("isDisabled") is not True,
            "Промежуточная нода отключена или не подключена к панели.")
    addr = b.resolve_node_address(jn.get("address"))
    return {"uuid": b.uid(jn["uuid"]), "name": b.label(jn.get("name")),
            "address": addr, "configuredAddress": jn.get("address"), "isPanel": False}


def snapshot(panel, spec):
    # Reuse safe source host and exclusive profiles checks. Never migrate an
    # already-existing route, even when its destination is the selected exit.
    snap = b.snapshot(panel, spec)
    require(not snap["sourceInbound"]["tag"].startswith(("RWX_CASCADE_","RWX_BRIDGE_")),
            "Выберите обычный VLESS REALITY исходный хост.")
    ports = b.existing_ports(snap["entryProfile"]["config"])
    for key in ("tunnelPort", "sshPort"):
        require(spec[key] not in ports and spec[key] != snap["entry"]["port"],
                "Порт туннеля уже занят профилем входной ноды.")
    snap["jump"] = resolve_jump_node(panel, spec.get("jumpUuid"), spec["entryUuid"], spec["exitUuid"])
    return snap


def cascade_names(ident):
    require(isinstance(ident, str) and ID.fullmatch(ident), "Некорректная операция каскада.")
    s = ident[:16].upper()
    return {"entryTag": "RWX_CASCADE_IN_" + s, "exitTag": "RWX_CASCADE_VLESS_" + s,
            "outboundTag": "RWX_CASCADE_OUT_" + s}


def build_exit_config(snap, spec, names):
    cfg = copy.deepcopy(snap["exitProfile"]["config"])
    tags = {i.get("tag") for i in cfg["inbounds"] + cfg["outbounds"]}
    require(names["exitTag"] not in tags, "Тег каскада уже существует.")
    tag = names["exitTag"]
    cfg["inbounds"].append({
        "tag": tag, "listen": "127.0.0.1", "port": spec["bridgePort"],
        "protocol": "vless", "settings": {"clients": [], "decryption": "none"},
        "streamSettings": {"network": "tcp", "security": "none"},
        "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"], "routeOnly": True},
    })
    cfg["routing"] = copy.deepcopy(cfg.get("routing", {}))
    old = cfg["routing"].get("rules", [])
    block_rules = _blocks(cfg, "", tag)
    cfg["routing"]["rules"] = block_rules + [_scoped(tag, {"outboundTag": "DIRECT"})] + old
    return cfg


def _scoped(tag, rule):
    return {**copy.deepcopy(rule), "inboundTag": [tag]}


def _blocks(cfg, source_tag, tag):
    rules = [
        {"ip": ["geoip:private"], "outboundTag": "BLOCK"},
        {"domain": ["geosite:private"], "outboundTag": "BLOCK"},
        {"protocol": ["bittorrent"], "outboundTag": "BLOCK"},
    ]
    blocked = {o.get("tag") for o in cfg["outbounds"] if o.get("protocol") == "blackhole"}
    existing = [r for r in cfg.get("routing", {}).get("rules", [])
                if r.get("outboundTag") in blocked
                and (not r.get("inboundTag") or source_tag in r["inboundTag"])]
    return [_scoped(tag, r) for r in rules + existing]


def build_entry_config(snap, spec, names, service_uuid):
    service_uuid = b.uid(service_uuid)
    cfg = copy.deepcopy(snap["entryProfile"]["config"])
    tags = {i.get("tag") for i in cfg["inbounds"] + cfg["outbounds"]}
    require(not tags.intersection((names["entryTag"], names["outboundTag"])), "Тег каскада уже существует.")
    original = copy.deepcopy(snap["sourceInbound"])
    entry_tag, outbound_tag = names["entryTag"], names["outboundTag"]
    source_tag = original["tag"]
    original.update(tag=entry_tag, port=spec["clientPort"], listen="0.0.0.0")
    original["settings"]["clients"] = []
    original.setdefault("sniffing", {}).update(enabled=True, destOverride=["http", "tls", "quic"], routeOnly=True)
    cfg["inbounds"].append(original)
    # No public security=none listener. VLESS is carried exclusively in the
    # SSH channel and is independently authenticated by a dedicated UUID.
    cfg["outbounds"].append({
        "tag": outbound_tag, "protocol": "vless",
        "settings": {"vnext": [{"address": "127.0.0.1", "port": spec["tunnelPort"],
                                 "users": [{"id": service_uuid, "encryption": "none"}]}]},
        "streamSettings": {"network": "tcp", "security": "none"},
    })
    cfg["routing"] = copy.deepcopy(cfg.get("routing", {}))
    old = cfg["routing"].get("rules", [])
    cfg["routing"]["rules"] = (_blocks(cfg, source_tag, entry_tag)
                                + [_scoped(entry_tag, {"outboundTag": outbound_tag})] + old)
    return cfg


def _quoted(text): return shlex.quote(text)


def _paths(ident):
    cascade_names(ident)
    stem = "rwx-cascade-" + ident
    return {"dir": "/var/lib/" + stem, "user": "rwxcs_" + ident[:24],
            "server": stem + "-server.service", "client": stem + "-client.service",
            "fwScript": "/usr/local/sbin/" + stem + "-fw.sh",
            "fwUnit": "/etc/systemd/system/" + stem + "-fw.service", "fwUnitName": stem + "-fw.service"}


def _pubkey(raw):
    require(isinstance(raw, str), "Некорректный SSH ключ.")
    # Drop only the human comment, never accept authorized_keys options.
    words = raw.strip().split()
    require(len(words) in (2, 3) and words[0] == "ssh-ed25519", "Некорректный SSH ключ.")
    try:
        data = base64.b64decode(words[1], validate=True)
    except ValueError:
        raise BridgeError("Некорректный SSH ключ.") from None
    require(len(data) == 51 and data[:19] == b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20",
            "Некорректный SSH ключ.")
    return " ".join(words[:2])


def sshd_config(ident, spec, source_ip):
    p = _paths(ident)
    require(b.public_ip(source_ip) == source_ip, "Некорректный адрес ноды.")
    d = p["dir"]
    return "\n".join((
        "AddressFamily inet",
        "ListenAddress 0.0.0.0",
        f"Port {spec['sshPort']}",
        f"HostKey {d}/host_key",
        f"PidFile {d}/sshd.pid",
        f"AuthorizedKeysFile {d}/authorized_keys",
        f"AllowUsers {p['user']}@{source_ip}",
        "UsePAM yes",
        "PermitRootLogin no",
        "PasswordAuthentication no",
        "KbdInteractiveAuthentication no",
        "PubkeyAuthentication yes",
        "AuthenticationMethods publickey",
        "PermitEmptyPasswords no",
        "StrictModes yes",
        "AllowTcpForwarding remote",
        f"PermitListen 127.0.0.1:{spec['tunnelPort']}",
        "PermitOpen none",
        "GatewayPorts no",
        "AllowStreamLocalForwarding no",
        "PermitTunnel no",
        "AllowAgentForwarding no",
        "X11Forwarding no",
        "PermitTTY no",
        "MaxSessions 0",
        "MaxStartups 4:30:8",
        "ClientAliveInterval 20",
        "ClientAliveCountMax 3",
        "LogLevel VERBOSE",
        "",
    ))


def authorized_key(public_key, spec, source_ip):
    require(b.public_ip(source_ip) == source_ip, "Некорректный адрес ноды.")
    return (f'restrict,port-forwarding,from="{source_ip}",'
            f'permitlisten="127.0.0.1:{spec["tunnelPort"]}" {_pubkey(public_key)}\n')


def server_unit(ident):
    d = _paths(ident)["dir"]
    return f"""[Unit]
Description=Remnawave X private reverse cascade SSH server ({ident})
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStartPre=/usr/sbin/sshd -t -f {d}/sshd_config
ExecStart=/usr/sbin/sshd -D -e -f {d}/sshd_config
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
"""


def _ssh_port(port):
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise BridgeError("Некорректный SSH-порт промежуточного узла.")
    return port

def jump_comment(ident):
    cascade_names(ident)
    return "rwx-cascade-" + ident + "-jump"


def jump_authorized_key(public_key, exit_ip, entry_ip, ssh_port, comment):
    require(b.public_ip(exit_ip) == exit_ip and b.public_ip(entry_ip) == entry_ip,
            "Некорректный IP для ключа промежуточного узла.")
    port = b.portnum(ssh_port)
    require(isinstance(comment, str) and re.fullmatch(r"rwx-cascade-(?:[a-f0-9]{32}-jump|probe-[a-f0-9]{16})", comment),
            "Некорректный комментарий ключа промежуточного узла.")
    return (f'from="{exit_ip}",restrict,port-forwarding,'
            f'permitopen="{entry_ip}:{port}" {_pubkey(public_key)} {comment}\n')


def host_note(jump_name):
    if not jump_name:
        return None
    return "Каскад через: " + str(jump_name).strip()[:80]


def _proxy_command_opt(d, jump):
    jump_ip = jump["address"]
    jump_port = _ssh_port(jump.get("sshPort", 22))
    require(b.public_ip(jump_ip) == jump_ip, "Некорректный адрес промежуточного узла.")
    inner = (f"/usr/bin/ssh -F /dev/null -i {d}/client_key -p {jump_port} "
             f"-o BatchMode=yes -o IdentitiesOnly=yes -o IdentityAgent=none "
             f"-o StrictHostKeyChecking=yes -o UserKnownHostsFile={d}/known_hosts "
             f"-o GlobalKnownHostsFile=/dev/null -o HostKeyAlgorithms=ssh-ed25519 "
             f"-o UpdateHostKeys=no -o ConnectTimeout=10 -o PermitLocalCommand=no "
             # systemd expands %h/%p specifiers in unit files (to the home
             # directory and the unit prefix), so escape them as %%h:%%p;
             # systemd passes %h:%p to ssh, which expands them itself.
             f"-W %%h:%%p root@{jump_ip}")
    return f" -o 'ProxyCommand={inner}'"


def client_unit(ident, spec, entry_ip, *, jump=None):
    p = _paths(ident)
    require(b.public_ip(entry_ip) == entry_ip, "Некорректный адрес ноды.")
    d = p["dir"]
    proxy_opt = _proxy_command_opt(d, jump) if jump else ""
    return f"""[Unit]
Description=Remnawave X private reverse cascade SSH client ({ident})
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/ssh -F /dev/null -N -T -i {d}/client_key -p {spec['sshPort']} -o BatchMode=yes -o IdentitiesOnly=yes -o IdentityAgent=none -o StrictHostKeyChecking=yes -o UserKnownHostsFile={d}/known_hosts -o GlobalKnownHostsFile=/dev/null -o HostKeyAlgorithms=ssh-ed25519 -o UpdateHostKeys=no -o ConnectTimeout=10 -o ServerAliveInterval=20 -o ServerAliveCountMax=3 -o ExitOnForwardFailure=yes -o PermitLocalCommand=no{proxy_opt} -R 127.0.0.1:{spec['tunnelPort']}:127.0.0.1:{spec['bridgePort']} {p['user']}@{entry_ip}
Restart=always
RestartSec=5
NoNewPrivileges=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
"""


def known_hosts(public_key, spec, entry_ip, *, jump=None):
    require(b.public_ip(entry_ip) == entry_ip, "Некорректный адрес ноды.")
    out = f"[{entry_ip}]:{spec['sshPort']} {_pubkey(public_key)}\n"
    if jump:
        jip = jump["address"]
        jport = _ssh_port(jump.get("sshPort", 22))
        require(b.public_ip(jip) == jip, "Некорректный адрес промежуточного узла.")
        token = jip if jport == 22 else f"[{jip}]:{jport}"
        out += f"{token} {_pubkey(jump['hostPublic'])}\n"
    return out


def _fw_paths_check(ident):
    require(isinstance(ident, str) and ID.fullmatch(ident), "Некорректный ID каскада.")
    return _paths(ident)


def cascade_fw_script(ident, spec, source_ip):
    """Idempotent POSIX sh keeping the dedicated reverse-SSH port reachable
    only from the exit node, on entry nodes without an active UFW whose
    iptables INPUT policy is ACCEPT. Manages only its own comment."""
    p = _fw_paths_check(ident)
    port = b.portnum(spec["sshPort"])
    require(b.public_ip(source_ip), "Некорректный IP выходной ноды.")
    comment = "rwx-bridge-" + ident + "-exit-tcp"
    return f"""#!/bin/sh
# Remnawave X reverse cascade {ident}: restrict TCP/{port} to the exit node.
# Manages ONLY rules commented {comment}. Never touches other rules.
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
PORT={port}
EXIT={source_ip}
COMMENT={comment}
drop_own() {{
    tool=$1
    $tool -S INPUT >/dev/null 2>&1 || return 0
    while :; do
        line=$($tool -S INPUT | grep -F -- "--comment $COMMENT" | head -n 1 || true)
        [ -n "$line" ] || break
        # shellcheck disable=SC2086
        $tool -D INPUT ${{line#-A INPUT }}
    done
}}
case "${{1:-start}}" in
start)
    drop_own iptables
    iptables -w 5 -I INPUT 1 -p tcp -s "$EXIT/32" --dport "$PORT" -m comment --comment "$COMMENT" -j ACCEPT
    iptables -w 5 -I INPUT 2 -p tcp --dport "$PORT" -m comment --comment "$COMMENT" -j DROP
    if command -v ip6tables >/dev/null 2>&1 && ip6tables -S INPUT >/dev/null 2>&1; then
        drop_own ip6tables
        ip6tables -w 5 -I INPUT 1 -p tcp --dport "$PORT" -m comment --comment "$COMMENT" -j DROP
    fi
    ;;
stop)
    drop_own iptables
    if command -v ip6tables >/dev/null 2>&1; then drop_own ip6tables; fi
    ;;
*)
    exit 2
    ;;
esac
"""


def cascade_fw_unit(ident):
    p = _fw_paths_check(ident)
    return f"""[Unit]
Description=Remnawave X reverse cascade firewall ({ident})
After=network-pre.target
Before=network.target
Wants=network-pre.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart={p['fwScript']} start
ExecStop={p['fwScript']} stop

[Install]
WantedBy=multi-user.target
"""


def _file_write(path, data, mode="0600"):
    encoded = base64.b64encode(data.encode()).decode()
    # Noclobber and private umask; do not overwrite a manually created file.
    return f"[ ! -e {_quoted(path)} ] && [ ! -L {_quoted(path)} ]\n(set -C; printf '%s' '{encoded}' | base64 -d > {_quoted(path)})\nchmod {mode} {_quoted(path)}\n"


def _hash(data):
    return hashlib.sha256(data.encode()).hexdigest()


class CascadeRemote(b.Remote):
    """Fixed commands executed over the already-enrolled pinned root connection.

    New daemon has an independent per-cascade host key, user, port and config.
    Existing sshd service/config/authorized_keys are not changed.
    """
    def __init__(self, address, configured_address=None):
        if configured_address == PANEL_CONFIGURED_ADDR:
            self.is_panel = True
            self.argv = []
            self.ssh_port = 22
            return
        self.is_panel = False
        super().__init__(address, configured_address)
        self.ssh_port = 22
        for i, tok in enumerate(self.argv):
            if tok == "-p" and i + 1 < len(self.argv) and self.argv[i + 1].isdigit():
                self.ssh_port = int(self.argv[i + 1])
                break

    # Panel -> node SSH (notably the RU entry reached from the Japan panel) is
    # sometimes slow: a successful login plus a short command was measured at
    # 19-31 s while other calls finish in 3-4 s. The inherited default of 25 s
    # (and explicit 15-20 s limits) therefore aborted cascade preflight with
    # "SSH timeout" although the node answered. Every cascade remote call gets
    # at least this budget; checks themselves are unchanged.
    MIN_RUN_TIMEOUT = 90

    def run(self, script, timeout=25):
        timeout = max(timeout, self.MIN_RUN_TIMEOUT)
        if getattr(self, "is_panel", False):
            try:
                result = subprocess.run(
                    ["sh", "-s"], input=script.encode(),
                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                    timeout=timeout, check=False,
                )
            except (OSError, subprocess.SubprocessError):
                raise BridgeError("Локальная команда панели завершилась ошибкой или тайм-аутом.") from None
            require(result.returncode == 0 and len(result.stdout) <= 65536,
                    "Проверка панели как промежуточного узла не прошла.")
            return result.stdout.decode("utf-8", "replace").strip()
        return super().run(script, timeout=timeout)

    def jump_preflight(self):
        """Verify jump node can act as restricted ProxyJump host."""
        out = self.run(f"""set -eu
[ "$(id -u)" = 0 ]
command -v curl >/dev/null
command -v python3 >/dev/null
[ -x /usr/sbin/sshd ]
[ -f /etc/ssh/ssh_host_ed25519_key.pub ]
cfg=$(/usr/sbin/sshd -T 2>/dev/null || true)
if [ -n "$cfg" ]; then
  atf=$(printf '%s
' "$cfg" | awk '$1=="allowtcpforwarding" {{print $2; exit}}')
  pka=$(printf '%s
' "$cfg" | awk '$1=="pubkeyauthentication" {{print $2; exit}}')
  [ "$atf" != "no" ]
  [ "$pka" != "no" ]
  port=$(printf '%s
' "$cfg" | awk '$1=="port" {{print $2; exit}}')
else
  port=22
fi
ip=$(curl -4fsS --connect-timeout 5 --max-time 10 {b.PROBE_URL})
pub=$(cat /etc/ssh/ssh_host_ed25519_key.pub)
printf 'IP:%s
PORT:%s
PUB:%s
' "$ip" "[object Object]" "$pub"
""", timeout=25)
        vals = {}
        for line in out.splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                vals[k] = v.strip()
        ip = vals.get("IP", "")
        require(b.public_ip(ip) == ip, "Не удалось определить внешний IPv4 промежуточного узла.")
        ssh_port = int(vals.get("PORT", "22")) if getattr(self, "is_panel", False) else getattr(self, "ssh_port", 22)
        ssh_port = b.portnum(ssh_port) if ssh_port != 22 else 22
        pub = _pubkey(vals.get("PUB", ""))
        return {"egressIp": ip, "sshPort": ssh_port, "hostPublic": pub}

    def install_jump_key(self, comment, line):
        require(isinstance(comment, str) and re.fullmatch(r"rwx-cascade-(?:[a-f0-9]{32}-jump|probe-[a-f0-9]{16})", comment),
                "Некорректный маркер ключа промежуточного узла.")
        encoded = base64.b64encode(line.encode()).decode()
        self.run(f"""set -eu
umask 077
mkdir -p /root/.ssh
chmod 700 /root/.ssh
ak=/root/.ssh/authorized_keys
[ ! -L "$ak" ]
touch "$ak"
chmod 600 "$ak"
! grep -Fq -- {shlex.quote(comment)} "$ak"
tmp=$(mktemp /root/.ssh/.rwx-cascade-ak.XXXXXX)
trap 'rm -f -- "$tmp"' EXIT HUP INT TERM
cat "$ak" > "$tmp"
if [ -s "$tmp" ] && [ "$(tail -c 1 "$tmp" | wc -l)" = 0 ]; then printf '
' >> "$tmp"; fi
printf '%s' '{encoded}' | base64 -d >> "$tmp"
chmod 600 "$tmp"
mv -f -- "$tmp" "$ak"
trap - EXIT HUP INT TERM
[ "$(grep -Fc -- {shlex.quote(comment)} "$ak")" = 1 ]
""", timeout=25)

    def remove_jump_key(self, comment):
        require(isinstance(comment, str) and re.fullmatch(r"rwx-cascade-(?:[a-f0-9]{32}-jump|probe-[a-f0-9]{16})", comment),
                "Некорректный маркер ключа промежуточного узла.")
        self.run(f"""set -eu
ak=/root/.ssh/authorized_keys
[ ! -L "$ak" ]
if [ -f "$ak" ] && grep -Fq -- {shlex.quote(comment)} "$ak"; then
  tmp=$(mktemp /root/.ssh/.rwx-cascade-ak.XXXXXX)
  trap 'rm -f -- "$tmp"' EXIT HUP INT TERM
  grep -Fv -- {shlex.quote(comment)} "$ak" > "$tmp" || true
  chmod 600 "$tmp"
  mv -f -- "$tmp" "$ak"
  trap - EXIT HUP INT TERM
fi
if [ -f "$ak" ]; then ! grep -Fq -- {shlex.quote(comment)} "$ak"; fi
""", timeout=25)

    def has_jump_key(self, comment):
        require(isinstance(comment, str) and re.fullmatch(r"rwx-cascade-(?:[a-f0-9]{32}-jump|probe-[a-f0-9]{16})", comment),
                "Некорректный маркер ключа промежуточного узла.")
        out = self.run(f"""set -u
ak=/root/.ssh/authorized_keys
if [ -f "$ak" ] && grep -Fq -- {shlex.quote(comment)} "$ak"; then echo YES; else echo NO; fi
""", timeout=15)
        return out.strip() == "YES"

    def tcp_probe(self, target_ip, target_port, *, expect_ssh_banner=False):
        require(b.public_ip(target_ip) == target_ip, "Некорректный IP для проверки доступности.")
        p = int(target_port)
        require(1 <= p <= 65535, "Некорректный порт для проверки доступности.")
        banner_flag = "1" if expect_ssh_banner else "0"
        try:
            out = self.run(f"""python3 - <<'PY'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(5)
try:
    s.connect(("{target_ip}", {p}))
    if {banner_flag}:
        b = s.recv(64).decode("utf-8", "replace").strip()
        if b.startswith("SSH-"):
            print("OK:" + b[:48])
        else:
            print("FAIL:нет SSH-баннера")
    else:
        print("OK:tcp")
except Exception as e:
    print("FAIL:" + type(e).__name__)
finally:
    s.close()
PY
""", timeout=15)
        except BridgeError:
            return {"ok": False, "detail": "SSH-подключение к узлу для проверки не удалось"}
        if out.startswith("OK:"):
            return {"ok": True, "detail": out[3:] or "ok"}
        return {"ok": False, "detail": out[5:] if out.startswith("FAIL:") else (out or "недоступно")}

    def read_cascade_key(self, ident, filename):
        require(filename in ("host_key.pub", "client_key.pub"), "Некорректное имя ключа.")
        d = _paths(ident)["dir"]
        return _pubkey(self.run(f"""set -eu
[ "$(cat {d}/owner)" = {ident} ]
cat {d}/{filename}
""", timeout=15))

    def update_entry_source(self, ident, spec, source_ip, client_public):
        p = _paths(ident); d = p["dir"]
        cfg = sshd_config(ident, spec, source_ip)
        key = authorized_key(client_public, spec, source_ip)
        cb = base64.b64encode(cfg.encode()).decode()
        kb = base64.b64encode(key.encode()).decode()
        self.run(f"""set -eu
[ "$(cat {d}/owner)" = {ident} ]
umask 077
printf '%s' '{kb}' | base64 -d > {d}/authorized_keys.new
chmod 0644 {d}/authorized_keys.new
printf '%s' '{cb}' | base64 -d > {d}/sshd_config.new
chmod 0600 {d}/sshd_config.new
/usr/sbin/sshd -t -f {d}/sshd_config.new
mv -f -- {d}/authorized_keys.new {d}/authorized_keys
mv -f -- {d}/sshd_config.new {d}/sshd_config
systemctl restart {p['server']}
systemctl is-active --quiet {p['server']}
""", timeout=30)

    def update_exit_target(self, ident, spec, entry_ip, entry_host_public, *, jump=None):
        p = _paths(ident); d = p["dir"]
        kh = known_hosts(entry_host_public, spec, entry_ip, jump=jump)
        cu = client_unit(ident, spec, entry_ip, jump=jump)
        khb = base64.b64encode(kh.encode()).decode()
        cub = base64.b64encode(cu.encode()).decode()
        self.run(f"""set -eu
[ "$(cat {d}/owner)" = {ident} ]
umask 077
printf '%s' '{khb}' | base64 -d > {d}/known_hosts.new
chmod 0600 {d}/known_hosts.new
mv -f -- {d}/known_hosts.new {d}/known_hosts
printf '%s' '{cub}' | base64 -d > /etc/systemd/system/{p['client']}.new
chmod 0644 /etc/systemd/system/{p['client']}.new
mv -f -- /etc/systemd/system/{p['client']}.new /etc/systemd/system/{p['client']}
systemctl daemon-reload
systemctl restart {p['client']}
systemctl is-active --quiet {p['client']}
""", timeout=30)
    def port_preflight(self, spec, side, ident):
        p = _paths(ident); d = p["dir"]
        ports = [spec["clientPort"], spec["tunnelPort"], spec["sshPort"]] if side == "entry" else [spec["bridgePort"]]
        ips = {self.preflight(port) for port in ports}
        require(len(ips) == 1, "Внешний адрес изменился во время проверки.")
        self.run(f"""set -eu
[ "$(id -u)" = 0 ]
[ ! -e {d} ] && [ ! -L {d} ]
command -v systemctl >/dev/null
command -v ssh-keygen >/dev/null
command -v sha256sum >/dev/null
command -v getent >/dev/null
[ -x /usr/bin/ssh ]
[ -x /usr/sbin/sshd ]
[ -x /usr/sbin/nologin ]
[ -x /usr/sbin/useradd ] && [ -x /usr/sbin/userdel ]
for unit in {p['server']} {p['client']}; do
 [ ! -e "/etc/systemd/system/$unit" ] && [ ! -L "/etc/systemd/system/$unit" ]
 [ "$(systemctl show -p LoadState --value "$unit")" = not-found ]
done
! getent passwd {p['user']} >/dev/null
""")
        return ips.pop()


    # ---- firewall mode without UFW (reverse cascade only) ----
    def _base_check(self, port, *, need_free=True):
        """Common node checks of b.Remote.preflight without any UFW requirement."""
        p = b.portnum(port)
        free = f"""listeners=$(ss -H -lntu 'sport = :{p}')
[ -z "$listeners" ]
""" if need_free else ""
        return self.run(f"""set -eu
[ "$(id -u)" = 0 ]
[ "$(docker inspect -f '{{{{.State.Running}}}} {{{{.HostConfig.NetworkMode}}}}' remnanode)" = 'true host' ]
docker exec remnanode test -x /usr/local/bin/xray
command -v curl >/dev/null
command -v base64 >/dev/null
{free}curl -4fsS --connect-timeout 5 --max-time 10 {b.PROBE_URL}
""")

    def firewall_mode(self):
        """'ufw' when UFW is active with default deny/reject incoming (legacy
        behaviour), 'iptables' when UFW is inactive/absent and the iptables
        INPUT policy is ACCEPT. Anything else is refused."""
        out = self.run("""set -u
if command -v ufw >/dev/null 2>&1; then
  st=$(LC_ALL=C ufw status verbose 2>/dev/null || true)
  if printf '%s\n' "$st" | grep -q '^Status: active'; then
    if printf '%s\n' "$st" | grep -Eq '^Default: (deny|reject) \\(incoming\\)'; then echo MODE:ufw; else echo MODE:ufw-unsupported; fi
    exit 0
  fi
fi
pol=$(iptables -w 5 -S INPUT 2>/dev/null | awk '$1=="-P" && $2=="INPUT" {print $3; exit}')
echo "POLICY:${pol:-unknown}"
echo MODE:iptables
""").split()
        mode = next((x.split(":",1)[1] for x in out if x.startswith("MODE:")), "")
        if mode == "ufw":
            return "ufw"
        if mode == "iptables":
            pol = next((x.split(":",1)[1] for x in out if x.startswith("POLICY:")), "unknown")
            require(pol == "ACCEPT", "UFW не активен, а политика iptables INPUT не ACCEPT; нужна ручная проверка firewall.")
            return "iptables"
        raise b.BridgeError("UFW активен, но политика входящих не deny/reject; нужна ручная проверка firewall.")

    def port_preflight(self, spec, side, ident):
        p = _paths(ident); d = p["dir"]
        ports = [spec["clientPort"], spec["tunnelPort"], spec["sshPort"]] if side == "entry" else [spec["bridgePort"]]
        if side == "exit":
            # Exit side of a reverse cascade listens only on 127.0.0.1 and opens
            # an outgoing SSH connection: no firewall requirement at all.
            ips = set()
            for port in ports:
                ip = self._base_check(port).strip()
                require(b.public_ip(ip), "Нода не прошла проверку публичного IPv4/egress.")
                ips.add(ip)
        else:
            mode = self.firewall_mode()
            if mode == "ufw":
                ips = {self.preflight(port) for port in ports}
            else:
                ips = set()
                for port in ports:
                    ip = self._base_check(port).strip()
                    require(b.public_ip(ip), "Нода не прошла проверку публичного IPv4/egress.")
                    ips.add(ip)
                # The dedicated SSH port must not be mentioned by any foreign rule.
                sp = b.portnum(spec["sshPort"])
                self.run(f"""set -eu
command -v iptables >/dev/null
if iptables -w 5 -S INPUT | grep -Eq -- '(^| )--dport {sp}( |$)|(^| )--dports [^ ]*(^|[:,]){sp}([,:]|$)'; then
  echo "Порт SSH каскада уже упомянут в правиле iptables; нужна ручная проверка." >&2; exit 1
fi
if command -v ip6tables >/dev/null 2>&1; then
  if ip6tables -w 5 -S INPUT 2>/dev/null | grep -Eq -- '(^| )--dport {sp}( |$)'; then
    echo "Порт SSH каскада уже упомянут в правиле ip6tables; нужна ручная проверка." >&2; exit 1
  fi
fi
for f in {p['fwScript']} {p['fwUnit']}; do [ ! -e "$f" ] && [ ! -L "$f" ]; done
""")
        require(len(ips) == 1, "Внешний адрес изменился во время проверки.")
        self.run(f"""set -eu
[ "$(id -u)" = 0 ]
[ ! -e {d} ] && [ ! -L {d} ]
command -v systemctl >/dev/null
command -v ssh-keygen >/dev/null
command -v sha256sum >/dev/null
command -v getent >/dev/null
[ -x /usr/bin/ssh ]
[ -x /usr/sbin/sshd ]
[ -x /usr/sbin/nologin ]
[ -x /usr/sbin/useradd ] && [ -x /usr/sbin/userdel ]
for unit in {p['server']} {p['client']}; do
 [ ! -e "/etc/systemd/system/$unit" ] && [ ! -L "/etc/systemd/system/$unit" ]
 [ "$(systemctl show -p LoadState --value "$unit")" = not-found ]
done
! getent passwd {p['user']} >/dev/null
""")
        return ips.pop()

    def firewall(self, port, source, proto, comment, delete=False):
        m = re.fullmatch(r"rwx-bridge-([a-f0-9]{32})-(entry|exit-tcp|exit-udp)", comment or "")
        require(m, "Некорректное правило firewall.")
        ident, role = m.groups()
        mode = self.firewall_mode()
        if role != "exit-tcp":
            # Public client port: with INPUT policy ACCEPT it is already open.
            if mode == "ufw":
                return super().firewall(port, source, proto, comment, delete=delete)
            if delete and self._ufw_has_marker(comment):
                return super().firewall(port, source, proto, comment, delete=True)
            return None
        if not delete:
            if mode == "ufw":
                return super().firewall(port, source, proto, comment, delete=False)
            self._ipt_install(ident, port, source, comment)
            return None
        # Delete: remove whichever backend holds our exact marker.
        if self._ufw_has_marker(comment):
            super().firewall(port, source, proto, comment, delete=True)
        self._ipt_remove(ident, comment)
        return None

    def _ufw_has_marker(self, comment):
        out = self.run(f"""set -u
if command -v ufw >/dev/null 2>&1; then LC_ALL=C ufw show added 2>/dev/null | grep -Fc -- {shlex.quote(comment)} || true; else echo 0; fi
""").strip()
        return out.isdigit() and int(out) > 0

    def _ipt_install(self, ident, port, source, comment):
        p = _paths(ident)
        require(b.public_ip(source), "Некорректный адрес firewall.")
        sb = base64.b64encode(cascade_fw_script(ident, {"sshPort": port}, source).encode()).decode()
        ub = base64.b64encode(cascade_fw_unit(ident).encode()).decode()
        self.run(f"""set -eu
umask 022
[ ! -e {p['fwScript']} ] && [ ! -L {p['fwScript']} ]
[ ! -e {p['fwUnit']} ] && [ ! -L {p['fwUnit']} ]
mkdir -p /usr/local/sbin /etc/systemd/system
printf '%s' '{sb}' | base64 -d > {p['fwScript']}
chmod 755 {p['fwScript']}
printf '%s' '{ub}' | base64 -d > {p['fwUnit']}
chmod 644 {p['fwUnit']}
systemctl daemon-reload
systemctl enable {p['fwUnitName']} >/dev/null 2>&1
{p['fwScript']} start
iptables -w 5 -S INPUT | grep -F -- '--comment {comment}' | grep -q -- '-s {source}/32 .*-j ACCEPT'
iptables -w 5 -S INPUT | grep -F -- '--comment {comment}' | grep -q -- '-j DROP'
systemctl is-enabled --quiet {p['fwUnitName']}
""", timeout=40)

    def _ipt_remove(self, ident, comment):
        p = _paths(ident)
        self.run(f"""set -eu
if [ -e {p['fwUnit']} ] || [ -L {p['fwUnit']} ]; then
  [ ! -L {p['fwUnit']} ]
  systemctl disable --now {p['fwUnitName']} >/dev/null 2>&1 || true
  rm -f -- {p['fwUnit']}
fi
if [ -x {p['fwScript']} ] && [ ! -L {p['fwScript']} ]; then {p['fwScript']} stop; fi
rm -f -- {p['fwScript']}
systemctl daemon-reload
for tool in iptables ip6tables; do
  command -v $tool >/dev/null 2>&1 || continue
  $tool -w 5 -S INPUT >/dev/null 2>&1 || continue
  while :; do
    line=$($tool -w 5 -S INPUT | grep -F -- '--comment {comment}' | head -n 1 || true)
    [ -n "$line" ] || break
    $tool -w 5 -D INPUT ${{line#-A INPUT }}
  done
  ! $tool -w 5 -S INPUT | grep -Fq -- '--comment {comment}'
done
""", timeout=40)

    def _verify_removed_iptables(self, ports, markers):
        clean_ports = sorted({b.portnum(x) for x in ports})
        port_checks = "\n".join(
            f"""if [ -n "$(ss -H -lntu 'sport = :{x}')" ]; then open_ports="$open_ports {x}"; fi"""
            for x in clean_ports)
        out = self.run(f"""set -u
open_ports=""
for attempt in 1 2 3; do
  open_ports=""
{port_checks}
  [ -z "$open_ports" ] && break
  sleep 1
done
for x in $open_ports; do printf 'PORT_OPEN:%s\n' "$x"; done
printf 'VERIFY_DONE\n'
""", timeout=20)
        open_ports = [int(l.split(":",1)[1]) for l in out.splitlines() if l.startswith("PORT_OPEN:") and l.split(":",1)[1].isdigit()]
        return {"firewallMarkersGone": True, "remainingMarkers": [],
                "portsClosed": {str(x): (x not in open_ports) for x in clean_ports},
                "openPorts": open_ports, "allClean": len(open_ports) == 0}

    def validate_config(self, config):
        # Validate using the installed Xray version while leaving its live
        # configuration alone. Reject if this version cannot validate stdin.
        data = base64.b64encode(json.dumps(config,separators=(",",":")).encode()).decode()
        self.run(f"""set -eu
printf '%s' '{data}' | base64 -d | docker exec -i remnanode /usr/local/bin/xray run -test -config stdin: >/dev/null 2>&1
""",timeout=30)

    def create_exit_key(self, ident):
        p = _paths(ident); d = p["dir"]
        raw = self.run(f"""set -eu
umask 077
mkdir -m 0700 {d}
printf '%s\n' {ident} > {d}/owner
ssh-keygen -q -t ed25519 -N '' -C rwx-cascade-{ident} -f {d}/client_key
cat {d}/client_key.pub
""")
        return _pubkey(raw)

    def prepare_entry(self, ident, spec, source_ip, client_public):
        p = _paths(ident); d = p["dir"]
        cfg = sshd_config(ident, spec, source_ip)
        key = authorized_key(client_public, spec, source_ip)
        unit = server_unit(ident)
        # Account is independent of root sshd. No password/shell sessions are
        # allowed, including on another existing daemon. GECOS uniquely marks it.
        script = f"""set -eu
umask 077
mkdir -m 0700 {d}
printf '%s\n' {ident} > {d}/owner
ssh-keygen -q -t ed25519 -N '' -C rwx-cascade-{ident} -f {d}/host_key
/usr/sbin/useradd -r -M -d /nonexistent -s /usr/sbin/nologin -c rwx-cascade-{ident} {p['user']}
"""
        # sshd forks to the authenticated user and needs to read authorized_keys;
        # store at root-owned path readable to that user, without revealing private
        # host key (0600). The directory is traversal-only to non-owner.
        script += f"chmod 0711 {d}\n"
        script += _file_write(d+"/authorized_keys", key, "0644")
        script += _file_write(d+"/sshd_config", cfg)
        script += f"/usr/sbin/sshd -t -f {d}/sshd_config\n"
        script += _file_write("/etc/systemd/system/"+p["server"], unit, "0644")
        script += f"systemctl daemon-reload\ncat {d}/host_key.pub\n"
        return _pubkey(self.run(script))

    def start_entry(self, ident, spec):
        p = _paths(ident)
        self.run(f"""set -eu
systemctl enable --now {p['server']} >/dev/null
systemctl is-active --quiet {p['server']}
systemctl is-enabled --quiet {p['server']}
ss -H -ltn 'sport = :{spec["sshPort"]}' | grep -Eq '(^|[[:space:]])0\\.0\\.0\\.0:{spec["sshPort"]}([[:space:]]|$)'
""")

    def start_exit(self, ident, spec, entry_ip, host_public, *, jump=None):
        p = _paths(ident); d = p["dir"]
        script = f"""set -eu
umask 077
[ "$(cat {d}/owner)" = {ident} ]
[ -f {d}/client_key ] && [ ! -L {d}/client_key ]
"""
        script += _file_write(d+"/known_hosts", known_hosts(host_public,spec,entry_ip,jump=jump))
        script += _file_write("/etc/systemd/system/"+p["client"], client_unit(ident,spec,entry_ip,jump=jump), "0644")
        script += f"""systemctl daemon-reload
systemctl enable --now {p['client']} >/dev/null
systemctl is-active --quiet {p['client']}
systemctl is-enabled --quiet {p['client']}
"""
        self.run(script)

    def verify_entry(self, ident, spec):
        p = _paths(ident); d = p["dir"]
        # Exact listener and server not merely a generic TCP connection. The
        # actual VLESS probe independently authenticates the designated exit.
        self.run(f"""set -eu
[ "$(cat {d}/owner)" = {ident} ]
systemctl is-active --quiet {p['server']}
systemctl is-enabled --quiet {p['server']}
listeners=$(ss -H -ltn 'sport = :{spec["tunnelPort"]}')
[ "$(printf '%s\n' "$listeners" | grep -c .)" = 1 ]
printf '%s\n' "$listeners" | grep -Eq '(^|[[:space:]])127\\.0\\.0\\.1:{spec["tunnelPort"]}([[:space:]]|$)'
""")

    def verify_exit(self, ident, spec):
        p = _paths(ident); d = p["dir"]
        self.run(f"""set -eu
[ "$(cat {d}/owner)" = {ident} ]
systemctl is-active --quiet {p['client']}
systemctl is-enabled --quiet {p['client']}
listeners=$(ss -H -ltn 'sport = :{spec["bridgePort"]}')
[ "$(printf '%s\n' "$listeners" | grep -c .)" = 1 ]
printf '%s\n' "$listeners" | grep -Eq '(^|[[:space:]])127\\.0\\.0\\.1:{spec["bridgePort"]}([[:space:]]|$)'
""")

    def cleanup(self, ident, side, spec, *, entry_ip=None, jump=None, stage="all"):
        p = _paths(ident); d = p["dir"]
        if side == "entry":
            unit = p["server"]; expected = _hash(server_unit(ident))
        else:
            unit = p["client"]; expected = _hash(client_unit(ident,spec,entry_ip,jump=jump))
        # Verify unit contents before stop/disable, then remove only exact
        # operation-specific known files. Never recursively delete a directory.
        account_cleanup = ""
        if side == "entry":
            account_cleanup = f"""
if record=$(getent passwd {p["user"]}); then
 printf '%s\n' "$record" | grep -Eq '^{p["user"]}:x:[0-9]+:[0-9]+:rwx-cascade-{ident}:/nonexistent:/usr/sbin/nologin$'
 # PAM/logind can keep a per-user manager alive briefly after the tunnel
 # disconnects. Remove only the already verified dedicated cascade account.
 if /usr/sbin/userdel {p["user"]}; then
  :
 else
  rc=$?
  [ "$rc" = 8 ] || exit "$rc"
  [ "$(getent passwd {p["user"]})" = "$record" ]
  command -v loginctl >/dev/null
  loginctl terminate-user {p["user"]} || true
  deleted=0
  for attempt in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
   [ "$(getent passwd {p["user"]})" = "$record" ]
   if /usr/sbin/userdel {p["user"]}; then deleted=1; break; else rc=$?; [ "$rc" = 8 ] || exit "$rc"; fi
   sleep 1
  done
  [ "$deleted" = 1 ]
 fi
fi
"""
        files = ("host_key host_key.pub sshd.pid authorized_keys sshd_config owner"
                 if side=="entry" else "client_key client_key.pub known_hosts owner")
        # A nonempty directory with an absent/mismatched owner is not ours.
        self.run(f"""set -eu
unit=/etc/systemd/system/{unit}
[ ! -L "$unit" ]
if [ -e "$unit" ]; then
 [ -f "$unit" ]
 [ "$(sha256sum "$unit" | cut -d' ' -f1)" = {expected} ]
 systemctl stop {unit}
 systemctl disable {unit} >/dev/null
 [ "$(sha256sum "$unit" | cut -d' ' -f1)" = {expected} ]
 rm -- "$unit"
 systemctl daemon-reload
else
 [ "$(systemctl show -p LoadState --value {unit})" = not-found ]
fi
[ ! -L {d} ]
if [ -e {d} ]; then
 [ -d {d} ] && [ "$(stat -c '%u' {d})" = 0 ]
 [ -f {d}/owner ] && [ ! -L {d}/owner ] && [ "$(cat {d}/owner)" = {ident} ]
 {account_cleanup}
 for f in {files}; do
  [ ! -L "{d}/$f" ]
  if [ -e "{d}/$f" ]; then [ -f "{d}/$f" ] && rm -- "{d}/$f"; fi
 done
 rmdir -- {d}
else
 {"! getent passwd "+p["user"]+" >/dev/null" if side=="entry" else ":"}
fi
""")


    def verify_removed(self, ports, markers, *, ident=None, side=None):
        clean_markers = []
        for mk in sorted(set(markers)):
            require(isinstance(mk, str) and re.fullmatch(r"rwx-bridge-[a-f0-9]{32}-(entry|exit-tcp|exit-udp)", mk), "Некорректный маркер firewall.")
            clean_markers.append(mk)
        try:
            use_ufw = self.firewall_mode() == "ufw"
        except b.BridgeError:
            use_ufw = False
        if use_ufw:
            base = super().verify_removed(ports, markers)
        else:
            base = self._verify_removed_iptables(ports, clean_markers)
        checks = []
        for mk in clean_markers:
            pp = _paths(mk.split("-")[2])
            checks.append(f"""for tool in iptables ip6tables; do if command -v $tool >/dev/null 2>&1 && $tool -w 5 -S INPUT 2>/dev/null | grep -Fq -- {shlex.quote(mk)}; then printf 'MARKER_PRESENT:%s\n' {shlex.quote(mk)}; fi; done""")
            checks.append(f"""for f in {pp['fwScript']} {pp['fwUnit']}; do if [ -e "$f" ] || [ -L "$f" ]; then printf 'MARKER_PRESENT:%s\n' {shlex.quote(mk)}; fi; done""")
        if not use_ufw and clean_markers:
            checks.append("""if command -v ufw >/dev/null 2>&1; then ufw_added=$(LC_ALL=C ufw show added 2>/dev/null || true); fi""")
            for mk in clean_markers:
                checks.append(f"""if command -v ufw >/dev/null 2>&1 && printf '%s\n' "${{ufw_added:-}}" | grep -Fq -- {shlex.quote(mk)}; then printf 'MARKER_PRESENT:%s\n' {shlex.quote(mk)}; fi""")
        out = self.run("set -u\n" + "\n".join(checks) + "\nprintf 'VERIFY_DONE\\n'\n", timeout=20) if checks else ""
        left = sorted({l.split(":",1)[1] for l in out.splitlines() if l.startswith("MARKER_PRESENT:")})
        if left:
            base["firewallMarkersGone"] = False
            base["remainingMarkers"] = sorted(set(base.get("remainingMarkers", [])) | set(left))
            base["allClean"] = False
        if not ident or side not in ("entry", "exit"):
            base["unitsGone"] = True
            return base
        p = _paths(ident); d = p["dir"]
        unit = p["server"] if side == "entry" else p["client"]
        user_check = f'if getent passwd {p["user"]} >/dev/null 2>&1; then printf "USER_PRESENT:%s\n" {p["user"]}; fi' if side == "entry" else ":"
        out = self.run(f"""set -eu
if [ -e /etc/systemd/system/{unit} ] || [ -L /etc/systemd/system/{unit} ] || [ "$(systemctl show -p LoadState --value {unit})" != not-found ]; then
  printf 'UNIT_PRESENT:%s\n' {unit}
fi
if [ -e {d} ] || [ -L {d} ]; then
  printf 'DIR_PRESENT:%s\n' {d}
fi
{user_check}
printf 'VERIFY_DONE\n'
""", timeout=20)
        lines = [l.strip() for l in out.splitlines() if l.strip()]
        leftovers = [l for l in lines if l.startswith(("UNIT_PRESENT:", "DIR_PRESENT:", "USER_PRESENT:"))]
        base["unitsGone"] = len(leftovers) == 0
        base["unitLeftovers"] = leftovers
        base["allClean"] = bool(base["allClean"] and base["unitsGone"])
        return base


# Lifetime of the ephemeral probe sshd on the entry node, in seconds.
PROBE_SSHD_TTL = 120


def _e2e_jump_probe(re, rx, rj, *, entry_ip, entry_ssh_port, cascade_ssh_port, exit_egress, jump_info, existing_cascade=False):
    """Run a real end-to-end SSH handshake exit -> (jump) -> entry using an
    ephemeral keypair and temporary restricted authorized_keys line on jump.
    All temporary artifacts are unconditionally removed in finally."""
    probe_id = uuid.uuid4().hex[:16]
    probe_comment = "rwx-cascade-probe-" + probe_id
    jip = jump_info["egressIp"]
    jport = _ssh_port(jump_info["sshPort"])
    jpub = _pubkey(jump_info["hostPublic"])
    jtok = jip if jport == 22 else f"[{jip}]:{jport}"

    use_ephemeral_entry = False
    if not existing_cascade:
        try:
            use_ephemeral_entry = (re.firewall_mode() == "iptables")
        except Exception:
            use_ephemeral_entry = False

    target_port = cascade_ssh_port if use_ephemeral_entry else entry_ssh_port
    exit_dir = f"/tmp/rwx-cascade-probe-{probe_id}"
    entry_dir = f"/tmp/rwx-cascade-entry-probe-{probe_id}"
    entry_started = False
    jump_installed = False

    try:
        # 1. Create ephemeral ed25519 keypair on exit
        probe_pub = _pubkey(rx.run(f"""set -eu
umask 077
rm -rf -- {exit_dir}
mkdir -m 0700 {exit_dir}
ssh-keygen -q -t ed25519 -N '' -C {probe_comment} -f {exit_dir}/key
cat {exit_dir}/key.pub
""", timeout=20))

        # 2. If testing cascade sshPort directly, spin up a short-lived ephemeral sshd on entry
        entry_host_pub = None
        if use_ephemeral_entry:
            entry_host_pub = _pubkey(re.run(f"""set -eu
umask 077
rm -rf -- {entry_dir}
mkdir -m 0700 {entry_dir}
ssh-keygen -q -t ed25519 -N '' -C {probe_comment} -f {entry_dir}/host_key
printf 'from="{jip}",restrict,command="/bin/echo RWX_PROBE_OK" %s %s\n' {shlex.quote(probe_pub)} {probe_comment} > {entry_dir}/ak
chmod 600 {entry_dir}/ak
cat > {entry_dir}/sshd_config <<'CFG'
Port {cascade_ssh_port}
ListenAddress 0.0.0.0
HostKey {entry_dir}/host_key
PidFile {entry_dir}/sshd.pid
AuthorizedKeysFile {entry_dir}/ak
PermitRootLogin forced-commands-only
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
AuthenticationMethods publickey
AllowTcpForwarding no
X11Forwarding no
AllowAgentForwarding no
PermitTTY no
ForceCommand /bin/echo RWX_PROBE_OK
UsePAM no
StrictModes no
CFG
/usr/sbin/sshd -t -f {entry_dir}/sshd_config
/usr/sbin/sshd -f {entry_dir}/sshd_config
# Short-lived even if the caller dies before cleanup: stop only this probe sshd.
setsid sh -c 'sleep {PROBE_SSHD_TTL}; pp=$(cat {entry_dir}/sshd.pid 2>/dev/null) || exit 0
  [ -n "$pp" ] && grep -Fqa -- {entry_dir}/sshd_config /proc/"$pp"/cmdline && kill "$pp"' </dev/null >/dev/null 2>&1 &
for i in 1 2 3 4 5; do [ -n "$(ss -H -ltn 'sport = :{cascade_ssh_port}')" ] && break; sleep 0.3; done
[ -n "$(ss -H -ltn 'sport = :{cascade_ssh_port}')" ]
cat {entry_dir}/host_key.pub
""", timeout=25))
            entry_started = True

        # 3. Check jump -> entry TCP reachability on target_port
        j2e = rj.tcp_probe(entry_ip, target_port, expect_ssh_banner=True)
        if not j2e["ok"]:
            return j2e, {"ok": False, "detail": "пропущено: нет TCP-доступа от промежуточного узла к входной ноде"}

        # 4. Install temporary restricted jump key on jump node
        jline = jump_authorized_key(probe_pub, exit_egress, entry_ip, target_port, probe_comment)
        rj.install_jump_key(probe_comment, jline)
        jump_installed = True

        # 5. Run real SSH handshake exit -> (jump) -> entry
        kh_lines = f"{jtok} {jpub}\n"
        if use_ephemeral_entry and entry_host_pub:
            kh_lines += f"[{entry_ip}]:{cascade_ssh_port} {entry_host_pub}\n"
        kh_b64 = base64.b64encode(kh_lines.encode()).decode()
        if use_ephemeral_entry:
            inner = (f"/usr/bin/ssh -F /dev/null -i {exit_dir}/key -p {jport} "
                     f"-o BatchMode=yes -o IdentitiesOnly=yes -o IdentityAgent=none "
                     f"-o StrictHostKeyChecking=yes -o UserKnownHostsFile={exit_dir}/kh "
                     f"-o GlobalKnownHostsFile=/dev/null -o HostKeyAlgorithms=ssh-ed25519 "
                     f"-o UpdateHostKeys=no -o ConnectTimeout=8 -o PermitLocalCommand=no "
                     f"-W %h:%p root@{jip}")
            try:
                out = rx.run(f"""set -eu
printf '%s' '{kh_b64}' | base64 -d > {exit_dir}/kh
chmod 600 {exit_dir}/kh
/usr/bin/ssh -F /dev/null -i {exit_dir}/key -p {cascade_ssh_port} \
  -o BatchMode=yes -o IdentitiesOnly=yes -o IdentityAgent=none \
  -o StrictHostKeyChecking=yes -o UserKnownHostsFile={exit_dir}/kh \
  -o GlobalKnownHostsFile=/dev/null -o HostKeyAlgorithms=ssh-ed25519 \
  -o UpdateHostKeys=no -o ConnectTimeout=10 -o PermitLocalCommand=no \
  -o {shlex.quote("ProxyCommand=" + inner)} \
  root@{entry_ip}
""", timeout=25)
                if "RWX_PROBE_OK" in out:
                    return j2e, {"ok": True, "detail": f"SSH handshake exit→jump→entry:{cascade_ssh_port} подтверждён"}
                return j2e, {"ok": False, "detail": "неожиданный ответ SSH handshake"}
            except BridgeError:
                return j2e, {"ok": False, "detail": f"SSH handshake exit→jump→entry:{cascade_ssh_port} не удался"}
        else:
            # Verify full ProxyCommand -W forwarding through jump to entry's SSH banner
            try:
                out = rx.run(f"""set -eu
printf '%s' '{kh_b64}' | base64 -d > {exit_dir}/kh
chmod 600 {exit_dir}/kh
python3 - <<'PY'
import subprocess
proc = subprocess.Popen([
    "/usr/bin/ssh", "-F", "/dev/null", "-i", "{exit_dir}/key", "-p", "{jport}",
    "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
    "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile={exit_dir}/kh",
    "-o", "GlobalKnownHostsFile=/dev/null", "-o", "HostKeyAlgorithms=ssh-ed25519",
    "-o", "UpdateHostKeys=no", "-o", "ConnectTimeout=8", "-o", "PermitLocalCommand=no",
    "-W", "{entry_ip}:{target_port}", "root@{jip}"
], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
try:
    banner = proc.stdout.readline().decode("utf-8", "replace").strip()
    proc.terminate()
    try: proc.wait(timeout=3)
    except Exception: proc.kill()
    if banner.startswith("SSH-"):
        print("OK:" + banner[:48])
    else:
        print("FAIL:нет SSH-баннера через jump")
except Exception as e:
    proc.kill()
    print("FAIL:" + type(e).__name__)
PY
""", timeout=25)
                if out.startswith("OK:"):
                    return j2e, {"ok": True, "detail": f"SSH-туннель через jump подтверждён ({out[3:]})"}
                return j2e, {"ok": False, "detail": out[5:] if out.startswith("FAIL:") else "handshake через jump не удался"}
            except BridgeError:
                return j2e, {"ok": False, "detail": "SSH-подключение exit→jump→entry не удалось"}
    finally:
        if jump_installed:
            try:
                rj.remove_jump_key(probe_comment)
            except Exception:
                pass
        if entry_started:
            try:
                re.run(f"""set -u
if [ -f {entry_dir}/sshd.pid ]; then kill "$(cat {entry_dir}/sshd.pid)" 2>/dev/null || true; fi
rm -rf -- {entry_dir}
""", timeout=15)
            except Exception:
                pass
        try:
            rx.run(f"rm -rf -- {exit_dir}", timeout=15)
        except Exception:
            pass


def run_hop_preflight(snap, spec, eg, re, rx, rj, jump_info, *, existing_cascade=False):
    """Run full per-hop connectivity preflight and return (ok, error_message, report)."""
    entry_ip = snap["entry"]["address"]
    entry_ssh_port = getattr(re, "ssh_port", 22)
    cascade_ssh_port = spec["sshPort"]
    report = {}

    # Always check direct exit -> entry reachability (informational when jump is chosen)
    if hasattr(rx, "tcp_probe"):
        direct = rx.tcp_probe(entry_ip, entry_ssh_port, expect_ssh_banner=True)
    else:
        direct = {"ok": True, "detail": "проверка пропущена (mock)"}
    report["directExitToEntry"] = direct

    if rj is None:
        if not direct["ok"]:
            return (False,
                    f"Прямое соединение от выходной ноды к входной ({entry_ip}:{entry_ssh_port}) недоступно ({direct['detail']}). Выберите промежуточный узел (jump).",
                    report)
        return True, "", report

    # With jump node:
    report["panelToJump"] = {"ok": True, "detail": f"SSH к промежуточному узлу {jump_info['egressIp']}:{jump_info['sshPort']} доступен"}
    jip = jump_info["egressIp"]
    jport = jump_info["sshPort"]

    if hasattr(rx, "tcp_probe"):
        e2j = rx.tcp_probe(jip, jport, expect_ssh_banner=True)
    else:
        e2j = {"ok": True, "detail": "проверка пропущена (mock)"}
    report["exitToJump"] = e2j
    if not e2j["ok"]:
        report["jumpToEntry"] = {"ok": False, "detail": "пропущено"}
        report["endToEndHandshake"] = {"ok": False, "detail": "пропущено"}
        return (False,
                f"Выходная нода не может подключиться к промежуточному узлу {jip}:{jport} ({e2j['detail']}).",
                report)

    if hasattr(rj, "e2e_jump_probe"):
        j2e, e2e = rj.e2e_jump_probe(
            re, rx, entry_ip=entry_ip, entry_ssh_port=entry_ssh_port,
            cascade_ssh_port=cascade_ssh_port, exit_egress=eg["exit"],
            jump_info=jump_info, existing_cascade=existing_cascade,
        )
    elif hasattr(rx, "tcp_probe") and hasattr(rj, "tcp_probe") and hasattr(rj, "install_jump_key"):
        j2e, e2e = _e2e_jump_probe(
            re, rx, rj, entry_ip=entry_ip, entry_ssh_port=entry_ssh_port,
            cascade_ssh_port=cascade_ssh_port, exit_egress=eg["exit"],
            jump_info=jump_info, existing_cascade=existing_cascade,
        )
    else:
        j2e = {"ok": True, "detail": "проверка пропущена (mock)"}
        e2e = {"ok": True, "detail": "проверка пропущена (mock)"}
    report["jumpToEntry"] = j2e
    report["endToEndHandshake"] = e2e

    if not j2e["ok"]:
        return (False,
                f"Промежуточный узел {jip} не может подключиться к входной ноде {entry_ip} ({j2e['detail']}).",
                report)
    if not e2e["ok"]:
        return (False,
                f"Сквозной SSH-handshake выходная → промежуточный → входная не прошёл ({e2e['detail']}).",
                report)
    return True, "", report


def preflight(panel, spec, ident, remote_factory=CascadeRemote, *, run_hops=True):
    snap = snapshot(panel, spec)
    re = remote_factory(snap["entry"]["address"], snap["entry"]["configuredAddress"])
    rx = remote_factory(snap["exit"]["address"], snap["exit"]["configuredAddress"])
    eg = {"entry": re.port_preflight(spec, "entry", ident), "exit": rx.port_preflight(spec, "exit", ident)}
    require(eg["entry"] != eg["exit"], "Ноды используют один внешний IP.")
    rj = None
    jump_meta = None
    if snap.get("jump"):
        jn = snap["jump"]
        try:
            rj = remote_factory(jn["address"] or "0.0.0.0", jn["configuredAddress"])
            jinfo = rj.jump_preflight()
        except BridgeError as exc:
            raise PreflightError(
                f"Панель не может подключиться к промежуточному узлу {jn['name']}: {exc}",
                {"panelToJump": {"ok": False, "detail": str(exc)}},
            ) from None
        eg["jump"] = jinfo["egressIp"]
        require(eg["jump"] != eg["entry"] and eg["jump"] != eg["exit"],
                "Промежуточный узел использует тот же внешний IP, что входная или выходная нода.")
        jump_meta = {
            "uuid": jn["uuid"],
            "name": jn["name"],
            "address": jinfo["egressIp"],
            "configuredAddress": jn["configuredAddress"],
            "sshPort": jinfo["sshPort"],
            "hostPublic": jinfo["hostPublic"],
            "isPanel": bool(jn.get("isPanel")),
        }
    hop_report = {}
    if run_hops:
        ok, err_msg, hop_report = run_hop_preflight(
            snap, spec, eg, re, rx, rj,
            {"egressIp": jump_meta["address"], "sshPort": jump_meta["sshPort"], "hostPublic": jump_meta["hostPublic"]} if jump_meta else None,
            existing_cascade=False,
        )
        if not ok:
            raise PreflightError(err_msg, hop_report)
    return snap, eg, re, rx, rj, jump_meta, hop_report


class PreflightError(BridgeError):
    def __init__(self, message, preflight_report=None):
        super().__init__(message)
        self.preflight_report = preflight_report or {}


def _remote_item(kind, node, side, ident, spec, entry_ip, *, jump=None):
    item = {"kind": kind, "address": node["address"], "configuredAddress": node["configuredAddress"],
            "side": side, "operationId": ident, "spec": spec, "entryIp": entry_ip}
    if jump is not None:
        item["jump"] = jump
    return item


def _jump_key_item(ident, jump_meta, entry_ip, ssh_port, exit_ip):
    return {
        "kind": "jump_key",
        "jumpUuid": jump_meta["uuid"],
        "jumpName": jump_meta["name"],
        "address": jump_meta["address"],
        "configuredAddress": jump_meta["configuredAddress"],
        "sshPort": jump_meta["sshPort"],
        "comment": jump_comment(ident),
        "operationId": ident,
        "target": f"{entry_ip}:{ssh_port}",
        "exitIp": exit_ip,
    }


class Journal(b.Journal):
    def rollback(self, panel, remote_factory=CascadeRemote):
        try:
            # Publication may have committed even if the response was lost.
            # Hide only this operation's host before removing its dependencies.
            for item in self.data["undo"]:
                if item["kind"] != "host" or item.get("undone"): continue
                cur = panel.host(item["id"]) if item.get("id") else b.lookup_named(panel, "host", item["name"])
                if cur is None: continue
                require(cur.get("remark") in (item["name"],item.get("finalRemark"))
                        and cur.get("inbound",{}).get("configProfileInboundUuid")==item["inbound"],
                        "Хост изменился после операции.")
                if not(cur.get("isDisabled") is True and cur.get("isHidden") is True):
                    panel.request("PATCH","hosts",{"uuid":b.uid(cur["uuid"]),"isDisabled":True,"isHidden":True})
                    cur=panel.host(cur["uuid"])
                    require(cur and cur.get("isDisabled") is True and cur.get("isHidden") is True,
                            "Не удалось скрыть хост перед откатом.")
            for item in reversed(self.data["undo"]):
                if item.get("undone"): continue
                self._undo(panel,item,remote_factory)
                self.update(item,undone=True)
        except Exception:
            self.data["status"]="rollback_failed"; self.save(); return False
        self.data["status"]="rolled_back"; self.save(); return True

    def _undo(self,panel,item,remote_factory):
        kind=item["kind"]
        if kind in ("user","squad","host"): b.clean_created(panel,item)
        elif kind=="assignment":
            cur=b.assignment(panel.node(item["uuid"]))
            if cur!=item["old"]:
                require(cur==item["new"],"Назначение ноды было изменено после операции.")
                b.set_assignment(panel,item["uuid"],item["old"])
        elif kind=="profile":
            cur=panel.profile(item["uuid"])["config"]
            if cur!=item["old"]:
                b.profile_exclusive(panel,item["uuid"],item["nodeUuid"])
                require(cur==item["new"],"Профиль изменён после операции; нужен ручной откат.")
                panel.request("PATCH","config-profiles",{"uuid":item["uuid"],"config":item["old"]})
                require(panel.profile(item["uuid"])["config"]==item["old"],"Не удалось восстановить профиль.")
        elif kind=="membership":
            cur=panel.squad(item["uuid"])
            require(cur is not None,"Сквад был удалён.")
            current=b.ids(cur["inbounds"])
            if current!=item["old"]:
                require(current==item["new"],"Состав сквада изменён после операции.")
                panel.request("PATCH","internal-squads",{"uuid":item["uuid"],"inbounds":item["old"]})
                require(b.ids(panel.squad(item["uuid"])["inbounds"])==item["old"],
                        "Не удалось восстановить состав сквада.")
        elif kind=="firewall":
            remote_factory(item["address"],item["configuredAddress"]).firewall(
                item["port"],item["source"],item["proto"],item["comment"],delete=True)
        elif kind=="jump_key":
            remote_factory(item["address"],item["configuredAddress"]).remove_jump_key(item["comment"])
        elif kind in ("exit_key","entry_server","exit_client"):
            rem = remote_factory(item["address"],item["configuredAddress"])
            if item.get("jump"):
                rem.cleanup(item["operationId"],item["side"],validate_spec(item["spec"]),
                            entry_ip=item["entryIp"],jump=item["jump"])
            else:
                rem.cleanup(item["operationId"],item["side"],validate_spec(item["spec"]),
                            entry_ip=item["entryIp"])
        else:
            raise BridgeError("Неизвестный шаг отката.")


def create_service_user(panel,journal,name,squad,description):
    require(panel.user(name) is None,"Имя служебного пользователя занято.")
    item=journal.add({"kind":"user","name":name,"description":description})
    body={"username":name,"status":"ACTIVE","expireAt":"2099-12-31T23:59:59.000Z",
          "trafficLimitBytes":0,"activeInternalSquads":[squad],"description":description,"hwidDeviceLimit":0}
    result=panel.request("POST","users",body)
    require(result.get("username")==name,"Не удалось создать служебного пользователя.")
    service_uuid=b.uid(result["vlessUuid"])
    # Do not rely on the returned UUID alone if API stored another credential.
    current=panel.user(name)
    require(current and current.get("description")==description and b.uid(current["vlessUuid"])==service_uuid,
            "Служебный UUID VLESS не подтверждён.")
    require(b.ids(current.get("activeInternalSquads",[]))==[squad],
            "Служебный пользователь не изолирован в служебном скваде.")
    return service_uuid,item


def _firewall(journal,remote,node,port,source,marker):
    item={"kind":"firewall","address":node["address"],"configuredAddress":node["configuredAddress"],
          "source":source,"port":port,"proto":"tcp","comment":marker}
    journal.add(item)
    remote.firewall(port,source,"tcp",marker)


def apply(panel,spec,snap,egress,remote_entry,remote_exit,journal,backup_create=None,
          remote_factory=CascadeRemote,*,remote_jump=None,jump_meta=None):
    ident=journal.data["id"]; names=cascade_names(ident); suffix=ident[:16]
    source_ip = egress["jump"] if jump_meta else egress["exit"]
    try:
        journal.stage("backup")
        backup=(backup_create or (lambda: ops_backup_checker.dispatch("backup.create",{})))()
        require(backup.get("status")=="ok" and backup.get("pgRestoreList") is True,
                "Резервная копия не прошла проверку; изменений нет.")
        journal.data["backupId"]=backup.get("backup",{}).get("id"); journal.save()
        # Every side effect begins only after reread, not stale preview.
        require(b.digest(snapshot(panel,spec))==b.digest(snap),"Параметры изменились после бэкапа.")
        require(remote_entry.port_preflight(spec,"entry",ident)==egress["entry"] and
                remote_exit.port_preflight(spec,"exit",ident)==egress["exit"],"Порты или внешний IP изменились.")
        journal.data["resolved"]={k:{i:snap[k][i] for i in ("uuid","address","configuredAddress","name")}
                                  for k in ("entry","exit")}
        journal.data["egress"]=egress
        journal.data["jump"]=jump_meta
        journal.save()

        journal.stage("exit_profile")
        xcfg=build_exit_config(snap,spec,names)
        remote_exit.validate_config(xcfg)
        exit_in=b.change_profile(panel,journal,snap["exitProfile"],xcfg,names["exitTag"],snap["exit"]["uuid"])
        b.add_assignment(panel,journal,snap["exit"],exit_in)
        sq,_=b.create_squad(panel,journal,"RWX cascade "+suffix,exit_in)
        service_uuid,_=create_service_user(panel,journal,"rwx_cs_"+suffix,sq,"RWX cascade service "+ident)
        ecfg=build_entry_config(snap,spec,names,service_uuid)
        remote_entry.validate_config(ecfg)

        journal.stage("ssh_exit_key")
        journal.add(_remote_item("exit_key",snap["exit"],"exit",ident,spec,snap["entry"]["address"]))
        public=remote_exit.create_exit_key(ident)
        journal.stage("ssh_entry_server")
        journal.add(_remote_item("entry_server",snap["entry"],"entry",ident,spec,snap["entry"]["address"]))
        host_public=remote_entry.prepare_entry(ident,spec,source_ip,public)
        # Reuse existing strictly verified UFW/iptables rule format; a unique operation
        # marker identifies the two *entry-side* rules (no exit port exposure).
        _firewall(journal,remote_entry,snap["entry"],spec["sshPort"],source_ip,"rwx-bridge-"+ident+"-exit-tcp")
        remote_entry.start_entry(ident,spec)

        if jump_meta and remote_jump is not None:
            journal.stage("ssh_jump_key")
            jitem = _jump_key_item(ident, jump_meta, snap["entry"]["address"], spec["sshPort"], egress["exit"])
            journal.add(jitem)
            jline = jump_authorized_key(public, egress["exit"], snap["entry"]["address"], spec["sshPort"], jitem["comment"])
            remote_jump.install_jump_key(jitem["comment"], jline)

        journal.stage("ssh_exit_client")
        journal.add(_remote_item("exit_client",snap["exit"],"exit",ident,spec,snap["entry"]["address"],jump=jump_meta))
        if jump_meta:
            remote_exit.start_exit(ident,spec,snap["entry"]["address"],host_public,jump=jump_meta)
        else:
            remote_exit.start_exit(ident,spec,snap["entry"]["address"],host_public)

        journal.stage("tunnel_probe")
        def tunnel_probe():
            remote_entry.verify_entry(ident,spec); remote_exit.verify_exit(ident,spec)
            remote_entry.probe(ecfg["outbounds"][-1],egress["exit"])
        b.wait_probe(tunnel_probe,"Обратный SSH и VLESS не подтвердили выбранную выходную ноду.",attempts=8)

        journal.stage("entry_profile")
        entry_in=b.change_profile(panel,journal,snap["entryProfile"],ecfg,names["entryTag"],snap["entry"]["uuid"])
        b.add_assignment(panel,journal,snap["entry"],entry_in)
        test_sq,test_sq_item=b.create_squad(panel,journal,"RWX cs test "+suffix,entry_in)
        test_user,test_user_item=b.create_user(panel,journal,"rwx_ct_"+suffix,test_sq,"RWX cascade isolated probe "+ident)
        _firewall(journal,remote_entry,snap["entry"],spec["clientPort"],"0.0.0.0/0","rwx-bridge-"+ident+"-entry")

        journal.stage("test_host")
        hidden_name="RWX cascade test host "+ident
        require(b.lookup_named(panel,"host",hidden_name) is None,"Служебное имя хоста занято.")
        host_item=journal.add({"kind":"host","name":hidden_name,"finalRemark":spec["remark"],"inbound":entry_in})
        body={"remark":hidden_name,"address":snap["entry"]["address"],"port":spec["clientPort"],
              "inbound":{"configProfileUuid":snap["entryProfile"]["uuid"],"configProfileInboundUuid":entry_in},
              "securityLayer":"DEFAULT","sni":snap["sourceHost"].get("sni"),
              "fingerprint":snap["sourceHost"].get("fingerprint") or "chrome",
              "isDisabled":True,"isHidden":True,"nodes":[spec["entryUuid"]],"tags":["CASCADE"],
              "internalSquads":{"mode":"ALLOW_ONLY","squads":[test_sq]}}
        if jump_meta:
            body["serverDescription"] = host_note(jump_meta["name"])
        host_uuid=b.uid(panel.request("POST","hosts",body)["uuid"]); journal.update(host_item,id=host_uuid)
        short=test_user.get("shortUuid")
        require(isinstance(short,str) and re.fullmatch(r"[A-Za-z0-9_-]{6,128}",short),"Некорректный ID тестовой подписки.")
        journal.stage("subscription_probe")
        def client_probe():
            raw=panel.request("GET","subscriptions/by-short-uuid/"+short+"/raw?withDisabledHosts=true")
            config=b.user_probe_config(raw,host_uuid,snap["entry"]["address"],spec["clientPort"])
            # With a jump node the exit often cannot reach the entry directly
            # (that is why the jump is used), so act as the client from the
            # jump node, which reaches the entry. Same subscription config and
            # the same expected exit IP; the check itself is unchanged.
            probe_remote = remote_jump if (jump_meta and remote_jump is not None
                                           and not getattr(remote_jump, "is_panel", False)) else remote_exit
            probe_remote.probe(config,egress["exit"])
        b.wait_probe(client_probe,"Тестовая подписка не подтвердила каскад.")

        journal.stage("attach_squads")
        final={"mode":"ALLOW_ONLY","squads":spec["squadUuids"]}
        panel.request("PATCH","hosts",{"uuid":host_uuid,"internalSquads":final,"isDisabled":True,"isHidden":True})
        for selected in snap["squads"]:
            cur=panel.squad(selected["uuid"]); old=selected["inbounds"]
            require(cur and b.ids(cur["inbounds"])==old,"Состав сквада изменился после проверки.")
            new=sorted(old+[entry_in])
            journal.add({"kind":"membership","uuid":selected["uuid"],"old":old,"new":new})
            panel.request("PATCH","internal-squads",{"uuid":selected["uuid"],"inbounds":new})
            require(b.ids(panel.squad(selected["uuid"])["inbounds"])==new,"Панель не сохранила состав сквада.")
        journal.stage("cleanup_probe")
        for item in (test_user_item,test_sq_item):
            b.clean_created(panel,item); journal.update(item,undone=True)

        journal.stage("publish")
        # A check immediately before publication prevents exposing a cascade
        # whose tunnel died during the test/squad changes.
        tunnel_probe()
        require(not any(h.get("remark")==spec["remark"] and h.get("uuid")!=host_uuid for h in panel.hosts()),
                "Название хоста занято.")
        pub_body={"uuid":host_uuid,"remark":spec["remark"],
                  "isDisabled":False,"isHidden":False,"internalSquads":final}
        if jump_meta:
            pub_body["serverDescription"] = host_note(jump_meta["name"])
        panel.request("PATCH","hosts",pub_body)
        published=panel.host(host_uuid)
        require(published and published.get("remark")==spec["remark"] and
                published.get("isDisabled") is False and published.get("isHidden") is False and
                published.get("internalSquads",{}).get("mode")=="ALLOW_ONLY" and
                sorted(published["internalSquads"]["squads"])==spec["squadUuids"] and
                published.get("inbound",{}).get("configProfileInboundUuid")==entry_in,
                "Не удалось подтвердить публикацию хоста.")
        journal.data.update(status="ok",stage="complete",hostUuid=host_uuid,
                            exitInboundUuid=exit_in,entryInboundUuid=entry_in,probeVerifiedAt=time.time())
        journal.save()
        return {"status":"ok","hostUuid":host_uuid,"operationId":ident,"mode":"reverse",
                "entryInboundUuid":entry_in,"exitInboundUuid":exit_in,"backupId":journal.data["backupId"],
                "squads":spec["squadUuids"],"remark":spec["remark"],"tunnelProbe":True,"vlessProbe":True,
                "jump":({"uuid":jump_meta["uuid"],"name":jump_meta["name"],"address":jump_meta["address"]} if jump_meta else None)}
    except Exception as exc:
        msg=str(exc) if isinstance(exc,BridgeError) else "Неожиданная ошибка операции каскада."
        stage=journal.data["stage"]
        return {"status":"error","operationId":ident,"stage":stage,"message":msg,
                "rollback":"complete" if journal.rollback(panel,remote_factory) else "manual_required"}


def _operations(directory):
    out=[]
    for path in sorted(directory.glob("operation-*.json")):
        raw=b.read_private(path)
        require(raw,"Журнал каскада недоступен.")
        try: d=json.loads(raw)
        except ValueError: raise BridgeError("Журнал каскада повреждён.") from None
        require(isinstance(d,dict) and ID.fullmatch(str(d.get("id",""))) and path.name=="operation-"+d["id"]+".json",
                "Некорректный журнал каскада.")
        out.append(d)
    return out


def _summary(d):
    jm = d.get("jump")
    return {"operationId":d["id"],"remark":d.get("spec",{}).get("remark"),"stage":d.get("stage"),
            "status":d.get("status"),"hostUuid":d.get("hostUuid"),"mode":"reverse",
            "probeVerifiedAt":d.get("probeVerifiedAt"),
            "entryUuid":d.get("spec",{}).get("entryUuid"),
            "exitUuid":d.get("spec",{}).get("exitUuid"),
            "jumpUuid":jm.get("uuid") if isinstance(jm,dict) else None,
            "jumpName":jm.get("name") if isinstance(jm,dict) else None,
            "jumpAddress":jm.get("address") if isinstance(jm,dict) else None}


def _status(d, panel, remote_factory):
    result=_summary(d)
    if d.get("status")!="ok": return result
    spec=validate_spec(d["spec"]); res=d["resolved"]
    try:
        re=remote_factory(res["entry"]["address"],res["entry"]["configuredAddress"])
        rx=remote_factory(res["exit"]["address"],res["exit"]["configuredAddress"])
        re.verify_entry(d["id"],spec); rx.verify_exit(d["id"],spec)
        jm=d.get("jump")
        jump_key_ok = True
        if isinstance(jm, dict) and jm.get("address"):
            rj = remote_factory(jm["address"], jm["configuredAddress"])
            if hasattr(rj, "has_jump_key"):
                jump_key_ok = rj.has_jump_key(jump_comment(d["id"]))
        host=panel.host(d["hostUuid"])
        result.update(status="ok" if jump_key_ok else "warning",
            tunnelHealthy=bool(jump_key_ok),
            jumpKeyPresent=jump_key_ok if isinstance(jm, dict) else None,
            hostPublished=bool(host and host.get("isDisabled") is False and host.get("isHidden") is False),
            checkScope="listener_service_only")
    except Exception:
        result.update(status="warning",tunnelHealthy=False,checkScope="listener_service_only")
    return result


def _jump_options(cat, remote_factory):
    opts = []
    # Offer panel host itself when local sshd + ed25519 host key are present
    try:
        rp = remote_factory("0.0.0.0", PANEL_CONFIGURED_ADDR)
        if hasattr(rp, "jump_preflight") and getattr(rp, "is_panel", False):
            # Lightweight check without external curl in catalog
            has_sshd = rp.run("[ -x /usr/sbin/sshd ] && [ -f /etc/ssh/ssh_host_ed25519_key.pub ] && echo OK || echo NO", timeout=5)
            if has_sshd == "OK":
                opts.append({"uuid": PANEL_JUMP_ID, "name": PANEL_JUMP_NAME, "address": "panel", "sshEnrolled": True, "isPanel": True})
    except Exception:
        pass
    for node in cat.get("nodes", []):
        opts.append({
            "uuid": node["uuid"],
            "name": node["name"],
            "address": node.get("resolvedIpv4") or node.get("address"),
            "sshEnrolled": bool(node.get("sshEnrolled")),
            "isPanel": False,
        })
    return opts


def _find_entry_outbound(panel, d):
    names = cascade_names(d["id"])
    entry_uuid = d["spec"]["entryUuid"]
    node = panel.node(entry_uuid)
    prof_uuid = (node.get("configProfile") or {}).get("activeConfigProfileUuid")
    require(prof_uuid, "У входной ноды не найден активный профиль Xray.")
    prof = panel.profile(prof_uuid)
    for ob in (prof.get("config") or {}).get("outbounds", []):
        if ob.get("tag") == names["outboundTag"]:
            return ob
    raise BridgeError("Исходящий маршрут каскада не найден в профиле входной ноды.")


def _plan_jump(panel, directory, d, target_jump_uuid, remote_factory):
    require(d.get("status") == "ok", "Сменить или убрать промежуточный узел можно только у работающего каскада.")
    ident = d["id"]
    spec = validate_spec(d["spec"])
    new_ju = validate_jump_uuid(target_jump_uuid, spec["entryUuid"], spec["exitUuid"])
    cur_jm = d.get("jump") if isinstance(d.get("jump"), dict) else None
    cur_ju = cur_jm.get("uuid") if cur_jm else None
    require(new_ju != cur_ju,
            "Промежуточный узел уже отключён." if new_ju is None else "Этот промежуточный узел уже используется.")

    res = d["resolved"]
    eg = dict(d.get("egress") or {})
    re = remote_factory(res["entry"]["address"], res["entry"]["configuredAddress"])
    rx = remote_factory(res["exit"]["address"], res["exit"]["configuredAddress"])

    snap_stub = {"entry": res["entry"], "exit": res["exit"]}
    rj = None
    new_jm = None
    if new_ju is not None:
        jn = resolve_jump_node(panel, new_ju, spec["entryUuid"], spec["exitUuid"])
        try:
            rj = remote_factory(jn["address"] or "0.0.0.0", jn["configuredAddress"])
            jinfo = rj.jump_preflight()
        except BridgeError as exc:
            return {"status": "error",
                    "message": f"Панель не может подключиться к промежуточному узлу {jn['name']}: {exc}",
                    "preflight": {"panelToJump": {"ok": False, "detail": str(exc)}},
                    "rollback": "not_needed"}
        require(jinfo["egressIp"] != eg.get("entry") and jinfo["egressIp"] != eg.get("exit"),
                "Промежуточный узел использует тот же внешний IP, что входная или выходная нода.")
        new_jm = {
            "uuid": jn["uuid"],
            "name": jn["name"],
            "address": jinfo["egressIp"],
            "configuredAddress": jn["configuredAddress"],
            "sshPort": jinfo["sshPort"],
            "hostPublic": jinfo["hostPublic"],
            "isPanel": bool(jn.get("isPanel")),
        }

    ok, err_msg, hop_report = run_hop_preflight(
        snap_stub, spec, eg, re, rx, rj,
        {"egressIp": new_jm["address"], "sshPort": new_jm["sshPort"], "hostPublic": new_jm["hostPublic"]} if new_jm else None,
        existing_cascade=True,
    )
    if not ok:
        if new_ju is None:
            err_msg = f"Прямое соединение от выходной ноды к входной недоступно ({hop_report.get('directExitToEntry',{}).get('detail','')}); удаление промежуточного узла прервало бы каскад."
        return {"status": "error", "message": err_msg, "preflight": hop_report, "rollback": "not_needed"}

    plan_id = uuid.uuid4().hex
    for old in directory.glob("jump-plan-*.json"):
        if old.stat().st_mtime < time.time() - PLAN_TTL * 2:
            old.unlink(missing_ok=True)
    b.write_state(directory / ("jump-plan-" + plan_id + ".json"), {
        "id": plan_id,
        "operationId": ident,
        "createdAt": time.time(),
        "currentJumpUuid": cur_ju,
        "newJump": new_jm,
        "preflight": hop_report,
    })
    steps = []
    if new_jm:
        steps.append(f"Добавить ограниченный ключ на промежуточный узел {new_jm['name']} ({new_jm['address']})")
        steps.append(f"Обновить входную ноду ({res['entry']['address']}:{spec['sshPort']}) и правило фаервола под IP {new_jm['address']}")
        steps.append(f"Перенастроить SSH-клиент выходной ноды через ProxyCommand → {new_jm['name']}")
    else:
        steps.append(f"Обновить входную ноду ({res['entry']['address']}:{spec['sshPort']}) и правило фаервола под прямой IP выхода {eg.get('exit')}")
        steps.append("Перенастроить SSH-клиент выходной ноды на прямое подключение без промежуточного узла")
    if cur_jm:
        steps.append(f"Удалить старый ключ с промежуточного узла {cur_jm.get('name')} ({cur_jm.get('address')})")
    steps.append("Проверить туннель и VLESS-трафик до выходной ноды и обновить заметку хоста")
    return {
        "status": "ok",
        "planId": plan_id,
        "expiresIn": PLAN_TTL,
        "operationId": ident,
        "remark": spec["remark"],
        "currentJump": {"uuid": cur_jm["uuid"], "name": cur_jm["name"], "address": cur_jm["address"]} if cur_jm else None,
        "newJump": {"uuid": new_jm["uuid"], "name": new_jm["name"], "address": new_jm["address"]} if new_jm else None,
        "preflight": hop_report,
        "steps": steps,
    }


def _apply_jump(panel, directory, d, plan_id, remote_factory, backup_create):
    path = directory / ("jump-plan-" + plan_id + ".json")
    raw = b.read_private(path)
    require(raw, "План смены промежуточного узла не найден; выполните проверку заново.")
    plan = json.loads(raw)
    path.unlink()
    require(plan.get("id") == plan_id and 0 <= time.time() - plan.get("createdAt", 0) <= PLAN_TTL,
            "Срок плана смены промежуточного узла истёк.")
    ident = d["id"]
    require(plan.get("operationId") == ident, "План относится к другой операции каскада.")
    require(d.get("status") == "ok", "Каскад не в рабочем состоянии.")

    cur_jm = d.get("jump") if isinstance(d.get("jump"), dict) else None
    cur_ju = cur_jm.get("uuid") if cur_jm else None
    require(plan.get("currentJumpUuid") == cur_ju, "Состояние промежуточного узла изменилось; выполните проверку заново.")

    spec = validate_spec(d["spec"])
    res = d["resolved"]
    eg = dict(d.get("egress") or {})
    new_jm = plan.get("newJump")
    old_source_ip = cur_jm["address"] if cur_jm else eg["exit"]
    new_source_ip = new_jm["address"] if new_jm else eg["exit"]
    ssh_marker = "rwx-bridge-" + ident + "-exit-tcp"
    jcomment = jump_comment(ident)

    # 1. Verified DB backup first
    backup = (backup_create or (lambda: ops_backup_checker.dispatch("backup.create", {})))()
    require(backup.get("status") == "ok" and backup.get("pgRestoreList") is True,
            "Резервная копия не прошла проверку; изменений нет.")
    backup_id = backup.get("backup", {}).get("id")

    re = remote_factory(res["entry"]["address"], res["entry"]["configuredAddress"])
    rx = remote_factory(res["exit"]["address"], res["exit"]["configuredAddress"])
    rj_new = remote_factory(new_jm["address"], new_jm["configuredAddress"]) if new_jm else None
    rj_old = remote_factory(cur_jm["address"], cur_jm["configuredAddress"]) if cur_jm else None

    entry_outbound = _find_entry_outbound(panel, d)
    client_pub = rx.read_cascade_key(ident, "client_key.pub")
    entry_host_pub = re.read_cascade_key(ident, "host_key.pub")

    installed_new_jump = False
    updated_entry = False
    updated_fw = False
    updated_exit = False

    try:
        # 2. Install new jump key if switching to a jump node
        if new_jm and rj_new is not None:
            jline = jump_authorized_key(client_pub, eg["exit"], res["entry"]["address"], spec["sshPort"], jcomment)
            rj_new.install_jump_key(jcomment, jline)
            installed_new_jump = True

        # 3. Update entry firewall + sshd_config + authorized_keys
        re.firewall(spec["sshPort"], old_source_ip, "tcp", ssh_marker, delete=True)
        re.firewall(spec["sshPort"], new_source_ip, "tcp", ssh_marker, delete=False)
        updated_fw = True
        re.update_entry_source(ident, spec, new_source_ip, client_pub)
        updated_entry = True

        # 4. Update exit known_hosts + client_unit and restart exit client
        rx.update_exit_target(ident, spec, res["entry"]["address"], entry_host_pub, jump=new_jm)
        updated_exit = True

        # 5. Verify tunnel + VLESS probe end-to-end
        def tunnel_probe():
            re.verify_entry(ident, spec)
            rx.verify_exit(ident, spec)
            re.probe(entry_outbound, eg["exit"])
        b.wait_probe(tunnel_probe, "После смены промежуточного узла туннель и VLESS не подтвердили выходную ноду.", attempts=8)
    except Exception as exc:
        # Rollback to previous working configuration
        rb_ok = True
        try:
            if updated_exit:
                rx.update_exit_target(ident, spec, res["entry"]["address"], entry_host_pub, jump=cur_jm)
            if updated_entry:
                re.update_entry_source(ident, spec, old_source_ip, client_pub)
            if updated_fw:
                re.firewall(spec["sshPort"], new_source_ip, "tcp", ssh_marker, delete=True)
                re.firewall(spec["sshPort"], old_source_ip, "tcp", ssh_marker, delete=False)
            if installed_new_jump and rj_new is not None:
                rj_new.remove_jump_key(jcomment)
        except Exception:
            rb_ok = False
        msg = str(exc) if isinstance(exc, BridgeError) else "Ошибка при смене промежуточного узла."
        return {"status": "error", "operationId": ident, "backupId": backup_id, "message": msg,
                "rollback": "complete" if rb_ok else "manual_required"}

    # 6. Remove old jump key (only after new path is verified!)
    old_jump_removed = True
    if cur_jm and rj_old is not None:
        try:
            rj_old.remove_jump_key(jcomment)
        except Exception:
            old_jump_removed = False

    # 7. Update host serverDescription (skip if user edited it externally)
    host_note_status = "updated"
    expected_old_note = host_note(cur_jm["name"]) if cur_jm else None
    new_note = host_note(new_jm["name"]) if new_jm else None
    cur_host = panel.host(d["hostUuid"])
    if cur_host is not None:
        existing_desc = cur_host.get("serverDescription")
        if existing_desc in (None, "", expected_old_note):
            panel.request("PATCH", "hosts", {"uuid": d["hostUuid"], "serverDescription": new_note})
        else:
            host_note_status = "intervention_required"

    # 8. Update journal spec, jump metadata, egress, and undo list
    d["spec"]["jumpUuid"] = new_jm["uuid"] if new_jm else None
    d["jump"] = new_jm
    if new_jm:
        eg["jump"] = new_jm["address"]
    else:
        eg.pop("jump", None)
    d["egress"] = eg

    new_undo = []
    for item in d.get("undo", []):
        if item.get("kind") == "jump_key":
            continue
        if item.get("kind") == "firewall" and item.get("comment") == ssh_marker:
            item = dict(item, source=new_source_ip)
        elif item.get("kind") == "exit_client":
            item = dict(item)
            if new_jm:
                item["jump"] = new_jm
            else:
                item.pop("jump", None)
            item["spec"] = dict(d["spec"])
        new_undo.append(item)
    if new_jm:
        jitem = _jump_key_item(ident, new_jm, res["entry"]["address"], spec["sshPort"], eg["exit"])
        # Insert jump_key before exit_client so reverse-undo removes exit_client then jump_key
        insert_at = next((i for i, it in enumerate(new_undo) if it.get("kind") == "exit_client"), len(new_undo))
        new_undo.insert(insert_at, jitem)
    d["undo"] = new_undo
    d["probeVerifiedAt"] = time.time()
    b.write_state(directory / ("operation-" + ident + ".json"), d)

    status_val = "ok" if (old_jump_removed and host_note_status == "updated") else "intervention_required"
    return {
        "status": status_val,
        "operationId": ident,
        "backupId": backup_id,
        "remark": spec["remark"],
        "tunnelProbe": True,
        "oldJumpRemoved": old_jump_removed,
        "hostNoteStatus": host_note_status,
        "jump": {"uuid": new_jm["uuid"], "name": new_jm["name"], "address": new_jm["address"]} if new_jm else None,
        "message": "" if status_val == "ok" else "Туннель переключён, но часть сопутствующих данных требует внимания (старый ключ или ручная заметка хоста).",
    }


def _safe_state_directory(directory):
    import stat
    directory.mkdir(mode=0o700,parents=True,exist_ok=True)
    s=directory.lstat()
    require(stat.S_ISDIR(s.st_mode) and not stat.S_ISLNK(s.st_mode) and
            s.st_uid==os.geteuid() and not(s.st_mode&0o077),"Некорректный каталог журнала каскада.")


def dispatch_registered(action, payload):
    """Fail closed even if a caller accidentally bypasses daemon registration."""
    if action not in SUPPORTED:
        raise ValueError("Reverse cascade integration is not enabled")
    return dispatch(action, payload, experimental=True)


def dispatch(action,payload,*,directory=STATE_DIR,panel_factory=b.Panel,remote_factory=CascadeRemote,
             backup_create=None,experimental=False):
    """Call directly in local fixture. No live registration until real tests.

    Production dispatch must be behind the host daemon's authenticated
    maintenance boundary, common mutation mutex, and plan approval UI.
    """
    if not experimental:
        raise ValueError("Reverse cascade integration is not enabled")
    if action not in ACTIONS or not isinstance(payload,dict): raise ValueError("Invalid cascade action")
    import fcntl
    directory=Path(directory)
    _safe_state_directory(directory)
    fd=os.open(directory/".lock",os.O_CREAT|os.O_NOFOLLOW|os.O_RDWR,0o600)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX)
        panel=panel_factory()
        ops=_operations(directory)
        pending=[_summary(d) for d in ops if d.get("status") in ("applying","rollback_failed")]
        if action=="tunnels.cascade.catalog":
            if payload: raise ValueError("Unexpected payload")
            cat=b.catalog(panel)
            # Do not offer already-created managed cascade inbounds as source.
            managed_hosts={d.get("hostUuid") for d in ops}
            for node in cat["nodes"]:
                node["sources"]=[h for h in node["sources"] if h["uuid"] not in managed_hosts]
                node["sourceCount"]=len(node["sources"])
            return {**cat,
                    "jumpOptions": _jump_options(cat, remote_factory),
                    "pendingOperations":pending,
                    "managedCascades":[_summary(d) for d in ops if d.get("status") in ("ok","remove_intervention_required")]}
        if action in ("tunnels.cascade.status","tunnels.cascade.recover"):
            if set(payload)!={"operationId"} or not isinstance(payload["operationId"],str) or not ID.fullmatch(payload["operationId"]):
                raise ValueError("Invalid operation ID")
            d=next((v for v in ops if v["id"]==payload["operationId"]),None)
            require(d,"Журнал каскада не найден.")
            if action.endswith(".status"): return _status(d,panel,remote_factory)
            require(d["status"] in ("applying","rollback_failed"),"Нет незавершённой операции для восстановления.")
            j=Journal(directory/("operation-"+d["id"]+".json"),d)
            success=j.rollback(panel,remote_factory)
            return {"status":"ok" if success else "error","operationId":d["id"],"rollback":j.data["status"]}
        if action=="tunnels.cascade.jump.plan":
            if set(payload)!={"operationId","jumpUuid"} or not isinstance(payload["operationId"],str) or not ID.fullmatch(payload["operationId"]):
                raise ValueError("Invalid jump plan payload")
            d=next((v for v in ops if v["id"]==payload["operationId"]),None)
            require(d,"Журнал каскада не найден.")
            return _plan_jump(panel,directory,d,payload["jumpUuid"],remote_factory)
        if action=="tunnels.cascade.jump.apply":
            if set(payload)!={"planId"} or not isinstance(payload["planId"],str) or not ID.fullmatch(payload["planId"]):
                raise ValueError("Invalid plan ID")
            raw_plan=b.read_private(directory/("jump-plan-"+payload["planId"]+".json"))
            require(raw_plan,"План смены промежуточного узла не найден; выполните проверку заново.")
            op_id=json.loads(raw_plan).get("operationId")
            d=next((v for v in ops if v["id"]==op_id),None)
            require(d,"Журнал каскада не найден.")
            return _apply_jump(panel,directory,d,payload["planId"],remote_factory,backup_create)
        if action=="tunnels.cascade.remove.plan":
            if set(payload)!={"operationId"} or not isinstance(payload["operationId"],str) or not ID.fullmatch(payload["operationId"]):
                raise ValueError("Invalid operation ID")
            d=next((v for v in ops if v["id"]==payload["operationId"]),None)
            require(d,"Журнал каскада не найден.")
            return b.plan_remove(panel,directory,d,"reverse")
        if action=="tunnels.cascade.remove.apply":
            if set(payload)!={"planId"} or not isinstance(payload["planId"],str) or not ID.fullmatch(payload["planId"]):
                raise ValueError("Invalid plan ID")
            op_id=b._consume_remove_plan(directory,payload["planId"],"reverse")
            d=next((v for v in ops if v["id"]==op_id),None)
            require(d,"Журнал каскада не найден.")
            def _cleanup_remote(item, rf):
                rem = rf(item["address"], item["configuredAddress"])
                if item["kind"] == "jump_key":
                    rem.remove_jump_key(item["comment"])
                    return
                if item.get("jump"):
                    rem.cleanup(item["operationId"],item["side"],validate_spec(item["spec"]),
                                entry_ip=item["entryIp"],jump=item["jump"])
                else:
                    rem.cleanup(item["operationId"],item["side"],validate_spec(item["spec"]),
                                entry_ip=item["entryIp"])
            def _verify_remote(rem, op_ident, info):
                sides=sorted(info.get("sides") or [])
                jump_comments=sorted(info.get("jumpComments") or [])
                if not sides and jump_comments:
                    left=[c for c in jump_comments if hasattr(rem,"has_jump_key") and rem.has_jump_key(c)]
                    return {"firewallMarkersGone":len(left)==0,"remainingMarkers":left,
                            "unitsGone":True,"openPorts":[],"portsClosed":{},"unitLeftovers":[],
                            "allClean":len(left)==0}
                if not sides:
                    return rem.verify_removed(sorted(info["ports"]),sorted(info["markers"]))
                merged={"firewallMarkersGone":True,"unitsGone":True,"openPorts":[],"portsClosed":{},"unitLeftovers":[],"allClean":True}
                for side in sides:
                    v=rem.verify_removed(sorted(info["ports"]),sorted(info["markers"]),ident=op_ident,side=side)
                    merged["firewallMarkersGone"]=merged["firewallMarkersGone"] and v.get("firewallMarkersGone",True)
                    merged["unitsGone"]=merged["unitsGone"] and v.get("unitsGone",True)
                    merged["openPorts"]=sorted(set(merged["openPorts"])|set(v.get("openPorts",[])))
                    merged["portsClosed"].update(v.get("portsClosed",{}))
                    merged["unitLeftovers"].extend(v.get("unitLeftovers",[]))
                    merged["allClean"]=merged["allClean"] and v.get("allClean",False)
                for c in jump_comments:
                    if hasattr(rem,"has_jump_key") and rem.has_jump_key(c):
                        merged["firewallMarkersGone"]=False
                        merged["allClean"]=False
                return merged
            return b.apply_remove(panel,directory,directory/("operation-"+d["id"]+".json"),d,"reverse",
                                  remote_factory=remote_factory,backup_create=backup_create,
                                  remote_cleanup=_cleanup_remote,remote_verify=_verify_remote)
        require(not pending,"Сначала восстановите незавершённую операцию каскада.")
        if action=="tunnels.cascade.plan":
            spec=validate_spec(payload); ident=uuid.uuid4().hex
            snap,eg,re,rx,rj,jump_meta,hop_report=preflight(panel,spec,ident,remote_factory)
            require(not snap["sourceInbound"]["tag"].startswith(("RWX_CASCADE_","RWX_BRIDGE_")),
                    "Выберите обычный VLESS REALITY исходный хост.")
            for old in directory.glob("plan-*.json"):
                if old.stat().st_mtime<time.time()-PLAN_TTL*2: old.unlink(missing_ok=True)
            b.write_state(directory/("plan-"+ident+".json"),{
                "id":ident,"createdAt":time.time(),"spec":spec,"digest":b.digest(snap),"egress":eg,"jump":jump_meta})
            return {"status":"ok","planId":ident,"expiresIn":PLAN_TTL,
                    "entry":snap["entry"]["name"],"exit":snap["exit"]["name"],
                    "entryIpv4":snap["entry"]["address"],"exitIpv4":snap["exit"]["address"],
                    "jump":({"uuid":jump_meta["uuid"],"name":jump_meta["name"],"address":jump_meta["address"]} if jump_meta else None),
                    "preflight":hop_report,
                    **{k:spec[k] for k in ("clientPort","bridgePort","tunnelPort","sshPort","remark","mode")},
                    "squads":[s["name"] for s in snap["squads"]]}
        if set(payload)!={"planId"} or not isinstance(payload["planId"],str) or not ID.fullmatch(payload["planId"]):
            raise ValueError("Invalid plan ID")
        ident=payload["planId"]; path=directory/("plan-"+ident+".json")
        raw=b.read_private(path); require(raw,"Проверку нужно выполнить снова.")
        plan=json.loads(raw); path.unlink()
        require(plan["id"]==ident and 0<=time.time()-plan["createdAt"]<=PLAN_TTL,"Срок проверки истёк.")
        spec=validate_spec(plan["spec"]); snap,eg,re,rx,rj,jump_meta,_=preflight(panel,spec,ident,remote_factory,run_hops=False)
        require(b.digest(snap)==plan["digest"] and eg==plan["egress"],"Параметры изменились. Проверьте заново.")
        j=Journal(directory/("operation-"+ident+".json"),{"id":ident,"status":"applying","stage":"preflight","spec":spec,"undo":[]})
        require(not j.path.exists(),"Операция уже существует.")
        j.save()
        return apply(panel,spec,snap,eg,re,rx,j,backup_create,remote_factory,remote_jump=rj,jump_meta=jump_meta)
    except PreflightError as exc:
        return {"status":"error","message":str(exc),"preflight":exc.preflight_report,"rollback":"not_needed"}
    except BridgeError as exc:
        return {"status":"error","message":str(exc),"rollback":"not_needed"}
    finally:
        os.close(fd)
