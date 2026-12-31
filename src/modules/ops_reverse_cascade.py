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
import time
import uuid

import ops_backup_checker
import ops_bridge as b

# Deliberately separate feature gate until real integration/rollback passed.
ACTIONS = frozenset({"tunnels.cascade.catalog", "tunnels.cascade.plan",
                     "tunnels.cascade.apply", "tunnels.cascade.status",
                     "tunnels.cascade.recover",
                     "tunnels.cascade.remove.plan", "tunnels.cascade.remove.apply"})
SUPPORTED = ACTIONS
STATE_DIR = Path("/var/lib/remnawave-maintenance/cascades")
PLAN_TTL = 300
SPEC_KEYS = frozenset({"entryUuid", "exitUuid", "sourceHostUuid", "clientPort",
                       "bridgePort", "tunnelPort", "sshPort", "mode", "remark", "squadUuids"})
ID = re.compile(r"[0-9a-f]{32}\Z")
require = b.require
BridgeError = b.BridgeError


def validate_spec(payload):
    if not isinstance(payload, dict) or set(payload) != SPEC_KEYS:
        raise ValueError("Invalid cascade payload")
    if payload["mode"] != "reverse":
        raise ValueError("Only reverse SSH mode is available in this experimental module")
    old_spec = {k: v for k, v in payload.items() if k not in ("tunnelPort", "sshPort")}
    old_spec["mode"] = "direct"  # validates common fields; not transport mode
    spec = b.validate_spec(old_spec)
    spec["mode"] = "reverse"
    for key in ("tunnelPort", "sshPort"):
        port = b.portnum(payload[key])
        require(1024 <= port <= 65535 and port != 2222, "Некорректный порт туннеля.")
        spec[key] = port
    require(len({spec["clientPort"], spec["bridgePort"], spec["tunnelPort"], spec["sshPort"]}) == 4,
            "Четыре порта каскада должны различаться.")
    return spec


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


def client_unit(ident, spec, entry_ip):
    p = _paths(ident)
    require(b.public_ip(entry_ip) == entry_ip, "Некорректный адрес ноды.")
    d = p["dir"]
    return f"""[Unit]
Description=Remnawave X private reverse cascade SSH client ({ident})
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/ssh -F /dev/null -N -T -i {d}/client_key -p {spec['sshPort']} -o BatchMode=yes -o IdentitiesOnly=yes -o IdentityAgent=none -o StrictHostKeyChecking=yes -o UserKnownHostsFile={d}/known_hosts -o GlobalKnownHostsFile=/dev/null -o HostKeyAlgorithms=ssh-ed25519 -o UpdateHostKeys=no -o ConnectTimeout=10 -o ServerAliveInterval=20 -o ServerAliveCountMax=3 -o ExitOnForwardFailure=yes -o PermitLocalCommand=no -R 127.0.0.1:{spec['tunnelPort']}:127.0.0.1:{spec['bridgePort']} {p['user']}@{entry_ip}
Restart=always
RestartSec=5
NoNewPrivileges=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
"""


def known_hosts(public_key, spec, entry_ip):
    require(b.public_ip(entry_ip) == entry_ip, "Некорректный адрес ноды.")
    return f"[{entry_ip}]:{spec['sshPort']} {_pubkey(public_key)}\n"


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

    def start_exit(self, ident, spec, entry_ip, host_public):
        p = _paths(ident); d = p["dir"]
        script = f"""set -eu
umask 077
[ "$(cat {d}/owner)" = {ident} ]
[ -f {d}/client_key ] && [ ! -L {d}/client_key ]
"""
        script += _file_write(d+"/known_hosts", known_hosts(host_public,spec,entry_ip))
        script += _file_write("/etc/systemd/system/"+p["client"], client_unit(ident,spec,entry_ip), "0644")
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

    def cleanup(self, ident, side, spec, *, entry_ip=None, stage="all"):
        p = _paths(ident); d = p["dir"]
        if side == "entry":
            unit = p["server"]; expected = _hash(server_unit(ident))
        else:
            unit = p["client"]; expected = _hash(client_unit(ident,spec,entry_ip))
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


def preflight(panel, spec, ident, remote_factory=CascadeRemote):
    snap = snapshot(panel, spec)
    re = remote_factory(snap["entry"]["address"], snap["entry"]["configuredAddress"])
    rx = remote_factory(snap["exit"]["address"], snap["exit"]["configuredAddress"])
    eg = {"entry": re.port_preflight(spec, "entry", ident), "exit": rx.port_preflight(spec, "exit", ident)}
    require(eg["entry"] != eg["exit"], "Ноды используют один внешний IP.")
    return snap, eg, re, rx


def _remote_item(kind, node, side, ident, spec, entry_ip):
    return {"kind": kind, "address": node["address"], "configuredAddress": node["configuredAddress"],
            "side": side, "operationId": ident, "spec": spec, "entryIp": entry_ip}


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
        elif kind in ("exit_key","entry_server","exit_client"):
            remote_factory(item["address"],item["configuredAddress"]).cleanup(
                item["operationId"],item["side"],validate_spec(item["spec"]),entry_ip=item["entryIp"])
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


def apply(panel,spec,snap,egress,remote_entry,remote_exit,journal,backup_create=None,remote_factory=CascadeRemote):
    ident=journal.data["id"]; names=cascade_names(ident); suffix=ident[:16]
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
        journal.data["egress"]=egress; journal.save()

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
        host_public=remote_entry.prepare_entry(ident,spec,egress["exit"],public)
        # Reuse existing strictly verified UFW rule format; a unique operation
        # marker identifies the two *entry-side* rules (no exit port exposure).
        _firewall(journal,remote_entry,snap["entry"],spec["sshPort"],egress["exit"],"rwx-bridge-"+ident+"-exit-tcp")
        remote_entry.start_entry(ident,spec)
        journal.stage("ssh_exit_client")
        journal.add(_remote_item("exit_client",snap["exit"],"exit",ident,spec,snap["entry"]["address"]))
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
        host_uuid=b.uid(panel.request("POST","hosts",body)["uuid"]); journal.update(host_item,id=host_uuid)
        short=test_user.get("shortUuid")
        require(isinstance(short,str) and re.fullmatch(r"[A-Za-z0-9_-]{6,128}",short),"Некорректный ID тестовой подписки.")
        journal.stage("subscription_probe")
        def client_probe():
            raw=panel.request("GET","subscriptions/by-short-uuid/"+short+"/raw?withDisabledHosts=true")
            config=b.user_probe_config(raw,host_uuid,snap["entry"]["address"],spec["clientPort"])
            remote_exit.probe(config,egress["exit"])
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
        panel.request("PATCH","hosts",{"uuid":host_uuid,"remark":spec["remark"],
                   "isDisabled":False,"isHidden":False,"internalSquads":final})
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
                "squads":spec["squadUuids"],"remark":spec["remark"],"tunnelProbe":True,"vlessProbe":True}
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
    return {"operationId":d["id"],"remark":d.get("spec",{}).get("remark"),"stage":d.get("stage"),
            "status":d.get("status"),"hostUuid":d.get("hostUuid"),"mode":"reverse",
            "probeVerifiedAt":d.get("probeVerifiedAt")}


def _status(d, panel, remote_factory):
    result=_summary(d)
    if d.get("status")!="ok": return result
    spec=validate_spec(d["spec"]); res=d["resolved"]
    try:
        re=remote_factory(res["entry"]["address"],res["entry"]["configuredAddress"])
        rx=remote_factory(res["exit"]["address"],res["exit"]["configuredAddress"])
        re.verify_entry(d["id"],spec); rx.verify_exit(d["id"],spec)
        host=panel.host(d["hostUuid"])
        result.update(status="ok",tunnelHealthy=True,
            hostPublished=bool(host and host.get("isDisabled") is False and host.get("isHidden") is False),
            checkScope="listener_service_only")
    except Exception:
        result.update(status="warning",tunnelHealthy=False,checkScope="listener_service_only")
    return result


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
            return {**cat,"pendingOperations":pending,"managedCascades":[_summary(d) for d in ops if d.get("status") in ("ok","remove_intervention_required")]}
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
                rf(item["address"],item["configuredAddress"]).cleanup(
                    item["operationId"],item["side"],validate_spec(item["spec"]),entry_ip=item["entryIp"])
            def _verify_remote(rem, op_ident, info):
                sides=sorted(info.get("sides") or [])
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
                return merged
            return b.apply_remove(panel,directory,directory/("operation-"+d["id"]+".json"),d,"reverse",
                                  remote_factory=remote_factory,backup_create=backup_create,
                                  remote_cleanup=_cleanup_remote,remote_verify=_verify_remote)
        require(not pending,"Сначала восстановите незавершённую операцию каскада.")
        if action=="tunnels.cascade.plan":
            spec=validate_spec(payload); ident=uuid.uuid4().hex
            snap,eg,*_=preflight(panel,spec,ident,remote_factory)
            require(not snap["sourceInbound"]["tag"].startswith(("RWX_CASCADE_","RWX_BRIDGE_")),
                    "Выберите обычный VLESS REALITY исходный хост.")
            for old in directory.glob("plan-*.json"):
                if old.stat().st_mtime<time.time()-PLAN_TTL*2: old.unlink(missing_ok=True)
            b.write_state(directory/("plan-"+ident+".json"),{
                "id":ident,"createdAt":time.time(),"spec":spec,"digest":b.digest(snap),"egress":eg})
            return {"status":"ok","planId":ident,"expiresIn":PLAN_TTL,
                    "entry":snap["entry"]["name"],"exit":snap["exit"]["name"],
                    "entryIpv4":snap["entry"]["address"],"exitIpv4":snap["exit"]["address"],
                    **{k:spec[k] for k in ("clientPort","bridgePort","tunnelPort","sshPort","remark","mode")},
                    "squads":[s["name"] for s in snap["squads"]]}
        if set(payload)!={"planId"} or not isinstance(payload["planId"],str) or not ID.fullmatch(payload["planId"]):
            raise ValueError("Invalid plan ID")
        ident=payload["planId"]; path=directory/("plan-"+ident+".json")
        raw=b.read_private(path); require(raw,"Проверку нужно выполнить снова.")
        plan=json.loads(raw); path.unlink()
        require(plan["id"]==ident and 0<=time.time()-plan["createdAt"]<=PLAN_TTL,"Срок проверки истёк.")
        spec=validate_spec(plan["spec"]); snap,eg,re,rx=preflight(panel,spec,ident,remote_factory)
        require(b.digest(snap)==plan["digest"] and eg==plan["egress"],"Параметры изменились. Проверьте заново.")
        j=Journal(directory/("operation-"+ident+".json"),{"id":ident,"status":"applying","stage":"preflight","spec":spec,"undo":[]})
        require(not j.path.exists(),"Операция уже существует.")
        j.save()
        return apply(panel,spec,snap,eg,re,rx,j,backup_create,remote_factory)
    except BridgeError as exc:
        return {"status":"error","message":str(exc),"rollback":"not_needed"}
    finally:
        os.close(fd)
