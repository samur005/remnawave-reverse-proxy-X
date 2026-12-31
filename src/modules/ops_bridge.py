"""One distinct client inbound -> Shadowsocks exit -> subscription host.

All external actions are fixed local panel API requests or SSH to pre-enrolled
rr targets. Existing hosts/profiles/routes are never repointed. An apply runs
only after a matching preflight, verified database backup and explicit approval.
A private journal describes reverse steps before mutations (including failures
whose response was lost). Recovery never overwrites unrelated concurrent edits.
"""
from __future__ import annotations

import base64
import copy
import hashlib
import http.client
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
import uuid

import ops_backup_checker

SUPPORTED = {"bridge.catalog", "bridge.plan", "bridge.apply", "bridge.recover", "bridge.remove.plan", "bridge.remove.apply"}
RR_DIR = Path("/usr/local/remnawave_reverse")
STATE_DIR = Path("/var/lib/remnawave-maintenance/bridges")
MAX_BODY = 24 * 1024 * 1024
MAX_NODES = 128
MAX_SQUADS = 128
MAX_PROFILES = 256
PLAN_TTL = 300
METHOD = "chacha20-ietf-poly1305"
IDENT = re.compile(r"[a-f0-9]{32}\Z")
SIDE_CARS = ("isQwdtt", "isAwg", "isOlcrtc", "isAnytls", "isMieru", "isNaive")
PROBE_URL = "https://api.ipify.org"


class BridgeError(Exception):
    """Only fixed safe diagnostic messages (never raw SSH or API output)."""


def require(condition, message):
    if not condition:
        raise BridgeError(message)


def uid(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-fA-F0-9-]{36}", value):
        raise ValueError("Invalid UUID")
    result = str(uuid.UUID(value))
    if result.lower() != value.lower():
        raise ValueError("Invalid UUID")
    return result


def public_ip(value):
    if not isinstance(value,str): return None
    try:
        addr = ipaddress.IPv4Address(value)
        return str(addr) if addr.is_global and not addr.is_multicast else None
    except (ValueError, TypeError):
        return None


def fqdn(value):
    """Strict ASCII DNS names only; never URLs, IPv6 literals or local names."""
    if not isinstance(value,str) or not value.isascii() or len(value)>254: return None
    if value.endswith('..'): return None
    name=value.removesuffix('.').lower()
    if len(name)>253 or '.' not in name or name.endswith(('.localhost','.local','.internal','.test','.invalid','.example','.onion')): return None
    if re.fullmatch(r"[0-9.]+",name): return None
    parts=name.split('.')
    if not any(c.isalpha() for c in parts[-1]): return None
    if not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",p) for p in parts): return None
    return name


def resolve_node_address(value):
    """Pin exactly one globally routable A address. No DNS result is used as
    an SSH identity or shell command; enrollment and pinned host key still required.
    Rechecked by snapshot at preview, apply and immediately after backup."""
    ip=public_ip(value)
    if ip: return ip
    name=fqdn(value)
    require(name,"Нужен публичный IPv4 или корректное DNS-имя ноды.")
    try:
        answers=socket.getaddrinfo(name+'.',None,socket.AF_INET,socket.SOCK_STREAM)
    except (OSError,ValueError): raise BridgeError("DNS-имя ноды не имеет доступного IPv4.") from None
    addresses={a[4][0] for a in answers}
    require(len(addresses)==1 and all(public_ip(a) for a in addresses),"DNS-имя ноды должно иметь ровно один публичный IPv4, без частных адресов.")
    return next(iter(addresses))


def source_listen_valid(value):
    if value in (None,"0.0.0.0","::"): return True
    if not isinstance(value,str) or '%' in value: return False
    try:
        addr=ipaddress.ip_address(value)
        return addr.is_global and not addr.is_multicast and not getattr(addr,'ipv4_mapped',None)
    except ValueError: return False


def portnum(value):
    if type(value) is not int or not 1 <= value <= 65535:
        raise ValueError("Invalid port")
    return value


def label(value, n=100):
    return "".join(c for c in value[:n] if c.isprintable()) if isinstance(value, str) else ""


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()


def read_private(path: Path, limit=MAX_BODY):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as f:
            st = os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_size > limit or st.st_uid != os.geteuid() or st.st_mode & 0o022:
                return None
            data = f.read(limit + 1)
            return data if len(data) <= limit else None
    except OSError:
        return None


def write_state(path, data):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    temp = path.parent / (".tmp-" + uuid.uuid4().hex)
    try:
        with os.fdopen(os.open(temp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as f:
            json.dump(data, f, ensure_ascii=False, sort_keys=True)
            f.flush()
            os.fsync(f.fileno())
        temp.replace(path)
        fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try: os.fsync(fd)
        finally: os.close(fd)
    finally:
        temp.unlink(missing_ok=True)


class Panel:
    def __init__(self):
        raw = read_private(RR_DIR / "token", 8192) or read_private(Path("/opt/remnawave/token"), 8192)
        require(raw, "Не найден токен API панели. Войдите в API через rr.")
        try: token = raw.decode("ascii").strip()
        except UnicodeError: raise BridgeError("Некорректный токен API.") from None
        require(re.fullmatch(r"[A-Za-z0-9_.\-]+", token), "Некорректный токен API.")
        self.headers = {"Authorization": "Bearer " + token, "X-Forwarded-For": "127.0.0.1",
                        "X-Forwarded-Proto": "https", "X-Remnawave-Client-Type": "browser",
                        "Accept": "application/json", "Content-Type": "application/json"}

    def request(self, method, path, body=None, *, missing=False):
        conn = http.client.HTTPConnection("127.0.0.1", 3000, timeout=30)
        try:
            conn.request(method, "/api/" + path, headers=self.headers,
                         body=None if body is None else json.dumps(body, separators=(",", ":")).encode())
            result = conn.getresponse()
            if missing and result.status == 404:
                return None
            require(200 <= result.status < 300, "API панели отклонил операцию (HTTP %d)." % result.status)
            raw = result.read(MAX_BODY+1)
            require(len(raw) <= MAX_BODY, "Ответ API слишком большой.")
            if not raw:
                return None
            value = json.loads(raw)
            require(isinstance(value, dict) and "response" in value and "errorCode" not in value,
                    "Неожиданный ответ API панели.")
            return value["response"]
        except (OSError, ValueError, http.client.HTTPException):
            raise BridgeError("API панели недоступен или вернул неверный ответ.") from None
        finally:
            conn.close()

    def nodes(self): return self.request("GET", "nodes")
    def hosts(self): return self.request("GET", "hosts")
    def squads(self): return self.request("GET", "internal-squads")["internalSquads"]
    def profile(self, ident): return self.request("GET", "config-profiles/" + uid(ident))
    def node(self, ident): return self.request("GET", "nodes/" + uid(ident))
    def host(self, ident): return self.request("GET", "hosts/" + uid(ident), missing=True)
    def squad(self, ident): return self.request("GET", "internal-squads/" + uid(ident), missing=True)
    def user(self, name):
        require(re.fullmatch(r"[a-zA-Z0-9_-]{3,36}", name), "Некорректное имя служебного пользователя.")
        return self.request("GET", "users/by-username/" + name, missing=True)


def select_one(rows, ident, what):
    matches = [r for r in rows if isinstance(r,dict) and r.get("uuid") == ident]
    require(len(matches) == 1, what + " недоступен или изменён.")
    return matches[0]


def ids(rows): return sorted({uid(r if isinstance(r,str) else r["uuid"]) for r in rows})


def assignment(node):
    cfg = node["configProfile"]
    return {"activeConfigProfileUuid": uid(cfg["activeConfigProfileUuid"]), "activeInbounds": ids(cfg["activeInbounds"])}


def profile_config(profile):
    cfg = profile.get("config")
    require(isinstance(cfg, dict) and isinstance(cfg.get("inbounds"), list) and isinstance(cfg.get("outbounds"), list),
            "Профиль не содержит корректную конфигурацию Xray.")
    tags = {o.get("tag"): o.get("protocol") for o in cfg["outbounds"] if isinstance(o,dict)}
    require(tags.get("DIRECT") == "freedom" and tags.get("BLOCK") == "blackhole", "В профиле нужны DIRECT (freedom) и BLOCK (blackhole).")
    require(isinstance(cfg.get("routing",{}),dict) and isinstance(cfg.get("routing",{}).get("rules",[]),list), "Некорректные routing.rules.")
    require(not cfg.get("snippets"), "Профили со snippets не поддерживаются безопасным мастером.")
    return cfg


def existing_ports(cfg):
    result = set()
    for i in cfg["inbounds"]:
        p = i.get("port")
        if type(p) is int: result.add(p)
        elif isinstance(p,str):
            for part in p.split(","):
                if re.fullmatch(r"\d{1,5}",part): result.add(int(part))
                elif re.fullmatch(r"\d{1,5}-\d{1,5}",part):
                    lo,hi=map(int,part.split("-")); result.update(range(lo,min(65535,hi)+1))
                else: raise BridgeError("Неизвестный формат порта существующего inbound.")
    return result


def source_inbound(node, profile, host):
    a = assignment(node)
    inbound = host.get("inbound") or {}
    if (any(host.get(k) for k in SIDE_CARS) or
            host.get("securityLayer","DEFAULT") != "DEFAULT" or host.get("vlessRouteId") not in (None,0) or
            host.get("overrideSniFromAddress") is True or host.get("keepSniBlank") is True or
            inbound.get("configProfileUuid") != a["activeConfigProfileUuid"] or
            inbound.get("configProfileInboundUuid") not in a["activeInbounds"] or
            (host.get("nodes") and node["uuid"] not in host["nodes"])):
        return None
    metadata = next((i for i in profile.get("inbounds",[]) if i.get("uuid") == inbound.get("configProfileInboundUuid")), None)
    if not metadata: return None
    cfg = profile_config(profile)
    source = next((i for i in cfg["inbounds"] if i.get("tag") == metadata.get("tag")),None)
    if not source or source.get("protocol") != "vless" or type(source.get("port")) is not int:
        return None
    st = source.get("streamSettings",{})
    if st.get("network","tcp") not in ("tcp","raw") or st.get("security") != "reality" or host.get("port") != source["port"]:
        return None
    # No cloned fallback listeners, domains/HTTP masks or static clients; the
    # backend inserts the users from selected squads after assigning the inbound.
    settings = source.get("settings",{})
    r = st.get("realitySettings",{})
    if (not isinstance(r,dict) or not r.get("privateKey") or not r.get("serverNames") or
            not isinstance(settings,dict) or settings.get("fallbacks") or settings.get("clients") or
            not source_listen_valid(source.get("listen")) or
            st.get("finalmask") or host.get("finalMask") or host.get("sockoptParams") or
            host.get("pinnedPeerCertSha256") or host.get("verifyPeerCertByName")):
        return None
    tcp = st.get("tcpSettings",st.get("rawSettings",{})) or {}
    if (tcp.get("header") or {}).get("type","none") != "none": return None
    # Source host is merely a known-good Reality TCP config template; the new
    # host always dials the selected entry's public IPv4, not a CDN/upstream.
    if host.get("sni") and host["sni"] not in r["serverNames"]: return None
    return source


def build_configs(snapshot, spec, names, ss_password):
    entry = copy.deepcopy(snapshot["entryProfile"]["config"])
    exit_cfg = copy.deepcopy(snapshot["exitProfile"]["config"])
    source = copy.deepcopy(snapshot["sourceInbound"])
    source_tag = source["tag"]
    entry_tag, exit_tag, outbound = names["entryTag"], names["exitTag"], names["outboundTag"]
    source["tag"], source["port"], source["listen"] = entry_tag, spec["clientPort"], "0.0.0.0"
    source["settings"]["clients"] = []
    sniff = source.setdefault("sniffing", {})
    sniff.update({"enabled": True, "destOverride": ["http", "tls", "quic"], "routeOnly": True})
    entry["inbounds"].append(source)
    entry["outbounds"].append({"tag":outbound, "protocol":"shadowsocks", "settings":{"servers":[{
        "address":snapshot["exit"]["address"], "port":spec["bridgePort"], "method":METHOD, "password":ss_password, "level":0}]}})
    exit_cfg["inbounds"].append({"tag":exit_tag,"port":spec["bridgePort"],"listen":"0.0.0.0","protocol":"shadowsocks",
        "settings":{"method":METHOD,"network":"tcp,udp","clients":[]},
        "sniffing":{"enabled":True,"destOverride":["http","tls","quic"],"routeOnly":True}})
    def scoped(tag, rule): return {**copy.deepcopy(rule),"inboundTag":[tag]}
    def blocks(tag):
        return [scoped(tag,r) for r in ({"ip":["geoip:private"],"outboundTag":"BLOCK"},
            {"domain":["geosite:private"],"outboundTag":"BLOCK"},{"protocol":["bittorrent"],"outboundTag":"BLOCK"})]
    def existing_blocks(cfg, src_tag, tag):
        blackhole_tags={o.get("tag") for o in cfg["outbounds"] if o.get("protocol")=="blackhole"}
        return [scoped(tag,r) for r in cfg.get("routing",{}).get("rules",[]) if r.get("outboundTag") in blackhole_tags and
                (not r.get("inboundTag") or src_tag in r["inboundTag"])]
    original = entry.setdefault("routing",{}).setdefault("rules",[])
    e_rules = blocks(entry_tag) + existing_blocks(entry,source_tag,entry_tag)
    ru_to = "DIRECT" if spec["mode"] == "direct" else outbound
    e_rules += [scoped(entry_tag,{"ip":["geoip:ru"],"outboundTag":ru_to}),
                scoped(entry_tag,{"domain":["geosite:category-ru"],"outboundTag":ru_to})]
    if spec["mode"] == "direct":
        e_rules.append(scoped(entry_tag,{"outboundTag":outbound}))
        entry["routing"]["rules"] = e_rules + original
    else:
        # Preserve source inbound's pre-existing policy for remaining traffic:
        # scoped clones appear immediately after each original in its rule order.
        retained = []
        for rule in original:
            retained.append(rule)
            if source_tag in (rule.get("inboundTag") or []): retained.append(scoped(entry_tag,rule))
        entry["routing"]["rules"] = e_rules + retained
    x_original = exit_cfg.setdefault("routing",{}).setdefault("rules",[])
    exit_cfg["routing"]["rules"] = blocks(exit_tag)+existing_blocks(exit_cfg,"",exit_tag)+[scoped(exit_tag,{"outboundTag":"DIRECT"})]+x_original
    # Every inserted rule explicitly references just the new inbound. Existing
    # inbound UUIDs, host records, policy and the order of original rules survive.
    return entry, exit_cfg


def validate_spec(payload):
    if not isinstance(payload,dict) or set(payload) != {"entryUuid","exitUuid","sourceHostUuid","clientPort","bridgePort","mode","remark","squadUuids"}:
        raise ValueError("Invalid bridge payload")
    spec = {k:uid(payload[k]) for k in ("entryUuid","exitUuid","sourceHostUuid")}
    require(spec["entryUuid"] != spec["exitUuid"], "Выберите две разные ноды.")
    spec.update({k:portnum(payload[k]) for k in ("clientPort","bridgePort")})
    require(all(p>1023 and p!=2222 for p in (spec["clientPort"],spec["bridgePort"])), "Используйте свободные порты 1024–65535 (кроме 2222).")
    if payload["mode"] not in ("direct","bridge"): raise ValueError("Invalid mode")
    spec["mode"] = payload["mode"]
    remark = payload["remark"]
    if not isinstance(remark,str) or not 1<=len(remark.strip())<=100 or any(not c.isprintable() for c in remark): raise ValueError("Invalid host name")
    spec["remark"] = remark.strip()
    squad_ids=payload["squadUuids"]
    if not isinstance(squad_ids,list) or not 1<=len(squad_ids)<=32: raise ValueError("Select squads")
    spec["squadUuids"]=sorted({uid(v) for v in squad_ids})
    require(len(spec["squadUuids"]) == len(squad_ids), "Сквады не должны повторяться.")
    return spec


def snapshot(panel, spec):
    nodes = panel.nodes(); hosts = panel.hosts(); squads = panel.squads()
    require(len(nodes)<=MAX_NODES and len(squads)<=MAX_SQUADS, "Слишком много нод или сквадов для безопасной проверки.")
    entry=select_one(nodes,spec["entryUuid"],"Входная нода"); exit_node=select_one(nodes,spec["exitUuid"],"Выходная нода")
    resolved={}
    for node in (entry,exit_node):
        require(node.get("isConnected") is True and node.get("isDisabled") is not True,
                "Обе ноды должны быть online.")
        resolved[node["uuid"]]=resolve_node_address(node.get("address"))
        p=assignment(node)["activeConfigProfileUuid"]
        require(sum(1 for n in nodes if (n.get("configProfile") or {}).get("activeConfigProfileUuid")==p)==1,
                "Общий профиль: мастер не меняет профили нескольких нод.")
    require(resolved[entry["uuid"]] != resolved[exit_node["uuid"]], "Нужны два разных сервера с разными публичными IPv4.")
    ep=panel.profile(assignment(entry)["activeConfigProfileUuid"]); xp=panel.profile(assignment(exit_node)["activeConfigProfileUuid"])
    src=select_one(hosts,spec["sourceHostUuid"],"Исходный хост")
    inbound=source_inbound(entry,ep,src)
    require(inbound,"Шаблон должен быть обычным VLESS TCP REALITY без каскада; inbound активен на выбранной ноде.")
    for node,profile,key in ((entry,ep,"clientPort"),(exit_node,xp,"bridgePort")):
        p=spec[key]
        require(p!=node.get("port") and p not in existing_ports(profile_config(profile)),"Выбранный порт уже занят в профиле ноды.")
    require(not any(h.get("remark")==spec["remark"] for h in hosts),"Хост с таким названием уже существует. Выберите другое имя.")
    selected=[select_one(squads,i,"Сквад") for i in spec["squadUuids"]]
    # Use stable values only; member count/traffic/telemetry changes are expected.
    def stable_node(n): return {"uuid":n["uuid"],"name":n["name"],"address":resolved[n["uuid"]],"configuredAddress":n["address"],"port":n.get("port"),"assignment":assignment(n)}
    def stable_profile(p):
        require(len(json.dumps(p["config"]).encode())<=1024*1024,"Профиль слишком большой для журнала безопасного отката.")
        return {"uuid":p["uuid"],"config":p["config"],"inbounds":sorted(({"uuid":i["uuid"],"tag":i["tag"]} for i in p["inbounds"]),key=lambda d:d["tag"])}
    return {"entry":stable_node(entry),"exit":stable_node(exit_node),"entryProfile":stable_profile(ep),"exitProfile":stable_profile(xp),
        "sourceInbound":inbound,"sourceHost":src,"squads":[{"uuid":s["uuid"],"name":s["name"],"inbounds":ids(s["inbounds"])} for s in selected]}


def validate_ufw_port(rules, port, app_lookup=None):
    """Reject applicable existing IPv4 inbound ranges/options, not just exact
    text matches. Named application profiles require their actual port list."""
    def check_target(target):
        if not re.fullmatch(r"[0-9,:]+(?:/(?:tcp|udp))?",target):
            raise BridgeError("Неподдерживаемый список портов UFW; нужна ручная проверка.")
        numeric=target.split("/",1)[0]
        for part in numeric.split(","):
            if ":" in part:
                lo,hi=map(int,part.split(":")); require(not lo<=port<=hi,"Выбранный порт уже покрыт правилом UFW.")
            else: require(int(part)!=port,"Выбранный порт уже покрыт правилом UFW.")
    for line in rules.splitlines():
        if not re.match(r"^\s*\[\s*\d+\]",line): continue
        m=re.match(r"^\s*\[\s*\d+\]\s+(.+?)\s+(ALLOW|DENY|REJECT|LIMIT)\s+(IN|OUT|FWD)\s+(.+)$",line)
        require(m,"Неподдерживаемое правило UFW; нужна ручная проверка.")
        target,_,direction,source=m.groups()
        if direction!="IN" or "(v6)" in target or "(v6)" in source: continue
        target=target.split(" on ",1)[0]
        if re.fullmatch(r"[0-9,:]+(?:/(?:tcp|udp))?",target): check_target(target); continue
        require(target!="Anywhere" and app_lookup and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 _.()\-]{0,80}",target),
                "Широкое или неизвестное правило UFW; нужна ручная проверка firewall.")
        info=app_lookup(target)
        ports=re.search(r"(?m)^Ports?:\s*\n([ \t]+[^\n]+(?:\n[ \t]+[^\n]+)*)",info)
        require(ports,"Не удалось проверить порты именованного приложения UFW.")
        for value in re.split(r"[|\s]+",ports.group(1).strip()): check_target(value)


def enrolled_targets(address, configured_address=None):
    """A target must be explicitly enrolled by the IP or selected node name.
    Never discover SSH by assuming an arbitrary DNS alias matches a saved node."""
    name=fqdn(configured_address)
    found=[]
    for path in sorted((RR_DIR/"remote-exec").glob("*.target"))[:256]:
        raw=read_private(path,16384)
        if raw is None: continue
        try: fields=dict(line.split("=",1) for line in raw.decode().splitlines() if "=" in line)
        except UnicodeError: continue
        target=fields.get("host")
        if target==address or (name and fqdn(target)==name): found.append(fields)
    return found


class Remote:
    """Pre-enrolled root SSH targets only, pinned numeric IP / host keys.
    For FQDN enrollment use its exact known_hosts identity as HostKeyAlias,
    but dial the audited numeric IPv4, not a second potentially changed DNS lookup.
    Rollback also uses the journal's original pinned IP, never a new DNS answer.
    """
    def __init__(self, address, configured_address=None):
        require(public_ip(address),"Нужен публичный IPv4 ноды.")
        found=enrolled_targets(address,configured_address)
        require(len(found)==1,"SSH не настроен: добавьте обе ноды в rr → Расширения ноды → SSH (точный IP или DNS-имя). Однозначный сохранённый ключ обязателен.")
        f=found[0]; key=Path(f.get("key","")); known=RR_DIR/"ssh/known_hosts"
        require(f.get("user","root")=="root" and key.is_absolute() and read_private(key,16384) is not None and read_private(known,MAX_BODY) is not None,
                "Нужен сохранённый SSH-ключ root и проверенный known_hosts для ноды.")
        try: port=portnum(int(f.get("port","22")))
        except ValueError: raise BridgeError("Порт SSH в rr некорректен.") from None
        self.argv=["ssh","-i",str(key),"-p",str(port),"-o","BatchMode=yes","-o","IdentitiesOnly=yes","-o","ConnectTimeout=8",
                   "-o","StrictHostKeyChecking=yes","-o","UserKnownHostsFile="+str(known)]
        if f["host"] != address:
            # The enrolled domain has already been checked by fqdn(). OpenSSH
            # uses the given HostKeyAlias directly (including non-standard port).
            alias=fqdn(f["host"])
            require(alias,"Некорректное SSH-имя ноды.")
            self.argv += ["-o","HostKeyAlias="+(alias if port==22 else f"[{alias}]:{port}")]
        if key.parent == RR_DIR/"ssh" and (re.fullmatch(r"remnawave-bridge-[a-f0-9]{24}",key.name)
                or key.name == "rwx-bridge-"+address):
            # Panel-enrolled keys pin Ed25519 from an independent fingerprint.
            # Don't permit local/default SSH configuration, global known_hosts,
            # alternate host key algorithms, or opportunistic pin updates.
            self.argv[1:1] = ["-F","/dev/null"]
            self.argv += ["-o","GlobalKnownHostsFile=/dev/null","-o","HostKeyAlgorithms=ssh-ed25519","-o","UpdateHostKeys=no","-o","ClearAllForwardings=yes"]
        self.argv += ["root@"+address]

    def run(self, script, timeout=25):
        try:
            result=subprocess.run(self.argv+["sh -s"],input=script.encode(),stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=timeout,check=False)
        except (OSError,subprocess.SubprocessError): raise BridgeError("SSH ноды недоступен или истёк тайм-аут.") from None
        require(result.returncode==0 and len(result.stdout)<=65536,"Удалённая проверка не прошла: SSH, UFW, свободный порт, Xray или сеть.")
        return result.stdout.decode("utf-8","replace").strip()

    def preflight(self, port):
        # No firewall changes. Default deny/reject and a free port are required.
        p=portnum(port)
        result=self.run(fr'''set -eu
[ "$(id -u)" = 0 ]
[ "$(docker inspect -f '{{{{.State.Running}}}} {{{{.HostConfig.NetworkMode}}}}' remnanode)" = 'true host' ]
docker exec remnanode test -x /usr/local/bin/xray
command -v curl >/dev/null
command -v base64 >/dev/null
listeners=$(ss -H -lntu 'sport = :{p}')
[ -z "$listeners" ]
status=$(LC_ALL=C ufw status verbose)
printf '%s\n' "$status" | grep -q '^Status: active'
printf '%s\n' "$status" | grep -Eq '^Default: (deny|reject) \(incoming\)'
rules=$(LC_ALL=C ufw status numbered)
ip=$(curl -4fsS --connect-timeout 5 --max-time 10 {PROBE_URL})
printf '%s\n%s\n' "$ip" "$rules"
''')
        ip,sep,rules=result.partition("\n")
        require(public_ip(ip) and sep and "Status: active" in rules,"Нода не прошла проверку публичного IPv4/egress.")
        validate_ufw_port(rules,p,lambda name:self.run("set -eu\nLC_ALL=C ufw app info "+shlex.quote(name)+"\n"))
        return ip

    def firewall(self, port, source, proto, comment, delete=False):
        p=portnum(port); require(source=="0.0.0.0/0" or public_ip(source),"Некорректный адрес firewall.")
        require(proto in ("tcp","udp") and re.fullmatch(r"rwx-bridge-[a-f0-9]{32}-(entry|exit-tcp|exit-udp)",comment),"Некорректное правило firewall.")
        base=f"allow from {source} to any port {p} proto {proto}"
        marker=shlex.quote(comment)
        shown_source="Anywhere" if source=="0.0.0.0/0" else re.escape(source)
        # Match the entire numbered IPv4 rule including its exact source, port,
        # protocol, action and unique comment. Never delete on partial match.
        expected_start=r"^[[:space:]]*\[[[:space:]]*[0-9]+\][[:space:]]+"+str(p)+"/"+proto+r"[[:space:]]+ALLOW IN[[:space:]]+"+shown_source
        expected=shlex.quote(expected_start+r"[[:space:]]+# " + comment + r"[[:space:]]*$")
        base_pattern=shlex.quote(expected_start+r"([[:space:]]+#.*)?[[:space:]]*$")
        if delete:
            script=fr'''set -eu
rules=$(LC_ALL=C ufw status numbered)
matched=$(printf '%s\n' "$rules" | grep -F -- {marker} || true)
if [ -n "$matched" ]; then
  [ "$(printf '%s\n' "$matched" | wc -l)" = 1 ]
  printf '%s\n' "$matched" | grep -Eq {expected}
  num=$(printf '%s\n' "$matched" | sed -E 's/^[[:space:]]*\[[[:space:]]*([0-9]+)\].*/\1/')
  # Re-read immediately before deleting; numbered rules can shift.
  [ "$(LC_ALL=C ufw status numbered | grep -F -- {marker} || true)" = "$matched" ]
  ufw --force delete "$num" >/dev/null
fi
rules=$(LC_ALL=C ufw status numbered)
if printf '%s\n' "$rules" | grep -Fq -- {marker}; then exit 1; fi
# Absence of marker is not proof of no mutation (UFW may omit a comment).
# Never remove an unmarked equivalent rule, but report recovery incomplete.
if printf '%s\n' "$rules" | grep -Eq {base_pattern}; then exit 1; fi
'''
        else:
            script=fr'''set -eu
LC_ALL=C ufw status | grep -q '^Status: active'
ufw {base} comment {marker} >/dev/null
rules=$(LC_ALL=C ufw status numbered)
matched=$(printf '%s\n' "$rules" | grep -F -- {marker} || true)
[ "$(printf '%s\n' "$matched" | grep -c .)" = 1 ]
printf '%s\n' "$matched" | grep -Eq {expected}
'''
        self.run(script)

    def probe(self, outbound, expected):
        require(public_ip(expected),"Нет подтверждённого IP выхода.")
        socks_port=35000+secrets.randbelow(12000)
        cfg={"log":{"loglevel":"error"},"inbounds":[{"tag":"probe","listen":"127.0.0.1","port":socks_port,"protocol":"socks","settings":{"auth":"noauth","udp":False}}],"outbounds":[outbound]}
        data=base64.b64encode(json.dumps(cfg,separators=(",", ":")).encode()).decode()
        # Copy only the installed trusted binary, never fetch a new executable.
        # The temporary process listens on loopback and is killed by exact PID.
        script=f'''set -eu
umask 077
[ -z "$(ss -H -ltn 'sport = :{socks_port}')" ]
d=$(mktemp -d)
pid=''
cleanup() {{ if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi; rm -rf -- "$d"; }}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
docker cp remnanode:/usr/local/bin/xray "$d/xray" >/dev/null
printf '%s' '{data}' | base64 -d > "$d/config.json"
chmod 700 "$d/xray"
"$d/xray" run -c "$d/config.json" >"$d/log" 2>&1 & pid=$!
for i in 1 2 3 4 5; do kill -0 "$pid"; [ -n "$(ss -H -ltn 'sport = :{socks_port}')" ] && break; sleep 1; done
kill -0 "$pid"
curl -4fsS --socks5-hostname 127.0.0.1:{socks_port} --connect-timeout 5 --max-time 12 {PROBE_URL}
'''
        require(self.run(script,timeout=35)==expected,"Тест Xray не подтвердил ожидаемый внешний IP.")

    def verify_removed(self, ports, markers):
        clean_ports = sorted({portnum(p) for p in ports})
        clean_markers = []
        for m in sorted(set(markers)):
            require(isinstance(m, str) and re.fullmatch(r"rwx-bridge-[a-f0-9]{32}-(entry|exit-tcp|exit-udp)", m), "Некорректный маркер firewall.")
            clean_markers.append(m)
        marker_checks = "\n".join(
            f'if printf "%s\n" "$rules" | grep -Fq -- {shlex.quote(m)}; then printf "MARKER_PRESENT:%s\n" {shlex.quote(m)}; fi'
            for m in clean_markers
        )
        port_checks = "\n".join(
            f'''if [ -n "$(ss -H -lntu 'sport = :{p}')" ]; then open_ports="$open_ports {p}"; fi'''
            for p in clean_ports
        )
        script = f"""set -eu
rules=$(LC_ALL=C ufw status numbered)
{marker_checks}
open_ports=""
for attempt in 1 2 3; do
  open_ports=""
{port_checks}
  [ -z "$open_ports" ] && break
  [ "$attempt" -lt 3 ] && sleep 1
done
for p in $open_ports; do printf 'PORT_OPEN:%s\n' "$p"; done
printf 'VERIFY_DONE\n'
"""
        out = self.run(script, timeout=30)
        lines = [line.strip() for line in out.splitlines() if line.strip()]
        remaining_markers = [l.split(":", 1)[1] for l in lines if l.startswith("MARKER_PRESENT:")]
        open_ports = [int(l.split(":", 1)[1]) for l in lines if l.startswith("PORT_OPEN:") and l.split(":", 1)[1].isdigit()]
        return {
            "firewallMarkersGone": len(remaining_markers) == 0,
            "remainingMarkers": remaining_markers,
            "portsClosed": {str(p): (p not in open_ports) for p in clean_ports},
            "openPorts": open_ports,
            "allClean": len(remaining_markers) == 0 and len(open_ports) == 0,
        }


def catalog(panel):
    nodes=panel.nodes(); hosts=panel.hosts(); squads=panel.squads()
    require(len(nodes)<=MAX_NODES and len(squads)<=MAX_SQUADS,"Слишком большой каталог.")
    result=[]
    for n in nodes:
        if n.get("isConnected") is not True or n.get("isDisabled") is True: continue
        p=(n.get("configProfile") or {}).get("activeConfigProfileUuid")
        if not p or sum(1 for other in nodes if (other.get("configProfile") or {}).get("activeConfigProfileUuid")==p)!=1: continue
        try:
            address=resolve_node_address(n.get("address"))
            prof=panel.profile(p); profile_config(prof)
            eligible=[{"uuid":uid(h["uuid"]),"name":label(h.get("remark")),"port":h["port"],"hidden":h.get("isHidden") is True,"disabled":h.get("isDisabled") is True} for h in hosts if source_inbound(n,prof,h)]
        except (BridgeError,ValueError,KeyError,TypeError): continue
        result.append({"uuid":uid(n["uuid"]),"name":label(n["name"]),"address":n["address"],"resolvedIpv4":address,"sshEnrolled":len(enrolled_targets(address,n["address"]))==1,"sourceCount":len(eligible),"sources":eligible[:128]})
    return {"status":"ok","nodes":result,"squads":[{"uuid":uid(s["uuid"]),"name":label(s["name"]),"members":s.get("info",{}).get("membersCount",0)} for s in squads]}


def preflight(panel, spec, remote_factory=Remote):
    snap=snapshot(panel,spec)
    remote_entry=remote_factory(snap["entry"]["address"],snap["entry"]["configuredAddress"])
    remote_exit=remote_factory(snap["exit"]["address"],snap["exit"]["configuredAddress"])
    # Probe actual outgoing IPv4 for NAT-aware ACLs and end-to-end assertion.
    egress={"entry":remote_entry.preflight(spec["clientPort"]),"exit":remote_exit.preflight(spec["bridgePort"])}
    require(egress["entry"] != egress["exit"],"У нод одинаковый внешний IP; тест маршрутизации неоднозначен.")
    return snap,egress,remote_entry,remote_exit


def scoped_new_inbound(panel, profile, tag, old):
    now=panel.profile(profile)
    by_tag={i["tag"]:i["uuid"] for i in now["inbounds"]}
    require(all(by_tag.get(i["tag"])==i["uuid"] for i in old["inbounds"]),"Изменились UUID существующих inbound; откат.")
    require(tag in by_tag,"Панель не создала ожидаемый inbound.")
    return uid(by_tag[tag])


def set_assignment(panel, ident, value):
    panel.request("POST","nodes/bulk-actions/profile-modification",{"uuids":[uid(ident)],"configProfile":value})
    require(assignment(panel.node(ident)) == value,"Панель не сохранила назначение inbound.")


def lookup_named(panel, kind, value):
    if kind=="user": return panel.user(value)
    rows=panel.squads() if kind=="squad" else panel.hosts()
    key="name" if kind=="squad" else "remark"
    matches=[r for r in rows if r.get(key)==value]
    require(len(matches)<=1,"Обнаружены дубликаты служебного объекта.")
    return matches[0] if matches else None


def clean_created(panel, item):
    kind=item["kind"]; ident=item.get("id")
    if kind=="host" and ident: current=panel.host(ident)
    elif kind=="squad" and ident: current=panel.squad(ident)
    else: current=lookup_named(panel,kind,item["name"])
    if current is None: return
    if kind=="user":
        require(current.get("username")==item["name"] and current.get("description")==item["description"],"Изменился служебный пользователь; ручной откат.")
        u=current.get("id"); require(type(u) is int and u>0,"Некорректный идентификатор пользователя.")
        panel.request("DELETE","users/"+str(u),missing=True)
        require(panel.user(item["name"]) is None,"Не удалось удалить служебного пользователя.")
    elif kind=="squad":
        require(current.get("name")==item["name"],"Изменился служебный сквад; ручной откат.")
        panel.request("DELETE","internal-squads/"+uid(current["uuid"]),missing=True)
        require(panel.squad(current["uuid"]) is None,"Не удалось удалить служебный сквад.")
    else:
        require(current.get("remark") in (item["name"], item.get("finalRemark")) and
                current.get("inbound",{}).get("configProfileInboundUuid")==item["inbound"],"Изменился созданный хост; ручной откат.")
        panel.request("DELETE","hosts/"+uid(current["uuid"]),missing=True)
        require(panel.host(current["uuid"]) is None,"Не удалось удалить созданный хост.")


class Journal:
    def __init__(self, path, data): self.path=path; self.data=data
    def save(self): write_state(self.path,self.data)
    def stage(self, stage): self.data["stage"]=stage; self.save()
    def add(self,item): self.data["undo"].append(item); self.save(); return item
    def update(self,item,**kw): item.update(kw); self.save()
    def rollback(self,panel,remote_factory=Remote):
        failures=[]
        # If publication was attempted and succeeded before the reply was lost,
        # hide only our own host immediately, before changing squad membership.
        try:
            for item in self.data["undo"]:
                if item["kind"]!="host" or item.get("undone"): continue
                current=panel.host(item["id"]) if item.get("id") else lookup_named(panel,"host",item["name"])
                if current is None: continue
                require(current.get("remark") in (item["name"],item.get("finalRemark")) and current.get("inbound",{}).get("configProfileInboundUuid")==item["inbound"],"Хост изменился после операции.")
                if current.get("isDisabled") is not True or current.get("isHidden") is not True:
                    panel.request("PATCH","hosts",{"uuid":uid(current["uuid"]),"isDisabled":True,"isHidden":True})
                    current=panel.host(current["uuid"])
                    require(current.get("isDisabled") is True and current.get("isHidden") is True,"Не удалось скрыть хост перед откатом.")
        except Exception:
            self.data["status"]="rollback_failed"; self.save(); return False
        for item in reversed(self.data["undo"]):
            if item.get("undone"): continue
            try:
                kind=item["kind"]
                if kind in ("user","squad","host"): clean_created(panel,item)
                elif kind=="assignment":
                    current=assignment(panel.node(item["uuid"]))
                    if current!=item["old"]:
                        require(current==item["new"],"Назначение ноды было изменено после операции.")
                        set_assignment(panel,item["uuid"],item["old"])
                elif kind=="profile":
                    current=panel.profile(item["uuid"])["config"]
                    if current!=item["old"]:
                        profile_exclusive(panel,item["uuid"],item["nodeUuid"])
                        require(current==item["new"],"Профиль изменён после операции; нужен ручной откат.")
                        panel.request("PATCH","config-profiles",{"uuid":item["uuid"],"config":item["old"]})
                        require(panel.profile(item["uuid"])["config"]==item["old"],"Не удалось восстановить профиль.")
                elif kind=="membership":
                    cur=panel.squad(item["uuid"])
                    require(cur is not None,"Сквад был удалён.")
                    current=ids(cur["inbounds"])
                    if current!=item["old"]:
                        require(current==item["new"],"Состав сквада изменён после операции.")
                        panel.request("PATCH","internal-squads",{"uuid":item["uuid"],"inbounds":item["old"]})
                        require(ids(panel.squad(item["uuid"])["inbounds"])==item["old"],"Не удалось восстановить состав сквада.")
                elif kind=="firewall":
                    remote_factory(item["address"],item.get("configuredAddress")).firewall(item["port"],item["source"],item["proto"],item["comment"],delete=True)
                else: raise BridgeError("Неизвестный шаг отката.")
                self.update(item,undone=True)
            except Exception:
                # Stop before deleting dependencies of a step that could not be
                # removed. Unrelated existing configuration is never replaced.
                failures.append(item["kind"]); break
        self.data["status"]="rollback_failed" if failures else "rolled_back"; self.save()
        return not failures


def profile_exclusive(panel,profile_uuid,node_uuid):
    actual=[n["uuid"] for n in panel.nodes() if (n.get("configProfile") or {}).get("activeConfigProfileUuid")==profile_uuid]
    require(actual==[node_uuid],"Профиль теперь назначен нескольким нодам или другой ноде.")


def change_profile(panel,journal,before,new,tag,node_uuid):
    ident=before["uuid"]
    profile_exclusive(panel,ident,node_uuid)
    require(panel.profile(ident)["config"]==before["config"],"Профиль изменился после проверки.")
    item=journal.add({"kind":"profile","uuid":ident,"nodeUuid":node_uuid,"old":before["config"],"new":new})
    panel.request("PATCH","config-profiles",{"uuid":ident,"config":new})
    current=panel.profile(ident)["config"]
    # Never adopt unknown current config into the journal: another administrator
    # may have changed it. Keep intended config and fail closed on mismatch.
    require(current==new,"Конфигурация неожиданно изменилась. Откат только при совпадении ожидаемого состояния.")
    return scoped_new_inbound(panel,ident,tag,before)


def add_assignment(panel,journal,node,inbound):
    old=node["assignment"]; new={**old,"activeInbounds":sorted(old["activeInbounds"]+[inbound])}
    cur=assignment(panel.node(node["uuid"]))
    require(cur==old or cur==new,"Назначение ноды изменилось после проверки.")
    journal.add({"kind":"assignment","uuid":node["uuid"],"old":old,"new":new})
    if cur!=new: set_assignment(panel,node["uuid"],new)


def create_squad(panel,journal,name,inbound):
    require(lookup_named(panel,"squad",name) is None,"Служебное имя сквада занято.")
    item=journal.add({"kind":"squad","name":name})
    result=panel.request("POST","internal-squads",{"name":name,"inbounds":[inbound]})
    ident=uid(result["uuid"]); journal.update(item,id=ident)
    require(ids(panel.squad(ident)["inbounds"])==[inbound],"Служебный сквад не сохранён.")
    return ident,item


def create_user(panel,journal,name,squad,description,password=None):
    require(panel.user(name) is None,"Имя служебного пользователя занято.")
    item=journal.add({"kind":"user","name":name,"description":description})
    body={"username":name,"status":"ACTIVE","expireAt":"2099-12-31T23:59:59.000Z" if password else
            time.strftime("%Y-%m-%dT%H:%M:%S.000Z",time.gmtime(time.time()+3600)),
          "trafficLimitBytes":0 if password else 10485760,"activeInternalSquads":[squad],"description":description,"hwidDeviceLimit":0}
    if password: body["ssPassword"]=password
    result=panel.request("POST","users",body)
    require(result.get("username")==name and (not password or result.get("ssPassword")==password),"Не удалось создать служебного пользователя.")
    return result,item


def user_probe_config(raw,host_uuid,entry,port):
    proxies=raw.get("resolvedProxyConfigs",[])
    items=[p for p in proxies if p.get("metadata",{}).get("uuid")==host_uuid]
    require(len(items)==1,"Тестовая подписка не содержит ровно один новый хост.")
    p=items[0]
    require(p.get("address")==entry and p.get("port")==port and p.get("protocol")=="vless" and p.get("transport")=="tcp" and p.get("security")=="reality",
            "Параметры нового хоста в тестовой подписке не совпали.")
    v=p["protocolOptions"]; r=p["securityOptions"]
    require(r.get("serverName") and r.get("publicKey") and r.get("fingerprint"),"Тестовая подписка не содержит ключ Reality.")
    reality={k:r[k] for k in ("serverName","publicKey","fingerprint","shortId","spiderX","mldsa65Verify") if r.get(k) is not None}
    reality["show"]=False
    user={"id":uid(v["id"]),"encryption":v.get("encryption") or "none"}
    if v.get("flow"): user["flow"]=v["flow"]
    return {"protocol":"vless","settings":{"vnext":[{"address":entry,"port":port,"users":[user]}]},
            "streamSettings":{"network":"tcp","security":"reality","realitySettings":reality}}


def wait_probe(fn, message, attempts=4):
    for i in range(attempts):
        try: fn(); return
        except BridgeError:
            if i+1<attempts: time.sleep(5)
    raise BridgeError(message)


def apply(panel,spec,snap,egress,rem_entry,rem_exit,journal,backup_create=None,remote_factory=Remote):
    ident=journal.data["id"]; suffix=ident[:16]
    names={"entryTag":"RWX_BRIDGE_IN_"+suffix,"exitTag":"RWX_BRIDGE_SS_"+suffix,"outboundTag":"RWX_BRIDGE_OUT_"+suffix}
    password=secrets.token_urlsafe(24)[:30]
    entry_cfg,exit_cfg=build_configs(snap,spec,names,password)
    try:
        journal.stage("backup")
        backup=(backup_create or (lambda: ops_backup_checker.dispatch("backup.create",{})))()
        require(backup.get("status")=="ok" and backup.get("pgRestoreList") is True,"Резервная копия не прошла проверку; изменений нет.")
        journal.data["backupId"]=backup.get("backup",{}).get("id"); journal.save()
        # Re-read after the potentially slow DB backup.
        require(digest(snapshot(panel,spec))==digest(snap),"Параметры изменились после резервной копии. Запустите проверку снова.")
        require(rem_entry.preflight(spec["clientPort"])==egress["entry"] and rem_exit.preflight(spec["bridgePort"])==egress["exit"],"Порты или внешний IP изменились после резервной копии.")
        journal.stage("exit")
        exit_in=change_profile(panel,journal,snap["exitProfile"],exit_cfg,names["exitTag"],snap["exit"]["uuid"])
        add_assignment(panel,journal,snap["exit"],exit_in)
        sq,_=create_squad(panel,journal,"RWX bridge "+suffix,exit_in)
        create_user(panel,journal,"rwx_ss_"+suffix,sq,"RWX bridge service "+ident,password)
        for proto in ("tcp","udp"):
            item={"kind":"firewall","address":snap["exit"]["address"],"configuredAddress":snap["exit"]["configuredAddress"],"port":spec["bridgePort"],"source":egress["entry"],"proto":proto,"comment":"rwx-bridge-"+ident+"-exit-"+proto}
            journal.add(item); rem_exit.firewall(item["port"],item["source"],item["proto"],item["comment"])
        ss_out=entry_cfg["outbounds"][-1]
        journal.stage("ss_probe")
        wait_probe(lambda:rem_entry.probe(ss_out,egress["exit"]),"Shadowsocks-мост не подтвердил выход через выбранную ноду.")
        journal.stage("entry")
        entry_in=change_profile(panel,journal,snap["entryProfile"],entry_cfg,names["entryTag"],snap["entry"]["uuid"])
        add_assignment(panel,journal,snap["entry"],entry_in)
        test_sq,test_sq_item=create_squad(panel,journal,"RWX test "+suffix,entry_in)
        test_user,test_user_item=create_user(panel,journal,"rwx_test_"+suffix,test_sq,"RWX isolated probe "+ident)
        item={"kind":"firewall","address":snap["entry"]["address"],"configuredAddress":snap["entry"]["configuredAddress"],"port":spec["clientPort"],"source":"0.0.0.0/0","proto":"tcp","comment":"rwx-bridge-"+ident+"-entry"}
        journal.add(item); rem_entry.firewall(item["port"],item["source"],item["proto"],item["comment"])
        journal.stage("test_host")
        hidden_name="RWX test host "+ident
        require(lookup_named(panel,"host",hidden_name) is None,"Служебное имя хоста занято.")
        host_item=journal.add({"kind":"host","name":hidden_name,"finalRemark":spec["remark"],"inbound":entry_in})
        newhost={"remark":hidden_name,"address":snap["entry"]["address"],"port":spec["clientPort"],
                "inbound":{"configProfileUuid":snap["entryProfile"]["uuid"],"configProfileInboundUuid":entry_in},
                "securityLayer":"DEFAULT","sni":snap["sourceHost"].get("sni"),"fingerprint":snap["sourceHost"].get("fingerprint") or "chrome",
                "isDisabled":True,"isHidden":True,"nodes":[spec["entryUuid"]],"tags":["BRIDGE"],
                "internalSquads":{"mode":"ALLOW_ONLY","squads":[test_sq]}}
        result=panel.request("POST","hosts",newhost); host_uuid=uid(result["uuid"]); journal.update(host_item,id=host_uuid)
        short=test_user.get("shortUuid"); require(isinstance(short,str) and re.fullmatch(r"[A-Za-z0-9_-]{6,128}",short),"Некорректный ID тестовой подписки.")
        journal.stage("subscription_probe")
        def client_probe():
            raw=panel.request("GET","subscriptions/by-short-uuid/"+short+"/raw?withDisabledHosts=true")
            config=user_probe_config(raw,host_uuid,snap["entry"]["address"],spec["clientPort"])
            rem_exit.probe(config,egress["exit"] if spec["mode"]=="direct" else egress["entry"])
        wait_probe(client_probe,"VLESS REALITY из тестовой подписки не подтвердил ожидаемый маршрут.")
        journal.stage("attach_squads")
        # Keep host blocked/hidden while switching visibility to user-selected squads.
        final_squads={"mode":"ALLOW_ONLY","squads":spec["squadUuids"]}
        panel.request("PATCH","hosts",{"uuid":host_uuid,"internalSquads":final_squads,"isDisabled":True,"isHidden":True})
        for selected in snap["squads"]:
            current=panel.squad(selected["uuid"]); old=selected["inbounds"]
            require(current and ids(current["inbounds"])==old,"Состав сквада изменился после проверки.")
            new=sorted(old+[entry_in]); journal.add({"kind":"membership","uuid":selected["uuid"],"old":old,"new":new})
            panel.request("PATCH","internal-squads",{"uuid":selected["uuid"],"inbounds":new})
            require(ids(panel.squad(selected["uuid"])["inbounds"])==new,"Панель не сохранила состав сквада.")
        journal.stage("cleanup_probe")
        for item in (test_user_item,test_sq_item): clean_created(panel,item); journal.update(item,undone=True)
        journal.stage("publish")
        require(not any(h.get("remark")==spec["remark"] and h.get("uuid")!=host_uuid for h in panel.hosts()),"Название хоста занято во время операции.")
        panel.request("PATCH","hosts",{"uuid":host_uuid,"remark":spec["remark"],"isDisabled":False,"isHidden":False,"internalSquads":final_squads})
        published=panel.host(host_uuid)
        require(published and published.get("remark")==spec["remark"] and published.get("isDisabled") is False and published.get("isHidden") is False and
                published.get("internalSquads",{}).get("mode")=="ALLOW_ONLY" and sorted(published["internalSquads"]["squads"])==spec["squadUuids"] and
                published.get("inbound",{}).get("configProfileInboundUuid")==entry_in,"Не удалось подтвердить публикацию хоста.")
        journal.data.update({"status":"ok","hostUuid":host_uuid,"stage":"complete"}); journal.save()
        return {"status":"ok","hostUuid":host_uuid,"remark":spec["remark"],"operationId":ident,"backupId":journal.data["backupId"],
                "entryInboundUuid":entry_in,"exitInboundUuid":exit_in,"squads":spec["squadUuids"],"ssProbe":True,"vlessProbe":True,
                "probeRoute":"exit" if spec["mode"]=="direct" else "entry","ruProbe":"config_only"}
    except Exception as exc:
        message=str(exc) if isinstance(exc,BridgeError) else "Неожиданная ошибка операции."
        stage=journal.data["stage"]
        rolled=journal.rollback(panel,remote_factory)
        return {"status":"error","operationId":ident,"stage":stage,"message":message,"rollback": "complete" if rolled else "manual_required"}


MANAGED_TAG_PREFIXES = ("RWX_BRIDGE_", "RWX_CASCADE_", "RWX_DIRECT_")


def _profile_delta(old_cfg, new_cfg):
    old_in_tags = {i.get("tag") for i in old_cfg.get("inbounds", []) if isinstance(i, dict)}
    added_inbounds = [i for i in new_cfg.get("inbounds", []) if isinstance(i, dict) and i.get("tag") not in old_in_tags]
    old_out_tags = {o.get("tag") for o in old_cfg.get("outbounds", []) if isinstance(o, dict)}
    added_outbounds = [o for o in new_cfg.get("outbounds", []) if isinstance(o, dict) and o.get("tag") not in old_out_tags]
    for obj in added_inbounds + added_outbounds:
        tag = obj.get("tag")
        require(isinstance(tag, str) and tag.startswith(MANAGED_TAG_PREFIXES), "Некорректный тег каскада в журнале профиля.")
    our_in_tags = {i["tag"] for i in added_inbounds}
    our_out_tags = {o["tag"] for o in added_outbounds}
    old_rules = (old_cfg.get("routing") or {}).get("rules") or []
    new_rules = (new_cfg.get("routing") or {}).get("rules") or []
    added_rules = [
        rule for rule in new_rules
        if isinstance(rule, dict) and rule not in old_rules and (
            rule.get("outboundTag") in our_out_tags or
            any(t in our_in_tags for t in (rule.get("inboundTag") or []))
        )
    ]
    created_routing = ("routing" not in old_cfg) and ("routing" in new_cfg)
    return added_inbounds, added_outbounds, added_rules, created_routing


def _rule_touches_tags(rule, in_tags, out_tags):
    if not isinstance(rule, dict):
        return False
    if rule.get("outboundTag") in out_tags:
        return True
    inb = rule.get("inboundTag")
    return isinstance(inb, list) and any(t in in_tags for t in inb)


def _inspect_profile_item(panel, item):
    prof = panel.profile(item["uuid"])
    if prof is None:
        return "already_removed", "", None
    current = prof.get("config")
    if not isinstance(current, dict) or not isinstance(current.get("inbounds"), list) or not isinstance(current.get("outbounds"), list):
        return "intervention_required", "Некорректная конфигурация профиля; требуется вмешательство.", None
    try:
        added_inbounds, added_outbounds, added_rules, created_routing = _profile_delta(item["old"], item["new"])
    except BridgeError as exc:
        return "intervention_required", str(exc) + " Требуется вмешательство.", None
    our_in_tags = {i["tag"] for i in added_inbounds}
    our_out_tags = {o["tag"] for o in added_outbounds}
    present_in_tags = set()
    for added_in in added_inbounds:
        tag = added_in["tag"]
        matches = [i for i in current["inbounds"] if isinstance(i, dict) and i.get("tag") == tag]
        if len(matches) > 1:
            return "intervention_required", f"Обнаружены дубликаты инбаунда {tag}; требуется вмешательство.", None
        if len(matches) == 1:
            if matches[0] != added_in:
                return "intervention_required", f"Инбаунд {tag} был изменён вручную после создания каскада; требуется вмешательство.", None
            present_in_tags.add(tag)
    present_out_tags = set()
    for added_out in added_outbounds:
        tag = added_out["tag"]
        matches = [o for o in current["outbounds"] if isinstance(o, dict) and o.get("tag") == tag]
        if len(matches) > 1:
            return "intervention_required", f"Обнаружены дубликаты аутбаунда {tag}; требуется вмешательство.", None
        if len(matches) == 1:
            if matches[0] != added_out:
                return "intervention_required", f"Аутбаунд {tag} был изменён вручную после создания каскада; требуется вмешательство.", None
            present_out_tags.add(tag)
    cur_rules = (current.get("routing") or {}).get("rules") or []
    present_rules = []
    for rule in cur_rules:
        if _rule_touches_tags(rule, our_in_tags, our_out_tags):
            if rule not in added_rules:
                return "intervention_required", "Правило маршрутизации каскада было изменено вручную; требуется вмешательство.", None
            present_rules.append(rule)
    if not present_in_tags and not present_out_tags and not present_rules:
        return "already_removed", "", None
    try:
        profile_exclusive(panel, item["uuid"], item["nodeUuid"])
    except BridgeError as exc:
        return "intervention_required", str(exc) + " Требуется вмешательство.", None
    patched = copy.deepcopy(current)
    patched["inbounds"] = [i for i in patched["inbounds"] if not (isinstance(i, dict) and i.get("tag") in present_in_tags)]
    patched["outbounds"] = [o for o in patched["outbounds"] if not (isinstance(o, dict) and o.get("tag") in present_out_tags)]
    if present_rules and isinstance(patched.get("routing"), dict) and isinstance(patched["routing"].get("rules"), list):
        remaining = list(patched["routing"]["rules"])
        for rule in added_rules:
            if rule in remaining:
                remaining.remove(rule)
        patched["routing"]["rules"] = remaining
        if created_routing and patched["routing"] == {"rules": []}:
            del patched["routing"]
    return "will_remove", "", patched


def _inspect_assignment_item(panel, item):
    added = set(item["new"].get("activeInbounds", [])) - set(item["old"].get("activeInbounds", []))
    if len(added) != 1:
        return "intervention_required", "Некорректная запись назначения ноды в журнале; требуется вмешательство.", None
    inb_uuid = next(iter(added))
    node = panel.node(item["uuid"])
    if node is None:
        return "already_removed", "", None
    cur = assignment(node)
    if inb_uuid not in cur["activeInbounds"]:
        return "already_removed", "", None
    if cur["activeConfigProfileUuid"] != item["old"].get("activeConfigProfileUuid"):
        return "intervention_required", "Нода переключена на другой профиль конфигурации; требуется вмешательство.", None
    target = {
        "activeConfigProfileUuid": cur["activeConfigProfileUuid"],
        "activeInbounds": sorted(x for x in cur["activeInbounds"] if x != inb_uuid),
    }
    return "will_remove", "", target


def _inspect_membership_item(panel, item):
    added = set(item["new"]) - set(item["old"])
    if len(added) != 1:
        return "intervention_required", "Некорректная запись состава сквада в журнале; требуется вмешательство.", None
    inb_uuid = next(iter(added))
    cur = panel.squad(item["uuid"])
    if cur is None:
        return "already_removed", "", None
    current = ids(cur["inbounds"])
    if inb_uuid not in current:
        return "already_removed", "", None
    target = sorted(x for x in current if x != inb_uuid)
    return "will_remove", "", target


def _inspect_created_item(panel, item):
    kind = item["kind"]
    ident = item.get("id")
    try:
        if kind == "host" and ident:
            current = panel.host(ident)
        elif kind == "squad" and ident:
            current = panel.squad(ident)
        else:
            current = lookup_named(panel, kind, item["name"])
    except BridgeError as exc:
        return "intervention_required", str(exc) + " Требуется вмешательство.", None
    if current is None:
        return "already_removed", "", None
    if kind == "user":
        if current.get("username") != item["name"] or current.get("description") != item["description"]:
            return "intervention_required", "Служебный пользователь был изменён вручную; требуется вмешательство.", None
    elif kind == "squad":
        if current.get("name") != item["name"]:
            return "intervention_required", "Служебный сквад был изменён вручную; требуется вмешательство.", None
    elif kind == "host":
        if current.get("remark") not in (item["name"], item.get("finalRemark")) or current.get("inbound", {}).get("configProfileInboundUuid") != item["inbound"]:
            return "intervention_required", "Хост каскада был изменён вручную; требуется вмешательство.", None
    return "will_remove", "", current


def _item_label(item):
    kind = item["kind"]
    if kind == "host":
        return f"Хост подписки: {item.get('finalRemark') or item.get('name', '')}"
    if kind == "membership":
        return f"Доступ сквада {str(item.get('uuid', ''))[:8]} к инбаунду каскада"
    if kind == "assignment":
        return f"Назначение инбаунда на ноде {str(item.get('uuid', ''))[:8]}"
    if kind == "profile":
        try:
            inbs, outs, _, _ = _profile_delta(item["old"], item["new"])
            tags = [x["tag"] for x in inbs + outs]
        except Exception:
            tags = []
        tag_text = ", ".join(tags) if tags else str(item.get("uuid", ""))[:8]
        return f"Профиль Xray ({tag_text})"
    if kind == "squad":
        return f"Служебный сквад: {item.get('name', '')}"
    if kind == "user":
        return f"Служебный пользователь: {item.get('name', '')}"
    if kind == "firewall":
        return f"Правило firewall {item.get('port')}/{item.get('proto')} ({item.get('comment')}) на {item.get('address')}"
    if kind == "entry_server":
        return f"SSH-сервер обратного туннеля и пользователь на {item.get('address')}"
    if kind == "exit_client":
        return f"SSH-клиент обратного туннеля на {item.get('address')}"
    if kind == "exit_key":
        return f"SSH-ключи обратного туннеля на {item.get('address')}"
    if kind == "jump_key":
        return f"Ключ промежуточного узла {item.get('jumpName') or item.get('address', '')} ({item.get('comment', '')})"
    return f"Объект {kind}"


def _active_undo_items(journal_data):
    return [item for item in reversed(journal_data.get("undo", [])) if not item.get("undone")]


def plan_remove(panel, directory, journal_data, kind):
    require(journal_data.get("status") in ("ok", "remove_intervention_required"),
            "Удалить можно только завершённый каскад.")
    items = []
    interventions = 0
    for item in _active_undo_items(journal_data):
        ikind = item["kind"]
        if ikind in ("host", "squad", "user"):
            state, reason, _ = _inspect_created_item(panel, item)
        elif ikind == "membership":
            state, reason, _ = _inspect_membership_item(panel, item)
        elif ikind == "assignment":
            state, reason, _ = _inspect_assignment_item(panel, item)
        elif ikind == "profile":
            state, reason, _ = _inspect_profile_item(panel, item)
        elif ikind in ("firewall", "entry_server", "exit_client", "exit_key", "jump_key"):
            state, reason = ("already_removed" if item.get("removed") else "will_remove"), ""
        else:
            state, reason = "intervention_required", "Неизвестный объект в журнале; требуется вмешательство."
        if state == "intervention_required":
            interventions += 1
        entry = {"kind": ikind, "label": _item_label(item), "state": state}
        if reason:
            entry["reason"] = reason
        items.append(entry)
    plan_id = uuid.uuid4().hex
    for old in directory.glob("remove-plan-*.json"):
        if old.stat().st_mtime < time.time() - PLAN_TTL * 2:
            old.unlink(missing_ok=True)
    write_state(directory / ("remove-plan-" + plan_id + ".json"), {
        "id": plan_id,
        "operationId": journal_data["id"],
        "kind": kind,
        "createdAt": time.time(),
    })
    return {
        "status": "ok",
        "planId": plan_id,
        "expiresIn": PLAN_TTL,
        "operationId": journal_data["id"],
        "kind": kind,
        "remark": journal_data.get("spec", {}).get("remark"),
        "hostUuid": journal_data.get("hostUuid"),
        "items": items,
        "interventionCount": interventions,
        "willArchive": True,
        "message": (
            "Перед удалением будет выполнен проверенный бэкап БД. Обнаружены изменённые вручную объекты: они будут пропущены."
            if interventions else
            "Перед удалением будет выполнен проверенный бэкап БД. Все объекты каскада будут удалены, журнал перенесён в архив."
        ),
    }


def archive_journal(directory, journal_path, data):
    archive_dir = Path(directory) / "archive"
    archive_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    st = archive_dir.lstat()
    require(stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode) and st.st_uid == os.geteuid() and not (st.st_mode & 0o077),
            "Некорректный каталог архива журналов.")
    ts = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    archive_name = f"operation-{data['id']}-removed-{ts}.json"
    archive_path = archive_dir / archive_name
    write_state(archive_path, data)
    Path(journal_path).unlink(missing_ok=True)
    return archive_name


def _verify_panel_removed(panel, active_items):
    details = []
    clean = True
    for item in active_items:
        ikind = item["kind"]
        if ikind in ("host", "squad", "user"):
            state, reason, _ = _inspect_created_item(panel, item)
        elif ikind == "membership":
            state, reason, _ = _inspect_membership_item(panel, item)
        elif ikind == "assignment":
            state, reason, _ = _inspect_assignment_item(panel, item)
        elif ikind == "profile":
            state, reason, _ = _inspect_profile_item(panel, item)
        else:
            continue
        ok = (state == "already_removed")
        if not ok:
            clean = False
        details.append({
            "kind": ikind,
            "label": _item_label(item),
            "clean": ok,
            **({"reason": reason or "Объект всё ещё присутствует в панели."} if not ok else {}),
        })
    return clean, details


def apply_remove(panel, directory, journal_path, journal_data, kind, *,
                 remote_factory=Remote, backup_create=None, remote_cleanup=None, remote_verify=None):
    require(journal_data.get("status") in ("ok", "remove_intervention_required"),
            "Удалить можно только завершённый каскад.")
    ident = journal_data["id"]
    backup = (backup_create or (lambda: ops_backup_checker.dispatch("backup.create", {})))()
    require(backup.get("status") == "ok" and backup.get("pgRestoreList") is True,
            "Резервная копия не прошла проверку; изменений нет.")
    backup_id = backup.get("backup", {}).get("id")
    journal_data["removeBackupId"] = backup_id
    write_state(journal_path, journal_data)

    active_items = _active_undo_items(journal_data)

    # Hide unmodified host first before detaching squads/inbounds.
    for item in active_items:
        if item["kind"] != "host":
            continue
        state, _, current = _inspect_created_item(panel, item)
        if state == "will_remove" and current and (current.get("isDisabled") is not True or current.get("isHidden") is not True):
            try:
                panel.request("PATCH", "hosts", {"uuid": uid(current["uuid"]), "isDisabled": True, "isHidden": True})
            except Exception:
                pass

    results = []
    has_intervention = False
    for item in active_items:
        ikind = item["kind"]
        label_text = _item_label(item)
        try:
            if ikind in ("host", "squad", "user"):
                state, reason, current = _inspect_created_item(panel, item)
                if state == "already_removed":
                    item["removed"] = True
                    results.append({"kind": ikind, "label": label_text, "status": "already_removed", "verified": True})
                elif state == "intervention_required":
                    has_intervention = True
                    results.append({"kind": ikind, "label": label_text, "status": "intervention_required", "verified": False, "reason": reason})
                else:
                    clean_created(panel, item)
                    item["removed"] = True
                    results.append({"kind": ikind, "label": label_text, "status": "removed", "verified": True})
            elif ikind == "membership":
                state, reason, target = _inspect_membership_item(panel, item)
                if state == "already_removed":
                    item["removed"] = True
                    results.append({"kind": ikind, "label": label_text, "status": "already_removed", "verified": True})
                elif state == "intervention_required":
                    has_intervention = True
                    results.append({"kind": ikind, "label": label_text, "status": "intervention_required", "verified": False, "reason": reason})
                else:
                    panel.request("PATCH", "internal-squads", {"uuid": item["uuid"], "inbounds": target})
                    require(ids(panel.squad(item["uuid"])["inbounds"]) == target, "Не удалось обновить состав сквада.")
                    item["removed"] = True
                    results.append({"kind": ikind, "label": label_text, "status": "removed", "verified": True})
            elif ikind == "assignment":
                state, reason, target = _inspect_assignment_item(panel, item)
                if state == "already_removed":
                    item["removed"] = True
                    results.append({"kind": ikind, "label": label_text, "status": "already_removed", "verified": True})
                elif state == "intervention_required":
                    has_intervention = True
                    results.append({"kind": ikind, "label": label_text, "status": "intervention_required", "verified": False, "reason": reason})
                else:
                    set_assignment(panel, item["uuid"], target)
                    item["removed"] = True
                    results.append({"kind": ikind, "label": label_text, "status": "removed", "verified": True})
            elif ikind == "profile":
                state, reason, patched = _inspect_profile_item(panel, item)
                if state == "already_removed":
                    item["removed"] = True
                    results.append({"kind": ikind, "label": label_text, "status": "already_removed", "verified": True})
                elif state == "intervention_required":
                    has_intervention = True
                    results.append({"kind": ikind, "label": label_text, "status": "intervention_required", "verified": False, "reason": reason})
                else:
                    panel.request("PATCH", "config-profiles", {"uuid": item["uuid"], "config": patched})
                    require(panel.profile(item["uuid"])["config"] == patched, "Не удалось обновить профиль.")
                    item["removed"] = True
                    results.append({"kind": ikind, "label": label_text, "status": "removed", "verified": True})
            elif ikind == "firewall":
                remote_factory(item["address"], item.get("configuredAddress")).firewall(
                    item["port"], item["source"], item["proto"], item["comment"], delete=True
                )
                was_removed = bool(item.get("removed"))
                item["removed"] = True
                results.append({"kind": ikind, "label": label_text, "status": "already_removed" if was_removed else "removed", "verified": True})
            elif ikind in ("entry_server", "exit_client", "exit_key", "jump_key"):
                require(remote_cleanup is not None, "Нет обработчика очистки обратного туннеля.")
                remote_cleanup(item, remote_factory)
                was_removed = bool(item.get("removed"))
                item["removed"] = True
                results.append({"kind": ikind, "label": label_text, "status": "already_removed" if was_removed else "removed", "verified": True})
            else:
                has_intervention = True
                results.append({"kind": ikind, "label": label_text, "status": "intervention_required", "verified": False,
                                "reason": "Неизвестный шаг журнала; требуется вмешательство."})
        except Exception as exc:
            has_intervention = True
            msg = str(exc) if isinstance(exc, BridgeError) else "Ошибка при удалении объекта; требуется вмешательство."
            results.append({"kind": ikind, "label": label_text, "status": "intervention_required", "verified": False, "reason": msg})
        write_state(journal_path, journal_data)

    # Post-removal verification
    panel_clean, panel_details = _verify_panel_removed(panel, active_items)
    fw_clean = True
    units_clean = True
    ports_clean = True
    remote_details = []

    targets = {}
    spec = journal_data.get("spec") or {}
    for item in active_items:
        if item["kind"] == "firewall":
            key = (item["address"], item.get("configuredAddress"))
            t = targets.setdefault(key, {"ports": set(), "markers": set(), "sides": set()})
            t["ports"].add(item["port"])
            t["markers"].add(item["comment"])
        elif item["kind"] in ("entry_server", "exit_client", "exit_key"):
            key = (item["address"], item.get("configuredAddress"))
            t = targets.setdefault(key, {"ports": set(), "markers": set(), "sides": set()})
            t["sides"].add(item["side"])
            if item["side"] == "entry":
                for k in ("clientPort", "sshPort", "tunnelPort"):
                    if k in spec:
                        t["ports"].add(spec[k])
            elif item["side"] == "exit" and "bridgePort" in spec:
                t["ports"].add(spec["bridgePort"])
        elif item["kind"] == "jump_key":
            key = (item["address"], item.get("configuredAddress"))
            t = targets.setdefault(key, {"ports": set(), "markers": set(), "sides": set(), "jumpComments": set()})
            t.setdefault("jumpComments", set()).add(item["comment"])

    for (addr, conf_addr), info in targets.items():
        try:
            rem = remote_factory(addr, conf_addr)
            if remote_verify is not None:
                v = remote_verify(rem, ident, info)
            else:
                v = rem.verify_removed(sorted(info["ports"]), sorted(info["markers"]))
            if not v.get("firewallMarkersGone", True):
                fw_clean = False
            if not v.get("unitsGone", True):
                units_clean = False
            if v.get("openPorts"):
                ports_clean = False
            remote_details.append({"address": addr, **v})
        except Exception as exc:
            fw_clean = False
            units_clean = False
            ports_clean = False
            msg = str(exc) if isinstance(exc, BridgeError) else "Не удалось проверить удалённую ноду после удаления."
            remote_details.append({"address": addr, "allClean": False, "error": msg})

    all_clean = (not has_intervention) and panel_clean and fw_clean and units_clean and ports_clean
    verification = {
        "panelClean": panel_clean,
        "firewallMarkersGone": fw_clean,
        "unitsGone": units_clean,
        "portsClosed": ports_clean,
        "allClean": all_clean,
        "panelDetails": panel_details,
        "remoteDetails": remote_details,
    }

    if all_clean:
        journal_data.update({
            "status": "removed",
            "stage": "removed",
            "removedAt": time.time(),
            "removeVerification": verification,
        })
        archive_file = archive_journal(directory, journal_path, journal_data)
        return {
            "status": "ok",
            "operationId": ident,
            "kind": kind,
            "remark": spec.get("remark"),
            "backupId": backup_id,
            "archived": True,
            "archiveFile": archive_file,
            "items": results,
            "verification": verification,
        }

    journal_data.update({
        "status": "remove_intervention_required",
        "stage": "remove_intervention_required",
        "removeVerification": verification,
    })
    write_state(journal_path, journal_data)
    return {
        "status": "intervention_required",
        "operationId": ident,
        "kind": kind,
        "remark": spec.get("remark"),
        "backupId": backup_id,
        "archived": False,
        "items": results,
        "verification": verification,
        "message": "Требуется вмешательство: часть объектов изменена вручную или не подтверждена как удалённая.",
    }


def _consume_remove_plan(directory, plan_id, expected_kind):
    if not isinstance(plan_id, str) or not IDENT.fullmatch(plan_id):
        raise ValueError("Invalid plan ID")
    path = Path(directory) / ("remove-plan-" + plan_id + ".json")
    raw = read_private(path)
    require(raw, "План удаления не найден. Запустите проверку удаления снова.")
    plan = json.loads(raw)
    path.unlink()
    require(plan.get("id") == plan_id and plan.get("kind") == expected_kind and 0 <= time.time() - plan.get("createdAt", 0) <= PLAN_TTL,
            "Срок плана удаления истёк. Запустите проверку снова.")
    op_id = plan.get("operationId")
    require(isinstance(op_id, str) and IDENT.fullmatch(op_id), "Некорректный идентификатор операции в плане удаления.")
    return op_id


def _load_operations(directory):
    out = []
    for path in sorted(Path(directory).glob("operation-*.json")):
        raw = read_private(path)
        require(raw, "Журнал моста недоступен. Не создавайте новый мост до проверки журнала.")
        try:
            data = json.loads(raw)
        except ValueError:
            raise BridgeError("Журнал моста повреждён; нужна ручная проверка.") from None
        require(isinstance(data, dict) and IDENT.fullmatch(str(data.get("id", ""))), "Некорректный журнал моста.")
        out.append((path, data))
    return out


def pending_operations(directory):
    result = []
    for _, data in _load_operations(directory):
        if data.get("status") in ("applying", "rollback_failed") and IDENT.fullmatch(str(data.get("id", ""))):
            result.append({"id": data["id"], "stage": data.get("stage", "unknown")})
    return result


def managed_operations(directory):
    result = []
    for _, data in _load_operations(directory):
        if data.get("status") in ("ok", "remove_intervention_required"):
            result.append({
                "operationId": data["id"],
                "remark": data.get("spec", {}).get("remark"),
                "stage": data.get("stage"),
                "status": data.get("status"),
                "hostUuid": data.get("hostUuid"),
                "mode": data.get("spec", {}).get("mode", "bridge"),
            })
    return result


def dispatch(action, payload, *, directory=None, panel_factory=None, remote_factory=None, backup_create=None):
    if action not in SUPPORTED or not isinstance(payload, dict):
        raise ValueError("Invalid bridge action")
    try:
        directory = Path(STATE_DIR if directory is None else directory)
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        pf = Panel if panel_factory is None else panel_factory
        rf = Remote if remote_factory is None else remote_factory
        panel = pf()
        if action == "bridge.catalog":
            if payload:
                raise ValueError("Unexpected payload")
            return {
                **catalog(panel),
                "pendingOperations": pending_operations(directory),
                "managedBridges": managed_operations(directory),
            }
        if action == "bridge.recover":
            if set(payload) != {"operationId"} or not isinstance(payload["operationId"], str) or not IDENT.fullmatch(payload["operationId"]):
                raise ValueError("Invalid operation ID")
            path = directory / ("operation-" + payload["operationId"] + ".json")
            raw = read_private(path)
            require(raw, "Журнал операции не найден.")
            j = Journal(path, json.loads(raw))
            require(j.data["id"] == payload["operationId"] and j.data["status"] in ("applying", "rollback_failed"),
                    "Нет незавершённой операции для восстановления.")
            return {"status": "ok" if j.rollback(panel, rf) else "error", "operationId": j.data["id"], "rollback": j.data["status"]}
        if action == "bridge.remove.plan":
            if set(payload) != {"operationId"} or not isinstance(payload["operationId"], str) or not IDENT.fullmatch(payload["operationId"]):
                raise ValueError("Invalid operation ID")
            path = directory / ("operation-" + payload["operationId"] + ".json")
            raw = read_private(path)
            require(raw, "Журнал моста не найден.")
            data = json.loads(raw)
            require(data.get("id") == payload["operationId"], "Некорректный журнал моста.")
            return plan_remove(panel, directory, data, "bridge")
        if action == "bridge.remove.apply":
            if set(payload) != {"planId"} or not isinstance(payload["planId"], str) or not IDENT.fullmatch(payload["planId"]):
                raise ValueError("Invalid plan ID")
            op_id = _consume_remove_plan(directory, payload["planId"], "bridge")
            path = directory / ("operation-" + op_id + ".json")
            raw = read_private(path)
            require(raw, "Журнал моста не найден.")
            data = json.loads(raw)
            require(data.get("id") == op_id, "Некорректный журнал моста.")
            return apply_remove(panel, directory, path, data, "bridge", remote_factory=rf, backup_create=backup_create)
        require(not pending_operations(directory), "Сначала восстановите незавершённую операцию моста.")
        if action == "bridge.plan":
            spec = validate_spec(payload)
            snap, egress, _, _ = preflight(panel, spec) if remote_factory is None else preflight(panel, spec, rf)
            plan_id = uuid.uuid4().hex
            plan_path = directory / ("plan-" + plan_id + ".json")
            # Keep only bounded recent preflights; no secrets are stored in plan.
            for old in directory.glob("plan-*.json"):
                if old.stat().st_mtime < time.time() - PLAN_TTL * 2:
                    old.unlink(missing_ok=True)
            write_state(plan_path, {"id": plan_id, "createdAt": time.time(), "spec": spec, "digest": digest(snap), "egress": egress})
            return {"status": "ok", "planId": plan_id, "expiresIn": PLAN_TTL, "entry": snap["entry"]["name"], "exit": snap["exit"]["name"],
                    "entryIpv4": snap["entry"]["address"], "exitIpv4": snap["exit"]["address"],
                    "clientPort": spec["clientPort"], "bridgePort": spec["bridgePort"], "squads": [s["name"] for s in snap["squads"]],
                    "remark": spec["remark"], "mode": spec["mode"]}
        if set(payload) != {"planId"} or not isinstance(payload["planId"], str) or not IDENT.fullmatch(payload["planId"]):
            raise ValueError("Invalid plan ID")
        path = directory / ("plan-" + payload["planId"] + ".json")
        raw = read_private(path)
        require(raw, "Проверку нужно выполнить снова.")
        plan = json.loads(raw)
        path.unlink()  # single use (including failed apply)
        require(plan["id"] == payload["planId"] and 0 <= time.time() - plan["createdAt"] <= PLAN_TTL, "Срок проверки истёк.")
        spec = validate_spec(plan["spec"])
        snap, egress, re_rem, rx_rem = preflight(panel, spec) if remote_factory is None else preflight(panel, spec, rf)
        require(digest(snap) == plan["digest"] and egress == plan["egress"], "Ноды, профили, сквады или внешний IP изменились. Проверьте заново.")
        operation_id = uuid.uuid4().hex
        j = Journal(directory / ("operation-" + operation_id + ".json"), {"id": operation_id, "status": "applying", "stage": "preflight", "spec": spec, "undo": []})
        j.save()
        return apply(panel, spec, snap, egress, re_rem, rx_rem, j, backup_create=backup_create, remote_factory=rf)
    except BridgeError as exc:
        return {"status": "error", "message": str(exc), "rollback": "not_needed"}
