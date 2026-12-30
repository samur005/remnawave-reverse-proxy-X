"""Install an explicitly registered, offline node using pinned root SSH.

This never re-installs a node, resets a server, creates an SSH credential or
changes an assigned Xray profile. The fixed Docker stack and UFW rules are
owned by this transaction; a private journal supports safe recovery. Optional
host publication is scoped to the selected node and internal squads.
"""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
import re
import secrets
import shlex
import socket
import ssl
import time
import uuid

import ops_bridge as b
import ops_backup_checker

SUPPORTED = {"nodeinstall.catalog", "nodeinstall.plan", "nodeinstall.apply", "nodeinstall.recover"}
STATE_DIR = Path("/var/lib/remnawave-maintenance/node-install")
IMAGE = "ghcr.io/samur005/node-x:3.4.6-x.9-v62-rc1"
IMAGE_ID = "sha256:19ac15a3e184af7f9d136f7e7c42a4494d2181d5affec83a2491cde06dde9d1b"
IMAGE_CONFIG_ID = "sha256:a8bab8e5d5977da26c0c79b85092a1db2520e9d75a15aa4c86b9f763911adb98"
IMAGE_ARCHIVE_SHA = "341fbcdb66e164fa23920a18f6c451ddefc10b41e702e9c01dabfb2a942e186a"
IMAGE_ARCHIVE_URL = "https://github.com/samur005/node-X/releases/download/3.4.6-x.9-v62-rc1/image-3.4.6-x.9-v62-rc1-linux-amd64.tar.gz"
CADDY_IMAGE = "caddy:2.11.2"
TTL = 300
IDENT = b.IDENT
NAME = re.compile(r"[a-zA-Z0-9._-]{3,30}\Z")


def require(c, message):
    if not c:
        raise b.BridgeError(message)


def strict_bool(v):
    if type(v) is not bool: raise ValueError("Invalid flag")
    return v


def spec(payload):
    if set(payload) != {"nodeUuid", "installPackages", "activateFirewall", "hostRemark", "hostInboundUuid", "squadUuids"}:
        raise ValueError("Invalid installer payload")
    x={"nodeUuid":b.uid(payload["nodeUuid"]), "installPackages":strict_bool(payload["installPackages"]),
       "activateFirewall":strict_bool(payload["activateFirewall"])}
    mark=payload["hostRemark"]
    require(isinstance(mark,str) and len(mark)<=100 and all(c.isprintable() for c in mark),"Некорректное название хоста.")
    x["hostRemark"]=mark.strip()
    sq=payload["squadUuids"]
    if not isinstance(sq,list) or len(sq)>32: raise ValueError("Invalid squads")
    x["squadUuids"]=sorted({b.uid(s) for s in sq})
    if len(x["squadUuids"])!=len(sq): raise ValueError("Duplicate squads")
    x["hostInboundUuid"]=b.uid(payload["hostInboundUuid"]) if x["hostRemark"] else None
    if bool(x["hostRemark"])!=bool(x["squadUuids"]) or (not x["hostRemark"] and payload["hostInboundUuid"] not in (None,'')):
        raise ValueError("Host name, inbound and squads must be selected together")
    return x


def node_row(panel, ident):
    row=panel.node(ident)
    require(row and row.get("uuid")==ident, "Нода не найдена.")
    require(row.get("isConnected") is not True and row.get("isDisabled") is not True,
            "Установка разрешена только для незапущенной, включённой в панели ноды.")
    require(not row.get("proxyUrl"),"Ноды с транспортным proxyUrl не поддерживаются.")
    ip=b.resolve_node_address(row.get("address")); cfg=b.assignment(row)
    require(cfg["activeInbounds"], "Сначала выберите профиль и входящие подключения ноды.")
    profile=panel.profile(cfg["activeConfigProfileUuid"])
    require(profile.get("uuid")==cfg["activeConfigProfileUuid"], "Профиль недоступен.")
    return row,ip,cfg,profile


def compatible_inbounds(row, profile, assignment):
    """Strict first version: plain VLESS TCP/RAW REALITY without sidecars.

    Shared profiles stay untouched. Local selfsteal is supported only when its
    existing SNI equals the node DNS name (the fixed Caddy config obtains TLS).
    """
    cfg=b.profile_config(profile)
    md={i.get("uuid"):i for i in profile.get("inbounds",[]) if isinstance(i,dict)}
    raw={i.get("tag"):i for i in cfg["inbounds"] if isinstance(i,dict)}
    ports=set(); result=[]; selfsteal=False
    domain=b.fqdn(row.get("address"))
    for ident in assignment["activeInbounds"]:
        meta=md.get(ident) or {}; i=raw.get(meta.get("tag")) or {}
        st=i.get("streamSettings",{}); reality=st.get("realitySettings",{}); sett=i.get("settings",{})
        require(isinstance(st,dict) and isinstance(reality,dict) and isinstance(sett,dict) and
                i.get("protocol")=="vless" and st.get("network","tcp") in ("tcp","raw") and st.get("security")=="reality" and
                not sett.get("fallbacks") and not sett.get("clients") and sett.get("decryption","none")=="none" and
                i.get("listen") in (None,"0.0.0.0","::") and not st.get("finalmask") and not st.get("sockopt"),
                "Мастер поддерживает обычные VLESS TCP/RAW REALITY без локального TLS и дополнительных транспортов.")
        require((st.get("tcpSettings",st.get("rawSettings",{})) or {}).get("header",{}).get("type","none")=="none", "Нестандартный TCP-заголовок не поддерживается.")
        p=b.portnum(i.get("port")); require(p!=2222 and p!=22 and p not in ports,"Дублирующийся или системный порт профиля."); ports.add(p)
        names=reality.get("serverNames")
        require(isinstance(names,list) and names and all(b.fqdn(x) for x in names) and reality.get("privateKey"), "В профиле отсутствует корректный SNI/ключ REALITY.")
        target=reality.get("target",reality.get("dest"))
        if target=="/dev/shm/nginx.sock":
            require(domain and {b.fqdn(x) for x in names}=={domain} and reality.get("xver")==1,
                    "Для selfsteal профиль должен содержать DNS-имя новой ноды и xver=1.")
            require(p!=80,"Порт 80 нужен Caddy для сертификата."); selfsteal=True
        else:
            require(isinstance(target,str) and target.count(':')==1 and b.fqdn(target.rsplit(':',1)[0]) and
                    target.rsplit(':',1)[1]=='443', "Неподдерживаемый REALITY target: нужен внешний домен:443 или selfsteal Unix socket.")
        result.append({"uuid":ident,"tag":b.label(meta.get("tag")),"port":p,"sni":b.fqdn(names[0])})
    require(not selfsteal or 80 not in ports,"Порт 80 занят профилем.")
    return result,selfsteal


def catalog(panel, ident):
    unfinished=pending(ident)
    if unfinished:
        return {"status":"ok","nodeUuid":ident,"pendingOperations":unfinished,"sshEnrolled":False,"inbounds":[],"squads":[]}
    row,ip,assignment,profile=node_row(panel,ident)
    inbounds,local=compatible_inbounds(row,profile,assignment)
    return {"status":"ok","nodeUuid":ident,"name":b.label(row.get("name")),"address":row["address"],"resolvedIpv4":ip,
            "managementPort":row.get("port",2222),"profile":b.label(profile.get("name")),"inbounds":inbounds,"selfsteal":local,
            "sshEnrolled":len(b.enrolled_targets(ip,row["address"]))==1,
            "squads":[{"uuid":b.uid(s["uuid"]),"name":b.label(s.get("name")),"inbounds":b.ids(s["inbounds"])} for s in panel.squads()],
            "pendingOperations":pending(ident)}


def snapshot(panel, x):
    row,ip,assignment,profile=node_row(panel,x["nodeUuid"])
    inbounds,selfsteal=compatible_inbounds(row,profile,assignment)
    if selfsteal:
        try: socket.getaddrinfo(row['address'],None,socket.AF_INET6,socket.SOCK_STREAM)
        except socket.gaierror as e:
            require(e.errno in (socket.EAI_NONAME,getattr(socket,'EAI_NODATA',socket.EAI_NONAME)), "Не удалось проверить AAAA selfsteal.")
        else: raise b.BridgeError("Selfsteal с AAAA не поддерживается: нужен проверенный DNS A без AAAA.")
    port=b.portnum(row.get("port") or 2222)
    require(port not in {i["port"] for i in inbounds}|({80} if selfsteal else set()),"Порт управления пересекается с портом клиента.")
    # Restrict to either existing member squads or an unused inbound. Adding
    # membership to an existing published inbound could broaden other hosts.
    selected=[]; existing_hosts=panel.hosts(); all_nodes=panel.nodes()
    host=next((i for i in inbounds if i["uuid"]==x["hostInboundUuid"]),None)
    if x["hostRemark"]:
        require(host and not any(h.get("remark")==x["hostRemark"] for h in existing_hosts),"Имя хоста занято или входящее подключение не выбрано.")
        for s in x["squadUuids"]:
            sq=panel.squad(s); require(sq,"Сквад недоступен.")
            old=b.ids(sq["inbounds"])
            if host["uuid"] not in old:
                require(not any((h.get("inbound") or {}).get("configProfileInboundUuid")==host["uuid"] for h in existing_hosts) and
                        not any(n.get("uuid")!=x["nodeUuid"] and host["uuid"] in (b.assignment(n)["activeInbounds"] if (n.get("configProfile") or {}).get("activeConfigProfileUuid") else []) for n in all_nodes),
                        "Добавление shared inbound в новый сквад может затронуть другие хосты. Выберите сквад с существующим доступом или отдельный профиль.")
            selected.append({"uuid":s,"name":b.label(sq.get("name")),"inbounds":old})
    return {"nodeUuid":x["nodeUuid"],"name":b.label(row.get("name")),"address":row["address"],"ipv4":ip,"managementPort":port,
            "assignment":assignment,"profileDigest":b.digest(profile["config"]),"inbounds":inbounds,"selfsteal":selfsteal,"host":host,"squads":selected}


def shell(remote, code, timeout=30):
    return remote.run("set -eu\n"+code,timeout=timeout)


def remote_preflight(remote, snap, x):
    ports={snap["managementPort"],*[i["port"] for i in snap["inbounds"]]}
    if snap["selfsteal"]: ports.add(80)
    script='''[ "$(id -u)" = 0 ]
[ ! -e /opt/remnanode ] && [ ! -L /opt/remnanode ]
[ ! -e /dev/shm/nginx.sock ]
command -v ss >/dev/null
[ "$(uname -m)" = x86_64 ]
if command -v curl >/dev/null; then printf 'curl=yes\\n'; else printf 'curl=missing\\n'; fi
set -- $SSH_CONNECTION
[ "$#" = 4 ]
printf 'source=%s\\nsshport=%s\\n' "$1" "$4"
. /etc/os-release
printf 'distro=%s\\n' "$ID"
[ -c /dev/net/tun ]
if command -v docker >/dev/null; then
  docker info >/dev/null 2>&1
  [ -z "$(docker ps -a --format '{{.Names}}' | grep -Ex 'remnanode|caddy-remnawave|remnawave-nginx' || true)" ]
  [ -z "$(docker ps -a --filter label=com.docker.compose.project=remnanode -q)" ]
  if docker compose version >/dev/null 2>&1 || command -v docker-compose >/dev/null; then printf 'docker=yes\\n'; else printf 'docker=missing\\n'; fi
else printf 'docker=missing\\n'; fi
if command -v ufw >/dev/null; then
  status=$(LC_ALL=C ufw status verbose)
  if printf '%s\\n' "$status" | grep -q '^Status: active'; then
    printf '%s\\n' "$status" | grep -Eq '^Default: (deny|reject) \\(incoming\\)'
    printf 'firewall=active\\n'
  else
    grep -Eq '^DEFAULT_INPUT_POLICY="(DROP|REJECT)"' /etc/default/ufw
    [ -z "$(LC_ALL=C ufw show added | grep '^ufw ' || true)" ]
    printf 'firewall=inactive\\n'
  fi
else printf 'firewall=missing\\n'; fi
'''
    for p in sorted(ports): script+=f"[ -z \"$(ss -H -lntu 'sport = :{p}')\" ]\n"
    script+='''# Activating an inactive firewall is safe only on a fresh box with no
# externally reachable service except SSH. Localhost listeners are fine.
if ! command -v ufw >/dev/null || ! LC_ALL=C ufw status | grep -q '^Status: active'; then
  awkport=$(printf '%s' "$4")
  ss -H -lntu | awk -v p=":$awkport" '$5 !~ /^(127\\.|\\[::1\\]:|::1:)/ && substr($5,length($5)-length(p)+1)!=p {bad=1} END{exit bad}'
  if command -v nft >/dev/null; then rules=$(nft list ruleset 2>/dev/null); [ -z "$rules" ]; fi
  if command -v iptables-save >/dev/null; then rules=$(iptables-save); ! printf '%s\\n' "$rules" | grep -Eq '^(-A |:INPUT (DROP|REJECT))'; fi
  if command -v ip6tables-save >/dev/null; then rules=$(ip6tables-save); ! printf '%s\\n' "$rules" | grep -Eq '^(-A |:INPUT (DROP|REJECT))'; fi
fi
'''
    result=dict(line.split('=',1) for line in shell(remote,script).splitlines() if '=' in line)
    require(b.public_ip(result.get("source")),"Нужен публичный IPv4 панели, видимый по закреплённому SSH.")
    result["sshport"]=b.portnum(int(result["sshport"]))
    require(result["sshport"] not in ports,"Порт SSH пересекается с портами ноды.")
    require(result.get("docker") in ("yes","missing") and result.get("firewall") in ("active","inactive","missing"),"Не удалось проверить Docker/UFW.")
    require(result.get("curl") in ("yes","missing"),"Не удалось проверить curl.")
    need_packages=result["docker"]!="yes" or result["firewall"]=="missing" or result["curl"]!="yes"
    require(not need_packages or (x["installPackages"] and result.get("distro") in ("ubuntu","debian")),"Docker/Compose/UFW/curl отсутствует. Разрешите автоматическую установку пакетов на Ubuntu/Debian.")
    require(result["firewall"]=="active" or x["activateFirewall"],"Firewall выключен. Для чистого VPS разрешите его включение с сохранением SSH.")
    if result["firewall"]=="active":
        rules=shell(remote,"LC_ALL=C ufw status numbered\n")
        for p in sorted(ports): b.validate_ufw_port(rules,p,lambda name:shell(remote,"LC_ALL=C ufw app info "+shlex.quote(name)+"\n"))
    result["packagesNeeded"]=need_packages
    return result


def compose(snap, secret, ident):
    labels={"org.remnawave.node-install":ident}
    common={"restart":"always","network_mode":"host","labels":labels,
            "logging":{"driver":"json-file","options":{"max-size":"100m","max-file":"5"}}}
    services={"remnanode":{**common,"image":IMAGE,"pull_policy":"never","container_name":"remnanode","hostname":"remnanode","cap_add":["NET_ADMIN"],
                           "devices":["/dev/net/tun:/dev/net/tun"],"ulimits":{"nofile":{"soft":1048576,"hard":1048576}},
                           "environment":{"NODE_PORT":str(snap["managementPort"]),"SECRET_KEY":secret.replace('$','$$')},
                           "volumes":["/dev/shm:/dev/shm:rw","./logs:/var/log/remnanode"]}}
    if snap["selfsteal"]:
        services["remnanode"]["volumes"].append("./caddy-data:/var/lib/remnawave/caddy-data:ro")
        services["caddy"]={**common,"image":CADDY_IMAGE,"container_name":"caddy-remnawave","hostname":"caddy-remnawave",
                           "environment":{"SELF_STEAL_DOMAIN":b.fqdn(snap["address"]),"CADDY_SOCKET_PATH":"/dev/shm/nginx.sock"},
                           "volumes":["./Caddyfile:/etc/caddy/Caddyfile:ro","./www:/srv:ro","/dev/shm:/dev/shm:rw","./caddy-data:/data"],
                           "command":["caddy","run","--config","/etc/caddy/Caddyfile","--adapter","caddyfile"]}
    return json.dumps({"services":services},ensure_ascii=False,separators=(',',':'))


CADDYFILE='''{
 admin off
 servers {
  listener_wrappers {
   proxy_protocol
   tls
  }
 }
 auto_https disable_redirects
}
http://{$SELF_STEAL_DOMAIN} {
 bind 0.0.0.0
 redir https://{$SELF_STEAL_DOMAIN}{uri} permanent
}
https://{$SELF_STEAL_DOMAIN} {
 bind unix/{$CADDY_SOCKET_PATH}
 root * /srv
 file_server
}
:80 {
 bind 0.0.0.0
 respond 204
}
'''
SITE='<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Welcome</title><body><main><h1>Welcome</h1><p>Server available.</p></main></body></html>'


def b64(text): return base64.b64encode(text.encode()).decode()


def install_packages(remote):
    # No curl-piped shell, third-party repository or system-wide upgrade. Docker
    # packages stay after a failed deployment (explicitly shown at preflight).
    shell(remote,'''export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null 2>&1
p=''
if ! command -v docker >/dev/null; then p='docker.io'; fi
if ! docker compose version >/dev/null 2>&1 && ! command -v docker-compose >/dev/null; then
 if apt-cache show docker-compose-v2 >/dev/null 2>&1; then p="$p docker-compose-v2"; else p="$p docker-compose"; fi
fi
if ! command -v ufw >/dev/null; then p="$p ufw"; fi
if ! command -v curl >/dev/null; then p="$p curl ca-certificates"; fi
[ -z "$p" ] || apt-get -y --no-install-recommends install $p >/dev/null 2>&1
command -v docker >/dev/null; docker info >/dev/null 2>&1
command -v ufw >/dev/null
command -v curl >/dev/null
''',timeout=600)


def prepare_remote_image(remote):
    script=f'''umask 077
[ "$(uname -m)" = x86_64 ]
image={IMAGE}
id={IMAGE_ID}
config={IMAGE_CONFIG_ID}
found=$(docker image inspect --format '{{{{.Id}}}}' "$image" 2>/dev/null || true)
if [ "$found" = "$id" ] || [ "$found" = "$config" ]; then exit 0; fi
[ -z "$found" ] || exit 1
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
curl -fLsS --retry 3 --connect-timeout 20 --max-time 1800 --proto '=https' --proto-redir '=https' {IMAGE_ARCHIVE_URL} -o "$work/image.tar.gz"
printf '%s  %s\n' {IMAGE_ARCHIVE_SHA} "$work/image.tar.gz" | sha256sum -c - >/dev/null
gzip -t "$work/image.tar.gz"
docker load -i "$work/image.tar.gz" >/dev/null
found=$(docker image inspect --format '{{{{.Id}}}}' "$image")
[ "$found" = "$id" ] || [ "$found" = "$config" ]
'''
    shell(remote,script,timeout=1860)


def install_remote(remote,snap,r,x,ident,body):
    owner=f'rwx-node-{ident}'
    src=r["source"]; sshport=r["sshport"]
    commands=f'''umask 077
mkdir -m 700 /opt/remnanode
[ "$(stat -c '%u:%a' /opt/remnanode)" = 0:700 ]
install -m 600 /dev/null /opt/remnanode/.rwx-install-owner
[ "$(stat -c '%u:%a' /opt/remnanode/.rwx-install-owner)" = 0:600 ]
printf '%s\\n' {owner} > /opt/remnanode/.rwx-install-owner
cd /opt/remnanode
mkdir -m 700 logs
install -m 600 /dev/null docker-compose.yml
[ "$(stat -c '%u:%a' docker-compose.yml)" = 0:600 ]
printf '%s' {shlex.quote(b64(body))} | base64 -d > docker-compose.yml
'''
    if snap["selfsteal"]:
        commands+=f'''mkdir www caddy-data
printf '%s' {shlex.quote(b64(CADDYFILE))} | base64 -d > Caddyfile
printf '%s' {shlex.quote(b64(SITE))} | base64 -d > www/index.html
chmod 755 www; chmod 644 www/index.html Caddyfile
'''
    # Unique comment on every rule; existing active UFW has already been checked
    # for collisions. Inactive UFW has no pre-existing rules and only SSH listens.
    if r["firewall"]!="active":
        commands+=f"ufw allow {sshport}/tcp comment {owner} >/dev/null\n"
    commands+=f"ufw allow in on lo to any port {snap['managementPort']} proto tcp comment {owner} >/dev/null\n"
    commands+=f"ufw allow from {src} to any port {snap['managementPort']} proto tcp comment {owner} >/dev/null\n"
    for p in sorted({i["port"] for i in snap["inbounds"]}|({80} if snap["selfsteal"] else set())):
        commands+=f"ufw allow from 0.0.0.0/0 to any port {p} proto tcp comment {owner} >/dev/null\n"
    if r["firewall"]!="active": commands+="ufw --force enable >/dev/null\n"
    commands+='''LC_ALL=C ufw status verbose | grep -Eq '^Default: (deny|reject) \\(incoming\\)'
'''
    commands+="rules=$(LC_ALL=C ufw status numbered)\n"
    expected=[(snap['managementPort'],re.escape(src))]+[(p,'Anywhere') for p in sorted({i['port'] for i in snap['inbounds']}|({80} if snap['selfsteal'] else set()))]
    for p,source in expected:
        pattern=r'^[[:space:]]*\[[[:space:]]*[0-9]+\][[:space:]]+'+str(p)+r'/tcp[[:space:]]+ALLOW IN[[:space:]]+'+source+r'[[:space:]]+# '+owner+r'[[:space:]]*$'
        commands+="printf '%s\\n' \"$rules\" | grep -Eq "+shlex.quote(pattern)+"\n"
    commands+='''if docker compose version >/dev/null 2>&1; then
 docker compose -p remnanode config >/dev/null 2>&1
 if grep -q '"caddy":' docker-compose.yml; then docker compose -p remnanode pull caddy >/dev/null 2>&1; fi
 docker compose -p remnanode up -d >/dev/null 2>&1
else
 docker-compose -p remnanode config >/dev/null 2>&1
 if grep -q '"caddy":' docker-compose.yml; then docker-compose -p remnanode pull caddy >/dev/null 2>&1; fi
 docker-compose -p remnanode up -d >/dev/null 2>&1
fi
'''
    shell(remote,commands,timeout=600)


def rollback_remote(remote,data):
    owner='rwx-node-'+data['id']; checksum=data.get('composeDigest','')
    require(IDENT.fullmatch(data['id']) and re.fullmatch(r'[a-f0-9]{64}',checksum),"Журнал установки повреждён.")
    # The marker & all compose labels must match; don't delete a replacement or
    # another admin's stack. Empty/no marker after a lost response fails closed.
    script=f'''if [ -e /opt/remnanode ] || [ -L /opt/remnanode ]; then
 [ -d /opt/remnanode ] && [ ! -L /opt/remnanode ]
 [ "$(cat /opt/remnanode/.rwx-install-owner)" = {owner} ]
 # Do not destroy an operator's new top-level file or symlink.
 for f in /opt/remnanode/* /opt/remnanode/.[!.]* /opt/remnanode/..?*; do
  [ -e "$f" ] || [ -L "$f" ] || continue
  [ ! -L "$f" ]
  case "${{f##*/}}" in .rwx-install-owner|docker-compose.yml|logs|www|caddy-data|Caddyfile) ;; *) exit 1 ;; esac
 done
 if [ -f /opt/remnanode/docker-compose.yml ]; then
  [ "$(sha256sum /opt/remnanode/docker-compose.yml | cut -d' ' -f1)" = {checksum} ]
  if [ -e /opt/remnanode/Caddyfile ]; then
   [ "$(sha256sum /opt/remnanode/Caddyfile | cut -d' ' -f1)" = {hashlib.sha256(CADDYFILE.encode()).hexdigest()} ]
  fi
  if [ -e /opt/remnanode/www/index.html ]; then
   [ ! -L /opt/remnanode/www/index.html ]
   [ "$(sha256sum /opt/remnanode/www/index.html | cut -d' ' -f1)" = {hashlib.sha256(SITE.encode()).hexdigest()} ]
  fi
  if [ -d /opt/remnanode/www ]; then
   [ -z "$(find /opt/remnanode/www -mindepth 1 -maxdepth 1 ! -name index.html -print -quit)" ]
  fi
  for n in $(docker ps -a --filter label=com.docker.compose.project=remnanode --format '{{{{.Names}}}}'); do
   case "$n" in remnanode|caddy-remnawave) ;; *) exit 1;; esac
   [ "$(docker inspect -f '{{{{index .Config.Labels "org.remnawave.node-install"}}}}' "$n")" = {data['id']} ]
  done
  for n in remnanode caddy-remnawave; do
   if docker inspect "$n" >/dev/null 2>&1; then
    [ "$(docker inspect -f '{{{{index .Config.Labels "org.remnawave.node-install"}}}}' "$n")" = {data['id']} ]
   fi
  done
  cd /opt/remnanode
  if docker compose version >/dev/null 2>&1; then docker compose -p remnanode down >/dev/null 2>&1; else docker-compose -p remnanode down >/dev/null 2>&1; fi
 fi
fi
if command -v ufw >/dev/null; then
 status=$(LC_ALL=C ufw status numbered)
'''
    if data['remote']['firewall']!='active':
        script+=f''' if printf '%s\\n' "$status" | grep -q '^Status: active'; then
  # Only disable if all rules are ours. If another admin edited UFW, stop.
  [ -z "$(printf '%s\\n' "$status" | grep '^\\[' | grep -v '# {owner}$' || true)" ]
  ufw --force disable >/dev/null
 fi
'''
    else:
        script+=" printf '%s\\n' \"$status\" | grep -q '^Status: active'\n"
    # Delete by rule specification, only if exact ownership marker exists. UFW
    # remembers added rules even while inactive, unlike `status numbered`.
    r=data['remote']; snap=data['snapshot']; delete=[]
    if r['firewall']!='active': delete.append(f"{r['sshport']}/tcp")
    delete.append(f"in on lo to any port {snap['managementPort']} proto tcp")
    delete.append(f"from {r['source']} to any port {snap['managementPort']} proto tcp")
    delete.extend(f"from 0.0.0.0/0 to any port {p} proto tcp" for p in sorted({i['port'] for i in snap['inbounds']}|({80} if snap['selfsteal'] else set())))
    for rule in delete:
        # UFW can canonicalize a v4-any rule to PORT/tcp in 'show added'.
        specs=[rule]
        if rule.startswith('from 0.0.0.0/0 to any port '):
            specs.append(rule.split()[5]+'/tcp')
        base_pattern='^ufw allow ('+'|'.join(re.escape(v) for v in specs)+')( comment .*)?$'
        pattern='^ufw allow ('+'|'.join(re.escape(v) for v in specs)+') comment [\"\']?'+owner+'[\"\']?$'
        script+=f" existing=$(LC_ALL=C ufw show added | grep -E {shlex.quote(base_pattern)} || true)\n"
        script+=f" if [ -n \"$existing\" ]; then [ \"$(printf '%s\\n' \"$existing\" | wc -l)\" -eq 1 ]; printf '%s\\n' \"$existing\" | grep -Eq {shlex.quote(pattern)}; ufw --force delete allow {rule} >/dev/null; fi\n"
        script+=f" [ -z \"$(LC_ALL=C ufw show added | grep -E {shlex.quote(base_pattern)} || true)\" ]\n"
    script+=f''' [ -z "$(LC_ALL=C ufw show added | grep {owner} || true)" ]
fi
if [ -d /opt/remnanode ]; then
 [ "$(cat /opt/remnanode/.rwx-install-owner)" = {owner} ]
 rm -rf -- /opt/remnanode
fi
'''
    shell(remote,script,timeout=120)


def save(path,data): b.write_state(path,data)


def verify_client_listener(snap, host):
    """Prove reachable TCP and Reality camouflage TLS using the pinned IP.
    This is not a user subscription or authentication probe."""
    for _ in range(3):
        try:
            with socket.create_connection((snap['ipv4'],host['port']),timeout=7) as conn:
                conn.settimeout(7)
                with ssl.create_default_context().wrap_socket(conn,server_hostname=host['sni']) as stream:
                    if stream.version(): return
        except (OSError,ValueError):
            time.sleep(2)
    raise b.BridgeError("TCP/TLS проверка нового клиентского хоста не прошла; публикация отменена.")


def pending(ident):
    result=[]
    for path in STATE_DIR.glob('operation-*.json'):
        raw=b.read_private(path); require(raw,"Журнал установки недоступен.")
        d=json.loads(raw)
        if d.get('nodeUuid')==ident and d.get('status') in ('applying','rollback_failed'):
            result.append({"id":d['id'],"stage":d['stage']})
    return result


def rollback(panel,path,data,remote_factory=b.Remote):
    try:
        # Original node stays untouched. Delete only the unique transaction's
        # host, hidden first; then revert membership only if old/new matches.
        item=data.get('host')
        if item:
            matches=[h for h in panel.hosts() if h.get('uuid')==item.get('uuid') or h.get('remark')==item['temp']]
            require(len(matches)<=1,"Обнаружены конфликтующие хосты.")
            if matches:
                h=matches[0]; snap=data['snapshot']; require(h.get('remark') in (item['temp'],data['spec']['hostRemark']) and
                    (h.get('inbound') or {}).get('configProfileInboundUuid')==data['spec']['hostInboundUuid'] and
                    (h.get('inbound') or {}).get('configProfileUuid')==snap['assignment']['activeConfigProfileUuid'] and
                    h.get('nodes')==[data['nodeUuid']] and h.get('address')==snap['address'] and h.get('port')==snap['host']['port'] and
                    (h.get('internalSquads') or {}).get('mode')=='ALLOW_ONLY' and
                    sorted((h.get('internalSquads') or {}).get('squads',[]))==data['spec']['squadUuids'],"Хост изменился, ручной откат.")
                panel.request('PATCH','hosts',{'uuid':h['uuid'],'isHidden':True,'isDisabled':True})
                panel.request('DELETE','hosts/'+b.uid(h['uuid']),missing=True)
                require(panel.host(h['uuid']) is None,"Не удалось удалить новый хост.")
        for m in reversed(data.get('memberships',[])):
            cur=b.ids(panel.squad(m['uuid'])['inbounds'])
            if cur!=m['old']:
                require(cur==m['new'],"Сквад изменился после операции; нужен ручной откат.")
                panel.request('PATCH','internal-squads',{'uuid':m['uuid'],'inbounds':m['old']})
                require(b.ids(panel.squad(m['uuid'])['inbounds'])==m['old'],"Не удалось восстановить сквад.")
        if data.get('remoteStarted'):
            rollback_remote(remote_factory(data['snapshot']['ipv4'],data['snapshot']['address']),data)
        data['status']='rolled_back'; save(path,data); return True
    except Exception:
        data['status']='rollback_failed'; save(path,data); return False


def apply(panel,x,snap,pre,remote,path,data):
    def stage(value): data['stage']=value;save(path,data)
    try:
        stage('backup'); backup=ops_backup_checker.dispatch('backup.create',{})
        require(backup.get('status')=='ok' and backup.get('pgRestoreList') is True,"Не удалось подтвердить резервную копию панели.")
        require(snapshot(panel,x)==snap and remote_preflight(remote,snap,x)==pre,"Состояние ноды изменилось после проверки.")
        if pre['packagesNeeded']:
            stage('packages'); install_packages(remote)
            # Keep the original firewall status in rollback state. A newly
            # installed ufw should be inactive and a fresh stack still absent.
            # Docker sets up standard nftables chains itself. Don't re-run the
            # pre-package no-firewall-rules check against those new chains.
            ports={snap['managementPort'],*[i['port'] for i in snap['inbounds']]}|({80} if snap['selfsteal'] else set())
            check='set -- $SSH_CONNECTION\n[ "$1" = '+shlex.quote(pre['source'])+' ] && [ "$4" = '+str(pre['sshport'])+' ]\n[ ! -e /opt/remnanode ]\n'
            check+="docker info >/dev/null\n"+''.join(f"[ -z \"$(ss -H -lntu 'sport = :{p}')\" ]\n" for p in ports)
            if pre['firewall']!='active':
                check+='LC_ALL=C ufw status | grep -q \'^Status: inactive\'\n[ -z "$(LC_ALL=C ufw show added | grep \'^ufw \' || true)" ]\ngrep -Eq \'^DEFAULT_INPUT_POLICY="(DROP|REJECT)"\' /etc/default/ufw\n'
            shell(remote,check)
        stage('image'); prepare_remote_image(remote)
        stage('secret'); secret=panel.request('GET','keygen')['secretKey']
        require(isinstance(secret,str) and 1<=len(secret)<=24000 and re.fullmatch(r'[A-Za-z0-9+/=_\-]+',secret),"API не выдал допустимый секрет ноды.")
        body=compose(snap,secret,data['id']); del secret
        data['composeDigest']=hashlib.sha256(body.encode()).hexdigest(); data['remoteStarted']=True; stage('remote_install')
        install_remote(remote,snap,pre,x,data['id'],body); del body
        stage('health')
        # Panel mTLS/heartbeat is authoritative; also require actual running
        # remnanode, Xray executable and open TCP listeners on the new node.
        ok=False
        for _ in range(50):
            node=panel.node(x['nodeUuid'])
            if node.get('isConnected') is True and not node.get('isConnecting'):
                ok=True; break
            time.sleep(3)
        require(ok,"Панель не установила соединение с новой нодой.")
        shell(remote,"[ \"$(docker inspect -f '{{.State.Running}} {{.HostConfig.NetworkMode}}' remnanode)\" = 'true host' ]\n"+
                    "docker exec remnanode test -x /usr/local/bin/xray\n"+
                    ''.join(f"[ -n \"$(ss -H -lnt 'sport = :{p}')\" ]\n" for p in {snap['managementPort'],*[i['port'] for i in snap['inbounds']]}))
        if snap['selfsteal']:
            domain=shlex.quote(b.fqdn(snap['address']))
            shell(remote,"[ -S /dev/shm/nginx.sock ]\n[ \"$(docker inspect -f '{{.State.Running}}' caddy-remnawave)\" = true ]\n"+
                  'for i in $(seq 1 24); do cert=$(find /opt/remnanode/caddy-data/caddy/certificates -name '+domain+'.crt -print -quit 2>/dev/null || true); if [ -n "$cert" ] && openssl x509 -in "$cert" -noout -checkhost '+domain+' >/dev/null 2>&1 && openssl x509 -in "$cert" -noout -checkend 3600 >/dev/null 2>&1; then exit 0; fi; sleep 5; done; exit 1\n',timeout=130)
        require(b.assignment(panel.node(x['nodeUuid']))==snap['assignment'] and b.digest(panel.profile(snap['assignment']['activeConfigProfileUuid'])['config'])==snap['profileDigest'], 'Профиль изменился во время установки.')
        if x['hostRemark']:
            stage('client_tls'); verify_client_listener(snap,snap['host'])
            stage('host'); h=snap['host']; temp='rwx-install-'+data['id']; data['host']={'temp':temp}; save(path,data)
            require(not any(k.get('remark') in (temp,x['hostRemark']) for k in panel.hosts()),"Имя хоста занято во время операции.")
            created=panel.request('POST','hosts',{'remark':temp,'address':snap['address'],'port':h['port'],'sni':h['sni'],'fingerprint':'chrome','securityLayer':'DEFAULT',
                'inbound':{'configProfileUuid':snap['assignment']['activeConfigProfileUuid'],'configProfileInboundUuid':h['uuid']},'nodes':[x['nodeUuid']],
                'internalSquads':{'mode':'ALLOW_ONLY','squads':x['squadUuids']},'isHidden':True,'isDisabled':True})
            host_id=b.uid(created['uuid']); data['host']['uuid']=host_id; save(path,data)
            # Recheck shared profile before widening a squad. Config is never edited.
            for s in snap['squads']:
                if h['uuid'] in s['inbounds']: continue
                require(not any(k.get('uuid')!=host_id and (k.get('inbound') or {}).get('configProfileInboundUuid')==h['uuid'] for k in panel.hosts()),"Другой хост использует inbound; сквад не изменён.")
                require(not any(n.get('uuid')!=x['nodeUuid'] and h['uuid'] in (b.assignment(n)['activeInbounds'] if (n.get('configProfile') or {}).get('activeConfigProfileUuid') else []) for n in panel.nodes()),"Inbound назначен другой ноде.")
                require(b.ids(panel.squad(s['uuid'])['inbounds'])==s['inbounds'],"Состав сквада изменился.")
                new=sorted(s['inbounds']+[h['uuid']]); data.setdefault('memberships',[]).append({'uuid':s['uuid'],'old':s['inbounds'],'new':new}); save(path,data)
                panel.request('PATCH','internal-squads',{'uuid':s['uuid'],'inbounds':new})
                require(b.ids(panel.squad(s['uuid'])['inbounds'])==new,"Не удалось сохранить сквад.")
            stage('publish')
            require(panel.node(x['nodeUuid']).get('isConnected') is True,"Нода отключилась перед публикацией.")
            panel.request('PATCH','hosts',{'uuid':host_id,'remark':x['hostRemark'],'isDisabled':False,'isHidden':False})
            published=panel.host(host_id)
            require(published.get('remark')==x['hostRemark'] and published.get('isDisabled') is False and published.get('isHidden') is False and published.get('nodes')==[x['nodeUuid']] and
                    published.get('internalSquads',{}).get('mode')=='ALLOW_ONLY' and sorted(published['internalSquads']['squads'])==x['squadUuids'],"Не удалось проверить публикацию хоста.")
        data['status']='ok';stage('complete')
        return {'status':'ok','operationId':data['id'],'nodeUuid':x['nodeUuid'],'connected':True,'hostUuid':data.get('host',{}).get('uuid'),'squadUuids':x['squadUuids']}
    except Exception as exc:
        message=str(exc) if isinstance(exc,b.BridgeError) else 'Неожиданная ошибка установки.'
        rolled=rollback(panel,path,data,remote_factory=lambda _ip,_address:remote)
        return {'status':'error','message':message,'stage':data['stage'],'operationId':data['id'],'rollback':'complete' if rolled else 'manual_required','packagesRetained':pre['packagesNeeded']}


def dispatch(action,payload):
    if action not in SUPPORTED or not isinstance(payload,dict): raise ValueError('Invalid action')
    STATE_DIR.mkdir(mode=0o700,parents=True,exist_ok=True)
    try:
        panel=b.Panel()
        if action=='nodeinstall.catalog':
            if set(payload)!={'nodeUuid'}: raise ValueError('Invalid catalog payload')
            return catalog(panel,b.uid(payload['nodeUuid']))
        if action=='nodeinstall.recover':
            if set(payload)!={'operationId'} or not isinstance(payload['operationId'],str) or not IDENT.fullmatch(payload['operationId']): raise ValueError('Invalid operation')
            path=STATE_DIR/('operation-'+payload['operationId']+'.json');raw=b.read_private(path);require(raw,'Журнал не найден.');data=json.loads(raw)
            require(data.get('id')==payload['operationId'] and data.get('status') in ('applying','rollback_failed'),'Нет незавершённой операции.')
            return {'status':'ok' if rollback(panel,path,data) else 'error','operationId':data['id'],'rollback':data['status']}
        if action=='nodeinstall.plan':
            x=spec(payload);require(not pending(x['nodeUuid']),'Сначала восстановите незавершённую установку.');snap=snapshot(panel,x)
            remote=b.Remote(snap['ipv4'],snap['address']);pre=remote_preflight(remote,snap,x);ident=uuid.uuid4().hex
            for old in STATE_DIR.glob('plan-*.json'):
                if old.stat().st_mtime<time.time()-2*TTL:old.unlink(missing_ok=True)
            save(STATE_DIR/('plan-'+ident+'.json'),{'id':ident,'created':time.time(),'spec':x,'snapshot':snap,'remote':pre})
            return {'status':'ok','planId':ident,'expiresIn':TTL,'address':snap['address'],'ipv4':snap['ipv4'],'managementPort':snap['managementPort'],
                'clientPorts':[i['port'] for i in snap['inbounds']],'selfsteal':snap['selfsteal'],'packagesNeeded':pre['packagesNeeded'],
                'activateFirewall':pre['firewall']!='active','hostRemark':x['hostRemark'],'squads':[s['name'] for s in snap['squads']]}
        if set(payload)!={'planId'} or not isinstance(payload['planId'],str) or not IDENT.fullmatch(payload['planId']):raise ValueError('Invalid plan')
        p=STATE_DIR/('plan-'+payload['planId']+'.json'); raw=b.read_private(p);require(raw,'Проверку нужно выполнить снова.');plan=json.loads(raw);p.unlink()
        require(plan['id']==payload['planId'] and 0<=time.time()-plan['created']<=TTL,'Проверка устарела.')
        x=spec(plan['spec']);require(not pending(x['nodeUuid']),'Сначала восстановите незавершённую установку.')
        snap=snapshot(panel,x);remote=b.Remote(snap['ipv4'],snap['address']);pre=remote_preflight(remote,snap,x)
        require(snap==plan['snapshot'] and pre==plan['remote'],'Нода, профиль, сквад или SSH изменились. Проверьте заново.')
        ident=uuid.uuid4().hex;path=STATE_DIR/('operation-'+ident+'.json');data={'id':ident,'nodeUuid':x['nodeUuid'],'status':'applying','stage':'preflight','spec':x,'snapshot':snap,'remote':pre}
        save(path,data);return apply(panel,x,snap,pre,remote,path,data)
    except b.BridgeError as e:
        return {'status':'error','message':str(e),'rollback':'not_needed'}
