"""CDN xHTTP VLESS XHTTP inbound -> nginx origin -> host -> squad -> subscription.

Automates the full lifecycle on an enrolled node and panel:
  plan (preflight) -> apply (DB backup, profile inbound, node activeInbounds,
  nginx origin location with backup, squad links, subscription host, local
  origin + CDN xray probes, automatic rollback on origin failure) ->
  status / recover / remove (plan + apply).

CDN resources themselves are configured at the CDN provider and are
not created by this module.
"""
from __future__ import annotations

import base64
import copy
import datetime as dt
import json
import os
from pathlib import Path
import re
import secrets
import socket
import time

import ops_backup_checker
import ops_bridge as b

ACTIONS = frozenset(
    "cdn4g." + x
    for x in ("catalog", "plan", "apply", "status", "recover", "remove.plan", "remove.apply")
)
SUPPORTED = ACTIONS
MUTATING = frozenset({"cdn4g.apply", "cdn4g.recover", "cdn4g.remove.apply"})
STATE_DIR = Path("/var/lib/remnawave-maintenance/cdn4g")
PLAN_TTL = 300
ID = re.compile(r"[a-f0-9]{32}\Z")
TAG_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{1,62}\Z")
PATH_RE = re.compile(r"/[A-Za-z0-9/_.-]{1,126}\Z")
DEFAULT_PORT = 2053
DEFAULT_PATH = "/static/media/live/segment0.ts"
NOTICE_RU = (
    "Ресурс CDN создаётся вручную у вашего CDN-провайдера. Мастер настроит origin на ноде, "
    "инбаунд в профиле, хост и добавит его в выбранные сквады подписки."
)

require = b.require
BridgeError = b.BridgeError


def _now():
    return int(time.time())


def _ts():
    return dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def location_prefix_for_path(path: str) -> str:
    """Derive nginx location prefix from an XHTTP path.

    Example: '/static/media/live/segment0.ts' -> '/static/media/live/'
             '/xhttp' -> '/xhttp'
    """
    clean = path.strip()
    if clean.endswith("/"):
        return clean
    parent = clean.rsplit("/", 1)[0]
    if parent:
        return parent + "/"
    return clean


def _slug_country(label: str) -> str:
    ascii_part = re.sub(r"[^A-Za-z0-9]+", "", label or "")
    if ascii_part:
        return ascii_part[:20]
    return "CDN4G"


def suggest_tag(country_label: str, used_tags: set[str]) -> str:
    base = f"{_slug_country(country_label)}-CDN-XHTTP"
    if base not in used_tags and TAG_RE.fullmatch(base):
        return base
    for i in range(2, 1000):
        candidate = f"{base}-{i}"
        if candidate not in used_tags and TAG_RE.fullmatch(candidate):
            return candidate
    return f"CDN4G-{secrets.token_hex(4).upper()}"


def build_xhttp_settings(path: str) -> dict:
    """Production VLESS XHTTP settings used by the CDN origin."""
    return {
        "host": "",
        "mode": "packet-up",
        "path": path,
        "xmux": {
            "cMaxReuseTimes": "0",
            "maxConcurrency": "16-32",
            "hKeepAlivePeriod": 0,
            "hMaxRequestTimes": "300-600",
            "hMaxReusableSecs": "900-1800",
        },
        "seqKey": "offset",
        "headers": {},
        "noSSEHeader": False,
        "xPaddingKey": "_token",
        "noGRPCHeader": False,
        "seqPlacement": "query",
        "sessionIDKey": "sid",
        "uplinkDataKey": "",
        "xPaddingBytes": "4-10",
        "sessionIDTable": "kdleowms............",
        "xPaddingHeader": "X-Client-Version",
        "xPaddingMethod": "tokenish",
        "sessionIDLength": "16-24",
        "uplinkChunkSize": 0,
        "uplinkHTTPMethod": "GET",
        "xPaddingObfsMode": True,
        "xPaddingPlacement": "query",
        "scMaxBufferedPosts": 50,
        "scMaxEachPostBytes": "500000-1000000",
        "sessionIDPlacement": "path",
        "uplinkDataPlacement": "body",
        "scMinPostsIntervalMs": "50-150",
        "scStreamUpServerSecs": "20-80",
        "serverMaxHeaderBytes": 0,
    }


def build_cdn4g_inbound(tag: str, port: int, path: str) -> dict:
    return {
        "tag": tag,
        "port": port,
        "listen": "127.0.0.1",
        "protocol": "vless",
        "settings": {
            "clients": [],
            "decryption": "none",
        },
        "sniffing": {
            "enabled": True,
            "destOverride": ["http", "tls", "quic"],
        },
        "streamSettings": {
            "network": "xhttp",
            "security": "none",
            "xhttpSettings": build_xhttp_settings(path),
        },
    }


def render_nginx_location_block(op_id: str, location_prefix: str, port: int) -> str:
    require(ID.fullmatch(op_id), "Некорректный идентификатор операции.")
    require(PATH_RE.fullmatch(location_prefix) and ".." not in location_prefix, "Некорректный путь nginx.")
    p = b.portnum(port)
    return (
        f"    # BEGIN RWX-CDN4G {op_id}\n"
        f"    location {location_prefix} {{\n"
        f"        proxy_pass http://127.0.0.1:{p};\n"
        "        proxy_http_version 1.1;\n"
        "        proxy_set_header Host $host;\n"
        "        proxy_buffering off;\n"
        "        proxy_request_buffering off;\n"
        "        proxy_read_timeout 300s;\n"
        "        proxy_send_timeout 300s;\n"
        "        client_max_body_size 0;\n"
        "        proxy_hide_header Cache-Control;\n"
        "        proxy_hide_header Accept-Ranges;\n"
        '        add_header Cache-Control "no-store, no-cache" always;\n'
        '        add_header CDN-Cache-Control "no-store" always;\n'
        '        add_header Pragma "no-cache" always;\n'
        '        add_header Expires "0" always;\n'
        '        add_header Accept-Ranges "none" always;\n'
        '        add_header X-Accel-Buffering "no" always;\n'
        '        proxy_set_header Connection "";\n'
        "        gzip off;\n"
        "    }\n"
        f"    # END RWX-CDN4G {op_id}\n"
    )


def inject_nginx_location(config_text: str, op_id: str, location_prefix: str, port: int) -> str:
    """Insert a marked location block into the first HTTPS (port 443) server block."""
    begin_marker = f"# BEGIN RWX-CDN4G {op_id}"
    if begin_marker in config_text:
        return config_text
    block = render_nginx_location_block(op_id, location_prefix, port)

    idx = 0
    n = len(config_text)
    while idx < n:
        m = re.search(r"(?m)^\s*server\s*\{", config_text[idx:])
        if not m:
            break
        brace_open = idx + m.end() - 1
        depth = 0
        pos = brace_open
        end = -1
        while pos < n:
            ch = config_text[pos]
            if ch == "#":
                nl = config_text.find("\n", pos)
                pos = n if nl == -1 else nl + 1
                continue
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    end = pos
                    break
            pos += 1
        if end == -1:
            break
        server_body = config_text[brace_open + 1 : end]
        if re.search(r"(?m)^\s*listen\s+[^;]*443\b[^;]*\bssl\b", server_body):
            prefix = config_text[:end]
            if prefix and not prefix.endswith("\n"):
                prefix += "\n"
            return prefix + block + config_text[end:]
        idx = end + 1

    raise BridgeError("В конфигурации nginx не найден HTTPS server-блок (listen 443 ssl).")


def remove_nginx_location(config_text: str, op_id: str) -> str:
    require(ID.fullmatch(op_id), "Некорректный идентификатор операции.")
    pattern = re.compile(
        rf"(?ms)^[ \t]*# BEGIN RWX-CDN4G {re.escape(op_id)}\n.*?^[ \t]*# END RWX-CDN4G {re.escape(op_id)}\n?"
    )
    return pattern.sub("", config_text)



NGINX_TARGET_RE = re.compile(r"(?:dedicated|srv:[a-f0-9]{12})\Z")
DEDICATED_HOST_FILE = "/etc/nginx/conf.d/rwx-cdn-xhttp.conf"


def _iter_server_blocks(text: str):
    idx = 0
    n = len(text)
    while idx < n:
        m = re.search(r"(?m)^\s*server\s*\{", text[idx:])
        if not m:
            break
        brace_open = idx + m.end() - 1
        depth = 0
        pos = brace_open
        end = -1
        while pos < n:
            ch = text[pos]
            if ch == "#":
                nl = text.find("\n", pos)
                pos = n if nl == -1 else nl + 1
                continue
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    end = pos
                    break
            pos += 1
        if end == -1:
            break
        yield brace_open, end, text[brace_open + 1 : end]
        idx = end + 1


def _server_names(body: str) -> list[str]:
    names = []
    for m in re.finditer(r"(?m)^\s*server_name\s+([^;]+);", body):
        names.extend(tok for tok in m.group(1).split() if tok)
    return names


def _listen_lines(body: str) -> list[str]:
    return [m.group(1).strip() for m in re.finditer(r"(?m)^\s*listen\s+([^;]+);", body)]


def _is_public_443_ssl(listens: list[str]) -> bool:
    for item in listens:
        parts = item.split()
        if "ssl" not in parts or "unix:" in item:
            continue
        addr = parts[0]
        if addr == "443" or re.search(r":443$", addr):
            return True
    return False


def _is_unix_ssl(listens: list[str]) -> bool:
    return any("unix:" in item and "ssl" in item.split() for item in listens)


def _cert_paths(body: str) -> tuple[str, str]:
    cert = key = ""
    m = re.search(r"(?m)^\s*ssl_certificate\s+([^;]+);", body)
    if m:
        cert = m.group(1).strip().strip('"').strip("'")
    m = re.search(r"(?m)^\s*ssl_certificate_key\s+([^;]+);", body)
    if m:
        key = m.group(1).strip().strip('"').strip("'")
    return cert, key


def _sid(runtime: str, path: str, index: int, names: list[str]) -> str:
    import hashlib
    raw = "|".join([runtime, path, str(index), ",".join(names)])
    return hashlib.sha256(raw.encode()).hexdigest()[:12]


def parse_nginx_servers(files: list[dict]) -> list[dict]:
    servers = []
    for f in files:
        text = f.get("text") or ""
        path = f.get("path") or ""
        runtime = f.get("runtime") or "host"
        for index, (_start, _end, body) in enumerate(_iter_server_blocks(text)):
            listens = _listen_lines(body)
            names = _server_names(body)
            cert, key = _cert_paths(body)
            servers.append(
                {
                    "id": "srv:" + _sid(runtime, path, index, names),
                    "file": path,
                    "runtime": runtime,
                    "index": index,
                    "serverNames": names,
                    "listens": listens,
                    "public443": _is_public_443_ssl(listens),
                    "unixSsl": _is_unix_ssl(listens),
                    "rejectHandshake": bool(re.search(r"ssl_reject_handshake\s+on", body)),
                    "hasLive": "/static/media/live" in body,
                    "cert": cert,
                    "key": key,
                }
            )
    return servers


def _node_hostnames(node_address: str, servers: list[dict]) -> set[str]:
    names: set[str] = set()
    addr = (node_address or "").strip().lower().rstrip(".")
    if addr and not re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", addr):
        names.add(addr)
    for s in servers:
        if s["runtime"] == "docker" and not s["rejectHandshake"]:
            for n in s["serverNames"]:
                if n != "_" and not n.startswith("*"):
                    names.add(n.lower())
    return names


def _host_cert(server: dict, inventory: dict) -> tuple[str, str]:
    cert, key = server.get("cert") or "", server.get("key") or ""
    if server.get("runtime") != "docker":
        return cert, key
    mounts = inventory.get("dockerMounts") or []

    def to_host(p: str) -> str:
        for mnt in mounts:
            dest = (mnt.get("destination") or "").rstrip("/")
            src = (mnt.get("source") or "").rstrip("/")
            if not dest:
                continue
            if p == dest:
                return src
            if p.startswith(dest + "/"):
                return src + p[len(dest):]
        return p

    return to_host(cert), to_host(key)


def select_nginx_origin(inventory: dict, node_address: str, location_prefix: str, requested: str = "") -> dict:
    """Choose the CDN origin nginx deterministically. Never silently pick an unrelated site."""
    servers = parse_nginx_servers(inventory.get("files") or [])
    owners = inventory.get("port443") or []
    host_owns_v4 = any(
        o.get("proc") == "nginx" and not str(o.get("addr", "")).startswith("[")
        for o in owners
    )
    xray_owns_443 = any(o.get("proc") in ("rw-core", "xray") for o in owners)
    docker_present = bool(inventory.get("dockerNginx"))

    def reachable(s: dict) -> bool:
        if s["rejectHandshake"]:
            return False
        if not (s["public443"] or s["unixSsl"]):
            return False
        if s["runtime"] == "host" and s["public443"] and host_owns_v4:
            return True
        # If host nginx owns IPv4 :443, CDN origin traffic on IPv4 lands there,
        # not on the unix-socket nginx behind Xray on another address family.
        if host_owns_v4:
            return False
        if s["unixSsl"] and xray_owns_443:
            return True
        return False

    candidates = [s for s in servers if reachable(s)]
    hostnames = _node_hostnames(node_address, servers)

    def is_origin(s: dict) -> bool:
        names = {n.lower() for n in s["serverNames"]}
        if names & hostnames:
            return True
        return s["runtime"] == "docker" and str(s["file"]).endswith("/opt/remnanode/nginx.conf") and bool(names - {"_"})

    live = [s for s in candidates if s["hasLive"]]
    origin = [s for s in candidates if is_origin(s)]

    chosen = None
    reason = ""
    action = "add_location"
    if requested and requested != "dedicated":
        match = next((s for s in candidates if s["id"] == requested), None)
        require(match is not None, "Выбранный nginx-сайт недоступен или не обслуживает origin CDN.")
        chosen = match
        reason = "выбран пользователем"
        action = "reuse_existing" if match["hasLive"] else "add_location"
    elif requested == "dedicated" or (not live and not origin):
        action = "create_server"
        reason = "отдельный server-блок origin CDN"
    elif live:
        chosen = sorted(live, key=lambda s: (s["file"], s["index"]))[0]
        reason = "уже обслуживает /static/media/live/"
        action = "reuse_existing"
    else:
        chosen = sorted(origin, key=lambda s: (0 if s["runtime"] == "docker" else 1, s["file"], s["index"]))[0]
        reason = "origin-сайт ноды Remnawave"
        action = "reuse_existing" if chosen["hasLive"] else "add_location"

    cert_source = chosen
    if cert_source is None:
        pool = [s for s in servers if is_origin(s) and s["cert"] and not s["rejectHandshake"]]
        if not pool:
            pool = [s for s in servers if s["cert"] and not s["rejectHandshake"] and s["runtime"] == "docker"]
        cert_source = sorted(pool, key=lambda s: (s["file"], s["index"]))[0] if pool else None

    if action == "create_server":
        runtime = "host" if host_owns_v4 else ("docker" if docker_present else "")
        require(runtime, "На ноде нет nginx, который принимает origin CDN (host nginx на 443 или remnawave-nginx за Xray).")
        if runtime == "host":
            nginx_file = DEDICATED_HOST_FILE
            cert, key = _host_cert(cert_source, inventory) if cert_source else ("", "")
            listen_mode = "public443"
        else:
            nginx_file = "/opt/remnanode/nginx.conf"
            cert = (cert_source or {}).get("cert") or ""
            key = (cert_source or {}).get("key") or ""
            listen_mode = "unix"
        names = sorted(hostnames)
        server_name = names[0] if names else ""
        require(
            bool(cert and key and server_name),
            "Не найден действующий сертификат ноды для отдельного origin-сайта CDN xHTTP.",
        )
        chosen_file = nginx_file
        chosen_runtime = runtime
        chosen_name = server_name
        chosen_id = "dedicated"
    else:
        chosen_file = chosen["file"]
        chosen_runtime = chosen["runtime"]
        chosen_name = next((n for n in chosen["serverNames"] if n != "_" and not n.startswith("*")), "")
        chosen_id = chosen["id"]
        listen_mode = "public443" if chosen["public443"] else "unix"
        cert = chosen.get("cert") or ""
        key = chosen.get("key") or ""

    public_candidates = [
        {
            "id": s["id"],
            "file": s["file"],
            "runtime": s["runtime"],
            "serverNames": s["serverNames"],
            "listens": s["listens"],
            "hasLive": s["hasLive"],
            "origin": is_origin(s),
        }
        for s in candidates
    ]
    return {
        "nginxFile": chosen_file,
        "nginxRuntime": chosen_runtime,
        "nginxServerName": chosen_name,
        "nginxAction": action,
        "nginxChoice": chosen_id,
        "nginxReason": reason,
        "nginxListenMode": listen_mode,
        "nginxCert": cert if action == "create_server" else "",
        "nginxKey": key if action == "create_server" else "",
        "nginxIndex": None if chosen is None else chosen["index"],
        "nginxCandidates": public_candidates,
    }


def render_dedicated_server(op_id: str, server_name: str, cert: str, key: str, location_prefix: str, port: int, listen_mode: str) -> str:
    require(ID.fullmatch(op_id), "Некорректный идентификатор операции.")
    require(bool(server_name) and re.fullmatch(r"[A-Za-z0-9.-]{1,253}", server_name) is not None, "Некорректное имя origin-сайта.")
    if listen_mode == "unix":
        listen = "    listen unix:/dev/shm/nginx.sock ssl proxy_protocol;\n"
    else:
        listen = "    listen 443 ssl;\n"
    block = render_nginx_location_block(op_id, location_prefix, port)
    return (
        f"# BEGIN RWX-CDN4G-SERVER {op_id}\n"
        "server {\n"
        f"{listen}"
        f"    server_name {server_name};\n"
        f"    ssl_certificate {cert};\n"
        f"    ssl_certificate_key {key};\n"
        f"{block}"
        "}\n"
        f"# END RWX-CDN4G-SERVER {op_id}\n"
    )


def inject_nginx_location_into_server(
    config_text: str,
    op_id: str,
    location_prefix: str,
    port: int,
    server_name: str,
    server_index: int | None = None,
) -> str:
    begin_marker = f"# BEGIN RWX-CDN4G {op_id}"
    if begin_marker in config_text:
        return config_text
    block = render_nginx_location_block(op_id, location_prefix, port)
    for index, (_start, end, body) in enumerate(_iter_server_blocks(config_text)):
        names = _server_names(body)
        if server_index is not None and index != server_index:
            continue
        if server_index is None and server_name and server_name not in names:
            continue
        prefix = config_text[:end]
        if prefix and not prefix.endswith("\n"):
            prefix += "\n"
        return prefix + block + config_text[end:]
    raise BridgeError("В выбранном файле nginx не найден server-блок для origin CDN xHTTP.")


def remove_dedicated_server(config_text: str, op_id: str) -> str:
    require(ID.fullmatch(op_id), "Некорректный идентификатор операции.")
    pattern = re.compile(
        rf"(?ms)^[ \t]*# BEGIN RWX-CDN4G-SERVER {re.escape(op_id)}\n.*?^[ \t]*# END RWX-CDN4G-SERVER {re.escape(op_id)}\n?"
    )
    return pattern.sub("", config_text)


def validate_spec(payload) -> dict:
    if not isinstance(payload, dict):
        raise ValueError("Invalid cdn4g payload")
    allowed_keys = {
        "nodeUuid",
        "profileUuid",
        "countryLabel",
        "cdnDomain",
        "originPort",
        "path",
        "squadUuids",
        "tag",
        "remark",
        "nginxTarget",
    }
    if not set(payload).issubset(allowed_keys):
        raise ValueError("Unexpected cdn4g payload keys")
    node_uuid = b.uid(payload.get("nodeUuid"))
    profile_uuid = b.uid(payload.get("profileUuid"))

    country_raw = payload.get("countryLabel")
    if not isinstance(country_raw, str) or not country_raw.strip() or len(country_raw.strip()) > 60:
        raise ValueError("Invalid countryLabel")
    country_label = b.label(country_raw.strip(), 60)
    require(bool(country_label), "Укажите название страны/локации.")

    domain = b.fqdn(payload.get("cdnDomain"))
    require(domain is not None, "Укажите корректный CDN-домен (например, cdn.example.com).")

    origin_port = payload.get("originPort", DEFAULT_PORT)
    origin_port = b.portnum(origin_port)
    require(1024 <= origin_port <= 65535, "Порт origin должен быть в диапазоне 1024–65535.")

    path_raw = payload.get("path", DEFAULT_PATH)
    if not isinstance(path_raw, str):
        raise ValueError("Invalid path")
    path = path_raw.strip() or DEFAULT_PATH
    require(
        PATH_RE.fullmatch(path) is not None and ".." not in path and "//" not in path,
        "Путь XHTTP должен начинаться с / и содержать только латиницу, цифры, /, _, ., -.",
    )

    squads_raw = payload.get("squadUuids")
    if not isinstance(squads_raw, list) or not squads_raw or len(squads_raw) > 32:
        raise ValueError("Invalid squadUuids")
    squad_uuids = [b.uid(x) for x in squads_raw]
    require(len(set(squad_uuids)) == len(squad_uuids), "Список сквадов содержит дубликаты.")

    tag_raw = payload.get("tag", "")
    if tag_raw is None:
        tag_raw = ""
    if not isinstance(tag_raw, str):
        raise ValueError("Invalid tag")
    tag = tag_raw.strip()
    if tag:
        require(TAG_RE.fullmatch(tag) is not None, "Тег инбаунда может содержать только латиницу, цифры, _, ., -.")

    remark_raw = payload.get("remark", "")
    if remark_raw is None:
        remark_raw = ""
    if not isinstance(remark_raw, str):
        raise ValueError("Invalid remark")
    remark = b.label(remark_raw.strip(), 80)
    nginx_target_raw = payload.get("nginxTarget", "")
    if nginx_target_raw is None:
        nginx_target_raw = ""
    if not isinstance(nginx_target_raw, str):
        raise ValueError("Invalid nginxTarget")
    nginx_target = nginx_target_raw.strip()
    if nginx_target:
        require(NGINX_TARGET_RE.fullmatch(nginx_target) is not None, "Некорректный выбор nginx-сайта.")
    if not remark:
        remark = country_label if "4G" in country_label.upper() else f"{country_label} 4G"

    return {
        "nodeUuid": node_uuid,
        "profileUuid": profile_uuid,
        "countryLabel": country_label,
        "cdnDomain": domain,
        "originPort": origin_port,
        "path": path,
        "locationPrefix": location_prefix_for_path(path),
        "squadUuids": squad_uuids,
        "tag": tag,
        "remark": remark,
        "nginxTarget": nginx_target,
    }


def resolve_cdn_domain(domain: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(domain + ".", 443, socket.AF_UNSPEC, socket.SOCK_STREAM)
    except (OSError, ValueError):
        raise BridgeError(
            "CDN-домен не резолвится в DNS. Проверьте имя CDN-ресурса у вашего CDN-провайдера."
        ) from None
    ips = sorted({info[4][0] for info in infos if info and info[4]})
    require(bool(ips), "CDN-домен не вернул IP-адресов в DNS.")
    return ips


def _remote_preflight(remote, port: int, location_prefix: str) -> dict:
    """Collect node facts. Always exits 0 so each failed check can be named."""
    p = b.portnum(port)
    script = rf"""python3 - {p} <<'PYEOF'
import glob, json, os, subprocess, sys

port = int(sys.argv[1])
checks = []

def add(cid, ok, detail):
    checks.append({{"id": cid, "ok": bool(ok), "detail": detail}})

add("root", os.geteuid() == 0, "процесс проверки запущен от root" if os.geteuid() == 0 else "нет прав root")

def run(cmd):
    try:
        r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=15)
        return r.returncode, r.stdout, r.stderr
    except Exception as exc:
        return 127, "", type(exc).__name__

rc, out, err = run(["docker", "inspect", "-f", "{{{{.State.Running}}}} {{{{.HostConfig.NetworkMode}}}}", "remnanode"])
node_ok = rc == 0 and out.strip() == "true host"
add("remnanode", node_ok, out.strip() if rc == 0 else "контейнер remnanode не найден")

rc, out, err = run(["docker", "exec", "remnanode", "test", "-x", "/usr/local/bin/xray"])
add("xray", rc == 0, "xray внутри remnanode доступен" if rc == 0 else "внутри remnanode нет /usr/local/bin/xray")

rc, out, err = run(["python3", "--version"])
add("python3", rc == 0, "python3 есть" if rc == 0 else "python3 не найден")

rc, out, err = run(["ss", "-H", "-lnt", "sport = :%d" % port])
busy = bool(out.strip())
add("originPort", rc == 0 and not busy, ("порт %d свободен" % port) if not busy else ("порт %d уже занят: " % port) + out.strip()[:180])

host_nginx = False
rc, out, err = run(["sh", "-c", "command -v nginx"])
if rc == 0:
    rc2, active, _ = run(["systemctl", "is-active", "nginx"])
    rc3, _, terr = run(["nginx", "-t"])
    host_nginx = rc2 == 0 and rc3 == 0
    add("hostNginx", host_nginx, "host nginx активен, nginx -t успешен" if host_nginx else "host nginx найден, но не активен или nginx -t не прошёл")
else:
    add("hostNginx", True, "host nginx не установлен")

docker_nginx = False
mounts = []
rc, out, err = run(["docker", "inspect", "-f", "{{{{.State.Running}}}}", "remnawave-nginx"])
if rc == 0 and out.strip() == "true":
    docker_nginx = True
    rc_m, mout, _ = run(["docker", "inspect", "-f", "{{{{range .Mounts}}}}{{{{.Source}}}}|{{{{.Destination}}}}{{{{println}}}}{{{{end}}}}", "remnawave-nginx"])
    for line in mout.splitlines():
        if "|" in line:
            src, dest = line.split("|", 1)
            mounts.append({{"source": src, "destination": dest}})
    rc_t, _, _ = run(["docker", "exec", "remnawave-nginx", "nginx", "-t"])
    add("dockerNginx", rc_t == 0, "контейнер remnawave-nginx запущен, nginx -t успешен" if rc_t == 0 else "remnawave-nginx запущен, но nginx -t не прошёл")
    if rc_t != 0:
        docker_nginx = False
else:
    add("dockerNginx", True, "контейнер remnawave-nginx не используется")

if not host_nginx and not docker_nginx:
    add("nginx", False, "нет рабочего nginx: на хосте nginx не установлен или не запущен, контейнер remnawave-nginx тоже недоступен")
else:
    where = []
    if host_nginx:
        where.append("host nginx")
    if docker_nginx:
        where.append("контейнер remnawave-nginx")
    add("nginx", True, "найден " + " и ".join(where))

port443 = []
rc, out, err = run(["ss", "-H", "-lntp"])
for line in out.splitlines():
    parts = line.split()
    if len(parts) < 4:
        continue
    addr = parts[3]
    if not (addr.endswith(":443")):
        continue
    proc = ""
    if "users:" in line:
        frag = line.split("users:", 1)[1]
        if "((" in frag:
            proc = frag.split("((", 1)[1].split('"', 2)[1] if '"' in frag else ""
    port443.append({{"addr": addr, "proc": proc}})

files = []
if host_nginx:
    paths = sorted(set(glob.glob("/etc/nginx/sites-enabled/*") + glob.glob("/etc/nginx/conf.d/*.conf")))
    for path in paths:
        real = os.path.realpath(path)
        if not os.path.isfile(real):
            continue
        try:
            text = open(real, "r", encoding="utf-8", errors="replace").read()
        except OSError:
            continue
        files.append({{"path": real, "runtime": "host", "text": text}})

if docker_nginx:
    rc, listing, _ = run(["docker", "exec", "remnawave-nginx", "sh", "-c", "ls -1 /etc/nginx/conf.d/*.conf 2>/dev/null"])
    for cpath in listing.split():
        rc, text, _ = run(["docker", "exec", "remnawave-nginx", "cat", cpath])
        if rc != 0:
            continue
        host_path = cpath
        for mnt in mounts:
            dest = mnt["destination"]
            if cpath == dest:
                host_path = mnt["source"]
                break
        files.append({{"path": host_path, "runtime": "docker", "containerPath": cpath, "text": text}})

print(json.dumps({{
    "inventory": "cdn4gInventory",
    "checks": checks,
    "hostNginx": host_nginx,
    "dockerNginx": docker_nginx,
    "dockerMounts": mounts,
    "port443": port443,
    "files": files,
}}, ensure_ascii=False))
PYEOF
"""
    raw = remote.run(script, timeout=40)
    try:
        info = json.loads(raw.splitlines()[-1])
    except (ValueError, IndexError):
        raise BridgeError("Не удалось разобрать ответ preflight-проверки ноды.") from None
    checks = info.get("checks") if isinstance(info, dict) else None
    require(isinstance(checks, list), "Не удалось разобрать ответ preflight-проверки ноды.")
    failed = [c for c in checks if isinstance(c, dict) and not c.get("ok")]
    if failed:
        parts = []
        for c in failed:
            parts.append(f"{c.get('id')}: {c.get('detail')}")
        raise BridgeError("Предпроверка CDN xHTTP не прошла: " + "; ".join(parts))
    return info


def _nginx_path_ok(nginx_file: str) -> None:
    require(
        isinstance(nginx_file, str)
        and ".." not in nginx_file
        and (nginx_file.startswith("/etc/nginx/") or nginx_file == "/opt/remnanode/nginx.conf"),
        "Недопустимый путь файла nginx.",
    )


def _remote_apply_nginx(remote, snap: dict, op_id: str, location_prefix: str, port: int) -> str:
    nginx_file = snap["nginxFile"]
    _nginx_path_ok(nginx_file)
    require(ID.fullmatch(op_id), "Некорректный идентификатор операции.")
    action = snap.get("nginxAction") or "add_location"
    runtime = snap.get("nginxRuntime") or "host"
    payload = {
        "file": nginx_file,
        "opId": op_id,
        "action": action,
        "runtime": runtime,
        "serverName": snap.get("nginxServerName") or "",
        "serverIndex": snap.get("nginxIndex"),
        "locationPrefix": location_prefix,
        "port": port,
        "cert": snap.get("nginxCert") or "",
        "key": snap.get("nginxKey") or "",
        "listenMode": snap.get("nginxListenMode") or "public443",
        "locationBlock": render_nginx_location_block(op_id, location_prefix, port),
        "dedicated": render_dedicated_server(
            op_id,
            snap.get("nginxServerName") or "localhost",
            snap.get("nginxCert") or "/dev/null",
            snap.get("nginxKey") or "/dev/null",
            location_prefix,
            port,
            snap.get("nginxListenMode") or "public443",
        ) if action == "create_server" else "",
    }
    blob = base64.b64encode(json.dumps(payload).encode()).decode("ascii")
    backup_path = f"/root/rwx-cdn4g-backup-{op_id[:12]}-{_ts()}.conf"
    backup_b64 = base64.b64encode(backup_path.encode()).decode("ascii")
    script = rf"""set -eu
python3 - {blob} {backup_b64} <<'PYEOF'
import base64, json, os, re, shutil, subprocess, sys

payload = json.loads(base64.b64decode(sys.argv[1]).decode("utf-8"))
backup_path = base64.b64decode(sys.argv[2]).decode("utf-8")
nginx_file = payload["file"]
op_id = payload["opId"]
action = payload["action"]
runtime = payload["runtime"]

def servers(text):
    idx = 0
    n = len(text)
    out = []
    while idx < n:
        m = re.search(r"(?m)^\s*server\s*\{{", text[idx:])
        if not m:
            break
        brace_open = idx + m.end() - 1
        depth = 0
        pos = brace_open
        end = -1
        while pos < n:
            ch = text[pos]
            if ch == "#":
                nl = text.find("\n", pos)
                pos = n if nl == -1 else nl + 1
                continue
            if ch == "{{":
                depth += 1
            elif ch == "}}":
                depth -= 1
                if depth == 0:
                    end = pos
                    break
            pos += 1
        if end == -1:
            break
        out.append((len(out), end, text[brace_open + 1:end]))
        idx = end + 1
    return out

def names(body):
    found = []
    for m in re.finditer(r"(?m)^\s*server_name\s+([^;]+);", body):
        found.extend(m.group(1).split())
    return found

created = False
if action == "create_server" and not os.path.exists(nginx_file):
    created = True
    orig = ""
else:
    orig = open(nginx_file, "r", encoding="utf-8").read()
if not created:
    shutil.copy2(nginx_file, backup_path)
    os.chmod(backup_path, 0o600)
else:
    open(backup_path, "w").close()
    os.chmod(backup_path, 0o600)

updated = orig
if action == "create_server":
    marker = "# BEGIN RWX-CDN4G-SERVER " + op_id
    if marker not in orig:
        updated = orig
        if updated and not updated.endswith("\n"):
            updated += "\n"
        updated += payload["dedicated"]
elif action == "add_location":
    marker = "# BEGIN RWX-CDN4G " + op_id
    if marker not in orig:
        target_index = payload.get("serverIndex")
        target_name = payload.get("serverName") or ""
        inserted = None
        for index, end, body in servers(orig):
            if target_index is not None and index != target_index:
                continue
            if target_index is None and target_name and target_name not in names(body):
                continue
            pref = orig[:end]
            if pref and not pref.endswith("\n"):
                pref += "\n"
            inserted = pref + payload["locationBlock"] + orig[end:]
            break
        if inserted is None:
            sys.exit(2)
        updated = inserted

if updated != orig or created:
    parent = os.path.dirname(nginx_file)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(nginx_file, "w", encoding="utf-8") as f:
        f.write(updated)

def test_and_reload():
    if runtime == "docker":
        test_rc = subprocess.call(["docker", "exec", "remnawave-nginx", "nginx", "-t"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if test_rc != 0:
            return 3
        rel_rc = subprocess.call(["docker", "exec", "remnawave-nginx", "nginx", "-s", "reload"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return 0 if rel_rc == 0 else 4
    test_rc = subprocess.call(["nginx", "-t"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if test_rc != 0:
        return 3
    rel_rc = subprocess.call(["systemctl", "reload", "nginx"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return 0 if rel_rc == 0 else 4

rc = test_and_reload()
if rc != 0:
    if created:
        try:
            os.remove(nginx_file)
        except OSError:
            pass
    else:
        shutil.copy2(backup_path, nginx_file)
    test_and_reload()
    sys.exit(rc)
print(backup_path if not created else backup_path + "|created")
PYEOF
"""
    return remote.run(script, timeout=40).splitlines()[-1].strip()


def _remote_remove_nginx(remote, nginx_file: str, op_id: str, runtime: str = "host", action: str = "add_location") -> None:
    _nginx_path_ok(nginx_file)
    require(ID.fullmatch(op_id), "Некорректный идентификатор операции.")
    file_b64 = base64.b64encode(nginx_file.encode()).decode("ascii")
    runtime_b64 = base64.b64encode(runtime.encode()).decode("ascii")
    backup_path = f"/root/rwx-cdn4g-rm-backup-{op_id[:12]}-{_ts()}.conf"
    backup_b64 = base64.b64encode(backup_path.encode()).decode("ascii")
    script = rf"""set -eu
python3 - {file_b64} {backup_b64} {op_id} {runtime_b64} <<'PYEOF'
import base64, os, re, shutil, subprocess, sys

nginx_file = base64.b64decode(sys.argv[1]).decode("utf-8")
backup_path = base64.b64decode(sys.argv[2]).decode("utf-8")
op_id = sys.argv[3]
runtime = base64.b64decode(sys.argv[4]).decode("utf-8")

if not os.path.isfile(nginx_file):
    sys.exit(0)
orig = open(nginx_file, "r", encoding="utf-8").read()
pattern = re.compile(
    rf"(?ms)^[ \t]*# BEGIN RWX-CDN4G(?:-SERVER)? {{re.escape(op_id)}}\n.*?^[ \t]*# END RWX-CDN4G(?:-SERVER)? {{re.escape(op_id)}}\n?"
)
updated = pattern.sub("", orig)
if updated == orig:
    sys.exit(0)
shutil.copy2(nginx_file, backup_path)
os.chmod(backup_path, 0o600)
if updated.strip() == "" and os.path.basename(nginx_file) == "rwx-cdn-xhttp.conf":
    os.remove(nginx_file)
else:
    with open(nginx_file, "w", encoding="utf-8") as f:
        f.write(updated)

def reload():
    if runtime == "docker":
        if subprocess.call(["docker", "exec", "remnawave-nginx", "nginx", "-t"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) != 0:
            return False
        return subprocess.call(["docker", "exec", "remnawave-nginx", "nginx", "-s", "reload"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) == 0
    if subprocess.call(["nginx", "-t"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) != 0:
        return False
    return subprocess.call(["systemctl", "reload", "nginx"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) == 0

if not reload():
    if not os.path.exists(nginx_file):
        shutil.copy2(backup_path, nginx_file)
    else:
        shutil.copy2(backup_path, nginx_file)
    reload()
    sys.exit(3)
PYEOF
"""
    remote.run(script, timeout=40)


def _xray_probe_config(
    *,
    vless_uuid: str,
    address: str,
    port: int,
    security: str,
    path: str,
    sni: str = "",
    host: str = "",
    socks_port: int = 10899,
) -> dict:
    stream: dict = {
        "network": "xhttp",
        "security": security,
        "xhttpSettings": {
            "host": host,
            "mode": "packet-up",
            "path": path,
        },
    }
    if security == "tls":
        stream["tlsSettings"] = {
            "serverName": sni or address,
            "allowInsecure": False,
        }
    return {
        "log": {"loglevel": "error"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": socks_port,
                "protocol": "socks",
                "settings": {"udp": False},
            }
        ],
        "outbounds": [
            {
                "protocol": "vless",
                "settings": {
                    "vnext": [
                        {
                            "address": address,
                            "port": port,
                            "users": [{"id": vless_uuid, "encryption": "none"}],
                        }
                    ]
                },
                "streamSettings": stream,
            }
        ],
    }


def _remote_run_xray_probe(remote, cfg: dict, socks_port: int = 10899) -> str:
    b64 = base64.b64encode(json.dumps(cfg, separators=(",", ":")).encode()).decode("ascii")
    script = rf"""set -eu
cfg=$(mktemp /tmp/rwx-cdn4g-probe-XXXXXX.json)
chmod 600 "$cfg"
pid=""
cleanup() {{
    [ -n "$pid" ] && kill "$pid" 2>/dev/null || true
    rm -f "$cfg"
}}
trap cleanup EXIT
printf '%s' '{b64}' | base64 -d > "$cfg"
docker exec -i remnanode /usr/local/bin/xray run -c /dev/stdin < "$cfg" >/dev/null 2>&1 &
pid=$!
for i in 1 2 3 4 5 6 7 8; do
    if ss -H -lnt 'sport = :{socks_port}' | grep -q .; then break; fi
    sleep 0.5
done
curl -4fsS --socks5-hostname 127.0.0.1:{socks_port} --connect-timeout 8 --max-time 15 {b.PROBE_URL}
"""
    ip = remote.run(script, timeout=35).splitlines()[-1].strip()
    require(b.public_ip(ip) is not None, "Проверка клиента не вернула публичный IP.")
    return ip


def _remote_wait_origin_listen(remote, port: int, server_name: str, path: str) -> None:
    p = b.portnum(port)
    sn_b64 = base64.b64encode((server_name or "localhost").encode()).decode("ascii")
    path_b64 = base64.b64encode(path.encode()).decode("ascii")
    script = rf"""set -eu
for i in $(seq 1 20); do
    if ss -H -lnt 'sport = :{p}' | grep -q .; then
        sn=$(printf '%s' '{sn_b64}' | base64 -d)
        pth=$(printf '%s' '{path_b64}' | base64 -d)
        code=$(curl -sk -o /dev/null -w '%{{http_code}}' --connect-timeout 4 --max-time 6 --resolve "${{sn}}:443:127.0.0.1" "https://${{sn}}:443${{pth}}" || echo 000)
        case "$code" in
            200|400|405) exit 0 ;;
            *) exit 2 ;;
        esac
    fi
    sleep 1
done
exit 1
"""
    remote.run(script, timeout=35)


def _snapshot(panel, spec: dict, *, remote_factory=b.Remote, dns_resolver=resolve_cdn_domain) -> dict:
    nodes = panel.nodes()
    squads = panel.squads()
    hosts = panel.hosts()
    node = b.select_one(nodes, spec["nodeUuid"], "Нода")
    require(node.get("isConnected") is True and node.get("isDisabled") is not True, "Нода отключена или не на связи.")
    assign = b.assignment(node)
    require(
        assign["activeConfigProfileUuid"] == spec["profileUuid"],
        "Выбранный профиль не является активным профилем ноды.",
    )
    profile = panel.profile(spec["profileUuid"])
    cfg = b.profile_config(profile)

    used_tags = {i.get("tag") for i in cfg["inbounds"] + cfg["outbounds"] if isinstance(i, dict) and i.get("tag")}
    tag = spec["tag"] or suggest_tag(spec["countryLabel"], used_tags)
    require(tag not in used_tags, "Тег инбаунда уже занят в этом профиле.")
    require(spec["originPort"] not in b.existing_ports(cfg), "Выбранный порт origin уже используется в профиле.")
    require(
        not any(isinstance(h, dict) and h.get("remark") == spec["remark"] for h in hosts),
        "Хост с таким названием уже существует в панели.",
    )

    selected_squads = [b.select_one(squads, sid, "Сквад") for sid in spec["squadUuids"]]
    resolved_cdn_ips = dns_resolver(spec["cdnDomain"])

    node_ip = b.resolve_node_address(node.get("address"))
    remote = remote_factory(node_ip, node.get("address"))
    node_preflight = _remote_preflight(remote, spec["originPort"], spec["locationPrefix"])
    choice = select_nginx_origin(
        node_preflight,
        str(node.get("address") or ""),
        spec["locationPrefix"],
        spec.get("nginxTarget") or "",
    )
    checks = []
    for c in node_preflight.get("checks") or []:
        if isinstance(c, dict):
            checks.append({
                "id": c.get("id"),
                "ok": bool(c.get("ok")),
                "detail": c.get("detail") or "",
            })
    owners = node_preflight.get("port443") or []
    checks.append({
        "id": "port443",
        "ok": True,
        "detail": ", ".join(f"{o.get('addr')} ({o.get('proc') or '?'})" for o in owners) or "слушатели 443 не найдены",
    })

    return {
        "node": node,
        "nodeIp": node_ip,
        "profile": profile,
        "assignment": assign,
        "tag": tag,
        "squads": selected_squads,
        "resolvedCdnIps": resolved_cdn_ips,
        "nginxFile": choice["nginxFile"],
        "nginxServerName": choice.get("nginxServerName") or "",
        "nginxAction": choice["nginxAction"],
        "nginxRuntime": choice["nginxRuntime"],
        "nginxChoice": choice["nginxChoice"],
        "nginxReason": choice["nginxReason"],
        "nginxListenMode": choice["nginxListenMode"],
        "nginxCert": choice.get("nginxCert") or "",
        "nginxKey": choice.get("nginxKey") or "",
        "nginxIndex": choice.get("nginxIndex"),
        "nginxCandidates": choice.get("nginxCandidates") or [],
        "preflightChecks": checks,
        "ufwStatus": "unknown",
        "profileDigest": b.digest(cfg),
    }


def _load_operations(directory: Path) -> list[tuple[Path, dict]]:
    out = []
    if not directory.is_dir():
        return out
    for p in sorted(directory.glob("*.json")):
        if p.name.startswith(("plan-", "rmplan-", ".tmp-")):
            continue
        raw = b.read_private(p)
        if not raw:
            continue
        try:
            data = json.loads(raw)
        except ValueError:
            continue
        if isinstance(data, dict) and ID.fullmatch(str(data.get("id", ""))):
            out.append((p, data))
    return out


def _pending_ops(directory: Path) -> list[dict]:
    res = []
    for _, d in _load_operations(directory):
        if d.get("status") not in ("completed", "recovered", "removed"):
            res.append(
                {
                    "operationId": d["id"],
                    "status": d.get("status", "in_progress"),
                    "remark": d.get("remark", ""),
                    "cdnDomain": d.get("cdnDomain", ""),
                    "nodeName": d.get("nodeName", ""),
                    "createdAt": d.get("createdAt"),
                }
            )
    return res


def _managed_ops(directory: Path) -> list[dict]:
    res = []
    for _, d in _load_operations(directory):
        if d.get("status") == "completed":
            res.append(
                {
                    "operationId": d["id"],
                    "remark": d.get("remark", ""),
                    "tag": d.get("tag", ""),
                    "cdnDomain": d.get("cdnDomain", ""),
                    "originPort": d.get("originPort"),
                    "path": d.get("path", ""),
                    "nodeUuid": d.get("nodeUuid", ""),
                    "nodeName": d.get("nodeName", ""),
                    "profileUuid": d.get("profileUuid", ""),
                    "hostUuid": d.get("hostUuid", ""),
                    "verificationStatus": d.get("verificationStatus", "unknown"),
                    "verificationWarning": d.get("verificationWarning"),
                    "createdAt": d.get("createdAt"),
                }
            )
    return res


def _undo_items(panel, journal_data: dict, *, remote_factory=b.Remote) -> list[str]:
    errors: list[str] = []
    undo = list(reversed(journal_data.get("undo", [])))
    for item in undo:
        kind = item.get("kind")
        try:
            if kind == "host":
                if panel.host(item["uuid"]) is not None:
                    panel.request("DELETE", "hosts/" + b.uid(item["uuid"]), missing=True)
            elif kind == "squad_inbound":
                sq = panel.squad(item["squadUuid"])
                if sq:
                    inbs = [x["uuid"] if isinstance(x, dict) else x for x in sq.get("inbounds", [])]
                    if item["inboundUuid"] in inbs:
                        new_inbs = [x for x in inbs if x != item["inboundUuid"]]
                        panel.request(
                            "PATCH",
                            "internal-squads",
                            {"uuid": sq["uuid"], "name": sq["name"], "inbounds": new_inbs},
                        )
            elif kind == "node_assignment":
                node = panel.node(item["nodeUuid"])
                if node:
                    cur = b.assignment(node)
                    if (
                        cur["activeConfigProfileUuid"] == item["profileUuid"]
                        and item["inboundUuid"] in cur["activeInbounds"]
                    ):
                        new_active = [x for x in cur["activeInbounds"] if x != item["inboundUuid"]]
                        b.set_assignment(
                            panel,
                            item["nodeUuid"],
                            {
                                "activeConfigProfileUuid": item["profileUuid"],
                                "activeInbounds": new_active,
                            },
                        )
            elif kind == "profile_inbound":
                prof = panel.profile(item["profileUuid"])
                if prof:
                    cfg = copy.deepcopy(b.profile_config(prof))
                    before_len = len(cfg["inbounds"])
                    cfg["inbounds"] = [i for i in cfg["inbounds"] if i.get("tag") != item["tag"]]
                    if len(cfg["inbounds"]) != before_len:
                        panel.request("PATCH", "config-profiles", {"uuid": prof["uuid"], "config": cfg})
            elif kind == "nginx_location":
                rem = remote_factory(item["nodeIp"], item.get("nodeAddress"))
                _remote_remove_nginx(
                    rem,
                    item["nginxFile"],
                    item["opId"],
                    item.get("nginxRuntime") or "host",
                    item.get("nginxAction") or "add_location",
                )
        except Exception as exc:
            errors.append(f"{kind}: {exc}")
    return errors


def _cleanup_probe_user(panel, username: str) -> None:
    try:
        u = panel.user(username)
        if u and u.get("uuid"):
            panel.request("DELETE", "users/" + b.uid(u["uuid"]), missing=True)
    except Exception:
        pass


def catalog(panel, directory: Path) -> dict:
    nodes = panel.nodes()
    profiles = panel.request("GET", "config-profiles")["configProfiles"]
    squads = panel.squads()

    node_rows = []
    for n in nodes[: b.MAX_NODES]:
        cfg = n.get("configProfile") or {}
        profile_uuid = cfg.get("activeConfigProfileUuid")
        enrolled = False
        try:
            ip = b.resolve_node_address(n.get("address"))
            enrolled = len(b.enrolled_targets(ip, n.get("address"))) == 1
        except Exception:
            enrolled = False
        node_rows.append(
            {
                "uuid": n["uuid"],
                "name": n.get("name", ""),
                "address": n.get("address", ""),
                "countryCode": n.get("countryCode", ""),
                "isConnected": bool(n.get("isConnected")),
                "isDisabled": bool(n.get("isDisabled")),
                "profileUuid": profile_uuid,
                "sshEnrolled": enrolled,
            }
        )

    profile_rows = [
        {"uuid": p["uuid"], "name": p.get("name", "")}
        for p in profiles[: b.MAX_PROFILES]
        if isinstance(p, dict) and p.get("uuid")
    ]
    squad_rows = [
        {"uuid": s["uuid"], "name": s.get("name", "")}
        for s in squads[: b.MAX_SQUADS]
        if isinstance(s, dict) and s.get("uuid")
    ]

    return {
        "nodes": node_rows,
        "profiles": profile_rows,
        "squads": squad_rows,
        "defaults": {"originPort": DEFAULT_PORT, "path": DEFAULT_PATH},
        "notice": NOTICE_RU,
        "pendingOperations": _pending_ops(directory),
        "managedOperations": _managed_ops(directory),
    }



def _nginx_plan_line(snap: dict, spec: dict) -> str:
    where = snap["nginxFile"]
    runtime = "контейнер remnawave-nginx" if snap.get("nginxRuntime") == "docker" else "host nginx"
    name = snap.get("nginxServerName") or ""
    reason = snap.get("nginxReason") or ""
    if snap["nginxAction"] == "reuse_existing":
        action = f"location {spec['locationPrefix']} уже настроен"
    elif snap["nginxAction"] == "create_server":
        action = f"будет создан отдельный server-блок с location {spec['locationPrefix']} → 127.0.0.1:{spec['originPort']}"
    else:
        action = f"будет добавлен location {spec['locationPrefix']} → 127.0.0.1:{spec['originPort']}"
    return f"Nginx ({runtime}): {action} в {where}, server_name {name or '—'} ({reason})."


def plan(panel, payload: dict, directory: Path, *, remote_factory=b.Remote, dns_resolver=resolve_cdn_domain) -> dict:
    require(not _pending_ops(directory), "Есть незавершённая операция CDN xHTTP. Сначала выполните откат (recover).")
    spec = validate_spec(payload)
    snap = _snapshot(panel, spec, remote_factory=remote_factory, dns_resolver=dns_resolver)
    plan_id = secrets.token_hex(16)
    expires = _now() + PLAN_TTL
    plan_data = {
        "planId": plan_id,
        "expiresAt": expires,
        "spec": {**spec, "tag": snap["tag"]},
        "profileDigest": snap["profileDigest"],
        "nodeIp": snap["nodeIp"],
        "nodeName": snap["node"].get("name", ""),
        "nginxFile": snap["nginxFile"],
        "nginxServerName": snap["nginxServerName"],
        "nginxAction": snap["nginxAction"],
        "resolvedCdnIps": snap["resolvedCdnIps"],
    }
    b.write_state(directory / f"plan-{plan_id}.json", plan_data)
    checks = [
        f"Нода «{snap['node'].get('name', '')}» ({snap['nodeIp']}) на связи, SSH-ключ подтверждён.",
        f"Профиль «{snap['profile'].get('name', '')}» активен на ноде; тег {snap['tag']} и порт {spec['originPort']} свободны.",
        f"CDN-домен {spec['cdnDomain']} резолвится в DNS ({', '.join(snap['resolvedCdnIps'][:3])}).",
        _nginx_plan_line(snap, spec),
        f"Выбранные сквады: {', '.join(s.get('name', s['uuid']) for s in snap['squads'])}.",
    ]
    for c in snap.get("preflightChecks") or []:
        mark = "ok" if c.get("ok") else "ошибка"
        checks.append(f"Предпроверка {c.get('id')}: {mark} — {c.get('detail')}")
    if snap.get("nginxCandidates"):
        listed = "; ".join(
            f"{c.get('file')} [{', '.join(c.get('serverNames') or []) or 'без server_name'}]"
            for c in snap["nginxCandidates"]
        )
        checks.append("Кандидаты nginx origin: " + listed)
    else:
        checks.append("Кандидаты nginx origin: нет подходящего существующего сайта, будет создан отдельный server-блок.")
    return {
        "planId": plan_id,
        "expiresAt": expires,
        "notice": NOTICE_RU,
        "checks": checks,
        "summary": {
            "nodeUuid": spec["nodeUuid"],
            "nodeName": snap["node"].get("name", ""),
            "nodeIp": snap["nodeIp"],
            "profileUuid": spec["profileUuid"],
            "profileName": snap["profile"].get("name", ""),
            "tag": snap["tag"],
            "remark": spec["remark"],
            "cdnDomain": spec["cdnDomain"],
            "resolvedCdnIps": snap["resolvedCdnIps"],
            "originPort": spec["originPort"],
            "path": spec["path"],
            "locationPrefix": spec["locationPrefix"],
            "nginxFile": snap["nginxFile"],
            "nginxAction": snap["nginxAction"],
            "nginxRuntime": snap.get("nginxRuntime"),
            "nginxServerName": snap.get("nginxServerName"),
            "nginxChoice": snap.get("nginxChoice"),
            "nginxReason": snap.get("nginxReason"),
            "nginxCandidates": snap.get("nginxCandidates") or [],
            "preflightChecks": snap.get("preflightChecks") or [],
            "squads": [{"uuid": s["uuid"], "name": s.get("name", "")} for s in snap["squads"]],
        },
    }


def apply(
    panel,
    payload: dict,
    directory: Path,
    *,
    remote_factory=b.Remote,
    dns_resolver=resolve_cdn_domain,
    backup_create=None,
    probe_runner=None,
    origin_waiter=None,
) -> dict:
    require(not _pending_ops(directory), "Есть незавершённая операция CDN xHTTP. Сначала выполните откат (recover).")
    plan_id = payload.get("planId") if isinstance(payload, dict) else None
    require(isinstance(plan_id, str) and ID.fullmatch(plan_id), "Некорректный идентификатор плана.")
    plan_path = directory / f"plan-{plan_id}.json"
    raw = b.read_private(plan_path)
    require(raw is not None, "План не найден или уже использован. Сформируйте план заново.")
    plan_data = json.loads(raw)
    plan_path.unlink(missing_ok=True)
    require(_now() <= int(plan_data.get("expiresAt", 0)), "Срок действия плана истёк. Сформируйте план заново.")

    spec = validate_spec({k: v for k, v in plan_data["spec"].items() if k != "locationPrefix"})
    snap = _snapshot(panel, spec, remote_factory=remote_factory, dns_resolver=dns_resolver)
    require(snap["profileDigest"] == plan_data["profileDigest"], "Профиль изменился после проверки. Сформируйте план заново.")

    if backup_create is not None:
        backup_info = backup_create()
    else:
        backup_info = ops_backup_checker.dispatch("backup.create", {})
    require(isinstance(backup_info, dict), "Не удалось создать резервную копию БД перед применением.")

    op_id = secrets.token_hex(16)
    journal_path = directory / f"{op_id}.json"
    journal_data = {
        "id": op_id,
        "status": "in_progress",
        "createdAt": _now(),
        "nodeUuid": spec["nodeUuid"],
        "nodeName": snap["node"].get("name", ""),
        "nodeIp": snap["nodeIp"],
        "nodeAddress": snap["node"].get("address", ""),
        "profileUuid": spec["profileUuid"],
        "tag": snap["tag"],
        "remark": spec["remark"],
        "cdnDomain": spec["cdnDomain"],
        "originPort": spec["originPort"],
        "path": spec["path"],
        "locationPrefix": spec["locationPrefix"],
        "nginxFile": snap["nginxFile"],
        "nginxAction": snap["nginxAction"],
        "squadUuids": spec["squadUuids"],
        "undo": [],
    }
    b.write_state(journal_path, journal_data)

    remote = remote_factory(snap["nodeIp"], snap["node"].get("address"))
    probe_username = f"rwx_cdn4g_{op_id[:10]}"

    try:
        cfg = copy.deepcopy(b.profile_config(snap["profile"]))
        cfg["inbounds"].append(build_cdn4g_inbound(snap["tag"], spec["originPort"], spec["path"]))
        journal_data["undo"].append(
            {"kind": "profile_inbound", "profileUuid": spec["profileUuid"], "tag": snap["tag"]}
        )
        b.write_state(journal_path, journal_data)
        panel.request("PATCH", "config-profiles", {"uuid": spec["profileUuid"], "config": cfg})

        new_inb_uuid = b.scoped_new_inbound(panel, spec["profileUuid"], snap["tag"], snap["profile"])
        journal_data["inboundUuid"] = new_inb_uuid

        new_active = sorted(set(snap["assignment"]["activeInbounds"]) | {new_inb_uuid})
        journal_data["undo"].append(
            {
                "kind": "node_assignment",
                "nodeUuid": spec["nodeUuid"],
                "profileUuid": spec["profileUuid"],
                "inboundUuid": new_inb_uuid,
            }
        )
        b.write_state(journal_path, journal_data)
        b.set_assignment(
            panel,
            spec["nodeUuid"],
            {"activeConfigProfileUuid": spec["profileUuid"], "activeInbounds": new_active},
        )

        if snap["nginxAction"] in ("add_location", "create_server"):
            journal_data["undo"].append(
                {
                    "kind": "nginx_location",
                    "nodeIp": snap["nodeIp"],
                    "nodeAddress": snap["node"].get("address", ""),
                    "nginxFile": snap["nginxFile"],
                    "nginxRuntime": snap.get("nginxRuntime") or "host",
                    "nginxAction": snap["nginxAction"],
                    "opId": op_id,
                }
            )
            b.write_state(journal_path, journal_data)
            nginx_backup = _remote_apply_nginx(
                remote, snap, op_id, spec["locationPrefix"], spec["originPort"]
            )
            journal_data["nginxBackup"] = nginx_backup
            b.write_state(journal_path, journal_data)

        for sq in snap["squads"]:
            cur_sq = panel.squad(sq["uuid"])
            require(cur_sq is not None, "Выбранный сквад недоступен.")
            existing = [x["uuid"] if isinstance(x, dict) else x for x in cur_sq.get("inbounds", [])]
            if new_inb_uuid not in existing:
                journal_data["undo"].append(
                    {"kind": "squad_inbound", "squadUuid": cur_sq["uuid"], "inboundUuid": new_inb_uuid}
                )
                b.write_state(journal_path, journal_data)
                panel.request(
                    "PATCH",
                    "internal-squads",
                    {"uuid": cur_sq["uuid"], "name": cur_sq["name"], "inbounds": existing + [new_inb_uuid]},
                )

        host_body = {
            "inbound": {
                "configProfileUuid": spec["profileUuid"],
                "configProfileInboundUuid": new_inb_uuid,
            },
            "remark": spec["remark"],
            "address": spec["cdnDomain"],
            "port": 443,
            "path": spec["path"],
            "sni": spec["cdnDomain"],
            "host": spec["cdnDomain"],
            "securityLayer": "TLS",
            "nodes": [spec["nodeUuid"]],
            "isDisabled": False,
            "isHidden": False,
        }
        created_host = panel.request("POST", "hosts", host_body)
        host_uuid = b.uid(created_host["uuid"])
        journal_data["hostUuid"] = host_uuid
        journal_data["undo"].append({"kind": "host", "uuid": host_uuid})
        b.write_state(journal_path, journal_data)

        if origin_waiter is not None:
            origin_waiter(remote, spec["originPort"], snap["nginxServerName"], spec["path"])
        else:
            _remote_wait_origin_listen(remote, spec["originPort"], snap["nginxServerName"], spec["path"])

        expire_iso = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=15)).strftime("%Y-%m-%dT%H:%M:%SZ")
        probe_user = panel.request(
            "POST",
            "users",
            {
                "username": probe_username,
                "status": "ACTIVE",
                "expireAt": expire_iso,
                "activeInternalSquads": [spec["squadUuids"][0]],
                "description": f"RWX CDN xHTTP probe {op_id[:12]}",
            },
        )
        vless_uuid = b.uid(probe_user["vlessUuid"])

        run_probe = probe_runner if probe_runner is not None else _remote_run_xray_probe

        origin_cfg = _xray_probe_config(
            vless_uuid=vless_uuid,
            address="127.0.0.1",
            port=spec["originPort"],
            security="none",
            path=spec["path"],
            socks_port=10898,
        )
        origin_ip = run_probe(remote, origin_cfg, 10898)

        cdn_probe_ok = False
        cdn_egress_ip = None
        verification_warning = None
        try:
            cdn_cfg = _xray_probe_config(
                vless_uuid=vless_uuid,
                address=spec["cdnDomain"],
                port=443,
                security="tls",
                path=spec["path"],
                sni=spec["cdnDomain"],
                host=spec["cdnDomain"],
                socks_port=10899,
            )
            cdn_egress_ip = run_probe(remote, cdn_cfg, 10899)
            cdn_probe_ok = True
        except Exception:
            cdn_probe_ok = False
            verification_warning = (
                "Origin на ноде проверен и работает, но сквозная проверка через CDN-домен не подтверждена "
                "(убедитесь, что CDN-ресурс настроен у вашего CDN-провайдера и origin доступен для узлов CDN)."
            )

        verification_status = "verified" if cdn_probe_ok else "origin_ok_cdn_unconfirmed"
        journal_data["status"] = "completed"
        journal_data["verificationStatus"] = verification_status
        journal_data["originProbeOk"] = True
        journal_data["originEgressIp"] = origin_ip
        journal_data["cdnProbeOk"] = cdn_probe_ok
        journal_data["cdnEgressIp"] = cdn_egress_ip
        journal_data["verificationWarning"] = verification_warning
        b.write_state(journal_path, journal_data)

        return {
            "operationId": op_id,
            "status": "completed",
            "remark": spec["remark"],
            "tag": snap["tag"],
            "hostUuid": host_uuid,
            "inboundUuid": new_inb_uuid,
            "cdnDomain": spec["cdnDomain"],
            "originPort": spec["originPort"],
            "path": spec["path"],
            "verificationStatus": verification_status,
            "originProbeOk": True,
            "originEgressIp": origin_ip,
            "cdnProbeOk": cdn_probe_ok,
            "cdnEgressIp": cdn_egress_ip,
            "verificationWarning": verification_warning,
        }
    except Exception as exc:
        rollback_errors = _undo_items(panel, journal_data, remote_factory=remote_factory)
        journal_data["status"] = "recovered" if not rollback_errors else "rollback_failed"
        journal_data["lastError"] = str(exc)[:300]
        if rollback_errors:
            journal_data["rollbackErrors"] = rollback_errors
        b.write_state(journal_path, journal_data)
        if rollback_errors:
            raise BridgeError(
                "Применение не завершилось, автооткат выполнен частично — запустите recover."
            ) from None
        if isinstance(exc, BridgeError):
            raise
        raise BridgeError("Ошибка применения CDN xHTTP; все изменения откачены.") from None
    finally:
        _cleanup_probe_user(panel, probe_username)


def status(directory: Path) -> dict:
    return {
        "pendingOperations": _pending_ops(directory),
        "managedOperations": _managed_ops(directory),
    }


def recover(panel, payload: dict, directory: Path, *, remote_factory=b.Remote) -> dict:
    op_id = payload.get("operationId") if isinstance(payload, dict) else None
    require(isinstance(op_id, str) and ID.fullmatch(op_id), "Некорректный идентификатор операции.")
    journal_path = directory / f"{op_id}.json"
    raw = b.read_private(journal_path)
    require(raw is not None, "Журнал операции не найден.")
    data = json.loads(raw)
    require(data.get("status") not in ("completed", "recovered", "removed"), "Операция не требует восстановления.")
    errors = _undo_items(panel, data, remote_factory=remote_factory)
    if errors:
        data["status"] = "rollback_failed"
        data["rollbackErrors"] = errors
        b.write_state(journal_path, data)
        raise BridgeError("Не удалось полностью откатить операцию: " + "; ".join(errors[:3]))
    data["status"] = "recovered"
    data["recoveredAt"] = _now()
    b.write_state(journal_path, data)
    return {"operationId": op_id, "status": "recovered"}


def remove_plan(panel, payload: dict, directory: Path) -> dict:
    op_id = payload.get("operationId") if isinstance(payload, dict) else None
    require(isinstance(op_id, str) and ID.fullmatch(op_id), "Некорректный идентификатор операции.")
    journal_path = directory / f"{op_id}.json"
    raw = b.read_private(journal_path)
    require(raw is not None, "Журнал операции не найден.")
    data = json.loads(raw)
    require(data.get("status") == "completed", "Можно удалить только завершённую операцию CDN xHTTP.")

    items = []
    if data.get("hostUuid") and panel.host(data["hostUuid"]) is not None:
        items.append(f"Удалить хост «{data.get('remark', '')}»")
    items.append(f"Отвязать инбаунд {data.get('tag', '')} от сквадов и ноды «{data.get('nodeName', '')}»")
    items.append(f"Удалить инбаунд {data.get('tag', '')} из профиля")
    if data.get("nginxAction") in ("add_location", "create_server"):
        items.append(f"Удалить блок CDN xHTTP из {data.get('nginxFile', '')} на ноде и перезагрузить nginx")

    plan_id = secrets.token_hex(16)
    expires = _now() + PLAN_TTL
    b.write_state(
        directory / f"rmplan-{plan_id}.json",
        {"planId": plan_id, "operationId": op_id, "expiresAt": expires},
    )
    return {
        "planId": plan_id,
        "operationId": op_id,
        "expiresAt": expires,
        "remark": data.get("remark", ""),
        "tag": data.get("tag", ""),
        "cdnDomain": data.get("cdnDomain", ""),
        "items": items,
    }


def remove_apply(
    panel,
    payload: dict,
    directory: Path,
    *,
    remote_factory=b.Remote,
    backup_create=None,
) -> dict:
    plan_id = payload.get("planId") if isinstance(payload, dict) else None
    require(isinstance(plan_id, str) and ID.fullmatch(plan_id), "Некорректный идентификатор плана удаления.")
    rm_path = directory / f"rmplan-{plan_id}.json"
    raw = b.read_private(rm_path)
    require(raw is not None, "План удаления не найден или уже использован.")
    rm_data = json.loads(raw)
    rm_path.unlink(missing_ok=True)
    require(_now() <= int(rm_data.get("expiresAt", 0)), "Срок действия плана удаления истёк.")

    op_id = rm_data["operationId"]
    journal_path = directory / f"{op_id}.json"
    jraw = b.read_private(journal_path)
    require(jraw is not None, "Журнал операции не найден.")
    data = json.loads(jraw)
    require(data.get("status") == "completed", "Операция уже удалена или не завершена.")

    if backup_create is not None:
        backup_create()
    else:
        ops_backup_checker.dispatch("backup.create", {})

    errors = _undo_items(panel, data, remote_factory=remote_factory)
    require(not errors, "Не удалось полностью удалить CDN xHTTP: " + "; ".join(errors[:3]))

    data["status"] = "removed"
    data["removedAt"] = _now()
    b.write_state(journal_path, data)
    return {"operationId": op_id, "status": "removed", "remark": data.get("remark", "")}


def dispatch(
    action,
    payload=None,
    *,
    directory=None,
    panel_factory=None,
    remote_factory=None,
    dns_resolver=None,
    backup_create=None,
    probe_runner=None,
    origin_waiter=None,
):
    if action not in SUPPORTED:
        raise ValueError("Unsupported cdn4g action")
    d = Path(directory) if directory is not None else STATE_DIR
    d.mkdir(mode=0o700, parents=True, exist_ok=True)
    if action == "cdn4g.status":
        return status(d)
    panel = (panel_factory or b.Panel)()
    rf = remote_factory or b.Remote
    dr = dns_resolver or resolve_cdn_domain
    p = payload if isinstance(payload, dict) else {}
    if action == "cdn4g.catalog":
        return catalog(panel, d)
    if action == "cdn4g.plan":
        return plan(panel, p, d, remote_factory=rf, dns_resolver=dr)
    if action == "cdn4g.apply":
        return apply(
            panel,
            p,
            d,
            remote_factory=rf,
            dns_resolver=dr,
            backup_create=backup_create,
            probe_runner=probe_runner,
            origin_waiter=origin_waiter,
        )
    if action == "cdn4g.recover":
        return recover(panel, p, d, remote_factory=rf)
    if action == "cdn4g.remove.plan":
        return remove_plan(panel, p, d)
    if action == "cdn4g.remove.apply":
        return remove_apply(panel, p, d, remote_factory=rf, backup_create=backup_create)
    raise ValueError("Unsupported cdn4g action")
