"""Full-cycle Xray inbound templates: preflight -> profile/node/fw/nginx/squads/host -> subscription probe -> rollback/recover/remove.

Supports all 13 Remnawave Xray inbound templates through a single journaled
engine with per-template adapters:
  vless-tcp-reality, vless-xhttp-reality, vless-tcp-tls, vless-ws, vless-grpc,
  vless-xhttp, vless-httpupgrade, trojan-tcp-tls, trojan-reality, trojan-ws,
  shadowsocks-2022, shadowsocks-classic, hysteria2.
"""
from __future__ import annotations

import base64
import copy
import datetime as dt
import json
from pathlib import Path
import re
import secrets
import time

import ops_backup_checker
import ops_bridge as b

ACTIONS = frozenset(
    "inboundtemplate." + x
    for x in (
        "catalog",
        "inspect",
        "plan",
        "apply",
        "status",
        "recover",
        "remove.plan",
        "remove.apply",
    )
)
SUPPORTED = ACTIONS
MUTATING = frozenset(
    {
        "inboundtemplate.apply",
        "inboundtemplate.recover",
        "inboundtemplate.remove.apply",
    }
)
STATE_DIR = Path("/var/lib/remnawave-maintenance/inbound-templates")
PLAN_TTL = 300
ID = re.compile(r"[a-f0-9]{32}\Z")
TAG_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{1,62}\Z")
PATH_RE = re.compile(r"/[A-Za-z0-9/_.-]{0,126}\Z")
GRPC_RE = re.compile(r"[A-Za-z0-9_.-]{1,64}\Z")
SHORT_ID_RE = re.compile(r"[0-9a-fA-F]{0,16}\Z")
CERT_PATH_RE = re.compile(r"/(?:etc|var|opt|root)/[A-Za-z0-9_./-]{1,240}\Z")
HOST_PORT_RE = re.compile(r"[A-Za-z0-9.-]{1,253}:[0-9]{1,5}\Z")

SS_CLASSIC_METHODS = ("chacha20-ietf-poly1305", "aes-256-gcm", "aes-128-gcm")
XHTTP_MODES = ("auto", "packet-up", "stream-up", "stream-one")
FINGERPRINTS = (
    "chrome",
    "firefox",
    "safari",
    "ios",
    "android",
    "edge",
    "360",
    "qq",
    "random",
    "randomized",
)
ALPNS = ("h3", "h2", "http/1.1", "h2,http/1.1", "h3,h2,http/1.1", "h3,h2")
SNIFFING = {"enabled": True, "destOverride": ["http", "tls", "quic"]}

TEMPLATES: dict[str, dict] = {
    "vless-tcp-reality": {
        "id": "vless-tcp-reality",
        "group": "vless",
        "protocol": "vless",
        "transport": "tcp",
        "security": "reality",
        "front": "direct",
        "fwProtos": ("tcp",),
        "defaultPort": 443,
        "tagPrefix": "VLESS-REALITY",
        "requiresCert": False,
        "requiresReality": True,
        "requiresNginx": False,
        "requiresPath": False,
        "requiresGrpcService": False,
        "defaultAlpn": None,
        "defaultFingerprint": "chrome",
    },
    "vless-xhttp-reality": {
        "id": "vless-xhttp-reality",
        "group": "vless",
        "protocol": "vless",
        "transport": "xhttp",
        "security": "reality",
        "front": "direct",
        "fwProtos": ("tcp",),
        "defaultPort": 443,
        "tagPrefix": "VLESS-XHTTP-REALITY",
        "requiresCert": False,
        "requiresReality": True,
        "requiresNginx": False,
        "requiresPath": True,
        "requiresGrpcService": False,
        "defaultAlpn": None,
        "defaultFingerprint": "chrome",
    },
    "vless-tcp-tls": {
        "id": "vless-tcp-tls",
        "group": "vless",
        "protocol": "vless",
        "transport": "tcp",
        "security": "tls",
        "front": "direct",
        "fwProtos": ("tcp",),
        "defaultPort": 443,
        "tagPrefix": "VLESS-TLS",
        "requiresCert": True,
        "requiresReality": False,
        "requiresNginx": False,
        "requiresPath": False,
        "requiresGrpcService": False,
        "defaultAlpn": "h2,http/1.1",
        "defaultFingerprint": "chrome",
    },
    "vless-ws": {
        "id": "vless-ws",
        "group": "vless",
        "protocol": "vless",
        "transport": "ws",
        "security": "none",
        "front": "nginx",
        "fwProtos": ("tcp",),
        "defaultPort": 10080,
        "tagPrefix": "VLESS-WS",
        "requiresCert": False,
        "requiresReality": False,
        "requiresNginx": True,
        "requiresPath": True,
        "requiresGrpcService": False,
        "defaultAlpn": "http/1.1",
        "defaultFingerprint": "chrome",
    },
    "vless-grpc": {
        "id": "vless-grpc",
        "group": "vless",
        "protocol": "vless",
        "transport": "grpc",
        "security": "none",
        "front": "nginx",
        "fwProtos": ("tcp",),
        "defaultPort": 10081,
        "tagPrefix": "VLESS-GRPC",
        "requiresCert": False,
        "requiresReality": False,
        "requiresNginx": True,
        "requiresPath": False,
        "requiresGrpcService": True,
        "defaultAlpn": "h2",
        "defaultFingerprint": "chrome",
    },
    "vless-xhttp": {
        "id": "vless-xhttp",
        "group": "vless",
        "protocol": "vless",
        "transport": "xhttp",
        "security": "none",
        "front": "nginx",
        "fwProtos": ("tcp",),
        "defaultPort": 10082,
        "tagPrefix": "VLESS-XHTTP",
        "requiresCert": False,
        "requiresReality": False,
        "requiresNginx": True,
        "requiresPath": True,
        "requiresGrpcService": False,
        "defaultAlpn": "h2,http/1.1",
        "defaultFingerprint": "chrome",
    },
    "vless-httpupgrade": {
        "id": "vless-httpupgrade",
        "group": "vless",
        "protocol": "vless",
        "transport": "httpupgrade",
        "security": "none",
        "front": "nginx",
        "fwProtos": ("tcp",),
        "defaultPort": 10083,
        "tagPrefix": "VLESS-HTTPUPGRADE",
        "requiresCert": False,
        "requiresReality": False,
        "requiresNginx": True,
        "requiresPath": True,
        "requiresGrpcService": False,
        "defaultAlpn": "http/1.1",
        "defaultFingerprint": "chrome",
    },
    "trojan-tcp-tls": {
        "id": "trojan-tcp-tls",
        "group": "trojan",
        "protocol": "trojan",
        "transport": "tcp",
        "security": "tls",
        "front": "direct",
        "fwProtos": ("tcp",),
        "defaultPort": 443,
        "tagPrefix": "TROJAN-TLS",
        "requiresCert": True,
        "requiresReality": False,
        "requiresNginx": False,
        "requiresPath": False,
        "requiresGrpcService": False,
        "defaultAlpn": "h2,http/1.1",
        "defaultFingerprint": "chrome",
    },
    "trojan-reality": {
        "id": "trojan-reality",
        "group": "trojan",
        "protocol": "trojan",
        "transport": "tcp",
        "security": "reality",
        "front": "direct",
        "fwProtos": ("tcp",),
        "defaultPort": 443,
        "tagPrefix": "TROJAN-REALITY",
        "requiresCert": False,
        "requiresReality": True,
        "requiresNginx": False,
        "requiresPath": False,
        "requiresGrpcService": False,
        "defaultAlpn": None,
        "defaultFingerprint": "chrome",
    },
    "trojan-ws": {
        "id": "trojan-ws",
        "group": "trojan",
        "protocol": "trojan",
        "transport": "ws",
        "security": "none",
        "front": "nginx",
        "fwProtos": ("tcp",),
        "defaultPort": 10084,
        "tagPrefix": "TROJAN-WS",
        "requiresCert": False,
        "requiresReality": False,
        "requiresNginx": True,
        "requiresPath": True,
        "requiresGrpcService": False,
        "defaultAlpn": "http/1.1",
        "defaultFingerprint": "chrome",
    },
    "shadowsocks-2022": {
        "id": "shadowsocks-2022",
        "group": "shadowsocks",
        "protocol": "shadowsocks",
        "transport": "tcp",
        "security": "none",
        "front": "direct",
        "fwProtos": ("tcp", "udp"),
        "defaultPort": 10085,
        "tagPrefix": "SHADOWSOCKS-2022",
        "requiresCert": False,
        "requiresReality": False,
        "requiresNginx": False,
        "requiresPath": False,
        "requiresGrpcService": False,
        "defaultAlpn": None,
        "defaultFingerprint": None,
    },
    "shadowsocks-classic": {
        "id": "shadowsocks-classic",
        "group": "shadowsocks",
        "protocol": "shadowsocks",
        "transport": "tcp",
        "security": "none",
        "front": "direct",
        "fwProtos": ("tcp", "udp"),
        "defaultPort": 10086,
        "tagPrefix": "SHADOWSOCKS",
        "requiresCert": False,
        "requiresReality": False,
        "requiresNginx": False,
        "requiresPath": False,
        "requiresGrpcService": False,
        "defaultAlpn": None,
        "defaultFingerprint": None,
    },
    "hysteria2": {
        "id": "hysteria2",
        "group": "hysteria",
        "protocol": "hysteria",
        "transport": "hysteria",
        "security": "tls",
        "front": "direct",
        "fwProtos": ("udp",),
        "defaultPort": 443,
        "tagPrefix": "HYSTERIA2",
        "requiresCert": True,
        "requiresReality": False,
        "requiresNginx": False,
        "requiresPath": False,
        "requiresGrpcService": False,
        "defaultAlpn": "h3",
        "defaultFingerprint": None,
    },
}

require = b.require
BridgeError = b.BridgeError


def _now() -> int:
    return int(time.time())


def _ts() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def suggest_tag(prefix: str, used_tags: set[str]) -> str:
    if prefix not in used_tags and TAG_RE.fullmatch(prefix):
        return prefix
    for i in range(2, 1000):
        candidate = f"{prefix}-{i}"
        if candidate not in used_tags and TAG_RE.fullmatch(candidate):
            return candidate
    return f"{prefix}-{secrets.token_hex(4).upper()}"


def _is_valid_b64_key(val: str, expected_bytes: int = 32) -> bool:
    if not isinstance(val, str) or not val.strip():
        return False
    s = val.strip()
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            pad = "=" * (-len(s) % 4)
            raw = decoder(s + pad)
            if len(raw) == expected_bytes:
                return True
        except Exception:
            continue
    return False


def location_prefix_for_template(template_id: str, path: str, grpc_service: str) -> str:
    if template_id == "vless-grpc":
        return "/" + grpc_service.strip("/")
    clean = (path or "/").strip()
    if not clean.startswith("/"):
        clean = "/" + clean
    if template_id == "vless-xhttp":
        if clean.endswith("/"):
            return clean
        parent = clean.rsplit("/", 1)[0]
        return (parent + "/") if parent else clean
    return clean


def render_nginx_location_block(
    op_id: str, template_id: str, location_prefix: str, port: int
) -> str:
    require(ID.fullmatch(op_id), "Некорректный идентификатор операции.")
    require(
        PATH_RE.fullmatch(location_prefix) and ".." not in location_prefix,
        "Некорректный путь nginx.",
    )
    p = b.portnum(port)
    if template_id == "vless-grpc":
        return (
            f"    # BEGIN RWX-INBTPL {op_id}\n"
            f"    location {location_prefix} {{\n"
            '        if ($content_type !~ "application/grpc") { return 404; }\n'
            "        client_max_body_size 0;\n"
            "        grpc_set_header Host $host;\n"
            "        grpc_read_timeout 300s;\n"
            "        grpc_send_timeout 300s;\n"
            f"        grpc_pass grpc://127.0.0.1:{p};\n"
            "    }\n"
            f"    # END RWX-INBTPL {op_id}\n"
        )
    if template_id == "vless-xhttp":
        return (
            f"    # BEGIN RWX-INBTPL {op_id}\n"
            f"    location {location_prefix} {{\n"
            f"        proxy_pass http://127.0.0.1:{p};\n"
            "        proxy_http_version 1.1;\n"
            "        proxy_set_header Host $host;\n"
            "        proxy_buffering off;\n"
            "        proxy_request_buffering off;\n"
            "        proxy_read_timeout 300s;\n"
            "        proxy_send_timeout 300s;\n"
            "        client_max_body_size 0;\n"
            '        proxy_set_header Connection "";\n'
            "        gzip off;\n"
            "    }\n"
            f"    # END RWX-INBTPL {op_id}\n"
        )
    return (
        f"    # BEGIN RWX-INBTPL {op_id}\n"
        f"    location {location_prefix} {{\n"
        f"        proxy_pass http://127.0.0.1:{p};\n"
        "        proxy_http_version 1.1;\n"
        "        proxy_set_header Upgrade $http_upgrade;\n"
        '        proxy_set_header Connection "upgrade";\n'
        "        proxy_set_header Host $host;\n"
        "        proxy_set_header X-Real-IP $remote_addr;\n"
        "        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n"
        "        proxy_read_timeout 300s;\n"
        "        proxy_send_timeout 300s;\n"
        "        proxy_buffering off;\n"
        "    }\n"
        f"    # END RWX-INBTPL {op_id}\n"
    )


def inject_nginx_location(
    config_text: str, op_id: str, template_id: str, location_prefix: str, port: int
) -> str:
    """Insert a marked location block into the first HTTPS (port 443 ssl) server block."""
    begin_marker = f"# BEGIN RWX-INBTPL {op_id}"
    if begin_marker in config_text:
        return config_text
    block = render_nginx_location_block(op_id, template_id, location_prefix, port)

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
        body = config_text[brace_open + 1 : end]
        if re.search(r"(?m)^\s*listen\s+[^;]*443\b[^;]*\bssl\b", body):
            prefix = config_text[:end]
            if prefix and not prefix.endswith("\n"):
                prefix += "\n"
            return prefix + block + config_text[end:]
        idx = end + 1
    raise BridgeError("В файле nginx не найден HTTPS server-блок (listen 443 ssl).")


def remove_nginx_location(config_text: str, op_id: str) -> str:
    require(ID.fullmatch(op_id), "Некорректный идентификатор операции.")
    pattern = re.compile(
        rf"(?ms)^[ \t]*# BEGIN RWX-INBTPL {re.escape(op_id)}\n.*?^[ \t]*# END RWX-INBTPL {re.escape(op_id)}\n?"
    )
    return pattern.sub("", config_text)


def validate_spec(payload) -> dict:
    require(isinstance(payload, dict), "Некорректные параметры шаблона инбаунда.")
    template_id = payload.get("templateId")
    require(
        isinstance(template_id, str) and template_id in TEMPLATES,
        "Неизвестный шаблон инбаунда.",
    )
    tpl = TEMPLATES[template_id]

    profile_uuid = b.uid(payload.get("profileUuid"))

    raw_nodes = payload.get("nodeUuids")
    if raw_nodes is None and payload.get("nodeUuid"):
        raw_nodes = [payload.get("nodeUuid")]
    require(
        isinstance(raw_nodes, list) and 1 <= len(raw_nodes) <= 8,
        "Выберите от 1 до 8 нод.",
    )
    node_uuids: list[str] = []
    seen_nodes: set[str] = set()
    for nu in raw_nodes:
        u = b.uid(nu)
        require(u not in seen_nodes, "Список нод содержит дубликаты.")
        seen_nodes.add(u)
        node_uuids.append(u)

    raw_squads = payload.get("squadUuids")
    require(
        isinstance(raw_squads, list) and 1 <= len(raw_squads) <= 32,
        "Выберите хотя бы один сквад подписки.",
    )
    squad_uuids: list[str] = []
    seen_sq: set[str] = set()
    for su in raw_squads:
        u = b.uid(su)
        require(u not in seen_sq, "Список сквадов содержит дубликаты.")
        seen_sq.add(u)
        squad_uuids.append(u)

    port = b.portnum(payload.get("port", tpl["defaultPort"]))

    raw_tag = payload.get("tag", "")
    tag = ""
    if raw_tag is not None and str(raw_tag).strip():
        tag = str(raw_tag).strip()
        require(TAG_RE.fullmatch(tag), "Некорректный тег инбаунда.")

    raw_remark = payload.get("remark", "")
    remark = ""
    if raw_remark is not None and str(raw_remark).strip():
        remark = b.label(str(raw_remark).strip(), 80)

    raw_domain = payload.get("domain", "")
    domain = ""
    if raw_domain is not None and str(raw_domain).strip():
        domain = str(raw_domain).strip().lower().rstrip(".")
        require(b.fqdn(domain), "Некорректный домен (FQDN).")

    listen = "127.0.0.1" if tpl["requiresNginx"] else str(payload.get("listen") or "0.0.0.0").strip()
    require(listen in ("0.0.0.0", "127.0.0.1", "::"), "Недопустимый адрес listen.")

    reality_target = ""
    server_names: list[str] = []
    reality_private_key = ""
    short_ids: list[str] = []
    if tpl["requiresReality"]:
        reality_target = str(payload.get("realityTarget") or "www.google.com:443").strip()
        require(HOST_PORT_RE.fullmatch(reality_target), "Некорректный Reality target (ожидается host:port).")
        t_host, t_port = reality_target.rsplit(":", 1)
        require(b.fqdn(t_host), "Некорректный домен в Reality target.")
        b.portnum(int(t_port))

        raw_sn = payload.get("serverNames")
        if isinstance(raw_sn, list):
            server_names = [str(x).strip().lower().rstrip(".") for x in raw_sn if str(x).strip()]
        if not server_names:
            server_names = [t_host.lower()]
        require(1 <= len(server_names) <= 8, "Укажите от 1 до 8 serverNames для Reality.")
        for sn in server_names:
            require(b.fqdn(sn), f"Некорректный SNI: {sn}.")

        raw_pk = str(payload.get("realityPrivateKey") or "").strip()
        if raw_pk:
            require(_is_valid_b64_key(raw_pk, 32), "Некорректный приватный ключ Reality (ожидается 32 байта base64url).")
            reality_private_key = raw_pk

        raw_sids = payload.get("shortIds")
        if isinstance(raw_sids, list):
            short_ids = [str(x).strip().lower() for x in raw_sids if str(x).strip()]
        if not short_ids:
            short_ids = [secrets.token_hex(4)]
        require(1 <= len(short_ids) <= 8, "Укажите от 1 до 8 shortIds.")
        for sid in short_ids:
            require(SHORT_ID_RE.fullmatch(sid) and len(sid) % 2 == 0, f"Некорректный shortId: {sid}.")

    cert_file = ""
    key_file = ""
    if tpl["requiresCert"]:
        require(bool(domain), "Для TLS/Hysteria2 шаблона укажите домен.")
        cert_file = str(payload.get("certificateFile") or "").strip()
        key_file = str(payload.get("keyFile") or "").strip()
        require(
            CERT_PATH_RE.fullmatch(cert_file) and ".." not in cert_file,
            "Укажите корректный путь к файлу сертификата.",
        )
        require(
            CERT_PATH_RE.fullmatch(key_file) and ".." not in key_file,
            "Укажите корректный путь к файлу приватного ключа.",
        )

    path = ""
    xhttp_mode = "auto"
    host_header = ""
    if tpl["requiresPath"]:
        path = str(payload.get("path") or f"/{secrets.token_hex(4)}").strip()
        require(
            PATH_RE.fullmatch(path) and ".." not in path and "//" not in path,
            "Некорректный путь транспорта.",
        )
        if tpl["transport"] == "xhttp":
            xhttp_mode = str(payload.get("xhttpMode") or "auto").strip()
            require(xhttp_mode in XHTTP_MODES, "Некорректный режим XHTTP.")
        raw_hh = str(payload.get("hostHeader") or "").strip()
        if raw_hh:
            require(b.fqdn(raw_hh), "Некорректный заголовок Host.")
            host_header = raw_hh.lower()

    grpc_service = ""
    if tpl["requiresGrpcService"]:
        grpc_service = str(payload.get("grpcServiceName") or secrets.token_hex(4)).strip()
        require(GRPC_RE.fullmatch(grpc_service), "Некорректное имя gRPC-сервиса.")

    ss2022_password = ""
    ss_classic_method = "chacha20-ietf-poly1305"
    if template_id == "shadowsocks-2022":
        raw_ss = str(payload.get("ss2022Password") or "").strip()
        if raw_ss:
            require(_is_valid_b64_key(raw_ss, 32), "Некорректный ключ Shadowsocks 2022 (ожидается 32 байта base64).")
            ss2022_password = raw_ss
        else:
            ss2022_password = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
    elif template_id == "shadowsocks-classic":
        ss_classic_method = str(payload.get("ssClassicMethod") or "chacha20-ietf-poly1305").strip()
        require(ss_classic_method in SS_CLASSIC_METHODS, "Недопустимый метод шифрования Shadowsocks.")

    fingerprint = str(payload.get("fingerprint") or tpl["defaultFingerprint"] or "").strip()
    if fingerprint:
        require(fingerprint in FINGERPRINTS, "Некорректный fingerprint.")

    alpn = str(payload.get("alpn") or tpl["defaultAlpn"] or "").strip()
    if alpn:
        require(alpn in ALPNS, "Некорректный ALPN.")

    return {
        "templateId": template_id,
        "profileUuid": profile_uuid,
        "nodeUuids": node_uuids,
        "squadUuids": squad_uuids,
        "port": port,
        "listen": listen,
        "tag": tag,
        "remark": remark,
        "domain": domain,
        "realityTarget": reality_target,
        "serverNames": server_names,
        "realityPrivateKey": reality_private_key,
        "shortIds": short_ids,
        "certificateFile": cert_file,
        "keyFile": key_file,
        "path": path,
        "xhttpMode": xhttp_mode,
        "hostHeader": host_header,
        "grpcServiceName": grpc_service,
        "ss2022Password": ss2022_password,
        "ssClassicMethod": ss_classic_method,
        "fingerprint": fingerprint or None,
        "alpn": alpn or None,
    }


def build_inbound_json(spec: dict, tag: str, reality_private_key: str = "") -> dict:
    tid = spec["templateId"]
    base = {
        "tag": tag,
        "listen": spec["listen"],
        "port": spec["port"],
    }

    def reality_settings() -> dict:
        pk = reality_private_key or spec["realityPrivateKey"]
        require(bool(pk), "Отсутствует приватный ключ Reality.")
        return {
            "show": False,
            "target": spec["realityTarget"],
            "serverNames": list(spec["serverNames"]),
            "privateKey": pk,
            "shortIds": list(spec["shortIds"]),
        }

    def tls_settings(extra: dict | None = None) -> dict:
        tls: dict = {
            "certificates": [
                {
                    "certificateFile": spec["certificateFile"],
                    "keyFile": spec["keyFile"],
                }
            ]
        }
        if spec["domain"]:
            tls["serverName"] = spec["domain"]
        if extra:
            tls.update(extra)
        return tls

    def path_settings() -> dict:
        s: dict = {"path": spec["path"] or "/"}
        if spec["hostHeader"]:
            s["host"] = spec["hostHeader"]
        return s

    if tid == "vless-tcp-reality":
        return {
            **base,
            "protocol": "vless",
            "settings": {"clients": [], "decryption": "none"},
            "streamSettings": {
                "network": "tcp",
                "security": "reality",
                "realitySettings": reality_settings(),
            },
            "sniffing": copy.deepcopy(SNIFFING),
        }
    if tid == "vless-xhttp-reality":
        return {
            **base,
            "protocol": "vless",
            "settings": {"clients": [], "decryption": "none"},
            "streamSettings": {
                "network": "xhttp",
                "xhttpSettings": {**path_settings(), "mode": spec["xhttpMode"]},
                "security": "reality",
                "realitySettings": reality_settings(),
            },
            "sniffing": copy.deepcopy(SNIFFING),
        }
    if tid == "vless-tcp-tls":
        return {
            **base,
            "protocol": "vless",
            "settings": {"clients": [], "decryption": "none"},
            "streamSettings": {
                "network": "tcp",
                "security": "tls",
                "tlsSettings": tls_settings(),
            },
            "sniffing": copy.deepcopy(SNIFFING),
        }
    if tid == "vless-ws":
        return {
            **base,
            "protocol": "vless",
            "settings": {"clients": [], "decryption": "none"},
            "streamSettings": {
                "network": "ws",
                "security": "none",
                "wsSettings": path_settings(),
            },
            "sniffing": copy.deepcopy(SNIFFING),
        }
    if tid == "vless-grpc":
        return {
            **base,
            "protocol": "vless",
            "settings": {"clients": [], "decryption": "none"},
            "streamSettings": {
                "network": "grpc",
                "security": "none",
                "grpcSettings": {"serviceName": spec["grpcServiceName"]},
            },
            "sniffing": copy.deepcopy(SNIFFING),
        }
    if tid == "vless-xhttp":
        return {
            **base,
            "protocol": "vless",
            "settings": {"clients": [], "decryption": "none"},
            "streamSettings": {
                "network": "xhttp",
                "security": "none",
                "xhttpSettings": {**path_settings(), "mode": spec["xhttpMode"]},
            },
            "sniffing": copy.deepcopy(SNIFFING),
        }
    if tid == "vless-httpupgrade":
        return {
            **base,
            "protocol": "vless",
            "settings": {"clients": [], "decryption": "none"},
            "streamSettings": {
                "network": "httpupgrade",
                "security": "none",
                "httpupgradeSettings": path_settings(),
            },
            "sniffing": copy.deepcopy(SNIFFING),
        }
    if tid == "trojan-tcp-tls":
        return {
            **base,
            "protocol": "trojan",
            "settings": {"clients": []},
            "streamSettings": {
                "network": "tcp",
                "security": "tls",
                "tlsSettings": tls_settings(),
            },
            "sniffing": copy.deepcopy(SNIFFING),
        }
    if tid == "trojan-reality":
        return {
            **base,
            "protocol": "trojan",
            "settings": {"clients": []},
            "streamSettings": {
                "network": "tcp",
                "security": "reality",
                "realitySettings": reality_settings(),
            },
            "sniffing": copy.deepcopy(SNIFFING),
        }
    if tid == "trojan-ws":
        return {
            **base,
            "protocol": "trojan",
            "settings": {"clients": []},
            "streamSettings": {
                "network": "ws",
                "security": "none",
                "wsSettings": path_settings(),
            },
            "sniffing": copy.deepcopy(SNIFFING),
        }
    if tid == "shadowsocks-2022":
        return {
            **base,
            "protocol": "shadowsocks",
            "settings": {
                "clients": [],
                "method": "2022-blake3-aes-256-gcm",
                "password": spec["ss2022Password"],
                "network": "tcp,udp",
            },
            "sniffing": copy.deepcopy(SNIFFING),
        }
    if tid == "shadowsocks-classic":
        return {
            **base,
            "protocol": "shadowsocks",
            "settings": {
                "clients": [],
                "method": spec["ssClassicMethod"],
                "network": "tcp,udp",
            },
            "sniffing": copy.deepcopy(SNIFFING),
        }
    if tid == "hysteria2":
        return {
            **base,
            "protocol": "hysteria",
            "settings": {"version": 2, "clients": []},
            "streamSettings": {
                "network": "hysteria",
                "hysteriaSettings": {"version": 2},
                "security": "tls",
                "tlsSettings": tls_settings({"alpn": ["h3"]}),
            },
            "sniffing": copy.deepcopy(SNIFFING),
        }
    raise BridgeError(f"Неизвестный шаблон: {tid}")


def build_host_body(
    spec: dict,
    *,
    inbound_uuid: str,
    remark: str,
    host_address: str,
    host_port: int,
    node_uuids: list[str],
    squad_uuids: list[str],
    is_disabled: bool = False,
    is_hidden: bool = False,
) -> dict:
    tpl = TEMPLATES[spec["templateId"]]
    body: dict = {
        "inbound": {
            "configProfileUuid": spec["profileUuid"],
            "configProfileInboundUuid": inbound_uuid,
        },
        "remark": remark,
        "address": host_address,
        "port": host_port,
        "nodes": list(node_uuids),
        "isDisabled": is_disabled,
        "isHidden": is_hidden,
        "internalSquads": {"mode": "ALLOW_ONLY", "squads": list(squad_uuids)},
    }

    if tpl["requiresNginx"]:
        body["securityLayer"] = "TLS"
        body["sni"] = host_address
        if tpl["requiresPath"]:
            body["path"] = spec["path"]
            body["host"] = spec["hostHeader"] or host_address
        elif tpl["requiresGrpcService"]:
            body["path"] = spec["grpcServiceName"]
    elif tpl["requiresReality"]:
        body["securityLayer"] = "DEFAULT"
        body["sni"] = spec["serverNames"][0]
        if tpl["requiresPath"]:
            body["path"] = spec["path"]
            if spec["hostHeader"]:
                body["host"] = spec["hostHeader"]
    elif tpl["requiresCert"]:
        body["securityLayer"] = "DEFAULT"
        body["sni"] = spec["domain"]
    else:
        body["securityLayer"] = "NONE"

    if spec["alpn"]:
        body["alpn"] = spec["alpn"]
    if spec["fingerprint"]:
        body["fingerprint"] = spec["fingerprint"]
    return body


def build_probe_config_from_resolved(
    resolved_entry: dict,
    *,
    socks_port: int = 10899,
    flat_outbounds: bool = False,
) -> dict:
    """Build an Xray client JSON config directly from a panel resolvedProxyConfigs entry."""
    proto = resolved_entry.get("protocol")
    transport = resolved_entry.get("transport")
    security = resolved_entry.get("security") or "none"
    address = resolved_entry.get("address")
    port = resolved_entry.get("port")
    require(
        isinstance(address, str) and address and isinstance(port, int),
        "Некорректный адрес/порт хоста в тестовой подписке.",
    )
    po = resolved_entry.get("protocolOptions") or {}
    to = resolved_entry.get("transportOptions") or {}
    so = resolved_entry.get("securityOptions") or {}

    if proto == "vless":
        user = {
            "id": b.uid(po.get("id")),
            "encryption": po.get("encryption") or "none",
        }
        if po.get("flow"):
            user["flow"] = po["flow"]
        if flat_outbounds:
            out_settings: dict = {"address": address, "port": port, **user}
        else:
            out_settings = {"vnext": [{"address": address, "port": port, "users": [user]}]}
    elif proto == "trojan":
        require(isinstance(po.get("password"), str) and po["password"], "В подписке отсутствует пароль Trojan.")
        if flat_outbounds:
            out_settings = {"address": address, "port": port, "password": po["password"]}
        else:
            out_settings = {"servers": [{"address": address, "port": port, "password": po["password"]}]}
    elif proto == "shadowsocks":
        require(
            isinstance(po.get("password"), str) and po["password"] and isinstance(po.get("method"), str) and po["method"],
            "В подписке отсутствуют метод или пароль Shadowsocks.",
        )
        if flat_outbounds:
            out_settings = {
                "address": address,
                "port": port,
                "password": po["password"],
                "method": po["method"],
            }
        else:
            out_settings = {
                "servers": [
                    {
                        "address": address,
                        "port": port,
                        "password": po["password"],
                        "method": po["method"],
                    }
                ]
            }
    elif proto == "hysteria":
        out_settings = {"address": address, "port": port, "version": int(po.get("version") or 2)}
    else:
        raise BridgeError(f"Неподдерживаемый протокол в тестовой подписке: {proto}")

    stream: dict = {}
    if proto != "shadowsocks":
        stream["network"] = transport or "tcp"
        stream["security"] = security

        if transport == "ws":
            ws: dict = {"path": to.get("path") or "/"}
            if to.get("host"):
                ws["host"] = to["host"]
            stream["wsSettings"] = ws
        elif transport == "httpupgrade":
            hu: dict = {"path": to.get("path") or "/"}
            if to.get("host"):
                hu["host"] = to["host"]
            stream["httpupgradeSettings"] = hu
        elif transport == "xhttp":
            xh: dict = {"mode": to.get("mode") or "auto"}
            if to.get("path"):
                xh["path"] = to["path"]
            if to.get("host"):
                xh["host"] = to["host"]
            stream["xhttpSettings"] = xh
        elif transport == "grpc":
            gr: dict = {"serviceName": to.get("serviceName") or ""}
            if to.get("authority"):
                gr["authority"] = to["authority"]
            if to.get("multiMode"):
                gr["multiMode"] = True
            stream["grpcSettings"] = gr
        elif transport == "hysteria":
            require(isinstance(to.get("auth"), str) and to["auth"], "В подписке отсутствует auth для Hysteria2.")
            stream["hysteriaSettings"] = {"version": int(to.get("version") or 2), "auth": to["auth"]}

        if security == "reality":
            require(
                so.get("serverName") and so.get("publicKey"),
                "Тестовая подписка не содержит serverName/publicKey Reality.",
            )
            rel = {
                k: so[k]
                for k in ("serverName", "publicKey", "fingerprint", "shortId", "spiderX", "mldsa65Verify")
                if so.get(k) is not None and so.get(k) != ""
            }
            rel["show"] = False
            if "fingerprint" not in rel:
                rel["fingerprint"] = "chrome"
            stream["realitySettings"] = rel
        elif security == "tls":
            tls: dict = {
                "serverName": so.get("serverName") or address,
                "allowInsecure": False,
            }
            if so.get("fingerprint"):
                tls["fingerprint"] = so["fingerprint"]
            if so.get("alpn"):
                tls["alpn"] = [x.strip() for x in str(so["alpn"]).split(",") if x.strip()]
            stream["tlsSettings"] = tls

    outbound: dict = {"protocol": proto, "settings": out_settings}
    if stream:
        outbound["streamSettings"] = stream

    return {
        "log": {"loglevel": "error"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": socks_port,
                "protocol": "socks",
                "settings": {"udp": proto in ("hysteria", "shadowsocks")},
            }
        ],
        "outbounds": [outbound],
    }


def build_singbox_hysteria2_config(
    resolved_entry: dict,
    *,
    socks_port: int = 10899,
) -> dict:
    """Build a sing-box client JSON config for Hysteria2 from resolvedProxyConfigs."""
    address = resolved_entry.get("address")
    port = resolved_entry.get("port")
    to = resolved_entry.get("transportOptions") or {}
    so = resolved_entry.get("securityOptions") or {}
    auth = to.get("auth")
    require(isinstance(auth, str) and auth, "В подписке отсутствует auth для Hysteria2.")
    return {
        "log": {"level": "error"},
        "inbounds": [
            {
                "type": "socks",
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "listen_port": socks_port,
            }
        ],
        "outbounds": [
            {
                "type": "hysteria2",
                "tag": "hy2-out",
                "server": address,
                "server_port": port,
                "password": auth,
                "tls": {
                    "enabled": True,
                    "server_name": so.get("serverName") or address,
                    "insecure": False,
                    "alpn": ["h3"],
                },
            }
        ],
    }


_INSPECT_REMOTE_PY = r"""
import glob, json, os, re, subprocess

certs = []
seen = set()

def probe_cert(cert_path, key_path, source):
    if (cert_path, key_path) in seen:
        return
    if not (os.path.isfile(cert_path) and os.path.isfile(key_path)):
        return
    seen.add((cert_path, key_path))
    domains = []
    not_after = ""
    valid = False
    try:
        out = subprocess.check_output(
            ["openssl", "x509", "-in", cert_path, "-noout", "-enddate", "-subject", "-ext", "subjectAltName"],
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=5,
        )
        m_end = re.search(r"notAfter=(.+)", out)
        if m_end:
            not_after = m_end.group(1).strip()
        for m in re.finditer(r"DNS:([^,\s]+)", out):
            d = m.group(1).strip().lower()
            if d not in domains:
                domains.append(d)
        if not domains:
            m_cn = re.search(r"CN\s*=\s*([^,/\n]+)", out)
            if m_cn:
                domains.append(m_cn.group(1).strip().lower())
        rc = subprocess.call(
            ["openssl", "x509", "-in", cert_path, "-noout", "-checkend", "3600"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
        )
        valid = (rc == 0)
    except Exception:
        valid = False
    certs.append({
        "certificateFile": cert_path,
        "keyFile": key_path,
        "domains": domains,
        "notAfter": not_after,
        "valid": valid,
        "source": source,
    })

for d in sorted(glob.glob("/etc/letsencrypt/live/*")):
    fc = os.path.join(d, "fullchain.pem")
    pk = os.path.join(d, "privkey.pem")
    if os.path.isfile(fc) and os.path.isfile(pk):
        probe_cert(fc, pk, "letsencrypt")

nginx_file = None
nginx_server_name = ""
nginx_http2 = False
for path in sorted(glob.glob("/etc/nginx/sites-enabled/*") + glob.glob("/etc/nginx/conf.d/*.conf")):
    if not os.path.isfile(path):
        continue
    try:
        text = open(path, "r", encoding="utf-8", errors="replace").read()
    except OSError:
        continue
    if not re.search(r"(?m)^\s*listen\s+[^;]*443\b[^;]*\bssl\b", text):
        continue
    if nginx_file is None:
        nginx_file = os.path.realpath(path)
        if re.search(r"(?m)^\s*listen\s+[^;]*443\b[^;]*\bhttp2\b", text) or re.search(r"(?m)^\s*http2\s+on\s*;", text):
            nginx_http2 = True
        m_sn = re.search(r"(?m)^\s*server_name\s+([^;]+);", text)
        if m_sn:
            for tok in m_sn.group(1).split():
                if tok and tok != "_" and not tok.startswith("*"):
                    nginx_server_name = tok
                    break
    m_c = re.search(r"(?m)^\s*ssl_certificate\s+([^;\s]+);", text)
    m_k = re.search(r"(?m)^\s*ssl_certificate_key\s+([^;\s]+);", text)
    if m_c and m_k:
        probe_cert(m_c.group(1), m_k.group(1), "nginx")

ufw_status = "inactive"
try:
    out = subprocess.check_output(["ufw", "status"], stderr=subprocess.DEVNULL, text=True, timeout=5)
    if "Status: active" in out:
        ufw_status = "active"
except Exception:
    ufw_status = "unknown"

print(json.dumps({
    "certificates": certs,
    "nginxFile": nginx_file,
    "nginxServerName": nginx_server_name,
    "nginxHttp2": nginx_http2,
    "ufwStatus": ufw_status,
}))
"""


_PREFLIGHT_REMOTE_PY = r"""
import base64, glob, json, os, re, socket, ssl, subprocess, sys

cfg = json.loads(base64.b64decode(sys.argv[1]).decode("utf-8"))
port = int(cfg["port"])
fw_protos = cfg["fwProtos"]

if "tcp" in fw_protos or cfg["requiresNginx"]:
    out = subprocess.check_output(["ss", "-H", "-lnt", f"sport = :{port}"], text=True, timeout=5)
    if out.strip():
        sys.stderr.write(f"TCP-порт {port} уже занят на ноде.\n")
        sys.exit(11)
if "udp" in fw_protos:
    out = subprocess.check_output(["ss", "-H", "-lnu", f"sport = :{port}"], text=True, timeout=5)
    if out.strip():
        sys.stderr.write(f"UDP-порт {port} уже занят на ноде.\n")
        sys.exit(12)

egress_ip = subprocess.check_output(
    ["curl", "-4fsS", "--connect-timeout", "8", "--max-time", "12", cfg["probeUrl"]],
    text=True,
    timeout=15,
).strip()

ufw_status = "inactive"
ufw_rules_needed = []
try:
    ufw_out = subprocess.check_output(["ufw", "status"], stderr=subprocess.DEVNULL, text=True, timeout=5)
    if "Status: active" in ufw_out:
        ufw_status = "active"
        fw_port = 443 if cfg["requiresNginx"] else port
        for pr in fw_protos:
            pat = re.compile(rf"(?m)^{fw_port}/{pr}\b.*ALLOW\s+IN\b")
            pat_any = re.compile(rf"(?m)^{fw_port}\s+ALLOW\s+IN\b")
            if not pat.search(ufw_out) and not pat_any.search(ufw_out):
                ufw_rules_needed.append({"port": fw_port, "proto": pr})
except Exception:
    ufw_status = "unknown"

result = {
    "egressIp": egress_ip,
    "ufwStatus": ufw_status,
    "ufwRulesNeeded": ufw_rules_needed,
    "nginxFile": None,
    "nginxServerName": "",
    "nginxAction": "none",
    "certValid": None,
    "certNotAfter": "",
    "realityReachable": None,
    "generatedRealityPrivateKey": "",
    "hasSingBox": subprocess.call(["sh", "-c", "command -v sing-box >/dev/null 2>&1"]) == 0,
}

if cfg["requiresCert"]:
    cfile = cfg["certificateFile"]
    kfile = cfg["keyFile"]
    domain = cfg["domain"].lower()
    if not (os.path.isfile(cfile) and os.path.isfile(kfile)):
        sys.stderr.write("Файлы сертификата или ключа не найдены на ноде.\n")
        sys.exit(21)
    if subprocess.call(["docker", "exec", "remnanode", "test", "-r", cfile]) != 0 or \
       subprocess.call(["docker", "exec", "remnanode", "test", "-r", kfile]) != 0:
        sys.stderr.write("Сертификат или ключ недоступны внутри контейнера remnanode (проверьте volume-монтирование).\n")
        sys.exit(22)
    if subprocess.call(["openssl", "x509", "-in", cfile, "-noout", "-checkend", "3600"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) != 0:
        sys.stderr.write("TLS-сертификат истёк или истекает в ближайший час.\n")
        sys.exit(23)
    cert_pub = subprocess.check_output(["openssl", "x509", "-in", cfile, "-noout", "-pubkey"],
                                       stderr=subprocess.DEVNULL, text=True)
    key_pub = subprocess.check_output(["openssl", "pkey", "-in", kfile, "-pubout"],
                                      stderr=subprocess.DEVNULL, text=True)
    if cert_pub.strip() != key_pub.strip():
        sys.stderr.write("Приватный ключ не соответствует TLS-сертификату.\n")
        sys.exit(24)
    meta = subprocess.check_output(
        ["openssl", "x509", "-in", cfile, "-noout", "-enddate", "-subject", "-ext", "subjectAltName"],
        stderr=subprocess.DEVNULL, text=True
    )
    m_end = re.search(r"notAfter=(.+)", meta)
    result["certNotAfter"] = m_end.group(1).strip() if m_end else ""
    names = [m.group(1).strip().lower() for m in re.finditer(r"DNS:([^,\s]+)", meta)]
    if not names:
        m_cn = re.search(r"CN\s*=\s*([^,/\n]+)", meta)
        if m_cn:
            names.append(m_cn.group(1).strip().lower())
    def matches(pattern, host):
        if pattern == host:
            return True
        if pattern.startswith("*.") and host.endswith(pattern[1:]) and host.count(".") == pattern.count("."):
            return True
        return False
    if not any(matches(pat, domain) for pat in names):
        sys.stderr.write(f"Сертификат не подходит для домена {domain} (SAN/CN: {', '.join(names) or 'нет'}).\n")
        sys.exit(25)
    result["certValid"] = True

if cfg["requiresNginx"]:
    if subprocess.call(["systemctl", "is-active", "--quiet", "nginx"]) != 0:
        sys.stderr.write("Служба nginx не активна на ноде.\n")
        sys.exit(31)
    if subprocess.call(["nginx", "-t"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) != 0:
        sys.stderr.write("Проверка nginx -t завершилась с ошибкой.\n")
        sys.exit(32)
    candidates = sorted(glob.glob("/etc/nginx/sites-enabled/*") + glob.glob("/etc/nginx/conf.d/*.conf"))
    found_file = None
    server_name = ""
    http2_ok = False
    loc = cfg["locationPrefix"]
    reused = False
    for path in candidates:
        if not os.path.isfile(path):
            continue
        try:
            text = open(path, "r", encoding="utf-8", errors="replace").read()
        except OSError:
            continue
        if not re.search(r"(?m)^\s*listen\s+[^;]*443\b[^;]*\bssl\b", text):
            continue
        found_file = os.path.realpath(path)
        if re.search(r"(?m)^\s*listen\s+[^;]*443\b[^;]*\bhttp2\b", text) or re.search(r"(?m)^\s*http2\s+on\s*;", text):
            http2_ok = True
        m_sn = re.search(r"(?m)^\s*server_name\s+([^;]+);", text)
        if m_sn:
            for tok in m_sn.group(1).split():
                if tok and tok != "_" and not tok.startswith("*"):
                    server_name = tok
                    break
        if f"location {loc} {{" in text and f"127.0.0.1:{port}" in text:
            reused = True
        elif f"location {loc} {{" in text:
            sys.stderr.write(f"Путь location {loc} уже занят в {found_file}.\n")
            sys.exit(34)
        break
    if not found_file:
        sys.stderr.write("На ноде не найден активный HTTPS-сайт nginx (listen 443 ssl).\n")
        sys.exit(33)
    if cfg["templateId"] == "vless-grpc" and not http2_ok:
        sys.stderr.write("Для vless-grpc требуется HTTP/2 в HTTPS server-блоке nginx (listen 443 ssl http2 или http2 on;).\n")
        sys.exit(35)
    result["nginxFile"] = found_file
    result["nginxServerName"] = server_name
    result["nginxAction"] = "reuse_existing" if reused else "add_location"

if cfg["requiresReality"]:
    t_host, t_port_s = cfg["realityTarget"].rsplit(":", 1)
    t_port = int(t_port_s)
    sni = cfg["realitySni"] or t_host
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((t_host, t_port), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=sni) as ssock:
                _ = ssock.version()
        result["realityReachable"] = True
    except Exception as exc:
        sys.stderr.write(f"Reality target {t_host}:{t_port} (SNI {sni}) недоступен с ноды: {exc}\n")
        sys.exit(41)
    if cfg["needRealityKeygen"]:
        kout = subprocess.check_output(["docker", "exec", "remnanode", "/usr/local/bin/xray", "x25519"], text=True, timeout=10)
        m_pk = re.search(r"(?:Private\s*key|PrivateKey)\s*:\s*([A-Za-z0-9_+/-]+=*)", kout)
        if not m_pk:
            sys.stderr.write("Не удалось сгенерировать Reality ключ через xray x25519.\n")
            sys.exit(42)
        result["generatedRealityPrivateKey"] = m_pk.group(1).strip()

print(json.dumps(result))
"""


_NGINX_APPLY_REMOTE_PY = r"""
import base64, os, re, shutil, subprocess, sys

nginx_file = base64.b64decode(sys.argv[1]).decode("utf-8")
backup_path = base64.b64decode(sys.argv[2]).decode("utf-8")
block = base64.b64decode(sys.argv[3]).decode("utf-8")
op_id = sys.argv[4]

orig = open(nginx_file, "r", encoding="utf-8").read()
shutil.copy2(nginx_file, backup_path)
os.chmod(backup_path, 0o600)

marker = f"# BEGIN RWX-INBTPL {op_id}"
if marker not in orig:
    idx = 0
    n = len(orig)
    inserted = None
    while idx < n:
        m = re.search(r"(?m)^\s*server\s*\{", orig[idx:])
        if not m:
            break
        brace_open = idx + m.end() - 1
        depth = 0
        pos = brace_open
        end = -1
        while pos < n:
            ch = orig[pos]
            if ch == "#":
                nl = orig.find("\n", pos)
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
        body = orig[brace_open + 1 : end]
        if re.search(r"(?m)^\s*listen\s+[^;]*443\b[^;]*\bssl\b", body):
            pref = orig[:end]
            if pref and not pref.endswith("\n"):
                pref += "\n"
            inserted = pref + block + orig[end:]
            break
        idx = end + 1
    if inserted is None:
        sys.exit(2)
    with open(nginx_file, "w", encoding="utf-8") as f:
        f.write(inserted)

if subprocess.call(["nginx", "-t"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) != 0:
    shutil.copy2(backup_path, nginx_file)
    sys.exit(3)

if subprocess.call(["systemctl", "reload", "nginx"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) != 0:
    shutil.copy2(backup_path, nginx_file)
    subprocess.call(["systemctl", "reload", "nginx"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    sys.exit(4)
print(backup_path)
"""


_NGINX_REMOVE_REMOTE_PY = r"""
import base64, os, re, shutil, subprocess, sys

nginx_file = base64.b64decode(sys.argv[1]).decode("utf-8")
backup_path = base64.b64decode(sys.argv[2]).decode("utf-8")
op_id = sys.argv[3]

if not os.path.isfile(nginx_file):
    sys.exit(0)
orig = open(nginx_file, "r", encoding="utf-8").read()
pattern = re.compile(
    rf"(?ms)^[ \t]*# BEGIN RWX-INBTPL {re.escape(op_id)}\n.*?^[ \t]*# END RWX-INBTPL {re.escape(op_id)}\n?"
)
updated = pattern.sub("", orig)
if updated == orig:
    sys.exit(0)
shutil.copy2(nginx_file, backup_path)
os.chmod(backup_path, 0o600)
with open(nginx_file, "w", encoding="utf-8") as f:
    f.write(updated)
if subprocess.call(["nginx", "-t"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) != 0:
    shutil.copy2(backup_path, nginx_file)
    sys.exit(3)
subprocess.check_call(["systemctl", "reload", "nginx"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
"""


def _remote_inspect_node(remote) -> dict:
    script = "set -eu\npython3 - <<'PYEOF'\n" + _INSPECT_REMOTE_PY + "\nPYEOF\n"
    raw = remote.run(script, timeout=25)
    try:
        return json.loads(raw.splitlines()[-1])
    except (ValueError, IndexError):
        raise BridgeError("Не удалось разобрать результат инспекции ноды.") from None


def _remote_preflight(remote, spec: dict, location_prefix: str = "") -> dict:
    tpl = TEMPLATES[spec["templateId"]]
    payload_obj = {
        "templateId": spec["templateId"],
        "port": spec["port"],
        "fwProtos": list(tpl["fwProtos"]),
        "requiresCert": tpl["requiresCert"],
        "requiresReality": tpl["requiresReality"],
        "requiresNginx": tpl["requiresNginx"],
        "domain": spec["domain"],
        "certificateFile": spec["certificateFile"],
        "keyFile": spec["keyFile"],
        "realityTarget": spec["realityTarget"],
        "realitySni": spec["serverNames"][0] if spec["serverNames"] else "",
        "needRealityKeygen": bool(tpl["requiresReality"] and not spec["realityPrivateKey"]),
        "locationPrefix": location_prefix,
        "probeUrl": b.PROBE_URL,
    }
    p_b64 = base64.b64encode(json.dumps(payload_obj).encode()).decode("ascii")
    script = (
        "set -eu\n"
        '[ "$(id -u)" = 0 ]\n'
        "[ \"$(docker inspect -f '{{.State.Running}} {{.HostConfig.NetworkMode}}' remnanode)\" = 'true host' ]\n"
        "docker exec remnanode test -x /usr/local/bin/xray\n"
        "command -v python3 >/dev/null\n"
        f"python3 - {p_b64} <<'PYEOF'\n"
        + _PREFLIGHT_REMOTE_PY
        + "\nPYEOF\n"
    )
    raw = remote.run(script, timeout=40)
    try:
        info = json.loads(raw.splitlines()[-1])
    except (ValueError, IndexError):
        raise BridgeError("Не удалось разобрать ответ preflight-проверки ноды.") from None
    require(b.public_ip(info.get("egressIp", "")) is not None, "Не удалось определить публичный IP ноды.")
    return info


def _remote_apply_nginx(
    remote, nginx_file: str, op_id: str, template_id: str, location_prefix: str, port: int
) -> str:
    require(nginx_file.startswith("/etc/nginx/") and ".." not in nginx_file, "Недопустимый путь файла nginx.")
    require(ID.fullmatch(op_id), "Некорректный идентификатор операции.")
    block_b64 = base64.b64encode(
        render_nginx_location_block(op_id, template_id, location_prefix, port).encode()
    ).decode("ascii")
    file_b64 = base64.b64encode(nginx_file.encode()).decode("ascii")
    backup_path = f"/root/rwx-inbtpl-nginx-{op_id[:12]}-{_ts()}.conf"
    backup_b64 = base64.b64encode(backup_path.encode()).decode("ascii")
    script = (
        "set -eu\n"
        f"python3 - {file_b64} {backup_b64} {block_b64} {op_id} <<'PYEOF'\n"
        + _NGINX_APPLY_REMOTE_PY
        + "\nPYEOF\n"
    )
    return remote.run(script, timeout=30).splitlines()[-1].strip()


def _remote_remove_nginx(remote, nginx_file: str, op_id: str) -> None:
    require(nginx_file.startswith("/etc/nginx/") and ".." not in nginx_file, "Недопустимый путь файла nginx.")
    require(ID.fullmatch(op_id), "Некорректный идентификатор операции.")
    file_b64 = base64.b64encode(nginx_file.encode()).decode("ascii")
    backup_path = f"/root/rwx-inbtpl-nginx-rm-{op_id[:12]}-{_ts()}.conf"
    backup_b64 = base64.b64encode(backup_path.encode()).decode("ascii")
    script = (
        "set -eu\n"
        f"python3 - {file_b64} {backup_b64} {op_id} <<'PYEOF'\n"
        + _NGINX_REMOVE_REMOTE_PY
        + "\nPYEOF\n"
    )
    remote.run(script, timeout=30)


def _remote_open_ufw(remote, port: int, proto: str, comment: str) -> None:
    p = b.portnum(port)
    require(proto in ("tcp", "udp"), "Недопустимый протокол файрвола.")
    require(re.fullmatch(r"rwx-inbtpl-[a-f0-9]{12,32}", comment), "Некорректный комментарий UFW.")
    remote.run(f"ufw allow {p}/{proto} comment '{comment}' >/dev/null", timeout=20)


def _remote_close_ufw(remote, port: int, proto: str, comment: str) -> None:
    p = b.portnum(port)
    require(proto in ("tcp", "udp"), "Недопустимый протокол файрвола.")
    require(re.fullmatch(r"rwx-inbtpl-[a-f0-9]{12,32}", comment), "Некорректный комментарий UFW.")
    script = (
        "set -eu\n"
        "if command -v ufw >/dev/null 2>&1; then\n"
        "    while true; do\n"
        f"        num=$(ufw status numbered | awk '/# {comment}$/ {{ gsub(/[\\[\\]]/, \"\", $1); print $1; exit }}')\n"
        '        [ -n "$num" ] || break\n'
        '        ufw --force delete "$num" >/dev/null\n'
        "    done\n"
        "fi\n"
    )
    remote.run(script, timeout=20)


_PROBE_SECRET_KEYS = ("password", "id", "auth", "privateKey", "publicKey", "shortId", "mldsa65Verify")


def _redact_probe_text(text: str, entry: dict | None = None, limit: int = 1800) -> str:
    """Remove probe credentials from client output before it is stored or shown."""
    if not isinstance(text, str):
        text = str(text)
    secrets_found: list[str] = []

    def collect(obj) -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                if k in _PROBE_SECRET_KEYS and isinstance(v, str) and len(v) >= 4:
                    secrets_found.append(v)
                else:
                    collect(v)
        elif isinstance(obj, list):
            for v in obj:
                collect(v)

    if isinstance(entry, dict):
        collect(entry)
    for secret in sorted(set(secrets_found), key=len, reverse=True):
        text = text.replace(secret, "[redacted]")
    text = re.sub(
        r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}",
        "[uuid]",
        text,
    )
    text = re.sub(r"(?i)(password|passwd|auth|token|secret)([\"'=:\s]+)([^\s\"']+)", r"\1\2[redacted]", text)
    text = text.replace("\x00", "")
    if len(text) > limit:
        text = text[:limit] + "…"
    return text



def m_tpl_protos(spec: dict):
    return TEMPLATES[spec["templateId"]]["fwProtos"]


def _remote_wait_inbound_ready(remote, port: int, protos, timeout: int = 90) -> str:
    """Wait until the node is listening on the new inbound port. Bounded."""
    port = int(port)
    require(1 <= port <= 65535, "Некорректный порт инбаунда.")
    timeout = max(5, min(int(timeout), 120))
    want_tcp = "tcp" in tuple(protos)
    want_udp = "udp" in tuple(protos)
    checks = []
    if want_tcp or not want_udp:
        checks.append(f"ss -H -lnt 'sport = :{port}' 2>/dev/null | grep -q .")
    if want_udp:
        checks.append(f"ss -H -lnu 'sport = :{port}' 2>/dev/null | grep -q .")
    cond = " || ".join(checks) if len(checks) == 1 else " && ".join(f"( {c} )" for c in checks)
    script = (
        "set +e\n"
        f"end=$(( $(date +%s) + {timeout} ))\n"
        "while :; do\n"
        f"  if {cond}; then echo RWX_INBOUND_READY; exit 0; fi\n"
        "  now=$(date +%s)\n"
        '  if [ "$now" -ge "$end" ]; then echo RWX_INBOUND_NOT_READY; exit 0; fi\n'
        "  sleep 1\n"
        "done\n"
    )
    out = remote.run(script, timeout=timeout + 20)
    if "RWX_INBOUND_READY" in out.splitlines():
        return "ready"
    raise BridgeError(
        f"Нода не запустила инбаунд на порту {port} за {timeout} с."
    )


def _probe_entry_via_ipv4(entry: dict, ipv4: str) -> dict:
    """Point the client probe at the node IPv4, keeping TLS/Reality SNI and transport Host."""
    require(b.public_ip(ipv4) is not None, "Нет публичного IPv4 ноды для проверки клиента.")
    out = copy.deepcopy(entry)
    original = out.get("address")
    if not isinstance(original, str) or not original or original == ipv4:
        return out
    out["address"] = ipv4
    security = out.get("security") or "none"
    if security in ("tls", "reality"):
        so = out.get("securityOptions")
        if not isinstance(so, dict):
            so = {}
            out["securityOptions"] = so
        if not so.get("serverName"):
            so["serverName"] = original
    transport = out.get("transport")
    if transport in ("ws", "httpupgrade", "xhttp", "grpc"):
        to = out.get("transportOptions")
        if not isinstance(to, dict):
            to = {}
            out["transportOptions"] = to
        if transport == "grpc":
            if not to.get("authority"):
                to["authority"] = original
        elif not to.get("host"):
            to["host"] = original
    return out


def _remote_run_client_probe(
    remote,
    resolved_entry: dict,
    *,
    socks_port: int = 10899,
    prefer_singbox: bool = False,
    diagnostics: dict | None = None,
) -> str:
    """Run a real xray (or sing-box for hysteria2) client probe on the node."""
    if prefer_singbox and resolved_entry.get("protocol") == "hysteria":
        cfg = build_singbox_hysteria2_config(resolved_entry, socks_port=socks_port)
        b64 = base64.b64encode(json.dumps(cfg, separators=(",", ":")).encode()).decode("ascii")
        run_cmd = 'sing-box run -c "$cfg" >"$log" 2>&1 &'
        engine = "sing-box"
    else:
        ver_raw = remote.run("docker exec remnanode /usr/local/bin/xray version | head -1", timeout=10)
        m_ver = re.search(r"Xray\s+(\d+)\.", ver_raw)
        flat = bool(m_ver and int(m_ver.group(1)) >= 26)
        cfg = build_probe_config_from_resolved(resolved_entry, socks_port=socks_port, flat_outbounds=flat)
        b64 = base64.b64encode(json.dumps(cfg, separators=(",", ":")).encode()).decode("ascii")
        run_cmd = 'docker exec -i remnanode /usr/local/bin/xray run -c stdin: < "$cfg" >"$log" 2>&1 &'
        engine = "xray"

    script = (
        "set +e\n"
        "cfg=$(mktemp /tmp/rwx-inbtpl-probe-XXXXXX.json)\n"
        "log=$(mktemp /tmp/rwx-inbtpl-probe-XXXXXX.log)\n"
        "err=$(mktemp /tmp/rwx-inbtpl-probe-XXXXXX.err)\n"
        'chmod 600 "$cfg" "$log" "$err"\n'
        'pid=""\n'
        "cleanup() {\n"
        '    [ -n "$pid" ] && kill "$pid" 2>/dev/null || true\n'
        '    rm -f "$cfg" "$log" "$err"\n'
        "}\n"
        "trap cleanup EXIT\n"
        f"printf '%s' '{b64}' | base64 -d > \"$cfg\"\n"
        f"{run_cmd}\n"
        "pid=$!\n"
        "socks=0\n"
        "for i in 1 2 3 4 5 6 7 8 9 10; do\n"
        f"    if ss -H -lnt 'sport = :{socks_port}' | grep -q .; then socks=1; break; fi\n"
        "    sleep 0.5\n"
        "done\n"
        'if [ "$socks" != 1 ]; then\n'
        "    echo RWX_PROBE_FAIL socks-not-listening\n"
        '    echo "--- client ---"\n'
        '    tail -c 1500 "$log"\n'
        "    exit 0\n"
        "fi\n"
        f"out=$(curl -4sS --socks5-hostname 127.0.0.1:{socks_port} --connect-timeout 8 --max-time 15 {b.PROBE_URL} 2>\"$err\")\n"
        "rc=$?\n"
        'if [ "$rc" -eq 0 ] && [ -n "$out" ]; then\n'
        "    echo RWX_PROBE_OK\n"
        '    printf \'%s\\n\' "$out"\n'
        "    exit 0\n"
        "fi\n"
        'echo "RWX_PROBE_FAIL curl_rc=$rc"\n'
        'echo "--- curl ---"\n'
        'tail -c 800 "$err"\n'
        'echo "--- client ---"\n'
        'tail -c 1500 "$log"\n'
        "exit 0\n"
    )
    raw = remote.run(script, timeout=45)
    lines = raw.splitlines()
    marker = next((ln for ln in lines if ln.startswith("RWX_PROBE_")), "")
    detail = _redact_probe_text("\n".join(ln for ln in lines if not ln.startswith("RWX_PROBE_")), resolved_entry)
    if diagnostics is not None:
        diagnostics["engine"] = engine
        diagnostics["address"] = resolved_entry.get("address")
        diagnostics["port"] = resolved_entry.get("port")
        diagnostics["marker"] = marker
        diagnostics["output"] = detail
    if marker == "RWX_PROBE_OK":
        ip = ""
        for ln in lines:
            if ln.startswith("RWX_PROBE_"):
                continue
            if ln.strip():
                ip = ln.strip()
                break
        if b.public_ip(ip) is None:
            reason = "Проверка клиента не вернула публичный IP."
            if detail:
                reason += " " + detail
            raise BridgeError(reason)
        return ip
    reason = marker or "нет ответа проверки клиента"
    if detail:
        reason = reason + ": " + detail.replace("\n", " | ")
    raise BridgeError("Проверка клиента не удалась (" + _redact_probe_text(reason, resolved_entry, 900) + ").")



def _load_operations(directory: Path) -> list[tuple[Path, dict]]:
    out: list[tuple[Path, dict]] = []
    if not directory.exists():
        return out
    for p in sorted(directory.glob("*.json")):
        if p.name.startswith("plan-") or p.name.startswith("rmplan-"):
            continue
        raw = b.read_private(p)
        if not raw:
            continue
        try:
            data = json.loads(raw)
        except ValueError:
            continue
        if isinstance(data, dict) and ID.fullmatch(str(data.get("operationId", ""))):
            out.append((p, data))
    return out


def _pending_ops(directory: Path) -> list[dict]:
    rows = []
    for _, data in _load_operations(directory):
        if data.get("status") not in ("completed", "recovered", "removed"):
            rows.append(
                {
                    "operationId": data["operationId"],
                    "templateId": data.get("templateId", ""),
                    "status": data.get("status", "in_progress"),
                    "remark": data.get("remark", ""),
                    "tag": data.get("tag", ""),
                    "createdAt": data.get("createdAt"),
                }
            )
    return rows


def _managed_ops(directory: Path) -> list[dict]:
    rows = []
    for _, data in _load_operations(directory):
        if data.get("status") == "completed":
            rows.append(
                {
                    "operationId": data["operationId"],
                    "templateId": data.get("templateId", ""),
                    "remark": data.get("remark", ""),
                    "tag": data.get("tag", ""),
                    "hostUuid": data.get("hostUuid", ""),
                    "hostAddress": data.get("hostAddress", ""),
                    "hostPort": data.get("hostPort"),
                    "nodeNames": data.get("nodeNames", []),
                    "egressIp": data.get("egressIp"),
                    "createdAt": data.get("createdAt"),
                }
            )
    return rows


def _set_node_assignment(panel, node_uuid: str, profile_uuid: str, inbound_uuids) -> None:
    """Save active inbounds and verify them independently of the panel's ordering."""
    expected = sorted(b.ids(list(inbound_uuids)))
    panel.request(
        "POST",
        "nodes/bulk-actions/profile-modification",
        {
            "uuids": [b.uid(node_uuid)],
            "configProfile": {
                "activeConfigProfileUuid": profile_uuid,
                "activeInbounds": expected,
            },
        },
    )
    node = panel.node(node_uuid)
    require(node is not None, "Панель не сохранила назначение inbound.")
    actual = b.assignment(node)
    raw = node["configProfile"]["activeInbounds"]
    actual_ids = sorted(b.uid(r if isinstance(r, str) else r["uuid"]) for r in raw)
    require(
        actual["activeConfigProfileUuid"] == b.uid(profile_uuid) and actual_ids == expected,
        "Панель не сохранила назначение inbound.",
    )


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
                        new_active = sorted(x for x in cur["activeInbounds"] if x != item["inboundUuid"])
                        _set_node_assignment(panel, item["nodeUuid"], item["profileUuid"], new_active)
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
                _remote_remove_nginx(rem, item["nginxFile"], item["opId"])
            elif kind == "firewall":
                rem = remote_factory(item["nodeIp"], item.get("nodeAddress"))
                _remote_close_ufw(rem, item["port"], item["proto"], item["comment"])
        except Exception as exc:
            errors.append(f"{kind}: {exc}")
    return errors


def _probe_user_delete_ref(user: dict) -> str | None:
    """Panel lookup by username returns numeric id; uuid is only a fallback."""
    ident = user.get("id")
    if type(ident) is int and ident > 0:
        return str(ident)
    if isinstance(ident, str) and ident.isdigit() and int(ident) > 0:
        return ident
    uu = user.get("uuid")
    if isinstance(uu, str) and uu:
        try:
            return b.uid(uu)
        except Exception:
            return None
    return None


def _cleanup_probe_artifacts(panel, username: str, squad_uuid: str | None) -> list[str]:
    errors: list[str] = []
    try:
        u = panel.user(username)
        if u:
            ref = _probe_user_delete_ref(u)
            if not ref:
                errors.append(f"пользователь {username}: нет идентификатора для удаления")
            else:
                panel.request("DELETE", "users/" + ref, missing=True)
                if panel.user(username) is not None:
                    errors.append(f"пользователь {username} не удалён")
    except Exception as exc:
        errors.append(f"пользователь {username}: {exc}")
    if squad_uuid:
        try:
            panel.request("DELETE", "internal-squads/" + b.uid(squad_uuid), missing=True)
            if panel.squad(squad_uuid) is not None:
                errors.append(f"временный сквад {squad_uuid} не удалён")
        except Exception as exc:
            errors.append(f"временный сквад {squad_uuid}: {exc}")
    return errors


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

    profile_rows = [{"uuid": p["uuid"], "name": p.get("name", "")} for p in profiles[: b.MAX_PROFILES]]
    squad_rows = [{"uuid": s["uuid"], "name": s.get("name", "")} for s in squads[: b.MAX_SQUADS]]
    template_rows = [
        {
            "id": t["id"],
            "group": t["group"],
            "protocol": t["protocol"],
            "transport": t["transport"],
            "security": t["security"],
            "front": t["front"],
            "defaultPort": t["defaultPort"],
            "tagPrefix": t["tagPrefix"],
            "requiresCert": t["requiresCert"],
            "requiresReality": t["requiresReality"],
            "requiresNginx": t["requiresNginx"],
            "requiresPath": t["requiresPath"],
            "requiresGrpcService": t["requiresGrpcService"],
            "defaultAlpn": t["defaultAlpn"],
            "defaultFingerprint": t["defaultFingerprint"],
        }
        for t in TEMPLATES.values()
    ]

    return {
        "nodes": node_rows,
        "profiles": profile_rows,
        "squads": squad_rows,
        "templates": template_rows,
        "pendingOperations": _pending_ops(directory),
        "managedOperations": _managed_ops(directory),
    }


def inspect_node(panel, payload: dict, *, remote_factory=b.Remote) -> dict:
    require(isinstance(payload, dict), "Некорректные параметры инспекции ноды.")
    node_uuid = b.uid(payload.get("nodeUuid"))
    node = panel.node(node_uuid)
    require(node is not None, "Нода не найдена.")
    require(node.get("isConnected") and not node.get("isDisabled"), "Нода отключена или не в сети.")
    node_ip = b.resolve_node_address(node.get("address"))
    require(len(b.enrolled_targets(node_ip, node.get("address"))) == 1, "На ноде не настроен управляемый SSH-доступ.")
    rem = remote_factory(node_ip, node.get("address"))
    info = _remote_inspect_node(rem)
    info["nodeUuid"] = node_uuid
    info["nodeName"] = node.get("name", "")
    info["nodeAddress"] = node.get("address", "")
    return info


def _snapshot(
    panel,
    spec: dict,
    *,
    remote_factory=b.Remote,
    preflight_runner=None,
) -> dict:
    tpl = TEMPLATES[spec["templateId"]]
    profile = panel.profile(spec["profileUuid"])
    require(profile is not None, "Профиль конфигурации не найден.")

    cfg = b.profile_config(profile)
    existing_ports = b.existing_ports(cfg)
    require(
        spec["port"] not in existing_ports,
        f"Порт {spec['port']} уже используется другим инбаундом в этом профиле.",
    )

    all_profiles = panel.request("GET", "config-profiles")["configProfiles"]
    used_tags: set[str] = set()
    for p in all_profiles:
        for inb in (p.get("config") or {}).get("inbounds", []):
            if isinstance(inb, dict) and isinstance(inb.get("tag"), str):
                used_tags.add(inb["tag"])

    tag = spec["tag"] or suggest_tag(tpl["tagPrefix"], used_tags)
    require(tag not in used_tags, f"Тег инбаунда {tag} уже занят в одном из профилей.")

    squads = []
    for su in spec["squadUuids"]:
        sq = panel.squad(su)
        require(sq is not None, f"Сквад {su} не найден.")
        squads.append({"uuid": sq["uuid"], "name": sq.get("name", "")})

    loc_prefix = (
        location_prefix_for_template(spec["templateId"], spec["path"], spec["grpcServiceName"])
        if tpl["requiresNginx"]
        else ""
    )

    node_snaps = []
    generated_pk = ""
    for nu in spec["nodeUuids"]:
        node = panel.node(nu)
        require(node is not None, f"Нода {nu} не найдена.")
        require(node.get("isConnected") and not node.get("isDisabled"), f"Нода «{node.get('name', nu)}» отключена или не в сети.")
        assign = b.assignment(node)
        require(
            assign["activeConfigProfileUuid"] == spec["profileUuid"],
            f"Нода «{node.get('name', nu)}» привязана к другому профилю конфигурации.",
        )
        node_ip = b.resolve_node_address(node.get("address"))
        require(
            len(b.enrolled_targets(node_ip, node.get("address"))) == 1,
            f"На ноде «{node.get('name', nu)}» не настроен управляемый SSH-доступ.",
        )
        rem = remote_factory(node_ip, node.get("address"))
        pf = (
            preflight_runner(rem, spec, loc_prefix)
            if preflight_runner is not None
            else _remote_preflight(rem, spec, loc_prefix)
        )
        if not generated_pk and pf.get("generatedRealityPrivateKey"):
            generated_pk = pf["generatedRealityPrivateKey"]
        node_snaps.append(
            {
                "uuid": node["uuid"],
                "name": node.get("name", ""),
                "address": node.get("address", ""),
                "ip": node_ip,
                "egressIp": pf["egressIp"],
                "ufwStatus": pf.get("ufwStatus", "unknown"),
                "ufwRulesNeeded": pf.get("ufwRulesNeeded", []),
                "nginxFile": pf.get("nginxFile"),
                "nginxServerName": pf.get("nginxServerName", ""),
                "nginxAction": pf.get("nginxAction", "none"),
                "certValid": pf.get("certValid"),
                "certNotAfter": pf.get("certNotAfter", ""),
                "realityReachable": pf.get("realityReachable"),
                "hasSingBox": bool(pf.get("hasSingBox")),
            }
        )

    primary = node_snaps[0]
    if tpl["requiresNginx"]:
        host_address = spec["domain"] or primary["nginxServerName"]
        require(bool(host_address), "Не удалось определить домен для nginx TLS-фронта; укажите домен вручную.")
        host_port = 443
    elif tpl["requiresCert"]:
        host_address = spec["domain"]
        host_port = spec["port"]
    else:
        host_address = spec["domain"] or primary["address"]
        host_port = spec["port"]

    remark = spec["remark"] or f"{primary['name']} • {tag}"
    existing_hosts = panel.hosts()
    require(
        not any(h.get("remark") == remark for h in existing_hosts),
        f"Хост с названием «{remark}» уже существует.",
    )

    return {
        "profileUuid": profile["uuid"],
        "profileName": profile.get("name", ""),
        "tag": tag,
        "remark": remark,
        "hostAddress": host_address,
        "hostPort": host_port,
        "locationPrefix": loc_prefix,
        "nodes": node_snaps,
        "squads": squads,
        "generatedRealityPrivateKey": generated_pk,
    }


def plan(
    panel,
    payload: dict,
    directory: Path,
    *,
    remote_factory=b.Remote,
    preflight_runner=None,
) -> dict:
    require(
        not _pending_ops(directory),
        "Есть незавершённая операция шаблона инбаунда — сначала выполните recover.",
    )
    spec = validate_spec(payload)
    snap = _snapshot(
        panel,
        spec,
        remote_factory=remote_factory,
        preflight_runner=preflight_runner,
    )
    tpl = TEMPLATES[spec["templateId"]]

    plan_id = secrets.token_hex(16)
    expires = _now() + PLAN_TTL
    stored_spec = copy.deepcopy(spec)
    stored_spec["tag"] = snap["tag"]
    stored_spec["remark"] = snap["remark"]
    if tpl["requiresReality"] and not stored_spec["realityPrivateKey"] and snap["generatedRealityPrivateKey"]:
        stored_spec["realityPrivateKey"] = snap["generatedRealityPrivateKey"]

    plan_data = {
        "planId": plan_id,
        "expiresAt": expires,
        "spec": stored_spec,
        "snapshot": snap,
    }
    b.write_state(directory / f"plan-{plan_id}.json", plan_data)

    actions_preview = [
        "Создать резервную копию базы данных панели",
        f"Добавить инбаунд {snap['tag']} ({spec['templateId']}, {spec['listen']}:{spec['port']}) в профиль «{snap['profileName']}»",
        f"Включить инбаунд на нодах: {', '.join(n['name'] for n in snap['nodes'])}",
    ]
    for n in snap["nodes"]:
        for rule in n["ufwRulesNeeded"]:
            actions_preview.append(
                f"Открыть порт {rule['port']}/{rule['proto']} в UFW на ноде «{n['name']}»"
            )
        if n["nginxAction"] == "add_location":
            actions_preview.append(
                f"Добавить location {snap['locationPrefix']} в {n['nginxFile']} на ноде «{n['name']}» (с бэкапом и nginx -t)"
            )
        elif n["nginxAction"] == "reuse_existing":
            actions_preview.append(
                f"Использовать существующий location {snap['locationPrefix']} в {n['nginxFile']} на ноде «{n['name']}»"
            )
    actions_preview.extend(
        [
            f"Добавить инбаунд в сквады: {', '.join(s['name'] for s in snap['squads'])}",
            f"Создать хост «{snap['remark']}» ({snap['hostAddress']}:{snap['hostPort']})",
            f"Проверить подключение реальным клиентом по подписке (ожидаемый выходной IP: {snap['nodes'][0]['egressIp']})",
        ]
    )

    return {
        "planId": plan_id,
        "expiresAt": expires,
        "templateId": spec["templateId"],
        "tag": snap["tag"],
        "remark": snap["remark"],
        "port": spec["port"],
        "hostAddress": snap["hostAddress"],
        "hostPort": snap["hostPort"],
        "locationPrefix": snap["locationPrefix"],
        "nodes": [
            {
                "uuid": n["uuid"],
                "name": n["name"],
                "egressIp": n["egressIp"],
                "ufwStatus": n["ufwStatus"],
                "ufwRulesNeeded": n["ufwRulesNeeded"],
                "nginxAction": n["nginxAction"],
                "nginxFile": n["nginxFile"],
                "certValid": n["certValid"],
                "certNotAfter": n["certNotAfter"],
                "realityReachable": n["realityReachable"],
            }
            for n in snap["nodes"]
        ],
        "squads": snap["squads"],
        "actions": actions_preview,
    }


def apply(
    panel,
    payload: dict,
    directory: Path,
    *,
    remote_factory=b.Remote,
    preflight_runner=None,
    backup_create=None,
    probe_runner=None,
    nginx_applier=None,
    ufw_opener=None,
) -> dict:
    require(
        not _pending_ops(directory),
        "Есть незавершённая операция шаблона инбаунда — сначала выполните recover.",
    )
    plan_id = payload.get("planId") if isinstance(payload, dict) else None
    require(isinstance(plan_id, str) and ID.fullmatch(plan_id), "Некорректный идентификатор плана.")
    plan_path = directory / f"plan-{plan_id}.json"
    raw = b.read_private(plan_path)
    require(raw is not None, "План не найден или уже использован.")
    plan_data = json.loads(raw)
    plan_path.unlink(missing_ok=True)
    require(_now() <= int(plan_data.get("expiresAt", 0)), "Срок действия плана истёк — повторите проверку.")

    spec = plan_data["spec"]
    snap = _snapshot(
        panel,
        spec,
        remote_factory=remote_factory,
        preflight_runner=preflight_runner,
    )

    op_id = secrets.token_hex(16)
    journal_path = directory / f"{op_id}.json"
    journal_data: dict = {
        "operationId": op_id,
        "status": "in_progress",
        "createdAt": _now(),
        "templateId": spec["templateId"],
        "profileUuid": spec["profileUuid"],
        "nodeUuids": [n["uuid"] for n in snap["nodes"]],
        "nodeNames": [n["name"] for n in snap["nodes"]],
        "tag": snap["tag"],
        "remark": snap["remark"],
        "port": spec["port"],
        "hostAddress": snap["hostAddress"],
        "hostPort": snap["hostPort"],
        "locationPrefix": snap["locationPrefix"],
        "squadUuids": spec["squadUuids"],
        "undo": [],
    }
    b.write_state(journal_path, journal_data)

    probe_username = f"rwx_inbtpl_{op_id[:12]}"
    probe_squad_uuid: str | None = None
    apply_result = None
    apply_error = None
    cleanup_errors: list[str] = []

    try:
        if backup_create is not None:
            backup = backup_create()
        else:
            backup = ops_backup_checker.dispatch("backup.create", {})
        if isinstance(backup, dict) and "pgRestoreList" in backup:
            require(
                backup.get("status") == "ok" and backup.get("pgRestoreList") is True,
                "Резервная копия БД не прошла проверку; изменений нет.",
            )
            journal_data["backupId"] = (backup.get("backup") or {}).get("id")
            b.write_state(journal_path, journal_data)

        profile = panel.profile(spec["profileUuid"])
        require(profile is not None, "Профиль конфигурации не найден.")
        old_inb_uuids = {i["uuid"] for i in profile.get("inbounds", []) if isinstance(i, dict) and i.get("uuid")}
        cfg = copy.deepcopy(b.profile_config(profile))
        inbound_obj = build_inbound_json(spec, snap["tag"], snap["generatedRealityPrivateKey"])
        cfg["inbounds"].append(inbound_obj)
        panel.request("PATCH", "config-profiles", {"uuid": profile["uuid"], "config": cfg})
        journal_data["undo"].append(
            {"kind": "profile_inbound", "profileUuid": spec["profileUuid"], "tag": snap["tag"]}
        )
        b.write_state(journal_path, journal_data)

        updated_profile = panel.profile(spec["profileUuid"])
        new_inb_uuid = None
        for inb in (updated_profile or {}).get("inbounds", []):
            if inb.get("tag") == snap["tag"] and inb.get("uuid") not in old_inb_uuids:
                new_inb_uuid = b.uid(inb["uuid"])
                break
        require(new_inb_uuid is not None, "Не удалось получить UUID созданного инбаунда.")
        journal_data["inboundUuid"] = new_inb_uuid
        b.write_state(journal_path, journal_data)

        for n in snap["nodes"]:
            node_obj = panel.node(n["uuid"])
            require(node_obj is not None, f"Нода {n['name']} не найдена.")
            assign = b.assignment(node_obj)
            if new_inb_uuid not in assign["activeInbounds"]:
                # Journal first so rollback also covers a failure after the panel saved the change.
                journal_data["undo"].append(
                    {
                        "kind": "node_assignment",
                        "nodeUuid": n["uuid"],
                        "profileUuid": spec["profileUuid"],
                        "inboundUuid": new_inb_uuid,
                    }
                )
                b.write_state(journal_path, journal_data)
                _set_node_assignment(
                    panel,
                    n["uuid"],
                    spec["profileUuid"],
                    sorted(assign["activeInbounds"] + [new_inb_uuid]),
                )

            rem = remote_factory(n["ip"], n["address"])

            for rule in n["ufwRulesNeeded"]:
                comment = f"rwx-inbtpl-{op_id[:16]}"
                if ufw_opener is not None:
                    ufw_opener(rem, rule["port"], rule["proto"], comment)
                else:
                    _remote_open_ufw(rem, rule["port"], rule["proto"], comment)
                journal_data["undo"].append(
                    {
                        "kind": "firewall",
                        "nodeIp": n["ip"],
                        "nodeAddress": n["address"],
                        "port": rule["port"],
                        "proto": rule["proto"],
                        "comment": comment,
                    }
                )
                b.write_state(journal_path, journal_data)

            if n["nginxAction"] == "add_location":
                if nginx_applier is not None:
                    bk = nginx_applier(
                        rem, n["nginxFile"], op_id, spec["templateId"], snap["locationPrefix"], spec["port"]
                    )
                else:
                    bk = _remote_apply_nginx(
                        rem, n["nginxFile"], op_id, spec["templateId"], snap["locationPrefix"], spec["port"]
                    )
                journal_data["undo"].append(
                    {
                        "kind": "nginx_location",
                        "nodeIp": n["ip"],
                        "nodeAddress": n["address"],
                        "nginxFile": n["nginxFile"],
                        "opId": op_id,
                        "backupPath": bk,
                    }
                )
                b.write_state(journal_path, journal_data)

        ready_rows = []
        for n in snap["nodes"]:
            rem_ready = remote_factory(n["ip"], n["address"])
            _remote_wait_inbound_ready(rem_ready, spec["port"], m_tpl_protos(spec))
            ready_rows.append({"node": n["name"], "port": spec["port"], "status": "ready"})
        journal_data["inboundReady"] = ready_rows
        b.write_state(journal_path, journal_data)

        probe_sq = panel.request(
            "POST",
            "internal-squads",
            {"name": f"RWX probe {op_id[:12]}", "inbounds": [new_inb_uuid]},
        )
        probe_squad_uuid = b.uid(probe_sq["uuid"])

        hidden_remark = f"RWX probe host {op_id[:12]}"
        host_body = build_host_body(
            spec,
            inbound_uuid=new_inb_uuid,
            remark=hidden_remark,
            host_address=snap["hostAddress"],
            host_port=snap["hostPort"],
            node_uuids=[n["uuid"] for n in snap["nodes"]],
            squad_uuids=[probe_squad_uuid],
            is_disabled=True,
            is_hidden=True,
        )
        created_host = panel.request("POST", "hosts", host_body)
        host_uuid = b.uid(created_host["uuid"])
        journal_data["hostUuid"] = host_uuid
        journal_data["undo"].append({"kind": "host", "uuid": host_uuid})
        b.write_state(journal_path, journal_data)

        expire_iso = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=15)).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
        probe_user = panel.request(
            "POST",
            "users",
            {
                "username": probe_username,
                "status": "ACTIVE",
                "expireAt": expire_iso,
                "trafficLimitBytes": 10485760,
                "activeInternalSquads": [probe_squad_uuid],
                "description": f"RWX inbound template probe {op_id[:12]}",
            },
        )
        short_uuid = probe_user.get("shortUuid")
        require(
            isinstance(short_uuid, str) and re.fullmatch(r"[A-Za-z0-9_-]{6,128}", short_uuid),
            "Некорректный shortUuid тестовой подписки.",
        )

        primary = snap["nodes"][0]
        primary_rem = remote_factory(primary["ip"], primary["address"])
        egress_ip = None

        def _run_verify() -> None:
            nonlocal egress_ip
            raw_sub = panel.request(
                "GET", f"subscriptions/by-short-uuid/{short_uuid}/raw?withDisabledHosts=true"
            )
            proxies = raw_sub.get("resolvedProxyConfigs", [])
            matched = [p for p in proxies if (p.get("metadata") or {}).get("uuid") == host_uuid]
            require(len(matched) == 1, "Тестовая подписка не содержит ровно один новый хост.")
            entry = _probe_entry_via_ipv4(matched[0], primary["ip"])
            probe_diag: dict = {
                "subscriptionAddress": matched[0].get("address"),
                "probeAddress": entry.get("address"),
                "attempts": [],
            }
            journal_data["probe"] = probe_diag
            b.write_state(journal_path, journal_data)
            if probe_runner is not None:
                got_ip = probe_runner(primary_rem, entry, primary["egressIp"])
            else:
                try:
                    got_ip = _remote_run_client_probe(
                        primary_rem, entry, socks_port=10899, prefer_singbox=False, diagnostics=probe_diag
                    )
                except Exception as probe_exc:
                    probe_diag["attempts"].append(
                        {
                            "engine": probe_diag.get("engine"),
                            "marker": probe_diag.get("marker"),
                            "output": probe_diag.get("output"),
                            "error": _redact_probe_text(str(probe_exc), entry),
                        }
                    )
                    b.write_state(journal_path, journal_data)
                    if spec["templateId"] == "hysteria2" and primary.get("hasSingBox"):
                        got_ip = _remote_run_client_probe(
                            primary_rem, entry, socks_port=10899, prefer_singbox=True, diagnostics=probe_diag
                        )
                    else:
                        raise
            probe_diag["resultIp"] = got_ip
            b.write_state(journal_path, journal_data)
            require(
                got_ip == primary["egressIp"],
                f"Выходной IP клиента ({got_ip}) не совпал с IP ноды ({primary['egressIp']}).",
            )
            egress_ip = got_ip

        last_probe_error = {"text": ""}
        _orig_verify = _run_verify

        def _run_verify_capture() -> None:
            try:
                _orig_verify()
            except Exception as exc:
                last_probe_error["text"] = _redact_probe_text(str(exc), None, 900)
                raise

        try:
            b.wait_probe(_run_verify_capture, f"Реальный клиент ({spec['templateId']}) не подтвердил выход через ноду.")
        except BridgeError as exc:
            detail = last_probe_error["text"]
            if detail and detail not in str(exc):
                raise BridgeError(f"{exc} Причина: {detail}") from None
            raise

        for su in spec["squadUuids"]:
            sq = panel.squad(su)
            require(sq is not None, f"Сквад {su} не найден.")
            cur_inbs = [x["uuid"] if isinstance(x, dict) else x for x in sq.get("inbounds", [])]
            if new_inb_uuid not in cur_inbs:
                panel.request(
                    "PATCH",
                    "internal-squads",
                    {"uuid": sq["uuid"], "name": sq["name"], "inbounds": cur_inbs + [new_inb_uuid]},
                )
                journal_data["undo"].append(
                    {"kind": "squad_inbound", "squadUuid": sq["uuid"], "inboundUuid": new_inb_uuid}
                )
                b.write_state(journal_path, journal_data)

        panel.request(
            "PATCH",
            "hosts",
            {
                "uuid": host_uuid,
                "remark": snap["remark"],
                "isDisabled": False,
                "isHidden": False,
                "internalSquads": {"mode": "ALLOW_ONLY", "squads": spec["squadUuids"]},
            },
        )

        journal_data["status"] = "completed"
        journal_data["egressIp"] = egress_ip
        journal_data["verified"] = True
        b.write_state(journal_path, journal_data)

        apply_result = {
            "operationId": op_id,
            "status": "completed",
            "templateId": spec["templateId"],
            "remark": snap["remark"],
            "tag": snap["tag"],
            "hostUuid": host_uuid,
            "inboundUuid": new_inb_uuid,
            "hostAddress": snap["hostAddress"],
            "hostPort": snap["hostPort"],
            "egressIp": egress_ip,
            "verified": True,
        }
    except Exception as exc:
        apply_error = exc
        rollback_errors = _undo_items(panel, journal_data, remote_factory=remote_factory)
        journal_data["status"] = "recovered" if not rollback_errors else "rollback_failed"
        journal_data["lastError"] = str(exc)[:300]
        if rollback_errors:
            journal_data["rollbackErrors"] = rollback_errors
        b.write_state(journal_path, journal_data)
        if rollback_errors:
            apply_error = BridgeError(
                "Применение не завершилось, автооткат выполнен частично — запустите recover."
            )
        elif isinstance(exc, BridgeError):
            apply_error = exc
        else:
            apply_error = BridgeError("Ошибка применения шаблона инбаунда; все изменения откачены.")
    finally:
        cleanup_errors = _cleanup_probe_artifacts(panel, probe_username, probe_squad_uuid)
        if cleanup_errors:
            journal_data["cleanupErrors"] = cleanup_errors
            b.write_state(journal_path, journal_data)

    if cleanup_errors:
        if apply_error is not None:
            raise BridgeError(
                str(apply_error) + " Очистка тестовых артефактов не удалась: " + "; ".join(cleanup_errors)
            ) from None
        raise BridgeError(
            "Шаблон применён, но очистка тестовых артефактов не удалась: " + "; ".join(cleanup_errors)
        )
    if apply_error is not None:
        raise apply_error
    return apply_result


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
    require(
        data.get("status") not in ("completed", "recovered", "removed"),
        "Операция не требует восстановления.",
    )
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
    require(data.get("status") == "completed", "Можно удалить только завершённую операцию шаблона инбаунда.")

    items = []
    if data.get("hostUuid") and panel.host(data["hostUuid"]) is not None:
        items.append(f"Удалить хост «{data.get('remark', '')}»")
    items.append(f"Отвязать инбаунд {data.get('tag', '')} от сквадов и нод")
    items.append(f"Удалить инбаунд {data.get('tag', '')} из профиля")
    for u in data.get("undo", []):
        if u.get("kind") == "nginx_location":
            items.append(f"Удалить блок location из {u.get('nginxFile', '')} и перезагрузить nginx")
        elif u.get("kind") == "firewall":
            items.append(f"Удалить правило UFW {u.get('port')}/{u.get('proto')} ({u.get('comment')})")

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
        "templateId": data.get("templateId", ""),
        "remark": data.get("remark", ""),
        "tag": data.get("tag", ""),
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
    require(not errors, "Не удалось полностью удалить шаблон инбаунда: " + "; ".join(errors[:3]))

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
    preflight_runner=None,
    backup_create=None,
    probe_runner=None,
    nginx_applier=None,
    ufw_opener=None,
):
    if action not in SUPPORTED:
        raise ValueError("Unsupported inboundtemplate action")
    d = Path(directory) if directory is not None else STATE_DIR
    d.mkdir(mode=0o700, parents=True, exist_ok=True)
    if action == "inboundtemplate.status":
        return status(d)
    panel = (panel_factory or b.Panel)()
    rf = remote_factory or b.Remote
    p = payload if isinstance(payload, dict) else {}
    if action == "inboundtemplate.catalog":
        return catalog(panel, d)
    if action == "inboundtemplate.inspect":
        return inspect_node(panel, p, remote_factory=rf)
    if action == "inboundtemplate.plan":
        return plan(panel, p, d, remote_factory=rf, preflight_runner=preflight_runner)
    if action == "inboundtemplate.apply":
        return apply(
            panel,
            p,
            d,
            remote_factory=rf,
            preflight_runner=preflight_runner,
            backup_create=backup_create,
            probe_runner=probe_runner,
            nginx_applier=nginx_applier,
            ufw_opener=ufw_opener,
        )
    if action == "inboundtemplate.recover":
        return recover(panel, p, d, remote_factory=rf)
    if action == "inboundtemplate.remove.plan":
        return remove_plan(panel, p, d)
    if action == "inboundtemplate.remove.apply":
        return remove_apply(panel, p, d, remote_factory=rf, backup_create=backup_create)
    raise ValueError("Unsupported inboundtemplate action")
