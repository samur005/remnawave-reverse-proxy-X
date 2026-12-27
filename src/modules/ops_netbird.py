"""Read-only NetBird diagnostics for the Remnawave X maintenance daemon.

Registration and changing a node management address are deliberately delegated
to the existing rr interactive workflow. This module never executes SSH,
NetBird up/down, changes firewall/routing rules, or calls a mutating API.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import http.client
import ipaddress
import json
from pathlib import Path
import re
import shutil
import stat
import subprocess
from uuid import UUID

RR_DIR = Path("/usr/local/remnawave_reverse")
PANEL_DIR = Path("/opt/remnawave")
TUN_DEVICE = Path("/dev/net/tun")
SUPPORTED = {"netbird.status", "netbird.check", "netbird.join", "netbird.migrate"}
DEFAULT_OVERLAY = ipaddress.ip_network("100.64.0.0/10")
MAX_BYTES = 1024 * 1024
MAX_JOURNALS = 128
MAX_NODES = 128
MAX_CHECK_NODES = 12
DEFAULT_PORT = 2222
UNFINISHED = {
    "planned", "nb_up", "wt0_rule", "path_failed", "path_ok", "alias",
    "patched", "connected", "dns_blocked", "install_failed", "nb_up_failed",
    "alias_failed", "rollback_failed",
}


def _run(args: list[str], timeout: float = 6) -> str | None:
    try:
        p = subprocess.run(
            args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, timeout=timeout, check=False,
        )
        if p.returncode != 0 or len(p.stdout) > MAX_BYTES:
            return None
        return p.stdout.decode("utf-8", "replace")
    except (OSError, subprocess.SubprocessError):
        return None


def _read_file(path: Path, limit: int = MAX_BYTES) -> bytes | None:
    # RR journals may contain secret-bearing free text; only fixed root paths
    # are used, and only explicitly enumerated safe fields are ever returned.
    try:
        st = path.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_size > limit:
            return None
        with path.open("rb") as f:
            data = f.read(limit + 1)
        return data if len(data) <= limit else None
    except OSError:
        return None


def _json_text(data: str | bytes | None) -> dict:
    try:
        parsed = json.loads(data or "")
        return parsed if isinstance(parsed, dict) else {}
    except (ValueError, TypeError, RecursionError):
        return {}


def _clean(value: object, max_len: int = 128) -> str | None:
    if not isinstance(value, str):
        return None
    return "".join(c for c in value[:max_len] if c.isprintable()).strip() or None


def _uuid(value: object) -> str | None:
    if not isinstance(value, str) or len(value) != 36:
        return None
    try:
        return str(UUID(value))
    except ValueError:
        return None


def _port(value: object) -> int | None:
    if isinstance(value, str) and value.isascii() and value.isdecimal() and len(value) <= 5:
        value = int(value)
    return value if type(value) is int and 1 <= value <= 65535 else None


def _host(value: object) -> str | None:
    if not isinstance(value, str) or not value or len(value) > 253:
        return None
    try:
        addr = ipaddress.ip_address(value)
        if addr.version == 6 and (addr.scope_id or addr.ipv4_mapped):
            return None
        if addr.is_unspecified or addr.is_loopback or addr.is_multicast or addr.is_link_local:
            return None
        return str(addr)
    except ValueError:
        pass
    if not value.isascii():
        return None
    host = value.rstrip(".").lower()
    if "." not in host or host.endswith(".localhost") or host == "localhost":
        return None
    if re.fullmatch(r"[0-9.]+", host):
        return None
    if any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
           for label in host.split(".")):
        return None
    return host


def _prefix(value: object) -> ipaddress.IPv4Network | None:
    if not isinstance(value, str):
        return None
    try:
        net = ipaddress.ip_network(value, strict=False)
        return net if isinstance(net, ipaddress.IPv4Network) and net.prefixlen >= 8 else None
    except ValueError:
        return None


def _in_prefix(value: str | None, prefix: ipaddress.IPv4Network) -> bool:
    try:
        return value is not None and ipaddress.ip_address(value) in prefix
    except ValueError:
        return False


def _local_interface() -> tuple[str | None, str | None]:
    raw = _run(["ip", "-j", "-4", "addr", "show", "dev", "wt0"])
    try:
        for iface in json.loads(raw or "[]"):
            for addr in iface.get("addr_info", []):
                if addr.get("family") == "inet":
                    ip = ipaddress.IPv4Address(addr["local"])
                    prefixlen = addr["prefixlen"]
                    if type(prefixlen) is not int:
                        continue
                    network = ipaddress.IPv4Network((ip, prefixlen), strict=False)
                    return (str(ip), str(network))
    except (ValueError, TypeError, KeyError, AttributeError):
        pass
    return None, None


def _connected(obj: object) -> bool | None:
    return obj.get("connected") if isinstance(obj, dict) and type(obj.get("connected")) is bool else None


def _number(value: object) -> int:
    return value if type(value) is int and 0 <= value <= 1_000_000 else 0


def _peer_summary(data: dict) -> dict:
    peers = data.get("peers")
    peers = peers if isinstance(peers, dict) else {}
    details = peers.get("details")
    details = details if isinstance(details, list) else []
    connected = direct = relayed = unknown = 0
    for peer in details[:MAX_NODES * 16]:
        if not isinstance(peer, dict) or str(peer.get("status", "")).lower() != "connected":
            continue
        connected += 1
        typ = str(peer.get("connectionType", "")).lower()
        if typ in ("p2p", "direct"):
            direct += 1
        elif typ in ("relayed", "relay"):
            relayed += 1
        else:
            unknown += 1
    total_connected = max(connected, _number(peers.get("connected")))
    total = max(total_connected, len(details), _number(peers.get("total")))
    unknown += total_connected - connected
    return {"connected": total_connected, "total": total, "direct": direct,
            "relayed": relayed, "unknown": unknown}


def _api_nodes() -> list[dict] | None:
    # Identical local endpoint/headers to rr. No redirects, proxies, write
    # method or exposure of the API token, even in exceptions/logs/argv.
    token_bytes = _read_file(RR_DIR / "token", 8192)
    if token_bytes is None:
        token_bytes = _read_file(PANEL_DIR / "token", 8192)
    if not token_bytes:
        return None
    try:
        token = token_bytes.decode("ascii").strip()
        if not re.fullmatch(r"[A-Za-z0-9_.\-]+", token):
            return None
    except UnicodeError:
        return None
    conn = http.client.HTTPConnection("127.0.0.1", 3000, timeout=4)
    try:
        conn.request("GET", "/api/nodes", headers={
            "Authorization": "Bearer " + token,
            "X-Forwarded-For": "127.0.0.1",
            "X-Forwarded-Proto": "https",
            "X-Remnawave-Client-Type": "browser",
        })
        result = conn.getresponse()
        if result.status != 200:
            return None
        body = result.read(MAX_BYTES + 1)
        if len(body) > MAX_BYTES:
            return None
        response = _json_text(body).get("response")
        if not isinstance(response, list):
            return None
        return response
    except (OSError, ValueError, http.client.HTTPException):
        return None
    finally:
        conn.close()


def _journals() -> dict[str, dict]:
    records = {}
    directory = RR_DIR / "netbird/nodes"
    try:
        candidates = sorted(directory.glob("*.json"))[:MAX_JOURNALS]
    except OSError:
        return records
    for candidate in candidates:
        key = _uuid(candidate.stem)
        if not key:
            continue
        record = _json_text(_read_file(candidate, 128 * 1024))
        if _uuid(record.get("uuid")) == key:
            records[key] = record
    return records


def _rr_files(directory: Path):
    try:
        return sorted(directory.iterdir())[:MAX_JOURNALS]
    except OSError:
        return []


def _bridge_blocks(uuid: str, address: str | None, name: str | None) -> bool:
    needles = [n.encode("utf-8") for n in (uuid, address, name) if n]
    for path in _rr_files(RR_DIR / "server-routing"):
        raw = _read_file(path, 256 * 1024)
        if raw and any(n in raw for n in needles):
            return True
    return False


def _plugins_block(prefix: ipaddress.IPv4Network) -> bool:
    for name in ("egress-preset.state", "ingress-preset.state"):
        raw = _read_file(RR_DIR / name, 256 * 1024)
        if not raw:
            continue
        for line in raw.decode("utf-8", "replace").splitlines():
            if "\t" not in line:
                continue
            try:
                entry = ipaddress.ip_network(line.split("\t", 1)[1].strip(), strict=False)
            except ValueError:
                continue
            if entry.version == 4 and entry.overlaps(prefix):
                return True
    return False


def _node_info(item: dict, record: dict, prefix: ipaddress.IPv4Network,
               local: str | None, plugin_blocked: bool, api_known: bool) -> dict:
    uuid = _uuid(item.get("uuid"))
    assert uuid
    address = _host(item.get("address"))
    name = _clean(item.get("name")) or uuid
    port = _port(item.get("port", DEFAULT_PORT))
    overlay = address if _in_prefix(address, prefix) else _host(record.get("overlay"))
    if not (_in_prefix(overlay, prefix) or _in_prefix(overlay, DEFAULT_OVERLAY)):
        overlay = None
    pub = (address if address and not _in_prefix(address, prefix)
           and not _in_prefix(address, DEFAULT_OVERLAY)
           else _host(record.get("public_host")) or _host(record.get("old_address")))
    if _in_prefix(pub, prefix) or _in_prefix(pub, DEFAULT_OVERLAY):
        pub = None
    state = _clean(record.get("state"), 64)
    # Journal state is an enum, not arbitrary notes. Keep a generic marker
    # rather than returning unknown free text.
    if state is not None and state not in UNFINISHED and state not in (
        "imported", "rolled_back", "done"
    ) and not re.fullmatch(r"aborted_at_[a-z_]{1,40}", state):
        state = "unknown"
    blockers = []
    proxy = item.get("proxyUrl")
    if not api_known:
        blockers.append("Нет подтверждения ноды в текущем API панели.")
    if not address or not port:
        blockers.append("Адрес или порт ноды отсутствует либо некорректен.")
    if address and address in (local, "172.30.0.1"):
        blockers.append("Локальная нода панели не переводится в NetBird.")
    if isinstance(proxy, str) and proxy.strip():
        blockers.append("Нода использует API-прокси: прямой перевод не поддержан.")
    if address and (_in_prefix(address, prefix) or _in_prefix(address, DEFAULT_OVERLAY)):
        blockers.append("Адрес управления уже находится в диапазоне NetBird.")
    if state and (state in UNFINISHED or state.startswith("aborted_at_")):
        blockers.append("Есть незавершённый журнал: в rr требуется продолжение или откат.")
    if _bridge_blocks(uuid, address, name):
        blockers.append("Нода упоминается в серверном роутинге/мосте.")
    if plugin_blocked:
        blockers.append("Правила Ingress/Egress пересекаются с подсетью NetBird.")
    return {"uuid": uuid, "name": name, "address": address, "port": port,
            "overlayAddress": overlay, "publicAddress": pub,
            "connected": item.get("isConnected") if type(item.get("isConnected")) is bool else None,
            "registeredState": state, "blockers": blockers,
            "_probeAllowed": api_known and bool(address) and bool(port) and not bool(proxy)
                and address not in (local, "172.30.0.1")}


def _status() -> dict:
    installed = shutil.which("netbird") is not None
    version = None
    data = {}
    warnings = []
    if installed:
        raw = _run(["netbird", "version"])
        match = re.search(r"(?<![\w.])v?(\d+\.\d+(?:\.\d+)?(?:[-+][\w.-]{1,40})?)(?![\w.])", raw or "")
        version = match.group(1) if match else None
        data = _json_text(_run(["netbird", "status", "--json"], 8))
        if not data:
            warnings.append("Состояние клиента NetBird не получено.")
    else:
        warnings.append("NetBird не установлен на сервере панели.")
    address, cidr = _local_interface() if installed else (None, None)
    state = _json_text(_read_file(RR_DIR / "netbird/netbird.json", 128 * 1024))
    prefix = _prefix(cidr) or _prefix(state.get("network_cidr")) or DEFAULT_OVERLAY
    stored_overlay = _host(state.get("panel_overlay"))
    if stored_overlay and stored_overlay != address:
        warnings.append("Текущий адрес интерфейса отличается от сохранённого адреса панели.")
    mode = state.get("mode") if state.get("mode") in ("api", "basic") else "unknown"
    records = _journals()
    live = _api_nodes()
    live_known = live is not None
    if live is None:
        warnings.append("Нет ответа API панели; журнал не заменяет живой список нод.")
    plugin_blocked = _plugins_block(prefix)
    nodes = []
    seen = set()
    truncated = False
    for item in live or []:
        if not isinstance(item, dict):
            continue
        uuid = _uuid(item.get("uuid"))
        if not uuid or uuid in seen:
            continue
        if len(nodes) >= MAX_NODES:
            truncated = True
            break
        seen.add(uuid)
        nodes.append(_node_info(item, records.get(uuid, {}), prefix, address, plugin_blocked, True))
    for uuid, record in records.items():
        if uuid in seen:
            continue
        if len(nodes) >= MAX_NODES:
            truncated = True
            break
        item = {"uuid": uuid, "name": record.get("name"), "address": record.get("address"),
                "port": record.get("port", DEFAULT_PORT)}
        nodes.append(_node_info(item, record, prefix, address, plugin_blocked, False))
    return {"installed": installed, "version": version,
            "managementConnected": _connected(data.get("management")),
            "signalConnected": _connected(data.get("signal")),
            "overlayAddress": address, "overlayCidr": cidr, "mode": mode,
            "peerSummary": _peer_summary(data), "nodesAvailable": live_known,
            "nodes": nodes, "truncated": truncated, "warnings": warnings}


# This fixed program runs *inside* the existing backend container to exercise
# its actual DNS and network namespace; the UI cannot provide a host, port,
# command or executable. DNS answers to special/loopback/metadata addresses
# are rejected, and the chosen resolved IP is pinned to avoid re-resolution.
# TLS observes the peer certificate only (no secrets and no authentication);
# it is diagnostic, not proof that the authenticated Remnawave RPC works.
_PROBE_JS = r"""
const net = require('node:net'), tls = require('node:tls'), dns = require('node:dns');
const [host, rawPort] = process.argv.slice(1);
const port = Number(rawPort);
const blocked = new net.BlockList();
for (const [ip,n] of [['0.0.0.0',8],['127.0.0.0',8],['169.254.0.0',16],['224.0.0.0',4],['240.0.0.0',4]]) blocked.addSubnet(ip,n,'ipv4');
for (const [ip,n] of [['::',128],['::1',128],['::ffff:0:0',96],['fe80::',10],['ff00::',8]]) blocked.addSubnet(ip,n,'ipv6');
let done = false, tcp = 'unknown', socket;
const finish = (t) => {
  if (done) return; done = true; if(socket) socket.destroy();
  console.log(JSON.stringify({tcp, tls:t})); process.exit(0);
};
const timer = setTimeout(()=>{if(tcp==='unknown')tcp='unreachable';finish(tcp==='reachable'?'unverified':'skipped')},2500);
dns.lookup(host,{all:true},(error, answers)=>{
  if (done) return;
  if (error) {tcp='unreachable'; return finish('skipped');}
  const a = answers.find(({address,family})=>!blocked.check(address,family===4?'ipv4':'ipv6'));
  if (!a) return finish('skipped');
  socket = net.createConnection({host:a.address, port, family:a.family});
  socket.once('error',()=>{tcp='unreachable';finish('skipped')});
  socket.once('connect',()=>{
    tcp='reachable'; const plain=socket;
    plain.removeAllListeners('error');
    socket=tls.connect({socket:plain, rejectUnauthorized:false,
      ...(net.isIP(host)?{}:{servername:host})},()=>{
      const cert=socket.getPeerCertificate();
      finish(cert && Object.keys(cert).length?'server-certificate':'unverified');
    });
    socket.once('error',()=>finish('unverified'));
    socket.once('close',()=>finish('unverified'));
  });
});
"""
_SKIPPED = {"tcp": "skipped", "tls": "skipped"}


def _probe(address: str | None, port: int | None) -> dict:
    if not address or not _host(address) or not _port(port):
        return dict(_SKIPPED)
    raw = _run(["docker", "exec", "remnawave", "node", "-e", _PROBE_JS, address, str(port)], 4)
    result = _json_text(raw)
    if result.get("tcp") not in ("reachable", "unreachable", "unknown", "skipped"):
        return {"tcp": "unknown", "tls": "skipped"}
    if result.get("tls") not in ("server-certificate", "unverified", "skipped"):
        return {"tcp": "unknown", "tls": "skipped"}
    return {"tcp": result["tcp"], "tls": result["tls"]}


def _check(status: dict, selected: str | None) -> None:
    if selected:
        nodes = [n for n in status["nodes"] if n["uuid"] == selected]
        if not nodes:
            raise ValueError("Unknown node UUID")
    else:
        # Prefer failed nodes so a long list cannot starve the useful check.
        nodes = sorted(status["nodes"], key=lambda n: n["connected"] is not False)
        if len(nodes) > MAX_CHECK_NODES:
            status["truncated"] = True
            status["warnings"].append("Проверены не более 12 нод; выберите отдельную ноду для диагностики.")
            nodes = nodes[:MAX_CHECK_NODES]
    with ThreadPoolExecutor(max_workers=4) as pool:
        futures = []
        for node in nodes:
            paths = node["paths"] = {"public": dict(_SKIPPED), "overlay": dict(_SKIPPED)}
            if node["_probeAllowed"]:
                for key, value in (("public", node["publicAddress"]), ("overlay", node["overlayAddress"])):
                    if value and value != status["overlayAddress"]:
                        futures.append((paths, key, pool.submit(_probe, value, node["port"])))
        for paths, key, future in futures:
            paths[key] = future.result()
    status["warnings"].append("TCP/TLS проверены из контейнера панели; авторизация RPC не проверяется.")


def _manual(action: str, status: dict, selected: str | None) -> dict:
    blockers = []
    if action == "netbird.join":
        command = "rr → 9 → 1"
        if not TUN_DEVICE.exists():
            blockers.append("Устройство /dev/net/tun не найдено.")
        if status["managementConnected"] is True:
            blockers.append("Панель уже подключена к NetBird.")
        instructions = [
            "Откройте SSH-сессию панели и запустите rr. Меню 9 → 1: Подключить этот сервер к NetBird.",
            "Пройдите интерактивную проверку TUN, регистрации и политики доступа; ключ вводится только в терминале.",
            "Проверьте соединение и появление адреса wt0 в разделе NetBird.",
        ]
    else:
        command = "rr → 9 → 2 → 1"
        if not status["nodesAvailable"]:
            blockers.append("Нет актуального списка нод из API панели.")
        if not status["installed"] or status["managementConnected"] is not True:
            blockers.append("Сначала подключите сервер панели к NetBird.")
        if not status["overlayAddress"]:
            blockers.append("Не получен адрес интерфейса wt0.")
        if selected:
            nodes = [n for n in status["nodes"] if n["uuid"] == selected]
            if not nodes:
                raise ValueError("Unknown node UUID")
            blockers.extend(nodes[0]["blockers"])
        instructions = [
            "Сделайте резервную копию и обеспечьте работающий SSH-доступ к нужной ноде.",
            "На сервере панели выполните rr, выберите меню 9 → 2 → 1 (перевод ноды в сеть NetBird).",
            "Выберите нужную ноду и проверьте предложенный адрес и план. Подтвердите изменения только после проверок rr.",
            ("В режиме API rr создаёт одноразовый setup-key автоматически." if status["mode"] == "api" else
             "В базовом режиме rr попросит одноразовый setup-key NetBird; для автоматической выдачи настройте режим API."),
            "Адрес управления нодой меняется на адрес NetBird; публичные адреса клиентских подключений в подписке не изменяются.",
            "Если миграция завершилась ошибкой, используйте интерактивную процедуру отката/аварийного возврата в rr.",
        ]
    return {"manualRequired": True, "command": command, "instructions": instructions,
            "blockers": blockers}


def dispatch(action: str, payload: dict) -> dict:
    if action not in SUPPORTED:
        raise ValueError("Unsupported NetBird action")
    if not isinstance(payload, dict) or set(payload) - (
        {"nodeUuid"} if action in ("netbird.check", "netbird.migrate") else set()
    ):
        raise ValueError("Unexpected NetBird payload")
    selected = None
    if "nodeUuid" in payload:
        selected = _uuid(payload["nodeUuid"])
        if selected is None:
            raise ValueError("Invalid node UUID")
    status = _status()
    if action == "netbird.check":
        _check(status, selected)
    elif action in ("netbird.join", "netbird.migrate"):
        return _manual(action, status, selected)
    for node in status["nodes"]:
        node.pop("_probeAllowed", None)
    return status
