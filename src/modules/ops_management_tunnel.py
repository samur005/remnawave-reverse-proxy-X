"""Reserve SSH management tunnel for Remnawave X nodes (panel-side).

Provides:
- Read-only catalog and per-node diagnostics (SSH reachability, sshd
  AllowTcpForwarding, loopback 127.0.0.1:<port> reachability via SSH
  direct-tcpip, TLS leaf SHA-256 fingerprint match tunnel vs direct,
  mTLS rejection without client cert, and port 2222 firewall audit).
- Safe, idempotent node port 2222 firewall reconciliation (dry-run plan,
  explicit confirmation, atomic backup with SHA-256, and rollback).
- Operator-confirmed manual switch of one node's management route to a
  local panel-side SOCKS5h/SSH reserve broker (ports 35000-39999 /
  30000-34999) and manual return to direct management.

Hard safety gates (never overridden by environment or API payload):
- RUNTIME_WRITER_FENCE_QUALIFIED = False (mirrors backend-X
  assertRuntimeWriterFenceQualified()).
- AUTO_FAILOVER_ENABLED = False (no automatic or hot failover).
- No caller-supplied SSH keys, hostnames, proxy URLs, or shell commands.
- No secrets or raw SSH/API output returned in responses.
"""
from __future__ import annotations

import datetime as dt
import base64
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import socket
import ssl
import stat
import subprocess
import threading
import time
import urllib.parse

import ops_bridge as b

SUPPORTED = {
    "tunnels.management.catalog",
    "tunnels.management.status",
    "tunnels.management.plan",
    "tunnels.management.apply",
    "tunnels.management.disable",
    "tunnels.management.firewall.plan",
    "tunnels.management.firewall.apply",
    "tunnels.management.firewall.rollback",
    "tunnels.management.check",
    "tunnels.management.enable.plan",
    "tunnels.management.enable.apply",
    "tunnels.management.disable.plan",
    "tunnels.management.disable.apply",
    "tunnels.management.delete.plan",
    "tunnels.management.delete.apply",
    "tunnels.management.rollback",
    "tunnels.management.mode.get",
    "tunnels.management.mode.set",
}

MUTATING = {
    "tunnels.management.apply",
    "tunnels.management.disable",
    "tunnels.management.firewall.apply",
    "tunnels.management.firewall.rollback",
    "tunnels.management.enable.apply",
    "tunnels.management.disable.apply",
    "tunnels.management.delete.apply",
    "tunnels.management.rollback",
    "tunnels.management.mode.set",
}

# Hard release-time safety gates. Never controlled by env or caller payload.
RUNTIME_WRITER_FENCE_QUALIFIED = False
AUTO_FAILOVER_ENABLED = False

HOT_FAILOVER_BLOCKED_REASON_RU = (
    "Автоматическое переключение и горячий writer-fence отключены "
    "(assertRuntimeWriterFenceQualified = false); доступен только ручной режим "
    "с подтверждением оператора."
)
HOT_FAILOVER_BLOCKED_REASON_EN = (
    "Automatic failover and hot writer-fence are disabled "
    "(assertRuntimeWriterFenceQualified = false); only operator-confirmed "
    "manual mode is available."
)

STATE_DIR = Path("/var/lib/remnawave-maintenance/management-tunnels")
PLAN_TTL = 300
REVERSE_PORT_MIN = 30000
REVERSE_PORT_MAX = 34999
BROKER_PORT_MIN = 35000
BROKER_PORT_MAX = 39999
IDENT = re.compile(r"[a-f0-9]{32}\Z")
SHA256_RE = re.compile(r"[a-f0-9]{64}\Z")
IPV4_RE = re.compile(r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$")


class ManagementTunnelError(Exception):
    """Fixed safe diagnostic message (never raw SSH/TLS/API output)."""


def require(condition, message):
    if not condition:
        raise ManagementTunnelError(message)


def _iso(ts=None):
    return dt.datetime.fromtimestamp(time.time() if ts is None else ts, dt.timezone.utc).isoformat()


def _valid_ipv4(value):
    if not isinstance(value, str) or not IPV4_RE.match(value):
        return False
    try:
        ipaddress.IPv4Address(value)
        return True
    except ValueError:
        return False


def _valid_port(value):
    return isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= 65535


def _safe_dir(path: Path) -> Path:
    path = Path(path)
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(path, 0o700)
    return path


def _write_json(path: Path, data: dict):
    _safe_dir(path.parent)
    tmp = path.with_suffix(path.suffix + f".tmp.{secrets.token_hex(6)}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, sort_keys=True)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _read_json(path: Path):
    if not path.is_file() or path.is_symlink():
        return None
    st = path.stat()
    if stat.S_IMODE(st.st_mode) & 0o077:
        raise ManagementTunnelError("Небезопасные права доступа к файлу состояния.")
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _normalize_iptables_for_digest(text: str) -> str:
    out = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        line = re.sub(r"^(:[A-Za-z0-9_-]+\s+[A-Z-]+\s+)\[\d+:\d+\]$", r"\g<1>[0:0]", line)
        out.append(line)
    return "\n".join(out)


def _rules_digest(ipt_raw: str, ufw_raw: str) -> str:
    return _sha256_text(_normalize_iptables_for_digest(ipt_raw) + "\n---UFW---\n" + ufw_raw.strip())


# ---------------------------------------------------------------------------
# Pure firewall audit & idempotent transformation (port 2222 / managementPort)
# ---------------------------------------------------------------------------

def _is_port_match(line: str, port: int) -> bool:
    return bool(re.search(rf"--dport\s+{port}(?:\s|$)", line))


def _is_rn_api_comment(line: str) -> bool:
    return bool(re.search(r'--comment\s+"?(?:rn-api(?:-lo|-panel)?|rwx-mgmt(?:-(?:lo|panel|drop))?)"?', line))


def _is_lo_port_accept(line: str, port: int) -> bool:
    return (
        line.startswith("-A INPUT ")
        and bool(re.search(r"(?:^|\s)-i\s+lo(?:\s|$)", line))
        and _is_port_match(line, port)
        and bool(re.search(r"-j\s+ACCEPT(?:\s|$)", line))
    )


def _is_port_drop(line: str, port: int) -> bool:
    return (
        line.startswith("-A INPUT ")
        and _is_port_match(line, port)
        and bool(re.search(r"-j\s+(?:DROP|REJECT)(?:\s|$)", line))
    )


def audit_iptables(iptables_text: str, panel_ip: str, port: int = 2222) -> dict:
    """Audit *filter INPUT rules for management port."""
    in_filter = False
    lo_line = None
    first_drop_line = None
    panel_allowed = False
    stale_ips = set()

    for idx, raw in enumerate(iptables_text.splitlines(), start=1):
        line = raw.strip()
        if line == "*filter":
            in_filter = True
            continue
        if line.startswith("*"):
            in_filter = False
            continue
        if line == "COMMIT":
            in_filter = False
            continue
        if not in_filter or not line.startswith("-A INPUT "):
            continue
        if not _is_port_match(line, port):
            continue

        if _is_lo_port_accept(line, port) and lo_line is None:
            lo_line = idx
        if _is_port_drop(line, port) and first_drop_line is None:
            first_drop_line = idx

        m_neg = re.search(r"!\s*-s\s+([0-9.]+)(?:/32)?(?:\s|$)", line)
        if m_neg:
            ip = m_neg.group(1)
            if _valid_ipv4(ip) and ip != panel_ip and ip != "127.0.0.1":
                stale_ips.add(ip)
        else:
            m_src = re.search(r"(?:^|\s)-s\s+([0-9.]+)(?:/32)?(?:\s|$)", line)
            if m_src:
                ip = m_src.group(1)
                if _valid_ipv4(ip):
                    if ip == panel_ip and re.search(r"-j\s+ACCEPT(?:\s|$)", line):
                        panel_allowed = True
                    elif ip != "127.0.0.1" and ip != panel_ip:
                        stale_ips.add(ip)

    has_drop = first_drop_line is not None
    loopback_allowed = (lo_line is not None and lo_line < first_drop_line) if has_drop else True

    return {
        "hasDropRule": has_drop,
        "loopbackAllowed": loopback_allowed,
        "currentPanelAllowed": panel_allowed or not has_drop,
        "stalePanelIps": sorted(stale_ips),
    }


def transform_iptables_save(iptables_text: str, panel_ip: str, port: int = 2222) -> str:
    """Idempotently reconcile iptables-save *filter rules for management port."""
    require(_valid_ipv4(panel_ip), "Некорректный IPv4 панели.")
    require(_valid_port(port), "Некорректный порт управления нодой.")

    lo_rule = f'-A INPUT -i lo -p tcp -m tcp --dport {port} -m comment --comment "rn-api-lo" -j ACCEPT'
    panel_rule = f'-A INPUT -s {panel_ip}/32 -p tcp -m tcp --dport {port} -m comment --comment "rn-api-panel" -j ACCEPT'
    drop_rule = f'-A INPUT ! -s {panel_ip}/32 -p tcp -m tcp --dport {port} -m comment --comment "rn-api" -j DROP'

    out = []
    in_filter = False
    saw_rn_api_drop = False
    inserted = False

    def emit(include_drop: bool):
        nonlocal inserted
        if inserted:
            return
        out.append(lo_rule)
        out.append(panel_rule)
        if include_drop:
            out.append(drop_rule)
        inserted = True

    for raw in iptables_text.splitlines():
        line = raw.strip()
        if line == "*filter":
            in_filter = True
            out.append(raw)
            continue
        if line.startswith("*"):
            in_filter = False
            out.append(raw)
            continue
        if in_filter and line == "COMMIT":
            if not inserted:
                emit(saw_rn_api_drop)
            in_filter = False
            out.append(raw)
            continue
        if in_filter and line.startswith("-A INPUT "):
            if _is_port_match(line, port) and (_is_rn_api_comment(line) or _is_lo_port_accept(line, port)):
                if re.search(r"-j\s+(?:DROP|REJECT)(?:\s|$)", line):
                    saw_rn_api_drop = True
                continue
            if _is_port_match(line, port) and re.search(r"-j\s+ACCEPT(?:\s|$)", line):
                m_src = re.search(r"(?:^|\s)-s\s+([0-9.]+)(?:/32)?(?:\s|$)", line)
                if m_src and _valid_ipv4(m_src.group(1)) and m_src.group(1) not in (panel_ip, "127.0.0.1"):
                    continue
            if _is_port_drop(line, port):
                if not inserted:
                    out.append(lo_rule)
                    out.append(panel_rule)
                    inserted = True
                out.append(raw)
                continue
        out.append(raw)

    return "\n".join(out) + ("\n" if iptables_text.endswith("\n") else "")


def audit_ufw(ufw_text: str, panel_ip: str, port: int = 2222) -> dict:
    """Audit ufw status numbered output for management port."""
    active = bool(re.search(r"^Status:\s+active", ufw_text, re.MULTILINE))
    lo_allowed = False
    panel_allowed = False
    stale_rules = []

    for raw in ufw_text.splitlines():
        m = re.match(r"^\s*\[\s*(\d+)\]\s+(.+?)\s+ALLOW IN\s+(.+)$", raw)
        if not m:
            continue
        num = int(m.group(1))
        target = m.group(2).strip()
        src_col = re.sub(r"\s+#.*$", "", m.group(3)).strip()

        if not re.match(rf"^{port}(?:/tcp)?(?:\s+on\s+lo)?$", target):
            continue
        if " on lo" in target:
            lo_allowed = True
            continue
        m_ip = re.match(r"^([0-9.]+)(?:/32)?$", src_col)
        if m_ip:
            ip = m_ip.group(1)
            if _valid_ipv4(ip):
                if ip == panel_ip:
                    panel_allowed = True
                elif ip != "127.0.0.1":
                    stale_rules.append((num, ip))

    return {
        "active": active,
        "loopbackAllowed": lo_allowed if active else True,
        "currentPanelAllowed": panel_allowed if active else True,
        "staleRules": sorted(stale_rules, key=lambda x: x[0], reverse=True),
        "stalePanelIps": sorted({ip for _, ip in stale_rules}),
    }


def combined_firewall_audit(iptables_text: str, ufw_text: str, panel_ip: str, port: int = 2222) -> dict:
    ipt = audit_iptables(iptables_text, panel_ip, port)
    ufw = audit_ufw(ufw_text, panel_ip, port)
    stale = sorted(set(ipt["stalePanelIps"]) | set(ufw["stalePanelIps"]))
    lo_ok = ipt["loopbackAllowed"] and ufw["loopbackAllowed"]
    panel_ok = ipt["currentPanelAllowed"] and ufw["currentPanelAllowed"]
    return {
        "port": port,
        "panelIp": panel_ip,
        "loopbackAllowed": lo_ok,
        "currentPanelAllowed": panel_ok,
        "stalePanelIps": stale,
        "needsReconcile": (not lo_ok) or (not panel_ok) or bool(stale),
        "iptables": ipt,
        "ufw": {
            "active": ufw["active"],
            "loopbackAllowed": ufw["loopbackAllowed"],
            "currentPanelAllowed": ufw["currentPanelAllowed"],
            "stalePanelIps": ufw["stalePanelIps"],
            "staleRuleNumbers": [n for n, _ in ufw["staleRules"]],
        },
    }


# ---------------------------------------------------------------------------
# TLS / mTLS / SSH direct-tcpip probes
# ---------------------------------------------------------------------------

def _unverified_tls_context():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def probe_tls_leaf_sha256_on_socket(sock: socket.socket, server_hostname: str | None = None, timeout: float = 8.0) -> dict:
    sock.settimeout(timeout)
    ctx = _unverified_tls_context()
    try:
        tls_sock = ctx.wrap_socket(sock, server_hostname=server_hostname)
    except ssl.SSLError as exc:
        return {"ok": False, "fingerprint": None, "mtlsRejected": True, "reason": type(exc).__name__}
    except OSError as exc:
        return {"ok": False, "fingerprint": None, "mtlsRejected": False, "reason": type(exc).__name__}

    try:
        der = tls_sock.getpeercert(binary_form=True)
        fp = hashlib.sha256(der).hexdigest() if der else None
        mtls_rejected = False
        try:
            tls_sock.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            resp = tls_sock.recv(1024)
            if not resp:
                mtls_rejected = True
            else:
                first = resp.split(b"\r\n", 1)[0]
                if re.match(rb"^HTTP/\d\.\d\s+(?:400|401|403|495|496)\b", first):
                    mtls_rejected = True
                elif re.match(rb"^HTTP/\d\.\d\s+2\d\d\b", first):
                    mtls_rejected = False
                else:
                    mtls_rejected = True
        except ssl.SSLError:
            mtls_rejected = True
        except OSError:
            mtls_rejected = True
        return {"ok": bool(fp), "fingerprint": fp, "mtlsRejected": mtls_rejected}
    finally:
        try:
            tls_sock.close()
        except OSError:
            pass


def probe_direct_tls(host: str, port: int, timeout: float = 8.0) -> dict:
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
    except OSError as exc:
        return {"ok": False, "fingerprint": None, "mtlsRejected": False, "reason": type(exc).__name__}
    try:
        return probe_tls_leaf_sha256_on_socket(sock, server_hostname=host, timeout=timeout)
    finally:
        try:
            sock.close()
        except OSError:
            pass


def probe_via_socks5h(broker_host: str, broker_port: int, username: str, password: str, target_host: str, target_port: int, timeout: float = 8.0) -> dict:
    try:
        sock = socket.create_connection((broker_host, broker_port), timeout=timeout)
    except OSError as exc:
        return {"ok": False, "fingerprint": None, "mtlsRejected": False, "reason": type(exc).__name__}
    try:
        sock.settimeout(timeout)
        sock.sendall(b"\x05\x01\x02")
        rep = sock.recv(2)
        if rep != b"\x05\x02":
            return {"ok": False, "fingerprint": None, "mtlsRejected": False, "reason": "socks_method_rejected"}
        u_b = username.encode("utf-8")
        p_b = password.encode("utf-8")
        sock.sendall(b"\x01" + bytes([len(u_b)]) + u_b + bytes([len(p_b)]) + p_b)
        auth_rep = sock.recv(2)
        if auth_rep != b"\x01\x00":
            return {"ok": False, "fingerprint": None, "mtlsRejected": False, "reason": "socks_auth_failed"}
        h_b = target_host.encode("ascii")
        req = b"\x05\x01\x00\x03" + bytes([len(h_b)]) + h_b + target_port.to_bytes(2, "big")
        sock.sendall(req)
        hdr = sock.recv(4)
        if len(hdr) < 4 or hdr[0] != 5 or hdr[1] != 0:
            return {"ok": False, "fingerprint": None, "mtlsRejected": False, "reason": "socks_connect_failed"}
        atyp = hdr[3]
        if atyp == 1:
            sock.recv(6)
        elif atyp == 3:
            ln = sock.recv(1)[0]
            sock.recv(ln + 2)
        elif atyp == 4:
            sock.recv(18)
        return probe_tls_leaf_sha256_on_socket(sock, server_hostname=target_host, timeout=timeout)
    except OSError as exc:
        return {"ok": False, "fingerprint": None, "mtlsRejected": False, "reason": type(exc).__name__}
    finally:
        try:
            sock.close()
        except OSError:
            pass


# ---------------------------------------------------------------------------
# Local authenticated SOCKS5h broker (panel-side, strictly 127.0.0.1)
# ---------------------------------------------------------------------------

class LocalSocks5hBroker:
    """Minimal authenticated SOCKS5h proxy bound to 127.0.0.1:<brokerPort>."""

    def __init__(self, broker_port: int, forward_host: str, forward_port: int, username: str, password: str, broker_host: str = "127.0.0.1"):
        self.broker_host = broker_host
        self.broker_port = broker_port
        self.forward_host = forward_host
        self.forward_port = forward_port
        self.username = username
        self.password = password
        self._stop = threading.Event()
        self._sock = None
        self._thread = None

    def start(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((self.broker_host, self.broker_port))
        srv.listen(16)
        srv.settimeout(0.5)
        self._sock = srv
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass
        if self._thread:
            self._thread.join(timeout=2.0)

    def _serve(self):
        while not self._stop.is_set():
            try:
                client, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(client,), daemon=True).start()

    def _recv_exact(self, sock: socket.socket, n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            chunk = sock.recv(n - len(buf))
            if not chunk:
                raise EOFError
            buf.extend(chunk)
        return bytes(buf)

    def _pipe(self, src: socket.socket, dst: socket.socket):
        try:
            while not self._stop.is_set():
                data = src.recv(16384)
                if not data:
                    break
                dst.sendall(data)
        except OSError:
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    def _handle(self, client: socket.socket):
        upstream = None
        try:
            client.settimeout(10.0)
            hdr = self._recv_exact(client, 2)
            if hdr[0] != 5:
                return
            methods = self._recv_exact(client, hdr[1])
            if 2 not in methods:
                client.sendall(b"\x05\xff")
                return
            client.sendall(b"\x05\x02")
            ver = self._recv_exact(client, 1)
            if ver != b"\x01":
                return
            ulen = self._recv_exact(client, 1)[0]
            uname = self._recv_exact(client, ulen).decode("utf-8", errors="ignore")
            plen = self._recv_exact(client, 1)[0]
            passwd = self._recv_exact(client, plen).decode("utf-8", errors="ignore")
            if not (secrets.compare_digest(uname, self.username) and secrets.compare_digest(passwd, self.password)):
                client.sendall(b"\x01\x01")
                return
            client.sendall(b"\x01\x00")

            req = self._recv_exact(client, 4)
            if req[0] != 5 or req[1] != 1:
                client.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
                return
            atyp = req[3]
            if atyp == 1:
                self._recv_exact(client, 4)
            elif atyp == 3:
                ln = self._recv_exact(client, 1)[0]
                self._recv_exact(client, ln)
            elif atyp == 4:
                self._recv_exact(client, 16)
            else:
                client.sendall(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
                return
            self._recv_exact(client, 2)

            upstream = socket.create_connection((self.forward_host, self.forward_port), timeout=8.0)
            client.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01" + self.forward_port.to_bytes(2, "big"))
            client.settimeout(None)
            upstream.settimeout(None)
            t1 = threading.Thread(target=self._pipe, args=(client, upstream), daemon=True)
            t2 = threading.Thread(target=self._pipe, args=(upstream, client), daemon=True)
            t1.start()
            t2.start()
            t1.join()
            t2.join()
        except Exception:
            pass
        finally:
            for s in (client, upstream):
                if s:
                    try:
                        s.close()
                    except OSError:
                        pass


# ---------------------------------------------------------------------------
# SSH Remote adapter (uses pre-enrolled rr managed key & pinned host key)
# ---------------------------------------------------------------------------

class ManagementRemote:
    """SSH transport to a pre-enrolled node using ops_bridge enrollment."""

    def __init__(self, ipv4: str, configured_address: str):
        self.ipv4 = ipv4
        self.configured_address = configured_address
        self._remote = b.Remote(ipv4, configured_address)
        self._fwd_proc = None

    def run(self, script: str, timeout: int = 20) -> str:
        return self._remote.run(script, timeout=timeout)

    def ssh_base_cmd(self) -> list[str]:
        argv = list(getattr(self._remote, "argv", []))
        if not argv:
            return list(getattr(self._remote, "base_cmd", ["ssh"]))
        base = argv[:-1]
        cleaned = []
        i = 0
        while i < len(base):
            if base[i] == "-o" and i + 1 < len(base) and base[i + 1] == "ClearAllForwardings=yes":
                cleaned.extend(["-o", "ClearAllForwardings=no"])
                i += 2
                continue
            cleaned.append(base[i])
            i += 1
        return cleaned

    def ssh_target(self) -> str:
        argv = getattr(self._remote, "argv", None)
        if argv:
            return argv[-1]
        return getattr(self._remote, "target", f"root@{self.ipv4}")

    def probe_loopback_tls(self, port: int, timeout: float = 8.0) -> dict:
        local_port = _find_free_local_port(REVERSE_PORT_MIN, REVERSE_PORT_MAX)
        proc = subprocess.Popen(
            self.ssh_base_cmd()
            + [
                "-N",
                "-o", "ExitOnForwardFailure=yes",
                "-L", f"127.0.0.1:{local_port}:127.0.0.1:{port}",
                self.ssh_target(),
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    return {"ok": False, "fingerprint": None, "mtlsRejected": False, "reason": "ssh_forward_exited"}
                try:
                    sock = socket.create_connection(("127.0.0.1", local_port), timeout=1.0)
                    break
                except OSError:
                    time.sleep(0.1)
            else:
                return {"ok": False, "fingerprint": None, "mtlsRejected": False, "reason": "loopback_timeout"}
            try:
                return probe_tls_leaf_sha256_on_socket(sock, server_hostname=self.ipv4, timeout=timeout)
            finally:
                try:
                    sock.close()
                except OSError:
                    pass
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()

    def start_local_forward(self, reverse_port: int, node_port: int, timeout: float = 8.0):
        proc = subprocess.Popen(
            self.ssh_base_cmd()
            + [
                "-N",
                "-o", "ExitOnForwardFailure=yes",
                "-o", "ServerAliveInterval=15",
                "-o", "ServerAliveCountMax=3",
                "-L", f"127.0.0.1:{reverse_port}:127.0.0.1:{node_port}",
                self.ssh_target(),
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                raise ManagementTunnelError("Не удалось открыть SSH-форвардинг к порту управления ноды.")
            try:
                s = socket.create_connection(("127.0.0.1", reverse_port), timeout=0.5)
                s.close()
                self._fwd_proc = proc
                return proc
            except OSError:
                time.sleep(0.1)
        proc.terminate()
        raise ManagementTunnelError("Таймаут запуска SSH-форвардинга к 127.0.0.1 на ноде.")

    def stop_local_forward(self):
        if self._fwd_proc:
            self._fwd_proc.terminate()
            try:
                self._fwd_proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self._fwd_proc.kill()
            self._fwd_proc = None

    def panel_public_key(self) -> tuple[str, str]:
        argv = list(getattr(self._remote, "argv", []))
        key_path = None
        for i in range(len(argv) - 1):
            if argv[i] == "-i":
                key_path = Path(argv[i + 1])
                break
        require(key_path is not None and key_path.is_absolute(), "Не найден путь служебного SSH-ключа панели.")
        pub_path = Path(str(key_path) + ".pub")
        pub_line = ""
        if pub_path.is_file() and not pub_path.is_symlink():
            pub_line = pub_path.read_text(encoding="utf-8", errors="replace").strip()
        else:
            res = subprocess.run(
                ["ssh-keygen", "-y", "-f", str(key_path)],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=10,
                check=False,
            )
            require(res.returncode == 0, "Не удалось извлечь публичный служебный SSH-ключ панели.")
            pub_line = res.stdout.decode("utf-8", "replace").strip()
        parts = pub_line.split()
        require(len(parts) >= 2 and parts[0] in _SSH_KEY_TYPES, "Некорректный формат публичного SSH-ключа панели.")
        return parts[0], parts[1]


class PanelAdapter:
    """Thin wrapper over ops_bridge.Panel for node route inspection and updates."""

    def __init__(self, panel=None):
        self._panel = panel or b.Panel()

    def nodes(self):
        return self._panel.nodes()

    def node(self, node_uuid: str):
        return self._panel.node(node_uuid)

    def set_node_proxy_url(self, node_uuid: str, proxy_url: str | None):
        return self._panel.request("PATCH", "nodes", {"uuid": b.uid(node_uuid), "proxyUrl": proxy_url})


def _find_free_local_port(lo: int, hi: int, exclude: set[int] | None = None) -> int:
    exclude = exclude or set()
    for port in range(lo, hi + 1):
        if port in exclude:
            continue
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(("127.0.0.1", port))
                return port
            except OSError:
                continue
    raise ManagementTunnelError("Нет свободного локального порта в выделенном диапазоне.")


def _detect_panel_public_ip() -> str:
    env_ip = os.environ.get("RWX_PANEL_PUBLIC_IP", "").strip()
    if _valid_ipv4(env_ip):
        return env_ip
    for p in (Path("/usr/local/remnawave_reverse/panel_ip"), Path("/opt/remnawave/panel_ip")):
        if p.is_file() and not p.is_symlink():
            val = p.read_text(encoding="utf-8", errors="ignore").strip()
            if _valid_ipv4(val):
                return val
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("1.1.1.1", 53))
            ip = s.getsockname()[0]
            if _valid_ipv4(ip):
                return ip
    except OSError:
        pass
    raise ManagementTunnelError("Не удалось определить текущий IPv4 панели.")


def _detect_broker_host() -> str:
    env_host = os.environ.get("RWX_TUNNEL_BROKER_HOST", "").strip()
    if env_host:
        try:
            addr = ipaddress.IPv4Address(env_host)
            if addr.is_loopback or addr.is_private:
                return env_host
        except ValueError:
            pass
    try:
        nm = subprocess.run(
            ["docker", "inspect", "-f", "{{.HostConfig.NetworkMode}}", "remnawave"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=3, check=False,
        )
        if nm.returncode == 0 and nm.stdout.strip() and nm.stdout.strip() != "host":
            gw = subprocess.run(
                ["docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.Gateway}} {{end}}", "remnawave"],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=3, check=False,
            )
            if gw.returncode == 0:
                for tok in gw.stdout.strip().split():
                    try:
                        addr = ipaddress.IPv4Address(tok)
                        if addr.is_private or addr.is_loopback:
                            return tok
                    except ValueError:
                        continue
    except (OSError, subprocess.SubprocessError):
        pass
    return "127.0.0.1"


def _is_managed_proxy_url(proxy_url: str | None, state: dict | None) -> bool:
    if not proxy_url or not isinstance(proxy_url, str):
        return False
    if not state or state.get("state") != "reverse_active":
        return False
    parsed = urllib.parse.urlparse(proxy_url)
    expected_host = state.get("brokerHost") or "127.0.0.1"
    return (
        parsed.scheme in ("socks5", "socks5h")
        and parsed.hostname == expected_host
        and parsed.port == state.get("brokerPort")
    )


def _node_route_state(node: dict, state: dict | None) -> str:
    if node.get("isDisabled") is True:
        return "disabled"
    proxy = node.get("proxyUrl") or node.get("proxy_url")
    if proxy:
        if _is_managed_proxy_url(proxy, state):
            return "reverse_active"
        return "manual_proxy_preserved"
    return "direct_active"


def _node_snapshot(node: dict, ipv4: str) -> dict:
    proxy = node.get("proxyUrl") or node.get("proxy_url")
    return {
        "uuid": b.uid(node["uuid"]),
        "name": b.label(node.get("name")),
        "address": node.get("address"),
        "ipv4": ipv4,
        "port": int(node.get("port") or 2222),
        "isDisabled": node.get("isDisabled") is True,
        "hasProxy": bool(proxy),
        "proxyDigest": _sha256_text(proxy) if isinstance(proxy, str) and proxy else None,
    }


def _state_file(directory: Path, node_uuid: str) -> Path:
    return _safe_dir(directory / "nodes") / f"{b.uid(node_uuid)}.json"


def _plan_file(directory: Path, plan_id: str) -> Path:
    require(isinstance(plan_id, str) and IDENT.fullmatch(plan_id), "Некорректный идентификатор плана.")
    return _safe_dir(directory / "plans") / f"{plan_id}.json"


def _fw_backup_file(directory: Path, op_id: str) -> Path:
    require(isinstance(op_id, str) and IDENT.fullmatch(op_id), "Некорректный идентификатор операции.")
    return _safe_dir(directory / "firewall-backups") / f"{op_id}.json"


def _parse_allow_tcp_forwarding(sshd_t_output: str) -> tuple[bool, str]:
    for line in sshd_t_output.splitlines():
        parts = line.strip().lower().split()
        if len(parts) >= 2 and parts[0] == "allowtcpforwarding":
            val = parts[1]
            return val in ("yes", "local", "all"), val
    return False, "unknown"


_ACTIVE_BROKERS: dict[str, tuple[LocalSocks5hBroker, object]] = {}


def _stop_active_broker(node_uuid: str):
    entry = _ACTIVE_BROKERS.pop(node_uuid, None)
    if entry:
        broker, remote = entry
        try:
            broker.stop()
        except Exception:
            pass
        if remote and hasattr(remote, "stop_local_forward"):
            try:
                remote.stop_local_forward()
            except Exception:
                pass


# ---------------------------------------------------------------------------
# Core operations
# ---------------------------------------------------------------------------

def catalog(panel, *, directory: Path = STATE_DIR, panel_ip_fn=_detect_panel_public_ip, enrolled_fn=None) -> dict:
    nodes = panel.nodes()
    panel_ip = None
    try:
        panel_ip = panel_ip_fn()
    except ManagementTunnelError:
        panel_ip = None

    rows = []
    for n in nodes:
        try:
            nuuid = b.uid(n["uuid"])
        except Exception:
            continue
        addr = n.get("address")
        ipv4 = None
        try:
            ipv4 = b.resolve_node_address(addr)
        except Exception:
            if _valid_ipv4(addr):
                ipv4 = addr
        if enrolled_fn is not None:
            ssh_enrolled = bool(enrolled_fn(ipv4, addr))
        else:
            try:
                ssh_enrolled = bool(ipv4) and len(b.enrolled_targets(ipv4, addr)) == 1
            except Exception:
                ssh_enrolled = False

        st = _read_json(_state_file(directory, nuuid))
        route_state = _node_route_state(n, st)
        eligible = (
            n.get("isDisabled") is not True
            and ssh_enrolled
            and route_state != "manual_proxy_preserved"
        )
        rows.append({
            "uuid": nuuid,
            "name": b.label(n.get("name")),
            "address": addr,
            "resolvedIpv4": ipv4,
            "port": int(n.get("port") or 2222),
            "isConnected": n.get("isConnected") is True,
            "isDisabled": n.get("isDisabled") is True,
            "sshEnrolled": ssh_enrolled,
            "routeState": route_state,
            "eligible": eligible,
            "hasManagedProxy": route_state == "reverse_active",
            "hasManualProxy": route_state == "manual_proxy_preserved",
        })

    return {
        "status": "ok",
        "panelIp": panel_ip,
        "nodes": rows,
        "pendingOperations": [],
        "writerFenceQualified": RUNTIME_WRITER_FENCE_QUALIFIED,
        "autoFailoverEnabled": AUTO_FAILOVER_ENABLED,
        "hotFailoverBlockedReason": HOT_FAILOVER_BLOCKED_REASON_RU,
        "hotFailoverBlockedReasonEn": HOT_FAILOVER_BLOCKED_REASON_EN,
    }


def diagnose_node(
    panel,
    node_uuid: str,
    *,
    directory: Path = STATE_DIR,
    remote_factory=ManagementRemote,
    direct_probe_fn=probe_direct_tls,
    panel_ip_fn=_detect_panel_public_ip,
) -> dict:
    nuuid = b.uid(node_uuid)
    node = panel.node(nuuid)
    require(isinstance(node, dict) and node.get("uuid"), "Нода не найдена.")
    addr = node.get("address")
    try:
        ipv4 = b.resolve_node_address(addr)
    except Exception:
        require(_valid_ipv4(addr), "Некорректный адрес ноды.")
        ipv4 = addr
    port = int(node.get("port") or 2222)
    require(_valid_port(port), "Некорректный порт управления нодой.")
    panel_ip = panel_ip_fn()
    st = _read_json(_state_file(directory, nuuid))
    route_state = _node_route_state(node, st)

    checks = {
        "sshReachable": False,
        "allowTcpForwarding": False,
        "allowTcpForwardingValue": "unknown",
        "loopbackDirectTcpip": False,
        "tlsFingerprintMatch": False,
        "directTlsFingerprint": None,
        "tunnelTlsFingerprint": None,
        "mtlsRejectsUnauthenticated": False,
    }
    fw_audit = None
    reasons = []

    direct_probe = direct_probe_fn(ipv4, port)
    checks["directTlsFingerprint"] = direct_probe.get("fingerprint")
    checks["mtlsRejectsUnauthenticated"] = direct_probe.get("mtlsRejected") is True
    if not direct_probe.get("ok"):
        reasons.append("Прямое TLS-соединение к порту управления ноды недоступно.")
    if not checks["mtlsRejectsUnauthenticated"]:
        reasons.append("Нода не отклонила TLS-подключение без клиентского сертификата (mTLS).")

    try:
        remote = remote_factory(ipv4, addr)
        remote.run("true", timeout=15)
        checks["sshReachable"] = True
    except Exception:
        reasons.append("SSH-доступ к ноде недоступен или не настроен.")
        remote = None

    if remote is not None:
        try:
            sshd_out = remote.run("sshd -T 2>/dev/null | grep -i '^allowtcpforwarding ' || true", timeout=15)
            fwd_ok, fwd_val = _parse_allow_tcp_forwarding(sshd_out)
            checks["allowTcpForwarding"] = fwd_ok
            checks["allowTcpForwardingValue"] = fwd_val
            if not fwd_ok:
                reasons.append(f"sshd AllowTcpForwarding={fwd_val} запрещает туннелирование.")
        except Exception:
            reasons.append("Не удалось проверить sshd AllowTcpForwarding.")

        try:
            ipt_out = remote.run("iptables-save 2>/dev/null || true", timeout=15)
            ufw_out = remote.run("LC_ALL=C ufw status numbered 2>/dev/null || true", timeout=15)
            fw_audit = combined_firewall_audit(ipt_out, ufw_out, panel_ip, port)
            if not fw_audit["loopbackAllowed"]:
                reasons.append(f"Фаервол ноды блокирует loopback (-i lo) на порт {port}.")
            if fw_audit["stalePanelIps"]:
                reasons.append("В правилах фаервола ноды остались устаревшие IP прежних панелей.")
        except Exception:
            reasons.append("Не удалось выполнить аудит фаервола ноды.")

        try:
            tun_probe = remote.probe_loopback_tls(port)
            checks["loopbackDirectTcpip"] = tun_probe.get("ok") is True
            checks["tunnelTlsFingerprint"] = tun_probe.get("fingerprint")
            if not checks["loopbackDirectTcpip"]:
                reasons.append(f"127.0.0.1:{port} недоступен через SSH direct-tcpip.")
            if (
                checks["directTlsFingerprint"]
                and checks["tunnelTlsFingerprint"]
                and checks["directTlsFingerprint"] == checks["tunnelTlsFingerprint"]
            ):
                checks["tlsFingerprintMatch"] = True
            else:
                reasons.append("Отпечаток TLS-сертификата через туннель не совпадает с прямым.")
            if tun_probe.get("ok") and not tun_probe.get("mtlsRejected"):
                checks["mtlsRejectsUnauthenticated"] = False
                reasons.append("Через туннель нода не отклонила подключение без клиентского сертификата.")
        except Exception:
            reasons.append(f"Ошибка проверки loopback 127.0.0.1:{port} через SSH direct-tcpip.")

    ready = (
        route_state != "disabled"
        and route_state != "manual_proxy_preserved"
        and checks["sshReachable"]
        and checks["allowTcpForwarding"]
        and checks["loopbackDirectTcpip"]
        and checks["tlsFingerprintMatch"]
        and checks["mtlsRejectsUnauthenticated"]
    )

    return {
        "status": "ok",
        "checkedAt": _iso(),
        "nodeUuid": nuuid,
        "nodeName": b.label(node.get("name")),
        "address": addr,
        "ipv4": ipv4,
        "managementPort": port,
        "routeState": route_state,
        "checks": checks,
        "firewallAudit": fw_audit,
        "readyForManualSwitch": ready,
        "reasons": reasons,
        "writerFenceQualified": RUNTIME_WRITER_FENCE_QUALIFIED,
        "autoFailoverEnabled": AUTO_FAILOVER_ENABLED,
        "hotFailoverBlockedReason": HOT_FAILOVER_BLOCKED_REASON_RU,
        "hotFailoverBlockedReasonEn": HOT_FAILOVER_BLOCKED_REASON_EN,
    }


def plan_switch(
    panel,
    node_uuid: str,
    *,
    directory: Path = STATE_DIR,
    remote_factory=ManagementRemote,
    direct_probe_fn=probe_direct_tls,
    panel_ip_fn=_detect_panel_public_ip,
) -> dict:
    diag = diagnose_node(
        panel,
        node_uuid,
        directory=directory,
        remote_factory=remote_factory,
        direct_probe_fn=direct_probe_fn,
        panel_ip_fn=panel_ip_fn,
    )
    nuuid = diag["nodeUuid"]
    if diag["routeState"] == "disabled":
        return {
            **diag,
            "status": "blocked",
            "safeToApply": False,
            "applyEnabled": False,
            "reason": "Нода отключена в панели.",
        }
    if diag["routeState"] == "manual_proxy_preserved":
        return {
            **diag,
            "status": "blocked",
            "safeToApply": False,
            "applyEnabled": False,
            "reason": "У ноды настроен ручной прокси; автоматическая перезапись запрещена.",
        }
    if diag["routeState"] == "reverse_active":
        return {
            **diag,
            "status": "blocked",
            "safeToApply": False,
            "applyEnabled": False,
            "reason": "Нода уже переключена на резервный SSH-туннель.",
        }
    if not diag["readyForManualSwitch"]:
        return {
            **diag,
            "status": "blocked",
            "safeToApply": False,
            "applyEnabled": False,
            "reason": "; ".join(diag["reasons"]) or "Диагностика резервного пути не пройдена.",
        }

    node = panel.node(nuuid)
    snap = _node_snapshot(node, diag["ipv4"])
    reverse_port = _find_free_local_port(REVERSE_PORT_MIN, REVERSE_PORT_MAX)
    broker_port = _find_free_local_port(BROKER_PORT_MIN, BROKER_PORT_MAX)
    plan_id = secrets.token_hex(16)
    now = int(time.time())
    plan_data = {
        "kind": "management_switch",
        "planId": plan_id,
        "createdAt": now,
        "expiresAt": now + PLAN_TTL,
        "nodeUuid": nuuid,
        "snapshot": snap,
        "tlsFingerprint": diag["checks"]["directTlsFingerprint"],
        "reversePort": reverse_port,
        "brokerPort": broker_port,
        "coldFenceRequired": True,
        "writerFenceQualified": RUNTIME_WRITER_FENCE_QUALIFIED,
    }
    _write_json(_plan_file(directory, plan_id), plan_data)

    return {
        "status": "ok",
        "planId": plan_id,
        "nodeUuid": nuuid,
        "nodeName": snap["name"],
        "managementPort": snap["port"],
        "reversePort": reverse_port,
        "brokerPort": broker_port,
        "tlsFingerprint": plan_data["tlsFingerprint"],
        "safeToApply": True,
        "applyEnabled": True,
        "mode": "manual_cold_switch",
        "coldFenceRequired": True,
        "writerFenceQualified": RUNTIME_WRITER_FENCE_QUALIFIED,
        "autoFailoverEnabled": AUTO_FAILOVER_ENABLED,
        "hotFailoverBlockedReason": HOT_FAILOVER_BLOCKED_REASON_RU,
        "hotFailoverBlockedReasonEn": HOT_FAILOVER_BLOCKED_REASON_EN,
        "checks": diag["checks"],
        "firewallAudit": diag["firewallAudit"],
    }


def apply_switch(
    panel,
    plan_id: str,
    *,
    directory: Path = STATE_DIR,
    remote_factory=ManagementRemote,
    broker_factory=LocalSocks5hBroker,
    socks_probe_fn=probe_via_socks5h,
) -> dict:
    pfile = _plan_file(directory, plan_id)
    plan = _read_json(pfile)
    require(isinstance(plan, dict) and plan.get("kind") == "management_switch", "План переключения не найден.")
    require(int(time.time()) <= int(plan.get("expiresAt", 0)), "Срок действия плана истёк; повторите проверку.")

    nuuid = b.uid(plan["nodeUuid"])
    node = panel.node(nuuid)
    snap = _node_snapshot(node, plan["snapshot"]["ipv4"])
    require(snap == plan["snapshot"], "Состояние ноды изменилось после составления плана; повторите проверку.")
    require(not snap["hasProxy"], "У ноды появился ручной прокси; переключение отменено.")

    try:
        pfile.unlink()
    except OSError:
        pass

    op_id = secrets.token_hex(16)
    username = "rwx-" + secrets.token_hex(6)
    password = secrets.token_hex(32)
    reverse_port = int(plan["reversePort"])
    broker_port = int(plan["brokerPort"])
    expected_fp = plan["tlsFingerprint"]

    journal = {
        "operationId": op_id,
        "nodeUuid": nuuid,
        "state": "starting_broker",
        "previousProxyUrl": None,
        "reversePort": reverse_port,
        "brokerPort": broker_port,
        "tlsFingerprint": expected_fp,
        "startedAt": _iso(),
        "writerFenceQualified": RUNTIME_WRITER_FENCE_QUALIFIED,
        "mode": "manual_cold_switch",
    }
    _write_json(_state_file(directory, nuuid), journal)

    broker_host = _detect_broker_host() if broker_factory is LocalSocks5hBroker else "127.0.0.1"
    journal["brokerHost"] = broker_host
    _write_json(_state_file(directory, nuuid), journal)

    remote = remote_factory(snap["ipv4"], snap["address"])
    broker = None
    proxy_updated = False
    try:
        remote.start_local_forward(reverse_port, snap["port"])
        if broker_factory is LocalSocks5hBroker:
            broker = broker_factory(broker_port, "127.0.0.1", reverse_port, username, password, broker_host=broker_host)
        else:
            broker = broker_factory(broker_port, "127.0.0.1", reverse_port, username, password)
        broker.start()

        probe = socks_probe_fn(broker_host, broker_port, username, password, "127.0.0.1", snap["port"])
        require(probe.get("ok") and probe.get("fingerprint") == expected_fp,
                "Проверка TLS через локальный резервный брокер не прошла.")
        require(probe.get("mtlsRejected") is True,
                "Через резервный брокер нода не отклонила подключение без клиентского сертификата.")

        proxy_url = f"socks5://{username}:{password}@{broker_host}:{broker_port}"
        panel.set_node_proxy_url(nuuid, proxy_url)
        proxy_updated = True

        _ACTIVE_BROKERS[nuuid] = (broker, remote)
        journal["state"] = "reverse_active"
        journal["updatedAt"] = _iso()
        _write_json(_state_file(directory, nuuid), journal)

        return {
            "status": "ok",
            "operationId": op_id,
            "nodeUuid": nuuid,
            "routeState": "switched_reverse",
            "brokerHost": broker_host,
            "brokerPort": broker_port,
            "reversePort": reverse_port,
            "tlsFingerprint": expected_fp,
            "writerFenceQualified": RUNTIME_WRITER_FENCE_QUALIFIED,
            "autoFailoverEnabled": AUTO_FAILOVER_ENABLED,
        }
    except Exception as exc:
        if proxy_updated:
            try:
                panel.set_node_proxy_url(nuuid, None)
            except Exception:
                pass
        if broker is not None:
            try:
                broker.stop()
            except Exception:
                pass
        try:
            remote.stop_local_forward()
        except Exception:
            pass
        journal["state"] = "rolled_back"
        journal["updatedAt"] = _iso()
        _write_json(_state_file(directory, nuuid), journal)
        if isinstance(exc, ManagementTunnelError):
            raise
        raise ManagementTunnelError("Переключение на резервный туннель не удалось; выполнен откат.") from None


def disable_switch(
    panel,
    node_uuid: str,
    *,
    directory: Path = STATE_DIR,
    direct_probe_fn=probe_direct_tls,
) -> dict:
    nuuid = b.uid(node_uuid)
    node = panel.node(nuuid)
    require(isinstance(node, dict) and node.get("uuid"), "Нода не найдена.")
    st = _read_json(_state_file(directory, nuuid))
    route_state = _node_route_state(node, st)

    if route_state == "manual_proxy_preserved":
        return {
            "status": "blocked",
            "nodeUuid": nuuid,
            "routeState": "manual_proxy_preserved",
            "reason": "У ноды настроен ручной прокси; отключение резерва его не затрагивает.",
        }
    if route_state != "reverse_active":
        _stop_active_broker(nuuid)
        return {
            "status": "ok",
            "nodeUuid": nuuid,
            "routeState": "direct_active",
            "message": "Резервный туннель уже отключён.",
        }

    addr = node.get("address")
    try:
        ipv4 = b.resolve_node_address(addr)
    except Exception:
        require(_valid_ipv4(addr), "Некорректный адрес ноды.")
        ipv4 = addr
    port = int(node.get("port") or 2222)

    direct = direct_probe_fn(ipv4, port)
    expected_fp = st.get("tlsFingerprint") if isinstance(st, dict) else None
    if not direct.get("ok") or (expected_fp and direct.get("fingerprint") != expected_fp):
        return {
            "status": "blocked",
            "nodeUuid": nuuid,
            "routeState": "direct_unverified_keep_reserve",
            "reason": "Прямое соединение с нодой не подтверждено; резервный туннель сохранён.",
        }

    panel.set_node_proxy_url(nuuid, None)
    _stop_active_broker(nuuid)
    if isinstance(st, dict):
        st["state"] = "switched_direct"
        st["updatedAt"] = _iso()
        _write_json(_state_file(directory, nuuid), st)

    return {
        "status": "ok",
        "nodeUuid": nuuid,
        "routeState": "switched_direct",
        "tlsFingerprint": direct.get("fingerprint"),
        "writerFenceQualified": RUNTIME_WRITER_FENCE_QUALIFIED,
        "autoFailoverEnabled": AUTO_FAILOVER_ENABLED,
    }


# ---------------------------------------------------------------------------
# Firewall 2222 reconciliation (dry-run plan, confirm+backup apply, rollback)
# ---------------------------------------------------------------------------

def firewall_plan(
    panel,
    node_uuid: str,
    *,
    directory: Path = STATE_DIR,
    remote_factory=ManagementRemote,
    panel_ip_fn=_detect_panel_public_ip,
) -> dict:
    nuuid = b.uid(node_uuid)
    node = panel.node(nuuid)
    require(isinstance(node, dict) and node.get("uuid"), "Нода не найдена.")
    addr = node.get("address")
    try:
        ipv4 = b.resolve_node_address(addr)
    except Exception:
        require(_valid_ipv4(addr), "Некорректный адрес ноды.")
        ipv4 = addr
    port = int(node.get("port") or 2222)
    require(_valid_port(port), "Некорректный порт управления нодой.")
    panel_ip = panel_ip_fn()

    remote = remote_factory(ipv4, addr)
    ipt_raw = remote.run("iptables-save 2>/dev/null || true", timeout=15)
    ufw_raw = remote.run("LC_ALL=C ufw status numbered 2>/dev/null || true", timeout=15)
    audit = combined_firewall_audit(ipt_raw, ufw_raw, panel_ip, port)
    rules_digest = _rules_digest(ipt_raw, ufw_raw)

    actions = []
    if not audit["loopbackAllowed"]:
        actions.append(f"Разрешить loopback (-i lo) на порт {port}/tcp до правила DROP")
    if not audit["currentPanelAllowed"]:
        actions.append(f"Разрешить текущий IP панели {panel_ip}/32 на порт {port}/tcp")
    for old_ip in audit["stalePanelIps"]:
        actions.append(f"Удалить устаревшее правило для IP {old_ip} на порт {port}/tcp")

    plan_id = secrets.token_hex(16)
    now = int(time.time())
    plan_data = {
        "kind": "firewall_reconcile",
        "planId": plan_id,
        "createdAt": now,
        "expiresAt": now + PLAN_TTL,
        "nodeUuid": nuuid,
        "ipv4": ipv4,
        "address": addr,
        "managementPort": port,
        "panelIp": panel_ip,
        "rulesDigest": rules_digest,
        "needsReconcile": audit["needsReconcile"],
        "staleRuleNumbers": audit["ufw"]["staleRuleNumbers"],
    }
    _write_json(_plan_file(directory, plan_id), plan_data)

    return {
        "status": "ok",
        "planId": plan_id,
        "nodeUuid": nuuid,
        "nodeName": b.label(node.get("name")),
        "managementPort": port,
        "panelIp": panel_ip,
        "rulesDigest": rules_digest,
        "audit": audit,
        "plannedActions": actions,
        "safeToApply": True,
        "applyEnabled": True,
    }


def _apply_reconciled_rules_remote(remote, ipt_new: str, ufw_active: bool, stale_rule_nums: list[int], panel_ip: str, port: int):
    if ipt_new.strip():
        encoded = ipt_new.encode("utf-8").hex()
        remote.run(
            f"set -e; tmp=$(mktemp); trap 'rm -f \"$tmp\"' EXIT; python3 -c 'import sys; sys.stdout.buffer.write(bytes.fromhex(\"{encoded}\"))' > \"$tmp\"; iptables-restore < \"$tmp\"",
            timeout=20,
        )
    if ufw_active:
        cmds = [
            f"ufw allow in on lo to any port {port} proto tcp comment rn-api-lo >/dev/null 2>&1 || true",
            f"ufw allow from {panel_ip} to any port {port} proto tcp comment rn-api-panel >/dev/null 2>&1 || true",
        ]
        for num in sorted(stale_rule_nums, reverse=True):
            cmds.append(f"ufw --force delete {int(num)} >/dev/null 2>&1 || true")
        remote.run("set -e\n" + "\n".join(cmds), timeout=20)


def firewall_apply(
    panel,
    plan_id: str,
    *,
    directory: Path = STATE_DIR,
    remote_factory=ManagementRemote,
    verify_loopback: bool = True,
) -> dict:
    pfile = _plan_file(directory, plan_id)
    plan = _read_json(pfile)
    require(isinstance(plan, dict) and plan.get("kind") == "firewall_reconcile", "План фаервола не найден.")
    require(int(time.time()) <= int(plan.get("expiresAt", 0)), "Срок действия плана фаервола истёк.")

    nuuid = b.uid(plan["nodeUuid"])
    port = int(plan["managementPort"])
    panel_ip = plan["panelIp"]
    remote = remote_factory(plan["ipv4"], plan["address"])

    ipt_before = remote.run("iptables-save 2>/dev/null || true", timeout=15)
    ufw_before = remote.run("LC_ALL=C ufw status numbered 2>/dev/null || true", timeout=15)
    cur_digest = _rules_digest(ipt_before, ufw_before)
    require(cur_digest == plan["rulesDigest"], "Правила фаервола на ноде изменились после составления плана.")

    try:
        pfile.unlink()
    except OSError:
        pass

    op_id = secrets.token_hex(16)
    backup_payload = {
        "operationId": op_id,
        "nodeUuid": nuuid,
        "ipv4": plan["ipv4"],
        "address": plan["address"],
        "managementPort": port,
        "panelIp": panel_ip,
        "createdAt": _iso(),
        "iptablesBefore": ipt_before,
        "ufwBefore": ufw_before,
        "sha256": _sha256_text(ipt_before + "\n---UFW---\n" + ufw_before),
        "rolledBack": False,
    }
    _write_json(_fw_backup_file(directory, op_id), backup_payload)

    ipt_after = transform_iptables_save(ipt_before, panel_ip, port) if ipt_before.strip() else ipt_before
    audit_before = combined_firewall_audit(ipt_before, ufw_before, panel_ip, port)

    try:
        _apply_reconciled_rules_remote(
            remote,
            ipt_after,
            audit_before["ufw"]["active"],
            audit_before["ufw"]["staleRuleNumbers"],
            panel_ip,
            port,
        )
        remote.run("true", timeout=15)
        ipt_verify = remote.run("iptables-save 2>/dev/null || true", timeout=15)
        ufw_verify = remote.run("LC_ALL=C ufw status numbered 2>/dev/null || true", timeout=15)
        audit_after = combined_firewall_audit(ipt_verify, ufw_verify, panel_ip, port)
        require(audit_after["loopbackAllowed"] and audit_after["currentPanelAllowed"],
                "Проверка фаервола после применения не подтвердила правила.")
        if verify_loopback:
            tun = remote.probe_loopback_tls(port)
            require(tun.get("ok") is True, "После правки фаервола 127.0.0.1 недоступен через SSH direct-tcpip.")
    except Exception as exc:
        try:
            _restore_firewall_backup_remote(remote, backup_payload)
            backup_payload["rolledBack"] = True
            _write_json(_fw_backup_file(directory, op_id), backup_payload)
        except Exception:
            pass
        if isinstance(exc, ManagementTunnelError):
            raise
        raise ManagementTunnelError("Применение правил фаервола не удалось; выполнен откат.") from None

    return {
        "status": "ok",
        "operationId": op_id,
        "nodeUuid": nuuid,
        "managementPort": port,
        "panelIp": panel_ip,
        "backupSha256": backup_payload["sha256"],
        "rollbackAvailable": True,
        "before": audit_before,
        "after": audit_after,
    }


def _restore_firewall_backup_remote(remote, backup_payload: dict):
    ipt_before = backup_payload.get("iptablesBefore") or ""
    if ipt_before.strip():
        encoded = ipt_before.encode("utf-8").hex()
        remote.run(
            f"set -e; tmp=$(mktemp); trap 'rm -f \"$tmp\"' EXIT; python3 -c 'import sys; sys.stdout.buffer.write(bytes.fromhex(\"{encoded}\"))' > \"$tmp\"; iptables-restore < \"$tmp\"",
            timeout=20,
        )


def firewall_rollback(
    panel,
    operation_id: str,
    *,
    directory: Path = STATE_DIR,
    remote_factory=ManagementRemote,
) -> dict:
    bfile = _fw_backup_file(directory, operation_id)
    backup = _read_json(bfile)
    require(isinstance(backup, dict) and backup.get("operationId") == operation_id, "Резервная копия фаервола не найдена.")
    expected_sha = _sha256_text((backup.get("iptablesBefore") or "") + "\n---UFW---\n" + (backup.get("ufwBefore") or ""))
    require(backup.get("sha256") == expected_sha, "Контрольная сумма резервной копии фаервола не совпадает.")

    remote = remote_factory(backup["ipv4"], backup["address"])
    _restore_firewall_backup_remote(remote, backup)
    remote.run("true", timeout=15)

    backup["rolledBack"] = True
    backup["rolledBackAt"] = _iso()
    _write_json(bfile, backup)

    return {
        "status": "ok",
        "operationId": operation_id,
        "nodeUuid": backup["nodeUuid"],
        "restoredSha256": expected_sha,
    }


# ---------------------------------------------------------------------------
# Per-node Reserve SSH Management Tunnel Lifecycle Automation
# (ENABLE / DISABLE / DELETE / CHECK / ROLLBACK)
# ---------------------------------------------------------------------------

MGMT_FW_SCRIPT = "/usr/local/sbin/rwx-management-fw.sh"
MGMT_FW_UNIT = "/etc/systemd/system/rwx-management-fw.service"
MGMT_FW_UNIT_NAME = "rwx-management-fw.service"
MGMT_BACKUP_DIR_PREFIX = "/root/rwx-management-tunnel-backup-"

_PRODUCT_FW_COMMENT_RE = re.compile(
    r'--comment\s+"?(?:rn-api(?:-lo|-panel)?|rwx-mgmt(?:-(?:lo|panel|drop))?)"?(?:\s|$)'
)
_SSH_KEY_TYPES = (
    "ssh-ed25519",
    "ssh-rsa",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
)
_FORBIDDEN_KEY_OPTIONS = ("pty", "agent-forwarding", "X11-forwarding", "user-rc")


def _is_product_fw_comment(line: str) -> bool:
    return bool(_PRODUCT_FW_COMMENT_RE.search(line))


def _is_tcp_port_match(line: str, port: int) -> bool:
    if not _is_port_match(line, port):
        return False
    if re.search(r"(?:^|\s)-p\s+udp(?:\s|$)", line):
        return False
    return bool(re.search(r"(?:^|\s)-p\s+(?:tcp|6)(?:\s|$)", line) or re.search(r"(?:^|\s)-m\s+tcp(?:\s|$)", line))


def detect_foreign_port_rules(
    iptables_text: str,
    panel_ip: str,
    port: int = 2222,
    ip6tables_text: str = "",
) -> list[str]:
    """Return INPUT rules on TCP port that are NOT product-owned and NOT allowed panel/lo ACCEPT rules."""
    foreign: list[str] = []

    def _scan(text: str, is_v6: bool):
        in_filter = False
        for raw in (text or "").splitlines():
            line = raw.strip()
            if line == "*filter":
                in_filter = True
                continue
            if line.startswith("*") or line == "COMMIT":
                in_filter = False
                continue
            if not in_filter or not line.startswith("-A INPUT "):
                continue
            if not _is_tcp_port_match(line, port):
                continue
            if _is_product_fw_comment(line):
                continue
            if not is_v6:
                if _is_lo_port_accept(line, port):
                    continue
                if re.search(r"-j\s+ACCEPT(?:\s|$)", line) and not re.search(r"!\s*-s\s+", line):
                    m_src = re.search(r"(?:^|\s)-s\s+([0-9.]+)(?:/32)?(?:\s|$)", line)
                    if m_src and m_src.group(1) == panel_ip:
                        # Existing allowed panel rule (e.g. Japan-Remnawave): preserve untouched.
                        continue
            foreign.append(("ip6:" if is_v6 else "ip4:") + line)

    _scan(iptables_text, False)
    _scan(ip6tables_text, True)
    return foreign


def build_persistent_fw_script(panel_ip: str, port: int, mode: str) -> str:
    """Build an idempotent POSIX sh script managing ONLY product-owned rules on port."""
    require(_valid_ipv4(panel_ip), "Некорректный IPv4 панели.")
    require(_valid_port(port), "Некорректный порт управления нодой.")
    require(mode in ("reserve", "direct"), "Некорректный режим фаервола.")

    lo_line = (
        '    $IPT -A INPUT -i lo -p tcp -m tcp --dport "$PORT" '
        '-m comment --comment rwx-mgmt-lo -j ACCEPT\n'
        if mode == "reserve"
        else ""
    )
    return (
        "#!/bin/sh\n"
        "# Remnawave X managed firewall rules for node management API port.\n"
        "# Idempotent POSIX sh: manages ONLY product-owned comments\n"
        "# (rwx-mgmt-lo, rwx-mgmt-panel, rwx-mgmt-drop, rn-api, rn-api-lo, rn-api-panel).\n"
        "# Never modifies SSH 22, Xray inbounds, UDP rules, or foreign rules.\n"
        "set -eu\n"
        "PATH=/usr/sbin:/usr/bin:/sbin:/bin\n"
        "export PATH\n"
        "\n"
        f"PORT={port}\n"
        f"PANEL={panel_ip}\n"
        f"MODE={mode}\n"
        'IPT="iptables -w 5"\n'
        'IP6="ip6tables -w 5"\n'
        "\n"
        "drop_product_rules() {\n"
        "    tool=$1\n"
        "    if out=$($tool -S INPUT 2>/dev/null); then\n"
        "        nums=$(printf '%s\\n' \"$out\" | awk -v p=\"$PORT\" '\n"
        "            /^-A INPUT / {\n"
        "                idx++\n"
        "                if ($0 !~ /(^| )-p (tcp|6)( |$)/) next\n"
        "                if ($0 !~ (\"(^| )--dport \" p \"( |$)\")) next\n"
        "                if ($0 !~ /(^| )-j (DROP|ACCEPT|REJECT)( |$)/) next\n"
        "                if ($0 ~ /(^| )--comment \"?(rwx-mgmt-(lo|panel|drop)|rn-api(-lo|-panel)?)\"?( |$)/) print idx\n"
        "            }')\n"
        "    else\n"
        "        nums=$($tool -L INPUT -n --line-numbers 2>/dev/null | awk -v p=\"$PORT\" '\n"
        "            $2 == \"DROP\" || $2 == \"ACCEPT\" || $2 == \"REJECT\" {\n"
        "                if ($3 != \"tcp\" && $3 != \"6\") next\n"
        "                has_port = 0\n"
        "                for (i = 4; i <= NF; i++) if ($i == \"dpt:\" p) { has_port = 1; break }\n"
        "                if (!has_port) next\n"
        "                if ($0 ~ /\\/\\* (rwx-mgmt-(lo|panel|drop)|rn-api(-lo|-panel)?) \\*\\//) print $1\n"
        "            }')\n"
        "    fi\n"
        "    for n in $(printf '%s\\n' \"$nums\" | sort -rn); do\n"
        "        [ -n \"$n\" ] && $tool -D INPUT \"$n\"\n"
        "    done\n"
        "}\n"
        "\n"
        'case "${1:-start}" in\n'
        "start)\n"
        '    drop_product_rules "$IPT"\n'
        + lo_line
        + '    $IPT -A INPUT -s "$PANEL/32" -p tcp -m tcp --dport "$PORT" -m comment --comment rwx-mgmt-panel -j ACCEPT\n'
        + '    $IPT -A INPUT ! -s "$PANEL/32" -p tcp -m tcp --dport "$PORT" -m comment --comment rwx-mgmt-drop -j DROP\n'
        + '    if command -v ip6tables >/dev/null 2>&1; then\n'
        + '        drop_product_rules "$IP6"\n'
        + '        $IP6 -A INPUT -p tcp -m tcp --dport "$PORT" -m comment --comment rwx-mgmt-drop -j DROP\n'
        + '    fi\n'
        + "    ;;\n"
        + "stop)\n"
        + '    drop_product_rules "$IPT"\n'
        + '    if command -v ip6tables >/dev/null 2>&1; then\n'
        + '        drop_product_rules "$IP6"\n'
        + '    fi\n'
        + "    ;;\n"
        + "*)\n"
        + '    echo "usage: $0 start|stop" >&2\n'
        + "    exit 2\n"
        + "    ;;\n"
        + "esac\n"
    )


def build_persistent_fw_unit(port: int) -> str:
    require(_valid_port(port), "Некорректный порт управления нодой.")
    return (
        "[Unit]\n"
        f"Description=Remnawave X management tunnel firewall (port {port})\n"
        "After=network-online.target docker.service\n"
        "\n"
        "[Service]\n"
        "Type=oneshot\n"
        "RemainAfterExit=yes\n"
        f"ExecStart={MGMT_FW_SCRIPT} start\n"
        f"ExecStop={MGMT_FW_SCRIPT} stop\n"
        "\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    )


def _split_authorized_key_options(options_str: str) -> list[str]:
    if not options_str:
        return []
    out: list[str] = []
    buf: list[str] = []
    in_quote = False
    escaped = False
    for ch in options_str:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if ch == "\\" and in_quote:
            buf.append(ch)
            escaped = True
            continue
        if ch == '"':
            in_quote = not in_quote
            buf.append(ch)
            continue
        if ch == "," and not in_quote:
            tok = "".join(buf).strip()
            if tok:
                out.append(tok)
            buf = []
            continue
        buf.append(ch)
    tok = "".join(buf).strip()
    if tok:
        out.append(tok)
    return out


def parse_authorized_key_line(line: str):
    """Parse one authorized_keys line into (options_str, key_type, key_blob, comment) or None."""
    s = line.strip()
    if not s or s.startswith("#"):
        return None
    in_quote = False
    escaped = False
    for idx, ch in enumerate(s):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_quote:
            escaped = True
            continue
        if ch == '"':
            in_quote = not in_quote
            continue
        if ch.isspace() and not in_quote:
            first = s[:idx]
            rest = s[idx:].lstrip()
            if first in _SSH_KEY_TYPES:
                parts = rest.split(None, 1)
                if not parts:
                    return None
                return ("", first, parts[0], parts[1] if len(parts) > 1 else "")
            rest_parts = rest.split(None, 2)
            if len(rest_parts) >= 2 and rest_parts[0] in _SSH_KEY_TYPES:
                return (first, rest_parts[0], rest_parts[1], rest_parts[2] if len(rest_parts) > 2 else "")
            return None
    return None


def inspect_panel_key_options(
    auth_keys_text: str,
    key_type: str,
    key_blob: str,
    panel_ip: str,
    port: int,
) -> dict:
    matches = []
    for raw in (auth_keys_text or "").splitlines():
        parsed = parse_authorized_key_line(raw)
        if parsed and parsed[1] == key_type and parsed[2] == key_blob:
            matches.append(parsed)
    if not matches:
        return {
            "present": False,
            "duplicateCount": 0,
            "hasRestrict": False,
            "hasPortForwarding": False,
            "hasPermitOpen": False,
            "hasFromPanel": False,
            "forbiddenOptions": [],
            "readyForReserve": False,
            "directOnly": False,
        }
    opts = _split_authorized_key_options(matches[0][0])
    has_restrict = "restrict" in opts
    has_pf = "port-forwarding" in opts
    expected_po = f'permitopen="127.0.0.1:{port}"'
    has_po = expected_po in opts
    expected_from = f'from="{panel_ip}"'
    has_from = expected_from in opts
    forbidden = [o for o in opts if o in _FORBIDDEN_KEY_OPTIONS]
    any_po = any(o.startswith("permitopen=") for o in opts)
    ready_reserve = (
        len(matches) == 1
        and has_restrict
        and has_pf
        and has_po
        and has_from
        and not forbidden
    )
    direct_only = (
        len(matches) == 1
        and has_restrict
        and not has_pf
        and not any_po
        and has_from
        and not forbidden
    )
    return {
        "present": True,
        "duplicateCount": len(matches),
        "hasRestrict": has_restrict,
        "hasPortForwarding": has_pf,
        "hasPermitOpen": has_po,
        "hasFromPanel": has_from,
        "forbiddenOptions": forbidden,
        "readyForReserve": ready_reserve,
        "directOnly": direct_only,
    }


def rewrite_authorized_keys_for_panel(
    auth_keys_text: str,
    key_type: str,
    key_blob: str,
    panel_ip: str,
    port: int,
    *,
    allow_forwarding: bool,
) -> tuple[str, bool]:
    """Rewrite ONLY the panel key line in authorized_keys; preserve all other lines verbatim."""
    require(_valid_ipv4(panel_ip), "Некорректный IPv4 панели.")
    require(_valid_port(port), "Некорректный порт управления нодой.")
    require(key_type in _SSH_KEY_TYPES and bool(key_blob) and " " not in key_blob, "Некорректный служебный SSH-ключ панели.")

    lines = (auth_keys_text or "").splitlines()
    found_idx = None
    out: list[str] = []

    if allow_forwarding:
        opts = f'restrict,port-forwarding,permitopen="127.0.0.1:{port}",from="{panel_ip}"'
    else:
        opts = f'restrict,from="{panel_ip}"'

    for raw in lines:
        parsed = parse_authorized_key_line(raw)
        if parsed and parsed[1] == key_type and parsed[2] == key_blob:
            if found_idx is None:
                found_idx = len(out)
                suffix = f" {parsed[3]}" if parsed[3] else ""
                out.append(f"{opts} {key_type} {key_blob}{suffix}")
            continue
        out.append(raw)

    require(found_idx is not None, "Служебный SSH-ключ панели не найден в authorized_keys ноды.")
    new_text = "\n".join(out) + "\n"
    orig_norm = auth_keys_text if (auth_keys_text or "").endswith("\n") else (auth_keys_text or "") + "\n"
    return new_text, (new_text != orig_norm)


def _lifecycle_backup_dir(directory: Path) -> Path:
    return _safe_dir(directory / "lifecycle-backups")


def _lifecycle_backup_file(directory: Path, op_id: str) -> Path:
    require(isinstance(op_id, str) and bool(IDENT.fullmatch(op_id)), "Некорректный идентификатор операции.")
    return _lifecycle_backup_dir(directory) / f"{op_id}.json"


def _recent_lifecycle_operations(directory: Path, node_uuid: str, limit: int = 10) -> list[dict]:
    bdir = directory / "lifecycle-backups"
    if not bdir.exists():
        return []
    items = []
    for path in bdir.glob("*.json"):
        data = _read_json(path)
        if isinstance(data, dict) and data.get("nodeUuid") == node_uuid and data.get("operationId"):
            items.append({
                "operationId": data["operationId"],
                "action": data.get("action"),
                "createdAt": data.get("createdAt"),
                "backupDir": data.get("backupDir"),
                "rolledBack": data.get("rolledBack") is True,
                "rolledBackAt": data.get("rolledBackAt"),
            })
    items.sort(key=lambda x: x.get("createdAt") or "", reverse=True)
    return items[:limit]


def _snapshot_checksum(snapshot: dict) -> str:
    canonical = json.dumps(
        {
            "authorizedKeys": snapshot.get("authorizedKeys") or "",
            "iptables": snapshot.get("iptables") or "",
            "ip6tables": snapshot.get("ip6tables") or "",
            "ufw": snapshot.get("ufw") or "",
            "fwScript": snapshot.get("fwScript"),
            "fwUnit": snapshot.get("fwUnit"),
            "unitEnabled": snapshot.get("unitEnabled") or "absent",
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return _sha256_text(canonical)


def _read_node_lifecycle_snapshot(remote) -> dict:
    """Read authorized_keys, firewall rules, and persistent unit state from the node (read-only)."""
    if hasattr(remote, "read_lifecycle_snapshot"):
        return remote.read_lifecycle_snapshot()
    script = (
        "set -eu\n"
        "b64() { base64 | tr -d '\\n'; }\n"
        "ak=''; [ -f /root/.ssh/authorized_keys ] && ak=$(b64 < /root/.ssh/authorized_keys)\n"
        "i4=$(iptables-save 2>/dev/null | b64 || true)\n"
        "i6=$(ip6tables-save 2>/dev/null | b64 || true)\n"
        "uf=$(LC_ALL=C ufw status numbered 2>/dev/null | b64 || true)\n"
        f"sc_ex=0; sc=''; if [ -f {MGMT_FW_SCRIPT} ]; then sc_ex=1; sc=$(b64 < {MGMT_FW_SCRIPT}); fi\n"
        f"un_ex=0; un=''; if [ -f {MGMT_FW_UNIT} ]; then un_ex=1; un=$(b64 < {MGMT_FW_UNIT}); fi\n"
        "en=absent\n"
        "if command -v systemctl >/dev/null 2>&1; then\n"
        f"  en=$(systemctl is-enabled {MGMT_FW_UNIT_NAME} 2>/dev/null || echo absent)\n"
        "fi\n"
        "sd=0; [ -d /run/systemd/system ] && sd=1\n"
        "printf 'AK=%s\\nI4=%s\\nI6=%s\\nUF=%s\\nSC_EX=%s\\nSC=%s\\nUN_EX=%s\\nUN=%s\\nEN=%s\\nSD=%s\\n' "
        '"$ak" "$i4" "$i6" "$uf" "$sc_ex" "$sc" "$un_ex" "$un" "$en" "$sd"\n'
    )
    out = remote.run(script, timeout=20)
    kv = {}
    for line in out.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            kv[k.strip()] = v.strip()

    def _dec(k: str) -> str:
        raw = kv.get(k, "")
        if not raw:
            return ""
        return base64.b64decode(raw.encode("ascii")).decode("utf-8", "replace")

    return {
        "authorizedKeys": _dec("AK"),
        "iptables": _dec("I4"),
        "ip6tables": _dec("I6"),
        "ufw": _dec("UF"),
        "fwScript": _dec("SC") if kv.get("SC_EX") == "1" else None,
        "fwUnit": _dec("UN") if kv.get("UN_EX") == "1" else None,
        "unitEnabled": kv.get("EN", "absent"),
        "systemdRunning": kv.get("SD") == "1",
    }


def _save_node_backup_remote(remote, op_id: str, action: str, node_uuid: str, snapshot: dict, sha: str) -> str:
    require(bool(IDENT.fullmatch(op_id)), "Некорректный идентификатор операции.")
    bdir = f"{MGMT_BACKUP_DIR_PREFIX}{op_id}"
    if hasattr(remote, "save_lifecycle_backup"):
        remote.save_lifecycle_backup(bdir, op_id, action, node_uuid, snapshot, sha)
        return bdir
    meta = json.dumps(
        {"operationId": op_id, "action": action, "nodeUuid": node_uuid, "createdAt": _iso(), "sha256": sha},
        sort_keys=True,
    )
    def _b64(text: str) -> str:
        return base64.b64encode(text.encode("utf-8")).decode("ascii")

    parts = [
        "set -eu",
        "umask 077",
        f"B={shlex.quote(bdir)}",
        '[ ! -L "$B" ] && mkdir -m 700 -p "$B"',
        f"printf '%s' '{_b64(snapshot.get('authorizedKeys') or '')}' | base64 -d > \"$B/authorized_keys\"",
        'chmod 600 "$B/authorized_keys"',
        f"printf '%s' '{_b64(snapshot.get('iptables') or '')}' | base64 -d > \"$B/iptables-save.txt\"",
        f"printf '%s' '{_b64(snapshot.get('ip6tables') or '')}' | base64 -d > \"$B/ip6tables-save.txt\"",
        f"printf '%s' '{_b64(snapshot.get('ufw') or '')}' | base64 -d > \"$B/ufw-status.txt\"",
        f"printf '%s\\n' {shlex.quote(snapshot.get('unitEnabled') or 'absent')} > \"$B/unit-enabled.txt\"",
        f"printf '%s' '{_b64(meta)}' | base64 -d > \"$B/meta.json\"",
    ]
    if snapshot.get("fwScript") is not None:
        parts.append(f"printf '%s' '{_b64(snapshot['fwScript'])}' | base64 -d > \"$B/rwx-management-fw.sh\"")
    if snapshot.get("fwUnit") is not None:
        parts.append(f"printf '%s' '{_b64(snapshot['fwUnit'])}' | base64 -d > \"$B/rwx-management-fw.service\"")
    remote.run("\n".join(parts) + "\n", timeout=20)
    return bdir


def _write_authorized_keys_remote(remote, new_text: str):
    if hasattr(remote, "write_authorized_keys"):
        remote.write_authorized_keys(new_text)
        return
    enc = base64.b64encode(new_text.encode("utf-8")).decode("ascii")
    script = (
        "set -eu\n"
        '[ "$(id -u)" = 0 ]\n'
        "umask 077\n"
        "dir=/root/.ssh\n"
        "file=$dir/authorized_keys\n"
        '[ ! -L "$dir" ] && [ -d "$dir" ]\n'
        '[ ! -L "$file" ] && [ -f "$file" ]\n'
        '[ ! -L "$dir/.rwx-bridge-enrollment.lock" ]\n'
        'exec 9>"$dir/.rwx-bridge-enrollment.lock"\n'
        "flock -x 9\n"
        'tmp=$(mktemp "$dir/.rwx-mgmt-ak.XXXXXX")\n'
        'trap \'rm -f -- "$tmp"\' EXIT HUP INT TERM\n'
        f"printf '%s' '{enc}' | base64 -d > \"$tmp\"\n"
        'chmod 600 "$tmp"\n'
        'mv -f -- "$tmp" "$file"\n'
        "trap - EXIT HUP INT TERM\n"
    )
    remote.run(script, timeout=20)


def _install_persistent_fw_remote(remote, script_text: str, unit_text: str):
    if hasattr(remote, "install_persistent_fw"):
        remote.install_persistent_fw(script_text, unit_text)
        return
    sc_b64 = base64.b64encode(script_text.encode("utf-8")).decode("ascii")
    un_b64 = base64.b64encode(unit_text.encode("utf-8")).decode("ascii")
    script = (
        "set -eu\n"
        "umask 022\n"
        f"[ ! -L {MGMT_FW_SCRIPT} ]\n"
        f"[ ! -L {MGMT_FW_UNIT} ]\n"
        "mkdir -p /usr/local/sbin /etc/systemd/system\n"
        "tmp_s=$(mktemp /usr/local/sbin/.rwx-mgmt-fw.XXXXXX)\n"
        "tmp_u=$(mktemp /etc/systemd/system/.rwx-mgmt-unit.XXXXXX)\n"
        'trap \'rm -f -- "$tmp_s" "$tmp_u"\' EXIT HUP INT TERM\n'
        f"printf '%s' '{sc_b64}' | base64 -d > \"$tmp_s\"\n"
        'chmod 755 "$tmp_s"\n'
        f'mv -f -- "$tmp_s" {MGMT_FW_SCRIPT}\n'
        f"printf '%s' '{un_b64}' | base64 -d > \"$tmp_u\"\n"
        'chmod 644 "$tmp_u"\n'
        f'mv -f -- "$tmp_u" {MGMT_FW_UNIT}\n'
        "trap - EXIT HUP INT TERM\n"
        "if command -v systemctl >/dev/null 2>&1; then\n"
        "  if [ -d /run/systemd/system ]; then\n"
        "    systemctl daemon-reload\n"
        f"    systemctl enable {MGMT_FW_UNIT_NAME} >/dev/null 2>&1\n"
        f"    systemctl restart {MGMT_FW_UNIT_NAME}\n"
        "  else\n"
        f"    {MGMT_FW_SCRIPT} start\n"
        f"    systemctl enable {MGMT_FW_UNIT_NAME} >/dev/null 2>&1 || true\n"
        "  fi\n"
        "else\n"
        f"  {MGMT_FW_SCRIPT} start\n"
        "fi\n"
    )
    remote.run(script, timeout=30)


def _remove_persistent_fw_remote(remote, port: int):
    require(_valid_port(port), "Некорректный порт управления нодой.")
    if hasattr(remote, "remove_persistent_fw"):
        remote.remove_persistent_fw(port)
        return
    script = (
        "set -eu\n"
        "PATH=/usr/sbin:/usr/bin:/sbin:/bin; export PATH\n"
        f"PORT={port}\n"
        "if command -v systemctl >/dev/null 2>&1; then\n"
        "  if [ -d /run/systemd/system ]; then\n"
        f"    systemctl stop {MGMT_FW_UNIT_NAME} >/dev/null 2>&1 || true\n"
        f"    systemctl disable {MGMT_FW_UNIT_NAME} >/dev/null 2>&1 || true\n"
        "  else\n"
        f"    systemctl disable {MGMT_FW_UNIT_NAME} >/dev/null 2>&1 || true\n"
        "  fi\n"
        "fi\n"
        f"if [ -x {MGMT_FW_SCRIPT} ]; then {MGMT_FW_SCRIPT} stop || true; fi\n"
        f"rm -f {MGMT_FW_UNIT} {MGMT_FW_SCRIPT}\n"
        "if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then\n"
        "  systemctl daemon-reload || true\n"
        "fi\n"
        "drop_product_rules() {\n"
        "  tool=$1\n"
        "  if out=$($tool -S INPUT 2>/dev/null); then\n"
        "    nums=$(printf '%s\\n' \"$out\" | awk -v p=\"$PORT\" '\n"
        "      /^-A INPUT / {\n"
        "        idx++\n"
        "        if ($0 !~ /(^| )-p (tcp|6)( |$)/) next\n"
        "        if ($0 !~ (\"(^| )--dport \" p \"( |$)\")) next\n"
        "        if ($0 !~ /(^| )-j (DROP|ACCEPT|REJECT)( |$)/) next\n"
        "        if ($0 ~ /(^| )--comment \"?(rwx-mgmt-(lo|panel|drop)|rn-api(-lo|-panel)?)\"?( |$)/) print idx\n"
        "      }')\n"
        "  else\n"
        "    nums=$($tool -L INPUT -n --line-numbers 2>/dev/null | awk -v p=\"$PORT\" '\n"
        "      $2 == \"DROP\" || $2 == \"ACCEPT\" || $2 == \"REJECT\" {\n"
        "        if ($3 != \"tcp\" && $3 != \"6\") next\n"
        "        has_port = 0\n"
        "        for (i = 4; i <= NF; i++) if ($i == \"dpt:\" p) { has_port = 1; break }\n"
        "        if (!has_port) next\n"
        "        if ($0 ~ /\\/\\* (rwx-mgmt-(lo|panel|drop)|rn-api(-lo|-panel)?) \\*\\//) print $1\n"
        "      }')\n"
        "  fi\n"
        "  for n in $(printf '%s\\n' \"$nums\" | sort -rn); do\n"
        "    [ -n \"$n\" ] && $tool -D INPUT \"$n\"\n"
        "  done\n"
        "}\n"
        'drop_product_rules "iptables -w 5"\n'
        'if command -v ip6tables >/dev/null 2>&1; then drop_product_rules "ip6tables -w 5"; fi\n'
    )
    remote.run(script, timeout=30)


def _restore_lifecycle_backup_remote(remote, backup_payload: dict):
    if hasattr(remote, "restore_lifecycle_backup"):
        remote.restore_lifecycle_backup(backup_payload)
        return
    snap = backup_payload.get("snapshot") or {}
    if snap.get("authorizedKeys") is not None:
        _write_authorized_keys_remote(remote, snap["authorizedKeys"])
    ipt4 = snap.get("iptables") or ""
    if ipt4.strip():
        enc4 = base64.b64encode(ipt4.encode("utf-8")).decode("ascii")
        remote.run(
            "set -eu; tmp=$(mktemp); trap 'rm -f \"$tmp\"' EXIT; "
            f"printf '%s' '{enc4}' | base64 -d > \"$tmp\"; iptables-restore < \"$tmp\"",
            timeout=20,
        )
    ipt6 = snap.get("ip6tables") or ""
    if ipt6.strip():
        enc6 = base64.b64encode(ipt6.encode("utf-8")).decode("ascii")
        remote.run(
            "set -eu; if command -v ip6tables-restore >/dev/null 2>&1; then "
            "tmp=$(mktemp); trap 'rm -f \"$tmp\"' EXIT; "
            f"printf '%s' '{enc6}' | base64 -d > \"$tmp\"; ip6tables-restore < \"$tmp\"; fi",
            timeout=20,
        )
    fw_script = snap.get("fwScript")
    fw_unit = snap.get("fwUnit")
    unit_enabled = snap.get("unitEnabled") or "absent"
    parts = ["set -eu", "umask 022"]
    if fw_script is not None:
        sc_b64 = base64.b64encode(fw_script.encode("utf-8")).decode("ascii")
        parts.append(f"printf '%s' '{sc_b64}' | base64 -d > {MGMT_FW_SCRIPT} && chmod 755 {MGMT_FW_SCRIPT}")
    else:
        parts.append(f"rm -f {MGMT_FW_SCRIPT}")
    if fw_unit is not None:
        un_b64 = base64.b64encode(fw_unit.encode("utf-8")).decode("ascii")
        parts.append(f"printf '%s' '{un_b64}' | base64 -d > {MGMT_FW_UNIT} && chmod 644 {MGMT_FW_UNIT}")
    else:
        parts.append(f"rm -f {MGMT_FW_UNIT}")
    parts.append("if command -v systemctl >/dev/null 2>&1; then")
    parts.append("  [ -d /run/systemd/system ] && systemctl daemon-reload || true")
    if fw_unit is not None and unit_enabled == "enabled":
        parts.append(f"  systemctl enable {MGMT_FW_UNIT_NAME} >/dev/null 2>&1 || true")
    else:
        parts.append(f"  systemctl disable {MGMT_FW_UNIT_NAME} >/dev/null 2>&1 || true")
    parts.append("fi")
    remote.run("\n".join(parts) + "\n", timeout=30)


def _node_and_panel_ip(panel, node_uuid: str, panel_ip_fn):
    nuuid = b.uid(node_uuid)
    node = panel.node(nuuid)
    ipv4 = b.resolve_node_address(node.get("address"))
    port = int(node.get("port") or 2222)
    require(_valid_port(port), "Некорректный порт управления нодой.")
    panel_ip = panel_ip_fn()
    require(_valid_ipv4(panel_ip), "Не удалось определить публичный IPv4 панели.")
    return nuuid, node, ipv4, port, panel_ip


def _panel_pubkey_from_remote(remote) -> tuple[str, str]:
    key_type, key_blob = remote.panel_public_key()
    require(key_type in _SSH_KEY_TYPES and bool(key_blob), "Не удалось прочитать публичный служебный SSH-ключ панели.")
    return key_type, key_blob


def lifecycle_check(
    panel,
    node_uuid: str,
    *,
    directory: Path = STATE_DIR,
    remote_factory=ManagementRemote,
    panel_ip_fn=_detect_panel_public_ip,
    enrolled_fn=None,
) -> dict:
    """Read-only per-node readiness and compliance check for reserve SSH tunnel."""
    nuuid, node, ipv4, port, panel_ip = _node_and_panel_ip(panel, node_uuid, panel_ip_fn)
    state = _read_json(_state_file(directory, nuuid))
    route_state = _node_route_state(node, state)
    recent_ops = _recent_lifecycle_operations(directory, nuuid)
    last_op = recent_ops[0]["operationId"] if recent_ops else None
    node_connected = node.get("isConnected") is True and node.get("isDisabled") is not True

    checks = {
        "enrolled": False,
        "sshReachable": False,
        "keyOptionsOk": False,
        "firewallRulesOk": False,
        "persistentUnitInstalled": False,
        "persistentUnitEnabled": False,
        "tunnelForwardOk": False,
        "nodeConnectedInPanel": node_connected,
    }
    reasons: list[str] = []
    if not node_connected:
        reasons.append("Нода не подключена в панели или отключена.")

    if enrolled_fn is not None:
        is_enrolled = bool(enrolled_fn(ipv4, node.get("address")))
    else:
        is_enrolled = len(b.enrolled_targets(ipv4, node.get("address"))) == 1

    if not is_enrolled:
        reasons.append("SSH-доступ к ноде не настроен (выполните подключение SSH).")
        return {
            "status": "ok",
            "nodeUuid": nuuid,
            "managementPort": port,
            "panelIp": panel_ip,
            "routeState": route_state,
            "lifecycleState": "not_configured",
            "allPassed": False,
            "checks": checks,
            "keyAudit": None,
            "firewallAudit": None,
            "foreignRules": [],
            "lastOperationId": last_op,
            "rollbackAvailable": bool(last_op),
            "recentOperations": recent_ops,
            "reasons": reasons,
        }

    checks["enrolled"] = True
    try:
        remote = remote_factory(ipv4, node.get("address"))
        remote.run("true", timeout=15)
        checks["sshReachable"] = True
    except Exception:
        reasons.append("SSH до ноды недоступен.")
        return {
            "status": "ok",
            "nodeUuid": nuuid,
            "managementPort": port,
            "panelIp": panel_ip,
            "routeState": route_state,
            "lifecycleState": "partial",
            "allPassed": False,
            "checks": checks,
            "keyAudit": None,
            "firewallAudit": None,
            "foreignRules": [],
            "lastOperationId": last_op,
            "rollbackAvailable": bool(last_op),
            "recentOperations": recent_ops,
            "reasons": reasons,
        }

    key_type, key_blob = _panel_pubkey_from_remote(remote)
    snap = _read_node_lifecycle_snapshot(remote)
    key_audit = inspect_panel_key_options(snap["authorizedKeys"], key_type, key_blob, panel_ip, port)
    checks["keyOptionsOk"] = key_audit["readyForReserve"]
    if not key_audit["present"]:
        reasons.append("Служебный ключ панели не найден в authorized_keys ноды.")
    elif not key_audit["readyForReserve"]:
        reasons.append(
            f'Опции ключа панели не содержат restrict,port-forwarding,permitopen="127.0.0.1:{port}",from="{panel_ip}".'
        )

    foreign_rules = detect_foreign_port_rules(snap["iptables"], panel_ip, port, snap["ip6tables"])
    fw_audit = combined_firewall_audit(snap["iptables"], snap["ufw"], panel_ip, port)
    checks["firewallRulesOk"] = (
        fw_audit["loopbackAllowed"]
        and fw_audit["currentPanelAllowed"]
        and not fw_audit["stalePanelIps"]
        and not foreign_rules
        and fw_audit["iptables"]["hasDropRule"]
    )
    if foreign_rules:
        reasons.append(f"Обнаружены посторонние правила фаервола на порту {port}: {', '.join(foreign_rules[:3])}.")
    elif not checks["firewallRulesOk"]:
        reasons.append(f"Правила фаервола на порту {port} не соответствуют целевому набору (lo ACCEPT, panel ACCEPT, DROP остальных).")

    unit_installed = snap["fwScript"] is not None and snap["fwUnit"] is not None
    unit_enabled = snap["unitEnabled"] == "enabled"
    checks["persistentUnitInstalled"] = unit_installed
    checks["persistentUnitEnabled"] = unit_enabled
    if not unit_installed:
        reasons.append(f"Постоянный юнит/скрипт {MGMT_FW_UNIT_NAME} не установлен.")
    elif not unit_enabled:
        reasons.append(f"Юнит {MGMT_FW_UNIT_NAME} не включён в автозагрузку ({snap['unitEnabled']}).")

    tun = remote.probe_loopback_tls(port)
    checks["tunnelForwardOk"] = tun.get("ok") is True
    if not checks["tunnelForwardOk"]:
        reasons.append(f"Проброс через SSH-туннель к 127.0.0.1:{port} не работает ({tun.get('reason') or 'failed'}).")

    all_passed = all(checks.values())
    if all_passed:
        lifecycle_state = "enabled"
    elif (not unit_installed) and key_audit["directOnly"] and not fw_audit["iptables"]["hasDropRule"]:
        lifecycle_state = "not_configured"
    elif key_audit["directOnly"] and not checks["tunnelForwardOk"]:
        lifecycle_state = "disabled"
    else:
        lifecycle_state = "partial"

    return {
        "status": "ok",
        "nodeUuid": nuuid,
        "managementPort": port,
        "panelIp": panel_ip,
        "routeState": route_state,
        "lifecycleState": lifecycle_state,
        "allPassed": all_passed,
        "checks": checks,
        "keyAudit": key_audit,
        "firewallAudit": fw_audit,
        "foreignRules": foreign_rules,
        "lastOperationId": last_op,
        "rollbackAvailable": bool(last_op),
        "recentOperations": recent_ops,
        "reasons": reasons,
    }


def _lifecycle_plan_common(
    panel,
    node_uuid: str,
    kind: str,
    *,
    directory: Path = STATE_DIR,
    remote_factory=ManagementRemote,
    direct_probe_fn=probe_direct_tls,
    panel_ip_fn=_detect_panel_public_ip,
    enrolled_fn=None,
) -> dict:
    require(kind in ("enable", "disable", "delete"), "Некорректный тип плана.")
    nuuid, node, ipv4, port, panel_ip = _node_and_panel_ip(panel, node_uuid, panel_ip_fn)
    state = _read_json(_state_file(directory, nuuid))
    route_state = _node_route_state(node, state)

    if enrolled_fn is not None:
        is_enrolled = bool(enrolled_fn(ipv4, node.get("address")))
    else:
        is_enrolled = len(b.enrolled_targets(ipv4, node.get("address"))) == 1
    require(is_enrolled, "Нода не подключена по SSH; автоматизация невозможна.")

    remote = remote_factory(ipv4, node.get("address"))
    remote.run("true", timeout=15)
    key_type, key_blob = _panel_pubkey_from_remote(remote)
    snap = _read_node_lifecycle_snapshot(remote)
    key_audit = inspect_panel_key_options(snap["authorizedKeys"], key_type, key_blob, panel_ip, port)
    foreign_rules = detect_foreign_port_rules(snap["iptables"], panel_ip, port, snap["ip6tables"])
    fw_audit = combined_firewall_audit(snap["iptables"], snap["ufw"], panel_ip, port)

    reasons: list[str] = []
    planned: list[str] = []

    if not key_audit["present"]:
        reasons.append("Служебный SSH-ключ панели не найден в authorized_keys ноды.")
    if foreign_rules:
        reasons.append(
            f"Обнаружены посторонние или неоднозначные правила фаервола на порту {port}; автоматическое изменение отклонено."
        )

    if kind in ("disable", "delete") and route_state == "reverse_active":
        direct_probe = direct_probe_fn(ipv4, port)
        if not direct_probe.get("ok"):
            reasons.append("Нода сейчас работает через резерв, а прямой путь недоступен; отключение/удаление заблокировано.")
        else:
            planned.append("Переключить управление нодой с резервного пути обратно на прямой.")

    if kind == "enable":
        if not key_audit["readyForReserve"]:
            planned.append(
                f'Обновить строку ключа панели в /root/.ssh/authorized_keys: restrict,port-forwarding,permitopen="127.0.0.1:{port}",from="{panel_ip}".'
            )
        planned.append(
            f"Применить постоянные правила фаервола для TCP/{port} (lo ACCEPT, {panel_ip} ACCEPT, DROP остальных + IPv6 DROP) через {MGMT_FW_SCRIPT} и {MGMT_FW_UNIT_NAME}."
        )
        if fw_audit["stalePanelIps"]:
            planned.append(f"Очистить устаревшие IP в правилах продукта: {', '.join(fw_audit['stalePanelIps'])}.")
        planned.append("Выполнить полную проверку (check) после применения.")
    elif kind == "disable":
        if not key_audit["directOnly"]:
            planned.append(
                f'Убрать port-forwarding/permitopen из строки ключа панели в /root/.ssh/authorized_keys (сохранить restrict,from="{panel_ip}").'
            )
        planned.append(
            f"Перевести постоянные правила фаервола TCP/{port} в режим только прямого доступа (без lo ACCEPT, {panel_ip} ACCEPT, DROP остальных)."
        )
    elif kind == "delete":
        if snap["fwUnit"] is not None or snap["fwScript"] is not None:
            planned.append(f"Отключить и удалить {MGMT_FW_UNIT_NAME} и {MGMT_FW_SCRIPT}.")
        planned.append(f"Удалить только правила фаервола продукта (rwx-mgmt-*/rn-api*) на TCP/{port}, не трогая посторонние правила.")
        if key_audit["present"] and not key_audit["directOnly"]:
            planned.append("Убрать опции проброса порта из строки ключа панели (сохранить SSH-подключение).")
        planned.append("Очистить локальное состояние туннеля на панели (бэкапы для отката сохраняются).")

    safe = len(reasons) == 0
    plan_id = secrets.token_hex(16)
    now = time.time()
    snap_sha = _snapshot_checksum(snap)
    plan_doc = {
        "planId": plan_id,
        "kind": f"lifecycle_{kind}",
        "nodeUuid": nuuid,
        "ipv4": ipv4,
        "address": node.get("address"),
        "managementPort": port,
        "panelIp": panel_ip,
        "snapshotSha256": snap_sha,
        "safeToApply": safe,
        "plannedActions": planned,
        "foreignRules": foreign_rules,
        "reasons": reasons,
        "createdAt": now,
        "expiresAt": now + PLAN_TTL,
    }
    _write_json(_plan_file(directory, plan_id), plan_doc)

    return {
        "status": "ok",
        "planId": plan_id,
        "action": kind,
        "nodeUuid": nuuid,
        "managementPort": port,
        "panelIp": panel_ip,
        "routeState": route_state,
        "safeToApply": safe,
        "applyEnabled": safe,
        "plannedActions": planned,
        "foreignRules": foreign_rules,
        "reasons": reasons,
        "keyAudit": key_audit,
        "firewallAudit": fw_audit,
        "expiresAt": _iso(plan_doc["expiresAt"]),
    }


def lifecycle_enable_plan(panel, node_uuid: str, **kwargs) -> dict:
    return _lifecycle_plan_common(panel, node_uuid, "enable", **kwargs)


def lifecycle_disable_plan(panel, node_uuid: str, **kwargs) -> dict:
    return _lifecycle_plan_common(panel, node_uuid, "disable", **kwargs)


def lifecycle_delete_plan(panel, node_uuid: str, **kwargs) -> dict:
    return _lifecycle_plan_common(panel, node_uuid, "delete", **kwargs)


def _load_lifecycle_plan(directory: Path, plan_id: str, expected_kind: str) -> dict:
    plan_file = _plan_file(directory, plan_id)
    plan = _read_json(plan_file)
    require(isinstance(plan, dict) and plan.get("kind") == expected_kind, "План операции не найден или уже использован.")
    require(time.time() <= float(plan.get("expiresAt", 0)), "Срок действия плана истёк; повторите предварительную проверку.")
    require(plan.get("safeToApply") is True, "План не прошёл проверку безопасности; применение запрещено.")
    plan_file.unlink(missing_ok=True)
    return plan


def lifecycle_enable_apply(
    panel,
    plan_id: str,
    *,
    directory: Path = STATE_DIR,
    remote_factory=ManagementRemote,
    panel_ip_fn=_detect_panel_public_ip,
    enrolled_fn=None,
) -> dict:
    plan = _load_lifecycle_plan(directory, plan_id, "lifecycle_enable")
    nuuid = plan["nodeUuid"]
    node = panel.node(nuuid)
    ipv4 = b.resolve_node_address(node.get("address"))
    port = int(node.get("port") or 2222)
    panel_ip = plan["panelIp"]
    require(ipv4 == plan["ipv4"] and port == plan["managementPort"], "Параметры ноды изменились после плана.")

    remote = remote_factory(ipv4, node.get("address"))
    remote.run("true", timeout=15)
    key_type, key_blob = _panel_pubkey_from_remote(remote)
    snap_before = _read_node_lifecycle_snapshot(remote)

    foreign_rules = detect_foreign_port_rules(snap_before["iptables"], panel_ip, port, snap_before["ip6tables"])
    require(not foreign_rules, "Обнаружены посторонние правила фаервола на порту управления; применение отменено.")

    op_id = secrets.token_hex(16)
    snap_sha = _snapshot_checksum(snap_before)
    backup_dir = _save_node_backup_remote(remote, op_id, "enable", nuuid, snap_before, snap_sha)
    backup_payload = {
        "operationId": op_id,
        "action": "enable",
        "nodeUuid": nuuid,
        "ipv4": ipv4,
        "address": node.get("address"),
        "managementPort": port,
        "panelIp": panel_ip,
        "backupDir": backup_dir,
        "createdAt": _iso(),
        "sha256": snap_sha,
        "snapshot": snap_before,
        "rolledBack": False,
    }
    _write_json(_lifecycle_backup_file(directory, op_id), backup_payload)

    try:
        new_ak, _ = rewrite_authorized_keys_for_panel(
            snap_before["authorizedKeys"], key_type, key_blob, panel_ip, port, allow_forwarding=True
        )
        _write_authorized_keys_remote(remote, new_ak)
        script_text = build_persistent_fw_script(panel_ip, port, "reserve")
        unit_text = build_persistent_fw_unit(port)
        _install_persistent_fw_remote(remote, script_text, unit_text)
        remote.run("true", timeout=15)
        check_res = lifecycle_check(
            panel,
            nuuid,
            directory=directory,
            remote_factory=remote_factory,
            panel_ip_fn=lambda: panel_ip,
            enrolled_fn=enrolled_fn,
        )
        c = check_res["checks"]
        require(
            c["sshReachable"] and c["keyOptionsOk"] and c["firewallRulesOk"]
            and c["persistentUnitInstalled"] and c["tunnelForwardOk"],
            "Проверка после включения резервного туннеля не пройдена: " + "; ".join(check_res.get("reasons") or ["check failed"]),
        )
    except Exception as exc:
        try:
            _restore_lifecycle_backup_remote(remote, backup_payload)
            backup_payload["rolledBack"] = True
            backup_payload["rolledBackAt"] = _iso()
            _write_json(_lifecycle_backup_file(directory, op_id), backup_payload)
        except Exception:
            pass
        if isinstance(exc, ManagementTunnelError):
            raise
        raise ManagementTunnelError("Включение резервного туннеля не удалось; выполнен автоматический откат.") from None

    return {
        "status": "ok",
        "action": "enable",
        "operationId": op_id,
        "nodeUuid": nuuid,
        "managementPort": port,
        "panelIp": panel_ip,
        "backupDir": backup_dir,
        "backupSha256": snap_sha,
        "rollbackAvailable": True,
        "check": check_res,
    }


def lifecycle_disable_apply(
    panel,
    plan_id: str,
    *,
    directory: Path = STATE_DIR,
    remote_factory=ManagementRemote,
    direct_probe_fn=probe_direct_tls,
    panel_ip_fn=_detect_panel_public_ip,
    enrolled_fn=None,
) -> dict:
    plan = _load_lifecycle_plan(directory, plan_id, "lifecycle_disable")
    nuuid = plan["nodeUuid"]
    node = panel.node(nuuid)
    ipv4 = b.resolve_node_address(node.get("address"))
    port = int(node.get("port") or 2222)
    panel_ip = plan["panelIp"]
    require(ipv4 == plan["ipv4"] and port == plan["managementPort"], "Параметры ноды изменились после плана.")

    remote = remote_factory(ipv4, node.get("address"))
    remote.run("true", timeout=15)
    key_type, key_blob = _panel_pubkey_from_remote(remote)
    snap_before = _read_node_lifecycle_snapshot(remote)

    foreign_rules = detect_foreign_port_rules(snap_before["iptables"], panel_ip, port, snap_before["ip6tables"])
    require(not foreign_rules, "Обнаружены посторонние правила фаервола на порту управления; отключение отменено.")

    state = _read_json(_state_file(directory, nuuid))
    route_state = _node_route_state(node, state)
    switched_direct = False
    if route_state == "reverse_active":
        sw = disable_switch(panel, nuuid, directory=directory, direct_probe_fn=direct_probe_fn)
        require(sw.get("status") == "ok", "Не удалось вернуть прямое управление нодой; отключение отменено.")
        switched_direct = True

    op_id = secrets.token_hex(16)
    snap_sha = _snapshot_checksum(snap_before)
    backup_dir = _save_node_backup_remote(remote, op_id, "disable", nuuid, snap_before, snap_sha)
    backup_payload = {
        "operationId": op_id,
        "action": "disable",
        "nodeUuid": nuuid,
        "ipv4": ipv4,
        "address": node.get("address"),
        "managementPort": port,
        "panelIp": panel_ip,
        "backupDir": backup_dir,
        "createdAt": _iso(),
        "sha256": snap_sha,
        "snapshot": snap_before,
        "rolledBack": False,
    }
    _write_json(_lifecycle_backup_file(directory, op_id), backup_payload)

    try:
        new_ak, _ = rewrite_authorized_keys_for_panel(
            snap_before["authorizedKeys"], key_type, key_blob, panel_ip, port, allow_forwarding=False
        )
        _write_authorized_keys_remote(remote, new_ak)
        script_text = build_persistent_fw_script(panel_ip, port, "direct")
        unit_text = build_persistent_fw_unit(port)
        _install_persistent_fw_remote(remote, script_text, unit_text)
        remote.run("true", timeout=15)
        snap_after = _read_node_lifecycle_snapshot(remote)
        key_after = inspect_panel_key_options(snap_after["authorizedKeys"], key_type, key_blob, panel_ip, port)
        fw_after = combined_firewall_audit(snap_after["iptables"], snap_after["ufw"], panel_ip, port)
        require(key_after["directOnly"], "Не подтверждено снятие опций проброса порта у ключа панели.")
        require(fw_after["currentPanelAllowed"] and not fw_after["loopbackAllowed"],
                "Не подтверждён переход фаервола в режим только прямого доступа.")
    except Exception as exc:
        try:
            _restore_lifecycle_backup_remote(remote, backup_payload)
            backup_payload["rolledBack"] = True
            backup_payload["rolledBackAt"] = _iso()
            _write_json(_lifecycle_backup_file(directory, op_id), backup_payload)
        except Exception:
            pass
        if isinstance(exc, ManagementTunnelError):
            raise
        raise ManagementTunnelError("Отключение резервного туннеля не удалось; выполнен автоматический откат.") from None

    return {
        "status": "ok",
        "action": "disable",
        "operationId": op_id,
        "nodeUuid": nuuid,
        "managementPort": port,
        "panelIp": panel_ip,
        "switchedToDirect": switched_direct,
        "backupDir": backup_dir,
        "backupSha256": snap_sha,
        "rollbackAvailable": True,
        "keyAudit": key_after,
        "firewallAudit": fw_after,
    }


def lifecycle_delete_apply(
    panel,
    plan_id: str,
    *,
    directory: Path = STATE_DIR,
    remote_factory=ManagementRemote,
    direct_probe_fn=probe_direct_tls,
    panel_ip_fn=_detect_panel_public_ip,
    enrolled_fn=None,
) -> dict:
    plan = _load_lifecycle_plan(directory, plan_id, "lifecycle_delete")
    nuuid = plan["nodeUuid"]
    node = panel.node(nuuid)
    ipv4 = b.resolve_node_address(node.get("address"))
    port = int(node.get("port") or 2222)
    panel_ip = plan["panelIp"]
    require(ipv4 == plan["ipv4"] and port == plan["managementPort"], "Параметры ноды изменились после плана.")

    remote = remote_factory(ipv4, node.get("address"))
    remote.run("true", timeout=15)
    key_type, key_blob = _panel_pubkey_from_remote(remote)
    snap_before = _read_node_lifecycle_snapshot(remote)

    foreign_rules = detect_foreign_port_rules(snap_before["iptables"], panel_ip, port, snap_before["ip6tables"])
    require(not foreign_rules, "Обнаружены посторонние правила фаервола на порту управления; удаление отменено.")

    state = _read_json(_state_file(directory, nuuid))
    route_state = _node_route_state(node, state)
    switched_direct = False
    if route_state == "reverse_active":
        sw = disable_switch(panel, nuuid, directory=directory, direct_probe_fn=direct_probe_fn)
        require(sw.get("status") == "ok", "Не удалось вернуть прямое управление нодой; удаление отменено.")
        switched_direct = True

    op_id = secrets.token_hex(16)
    snap_sha = _snapshot_checksum(snap_before)
    backup_dir = _save_node_backup_remote(remote, op_id, "delete", nuuid, snap_before, snap_sha)
    backup_payload = {
        "operationId": op_id,
        "action": "delete",
        "nodeUuid": nuuid,
        "ipv4": ipv4,
        "address": node.get("address"),
        "managementPort": port,
        "panelIp": panel_ip,
        "backupDir": backup_dir,
        "createdAt": _iso(),
        "sha256": snap_sha,
        "snapshot": snap_before,
        "rolledBack": False,
    }
    _write_json(_lifecycle_backup_file(directory, op_id), backup_payload)

    try:
        _stop_active_broker(nuuid)
        _remove_persistent_fw_remote(remote, port)
        new_ak, _ = rewrite_authorized_keys_for_panel(
            snap_before["authorizedKeys"], key_type, key_blob, panel_ip, port, allow_forwarding=False
        )
        _write_authorized_keys_remote(remote, new_ak)
        remote.run("true", timeout=15)
        _state_file(directory, nuuid).unlink(missing_ok=True)
        snap_after = _read_node_lifecycle_snapshot(remote)
        key_after = inspect_panel_key_options(snap_after["authorizedKeys"], key_type, key_blob, panel_ip, port)
        require(snap_after["fwScript"] is None and snap_after["fwUnit"] is None, "Не удалось удалить артефакты юнита на ноде.")
        require(key_after["directOnly"], "Не удалось очистить опции туннеля у ключа панели.")
    except Exception as exc:
        try:
            _restore_lifecycle_backup_remote(remote, backup_payload)
            backup_payload["rolledBack"] = True
            backup_payload["rolledBackAt"] = _iso()
            _write_json(_lifecycle_backup_file(directory, op_id), backup_payload)
        except Exception:
            pass
        if isinstance(exc, ManagementTunnelError):
            raise
        raise ManagementTunnelError("Удаление артефактов резервного туннеля не удалось; выполнен автоматический откат.") from None

    return {
        "status": "ok",
        "action": "delete",
        "operationId": op_id,
        "nodeUuid": nuuid,
        "managementPort": port,
        "panelIp": panel_ip,
        "switchedToDirect": switched_direct,
        "backupDir": backup_dir,
        "backupSha256": snap_sha,
        "rollbackAvailable": True,
        "keyAudit": key_after,
    }


def lifecycle_rollback(
    panel,
    operation_id: str,
    *,
    directory: Path = STATE_DIR,
    remote_factory=ManagementRemote,
) -> dict:
    """Restore node authorized_keys, firewall rules, and persistent unit from an operation backup."""
    bfile = _lifecycle_backup_file(directory, operation_id)
    backup = _read_json(bfile)
    require(isinstance(backup, dict) and backup.get("operationId") == operation_id, "Резервная копия операции не найдена.")
    snap = backup.get("snapshot")
    require(isinstance(snap, dict), "Резервная копия операции повреждена.")
    expected_sha = _snapshot_checksum(snap)
    require(backup.get("sha256") == expected_sha, "Контрольная сумма резервной копии не совпадает.")

    remote = remote_factory(backup["ipv4"], backup["address"])
    _restore_lifecycle_backup_remote(remote, backup)
    remote.run("true", timeout=15)

    backup["rolledBack"] = True
    backup["rolledBackAt"] = _iso()
    _write_json(bfile, backup)

    return {
        "status": "ok",
        "action": "rollback",
        "operationId": operation_id,
        "rolledBackAction": backup.get("action"),
        "nodeUuid": backup["nodeUuid"],
        "backupDir": backup.get("backupDir"),
        "restoredSha256": expected_sha,
    }

# ---------------------------------------------------------------------------
# ops_daemon dispatch entry point
# ---------------------------------------------------------------------------

def _exact_keys(payload: dict, keys: set[str]):
    if not isinstance(payload, dict) or set(payload) != keys:
        raise ValueError("Invalid management tunnel payload")


def dispatch(
    action: str,
    payload: dict,
    *,
    directory: Path = STATE_DIR,
    panel_factory=PanelAdapter,
    remote_factory=ManagementRemote,
    direct_probe_fn=probe_direct_tls,
    broker_factory=LocalSocks5hBroker,
    socks_probe_fn=probe_via_socks5h,
    panel_ip_fn=_detect_panel_public_ip,
    enrolled_fn=None,
    verify_loopback: bool = True,
) -> dict:
    if action not in SUPPORTED:
        raise ValueError(f"Unsupported action: {action}")
    if payload is None:
        payload = {}
    if not isinstance(payload, dict):
        raise ValueError("Invalid payload")

    if action == "tunnels.management.mode.get":
        return reserve_mode_get(payload, directory=directory)
    if action == "tunnels.management.mode.set":
        return reserve_mode_set(payload, directory=directory)

    panel = panel_factory()
    if action == "tunnels.management.catalog":
        _exact_keys(payload, set())
        return catalog(panel, directory=directory, panel_ip_fn=panel_ip_fn, enrolled_fn=enrolled_fn)
    if action == "tunnels.management.status":
        _exact_keys(payload, {"nodeUuid"})
        return diagnose_node(
            panel,
            payload["nodeUuid"],
            directory=directory,
            remote_factory=remote_factory,
            direct_probe_fn=direct_probe_fn,
            panel_ip_fn=panel_ip_fn,
        )
    if action == "tunnels.management.plan":
        _exact_keys(payload, {"nodeUuid"})
        return plan_switch(
            panel,
            payload["nodeUuid"],
            directory=directory,
            remote_factory=remote_factory,
            direct_probe_fn=direct_probe_fn,
            panel_ip_fn=panel_ip_fn,
        )
    if action == "tunnels.management.apply":
        _exact_keys(payload, {"planId"})
        return apply_switch(
            panel,
            payload["planId"],
            directory=directory,
            remote_factory=remote_factory,
            broker_factory=broker_factory,
            socks_probe_fn=socks_probe_fn,
        )
    if action == "tunnels.management.disable":
        _exact_keys(payload, {"nodeUuid"})
        return disable_switch(
            panel,
            payload["nodeUuid"],
            directory=directory,
            direct_probe_fn=direct_probe_fn,
        )
    if action == "tunnels.management.firewall.plan":
        _exact_keys(payload, {"nodeUuid"})
        return firewall_plan(
            panel,
            payload["nodeUuid"],
            directory=directory,
            remote_factory=remote_factory,
            panel_ip_fn=panel_ip_fn,
        )
    if action == "tunnels.management.firewall.apply":
        _exact_keys(payload, {"planId"})
        return firewall_apply(
            panel,
            payload["planId"],
            directory=directory,
            remote_factory=remote_factory,
            verify_loopback=verify_loopback,
        )
    if action == "tunnels.management.firewall.rollback":
        _exact_keys(payload, {"operationId"})
        return firewall_rollback(
            panel,
            payload["operationId"],
            directory=directory,
            remote_factory=remote_factory,
        )
    if action == "tunnels.management.check":
        _exact_keys(payload, {"nodeUuid"})
        return lifecycle_check(
            panel,
            payload["nodeUuid"],
            directory=directory,
            remote_factory=remote_factory,
            panel_ip_fn=panel_ip_fn,
            enrolled_fn=enrolled_fn,
        )
    if action == "tunnels.management.enable.plan":
        _exact_keys(payload, {"nodeUuid"})
        return lifecycle_enable_plan(
            panel,
            payload["nodeUuid"],
            directory=directory,
            remote_factory=remote_factory,
            direct_probe_fn=direct_probe_fn,
            panel_ip_fn=panel_ip_fn,
            enrolled_fn=enrolled_fn,
        )
    if action == "tunnels.management.enable.apply":
        _exact_keys(payload, {"planId"})
        return lifecycle_enable_apply(
            panel,
            payload["planId"],
            directory=directory,
            remote_factory=remote_factory,
            panel_ip_fn=panel_ip_fn,
            enrolled_fn=enrolled_fn,
        )
    if action == "tunnels.management.disable.plan":
        _exact_keys(payload, {"nodeUuid"})
        return lifecycle_disable_plan(
            panel,
            payload["nodeUuid"],
            directory=directory,
            remote_factory=remote_factory,
            direct_probe_fn=direct_probe_fn,
            panel_ip_fn=panel_ip_fn,
            enrolled_fn=enrolled_fn,
        )
    if action == "tunnels.management.disable.apply":
        _exact_keys(payload, {"planId"})
        return lifecycle_disable_apply(
            panel,
            payload["planId"],
            directory=directory,
            remote_factory=remote_factory,
            direct_probe_fn=direct_probe_fn,
            panel_ip_fn=panel_ip_fn,
            enrolled_fn=enrolled_fn,
        )
    if action == "tunnels.management.delete.plan":
        _exact_keys(payload, {"nodeUuid"})
        return lifecycle_delete_plan(
            panel,
            payload["nodeUuid"],
            directory=directory,
            remote_factory=remote_factory,
            direct_probe_fn=direct_probe_fn,
            panel_ip_fn=panel_ip_fn,
            enrolled_fn=enrolled_fn,
        )
    if action == "tunnels.management.delete.apply":
        _exact_keys(payload, {"planId"})
        return lifecycle_delete_apply(
            panel,
            payload["planId"],
            directory=directory,
            remote_factory=remote_factory,
            direct_probe_fn=direct_probe_fn,
            panel_ip_fn=panel_ip_fn,
            enrolled_fn=enrolled_fn,
        )
    if action == "tunnels.management.rollback":
        _exact_keys(payload, {"operationId"})
        return lifecycle_rollback(
            panel,
            payload["operationId"],
            directory=directory,
            remote_factory=remote_factory,
        )
    raise ValueError(f"Unsupported action: {action}")


# ---------------------------------------------------------------------------
# Automatic / manual mode for reserve SSH tunnel preparation
# ---------------------------------------------------------------------------
# "auto" only prepares the reserve path (key permitopen + persistent 2222 rules)
# after a successful SSH enrollment or node install. It never switches traffic
# and never enables automatic failover (AUTO_FAILOVER_ENABLED stays False).

RESERVE_MODE_FILE = "reserve-mode.json"
RESERVE_MODES = ("auto", "manual")
RESERVE_NODE_MODES = ("auto", "manual", "inherit")
DEFAULT_RESERVE_MODE = "manual"
AUTO_TRIGGER_ACTIONS = {
    "ssh.enrollment.apply": "ssh_enrollment",
    "nodeinstall.apply": "node_install",
}
AUTO_STATUS_LABELS_RU = {
    "enabled": "включён автоматически",
    "already_enabled": "уже был включён",
    "intervention_required": "требуется вмешательство",
    "failed": "ошибка автовключения",
}
_AUTO_LOCK = threading.Lock()
_UUID_RE = re.compile(r"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}\Z")


def _mode_file(directory: Path) -> Path:
    return Path(directory) / RESERVE_MODE_FILE


def _norm_uuid(value) -> str:
    if not isinstance(value, str) or not _UUID_RE.fullmatch(value):
        raise ValueError("Invalid node UUID")
    return value.lower()


def _load_mode_state(directory: Path) -> dict:
    state = {"global": DEFAULT_RESERVE_MODE, "nodes": {}, "lastAuto": {}}
    try:
        raw = _read_json(_mode_file(directory))
    except (OSError, ValueError, ManagementTunnelError):
        # Unreadable or unsafe state falls back to the safe default (manual).
        return state
    if not isinstance(raw, dict):
        return state
    if raw.get("global") in RESERVE_MODES:
        state["global"] = raw["global"]
    nodes = raw.get("nodes")
    if isinstance(nodes, dict):
        for k, v in nodes.items():
            if isinstance(k, str) and _UUID_RE.fullmatch(k) and v in RESERVE_MODES:
                state["nodes"][k.lower()] = v
    last = raw.get("lastAuto")
    if isinstance(last, dict):
        for k, v in last.items():
            if isinstance(k, str) and _UUID_RE.fullmatch(k) and isinstance(v, dict):
                state["lastAuto"][k.lower()] = v
    return state


def effective_reserve_mode(state: dict, node_uuid: str | None) -> tuple[str, str]:
    if node_uuid and node_uuid in state["nodes"]:
        return state["nodes"][node_uuid], "node"
    return state["global"], "global"


def _mode_view(state: dict, node_uuid: str | None = None) -> dict:
    out = {
        "status": "ok",
        "globalMode": state["global"],
        "defaultMode": DEFAULT_RESERVE_MODE,
        "nodeOverrides": dict(sorted(state["nodes"].items())),
        "lastAuto": dict(sorted(state["lastAuto"].items())),
        "autoFailoverEnabled": AUTO_FAILOVER_ENABLED,
    }
    if node_uuid:
        mode, source = effective_reserve_mode(state, node_uuid)
        out.update(nodeUuid=node_uuid, effectiveMode=mode, effectiveSource=source,
                   nodeOverride=state["nodes"].get(node_uuid, "inherit"),
                   lastAutoAttempt=state["lastAuto"].get(node_uuid))
    return out


def reserve_mode_get(payload: dict, *, directory: Path | None = None) -> dict:
    directory = STATE_DIR if directory is None else Path(directory)
    if not isinstance(payload, dict) or set(payload) - {"nodeUuid"}:
        raise ValueError("Invalid management tunnel payload")
    node_uuid = _norm_uuid(payload["nodeUuid"]) if "nodeUuid" in payload else None
    return _mode_view(_load_mode_state(directory), node_uuid)


def reserve_mode_set(payload: dict, *, directory: Path | None = None) -> dict:
    directory = STATE_DIR if directory is None else Path(directory)
    if not isinstance(payload, dict):
        raise ValueError("Invalid management tunnel payload")
    keys = set(payload)
    if keys == {"mode"}:
        if payload["mode"] not in RESERVE_MODES:
            raise ValueError("Invalid reserve mode")
        with _AUTO_LOCK:
            state = _load_mode_state(directory)
            state["global"] = payload["mode"]
            _write_json(_mode_file(directory), state)
        return _mode_view(state)
    if keys == {"nodeUuid", "mode"}:
        node_uuid = _norm_uuid(payload["nodeUuid"])
        if payload["mode"] not in RESERVE_NODE_MODES:
            raise ValueError("Invalid reserve mode")
        with _AUTO_LOCK:
            state = _load_mode_state(directory)
            if payload["mode"] == "inherit":
                state["nodes"].pop(node_uuid, None)
            else:
                state["nodes"][node_uuid] = payload["mode"]
            _write_json(_mode_file(directory), state)
        return _mode_view(state, node_uuid)
    raise ValueError("Invalid management tunnel payload")


def _record_auto_attempt(directory: Path, node_uuid: str, record: dict):
    with _AUTO_LOCK:
        state = _load_mode_state(directory)
        state["lastAuto"][node_uuid] = record
        _write_json(_mode_file(directory), state)


def _safe_reason(exc) -> str:
    text = str(exc) if isinstance(exc, ManagementTunnelError) else "Операция на ноде не выполнена."
    return text[:400]


def _reserve_ready(check: dict) -> bool:
    """Same readiness criteria as the post-enable verification of manual enable."""
    c = check.get("checks") if isinstance(check, dict) else None
    if not isinstance(c, dict):
        return False
    return all(c.get(k) is True for k in ("sshReachable", "keyOptionsOk", "firewallRulesOk", "persistentUnitInstalled", "tunnelForwardOk"))


def auto_enable_after_trigger(
    node_uuid: str,
    trigger: str,
    *,
    directory: Path | None = None,
    panel_factory=None,
    remote_factory=None,
    panel_ip_fn=None,
    enrolled_fn=None,
) -> dict | None:
    """Run enable+check for a node when its effective reserve mode is auto.

    Returns None in manual mode (caller result stays unchanged). Never raises:
    any failure is recorded as the node's last auto attempt.
    """
    directory = STATE_DIR if directory is None else Path(directory)
    panel_factory = panel_factory or PanelAdapter
    remote_factory = remote_factory or ManagementRemote
    panel_ip_fn = panel_ip_fn or _detect_panel_public_ip
    try:
        nuuid = _norm_uuid(node_uuid)
    except ValueError:
        return None
    state = _load_mode_state(directory)
    mode, source = effective_reserve_mode(state, nuuid)
    if mode != "auto":
        return None
    record = {
        "at": _iso(),
        "trigger": trigger,
        "mode": mode,
        "modeSource": source,
        "status": "failed",
        "statusLabel": AUTO_STATUS_LABELS_RU["failed"],
        "reasons": [],
        "operationId": None,
        "rollbackAvailable": False,
        "checkAllPassed": None,
    }
    kw = dict(directory=directory, remote_factory=remote_factory, panel_ip_fn=panel_ip_fn, enrolled_fn=enrolled_fn)
    try:
        panel = panel_factory()
        pre = lifecycle_check(panel, nuuid, **kw)
        if _reserve_ready(pre):
            record.update(status="already_enabled", checkAllPassed=True)
        else:
            plan = lifecycle_enable_plan(panel, nuuid, **kw)
            if plan.get("safeToApply") is not True:
                reasons = [r for r in (plan.get("reasons") or []) if isinstance(r, str)]
                record.update(status="intervention_required",
                              reasons=reasons or ["Предварительная проверка включения не пройдена."])
            else:
                try:
                    applied = lifecycle_enable_apply(panel, plan["planId"], **kw)
                except ManagementTunnelError as exc:
                    msg = _safe_reason(exc)
                    # Foreign rules / missing key are preconditions -> operator action needed.
                    precondition = ("посторонние" in msg) or ("ключ" in msg) or ("не подключена по SSH" in msg)
                    record.update(status="intervention_required" if precondition else "failed", reasons=[msg])
                else:
                    record["operationId"] = applied.get("operationId")
                    record["rollbackAvailable"] = bool(applied.get("operationId"))
                    post = lifecycle_check(panel, nuuid, **kw)
                    passed = _reserve_ready(post)
                    record["checkAllPassed"] = passed
                    if passed:
                        record["status"] = "enabled"
                    else:
                        record.update(status="intervention_required",
                                      reasons=[r for r in (post.get("reasons") or []) if isinstance(r, str)]
                                      or ["Проверка после автовключения не пройдена."])
    except Exception as exc:
        msg = _safe_reason(exc)
        precondition = isinstance(exc, ManagementTunnelError) and ("SSH" in msg or "ключ" in msg or "посторонние" in msg)
        record.update(status="intervention_required" if precondition else "failed", reasons=[msg])
    record["statusLabel"] = AUTO_STATUS_LABELS_RU.get(record["status"], record["status"])
    try:
        _record_auto_attempt(directory, nuuid, record)
    except Exception:
        pass
    return dict(record)


def auto_after_job(action: str, payload: dict, result):
    """Daemon hook: after ssh.enrollment.apply / nodeinstall.apply success."""
    trigger = AUTO_TRIGGER_ACTIONS.get(action)
    if trigger is None or not isinstance(result, dict) or result.get("status") != "ok":
        return result
    if action == "ssh.enrollment.apply" and not (result.get("enrolled") is True and result.get("verified") is True):
        return result
    node_uuid = result.get("nodeUuid") or (payload.get("nodeUuid") if isinstance(payload, dict) else None)
    if not isinstance(node_uuid, str):
        return result
    try:
        auto = auto_enable_after_trigger(node_uuid, trigger)
    except Exception:
        auto = None
    if auto is None:
        return result
    out = dict(result)
    out["reserveAuto"] = auto
    return out


def dispatch_registered(action: str, payload: dict) -> dict:
    return dispatch(action, payload)
