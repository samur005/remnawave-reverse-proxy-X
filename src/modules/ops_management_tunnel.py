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
}

MUTATING = {
    "tunnels.management.apply",
    "tunnels.management.disable",
    "tunnels.management.firewall.apply",
    "tunnels.management.firewall.rollback",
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
    return bool(re.search(r'--comment\s+"?rn-api(?:-lo|-panel)?"?', line))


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
    raise ValueError(f"Unsupported action: {action}")


def dispatch_registered(action: str, payload: dict) -> dict:
    return dispatch(action, payload)
