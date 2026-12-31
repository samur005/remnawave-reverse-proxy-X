"""End-to-end lab test against a synthetic Docker node container (real sshd + iptables + mTLS).

Intended for disposable GitHub-hosted ubuntu-latest runners (see
.github/workflows/management-reserve-tunnel-lab.yml). Never touches real servers.
"""
from __future__ import annotations

import json
import os
import pathlib
import re
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse

root = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root / "src/modules"))
import ops_management_tunnel as m

NODE_UUID = "33333333-3333-4333-8333-333333333333"


class LabSshRemote:
    """Real OpenSSH remote targeting the disposable synthetic node container."""

    def __init__(self, host: str, port: int, key_path: str, known_hosts: str):
        self.ipv4 = host
        self.host = host
        self.ssh_port = port
        self.base_cmd = [
            "ssh",
            "-i", key_path,
            "-p", str(port),
            "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=yes",
            "-o", f"UserKnownHostsFile={known_hosts}",
            "-o", "ConnectTimeout=10",
        ]
        self.target = f"root@{host}"
        self._fwd_proc = None

    def run(self, script: str, timeout: int = 20) -> str:
        res = subprocess.run(
            self.base_cmd + [self.target, "bash", "-s"],
            input=script,
            text=True,
            capture_output=True,
            timeout=timeout,
            check=True,
        )
        return res.stdout

    def probe_loopback_tls(self, port: int, timeout: float = 8.0) -> dict:
        local_port = m._find_free_local_port(m.REVERSE_PORT_MIN, m.REVERSE_PORT_MAX)
        proc = subprocess.Popen(
            self.base_cmd
            + [
                "-N",
                "-o", "ExitOnForwardFailure=yes",
                "-L", f"127.0.0.1:{local_port}:127.0.0.1:{port}",
                self.target,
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
                return m.probe_tls_leaf_sha256_on_socket(sock, server_hostname=self.ipv4, timeout=timeout)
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
            self.base_cmd
            + [
                "-N",
                "-o", "ExitOnForwardFailure=yes",
                "-L", f"127.0.0.1:{reverse_port}:127.0.0.1:{node_port}",
                self.target,
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                raise m.ManagementTunnelError("SSH local forward exited unexpectedly.")
            try:
                s = socket.create_connection(("127.0.0.1", reverse_port), timeout=0.5)
                s.close()
                self._fwd_proc = proc
                return proc
            except OSError:
                time.sleep(0.1)
        proc.terminate()
        raise m.ManagementTunnelError("SSH local forward timeout.")

    def stop_local_forward(self):
        if self._fwd_proc:
            self._fwd_proc.terminate()
            try:
                self._fwd_proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self._fwd_proc.kill()
            self._fwd_proc = None


class SyntheticPanel:
    def __init__(self, node_ip: str, node_port: int):
        self._node = {
            "uuid": NODE_UUID,
            "name": "Synthetic-Docker-Node",
            "address": node_ip,
            "port": node_port,
            "isConnected": True,
            "isDisabled": False,
            "proxyUrl": None,
        }

    def nodes(self):
        return [dict(self._node)]

    def node(self, nuuid):
        assert nuuid == NODE_UUID
        return dict(self._node)

    def set_node_proxy_url(self, nuuid, proxy_url):
        assert nuuid == NODE_UUID
        # Match backend-X UpdateNode validation (libs/contract/commands/nodes/update.command.ts).
        if proxy_url is not None:
            assert isinstance(proxy_url, str) and re.fullmatch(
                r"socks5://(?:[^:@/\s]+(?::[^@/\s]*)?@)?[^:@/\s]+:[0-9]{1,5}",
                proxy_url,
            ), "Expected socks5://[user:pass@]host:port"
        self._node["proxyUrl"] = proxy_url
        return dict(self._node)


def main():
    node_ip = os.environ["LAB_NODE_IP"]
    node_port = int(os.environ.get("LAB_NODE_PORT", "2222"))
    ssh_port = int(os.environ.get("LAB_SSH_PORT", "22"))
    panel_ip = os.environ["LAB_PANEL_IP"]
    key_path = os.environ["LAB_SSH_KEY"]
    known_hosts = os.environ["LAB_KNOWN_HOSTS"]

    panel = SyntheticPanel(node_ip, node_port)
    with tempfile.TemporaryDirectory() as tmp:
        state_dir = pathlib.Path(tmp) / "state"

        def run_action(action, payload=None):
            return m.dispatch(
                action,
                payload or {},
                directory=state_dir,
                panel_factory=lambda: panel,
                remote_factory=lambda ip, addr: LabSshRemote(node_ip, ssh_port, key_path, known_hosts),
                panel_ip_fn=lambda: panel_ip,
                enrolled_fn=lambda ip, addr: True,
            )

        d1 = run_action("tunnels.management.status", {"nodeUuid": NODE_UUID})
        assert d1["status"] == "ok", d1
        assert d1["writerFenceQualified"] is False
        assert d1["autoFailoverEnabled"] is False
        assert d1["checks"]["sshReachable"] is True
        assert d1["checks"]["allowTcpForwarding"] is True
        assert d1["checks"]["loopbackDirectTcpip"] is False, f"expected loopback blocked: {d1}"
        assert d1["firewallAudit"]["loopbackAllowed"] is False
        assert "94.232.42.146" in d1["firewallAudit"]["stalePanelIps"]
        assert d1["readyForManualSwitch"] is False

        fp = run_action("tunnels.management.firewall.plan", {"nodeUuid": NODE_UUID})
        assert fp["status"] == "ok" and fp["audit"]["needsReconcile"] is True
        fa = run_action("tunnels.management.firewall.apply", {"planId": fp["planId"]})
        assert fa["status"] == "ok" and fa["after"]["loopbackAllowed"] is True
        assert fa["after"]["stalePanelIps"] == []

        d2 = run_action("tunnels.management.status", {"nodeUuid": NODE_UUID})
        assert d2["readyForManualSwitch"] is True, d2
        assert d2["checks"]["loopbackDirectTcpip"] is True
        assert d2["checks"]["tlsFingerprintMatch"] is True
        assert d2["checks"]["mtlsRejectsUnauthenticated"] is True

        pl = run_action("tunnels.management.plan", {"nodeUuid": NODE_UUID})
        assert pl["status"] == "ok" and pl["safeToApply"] is True
        ap = run_action("tunnels.management.apply", {"planId": pl["planId"]})
        assert ap["status"] == "ok" and ap["routeState"] == "switched_reverse"
        proxy_url = panel.node(NODE_UUID)["proxyUrl"]
        assert proxy_url.startswith("socks5://rwx-")
        parsed_proxy = urllib.parse.urlparse(proxy_url)
        assert parsed_proxy.hostname == ap["brokerHost"]
        assert parsed_proxy.port == ap["brokerPort"]
        assert parsed_proxy.username and parsed_proxy.password
        # The URL stored by the panel must reach the same node through the real broker.
        proxy_probe = m.probe_via_socks5h(
            parsed_proxy.hostname,
            parsed_proxy.port,
            parsed_proxy.username,
            parsed_proxy.password,
            "127.0.0.1",
            node_port,
        )
        assert proxy_probe["ok"] is True, proxy_probe
        assert proxy_probe["fingerprint"] == ap["tlsFingerprint"]
        assert proxy_probe["mtlsRejected"] is True
        response = json.dumps(ap)
        assert "socks5h://" not in response and "socks5://" not in response
        assert proxy_url not in response
        assert parsed_proxy.password not in response

        dis = run_action("tunnels.management.disable", {"nodeUuid": NODE_UUID})
        assert dis["status"] == "ok" and dis["routeState"] == "switched_direct"
        assert panel.node(NODE_UUID)["proxyUrl"] is None

        rb = run_action("tunnels.management.firewall.rollback", {"operationId": fa["operationId"]})
        assert rb["status"] == "ok"
        d3 = run_action("tunnels.management.status", {"nodeUuid": NODE_UUID})
        assert d3["firewallAudit"]["loopbackAllowed"] is False

        print("LAB_PASS: synthetic node diagnose, firewall reconcile, manual switch/return, and rollback verified.")


if __name__ == "__main__":
    main()
