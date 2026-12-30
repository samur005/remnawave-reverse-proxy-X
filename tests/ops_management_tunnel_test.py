import hashlib
import http.server
import json
import pathlib
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest

root = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root / "src/modules"))
import ops_management_tunnel as m

NODE_UUID = "11111111-1111-4111-8111-111111111111"
NODE_MANUAL_UUID = "22222222-2222-4222-8222-222222222222"
PANEL_IP = "85.92.155.72"
STALE_IPTABLES = """*filter
:INPUT ACCEPT [0:0]
:FORWARD ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT
-A INPUT -s 94.232.42.146/32 -p tcp -m tcp --dport 2222 -m comment --comment "rn-api" -j ACCEPT
-A INPUT ! -s 155.212.191.60/32 -p tcp -m tcp --dport 2222 -m comment --comment "rn-api" -j DROP
-A INPUT -p tcp -m tcp --dport 443 -j ACCEPT
COMMIT
"""

STALE_UFW = """Status: active

     To                         Action      From
     --                         ------      ----
[ 1] 22/tcp                     ALLOW IN    Anywhere
[ 2] 2222/tcp                   ALLOW IN    94.232.42.146
[ 3] 2222/tcp                   ALLOW IN    155.212.191.60
[ 4] 443/tcp                    ALLOW IN    Anywhere
"""


class FakePanel:
    def __init__(self, node_port: int, ipv4: str = "127.0.0.1"):
        self._nodes = {
            NODE_UUID: {
                "uuid": NODE_UUID,
                "name": "PL-Synthetic",
                "address": ipv4,
                "port": node_port,
                "isConnected": True,
                "isDisabled": False,
                "proxyUrl": None,
            },
            NODE_MANUAL_UUID: {
                "uuid": NODE_MANUAL_UUID,
                "name": "Manual-Proxy-Node",
                "address": ipv4,
                "port": node_port,
                "isConnected": True,
                "isDisabled": False,
                "proxyUrl": "socks5h://user:secret@10.0.0.2:1080",
            },
        }

    def nodes(self):
        return [dict(v) for v in self._nodes.values()]

    def node(self, nuuid):
        return dict(self._nodes[nuuid])

    def set_node_proxy_url(self, nuuid, proxy_url):
        self._nodes[nuuid]["proxyUrl"] = proxy_url
        return dict(self._nodes[nuuid])


class SyntheticMtlsNode:
    """Real local TLS server on 127.0.0.1 that requires mTLS client cert (rejects unauthenticated)."""

    def __init__(self, tmpdir: pathlib.Path, reject_unauth: bool = True):
        self.tmpdir = tmpdir
        self.reject_unauth = reject_unauth
        self.cert_path = tmpdir / "node.crt"
        self.key_path = tmpdir / "node.key"
        subprocess.run(
            [
                "openssl", "req", "-x509", "-newkey", "rsa:2048",
                "-keyout", str(self.key_path), "-out", str(self.cert_path),
                "-days", "1", "-nodes", "-subj", "/CN=synthetic-node",
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        der = ssl.PEM_cert_to_DER_cert(self.cert_path.read_text(encoding="utf-8"))
        self.fingerprint = hashlib.sha256(der).hexdigest()
        self.port = 0
        self._server = None
        self._thread = None

    def start(self):
        reject_unauth = self.reject_unauth

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if reject_unauth:
                    self.send_response(403)
                    self.end_headers()
                    self.wfile.write(b"mTLS client certificate required")
                else:
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b"ok")

            def log_message(self, format, *args):
                pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=str(self.cert_path), keyfile=str(self.key_path))
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
        self.port = srv.server_address[1]
        self._server = srv
        self._thread = threading.Thread(target=srv.serve_forever, daemon=True)
        self._thread.start()

    def stop(self):
        if self._server:
            self._server.shutdown()
            self._server.server_close()
        if self._thread:
            self._thread.join(timeout=2)


class FakeRemote:
    """Simulates SSH execution, iptables/ufw state, and direct-tcpip forwarding to a local TLS node."""

    def __init__(self, state: dict):
        self.state = state
        self._forward_server = None
        self._stop = threading.Event()

    def run(self, script: str, timeout: int = 20) -> str:
        if not self.state.get("ssh_ok", True):
            raise RuntimeError("ssh unreachable")
        if script.strip() == "true":
            return ""
        if "allowtcpforwarding" in script:
            return f"allowtcpforwarding {self.state.get('allow_tcp_forwarding', 'yes')}\n"
        if "iptables-save" in script:
            return self.state["iptables"]
        if "ufw status numbered" in script:
            return self.state["ufw"]
        if "iptables-restore" in script:
            # Extract hex payload from bytes.fromhex('...')
            marker = "bytes.fromhex("
            idx = script.index(marker) + len(marker)
            end = script.index(")", idx)
            hex_str = script[idx:end].strip("'\"")
            self.state["iptables"] = bytes.fromhex(hex_str).decode("utf-8")
            return ""
        if "ufw allow in on lo" in script:
            self.state["ufw"] = (
                "Status: active\n\n"
                "     To                         Action      From\n"
                "     --                         ------      ----\n"
                "[ 1] 22/tcp                     ALLOW IN    Anywhere\n"
                f"[ 2] {self.state['port']}/tcp on lo             ALLOW IN    Anywhere                   # rn-api-lo\n"
                f"[ 3] {self.state['port']}/tcp                   ALLOW IN    {PANEL_IP}               # rn-api-panel\n"
                "[ 4] 443/tcp                    ALLOW IN    Anywhere\n"
            )
            return ""
        return ""

    def probe_loopback_tls(self, port: int, timeout: float = 8.0) -> dict:
        # Simulate firewall dropping -i lo if loopback is not allowed
        audit = m.audit_iptables(self.state["iptables"], PANEL_IP, port)
        if not audit["loopbackAllowed"]:
            return {"ok": False, "fingerprint": None, "mtlsRejected": False, "reason": "loopback_blocked"}
        return m.probe_direct_tls("127.0.0.1", port, timeout=timeout)

    def start_local_forward(self, reverse_port: int, node_port: int, timeout: float = 8.0):
        """Real local TCP forwarder 127.0.0.1:reverse_port -> 127.0.0.1:node_port."""
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", reverse_port))
        srv.listen(16)
        srv.settimeout(0.2)
        self._forward_server = srv
        self._stop.clear()

        def pipe(a, b):
            try:
                while not self._stop.is_set():
                    data = a.recv(16384)
                    if not data:
                        break
                    b.sendall(data)
            except OSError:
                pass
            finally:
                try:
                    b.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

        def handle(client):
            up = None
            try:
                up = socket.create_connection(("127.0.0.1", node_port), timeout=5.0)
                t1 = threading.Thread(target=pipe, args=(client, up), daemon=True)
                t2 = threading.Thread(target=pipe, args=(up, client), daemon=True)
                t1.start(); t2.start(); t1.join(); t2.join()
            except OSError:
                pass
            finally:
                for s in (client, up):
                    if s:
                        try: s.close()
                        except OSError: pass

        def serve():
            while not self._stop.is_set():
                try:
                    c, _ = srv.accept()
                    threading.Thread(target=handle, args=(c,), daemon=True).start()
                except socket.timeout:
                    continue
                except OSError:
                    break

        threading.Thread(target=serve, daemon=True).start()

    def stop_local_forward(self):
        self._stop.set()
        if self._forward_server:
            try:
                self._forward_server.close()
            except OSError:
                pass
            self._forward_server = None


class TestManagementTunnel(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.tmpdir = pathlib.Path(self.tmp.name)
        self.state_dir = self.tmpdir / "state"
        self.node = SyntheticMtlsNode(self.tmpdir, reject_unauth=True)
        self.node.start()
        self.panel = FakePanel(self.node.port)
        self.remote_state = {
            "ssh_ok": True,
            "allow_tcp_forwarding": "yes",
            "port": self.node.port,
            "iptables": STALE_IPTABLES.replace("2222", str(self.node.port)),
            "ufw": STALE_UFW.replace("2222", str(self.node.port)),
        }

    def tearDown(self):
        m._stop_active_broker(NODE_UUID)
        self.node.stop()
        self.tmp.cleanup()

    def _dispatch(self, action, payload=None):
        return m.dispatch(
            action,
            payload or {},
            directory=self.state_dir,
            panel_factory=lambda: self.panel,
            remote_factory=lambda ip, addr: FakeRemote(self.remote_state),
            panel_ip_fn=lambda: PANEL_IP,
            enrolled_fn=lambda ip, addr: True,
        )

    def test_hard_safety_gates_stay_closed(self):
        self.assertFalse(m.RUNTIME_WRITER_FENCE_QUALIFIED)
        self.assertFalse(m.AUTO_FAILOVER_ENABLED)
        cat = self._dispatch("tunnels.management.catalog")
        self.assertEqual(cat["status"], "ok")
        self.assertFalse(cat["writerFenceQualified"])
        self.assertFalse(cat["autoFailoverEnabled"])
        self.assertIn("assertRuntimeWriterFenceQualified", cat["hotFailoverBlockedReason"])
        # Manual proxy node is flagged and not eligible
        by_id = {n["uuid"]: n for n in cat["nodes"]}
        self.assertTrue(by_id[NODE_UUID]["eligible"])
        self.assertFalse(by_id[NODE_MANUAL_UUID]["eligible"])
        self.assertEqual(by_id[NODE_MANUAL_UUID]["routeState"], "manual_proxy_preserved")
        # No proxy credentials leaked in catalog
        self.assertNotIn("secret", json.dumps(cat))

    def test_end_to_end_diagnose_firewall_reconcile_switch_return_rollback(self):
        # 1. Diagnose detects blocked loopback and stale panel IPs
        diag1 = self._dispatch("tunnels.management.status", {"nodeUuid": NODE_UUID})
        self.assertEqual(diag1["status"], "ok")
        self.assertTrue(diag1["checks"]["sshReachable"])
        self.assertTrue(diag1["checks"]["allowTcpForwarding"])
        self.assertFalse(diag1["checks"]["loopbackDirectTcpip"])
        self.assertFalse(diag1["checks"]["tlsFingerprintMatch"])
        self.assertTrue(diag1["checks"]["mtlsRejectsUnauthenticated"])
        self.assertFalse(diag1["readyForManualSwitch"])
        self.assertFalse(diag1["firewallAudit"]["loopbackAllowed"])
        self.assertEqual(diag1["firewallAudit"]["stalePanelIps"], ["155.212.191.60", "94.232.42.146"])

        # Plan switch must be blocked while loopback is blocked
        blocked_plan = self._dispatch("tunnels.management.plan", {"nodeUuid": NODE_UUID})
        self.assertEqual(blocked_plan["status"], "blocked")
        self.assertFalse(blocked_plan["safeToApply"])

        # 2. Firewall dry-run plan -> apply (with backup)
        fw_plan = self._dispatch("tunnels.management.firewall.plan", {"nodeUuid": NODE_UUID})
        self.assertEqual(fw_plan["status"], "ok")
        self.assertTrue(fw_plan["audit"]["needsReconcile"])
        fw_apply = self._dispatch("tunnels.management.firewall.apply", {"planId": fw_plan["planId"]})
        self.assertEqual(fw_apply["status"], "ok")
        self.assertTrue(fw_apply["rollbackAvailable"])
        self.assertTrue(fw_apply["after"]["loopbackAllowed"])
        self.assertTrue(fw_apply["after"]["currentPanelAllowed"])
        self.assertEqual(fw_apply["after"]["stalePanelIps"], [])

        # 3. Diagnose now passes all 6 checks
        diag2 = self._dispatch("tunnels.management.status", {"nodeUuid": NODE_UUID})
        self.assertTrue(diag2["readyForManualSwitch"])
        self.assertTrue(diag2["checks"]["loopbackDirectTcpip"])
        self.assertTrue(diag2["checks"]["tlsFingerprintMatch"])
        self.assertEqual(diag2["checks"]["directTlsFingerprint"], self.node.fingerprint)
        self.assertEqual(diag2["checks"]["tunnelTlsFingerprint"], self.node.fingerprint)

        # 4. Manual plan -> apply switches node to real local SOCKS5h broker
        plan = self._dispatch("tunnels.management.plan", {"nodeUuid": NODE_UUID})
        self.assertEqual(plan["status"], "ok")
        self.assertTrue(plan["safeToApply"])
        self.assertTrue(plan["coldFenceRequired"])
        self.assertFalse(plan["writerFenceQualified"])
        self.assertGreaterEqual(plan["reversePort"], 30000)
        self.assertLessEqual(plan["reversePort"], 34999)
        self.assertGreaterEqual(plan["brokerPort"], 35000)
        self.assertLessEqual(plan["brokerPort"], 39999)

        applied = self._dispatch("tunnels.management.apply", {"planId": plan["planId"]})
        self.assertEqual(applied["status"], "ok")
        self.assertEqual(applied["routeState"], "switched_reverse")
        # Proxy URL was written to panel, but credentials must NOT appear in API response
        node_proxy = self.panel.node(NODE_UUID)["proxyUrl"]
        self.assertIsNotNone(node_proxy)
        self.assertTrue(node_proxy.startswith("socks5h://rwx-"))
        self.assertNotIn("socks5h://", json.dumps(applied))

        # 5. Manual return (disable) restores direct route and stops broker
        disabled = self._dispatch("tunnels.management.disable", {"nodeUuid": NODE_UUID})
        self.assertEqual(disabled["status"], "ok")
        self.assertEqual(disabled["routeState"], "switched_direct")
        self.assertIsNone(self.panel.node(NODE_UUID)["proxyUrl"])

        # 6. Firewall rollback restores exact original iptables rules
        orig_ipt = STALE_IPTABLES.replace("2222", str(self.node.port))
        rb = self._dispatch("tunnels.management.firewall.rollback", {"operationId": fw_apply["operationId"]})
        self.assertEqual(rb["status"], "ok")
        self.assertEqual(self.remote_state["iptables"], orig_ipt)

    def test_manual_proxy_is_never_overwritten(self):
        p = self._dispatch("tunnels.management.plan", {"nodeUuid": NODE_MANUAL_UUID})
        self.assertEqual(p["status"], "blocked")
        self.assertFalse(p["safeToApply"])
        d = self._dispatch("tunnels.management.disable", {"nodeUuid": NODE_MANUAL_UUID})
        self.assertEqual(d["status"], "blocked")
        self.assertEqual(d["routeState"], "manual_proxy_preserved")
        self.assertEqual(self.panel.node(NODE_MANUAL_UUID)["proxyUrl"], "socks5h://user:secret@10.0.0.2:1080")

    def test_mtls_open_node_rejected(self):
        (self.tmpdir / "open").mkdir()
        open_node = SyntheticMtlsNode(self.tmpdir / "open", reject_unauth=False)
        open_node.start()
        try:
            self.panel._nodes[NODE_UUID]["port"] = open_node.port
            self.remote_state["port"] = open_node.port
            self.remote_state["iptables"] = m.transform_iptables_save(
                STALE_IPTABLES.replace("2222", str(open_node.port)), PANEL_IP, open_node.port
            )
            diag = self._dispatch("tunnels.management.status", {"nodeUuid": NODE_UUID})
            self.assertFalse(diag["checks"]["mtlsRejectsUnauthenticated"])
            self.assertFalse(diag["readyForManualSwitch"])
        finally:
            open_node.stop()

    def test_allow_tcp_forwarding_no_blocks_plan(self):
        self.remote_state["allow_tcp_forwarding"] = "no"
        self.remote_state["iptables"] = m.transform_iptables_save(
            self.remote_state["iptables"], PANEL_IP, self.node.port
        )
        diag = self._dispatch("tunnels.management.status", {"nodeUuid": NODE_UUID})
        self.assertFalse(diag["checks"]["allowTcpForwarding"])
        self.assertEqual(diag["checks"]["allowTcpForwardingValue"], "no")
        self.assertFalse(diag["readyForManualSwitch"])

    def test_strict_payload_validation(self):
        with self.assertRaises(ValueError):
            self._dispatch("tunnels.management.status", {"nodeUuid": NODE_UUID, "sshCommand": "id"})
        with self.assertRaises(ValueError):
            self._dispatch("tunnels.management.shell", {})


if __name__ == "__main__":
    unittest.main()
