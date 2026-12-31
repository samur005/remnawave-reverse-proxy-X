from pathlib import Path
import shutil
import hashlib
import http.server
import json
import os
import pathlib
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.parse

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
        self.assertTrue(node_proxy.startswith("socks5://rwx-"))
        self.assertNotIn("socks5h://", json.dumps(applied))
        self.assertNotIn("socks5://", json.dumps(applied))
        self.assertTrue(urllib.parse.urlparse(node_proxy).password not in json.dumps(applied),
                        "Proxy credentials leaked into the apply response")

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




class FakeLifecycleRemote:
    """In-memory node state simulator for reserve SSH tunnel lifecycle tests."""

    def __init__(self, state: dict):
        self.state = state

    def run(self, script: str, timeout: int = 20) -> str:
        if not self.state.get("ssh_ok", True):
            raise m.ManagementTunnelError("SSH unreachable")
        return "ok"

    def panel_public_key(self) -> tuple[str, str]:
        return self.state["key_type"], self.state["key_blob"]

    def read_lifecycle_snapshot(self) -> dict:
        return {
            "authorizedKeys": self.state["authorized_keys"],
            "iptables": self.state["iptables"],
            "ip6tables": self.state.get("ip6tables", ""),
            "ufw": self.state.get("ufw", "Status: inactive\n"),
            "fwScript": self.state.get("fw_script"),
            "fwUnit": self.state.get("fw_unit"),
            "unitEnabled": self.state.get("unit_enabled", "absent"),
            "systemdRunning": True,
        }

    def save_lifecycle_backup(self, bdir, op_id, action, node_uuid, snapshot, sha):
        self.state.setdefault("backups", {})[op_id] = {
            "bdir": bdir,
            "action": action,
            "nodeUuid": node_uuid,
            "snapshot": dict(snapshot),
            "sha": sha,
        }

    def write_authorized_keys(self, new_text: str):
        self.state["authorized_keys"] = new_text

    def install_persistent_fw(self, script_text: str, unit_text: str):
        self.state["fw_script"] = script_text
        self.state["fw_unit"] = unit_text
        self.state["unit_enabled"] = "enabled"
        # Simulate applying script_text mode to iptables/ip6tables while preserving non-product rules.
        port = self.state["port"]
        panel_ip = self.state["panel_ip"]
        mode = "reserve" if "MODE=reserve" in script_text else "direct"
        kept = []
        in_filter = False
        for raw in self.state["iptables"].splitlines():
            line = raw.strip()
            if line == "*filter":
                in_filter = True
                kept.append(raw)
                continue
            if line.startswith("*"):
                in_filter = False
                kept.append(raw)
                continue
            if in_filter and line == "COMMIT":
                if mode == "reserve":
                    kept.append(f'-A INPUT -i lo -p tcp -m tcp --dport {port} -m comment --comment "rwx-mgmt-lo" -j ACCEPT')
                kept.append(f'-A INPUT -s {panel_ip}/32 -p tcp -m tcp --dport {port} -m comment --comment "rwx-mgmt-panel" -j ACCEPT')
                kept.append(f'-A INPUT ! -s {panel_ip}/32 -p tcp -m tcp --dport {port} -m comment --comment "rwx-mgmt-drop" -j DROP')
                in_filter = False
                kept.append(raw)
                continue
            if in_filter and line.startswith("-A INPUT ") and m._is_tcp_port_match(line, port) and m._is_product_fw_comment(line):
                continue
            kept.append(raw)
        self.state["iptables"] = "\n".join(kept) + "\n"
        self.state["ip6tables"] = (
            "*filter\n:INPUT ACCEPT [0:0]\n"
            f'-A INPUT -p tcp -m tcp --dport {port} -m comment --comment "rwx-mgmt-drop" -j DROP\n'
            "COMMIT\n"
        )

    def remove_persistent_fw(self, port: int):
        self.state["fw_script"] = None
        self.state["fw_unit"] = None
        self.state["unit_enabled"] = "absent"
        kept = []
        in_filter = False
        for raw in self.state["iptables"].splitlines():
            line = raw.strip()
            if line == "*filter":
                in_filter = True
                kept.append(raw)
                continue
            if line.startswith("*") or line == "COMMIT":
                in_filter = False
                kept.append(raw)
                continue
            if in_filter and line.startswith("-A INPUT ") and m._is_tcp_port_match(line, port) and m._is_product_fw_comment(line):
                continue
            kept.append(raw)
        self.state["iptables"] = "\n".join(kept) + "\n"
        self.state["ip6tables"] = "*filter\n:INPUT ACCEPT [0:0]\nCOMMIT\n"

    def restore_lifecycle_backup(self, backup_payload: dict):
        snap = backup_payload["snapshot"]
        self.state["authorized_keys"] = snap["authorizedKeys"]
        self.state["iptables"] = snap["iptables"]
        self.state["ip6tables"] = snap["ip6tables"]
        self.state["ufw"] = snap["ufw"]
        self.state["fw_script"] = snap["fwScript"]
        self.state["fw_unit"] = snap["fwUnit"]
        self.state["unit_enabled"] = snap["unitEnabled"]

    def probe_loopback_tls(self, port: int, timeout: float = 8.0) -> dict:
        if self.state.get("force_forward_fail"):
            return {"ok": False, "fingerprint": None, "mtlsRejected": False, "reason": "forced_fail"}
        key_audit = m.inspect_panel_key_options(
            self.state["authorized_keys"],
            self.state["key_type"],
            self.state["key_blob"],
            self.state["panel_ip"],
            port,
        )
        fw_audit = m.audit_iptables(self.state["iptables"], self.state["panel_ip"], port)
        if key_audit["readyForReserve"] and fw_audit["loopbackAllowed"]:
            return {"ok": True, "fingerprint": "a" * 64, "mtlsRejected": True, "reason": "ok"}
        return {"ok": False, "fingerprint": None, "mtlsRejected": False, "reason": "blocked"}


class LifecycleAutomationTests(unittest.TestCase):
    PANEL_KEY_TYPE = "ssh-ed25519"
    PANEL_KEY_BLOB = "AAAAC3NzaC1lZDI1NTE5AAAAIKNy8snEHYYF6LJJuJu0nv7B3iYc62DYX2unMwfCd+W+"
    FOREIGN_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIForeignAdminKey1234567890 admin@ops"

    def setUp(self):
        self.tmpdir = Path(tempfile.mkdtemp(prefix="rwx-mgmt-life-"))
        self.state_dir = self.tmpdir / "state"
        self.panel = FakePanel(2222, "150.241.93.97")
        self.panel._nodes[NODE_UUID]["isConnected"] = True
        self.node_state = {
            "port": 2222,
            "panel_ip": PANEL_IP,
            "key_type": self.PANEL_KEY_TYPE,
            "key_blob": self.PANEL_KEY_BLOB,
            "authorized_keys": (
                f"{self.FOREIGN_KEY}\n"
                f'restrict,from="{PANEL_IP}" {self.PANEL_KEY_TYPE} {self.PANEL_KEY_BLOB} remnawave-bridge-abc123\n'
            ),
            "iptables": (
                "*filter\n"
                ":INPUT ACCEPT [0:0]\n"
                "-A INPUT -p tcp --dport 22 -j ACCEPT\n"
                "-A INPUT -p tcp --dport 443 -m comment --comment \"xray-inbound\" -j ACCEPT\n"
                "-A INPUT -p udp --dport 2222 -j ACCEPT\n"
                f'-A INPUT -s {PANEL_IP}/32 -d 150.241.93.97/32 -p tcp -m tcp --dport 2222 -m comment --comment "Japan-Remnawave" -j ACCEPT\n'
                '-A INPUT ! -s 94.232.42.146/32 -p tcp -m tcp --dport 2222 -m comment --comment "rn-api" -j DROP\n'
                "COMMIT\n"
            ),
            "ip6tables": "*filter\n:INPUT ACCEPT [0:0]\nCOMMIT\n",
            "ufw": "Status: inactive\n",
            "fw_script": None,
            "fw_unit": None,
            "unit_enabled": "absent",
            "enrolled": True,
        }

    def tearDown(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def _d(self, action, payload):
        return m.dispatch(
            action,
            payload,
            directory=self.state_dir,
            panel_factory=lambda: self.panel,
            remote_factory=lambda ipv4, addr: FakeLifecycleRemote(self.node_state),
            direct_probe_fn=lambda host, port: {"ok": True, "fingerprint": "a" * 64, "mtlsRejected": True, "reason": "ok"},
            panel_ip_fn=lambda: PANEL_IP,
            enrolled_fn=lambda ipv4, addr: self.node_state.get("enrolled", True),
        )

    def test_full_lifecycle_enable_check_disable_enable_rollback_delete_and_idempotency(self):
        # 1. Initial check -> not ready
        c0 = self._d("tunnels.management.check", {"nodeUuid": NODE_UUID})
        self.assertEqual(c0["status"], "ok")
        self.assertFalse(c0["allPassed"])
        self.assertTrue(c0["checks"]["enrolled"])
        self.assertFalse(c0["checks"]["keyOptionsOk"])
        self.assertFalse(c0["checks"]["persistentUnitInstalled"])

        # 2. Enable plan -> apply
        ep = self._d("tunnels.management.enable.plan", {"nodeUuid": NODE_UUID})
        self.assertTrue(ep["safeToApply"])
        ea = self._d("tunnels.management.enable.apply", {"planId": ep["planId"]})
        self.assertEqual(ea["status"], "ok")
        self.assertTrue(ea["rollbackAvailable"])
        self.assertTrue(ea["check"]["allPassed"])
        self.assertEqual(ea["check"]["lifecycleState"], "enabled")
        # Foreign key, SSH 22, Xray 443, UDP 2222, Japan-Remnawave preserved; stale 94.232.42.146 removed
        self.assertIn(self.FOREIGN_KEY, self.node_state["authorized_keys"])
        self.assertIn("-p tcp --dport 22 -j ACCEPT", self.node_state["iptables"])
        self.assertIn("xray-inbound", self.node_state["iptables"])
        self.assertIn("-p udp --dport 2222 -j ACCEPT", self.node_state["iptables"])
        self.assertIn("Japan-Remnawave", self.node_state["iptables"])
        self.assertNotIn("94.232.42.146", self.node_state["iptables"])
        self.assertIn(ea["operationId"], self.node_state["backups"])

        # 3. Idempotent enable
        ep2 = self._d("tunnels.management.enable.plan", {"nodeUuid": NODE_UUID})
        ea2 = self._d("tunnels.management.enable.apply", {"planId": ep2["planId"]})
        self.assertTrue(ea2["check"]["allPassed"])
        self.assertEqual(self.node_state["authorized_keys"].count(self.PANEL_KEY_BLOB), 1)

        # 4. Disable plan -> apply
        dp = self._d("tunnels.management.disable.plan", {"nodeUuid": NODE_UUID})
        self.assertTrue(dp["safeToApply"])
        da = self._d("tunnels.management.disable.apply", {"planId": dp["planId"]})
        self.assertEqual(da["status"], "ok")
        self.assertTrue(da["keyAudit"]["directOnly"])
        self.assertFalse(da["firewallAudit"]["loopbackAllowed"])
        self.assertTrue(da["firewallAudit"]["currentPanelAllowed"])
        self.assertIn(self.FOREIGN_KEY, self.node_state["authorized_keys"])
        c_dis = self._d("tunnels.management.check", {"nodeUuid": NODE_UUID})
        self.assertEqual(c_dis["lifecycleState"], "disabled")
        self.assertFalse(c_dis["checks"]["keyOptionsOk"])

        # 5. Re-enable then rollback to disabled state
        ep3 = self._d("tunnels.management.enable.plan", {"nodeUuid": NODE_UUID})
        ea3 = self._d("tunnels.management.enable.apply", {"planId": ep3["planId"]})
        self.assertTrue(ea3["check"]["allPassed"])
        rb = self._d("tunnels.management.rollback", {"operationId": ea3["operationId"]})
        self.assertEqual(rb["status"], "ok")
        self.assertEqual(rb["rolledBackAction"], "enable")
        c_rb = self._d("tunnels.management.check", {"nodeUuid": NODE_UUID})
        self.assertEqual(c_rb["lifecycleState"], "disabled")

        # 6. Delete plan -> apply (idempotent, preserves foreign key and Japan-Remnawave)
        delp = self._d("tunnels.management.delete.plan", {"nodeUuid": NODE_UUID})
        self.assertTrue(delp["safeToApply"])
        dela = self._d("tunnels.management.delete.apply", {"planId": delp["planId"]})
        self.assertEqual(dela["status"], "ok")
        self.assertIsNone(self.node_state["fw_script"])
        self.assertIsNone(self.node_state["fw_unit"])
        self.assertEqual(self.node_state["unit_enabled"], "absent")
        self.assertIn("Japan-Remnawave", self.node_state["iptables"])
        self.assertIn("-p tcp --dport 22 -j ACCEPT", self.node_state["iptables"])
        self.assertIn(self.FOREIGN_KEY, self.node_state["authorized_keys"])
        self.assertNotIn("rwx-mgmt-", self.node_state["iptables"])

        # Second delete is idempotent
        delp2 = self._d("tunnels.management.delete.plan", {"nodeUuid": NODE_UUID})
        dela2 = self._d("tunnels.management.delete.apply", {"planId": delp2["planId"]})
        self.assertEqual(dela2["status"], "ok")

    def test_refuses_foreign_and_ambiguous_firewall_rules(self):
        cases = [
            '-A INPUT -p tcp -m tcp --dport 2222 -m comment --comment "corp-fw" -j DROP',
            '-A INPUT -p tcp -m tcp --dport 2222 -j CUSTOM_GUARD',
            '-A INPUT -s 198.51.100.7/32 -p tcp -m tcp --dport 2222 -m comment --comment "third-party" -j ACCEPT',
        ]
        for foreign_rule in cases:
            with self.subTest(foreign_rule=foreign_rule):
                orig_ipt = (
                    "*filter\n:INPUT ACCEPT [0:0]\n"
                    f"{foreign_rule}\n"
                    "COMMIT\n"
                )
                self.node_state["iptables"] = orig_ipt
                orig_ak = self.node_state["authorized_keys"]
                for kind in ("enable", "disable", "delete"):
                    plan = self._d(f"tunnels.management.{kind}.plan", {"nodeUuid": NODE_UUID})
                    self.assertFalse(plan["safeToApply"])
                    self.assertTrue(len(plan["foreignRules"]) >= 1)
                    with self.assertRaises(m.ManagementTunnelError):
                        self._d(f"tunnels.management.{kind}.apply", {"planId": plan["planId"]})
                self.assertEqual(self.node_state["iptables"], orig_ipt)
                self.assertEqual(self.node_state["authorized_keys"], orig_ak)

    def test_refuses_when_not_enrolled_or_key_missing_or_check_fails(self):
        # Not enrolled
        self.node_state["enrolled"] = False
        c = self._d("tunnels.management.check", {"nodeUuid": NODE_UUID})
        self.assertFalse(c["checks"]["enrolled"])
        self.assertEqual(c["lifecycleState"], "not_configured")
        with self.assertRaises(m.ManagementTunnelError):
            self._d("tunnels.management.enable.plan", {"nodeUuid": NODE_UUID})

        # Enrolled but panel key missing from authorized_keys
        self.node_state["enrolled"] = True
        self.node_state["authorized_keys"] = f"{self.FOREIGN_KEY}\n"
        ep = self._d("tunnels.management.enable.plan", {"nodeUuid": NODE_UUID})
        self.assertFalse(ep["safeToApply"])

        # Auto-rollback when post-enable check fails
        self.node_state["authorized_keys"] = (
            f"{self.FOREIGN_KEY}\n"
            f'restrict,from="{PANEL_IP}" {self.PANEL_KEY_TYPE} {self.PANEL_KEY_BLOB} remnawave-bridge-abc123\n'
        )
        orig_ak = self.node_state["authorized_keys"]
        orig_ipt = self.node_state["iptables"]
        ep_ok = self._d("tunnels.management.enable.plan", {"nodeUuid": NODE_UUID})
        self.assertTrue(ep_ok["safeToApply"])
        self.node_state["force_forward_fail"] = True
        with self.assertRaises(m.ManagementTunnelError):
            self._d("tunnels.management.enable.apply", {"planId": ep_ok["planId"]})
        # Restored automatically
        self.assertEqual(self.node_state["authorized_keys"], orig_ak)
        self.assertEqual(self.node_state["iptables"], orig_ipt)
        self.assertIsNone(self.node_state["fw_script"])

    def test_rollback_rejects_unknown_or_corrupted_backup(self):
        with self.assertRaises(m.ManagementTunnelError):
            self._d("tunnels.management.rollback", {"operationId": "f" * 32})
        ep = self._d("tunnels.management.enable.plan", {"nodeUuid": NODE_UUID})
        ea = self._d("tunnels.management.enable.apply", {"planId": ep["planId"]})
        bfile = self.state_dir / "lifecycle-backups" / f"{ea['operationId']}.json"
        data = json.loads(bfile.read_text())
        data["snapshot"]["authorizedKeys"] += "# tampered\n"
        bfile.write_text(json.dumps(data))
        with self.assertRaises(m.ManagementTunnelError):
            self._d("tunnels.management.rollback", {"operationId": ea["operationId"]})

    def test_generated_persistent_script_passes_dash_syntax(self):
        for mode in ("reserve", "direct"):
            sc = m.build_persistent_fw_script(PANEL_IP, 2222, mode)
            res = subprocess.run(["sh", "-n"], input=sc, text=True, capture_output=True)
            self.assertEqual(res.returncode, 0, res.stderr)

    def _run_fw_script_with_fake_iptables(self, script_text, action, initial_v4, initial_v6, *, fail_list_s=False):
        """Execute generated POSIX sh firewall script against stateful fake iptables/ip6tables."""
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            v4_file = td_path / "v4.rules"
            v6_file = td_path / "v6.rules"
            v4_file.write_text("\n".join(initial_v4) + ("\n" if initial_v4 else ""))
            v6_file.write_text("\n".join(initial_v6) + ("\n" if initial_v6 else ""))
            shim_py = td_path / "fake_ipt.py"
            shim_py.write_text(
                "import os, re, sys\n"
                "from pathlib import Path\n"
                "rf = Path(sys.argv[1])\n"
                "args = sys.argv[2:]\n"
                "if len(args) >= 2 and args[0] == '-w': args = args[2:]\n"
                "rules = [l for l in rf.read_text().splitlines() if l.strip()]\n"
                "if args[:2] == ['-S', 'INPUT']:\n"
                "    if os.environ.get('FAIL_S') == '1': sys.exit(1)\n"
                "    print('-P INPUT ACCEPT')\n"
                "    for r in rules: print(r)\n"
                "    sys.exit(0)\n"
                "if args[:2] == ['-L', 'INPUT']:\n"
                "    print('Chain INPUT (policy ACCEPT)')\n"
                "    print('num  target     prot opt source               destination')\n"
                "    for i, r in enumerate(rules, 1):\n"
                "        tgt = re.search(r'-j (\\S+)', r).group(1)\n"
                "        prot = '6' if re.search(r'-p (?:tcp|6)', r) else ('17' if '-p udp' in r else '0')\n"
                "        dpt = re.search(r'--dport (\\d+)', r)\n"
                '        cmt = re.search(r\x27--comment "?([^"\\s]+)"?\x27, r)\n'
                "        extra = ''\n"
                "        if dpt: extra += f' tcp dpt:{dpt.group(1)}'\n"
                "        if cmt: extra += f' /* {cmt.group(1)} */'\n"
                "        print(f'{i:<4} {tgt:<10} {prot:<4} --  0.0.0.0/0            0.0.0.0/0           {extra}')\n"
                "    sys.exit(0)\n"
                "if args[:2] == ['-D', 'INPUT']:\n"
                "    idx = int(args[2]) - 1\n"
                "    del rules[idx]\n"
                "    rf.write_text('\\n'.join(rules) + ('\\n' if rules else ''))\n"
                "    sys.exit(0)\n"
                "if args[:2] == ['-A', 'INPUT']:\n"
                "    rules.append(' '.join(args))\n"
                "    rf.write_text('\\n'.join(rules) + '\\n')\n"
                "    sys.exit(0)\n"
                "sys.exit(2)\n"
            )
            for name, rf in (("iptables", v4_file), ("ip6tables", v6_file)):
                w = td_path / name
                w.write_text(f"#!/bin/sh\nexec {sys.executable} {shim_py} {rf} \"$@\"\n")
                w.chmod(0o755)
            sc_path = td_path / "fw.sh"
            # Override PATH inside script so our fake iptables/ip6tables win over /usr/sbin
            patched_script = script_text.replace(
                "PATH=/usr/sbin:/usr/bin:/sbin:/bin",
                f"PATH={td_path}:/usr/sbin:/usr/bin:/sbin:/bin",
            )
            sc_path.write_text(patched_script)
            sc_path.chmod(0o755)
            env = dict(os.environ)
            if fail_list_s:
                env["FAIL_S"] = "1"
            res = subprocess.run(["sh", str(sc_path), action], env=env, text=True, capture_output=True)
            self.assertEqual(res.returncode, 0, f"stderr={res.stderr} stdout={res.stdout}")
            return (
                [l for l in v4_file.read_text().splitlines() if l.strip()],
                [l for l in v6_file.read_text().splitlines() if l.strip()],
            )

    def test_fw_script_removes_legacy_rn_api_and_numeric_proto_6_rules(self):
        """Regression for EE bug: iptables -L -n prints proto '6', leaving old rn-api DROP above new rules."""
        sc = m.build_persistent_fw_script(PANEL_IP, 2222, "reserve")
        initial_v4 = [
            '-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT',
            '-A INPUT -p udp -m udp --dport 2222 -j ACCEPT',
            f'-A INPUT -s {PANEL_IP}/32 -p tcp -m tcp --dport 2222 -m comment --comment "Japan-Remnawave" -j ACCEPT',
            '-A INPUT -i lo -p 6 -m tcp --dport 2222 -m comment --comment "rn-api-lo" -j ACCEPT',
            '-A INPUT ! -s 1.2.3.4/32 -p 6 -m tcp --dport 2222 -m comment --comment "rn-api" -j DROP',
            '-A INPUT -p tcp -m tcp --dport 443 -m comment --comment "xray" -j ACCEPT',
        ]
        initial_v6 = [
            '-A INPUT -p 6 -m tcp --dport 2222 -m comment --comment "rn-api" -j DROP',
        ]
        for fail_s in (False, True):
            v4, v6 = self._run_fw_script_with_fake_iptables(sc, "start", initial_v4, initial_v6, fail_list_s=fail_s)
            # Legacy rn-api rules must be completely gone (never left above new rules)
            self.assertFalse(any("rn-api" in r for r in v4), f"fail_s={fail_s}: {v4}")
            self.assertFalse(any("rn-api" in r for r in v6), f"fail_s={fail_s}: {v6}")
            # Unrelated rules preserved
            self.assertTrue(any("--dport 22 " in r for r in v4))
            self.assertTrue(any("-p udp" in r and "--dport 2222" in r for r in v4))
            self.assertTrue(any("Japan-Remnawave" in r for r in v4))
            self.assertTrue(any("--dport 443" in r for r in v4))
            # Exactly one of each product rule in order: lo -> panel -> drop
            prod = [r for r in v4 if "rwx-mgmt-" in r]
            self.assertEqual(len(prod), 3, f"fail_s={fail_s}: {prod}")
            self.assertIn("rwx-mgmt-lo", prod[0])
            self.assertIn("rwx-mgmt-panel", prod[1])
            self.assertIn("rwx-mgmt-drop", prod[2])
            self.assertEqual(len([r for r in v6 if "rwx-mgmt-drop" in r]), 1)

    def test_fw_script_idempotent_no_duplicate_rules(self):
        """Regression for RU/US bug: repeated start must not duplicate rwx-mgmt-* rules."""
        sc = m.build_persistent_fw_script(PANEL_IP, 2222, "reserve")
        for fail_s in (False, True):
            v4 = ['-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT']
            v6 = []
            for _ in range(3):
                v4, v6 = self._run_fw_script_with_fake_iptables(sc, "start", v4, v6, fail_list_s=fail_s)
            self.assertEqual(sum(1 for r in v4 if "rwx-mgmt-lo" in r), 1, f"fail_s={fail_s}: {v4}")
            self.assertEqual(sum(1 for r in v4 if "rwx-mgmt-panel" in r), 1, f"fail_s={fail_s}: {v4}")
            self.assertEqual(sum(1 for r in v4 if "rwx-mgmt-drop" in r), 1, f"fail_s={fail_s}: {v4}")
            self.assertEqual(sum(1 for r in v6 if "rwx-mgmt-drop" in r), 1, f"fail_s={fail_s}: {v6}")
            # Stop removes all product rules and keeps SSH 22
            v4_stop, v6_stop = self._run_fw_script_with_fake_iptables(sc, "stop", v4, v6, fail_list_s=fail_s)
            self.assertFalse(any("rwx-mgmt-" in r for r in v4_stop))
            self.assertEqual(v6_stop, [])
            self.assertEqual(v4_stop, ['-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT'])

    def test_install_and_remove_remote_scripts_syntax_and_no_double_start(self):
        captured = []
        class _Cap:
            def run(self, script, timeout=30):
                captured.append(script)
                return ""
        sc = m.build_persistent_fw_script(PANEL_IP, 2222, "reserve")
        un = m.build_persistent_fw_unit(2222)
        m._install_persistent_fw_remote(_Cap(), sc, un)
        m._remove_persistent_fw_remote(_Cap(), 2222)
        self.assertEqual(len(captured), 2)
        for s in captured:
            res = subprocess.run(["sh", "-n"], input=s, text=True, capture_output=True)
            self.assertEqual(res.returncode, 0, res.stderr)
        # Install script must not run start unconditionally before systemctl restart
        inst = captured[0]
        self.assertNotIn(f"trap - EXIT HUP INT TERM\n{m.MGMT_FW_SCRIPT} start\nif command -v systemctl", inst)
        # Remove script must support -S INPUT and numeric proto 6 fallback
        rem = captured[1]
        self.assertIn("-S INPUT", rem)
        self.assertIn('$3 != "tcp" && $3 != "6"', rem)


if __name__ == "__main__":
    unittest.main()
