"""Unit tests for ops_inbound_template covering all 13 Xray inbound templates."""
from __future__ import annotations

import base64
import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src" / "modules"))

import ops_bridge as b
import ops_daemon
import ops_inbound_template as m


NODE_UUID = "11111111-1111-4111-8111-111111111111"
PROFILE_UUID = "22222222-2222-4222-8222-222222222222"
SQUAD_UUID = "33333333-3333-4333-8333-333333333333"
NODE_IP = "93.184.216.34"


class FakeRemote:
    def __init__(self, ip: str, address: str | None = None):
        self.ip = ip
        self.address = address
        self.calls: list[str] = []

    def run(self, script: str, timeout: int = 30) -> str:
        self.calls.append(script)
        if "RWX_INBOUND_READY" in script:
            return "RWX_INBOUND_READY"
        return ""


class FakePanel:
    def __init__(self):
        self._nodes = {
            NODE_UUID: {
                "uuid": NODE_UUID,
                "name": "Test-Node",
                "address": NODE_IP,
                "countryCode": "FI",
                "isConnected": True,
                "isDisabled": False,
                "configProfile": {
                    "activeConfigProfileUuid": PROFILE_UUID,
                    "activeInbounds": [],
                },
            }
        }
        self._profiles = {
            PROFILE_UUID: {
                "uuid": PROFILE_UUID,
                "name": "Default-Profile",
                "config": {
                    "inbounds": [],
                    "outbounds": [{"tag": "DIRECT", "protocol": "freedom"}, {"tag": "BLOCK", "protocol": "blackhole"}],
                    "routing": {"rules": []},
                },
                "inbounds": [],
            }
        }
        self._squads = {
            SQUAD_UUID: {
                "uuid": SQUAD_UUID,
                "name": "Default-Squad",
                "inbounds": [],
            }
        }
        self._hosts: dict[str, dict] = {}
        self._users: dict[str, dict] = {}

    def nodes(self):
        return list(self._nodes.values())

    def node(self, ident):
        return copy.deepcopy(self._nodes.get(ident))

    def profile(self, ident):
        return copy.deepcopy(self._profiles.get(ident))

    def squads(self):
        return list(self._squads.values())

    def squad(self, ident):
        return copy.deepcopy(self._squads.get(ident))

    def hosts(self):
        return list(self._hosts.values())

    def host(self, ident):
        return copy.deepcopy(self._hosts.get(ident))

    def user(self, username):
        return copy.deepcopy(self._users.get(username))

    def _resolve_proxy_for_host(self, host: dict) -> dict:
        prof = self._profiles[host["inbound"]["configProfileUuid"]]
        inb_uuid = host["inbound"]["configProfileInboundUuid"]
        inb_meta = next(i for i in prof["inbounds"] if i["uuid"] == inb_uuid)
        inb_cfg = next(i for i in prof["config"]["inbounds"] if i["tag"] == inb_meta["tag"])
        proto = inb_cfg["protocol"]
        stream = inb_cfg.get("streamSettings") or {}
        net = stream.get("network", "tcp")
        sec = stream.get("security", "none")
        if host.get("securityLayer") == "TLS":
            sec = "tls"
        elif host.get("securityLayer") == "NONE":
            sec = "none"

        entry: dict = {
            "finalRemark": host["remark"],
            "address": host["address"],
            "port": host["port"],
            "protocol": proto,
            "transport": net,
            "security": sec,
            "metadata": {"uuid": host["uuid"], "inboundTag": inb_meta["tag"]},
        }
        if proto == "vless":
            entry["protocolOptions"] = {"id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "encryption": "none", "flow": ""}
        elif proto == "trojan":
            entry["protocolOptions"] = {"password": "trojan-test-password"}
        elif proto == "shadowsocks":
            method = inb_cfg["settings"]["method"]
            pw = "user-ss-pass"
            if method.startswith("2022-"):
                pw = f"{inb_cfg['settings']['password']}:{base64.b64encode(b'x' * 32).decode()}"
            entry["protocolOptions"] = {"method": method, "password": pw, "uot": False, "uotVersion": 2}
        elif proto == "hysteria":
            entry["protocolOptions"] = {"version": 2}

        if net == "ws":
            entry["transportOptions"] = {"path": host.get("path") or "/ws", "host": host.get("host"), "headers": {}}
        elif net == "httpupgrade":
            entry["transportOptions"] = {"path": host.get("path") or "/hu", "host": host.get("host"), "headers": {}}
        elif net == "xhttp":
            entry["transportOptions"] = {"path": host.get("path") or "/xh", "host": host.get("host"), "mode": "auto"}
        elif net == "grpc":
            entry["transportOptions"] = {"serviceName": host.get("path") or "grpc", "authority": None, "multiMode": False}
        elif net == "hysteria":
            entry["transportOptions"] = {"version": 2, "auth": "hy2-auth-secret"}
        else:
            entry["transportOptions"] = {"header": None}

        if sec == "reality":
            rel = stream.get("realitySettings") or {}
            entry["securityOptions"] = {
                "serverName": (rel.get("serverNames") or ["www.google.com"])[0],
                "publicKey": base64.urlsafe_b64encode(b"p" * 32).decode().rstrip("="),
                "shortId": (rel.get("shortIds") or ["a1b2c3d4"])[0],
                "fingerprint": host.get("fingerprint") or "chrome",
            }
        elif sec == "tls":
            entry["securityOptions"] = {
                "serverName": host.get("sni") or host["address"],
                "alpn": host.get("alpn"),
                "fingerprint": host.get("fingerprint") or "chrome",
                "enableSessionResumption": False,
            }
        return entry

    def request(self, method: str, path: str, body=None, missing=False):
        if method == "GET" and path == "config-profiles":
            return {"configProfiles": copy.deepcopy(list(self._profiles.values()))}
        if method == "PATCH" and path == "config-profiles":
            prof = self._profiles[body["uuid"]]
            prof["config"] = copy.deepcopy(body["config"])
            existing_by_tag = {i["tag"]: i for i in prof["inbounds"]}
            new_inbs = []
            for inb in prof["config"]["inbounds"]:
                tag = inb["tag"]
                if tag in existing_by_tag:
                    new_inbs.append(existing_by_tag[tag])
                else:
                    new_inbs.append({"uuid": str(uuid.uuid4()), "tag": tag})
            prof["inbounds"] = new_inbs
            return copy.deepcopy(prof)
        if method == "POST" and path == "nodes/bulk-actions/profile-modification":
            for nu in body["uuids"]:
                self._nodes[nu]["configProfile"] = copy.deepcopy(body["configProfile"])
            return {"ok": True}
        if method == "PATCH" and path == "nodes":
            node = self._nodes[body["uuid"]]
            node["configProfile"] = copy.deepcopy(body["configProfile"])
            return copy.deepcopy(node)
        if method == "POST" and path == "internal-squads":
            su = str(uuid.uuid4())
            sq = {"uuid": su, "name": body["name"], "inbounds": list(body.get("inbounds", []))}
            self._squads[su] = sq
            return copy.deepcopy(sq)
        if method == "PATCH" and path == "internal-squads":
            sq = self._squads[body["uuid"]]
            sq["inbounds"] = list(body["inbounds"])
            return copy.deepcopy(sq)
        if method == "DELETE" and path.startswith("internal-squads/"):
            self._squads.pop(path.split("/", 1)[1], None)
            return {}
        if method == "POST" and path == "hosts":
            hu = str(uuid.uuid4())
            h = copy.deepcopy(body)
            h["uuid"] = hu
            self._hosts[hu] = h
            return copy.deepcopy(h)
        if method == "PATCH" and path == "hosts":
            h = self._hosts[body["uuid"]]
            h.update(copy.deepcopy(body))
            return copy.deepcopy(h)
        if method == "DELETE" and path.startswith("hosts/"):
            self._hosts.pop(path.split("/", 1)[1], None)
            return {}
        if method == "POST" and path == "users":
            u = copy.deepcopy(body)
            u["uuid"] = str(uuid.uuid4())
            u["shortUuid"] = "sub_" + uuid.uuid4().hex[:10]
            self._users[u["username"]] = u
            return copy.deepcopy(u)
        if method == "DELETE" and path.startswith("users/"):
            uid_del = path.split("/", 1)[1]
            for uname, u in list(self._users.items()):
                if u["uuid"] == uid_del:
                    del self._users[uname]
            return {}
        if method == "GET" and path.startswith("subscriptions/by-short-uuid/"):
            return {
                "resolvedProxyConfigs": [
                    self._resolve_proxy_for_host(h) for h in self._hosts.values()
                ]
            }
        raise AssertionError(f"Unhandled fake panel call: {method} {path}")


def _sample_payload(template_id: str, port: int = 20443) -> dict:
    base = {
        "templateId": template_id,
        "profileUuid": PROFILE_UUID,
        "nodeUuids": [NODE_UUID],
        "squadUuids": [SQUAD_UUID],
        "port": port,
        "remark": f"Test {template_id}",
    }
    tpl = m.TEMPLATES[template_id]
    if tpl["requiresCert"]:
        base["domain"] = "node.example.com"
        base["certificateFile"] = "/etc/letsencrypt/live/node.example.com/fullchain.pem"
        base["keyFile"] = "/etc/letsencrypt/live/node.example.com/privkey.pem"
    if tpl["requiresNginx"]:
        base["domain"] = "node.example.com"
    if tpl["requiresPath"]:
        base["path"] = "/tpath"
    if tpl["requiresGrpcService"]:
        base["grpcServiceName"] = "grpcsvc"
    if tpl["requiresReality"]:
        base["realityTarget"] = "www.google.com:443"
        base["serverNames"] = ["www.google.com"]
        base["realityPrivateKey"] = base64.urlsafe_b64encode(b"k" * 32).decode().rstrip("=")
        base["shortIds"] = ["a1b2c3d4"]
    return base


class InboundTemplateTests(unittest.TestCase):
    def test_all_13_templates_registered_and_wired_in_daemon(self):
        expected = {
            "vless-tcp-reality",
            "vless-xhttp-reality",
            "vless-tcp-tls",
            "vless-ws",
            "vless-grpc",
            "vless-xhttp",
            "vless-httpupgrade",
            "trojan-tcp-tls",
            "trojan-reality",
            "trojan-ws",
            "shadowsocks-2022",
            "shadowsocks-classic",
            "hysteria2",
        }
        self.assertEqual(set(m.TEMPLATES.keys()), expected)
        self.assertTrue(m.SUPPORTED <= ops_daemon.SUPPORTED)
        self.assertTrue(m.MUTATING <= ops_daemon.MUTATE)

    def test_validation_rejects_bad_inputs(self):
        with self.assertRaises(b.BridgeError):
            m.validate_spec({"templateId": "unknown"})
        p = _sample_payload("vless-tcp-tls")
        p["certificateFile"] = "/etc/letsencrypt/../shadow"
        with self.assertRaises(b.BridgeError):
            m.validate_spec(p)
        p2 = _sample_payload("vless-ws")
        p2["path"] = "/bad//path"
        with self.assertRaises(b.BridgeError):
            m.validate_spec(p2)
        p3 = _sample_payload("shadowsocks-2022")
        p3["ss2022Password"] = "not-a-32-byte-key"
        with self.assertRaises(b.BridgeError):
            m.validate_spec(p3)
        p4 = _sample_payload("hysteria2")
        p4["domain"] = ""
        with self.assertRaises(b.BridgeError):
            m.validate_spec(p4)

    def test_nginx_inject_and_remove_all_front_types(self):
        base_cfg = (
            "server {\n"
            "    listen 80;\n"
            "    server_name node.example.com;\n"
            "}\n"
            "server {\n"
            "    listen 443 ssl http2;\n"
            "    server_name node.example.com;\n"
            "    location / { return 200; }\n"
            "}\n"
        )
        op_id = "a" * 32
        for tid, loc in (
            ("vless-ws", "/ws1"),
            ("vless-grpc", "/grpc1"),
            ("vless-xhttp", "/xh1/"),
            ("vless-httpupgrade", "/hu1"),
            ("trojan-ws", "/tws1"),
        ):
            injected = m.inject_nginx_location(base_cfg, op_id, tid, loc, 10080)
            self.assertIn(f"# BEGIN RWX-INBTPL {op_id}", injected)
            self.assertIn(f"location {loc} {{", injected)
            # Idempotent re-inject
            self.assertEqual(m.inject_nginx_location(injected, op_id, tid, loc, 10080), injected)
            removed = m.remove_nginx_location(injected, op_id)
            self.assertEqual(removed, base_cfg)

    def test_full_cycle_all_13_templates_plan_apply_verify_remove(self):
        for idx, tid in enumerate(m.TEMPLATES.keys()):
            with self.subTest(template=tid), tempfile.TemporaryDirectory() as td:
                panel = FakePanel()
                tpl = m.TEMPLATES[tid]
                ufw_opened = []
                nginx_applied = []

                def fake_preflight(rem, spec, loc):
                    return {
                        "egressIp": NODE_IP,
                        "ufwStatus": "active",
                        "ufwRulesNeeded": [{"port": 443 if tpl["requiresNginx"] else spec["port"], "proto": pr} for pr in tpl["fwProtos"]],
                        "nginxFile": "/etc/nginx/sites-enabled/default" if tpl["requiresNginx"] else None,
                        "nginxServerName": "node.example.com" if tpl["requiresNginx"] else "",
                        "nginxAction": "add_location" if tpl["requiresNginx"] else "none",
                        "certValid": True if tpl["requiresCert"] else None,
                        "certNotAfter": "Apr 1 00:00:00 2027 GMT" if tpl["requiresCert"] else "",
                        "realityReachable": True if tpl["requiresReality"] else None,
                        "generatedRealityPrivateKey": "",
                        "hasSingBox": True,
                    }

                def fake_probe(rem, entry, expected_ip):
                    cfg = m.build_probe_config_from_resolved(entry, socks_port=10899)
                    self.assertEqual(cfg["outbounds"][0]["protocol"], tpl["protocol"])
                    if tid == "hysteria2":
                        sb = m.build_singbox_hysteria2_config(entry, socks_port=10899)
                        self.assertEqual(sb["outbounds"][0]["type"], "hysteria2")
                    return expected_ip

                with mock.patch.object(b, "enrolled_targets", return_value=[{"ip": NODE_IP}]), \
                     mock.patch.object(b, "wait_probe", side_effect=lambda fn, msg, attempts=4: fn()):
                    p_res = m.dispatch(
                        "inboundtemplate.plan",
                        _sample_payload(tid, port=21000 + idx),
                        directory=td,
                        panel_factory=lambda: panel,
                        remote_factory=FakeRemote,
                        preflight_runner=fake_preflight,
                    )
                    self.assertEqual(p_res["templateId"], tid)
                    self.assertTrue(len(p_res["actions"]) >= 5)

                    a_res = m.dispatch(
                        "inboundtemplate.apply",
                        {"planId": p_res["planId"]},
                        directory=td,
                        panel_factory=lambda: panel,
                        remote_factory=FakeRemote,
                        preflight_runner=fake_preflight,
                        backup_create=lambda: {"status": "ok", "pgRestoreList": True, "backup": {"id": "bk-1"}},
                        probe_runner=fake_probe,
                        nginx_applier=lambda rem, nf, op, t, loc, port: (nginx_applied.append((nf, loc, port)) or "/root/bk.conf"),
                        ufw_opener=lambda rem, port, proto, comment: ufw_opened.append((port, proto, comment)),
                    )
                    self.assertEqual(a_res["status"], "completed")
                    self.assertEqual(a_res["egressIp"], NODE_IP)
                    self.assertEqual(len(panel.hosts()), 1)
                    self.assertEqual(len(panel.profile(PROFILE_UUID)["config"]["inbounds"]), 1)
                    self.assertEqual(len(panel.node(NODE_UUID)["configProfile"]["activeInbounds"]), 1)
                    self.assertEqual(len(panel.squad(SQUAD_UUID)["inbounds"]), 1)
                    self.assertEqual(len(panel._users), 0)  # probe user cleaned up
                    self.assertEqual(len(panel._squads), 1)  # probe squad cleaned up
                    if tpl["requiresNginx"]:
                        self.assertEqual(len(nginx_applied), 1)
                    self.assertEqual(len(ufw_opened), len(tpl["fwProtos"]))

                    # Remove plan + apply
                    rm_plan = m.dispatch(
                        "inboundtemplate.remove.plan",
                        {"operationId": a_res["operationId"]},
                        directory=td,
                        panel_factory=lambda: panel,
                    )
                    self.assertTrue(len(rm_plan["items"]) >= 3)

                    rm_res = m.dispatch(
                        "inboundtemplate.remove.apply",
                        {"planId": rm_plan["planId"]},
                        directory=td,
                        panel_factory=lambda: panel,
                        remote_factory=FakeRemote,
                        backup_create=lambda: {"status": "ok", "pgRestoreList": True},
                    )
                    self.assertEqual(rm_res["status"], "removed")
                    self.assertEqual(len(panel.hosts()), 0)
                    self.assertEqual(len(panel.profile(PROFILE_UUID)["config"]["inbounds"]), 0)
                    self.assertEqual(len(panel.node(NODE_UUID)["configProfile"]["activeInbounds"]), 0)
                    self.assertEqual(len(panel.squad(SQUAD_UUID)["inbounds"]), 0)

    def test_auto_rollback_on_probe_failure(self):
        with tempfile.TemporaryDirectory() as td:
            panel = FakePanel()

            def fake_preflight(rem, spec, loc):
                return {
                    "egressIp": NODE_IP,
                    "ufwStatus": "active",
                    "ufwRulesNeeded": [{"port": spec["port"], "proto": "tcp"}],
                    "nginxFile": None,
                    "nginxServerName": "",
                    "nginxAction": "none",
                    "certValid": None,
                    "certNotAfter": "",
                    "realityReachable": True,
                    "generatedRealityPrivateKey": "",
                    "hasSingBox": False,
                }

            def failing_probe(rem, entry, expected_ip):
                raise b.BridgeError("probe timeout")

            with mock.patch.object(b, "enrolled_targets", return_value=[{"ip": NODE_IP}]), \
                 mock.patch.object(b, "wait_probe", side_effect=lambda fn, msg, attempts=4: fn()):
                p_res = m.dispatch(
                    "inboundtemplate.plan",
                    _sample_payload("vless-tcp-reality", port=22443),
                    directory=td,
                    panel_factory=lambda: panel,
                    remote_factory=FakeRemote,
                    preflight_runner=fake_preflight,
                )
                with self.assertRaises(b.BridgeError):
                    m.dispatch(
                        "inboundtemplate.apply",
                        {"planId": p_res["planId"]},
                        directory=td,
                        panel_factory=lambda: panel,
                        remote_factory=FakeRemote,
                        preflight_runner=fake_preflight,
                        backup_create=lambda: {"status": "ok", "pgRestoreList": True},
                        probe_runner=failing_probe,
                        ufw_opener=lambda *args: None,
                    )
            # Everything must be rolled back
            self.assertEqual(len(panel.hosts()), 0)
            self.assertEqual(len(panel.profile(PROFILE_UUID)["config"]["inbounds"]), 0)
            self.assertEqual(len(panel.node(NODE_UUID)["configProfile"]["activeInbounds"]), 0)
            self.assertEqual(len(panel._users), 0)
            self.assertEqual(len(panel._squads), 1)
            st = m.dispatch("inboundtemplate.status", {}, directory=td)
            self.assertEqual(st["pendingOperations"], [])

    def test_recover_interrupted_operation(self):
        with tempfile.TemporaryDirectory() as td:
            panel = FakePanel()
            # Seed a partial journal as if apply crashed mid-flight
            prof = panel._profiles[PROFILE_UUID]
            prof["config"]["inbounds"].append({"tag": "VLESS-REALITY", "port": 443, "protocol": "vless"})
            inb_uuid = str(uuid.uuid4())
            prof["inbounds"].append({"uuid": inb_uuid, "tag": "VLESS-REALITY"})
            op_id = "b" * 32
            b.write_state(
                Path(td) / f"{op_id}.json",
                {
                    "operationId": op_id,
                    "status": "in_progress",
                    "templateId": "vless-tcp-reality",
                    "tag": "VLESS-REALITY",
                    "remark": "Interrupted",
                    "undo": [
                        {"kind": "profile_inbound", "profileUuid": PROFILE_UUID, "tag": "VLESS-REALITY"}
                    ],
                },
            )
            st = m.dispatch("inboundtemplate.status", {}, directory=td)
            self.assertEqual(len(st["pendingOperations"]), 1)
            rec = m.dispatch(
                "inboundtemplate.recover",
                {"operationId": op_id},
                directory=td,
                panel_factory=lambda: panel,
                remote_factory=FakeRemote,
            )
            self.assertEqual(rec["status"], "recovered")
            self.assertEqual(len(panel.profile(PROFILE_UUID)["config"]["inbounds"]), 0)
            self.assertEqual(m.dispatch("inboundtemplate.status", {}, directory=td)["pendingOperations"], [])


    def test_sorted_panel_assignments_all_13_templates_apply_rollback_remove(self):
        existing = [
            ("88888888-8888-4888-8888-888888888888", "existing-one", 31001),
            ("ffffffff-ffff-4fff-8fff-ffffffffffff", "existing-two", 31002),
        ]
        new_uuid = "00000000-0000-4000-8000-000000000001"
        self.assertTrue(all(new_uuid < item[0] for item in existing))

        class SortedPanel(FakePanel):
            def __init__(self, drop_assignment=False):
                super().__init__()
                self.drop_assignment = drop_assignment
                self.writes = []
                prof = self._profiles[PROFILE_UUID]
                for u, tag, port in existing:
                    prof["config"]["inbounds"].append(
                        {"tag": tag, "listen": "0.0.0.0", "port": port, "protocol": "vless", "settings": {"clients": []}}
                    )
                    prof["inbounds"].append({"uuid": u, "tag": tag})
                self._nodes[NODE_UUID]["configProfile"]["activeInbounds"] = [
                    {"uuid": u} for u, _, _ in reversed(existing)
                ]

            def request(self, method, path, body=None, missing=False):
                if method == "PATCH" and path == "config-profiles":
                    with mock.patch.object(uuid, "uuid4", return_value=uuid.UUID(new_uuid)):
                        return super().request(method, path, body, missing=missing)
                if method == "POST" and path == "nodes/bulk-actions/profile-modification":
                    self.writes.append(copy.deepcopy(body["configProfile"]))
                    if self.drop_assignment:
                        return {"ok": True}
                    for nu in body["uuids"]:
                        cp = copy.deepcopy(body["configProfile"])
                        # The panel returns assignment objects, not necessarily in request order.
                        cp["activeInbounds"] = [{"uuid": u} for u in reversed(sorted(cp["activeInbounds"]))]
                        self._nodes[nu]["configProfile"] = cp
                    return {"ok": True}
                return super().request(method, path, body, missing=missing)

        for idx, tid in enumerate(m.TEMPLATES.keys()):
            for mode in ("success", "probe_failure", "not_saved"):
                with self.subTest(template=tid, mode=mode), tempfile.TemporaryDirectory() as td:
                    panel = SortedPanel(drop_assignment=(mode == "not_saved"))
                    tpl = m.TEMPLATES[tid]
                    before_cfg = copy.deepcopy(panel.profile(PROFILE_UUID)["config"])
                    before_ids = sorted(u for u, _, _ in existing)

                    def preflight(rem, spec, loc):
                        return {
                            "egressIp": NODE_IP,
                            "ufwStatus": "inactive",
                            "ufwRulesNeeded": [],
                            "nginxFile": "/etc/nginx/sites-enabled/default" if tpl["requiresNginx"] else None,
                            "nginxServerName": "node.example.com" if tpl["requiresNginx"] else "",
                            "nginxAction": "add_location" if tpl["requiresNginx"] else "none",
                            "certValid": True if tpl["requiresCert"] else None,
                            "certNotAfter": "",
                            "realityReachable": True,
                            "generatedRealityPrivateKey": "",
                            "hasSingBox": True,
                        }

                    def probe(rem, entry, expected_ip):
                        if mode == "probe_failure":
                            raise b.BridgeError("probe timeout")
                        return expected_ip

                    backup = lambda: {"status": "ok", "pgRestoreList": True}
                    with mock.patch.object(b, "enrolled_targets", return_value=[{"ip": NODE_IP}]), \
                         mock.patch.object(b, "wait_probe", side_effect=lambda fn, msg, attempts=4: fn()):
                        planned = m.dispatch(
                            "inboundtemplate.plan", _sample_payload(tid, port=23000 + idx),
                            directory=td, panel_factory=lambda: panel,
                            remote_factory=FakeRemote, preflight_runner=preflight,
                        )
                        kwargs = dict(
                            directory=td, panel_factory=lambda: panel, remote_factory=FakeRemote,
                            preflight_runner=preflight, backup_create=backup, probe_runner=probe,
                            nginx_applier=lambda *args: "/root/bk.conf", ufw_opener=lambda *args: None,
                        )
                        if mode == "success":
                            applied = m.dispatch("inboundtemplate.apply", {"planId": planned["planId"]}, **kwargs)
                            self.assertEqual(applied["status"], "completed")
                            self.assertEqual(applied["inboundUuid"], new_uuid)
                            self.assertEqual(panel.writes[0]["activeInbounds"], sorted(before_ids + [new_uuid]))
                            self.assertEqual(
                                b.assignment(panel.node(NODE_UUID))["activeInbounds"],
                                sorted(before_ids + [new_uuid]),
                            )
                            removal = m.dispatch(
                                "inboundtemplate.remove.plan", {"operationId": applied["operationId"]},
                                directory=td, panel_factory=lambda: panel,
                            )
                            removed = m.dispatch(
                                "inboundtemplate.remove.apply", {"planId": removal["planId"]},
                                directory=td, panel_factory=lambda: panel,
                                remote_factory=FakeRemote, backup_create=backup,
                            )
                            self.assertEqual(removed["status"], "removed")
                            self.assertEqual(panel.writes[-1]["activeInbounds"], before_ids)
                        else:
                            with mock.patch.object(m, "_remote_remove_nginx", return_value=None):
                                with self.assertRaises(b.BridgeError):
                                    m.dispatch("inboundtemplate.apply", {"planId": planned["planId"]}, **kwargs)

                    self.assertEqual(panel.profile(PROFILE_UUID)["config"], before_cfg)
                    self.assertEqual(b.assignment(panel.node(NODE_UUID))["activeInbounds"], before_ids)
                    self.assertEqual(panel.hosts(), [])
                    self.assertEqual(panel.squad(SQUAD_UUID)["inbounds"], [])
                    self.assertEqual(m.dispatch("inboundtemplate.status", {}, directory=td)["pendingOperations"], [])

    def test_assignment_verification_is_order_independent_but_rejects_real_mismatch(self):
        a = "00000000-0000-4000-8000-000000000001"
        c = "ffffffff-ffff-4fff-8fff-ffffffffffff"
        panel = FakePanel()
        m._set_node_assignment(panel, NODE_UUID, PROFILE_UUID, [c, a])
        self.assertEqual(b.assignment(panel.node(NODE_UUID))["activeInbounds"], [a, c])

        for saved_profile, saved in (
            (PROFILE_UUID, [a]),
            (PROFILE_UUID, [a, c, NODE_UUID]),
            (PROFILE_UUID, [a, c, c]),
            ("99999999-9999-4999-8999-999999999999", [a, c]),
        ):
            with self.subTest(profile=saved_profile, saved=saved):
                panel._nodes[NODE_UUID]["configProfile"] = {
                    "activeConfigProfileUuid": saved_profile, "activeInbounds": saved,
                }
                with mock.patch.object(panel, "request", return_value={"ok": True}):
                    with self.assertRaises(b.BridgeError):
                        m._set_node_assignment(panel, NODE_UUID, PROFILE_UUID, [a, c])



class ProbeReadinessAndCleanupTests(unittest.TestCase):
    def test_probe_entry_uses_ipv4_and_keeps_sni_and_host(self):
        entry = {
            "address": "fin.antibs.fun",
            "port": 443,
            "protocol": "vless",
            "transport": "ws",
            "security": "tls",
            "securityOptions": {"serverName": "fin.antibs.fun"},
            "transportOptions": {"path": "/ws"},
        }
        out = m._probe_entry_via_ipv4(entry, NODE_IP)
        self.assertEqual(out["address"], NODE_IP)
        self.assertEqual(out["securityOptions"]["serverName"], "fin.antibs.fun")
        self.assertEqual(out["transportOptions"]["host"], "fin.antibs.fun")
        self.assertEqual(entry["address"], "fin.antibs.fun")

        bare = {
            "address": "fin.antibs.fun",
            "port": 443,
            "protocol": "vless",
            "transport": "tcp",
            "security": "tls",
            "securityOptions": {},
            "protocolOptions": {"id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "encryption": "none"},
        }
        out2 = m._probe_entry_via_ipv4(bare, NODE_IP)
        self.assertEqual(out2["securityOptions"]["serverName"], "fin.antibs.fun")
        cfg = m.build_probe_config_from_resolved(out2)
        self.assertEqual(cfg["outbounds"][0]["streamSettings"]["tlsSettings"]["serverName"], "fin.antibs.fun")

    def test_readiness_waits_for_listener_and_is_bounded(self):
        class ReadyRemote(FakeRemote):
            def run(self, script: str, timeout: int = 30) -> str:
                self.calls.append(script)
                self.timeout = timeout
                return "RWX_INBOUND_NOT_READY\n"

        rem = ReadyRemote(NODE_IP)
        with self.assertRaises(b.BridgeError) as ctx:
            m._remote_wait_inbound_ready(rem, 20443, ("tcp", "udp"), timeout=7)
        self.assertIn("не запустила инбаунд", str(ctx.exception))
        self.assertIn("20443", rem.calls[0])
        self.assertIn("+ 7", rem.calls[0])
        self.assertLessEqual(rem.timeout, 30)

        class OkRemote(FakeRemote):
            def run(self, script: str, timeout: int = 30) -> str:
                self.calls.append(script)
                return "RWX_INBOUND_READY"

        self.assertEqual(m._remote_wait_inbound_ready(OkRemote(NODE_IP), 20443, ("udp",), timeout=5), "ready")

    def test_client_probe_persists_redacted_failure(self):
        secret = "super-secret-password-value"

        class ProbeRemote(FakeRemote):
            def run(self, script: str, timeout: int = 30) -> str:
                self.calls.append(script)
                if "xray version" in script:
                    return "Xray 26.11.9"
                return (
                    "RWX_PROBE_FAIL curl_rc=97\n"
                    "--- curl ---\n"
                    "curl: (97) connection to fin.antibs.fun failed password=" + secret + "\n"
                    "--- client ---\n"
                    "failed to dial\n"
                )

        entry = {
            "address": NODE_IP,
            "port": 20443,
            "protocol": "shadowsocks",
            "transport": "tcp",
            "security": "none",
            "protocolOptions": {"method": "2022-blake3-aes-128-gcm", "password": secret},
        }
        diag = {}
        with self.assertRaises(b.BridgeError) as ctx:
            m._remote_run_client_probe(ProbeRemote(NODE_IP), entry, diagnostics=diag)
        msg = str(ctx.exception)
        self.assertIn("curl_rc=97", msg)
        self.assertIn("connection to fin.antibs.fun failed", msg)
        self.assertNotIn(secret, msg)
        self.assertNotIn(secret, diag.get("output", ""))
        self.assertIn("curl_rc=97", diag.get("marker", ""))

    def test_cleanup_deletes_numeric_id_and_reports_failure(self):
        panel = FakePanel()
        panel._users["rwx_inbtpl_deadbeef"] = {
            "username": "rwx_inbtpl_deadbeef",
            "id": 782,
            "uuid": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        }
        deleted = []
        orig = panel.request

        def request(method, path, body=None, missing=False):
            if method == "DELETE" and path.startswith("users/"):
                deleted.append(path)
                if path == "users/782":
                    panel._users.pop("rwx_inbtpl_deadbeef", None)
                    return {}
                raise AssertionError(path)
            return orig(method, path, body, missing)

        panel.request = request
        errors = m._cleanup_probe_artifacts(panel, "rwx_inbtpl_deadbeef", None)
        self.assertEqual(errors, [])
        self.assertEqual(deleted, ["users/782"])
        self.assertEqual(panel._users, {})

        panel._users["rwx_inbtpl_deadbeef"] = {"username": "rwx_inbtpl_deadbeef", "id": 782}

        def bad_request(method, path, body=None, missing=False):
            if method == "DELETE" and path.startswith("users/"):
                raise b.BridgeError("delete failed")
            return orig(method, path, body, missing)

        panel.request = bad_request
        errors = m._cleanup_probe_artifacts(panel, "rwx_inbtpl_deadbeef", None)
        self.assertTrue(errors)
        self.assertIn("delete failed", errors[0])

    def test_apply_waits_for_inbound_before_probe_user_and_reports_cleanup(self):
        panel = FakePanel()
        order = []
        orig = panel.request

        def request(method, path, body=None, missing=False):
            if method == "POST" and path == "users":
                order.append("user")
                created = orig(method, path, body, missing)
                stored = panel._users[created["username"]]
                stored["id"] = 901
                created["id"] = 901
                return created
            if method == "DELETE" and path.startswith("users/"):
                order.append("delete:" + path)
                uid_del = path.split("/", 1)[1]
                for uname, u in list(panel._users.items()):
                    if str(u.get("id")) == uid_del or u.get("uuid") == uid_del:
                        del panel._users[uname]
                return {}
            return orig(method, path, body, missing)

        panel.request = request

        class OrderRemote(FakeRemote):
            def run(self, script: str, timeout: int = 30) -> str:
                self.calls.append(script)
                if "RWX_INBOUND_READY" in script:
                    order.append("ready")
                    return "RWX_INBOUND_READY"
                return ""

        def fake_preflight(rem, spec, loc):
            return {
                "egressIp": NODE_IP,
                "ufwStatus": "active",
                "ufwRulesNeeded": [],
                "nginxFile": None,
                "nginxServerName": "",
                "nginxAction": "none",
                "certValid": None,
                "certNotAfter": "",
                "realityReachable": None,
                "generatedRealityPrivateKey": "",
                "hasSingBox": False,
            }

        seen = {}

        def fake_probe(rem, entry, expected_ip):
            seen["address"] = entry.get("address")
            return expected_ip

        with tempfile.TemporaryDirectory() as td, \
             mock.patch.object(b, "enrolled_targets", return_value=[{"ip": NODE_IP}]), \
             mock.patch.object(b, "wait_probe", side_effect=lambda fn, msg, attempts=4: fn()):
            planned = m.dispatch(
                "inboundtemplate.plan",
                _sample_payload("shadowsocks-2022", port=23456),
                directory=td,
                panel_factory=lambda: panel,
                remote_factory=OrderRemote,
                preflight_runner=fake_preflight,
            )
            applied = m.dispatch(
                "inboundtemplate.apply",
                {"planId": planned["planId"]},
                directory=td,
                panel_factory=lambda: panel,
                remote_factory=OrderRemote,
                preflight_runner=fake_preflight,
                backup_create=lambda: {"status": "ok", "pgRestoreList": True, "backup": {"id": "bk-1"}},
                probe_runner=fake_probe,
            )
        self.assertEqual(applied["status"], "completed")
        self.assertEqual(seen["address"], NODE_IP)
        self.assertLess(order.index("ready"), order.index("user"))
        self.assertIn("delete:users/901", order)
        self.assertEqual(panel._users, {})


if __name__ == "__main__":
    unittest.main()
