"""Unit & lab tests for ops_cdn4g (CDN xHTTP MWS inbound template)."""
from __future__ import annotations

import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src/modules"))
import ops_cdn4g as m
import ops_daemon


NODE_UUID = str(uuid.UUID("842ad0f5-0f54-402b-b98e-d673b524cf90"))
PROFILE_UUID = str(uuid.UUID("befddf29-4402-49db-bc28-0c456b07cb2e"))
OLD_INB_UUID = str(uuid.UUID("ea768040-a10a-4cd8-959d-a16d45aa6e2b"))
SQUAD1_UUID = str(uuid.UUID("85d0d66c-4976-4cd9-b308-9387c2d73b38"))
SQUAD2_UUID = str(uuid.UUID("bab60c57-a85e-406a-9b1f-29c38b57fac3"))


SAMPLE_NGINX = """server {
    listen unix:/dev/shm/nginx.sock ssl proxy_protocol;
    listen 443 ssl;
    http2 on;
    server_name fin.antibs.fun;

    ssl_certificate     /etc/letsencrypt/live/fin.antibs.fun/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/fin.antibs.fun/privkey.pem;

    root /var/www/html;
    location / { try_files $uri $uri/ =404; }
}

server {
    listen 80;
    server_name fin.antibs.fun;
    location / { return 301 https://$host$request_uri; }
}
"""


class FakePanel:
    def __init__(self):
        self.node_row = {
            "uuid": NODE_UUID,
            "name": "Finland",
            "address": "132.243.223.75",
            "countryCode": "FI",
            "isConnected": True,
            "isDisabled": False,
            "configProfile": {
                "activeConfigProfileUuid": PROFILE_UUID,
                "activeInbounds": [{"uuid": OLD_INB_UUID, "tag": "Finland-XHTTP-Reality"}],
            },
        }
        self.profile_row = {
            "uuid": PROFILE_UUID,
            "name": "Finland",
            "inbounds": [{"uuid": OLD_INB_UUID, "tag": "Finland-XHTTP-Reality"}],
            "config": {
                "inbounds": [
                    {
                        "tag": "Finland-XHTTP-Reality",
                        "port": 10443,
                        "listen": "0.0.0.0",
                        "protocol": "vless",
                    }
                ],
                "outbounds": [
                    {"tag": "DIRECT", "protocol": "freedom"},
                    {"tag": "BLOCK", "protocol": "blackhole"},
                ],
                "routing": {"rules": []},
            },
        }
        self.squad_rows = {
            SQUAD1_UUID: {"uuid": SQUAD1_UUID, "name": "Default-Squad", "inbounds": [OLD_INB_UUID]},
            SQUAD2_UUID: {"uuid": SQUAD2_UUID, "name": "AntiBS2bot", "inbounds": [OLD_INB_UUID]},
        }
        self.host_rows = {}
        self.users = {}

    def nodes(self):
        return [copy.deepcopy(self.node_row)]

    def node(self, ident):
        return copy.deepcopy(self.node_row) if ident == NODE_UUID else None

    def profile(self, ident):
        return copy.deepcopy(self.profile_row) if ident == PROFILE_UUID else None

    def squads(self):
        return [copy.deepcopy(v) for v in self.squad_rows.values()]

    def squad(self, ident):
        v = self.squad_rows.get(ident)
        return copy.deepcopy(v) if v else None

    def hosts(self):
        return [copy.deepcopy(v) for v in self.host_rows.values()]

    def host(self, ident):
        v = self.host_rows.get(ident)
        return copy.deepcopy(v) if v else None

    def user(self, name):
        for u in self.users.values():
            if u["username"] == name:
                return copy.deepcopy(u)
        return None

    def request(self, method, path, body=None, *, missing=False):
        if method == "GET" and path == "config-profiles":
            return {"configProfiles": [copy.deepcopy(self.profile_row)]}
        if method == "PATCH" and path == "config-profiles":
            cfg = copy.deepcopy(body["config"])
            self.profile_row["config"] = cfg
            existing_by_tag = {i["tag"]: i for i in self.profile_row["inbounds"]}
            new_meta = []
            for inb in cfg["inbounds"]:
                t = inb["tag"]
                if t in existing_by_tag:
                    new_meta.append(existing_by_tag[t])
                else:
                    new_meta.append({"uuid": str(uuid.uuid4()), "tag": t})
            self.profile_row["inbounds"] = new_meta
            return copy.deepcopy(self.profile_row)
        if (method == "PATCH" and path == "nodes") or (method == "POST" and path == "nodes/bulk-actions/profile-modification"):
            active = body["configProfile"]["activeInbounds"]
            self.node_row["configProfile"]["activeInbounds"] = [{"uuid": u} for u in active]
            return copy.deepcopy(self.node_row)
        if method == "PATCH" and path == "internal-squads":
            sq = self.squad_rows[body["uuid"]]
            sq["inbounds"] = list(body["inbounds"])
            return copy.deepcopy(sq)
        if method == "POST" and path == "hosts":
            hid = str(uuid.uuid4())
            row = {**copy.deepcopy(body), "uuid": hid}
            self.host_rows[hid] = row
            return copy.deepcopy(row)
        if method == "DELETE" and path.startswith("hosts/"):
            hid = path.split("/", 1)[1]
            self.host_rows.pop(hid, None)
            return {}
        if method == "POST" and path == "users":
            uid_s = str(uuid.uuid4())
            row = {
                "uuid": uid_s,
                "username": body["username"],
                "vlessUuid": str(uuid.uuid4()),
            }
            self.users[uid_s] = row
            return copy.deepcopy(row)
        if method == "DELETE" and path.startswith("users/"):
            uid_s = path.split("/", 1)[1]
            self.users.pop(uid_s, None)
            return {}
        raise AssertionError(f"Unhandled FakePanel request: {method} {path}")


class FakeRemote:
    def __init__(self, ip, configured=None, *, nginx_action="add_location", fail_nginx_apply=False):
        self.ip = ip
        self.configured = configured
        self.nginx_action = nginx_action
        self.fail_nginx_apply = fail_nginx_apply
        self.nginx_applied = False
        self.nginx_removed = False

    def run(self, script, timeout=25):
        if "ufw_status" in script:
            return json.dumps(
                {
                    "nginxFile": "/etc/nginx/sites-enabled/fin.conf",
                    "nginxServerName": "fin.antibs.fun",
                    "nginxAction": self.nginx_action,
                    "ufwStatus": "inactive",
                }
            )
        if "inserted = pref + block" in script:
            if self.fail_nginx_apply:
                raise m.BridgeError("Удалённая проверка не прошла: nginx -t failed.")
            self.nginx_applied = True
            return "/root/rwx-cdn4g-backup-test.conf"
        if "updated = pattern.sub" in script:
            self.nginx_removed = True
            return ""
        return ""


class OpsCdn4gTest(unittest.TestCase):
    def _base_payload(self):
        return {
            "nodeUuid": NODE_UUID,
            "profileUuid": PROFILE_UUID,
            "countryLabel": "🇫🇮 Финляндия",
            "cdnDomain": "top3761830152.mwscdn.ru",
            "originPort": 2053,
            "path": "/static/media/live/segment0.ts",
            "squadUuids": [SQUAD1_UUID, SQUAD2_UUID],
        }

    def test_daemon_registration(self):
        for action in m.SUPPORTED:
            self.assertIn(action, ops_daemon.SUPPORTED)
        for action in m.MUTATING:
            self.assertIn(action, ops_daemon.MUTATE)

    def test_nginx_inject_and_remove_roundtrip(self):
        op_id = "a" * 32
        injected = m.inject_nginx_location(SAMPLE_NGINX, op_id, "/static/media/live/", 2053)
        self.assertIn(f"# BEGIN RWX-CDN4G {op_id}", injected)
        self.assertIn("proxy_pass http://127.0.0.1:2053;", injected)
        self.assertIn("location /static/media/live/ {", injected)
        # Idempotent
        self.assertEqual(injected, m.inject_nginx_location(injected, op_id, "/static/media/live/", 2053))
        # Clean removal restores original byte-for-byte
        removed = m.remove_nginx_location(injected, op_id)
        self.assertEqual(removed, SAMPLE_NGINX)

    def test_validate_spec_rejects_bad_inputs(self):
        with self.assertRaises(m.BridgeError):
            m.validate_spec({**self._base_payload(), "cdnDomain": "not_a_domain"})
        with self.assertRaises(m.BridgeError):
            m.validate_spec({**self._base_payload(), "path": "/static/../etc/passwd"})
        with self.assertRaises(m.BridgeError):
            m.validate_spec({**self._base_payload(), "originPort": 80})
        with self.assertRaises(ValueError):
            m.validate_spec({**self._base_payload(), "squadUuids": []})

    def test_full_lifecycle_verified_and_remove(self):
        panel = FakePanel()
        remotes = []

        def rf(ip, cfg=None):
            r = FakeRemote(ip, cfg)
            remotes.append(r)
            return r

        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            plan_res = m.dispatch(
                "cdn4g.plan",
                self._base_payload(),
                directory=d,
                panel_factory=lambda: panel,
                remote_factory=rf,
                dns_resolver=lambda dom: ["89.169.90.10"],
            )
            self.assertEqual(plan_res["summary"]["originPort"], 2053)
            self.assertEqual(plan_res["summary"]["nginxAction"], "add_location")

            apply_res = m.dispatch(
                "cdn4g.apply",
                {"planId": plan_res["planId"]},
                directory=d,
                panel_factory=lambda: panel,
                remote_factory=rf,
                dns_resolver=lambda dom: ["89.169.90.10"],
                backup_create=lambda: {"backup": "ok"},
                origin_waiter=lambda *a: None,
                probe_runner=lambda rem, cfg, sp: "132.243.223.75",
            )
            self.assertEqual(apply_res["verificationStatus"], "verified")
            self.assertTrue(apply_res["originProbeOk"])
            self.assertTrue(apply_res["cdnProbeOk"])
            self.assertIsNone(apply_res["verificationWarning"])
            # Probe user cleaned up
            self.assertEqual(len(panel.users), 0)
            # Host created with exact 4G parameters
            self.assertEqual(len(panel.host_rows), 1)
            host = next(iter(panel.host_rows.values()))
            self.assertEqual(host["address"], "top3761830152.mwscdn.ru")
            self.assertEqual(host["port"], 443)
            self.assertEqual(host["securityLayer"], "TLS")
            self.assertEqual(host["path"], "/static/media/live/segment0.ts")
            # Both squads received the inbound
            new_inb_uuid = apply_res["inboundUuid"]
            self.assertIn(new_inb_uuid, panel.squad_rows[SQUAD1_UUID]["inbounds"])
            self.assertIn(new_inb_uuid, panel.squad_rows[SQUAD2_UUID]["inbounds"])
            # Node activeInbounds updated
            active_ids = [x["uuid"] for x in panel.node_row["configProfile"]["activeInbounds"]]
            self.assertIn(new_inb_uuid, active_ids)

            # Remove plan + apply removes everything cleanly
            rm_plan = m.dispatch(
                "cdn4g.remove.plan",
                {"operationId": apply_res["operationId"]},
                directory=d,
                panel_factory=lambda: panel,
            )
            rm_res = m.dispatch(
                "cdn4g.remove.apply",
                {"planId": rm_plan["planId"]},
                directory=d,
                panel_factory=lambda: panel,
                remote_factory=rf,
                backup_create=lambda: {"backup": "ok"},
            )
            self.assertEqual(rm_res["status"], "removed")
            self.assertEqual(len(panel.host_rows), 0)
            self.assertNotIn(new_inb_uuid, panel.squad_rows[SQUAD1_UUID]["inbounds"])
            self.assertNotIn(new_inb_uuid, [x["uuid"] for x in panel.node_row["configProfile"]["activeInbounds"]])
            self.assertEqual(len(panel.profile_row["config"]["inbounds"]), 1)
            self.assertTrue(any(r.nginx_removed for r in remotes))

    def test_origin_ok_cdn_unconfirmed_reports_clearly(self):
        panel = FakePanel()

        def probe(rem, cfg, sp):
            addr = cfg["outbounds"][0]["settings"]["vnext"][0]["address"]
            if addr == "127.0.0.1":
                return "132.243.223.75"
            raise m.BridgeError("CDN 504 timeout")

        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            plan_res = m.dispatch(
                "cdn4g.plan",
                self._base_payload(),
                directory=d,
                panel_factory=lambda: panel,
                remote_factory=lambda ip, cfg=None: FakeRemote(ip, cfg),
                dns_resolver=lambda dom: ["89.169.90.10"],
            )
            apply_res = m.dispatch(
                "cdn4g.apply",
                {"planId": plan_res["planId"]},
                directory=d,
                panel_factory=lambda: panel,
                remote_factory=lambda ip, cfg=None: FakeRemote(ip, cfg),
                dns_resolver=lambda dom: ["89.169.90.10"],
                backup_create=lambda: {"backup": "ok"},
                origin_waiter=lambda *a: None,
                probe_runner=probe,
            )
            self.assertEqual(apply_res["verificationStatus"], "origin_ok_cdn_unconfirmed")
            self.assertTrue(apply_res["originProbeOk"])
            self.assertFalse(apply_res["cdnProbeOk"])
            self.assertIn("CDN", apply_res["verificationWarning"])
            # Host & inbound remain created
            self.assertEqual(len(panel.host_rows), 1)

    def test_origin_failure_rolls_back_everything(self):
        panel = FakePanel()
        remotes = []

        def rf(ip, cfg=None):
            r = FakeRemote(ip, cfg)
            remotes.append(r)
            return r

        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            plan_res = m.dispatch(
                "cdn4g.plan",
                self._base_payload(),
                directory=d,
                panel_factory=lambda: panel,
                remote_factory=rf,
                dns_resolver=lambda dom: ["89.169.90.10"],
            )
            with self.assertRaises(m.BridgeError):
                m.dispatch(
                    "cdn4g.apply",
                    {"planId": plan_res["planId"]},
                    directory=d,
                    panel_factory=lambda: panel,
                    remote_factory=rf,
                    dns_resolver=lambda dom: ["89.169.90.10"],
                    backup_create=lambda: {"backup": "ok"},
                    origin_waiter=lambda *a: None,
                    probe_runner=lambda rem, cfg, sp: (_ for _ in ()).throw(m.BridgeError("origin fail")),
                )
            # Everything must be rolled back
            self.assertEqual(len(panel.host_rows), 0)
            self.assertEqual(len(panel.profile_row["config"]["inbounds"]), 1)
            self.assertEqual(panel.squad_rows[SQUAD1_UUID]["inbounds"], [OLD_INB_UUID])
            self.assertEqual(len(panel.users), 0)
            self.assertTrue(any(r.nginx_removed for r in remotes))

    def test_recover_interrupted_operation(self):
        panel = FakePanel()
        remotes = []

        def rf(ip, cfg=None):
            r = FakeRemote(ip, cfg)
            remotes.append(r)
            return r

        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            op_id = "b" * 32
            # Simulate interrupted journal
            panel.profile_row["config"]["inbounds"].append(
                m.build_cdn4g_inbound("Finland-CDN-XHTTP", 2053, "/static/media/live/segment0.ts")
            )
            jdata = {
                "id": op_id,
                "status": "in_progress",
                "createdAt": 1700000000,
                "remark": "🇫🇮 Финляндия 4G",
                "cdnDomain": "top3761830152.mwscdn.ru",
                "nodeName": "Finland",
                "undo": [
                    {"kind": "profile_inbound", "profileUuid": PROFILE_UUID, "tag": "Finland-CDN-XHTTP"},
                    {
                        "kind": "nginx_location",
                        "nodeIp": "132.243.223.75",
                        "nodeAddress": "132.243.223.75",
                        "nginxFile": "/etc/nginx/sites-enabled/fin.conf",
                        "opId": op_id,
                    },
                ],
            }
            m.b.write_state(d / f"{op_id}.json", jdata)
            st = m.dispatch("cdn4g.status", {}, directory=d)
            self.assertEqual(len(st["pendingOperations"]), 1)
            rec = m.dispatch(
                "cdn4g.recover",
                {"operationId": op_id},
                directory=d,
                panel_factory=lambda: panel,
                remote_factory=rf,
            )
            self.assertEqual(rec["status"], "recovered")
            self.assertEqual(len(panel.profile_row["config"]["inbounds"]), 1)
            self.assertTrue(any(r.nginx_removed for r in remotes))


if __name__ == "__main__":
    unittest.main()
