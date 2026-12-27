import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

MODULE = Path(__file__).parents[1] / "src/modules/ops_netbird.py"
SPEC = importlib.util.spec_from_file_location("ops_netbird", MODULE)
nb = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(nb)

ID = "7e234a94-c8f5-4e16-b25b-698d4ffe8b66"
ID2 = "39b994df-44c2-42fa-9652-dd927a18034a"
LIVE = {"uuid": ID, "name": "Finland", "address": "132.243.223.75", "port": 2222,
        "isConnected": False, "note": "DO NOT EXPOSE", "secretKey": "SECRET"}
NETBIRD_DATA = {"management": {"connected": True, "url": "https://secret"},
    "signal": {"connected": True}, "peers": {"connected": 3, "total": 4,
        "details": [{"status": "Connected", "connectionType": "P2P", "pubKey": "SECRET"},
                    {"status": "Connected", "connectionType": "Relayed"},
                    {"status": "Connected", "connectionType": "Unknown"},
                    {"status": "Disconnected", "connectionType": "Relayed"}]},
    "netbirdIp": "100.85.2.3/16"}


class NetBirdTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.addCleanup(self.temp.cleanup)
        for key in ("RR_DIR", "PANEL_DIR", "TUN_DEVICE"):
            p = patch.object(nb, key, self.root / key)
            p.start()
            self.addCleanup(p.stop)
        (nb.RR_DIR / "netbird/nodes").mkdir(parents=True)
        nb.PANEL_DIR.mkdir()
        (nb.RR_DIR / "netbird/netbird.json").write_text(json.dumps({
            "mode": "api", "network_cidr": "100.85.0.0/16", "panel_overlay": "100.85.2.3",
            "pat": "SECRET"}))
        self.write_journal(ID, {"uuid": ID, "name": "Finland", "overlay": "100.85.5.6",
                                "old_address": LIVE["address"], "state": "path_failed",
                                "orig_note": "SECRET", "port": "2222", "peer_id": "SECRET"})
        for key, value in (("which", "/usr/bin/netbird"),):
            p = patch.object(nb.shutil, key, return_value=value)
            p.start()
            self.addCleanup(p.stop)
        p = patch.object(nb, "_api_nodes", return_value=[LIVE])
        self.api = p.start()
        self.addCleanup(p.stop)
        p = patch.object(nb, "_run", side_effect=self.run_stub)
        self.run = p.start()
        self.addCleanup(p.stop)

    def write_journal(self, uuid, data):
        (nb.RR_DIR / "netbird/nodes" / (uuid + ".json")).write_text(json.dumps(data))

    @staticmethod
    def run_stub(args, timeout=6):
        if args[:2] == ["netbird", "version"]:
            return "0.71.4\n"
        if args[:2] == ["netbird", "status"]:
            return json.dumps(NETBIRD_DATA)
        if args[:2] == ["ip", "-j"]:
            return json.dumps([{"addr_info": [{"family": "inet", "local": "100.85.2.3",
                                                "prefixlen": 16}]}])
        if args[:3] == ["docker", "exec", "remnawave"]:
            return json.dumps({"tcp": "reachable" if args[-2] == "100.85.5.6" else "unreachable",
                               "tls": "server-certificate" if args[-2] == "100.85.5.6" else "skipped"})
        raise AssertionError(args)

    def test_status_uses_live_api_and_sanitizes_fields(self):
        status = nb.dispatch("netbird.status", {})
        self.assertTrue(status["installed"])
        self.assertTrue(status["managementConnected"])
        self.assertTrue(status["signalConnected"])
        self.assertTrue(status["nodesAvailable"])
        self.assertEqual(status["version"], "0.71.4")
        self.assertEqual(status["overlayAddress"], "100.85.2.3")
        self.assertEqual(status["overlayCidr"], "100.85.0.0/16")
        self.assertEqual(status["mode"], "api")
        self.assertEqual(status["peerSummary"], {"connected": 3, "total": 4,
                                               "direct": 1, "relayed": 1, "unknown": 1})
        node = status["nodes"][0]
        self.assertEqual(node["overlayAddress"], "100.85.5.6")
        self.assertEqual(node["publicAddress"], LIVE["address"])
        self.assertEqual(node["connected"], False)
        result = json.dumps(status)
        self.assertNotIn("SECRET", result)
        self.assertNotIn("DO NOT EXPOSE", result)
        self.assertNotIn("_probeAllowed", result)
        self.assertNotIn("https:", result)

    def test_check_runs_fixed_probe_inside_backend_namespace(self):
        result = nb.dispatch("netbird.check", {"nodeUuid": ID})
        paths = result["nodes"][0]["paths"]
        self.assertEqual(paths["public"], {"tcp": "unreachable", "tls": "skipped"})
        self.assertEqual(paths["overlay"], {"tcp": "reachable", "tls": "server-certificate"})
        calls = [c.args for c in self.run.call_args_list if c.args[0][:1] == ["docker"]]
        self.assertEqual(len(calls), 2)
        for args, timeout in calls:
            self.assertEqual(args[:6], ["docker", "exec", "remnawave", "node", "-e", nb._PROBE_JS])
            self.assertEqual(args[-1], "2222")
            self.assertEqual(timeout, 4)

    def test_no_probes_when_api_unknown_or_proxy(self):
        self.api.return_value = None
        result = nb.dispatch("netbird.check", {})
        self.assertFalse(result["nodesAvailable"])
        self.assertEqual(result["nodes"][0]["paths"]["overlay"]["tcp"], "skipped")
        self.api.return_value = [{**LIVE, "proxyUrl": "https://SECRET@proxy"}]
        result = nb.dispatch("netbird.check", {})
        self.assertEqual(result["nodes"][0]["paths"]["public"]["tcp"], "skipped")
        self.assertNotIn("SECRET", json.dumps(result))
        self.assertFalse(any(c.args[0][:1] == ["docker"] for c in self.run.call_args_list))

    def test_status_when_not_installed(self):
        with patch.object(nb.shutil, "which", return_value=None):
            result = nb.dispatch("netbird.status", {})
        self.assertFalse(result["installed"])
        self.assertIsNone(result["overlayAddress"])
        self.assertIsNone(result["managementConnected"])
        self.run.assert_not_called()

    def test_protects_against_arbitrary_targets_and_unknown_uuid(self):
        for action, payload in (
            ("netbird.check", {"address": "127.0.0.1"}),
            ("netbird.check", {"nodeUuid": "../../etc/passwd"}),
            ("netbird.check", {"nodeUuid": ID2}),
            ("netbird.join", {"setupKey": "SECRET"}),
            ("netbird.migrate", {"nodeUuid": ID2}),
            ("netbird.migrate", {"port": 123}),
            ("netbird.status", {"nodeUuid": ID}),
            ("netbird.bypass", {}),
        ):
            with self.subTest(payload=payload, action=action), self.assertRaises(ValueError):
                nb.dispatch(action, payload)

    def test_local_and_malformed_targets_not_probed(self):
        for host in ("127.0.0.1", "169.254.169.254", "foo.example; id", "https://foo.example",
                     "172.30.0.1", "100.85.2.3", "::ffff:127.0.0.1"):
            with self.subTest(host=host):
                self.api.return_value = [{**LIVE, "address": host}]
                self.run.reset_mock()
                nb.dispatch("netbird.check", {})
                # Journal may provide a known old address when live invalid;
                # direct access is prohibited in that case as well.
                self.assertFalse(any(c.args[0][:1] == ["docker"] for c in self.run.call_args_list))

    def test_manual_join_and_migrate_never_write_or_run_operations(self):
        out = nb.dispatch("netbird.join", {})
        self.assertTrue(out["manualRequired"])
        self.assertEqual(out["command"], "rr → 9 → 1")
        self.assertTrue(out["blockers"])
        out = nb.dispatch("netbird.migrate", {"nodeUuid": ID})
        self.assertTrue(out["manualRequired"])
        self.assertEqual(out["command"], "rr → 9 → 2 → 1")
        self.assertTrue(any("журнал" in b for b in out["blockers"]))
        self.assertTrue(all(c.args[0][:1] in (["ip"], ["netbird"]) for c in self.run.call_args_list))

    def test_bridge_and_ingress_egress_overlap_block_migration(self):
        (nb.RR_DIR / "server-routing").mkdir()
        (nb.RR_DIR / "server-routing/bridge.json").write_text(ID + "\nSECRET")
        (nb.RR_DIR / "egress-preset.state").write_text("1\t100.64.0.0/10\n")
        out = nb.dispatch("netbird.migrate", {"nodeUuid": ID})
        self.assertTrue(any("мосте" in b for b in out["blockers"]))
        self.assertTrue(any("Ingress/Egress" in b for b in out["blockers"]))
        self.assertNotIn("SECRET", json.dumps(out))

    def test_peer_summary_without_details_does_not_invent_directness(self):
        self.assertEqual(nb._peer_summary({"peers": {"connected": 2, "total": 3}}),
                         {"connected": 2, "total": 3, "direct": 0, "relayed": 0, "unknown": 2})

    def test_read_only_api_is_fixed_and_token_not_returned(self):
        (nb.RR_DIR / "token").write_text("opaque-test-token")
        with patch.object(nb.http.client, "HTTPConnection") as factory:
            response = factory.return_value.getresponse.return_value
            response.status = 200
            response.read.return_value = json.dumps({"response": [LIVE]}).encode()
            self.assertEqual(self.api.return_value, [LIVE])
            # Exercise original function separately as setUp patches it.
            direct = SPEC.loader  # module source loaded without setUp patches
            # Reuse constants while creating independently loaded module.
            fresh = importlib.util.module_from_spec(SPEC)
            direct.exec_module(fresh)
            fresh.RR_DIR, fresh.PANEL_DIR = nb.RR_DIR, nb.PANEL_DIR
            self.assertEqual(fresh._api_nodes(), [LIVE])
            factory.assert_called_once_with("127.0.0.1", 3000, timeout=4)
            args = factory.return_value.request.call_args
            self.assertEqual(args.args, ("GET", "/api/nodes"))
            self.assertEqual(args.kwargs["headers"]["Authorization"], "Bearer opaque-test-token")
            response.status = 302
            self.assertIsNone(fresh._api_nodes())


if __name__ == "__main__":
    unittest.main()
