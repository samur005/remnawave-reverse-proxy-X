import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src/modules"), str(ROOT / "tests")]

import ops_bridge as b
import ops_reverse_cascade as rc
import ops_direct_cascade as dc
import ops_daemon as dm
from ops_bridge_test import FakePanel, E, X, EP, XP, EI, XI, H, S1, S2, U
from ops_reverse_cascade_test import RemoteFixture as ReverseRemoteBase, SPEC as REV_SPEC
from ops_direct_cascade_test import panel as make_direct_panel, Remote as DirectRemoteBase, SPEC as DIR_SPEC

BRIDGE_SPEC = {
    "entryUuid": E,
    "exitUuid": X,
    "sourceHostUuid": H,
    "clientPort": 9443,
    "bridgePort": 18001,
    "mode": "direct",
    "remark": "Bridge fixture",
    "squadUuids": [S1, S2],
}


class ReverseRemoteWithVerify(ReverseRemoteBase):
    def __init__(self):
        super().__init__()
        # Pre-existing manual tunnels and rules that MUST NEVER be touched.
        self.manual_units = {"ru-bridge-tunnel.service", "cdn-origin-tunnel.service"}
        self.manual_ports = {20003, 20012}
        self.rules.add(("8.8.8.8", 20003, "0.0.0.0/0", "tcp", "manual-ru-bridge"))
        self.open_ports = set()

    def factory(self, address, configured_address=None):
        base_r = super().factory(address, configured_address)
        f = self

        class R:
            def __getattr__(self, name):
                return getattr(base_r, name)

            def verify_removed(self, ports, markers, *, ident=None, side=None):
                rem_markers = [m for m in markers if any(r[0] == address and r[4] == m for r in f.rules)]
                rem_ports = [p for p in ports if (address, p) in f.open_ports]
                leftovers = []
                if ident and side:
                    for svc in f.services:
                        if svc[0] == address and svc[1] == ident:
                            leftovers.append(f"UNIT_PRESENT:{svc[2]}")
                return {
                    "firewallMarkersGone": len(rem_markers) == 0,
                    "remainingMarkers": rem_markers,
                    "portsClosed": {str(p): (p not in rem_ports) for p in ports},
                    "openPorts": rem_ports,
                    "unitsGone": len(leftovers) == 0,
                    "unitLeftovers": leftovers,
                    "allClean": len(rem_markers) == 0 and len(rem_ports) == 0 and len(leftovers) == 0,
                }

        return R()


class DirectRemoteWithVerify(DirectRemoteBase):
    def __init__(self, p):
        super().__init__(p)
        self.rules.add(("8.8.8.8", 20005, "0.0.0.0/0", "tcp", "manual-ru-bridge"))
        self.open_ports = set()

    def factory(self, address, configured_address=None):
        base_r = super().factory(address, configured_address)
        f = self

        class R:
            def __getattr__(self, name):
                return getattr(base_r, name)

            def verify_removed(self, ports, markers):
                rem_markers = [m for m in markers if any(r[0] == address and r[4] == m for r in f.rules)]
                rem_ports = [p for p in ports if (address, p) in f.open_ports]
                return {
                    "firewallMarkersGone": len(rem_markers) == 0,
                    "remainingMarkers": rem_markers,
                    "portsClosed": {str(p): (p not in rem_ports) for p in ports},
                    "openPorts": rem_ports,
                    "allClean": len(rem_markers) == 0 and len(rem_ports) == 0,
                }

        return R()


class BridgeRemoteWithVerify:
    def __init__(self):
        self.rules = {("8.8.8.8", 20004, "0.0.0.0/0", "tcp", "manual-ru-bridge")}
        self.open_ports = set()

    def factory(self, address, configured_address=None):
        f = self

        class R:
            def preflight(self, port):
                return address

            def firewall(self, port, source, proto, comment, delete=False):
                k = (address, port, source, proto, comment)
                if delete:
                    f.rules.discard(k)
                else:
                    f.rules.add(k)

            def probe(self, outbound, expected):
                return None

            def verify_removed(self, ports, markers):
                rem_markers = [m for m in markers if any(r[0] == address and r[4] == m for r in f.rules)]
                rem_ports = [p for p in ports if (address, p) in f.open_ports]
                return {
                    "firewallMarkersGone": len(rem_markers) == 0,
                    "remainingMarkers": rem_markers,
                    "portsClosed": {str(p): (p not in rem_ports) for p in ports},
                    "openPorts": rem_ports,
                    "allClean": len(rem_markers) == 0 and len(rem_ports) == 0,
                }

        return R()


class CascadeRemoveTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.backups = []
        self.backup_ok = True
        self.wait = patch.object(b, "wait_probe", lambda fn, msg, attempts=4: fn())
        self.wait.start()

    def tearDown(self):
        self.wait.stop()
        self.tmp.cleanup()

    def make_backup(self):
        bid = f"rwx-test-backup-{len(self.backups) + 1}"
        self.backups.append(bid)
        if not self.backup_ok:
            return {"status": "error", "pgRestoreList": False}
        return {"status": "ok", "pgRestoreList": True, "backup": {"id": bid}}

    def test_reverse_cascade_full_remove_and_archive(self):
        p = FakePanel()
        old = p.state()
        rem = ReverseRemoteWithVerify()

        def call(op, payload):
            return rc.dispatch(
                "tunnels.cascade." + op, payload, directory=self.dir,
                panel_factory=lambda: p, remote_factory=rem.factory,
                backup_create=self.make_backup, experimental=True,
            )

        plan = call("plan", REV_SPEC)
        self.assertEqual(plan["status"], "ok", plan)
        created = call("apply", {"planId": plan["planId"]})
        self.assertEqual(created["status"], "ok", created)
        op_id = created["operationId"]

        cat = call("catalog", {})
        self.assertEqual([m["operationId"] for m in cat["managedCascades"]], [op_id])

        # Plan removal is read-only.
        before_calls = len(p.calls)
        rplan = call("remove.plan", {"operationId": op_id})
        self.assertEqual(rplan["status"], "ok", rplan)
        self.assertEqual(rplan["interventionCount"], 0)
        self.assertTrue(any(i["kind"] == "host" and i["state"] == "will_remove" for i in rplan["items"]))
        self.assertTrue(any(i["kind"] == "entry_server" for i in rplan["items"]))
        self.assertTrue(all(m == "GET" for m, _, _ in p.calls[before_calls:]))

        # Apply removal.
        removed = call("remove.apply", {"planId": rplan["planId"]})
        self.assertEqual(removed["status"], "ok", removed)
        self.assertTrue(removed["archived"])
        self.assertTrue(removed["verification"]["allClean"])
        self.assertTrue(removed["verification"]["panelClean"])
        self.assertTrue(removed["verification"]["firewallMarkersGone"])
        self.assertTrue(removed["verification"]["unitsGone"])
        self.assertTrue(removed["verification"]["portsClosed"])
        self.assertEqual(len(self.backups), 2)

        # Panel restored to exact initial state; manual UFW rules untouched; services cleaned.
        self.assertEqual(p.state(), old)
        self.assertEqual(rem.services, set())
        self.assertEqual(rem.rules, {("8.8.8.8", 20003, "0.0.0.0/0", "tcp", "manual-ru-bridge")})
        self.assertEqual(rem.manual_units, {"ru-bridge-tunnel.service", "cdn-origin-tunnel.service"})

        # State file archived, not silently deleted; no longer in managedCascades.
        self.assertFalse((self.dir / f"operation-{op_id}.json").exists())
        archived_files = list((self.dir / "archive").glob(f"operation-{op_id}-removed-*.json"))
        self.assertEqual(len(archived_files), 1)
        archived_data = json.loads(archived_files[0].read_text())
        self.assertEqual(archived_data["status"], "removed")
        self.assertEqual(call("catalog", {})["managedCascades"], [])

    def test_direct_cascade_full_remove_and_archive(self):
        p = make_direct_panel()
        old = p.state()
        rem = DirectRemoteWithVerify(p)

        def call(op, payload):
            return dc.dispatch(
                "tunnels.direct." + op, payload, directory=self.dir,
                panel_factory=lambda: p, remote_factory=rem.factory,
                backup_create=self.make_backup, experimental=True,
            )

        plan = call("plan", DIR_SPEC)
        self.assertEqual(plan["status"], "ok", plan)
        created = call("apply", {"planId": plan["planId"]})
        self.assertEqual(created["status"], "ok", created)
        op_id = created["operationId"]

        rplan = call("remove.plan", {"operationId": op_id})
        self.assertEqual(rplan["status"], "ok", rplan)
        self.assertEqual(rplan["interventionCount"], 0)

        removed = call("remove.apply", {"planId": rplan["planId"]})
        self.assertEqual(removed["status"], "ok", removed)
        self.assertTrue(removed["archived"])
        self.assertTrue(removed["verification"]["allClean"])
        self.assertEqual(p.state(), old)
        self.assertEqual(rem.rules, {("8.8.8.8", 20005, "0.0.0.0/0", "tcp", "manual-ru-bridge")})
        self.assertEqual(len(list((self.dir / "archive").glob(f"operation-{op_id}-removed-*.json"))), 1)

    def test_bridge_full_remove_and_archive(self):
        p = FakePanel()
        old = p.state()
        rem = BridgeRemoteWithVerify()

        def call(op, payload):
            return b.dispatch(
                "bridge." + op, payload, directory=self.dir,
                panel_factory=lambda: p, remote_factory=rem.factory,
                backup_create=self.make_backup,
            )

        plan = call("plan", BRIDGE_SPEC)
        self.assertEqual(plan["status"], "ok", plan)
        created = call("apply", {"planId": plan["planId"]})
        self.assertEqual(created["status"], "ok", created)
        op_id = created["operationId"]

        cat = call("catalog", {})
        self.assertEqual([m["operationId"] for m in cat["managedBridges"]], [op_id])

        rplan = call("remove.plan", {"operationId": op_id})
        self.assertEqual(rplan["status"], "ok", rplan)
        self.assertEqual(rplan["interventionCount"], 0)

        removed = call("remove.apply", {"planId": rplan["planId"]})
        self.assertEqual(removed["status"], "ok", removed)
        self.assertTrue(removed["archived"])
        self.assertTrue(removed["verification"]["allClean"])
        self.assertEqual(p.state(), old)
        self.assertEqual(rem.rules, {("8.8.8.8", 20004, "0.0.0.0/0", "tcp", "manual-ru-bridge")})
        self.assertEqual(call("catalog", {})["managedBridges"], [])

    def test_preserves_concurrent_unrelated_edits_in_profile_assignment_and_squad(self):
        p = FakePanel()
        rem = ReverseRemoteWithVerify()

        def call(op, payload):
            return rc.dispatch(
                "tunnels.cascade." + op, payload, directory=self.dir,
                panel_factory=lambda: p, remote_factory=rem.factory,
                backup_create=self.make_backup, experimental=True,
            )

        plan = call("plan", REV_SPEC)
        created = call("apply", {"planId": plan["planId"]})
        self.assertEqual(created["status"], "ok", created)
        op_id = created["operationId"]

        # Admin makes UNRELATED concurrent edits after cascade creation:
        # 1) Adds a new inbound and routing rule to entry profile.
        custom_inb = {"tag": "ADMIN_CUSTOM_IN", "port": 15443, "protocol": "vless", "settings": {"clients": []}}
        custom_rule = {"type": "field", "inboundTag": ["ADMIN_CUSTOM_IN"], "outboundTag": "DIRECT"}
        cfg = copy.deepcopy(p.ps[EP]["config"])
        cfg["inbounds"].append(custom_inb)
        cfg["routing"]["rules"].append(custom_rule)
        p.request("PATCH", "config-profiles", {"uuid": EP, "config": cfg})
        custom_inb_uuid = next(i["uuid"] for i in p.ps[EP]["inbounds"] if i["tag"] == "ADMIN_CUSTOM_IN")

        # 2) Activates custom inbound on entry node and adds it to S1 squad.
        node_inbs = sorted(p.ns[E]["configProfile"]["activeInbounds"] + [custom_inb_uuid])
        p.ns[E]["configProfile"]["activeInbounds"] = node_inbs
        p.ss[S1]["inbounds"] = [{"uuid": u} for u in sorted(b.ids(p.ss[S1]["inbounds"]) + [custom_inb_uuid])]

        # Remove cascade: must succeed cleanly AND preserve all unrelated admin edits!
        rplan = call("remove.plan", {"operationId": op_id})
        self.assertEqual(rplan["status"], "ok", rplan)
        self.assertEqual(rplan["interventionCount"], 0, rplan)

        removed = call("remove.apply", {"planId": rplan["planId"]})
        self.assertEqual(removed["status"], "ok", removed)
        self.assertTrue(removed["archived"])
        self.assertTrue(removed["verification"]["allClean"])

        # Admin's custom inbound, routing rule, node assignment, and squad membership remain intact!
        entry_cfg = p.ps[EP]["config"]
        self.assertIn("ADMIN_CUSTOM_IN", [i["tag"] for i in entry_cfg["inbounds"]])
        self.assertFalse(any(i["tag"].startswith("RWX_CASCADE_") for i in entry_cfg["inbounds"]))
        self.assertIn(custom_rule, entry_cfg["routing"]["rules"])
        self.assertIn(custom_inb_uuid, p.ns[E]["configProfile"]["activeInbounds"])
        self.assertIn(custom_inb_uuid, b.ids(p.ss[S1]["inbounds"]))

    def test_concurrent_edit_on_cascade_object_skips_and_allows_idempotent_rerun(self):
        p = FakePanel()
        rem = ReverseRemoteWithVerify()

        def call(op, payload):
            return rc.dispatch(
                "tunnels.cascade." + op, payload, directory=self.dir,
                panel_factory=lambda: p, remote_factory=rem.factory,
                backup_create=self.make_backup, experimental=True,
            )

        plan = call("plan", REV_SPEC)
        created = call("apply", {"planId": plan["planId"]})
        op_id = created["operationId"]
        host_uuid = created["hostUuid"]

        # Admin manually renames the cascade host (conflicting edit on our object!).
        p.hs[host_uuid]["remark"] = "Renamed by admin manually"

        rplan1 = call("remove.plan", {"operationId": op_id})
        self.assertEqual(rplan1["status"], "ok")
        self.assertEqual(rplan1["interventionCount"], 1)
        host_plan_item = next(i for i in rplan1["items"] if i["kind"] == "host")
        self.assertEqual(host_plan_item["state"], "intervention_required")

        res1 = call("remove.apply", {"planId": rplan1["planId"]})
        self.assertEqual(res1["status"], "intervention_required", res1)
        self.assertFalse(res1["archived"])
        # Host was NOT deleted/overwritten!
        self.assertIn(host_uuid, p.hs)
        self.assertEqual(p.hs[host_uuid]["remark"], "Renamed by admin manually")
        # Other unmodified items (tunnel services, firewall rules, service user/squad) were cleaned!
        self.assertEqual(rem.services, set())
        self.assertEqual(rem.rules, {("8.8.8.8", 20003, "0.0.0.0/0", "tcp", "manual-ru-bridge")})
        # Cascade stays visible in managedCascades with status remove_intervention_required.
        managed = call("catalog", {})["managedCascades"]
        self.assertEqual(len(managed), 1)
        self.assertEqual(managed[0]["status"], "remove_intervention_required")

        # Admin manually deletes the renamed host, then re-runs remove (idempotent re-run).
        del p.hs[host_uuid]
        rplan2 = call("remove.plan", {"operationId": op_id})
        self.assertEqual(rplan2["status"], "ok")
        self.assertEqual(rplan2["interventionCount"], 0)
        res2 = call("remove.apply", {"planId": rplan2["planId"]})
        self.assertEqual(res2["status"], "ok", res2)
        self.assertTrue(res2["archived"])
        self.assertTrue(res2["verification"]["allClean"])
        self.assertTrue(all(i["status"] == "already_removed" for i in res2["items"]))
        self.assertEqual(call("catalog", {})["managedCascades"], [])

    def test_backup_failure_aborts_without_mutations(self):
        p = FakePanel()
        rem = BridgeRemoteWithVerify()

        def call(op, payload):
            return b.dispatch(
                "bridge." + op, payload, directory=self.dir,
                panel_factory=lambda: p, remote_factory=rem.factory,
                backup_create=self.make_backup,
            )

        plan = call("plan", BRIDGE_SPEC)
        created = call("apply", {"planId": plan["planId"]})
        op_id = created["operationId"]
        state_after_create = p.state()
        rules_after_create = set(rem.rules)

        rplan = call("remove.plan", {"operationId": op_id})
        self.backup_ok = False
        res = call("remove.apply", {"planId": rplan["planId"]})
        self.assertEqual(res["status"], "error")
        self.assertEqual(p.state(), state_after_create)
        self.assertEqual(rem.rules, rules_after_create)
        self.assertTrue((self.dir / f"operation-{op_id}.json").exists())

    def test_daemon_registration_and_mutate_flags(self):
        for action in (
            "tunnels.cascade.remove.plan", "tunnels.cascade.remove.apply",
            "tunnels.direct.remove.plan", "tunnels.direct.remove.apply",
            "bridge.remove.plan", "bridge.remove.apply",
        ):
            self.assertIn(action, dm.SUPPORTED)
            self.assertIn(action, dm.DELEGATES)
        for action in ("tunnels.cascade.remove.apply", "tunnels.direct.remove.apply", "bridge.remove.apply"):
            self.assertIn(action, dm.MUTATE)
        for action in ("tunnels.cascade.remove.plan", "tunnels.direct.remove.plan", "bridge.remove.plan"):
            self.assertNotIn(action, dm.MUTATE)


    def test_concurrent_edit_on_profile_inbound_skips_and_preserves(self):
        p = FakePanel()
        rem = BridgeRemoteWithVerify()

        def call(op, payload):
            return b.dispatch(
                "bridge." + op, payload, directory=self.dir,
                panel_factory=lambda: p, remote_factory=rem.factory,
                backup_create=self.make_backup,
            )

        plan = call("plan", BRIDGE_SPEC)
        created = call("apply", {"planId": plan["planId"]})
        op_id = created["operationId"]

        # Admin edits the cascade's own inbound port in entry profile.
        for inb in p.ps[EP]["config"]["inbounds"]:
            if inb["tag"].startswith("RWX_BRIDGE_IN_"):
                inb["port"] = 19999

        rplan = call("remove.plan", {"operationId": op_id})
        self.assertEqual(rplan["interventionCount"], 1)
        res = call("remove.apply", {"planId": rplan["planId"]})
        self.assertEqual(res["status"], "intervention_required")
        self.assertFalse(res["archived"])
        # Edited inbound was NOT overwritten or deleted.
        inb_after = next(i for i in p.ps[EP]["config"]["inbounds"] if i["tag"].startswith("RWX_BRIDGE_IN_"))
        self.assertEqual(inb_after["port"], 19999)

    def test_verification_catches_remaining_open_port(self):
        p = make_direct_panel()
        rem = DirectRemoteWithVerify(p)

        def call(op, payload):
            return dc.dispatch(
                "tunnels.direct." + op, payload, directory=self.dir,
                panel_factory=lambda: p, remote_factory=rem.factory,
                backup_create=self.make_backup, experimental=True,
            )

        plan = call("plan", DIR_SPEC)
        created = call("apply", {"planId": plan["planId"]})
        op_id = created["operationId"]

        # Simulate clientPort still listening after removal.
        rem.open_ports.add(("8.8.8.8", DIR_SPEC["clientPort"]))
        rplan = call("remove.plan", {"operationId": op_id})
        res = call("remove.apply", {"planId": rplan["planId"]})
        self.assertEqual(res["status"], "intervention_required")
        self.assertFalse(res["archived"])
        self.assertFalse(res["verification"]["portsClosed"])
        self.assertFalse(res["verification"]["allClean"])

        # Once port closes, re-run completes cleanly and archives!
        rem.open_ports.clear()
        rplan2 = call("remove.plan", {"operationId": op_id})
        res2 = call("remove.apply", {"planId": rplan2["planId"]})
        self.assertEqual(res2["status"], "ok")
        self.assertTrue(res2["archived"])
        self.assertTrue(res2["verification"]["allClean"])


if __name__ == "__main__":
    unittest.main()
