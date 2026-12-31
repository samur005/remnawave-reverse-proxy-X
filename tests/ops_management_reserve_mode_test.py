"""Unit tests for reserve SSH tunnel Automatic / Manual mode and auto-trigger hooks."""
from pathlib import Path
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root / "src/modules"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import ops_management_tunnel as m
import ops_daemon as d
from ops_management_tunnel_test import FakePanel, FakeLifecycleRemote, NODE_UUID, NODE_MANUAL_UUID, PANEL_IP


class ModeTestBase(unittest.TestCase):
    PANEL_KEY_TYPE = "ssh-ed25519"
    PANEL_KEY_BLOB = "AAAAC3NzaC1lZDI1NTE5AAAAIKNy8snEHYYF6LJJuJu0nv7B3iYc62DYX2unMwfCd+W+"
    FOREIGN_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIForeignAdminKey1234567890 admin@ops"

    def setUp(self):
        self.tmpdir = Path(tempfile.mkdtemp(prefix="rwx-mgmt-mode-"))
        self.state_dir = self.tmpdir / "state"
        self.panel = FakePanel(2222, "150.241.93.97")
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
                "*filter\n:INPUT ACCEPT [0:0]\n"
                "-A INPUT -p tcp --dport 22 -j ACCEPT\n"
                '-A INPUT -p tcp --dport 443 -m comment --comment "xray-inbound" -j ACCEPT\n'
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

    def kw(self):
        return dict(
            directory=self.state_dir,
            panel_factory=lambda: self.panel,
            remote_factory=lambda ipv4, addr: FakeLifecycleRemote(self.node_state),
            panel_ip_fn=lambda: PANEL_IP,
            enrolled_fn=lambda ipv4, addr: self.node_state.get("enrolled", True),
        )

    def auto(self, node=NODE_UUID, trigger="ssh_enrollment"):
        return m.auto_enable_after_trigger(node, trigger, **self.kw())

    def snapshot(self):
        return (self.node_state["authorized_keys"], self.node_state["iptables"], self.node_state["fw_unit"])


class ModeSettingsTests(ModeTestBase):
    def test_default_is_manual_and_persisted(self):
        r = m.reserve_mode_get({}, directory=self.state_dir)
        self.assertEqual(r["globalMode"], "manual")
        self.assertEqual(r["defaultMode"], "manual")
        self.assertEqual(r["nodeOverrides"], {})
        self.assertFalse(r["autoFailoverEnabled"])
        r = m.reserve_mode_get({"nodeUuid": NODE_UUID}, directory=self.state_dir)
        self.assertEqual(r["effectiveMode"], "manual")
        self.assertEqual(r["nodeOverride"], "inherit")
        self.assertIsNone(r["lastAutoAttempt"])

    def test_global_and_per_node_override(self):
        m.reserve_mode_set({"mode": "auto"}, directory=self.state_dir)
        self.assertTrue((self.state_dir / m.RESERVE_MODE_FILE).is_file())
        self.assertEqual(oct((self.state_dir / m.RESERVE_MODE_FILE).stat().st_mode & 0o777), "0o600")
        r = m.reserve_mode_get({"nodeUuid": NODE_UUID}, directory=self.state_dir)
        self.assertEqual((r["effectiveMode"], r["effectiveSource"]), ("auto", "global"))
        r = m.reserve_mode_set({"nodeUuid": NODE_UUID, "mode": "manual"}, directory=self.state_dir)
        self.assertEqual((r["effectiveMode"], r["effectiveSource"]), ("manual", "node"))
        r = m.reserve_mode_get({"nodeUuid": NODE_MANUAL_UUID}, directory=self.state_dir)
        self.assertEqual(r["effectiveMode"], "auto")
        r = m.reserve_mode_set({"nodeUuid": NODE_UUID, "mode": "inherit"}, directory=self.state_dir)
        self.assertEqual(r["effectiveMode"], "auto")
        self.assertEqual(r["nodeOverrides"], {})
        # Reload from disk
        self.assertEqual(json.loads((self.state_dir / m.RESERVE_MODE_FILE).read_text())["global"], "auto")

    def test_invalid_payloads_rejected(self):
        for p in ({"mode": "on"}, {"mode": "inherit"}, {"mode": "auto", "x": 1}, {"nodeUuid": "bad", "mode": "auto"},
                  {"nodeUuid": NODE_UUID}, []):
            with self.subTest(p=p), self.assertRaises(ValueError):
                m.reserve_mode_set(p, directory=self.state_dir)
        with self.assertRaises(ValueError):
            m.reserve_mode_get({"nodeUuid": "nope"}, directory=self.state_dir)
        with self.assertRaises(ValueError):
            m.reserve_mode_get({"foo": 1}, directory=self.state_dir)

    def test_corrupt_state_falls_back_to_manual(self):
        self.state_dir.mkdir(parents=True)
        f = self.state_dir / m.RESERVE_MODE_FILE
        f.write_text("{not json")
        os.chmod(f, 0o600)
        self.assertEqual(m.reserve_mode_get({}, directory=self.state_dir)["globalMode"], "manual")

    def test_dispatch_and_capabilities(self):
        self.assertIn("tunnels.management.mode.get", m.SUPPORTED)
        self.assertIn("tunnels.management.mode.set", m.SUPPORTED)
        self.assertIn("tunnels.management.mode.set", m.MUTATING)
        self.assertNotIn("tunnels.management.mode.get", m.MUTATING)
        r = m.dispatch("tunnels.management.mode.set", {"mode": "auto"}, directory=self.state_dir,
                       panel_factory=lambda: (_ for _ in ()).throw(RuntimeError("panel must not be needed")))
        self.assertEqual(r["globalMode"], "auto")
        ops = d.Ops(str(self.tmpdir / "daemon"))
        self.assertFalse(ops.submit("tunnels.management.mode.set", {"mode": "manual"})["ok"])
        supported = ops.submit("capabilities", {})["result"]["supportedActions"]
        self.assertEqual({a for a in supported if a.startswith("tunnels.management.")}, m.SUPPORTED)
        self.assertFalse(m.AUTO_FAILOVER_ENABLED)


class AutoTriggerTests(ModeTestBase):
    def test_manual_mode_does_nothing(self):
        before = self.snapshot()
        self.assertIsNone(self.auto())
        self.assertEqual(self.snapshot(), before)
        self.assertFalse((self.state_dir / m.RESERVE_MODE_FILE).exists())

    def test_auto_mode_enables_with_backup_and_rollback(self):
        m.reserve_mode_set({"mode": "auto"}, directory=self.state_dir)
        before = self.snapshot()
        r = self.auto()
        self.assertEqual(r["status"], "enabled")
        self.assertTrue(r["checkAllPassed"])
        self.assertTrue(r["rollbackAvailable"])
        self.assertRegex(r["operationId"], r"^[a-f0-9]{32}$")
        self.assertIn("permitopen", self.node_state["authorized_keys"])
        self.assertIn(self.FOREIGN_KEY, self.node_state["authorized_keys"])
        self.assertIsNotNone(self.node_state["fw_unit"])
        saved = m.reserve_mode_get({"nodeUuid": NODE_UUID}, directory=self.state_dir)["lastAutoAttempt"]
        self.assertEqual(saved["status"], "enabled")
        self.assertEqual(saved["trigger"], "ssh_enrollment")
        # Rollback through the normal lifecycle rollback restores the node.
        rb = m.dispatch("tunnels.management.rollback", {"operationId": r["operationId"]}, **{
            k: v for k, v in self.kw().items() if k != "enrolled_fn"})
        self.assertEqual(rb["status"], "ok")
        self.assertEqual(self.snapshot()[0], before[0])

    def test_auto_is_idempotent_when_already_enabled(self):
        m.reserve_mode_set({"mode": "auto"}, directory=self.state_dir)
        self.assertEqual(self.auto()["status"], "enabled")
        after = self.snapshot()
        r = self.auto(trigger="node_install")
        self.assertEqual(r["status"], "already_enabled")
        self.assertEqual(self.snapshot(), after)

    def test_foreign_rule_requires_intervention_without_changes(self):
        m.reserve_mode_set({"mode": "auto"}, directory=self.state_dir)
        self.node_state["iptables"] = (
            "*filter\n:INPUT ACCEPT [0:0]\n"
            '-A INPUT -s 132.243.223.75/32 -p tcp -m tcp --dport 2222 -m comment --comment "rn-api-fi" -j ACCEPT\n'
            "COMMIT\n"
        )
        before = self.snapshot()
        r = self.auto()
        self.assertEqual(r["status"], "intervention_required")
        self.assertEqual(r["statusLabel"], "требуется вмешательство")
        self.assertTrue(r["reasons"])
        self.assertIsNone(r["operationId"])
        self.assertEqual(self.snapshot(), before)

    def test_not_enrolled_requires_intervention(self):
        m.reserve_mode_set({"mode": "auto"}, directory=self.state_dir)
        self.node_state["enrolled"] = False
        before = self.snapshot()
        r = self.auto(trigger="node_install")
        self.assertEqual(r["status"], "intervention_required")
        self.assertEqual(self.snapshot(), before)

    def test_per_node_override_controls_trigger(self):
        m.reserve_mode_set({"mode": "auto"}, directory=self.state_dir)
        m.reserve_mode_set({"nodeUuid": NODE_UUID, "mode": "manual"}, directory=self.state_dir)
        self.assertIsNone(self.auto())
        m.reserve_mode_set({"mode": "manual"}, directory=self.state_dir)
        m.reserve_mode_set({"nodeUuid": NODE_UUID, "mode": "auto"}, directory=self.state_dir)
        self.assertEqual(self.auto()["status"], "enabled")

    def test_failed_post_check_rolls_back(self):
        m.reserve_mode_set({"mode": "auto"}, directory=self.state_dir)
        self.node_state["force_forward_fail"] = True
        before = self.snapshot()
        r = self.auto()
        self.assertIn(r["status"], ("failed", "intervention_required"))
        self.assertEqual(self.snapshot(), before)

    def test_hook_filters_actions_and_results(self):
        with mock.patch.object(m, "auto_enable_after_trigger", return_value={"status": "enabled"}) as fake:
            base = {"status": "ok", "enrolled": True, "verified": True}
            self.assertEqual(m.auto_after_job("ssh.enrollment.status", {"nodeUuid": NODE_UUID}, base), base)
            self.assertEqual(m.auto_after_job("ssh.enrollment.apply", {"nodeUuid": NODE_UUID}, {"status": "error"}), {"status": "error"})
            self.assertEqual(m.auto_after_job("ssh.enrollment.apply", {"nodeUuid": NODE_UUID}, {"status": "ok", "enrolled": True, "verified": False})["status"], "ok")
            fake.assert_not_called()
            out = m.auto_after_job("ssh.enrollment.apply", {"nodeUuid": NODE_UUID}, base)
            self.assertEqual(out["reserveAuto"], {"status": "enabled"})
            fake.assert_called_with(NODE_UUID, "ssh_enrollment")
            out = m.auto_after_job("nodeinstall.apply", {"planId": "a" * 32}, {"status": "ok", "nodeUuid": NODE_UUID})
            self.assertIn("reserveAuto", out)
            fake.assert_called_with(NODE_UUID, "node_install")
        with mock.patch.object(m, "auto_enable_after_trigger", return_value=None):
            self.assertEqual(m.auto_after_job("ssh.enrollment.apply", {"nodeUuid": NODE_UUID}, base), base)

    def test_daemon_worker_runs_hook_after_enrollment(self):
        ops = d.Ops(str(self.tmpdir / "daemon"))
        payload = {"nodeUuid": NODE_UUID, "port": 22, "resolvedIpv4": "8.8.8.8",
                   "fingerprint": "SHA256:" + "A" * 43, "method": "password", "credential": "x"}
        with mock.patch.dict(d.DELEGATES, {"ssh.enrollment.apply": lambda a, p: {"status": "ok", "enrolled": True, "verified": True}}), \
             mock.patch.object(m, "auto_enable_after_trigger", return_value={"status": "enabled"}) as fake:
            job = ops.submit("ssh.enrollment.apply", dict(payload), True)["result"]["jobId"]
            ops.work_one(False)
            res = ops.submit("job.status", {"id": job})["result"]
            self.assertEqual(res["state"], "succeeded")
            self.assertEqual(res["result"]["reserveAuto"], {"status": "enabled"})
            fake.assert_called_once_with(NODE_UUID, "ssh_enrollment")


if __name__ == "__main__":
    unittest.main()
