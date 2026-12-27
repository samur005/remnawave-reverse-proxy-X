"""Deterministic maintenance checks; never touch Docker, systemd or the network."""
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src/modules"))
import ops_components as ops

A = "a" * 64
B = "b" * 64
C = "c" * 64


def inspect_row(cid=A, name="remnawave", image="remnawave/backend:3", state="running", health="healthy", count=0):
    return "\t".join(json.dumps(x) for x in (cid, "/" + name, image, state, health, count))


class ComponentsTests(unittest.TestCase):
    def test_container_without_healthcheck_uses_safe_map_lookup(self):
        self.assertIn('index .State "Health"', ops.INSPECT_FORMAT)
        rows = ops._decode_rows(inspect_row(A, "remnawave-nginx", health=None))
        self.assertEqual(len(rows), 1)
        self.assertIsNone(rows[0]["health"])
        self.assertFalse(rows[0]["autohealAllowed"])

    def test_components_snapshot_and_events_are_whitelisted(self):
        def fixture(args, timeout=8):
            if args[:2] == ["docker", "ps"]:
                return 0, f"remnawave\t{A}\nremnawave-subscription-page\t{B}\nunrelated\t{C}\n"
            if args[:2] == ["docker", "inspect"]:
                self.assertEqual(args[-2:], [A, B])
                return 0, "\n".join([inspect_row(), inspect_row(B, "remnawave-subscription-page", health="unhealthy", count=2)])
            if args[:2] == ["docker", "events"]:
                return 0, "remnawave\tstart\t940\nremnawave-subscription-page\thealth_status: unhealthy\t990\nunrelated\tstart\t990\nremnawave\tpassword exposed\t980\n"
            raise AssertionError(args)
        with patch.object(ops, "_run", side_effect=fixture), patch.object(ops.time, "time", return_value=1000):
            result = ops.dispatch("components.status", {})
        self.assertEqual(result["status"], "ok")
        self.assertEqual([x["name"] for x in result["components"]], ["remnawave", "remnawave-subscription-page"])
        panel, sub = result["components"]
        self.assertFalse(panel["restartAllowed"])
        self.assertTrue(sub["autohealAllowed"])
        self.assertEqual(sub["restartCount"], 2)
        self.assertEqual([event["action"] for event in result["events"]], ["start", "health_status: unhealthy"])
        self.assertNotIn("unrelated", str(result))
        self.assertNotIn("password", str(result))

    def test_docker_down_is_not_an_empty_healthy_list(self):
        with patch.object(ops, "_run", return_value=(1, "secret stderr")) as run:
            result = ops.dispatch("components.status", {})
        self.assertEqual(result["status"], "unavailable")
        self.assertEqual(result["eventsStatus"], "unavailable")
        self.assertEqual(result["components"], [])
        self.assertNotIn("secret", str(result))
        self.assertEqual(run.call_count, 1)

    def test_restart_requires_fixed_name_and_full_id(self):
        cases = [
            {"name": "remnawave-db", "id": A},
            {"name": "remnawave", "id": A},
            {"name": "remnawave-nginx", "id": A},
            {"name": "--force", "id": A},
            {"name": "xray-checker", "id": "short-id"},
            {"name": "xray-checker", "id": A, "cmd": "sh"},
            {"name": "xray-checker"},
        ]
        with patch.object(ops, "_run") as run:
            for case in cases:
                with self.subTest(case=case), self.assertRaises(ValueError):
                    ops.dispatch("components.restart", case)
            run.assert_not_called()

    def test_manual_restart_uses_exact_immutable_id(self):
        with patch.object(ops, "_run", side_effect=[(0, inspect_row(A, "xray-checker")), (0, A)]) as run:
            result = ops.dispatch("components.restart", {"name": "xray-checker", "id": A})
        self.assertEqual(result["status"], "ok")
        self.assertEqual(run.call_args_list[-1].args[0], ["docker", "restart", "--time", "10", A])

    def test_autoheal_only_running_explicit_unhealthy(self):
        for state, health in [("running", "healthy"), ("running", None), ("running", "starting"), ("exited", "unhealthy"), ("paused", "unhealthy")]:
            with self.subTest(state=state, health=health), patch.object(ops, "_run", return_value=(0, inspect_row(A, "xray-checker", state=state, health=health))) as run:
                with self.assertRaises(ValueError):
                    ops.dispatch("components.autoheal", {"name": "xray-checker", "id": A})
                self.assertEqual(run.call_count, 1)
        with patch.object(ops, "_run", side_effect=[(0, inspect_row(A, "xray-checker", health="unhealthy")), (1, "secret")]) as run:
            result = ops.dispatch("components.autoheal", {"name": "xray-checker", "id": A})
        self.assertEqual(result["status"], "failed")
        self.assertNotIn("secret", str(result))
        self.assertEqual(run.call_count, 2)

    def test_refuse_stale_or_renamed_container(self):
        for output in (inspect_row(B, "xray-checker"), inspect_row(A, "xray-checker-statuspage"), "", inspect_row(A, "xray-checker") + "\n" + inspect_row(A, "xray-checker")):
            with patch.object(ops, "_run", return_value=(0, output)) as run:
                with self.assertRaises(ValueError):
                    ops.dispatch("components.restart", {"name": "xray-checker", "id": A})
                self.assertEqual(run.call_count, 1)

    def test_unknown_action_and_unexpected_arguments(self):
        with patch.object(ops, "_run") as run:
            for action, payload in [("shell", {}), ("components.status", {"cmd": "ls"}), ("updates.check", {"url": "https://bad.example"}), ("certificates.status", {"path": "/etc/shadow"}), ("ipv6.status", None)]:
                with self.assertRaises(ValueError):
                    ops.dispatch(action, payload)
            run.assert_not_called()

    def test_certificates_and_updates_use_interactive_existing_menus(self):
        with patch.object(ops, "_run") as run:
            cert = ops.dispatch("certificates.renew", {})
            update = ops.dispatch("updates.apply", {})
        self.assertEqual(cert["status"], "manual_required")
        self.assertIn("12 → 1", cert["menuPath"])
        self.assertEqual(update["status"], "manual_required")
        self.assertEqual(update["menuPath"], "13 / 3 → 3")
        run.assert_not_called()

    def test_ipv6_status_does_not_claim_connectivity_or_mutate(self):
        addr = [{"ifname": "eth0", "addr_info": [
            {"family": "inet6", "scope": "global", "local": "2001:db8::1", "prefixlen": 64},
            {"family": "inet6", "scope": "link", "local": "fe80::1", "prefixlen": 64},
            {"family": "inet6", "scope": "global", "local": "bad command", "prefixlen": 64},
            {"family": "inet6", "scope": "global", "local": "2001:db8::2", "prefixlen": 64, "tentative": True},
        ]}]
        route = [{"dst": "default", "dev": "eth0", "gateway": "fe80::a"}, {"dst": "default", "dev": "tun0"}]
        with patch.object(ops, "_run", side_effect=[(0, "0\n"), (0, json.dumps(addr)), (0, json.dumps(route))]) as run:
            result = ops.dispatch("ipv6.status", {})
        self.assertEqual(result["status"], "ok")
        self.assertTrue(result["enabled"])
        self.assertEqual(result["addresses"], [{"interface": "eth0", "address": "2001:db8::1", "prefixLength": 64}])
        self.assertEqual(result["defaultRoutes"], [{"interface": "eth0", "gateway": "fe80::a"}, {"interface": "tun0", "gateway": None}])
        self.assertEqual(result["internetReachability"], "not_checked")
        self.assertEqual([call.args[0][:2] for call in run.call_args_list], [["sysctl", "-n"], ["ip", "-j"], ["ip", "-j"]])

    def test_ipv6_failed_sysctl_is_unknown_not_disabled(self):
        with patch.object(ops, "_run", side_effect=[(1, ""), (0, "[]"), (0, "[]")]):
            result = ops.dispatch("ipv6.status", {})
        self.assertEqual(result["status"], "partial")
        self.assertIsNone(result["enabled"])

    def test_certificate_expiry_and_foreign_symlink_protection(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "letsencrypt"
            live = root / "live"; archive = root / "archive"; renewal = root / "renewal"
            good = live / "panel.example"; bad = live / "foreign.example"
            good.mkdir(parents=True); bad.mkdir(); archive.mkdir(); renewal.mkdir()
            (archive / "fullchain1.pem").write_text("mock cert")
            (good / "fullchain.pem").symlink_to(archive / "fullchain1.pem")
            (renewal / "panel.example.conf").write_text("credentials intentionally not read")
            outsider = Path(temp) / "private.pem"
            outsider.write_text("never read")
            (bad / "fullchain.pem").symlink_to(outsider)
            exp = datetime.now(timezone.utc) + timedelta(days=7, hours=2)
            output = "notAfter=" + exp.strftime("%b %d %H:%M:%S %Y GMT")
            with patch.object(ops, "LE_ROOT", root), patch.object(ops, "_run", return_value=(0, output)) as run, patch.object(ops, "_renew_schedule", return_value={"active": [], "cronConfigured": True}):
                result = ops.dispatch("certificates.status", {})
            foreign, panel = result["certificates"]
            self.assertEqual(foreign["status"], "unknown")
            self.assertEqual(panel["daysRemaining"], 7)
            self.assertEqual(panel["status"], "expiring")
            self.assertTrue(panel["renewalConfigured"])
            run.assert_called_once_with(["openssl", "x509", "-in", str(archive / "fullchain1.pem"), "-noout", "-enddate"])
            self.assertNotIn("credentials", str(result))

    def test_updates_numeric_suffix_and_fixed_url(self):
        with patch.object(ops, "_installed_version", return_value="3.8.4-x.9"), patch.object(ops, "_snapshot", return_value=("ok", [])), patch.object(ops, "_run", return_value=(0, '#!/bin/bash\nSCRIPT_VERSION="3.8.4-x.10"\n')) as run:
            result = ops.dispatch("updates.check", {})
            self.assertTrue(result["updateAvailable"])
            self.assertEqual(result["remoteVersion"], "3.8.4-x.10")
            args = run.call_args.args[0]
            self.assertEqual(args[-1], ops.CHECK_SCRIPT_URL)
            self.assertIn("--max-filesize", args)
            self.assertIn("--proto-redir", args)
            no_network = ops.dispatch("updates.status", {})
            self.assertIsNone(no_network["updateAvailable"])
            self.assertFalse(no_network["checkPerformed"])
            self.assertEqual(run.call_count, 1)

    def test_updates_missing_version_is_not_no_update(self):
        with patch.object(ops, "_installed_version", return_value="3.8.4-x.15"), patch.object(ops, "_snapshot", return_value=("ok", [])), patch.object(ops, "_run", return_value=(0, 'SCRIPT_VERSION="evil;command"')):
            result = ops.dispatch("updates.check", {})
        self.assertEqual(result["status"], "partial")
        self.assertIsNone(result["remoteVersion"])
        self.assertIsNone(result["updateAvailable"])


if __name__ == "__main__":
    unittest.main()
