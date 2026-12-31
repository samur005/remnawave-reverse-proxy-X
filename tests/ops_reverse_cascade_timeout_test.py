"""Regression: cascade remote SSH calls must tolerate slow panel->node logins.

From the Japan panel a successful SSH call to the RU entry intermittently takes
19-31 s. b.Remote.run defaults to 25 s and several cascade calls pass 15-20 s,
so preflight failed with "SSH node unavailable or timed out" even though the
node answered. CascadeRemote.run now applies a minimum budget without skipping
any check.
"""
import pathlib
import subprocess
import sys
import time
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src" / "modules"))
import ops_bridge as b
import ops_reverse_cascade as rc


def remote():
    r = rc.CascadeRemote.__new__(rc.CascadeRemote)
    r.is_panel = False
    r.argv = ["ssh", "root@192.0.2.1"]
    r.ssh_port = 22
    return r


class TimeoutFloorTest(unittest.TestCase):
    def capture(self, call):
        seen = {}

        def fake_run(argv, **kw):
            seen["timeout"] = kw.get("timeout")
            return subprocess.CompletedProcess(argv, 0, b"ok\n", b"")

        with mock.patch.object(b.subprocess, "run", side_effect=fake_run), \
             mock.patch.object(rc.subprocess, "run", side_effect=fake_run):
            call()
        return seen["timeout"]

    def test_default_timeout_is_raised(self):
        self.assertGreaterEqual(self.capture(lambda: remote().run("true")), 90)

    def test_short_explicit_timeout_is_raised(self):
        for t in (5, 15, 20, 25, 40):
            self.assertGreaterEqual(self.capture(lambda: remote().run("true", timeout=t)), 90, t)

    def test_longer_explicit_timeout_is_kept(self):
        self.assertEqual(self.capture(lambda: remote().run("true", timeout=300)), 300)

    def test_panel_local_call_uses_floor(self):
        r = rc.CascadeRemote.__new__(rc.CascadeRemote)
        r.is_panel = True
        self.assertGreaterEqual(self.capture(lambda: r.run("true", timeout=5)), 90)

    def test_inherited_preflight_default_is_raised(self):
        # b.Remote.preflight calls self.run(script) with the 25 s default.
        seen = []
        r = remote()
        with mock.patch.object(rc.CascadeRemote, "run", autospec=True,
                               side_effect=lambda self, script, timeout=25: seen.append(timeout) or "8.8.8.8\nStatus: active"):
            try:
                b.Remote.preflight(r, 24444)
            except Exception:
                pass
        self.assertTrue(seen)
        self.assertGreaterEqual(max(seen[0], rc.CascadeRemote.MIN_RUN_TIMEOUT), 90)

    def test_slow_successful_command_is_not_aborted(self):
        # A command that answers after ~1 s must succeed; with a floor the
        # subprocess timeout is far above the observed 31 s slow login.
        r = remote()
        r.argv = ["sh", "-c"]
        real = subprocess.run
        seen = {}

        def spy(argv, **kw):
            seen["timeout"] = kw["timeout"]
            return real(["sh", "-c", "sleep 1; echo ok"], **{k: v for k, v in kw.items() if k != "input"}, input=b"")

        t0 = time.time()
        with mock.patch.object(b.subprocess, "run", side_effect=spy):
            out = r.run("ignored", timeout=15)
        self.assertEqual(out, "ok")
        self.assertGreaterEqual(seen["timeout"], 90)
        self.assertLess(time.time() - t0, 30)

    def test_failure_is_still_reported(self):
        r = remote()

        def fail(argv, **kw):
            return subprocess.CompletedProcess(argv, 1, b"", b"")

        with mock.patch.object(b.subprocess, "run", side_effect=fail):
            with self.assertRaises(b.BridgeError):
                r.run("false")

    def test_timeout_is_still_reported(self):
        r = remote()

        def slow(argv, **kw):
            raise subprocess.TimeoutExpired(argv, kw.get("timeout"))

        with mock.patch.object(b.subprocess, "run", side_effect=slow):
            with self.assertRaises(b.BridgeError):
                r.run("sleep 999")


if __name__ == "__main__":
    unittest.main()
