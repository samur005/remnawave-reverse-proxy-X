#!/usr/bin/env python3
"""Jump ProxyCommand in the exit client unit must survive systemd specifier expansion."""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src", "modules"))
import ops_reverse_cascade as rc  # noqa: E402

IDENT = "a" * 32
SPEC = {"bridgePort": 24082, "clientPort": 24444, "tunnelPort": 24005, "sshPort": 24223}
JUMP = {"address": "132.243.223.75", "sshPort": 22}


class JumpSystemdPercentTest(unittest.TestCase):
    def test_unit_escapes_percent_tokens(self):
        unit = rc.client_unit(IDENT, SPEC, "89.253.222.229", jump=JUMP)
        self.assertIn("-W %%h:%%p root@132.243.223.75", unit)
        self.assertNotIn("-W %h:%p", unit)

    def test_probe_command_is_not_a_unit_and_keeps_tokens(self):
        # The preflight probe runs ssh directly (not via systemd): unchanged.
        with open(rc.__file__, encoding="utf-8") as fh:
            src = fh.read()
        self.assertIn('-W %h:%p root@{jip}', src)

    @unittest.skipUnless(shutil.which("systemd-analyze"), "systemd-analyze not available")
    def test_systemd_passes_literal_tokens(self):
        unit = rc.client_unit(IDENT, SPEC, "89.253.222.229", jump=JUMP)
        unit = unit.replace("ExecStart=/usr/bin/ssh", "ExecStart=/bin/echo")
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, f"rwx-cascade-{IDENT}-client.service")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(unit)
            out = subprocess.run(["systemd-analyze", "verify", path], capture_output=True, text=True)
            self.assertNotIn("Failed to resolve unit specifiers", out.stderr)


if __name__ == "__main__":
    unittest.main()
