"""Negative-only artifact preflight regression. No usable client or enrollment."""
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).parents[1] / "src/modules"))
import ops_netbird_fixed_runtime as rt

EXPECTED_SHA = "849016d34b85a1989fd3afcb26911b0ca8e6a54b08acd340f56458f61d619e86"
# Observe the real checksum boundary. Never read a special file if the
# preflight unexpectedly tries hashing it; that would be unsafe/blocking.
# Regular files are checked by the real sha256sum and can never be accepted.
HASH_PROBE = r'''sha256sum() {
    printf 'CHECKSUM_INVOKED\n' >&2
    [ -f "$artifact" ] && [ ! -L "$artifact" ] || return 99
    command sha256sum "$@"
}
'''

class ArtifactNegativeTests(unittest.TestCase):
    def setUp(self):
        self.assertEqual(os.geteuid(), 0, "root only inside disposable runner")
        self.assertFalse(rt.CLIENT_ARTIFACT_RELEASE_VERIFIED)
        self.assertEqual(rt.CLIENT_SHA256, EXPECTED_SHA)

    def verify_case(self, case, artifact, expect_checksum):
        paths = rt.RuntimePaths(
            marker=str(case / "owned" / "install-v1"),
            fixed=str(case / "owned" / "fixed"),
            artifact=str(artifact),
            socket=str(case / "run" / "daemon.sock"),
            service="rwx-artifact-negative-proof.service",
            dropin=str(case / "dropin" / "99-rwx-fixed-origin.conf"),
        )
        script = rt.preflight_script("https://mesh.example.net", "8.8.4.4",
                                     "a" * 32, paths, installed=False)
        self.assertIn("sha=" + EXPECTED_SHA, script)
        result = subprocess.run(["/bin/sh", "-s"], input=HASH_PROBE + script,
                                text=True, capture_output=True, timeout=8)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertNotIn("FIXED_RUNTIME_PREFLIGHT_OK", result.stdout)
        self.assertFalse((case / "owned").exists())
        self.assertFalse((case / "dropin").exists())
        self.assertFalse((case / "run").exists())
        self.assertEqual("CHECKSUM_INVOKED" in result.stderr, expect_checksum,
                         "metadata rejection must precede checksum for special/unsafe paths")
        print("NEGATIVE_REJECTED", case.name, "checksum", expect_checksum, flush=True)

    def test_exact_preflight_rejects_all_untrusted_artifacts(self):
        cases = ("missing-parent", "missing-file", "wrong-bytes-600", "wrong-bytes-700",
                 "empty", "wrong-arch-header", "broad-mode", "wrong-owner", "hardlink",
                 "symlink", "dangling-symlink", "parent-mode", "parent-owner",
                 "parent-symlink", "directory", "fifo", "unix-socket")
        for label in cases:
            with self.subTest(label=label), tempfile.TemporaryDirectory(prefix="rwx-artifact-negative-") as tmp:
                case = Path(tmp) / label
                case.mkdir(mode=0o700)
                parent = case / "artifacts"
                artifact = parent / "netbird"
                peer = None
                if label != "missing-parent":
                    parent.mkdir(mode=0o700)
                if label not in ("missing-parent", "missing-file", "directory",
                                    "fifo", "unix-socket"):
                    artifact.write_bytes(b"synthetic invalid bytes - never an executable")
                    artifact.chmod(0o600)
                    if label == "wrong-bytes-700":
                        artifact.chmod(0o700)
                    elif label == "empty":
                        artifact.write_bytes(b"")
                    elif label == "wrong-arch-header":
                        # Only a 20-byte dummy ELF header (AArch64), not a binary.
                        artifact.write_bytes(b"\x7fELF\x02\x01" + b"\0" * 12 + b"\xb7\0")
                    elif label == "broad-mode":
                        artifact.chmod(0o644)
                    elif label == "wrong-owner":
                        os.chown(artifact, 65534, 65534)
                    elif label == "hardlink":
                        os.link(artifact, parent / "second")
                    elif label in ("symlink", "dangling-symlink"):
                        target = case / "target"
                        if label == "symlink":
                            artifact.rename(target)
                        else:
                            artifact.unlink()
                        artifact.symlink_to(target)
                    elif label == "parent-mode":
                        parent.chmod(0o755)
                    elif label == "parent-owner":
                        os.chown(parent, 65534, 65534)
                    elif label == "parent-symlink":
                        target = case / "actual"
                        parent.rename(target)
                        parent.symlink_to(target, target_is_directory=True)
                elif label == "directory":
                    artifact.mkdir(mode=0o600)
                elif label == "fifo":
                    os.mkfifo(artifact, 0o600)
                elif label == "unix-socket":
                    peer = socket.socket(socket.AF_UNIX)
                    peer.bind(str(artifact))
                    artifact.chmod(0o600)
                try:
                    self.verify_case(case, artifact, label in
                                     ("wrong-bytes-600", "wrong-bytes-700", "empty",
                                      "wrong-arch-header"))
                finally:
                    if peer is not None:
                        peer.close()

if __name__ == "__main__":
    unittest.main()
