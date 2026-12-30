"""Offline-only validation of the published NetBird X lab package.

This is not an installer. It never invokes a daemon, enrollment, service
actions or real destinations. The old production release lock stays closed.
"""
import ast
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src/modules"))
import ops_netbird_fixed_runtime as rt

ARCHIVE = "netbird-x-fixed-origin-lab-linux-amd64.tar.gz"
EXPECTED_BINARY = "c483da5d65193d3eb4576907348fc9cf8f71751be4e1225e2bf886005c5a199e"
SOURCE = "553c052f9e4ea4a726a59c501733a95cd180f473"
PROVENANCE = (
    "LAB ONLY. Not approved for production deployment or automatic network changes.\n"
    f"Source commit: {SOURCE}\n"
    "Transport proof run: 52756797896\n"
    "Synthetic lifecycle proof run: 52759758980\n"
    f"Binary SHA256: {EXPECTED_BINARY}\n"
).encode().replace(b"\n", b"\\n")
# The immutable published package uses a literal backslash-n separator:
# its packaging workflow's printf format is %s\\n, not %s\n.
EXPECTED = {"netbird-fixed-origin-proof", "PROVENANCE.txt"}


def require_closed_gates():
    assert not rt.CLIENT_ARTIFACT_RELEASE_VERIFIED
    tree = ast.parse((ROOT / "src/modules/ops_netbird_setup.py").read_text())
    for name in ("JOIN_RELEASE_VERIFIED", "FIXED_ORIGIN_JOIN_RELEASE_VERIFIED"):
        values = [n.value for n in tree.body if isinstance(n, ast.Assign)
                  and any(isinstance(t, ast.Name) and t.id == name for t in n.targets)]
        assert len(values) == 1 and ast.literal_eval(values[0]) is False


def verify_archive(archive, checksum):
    expected = checksum.read_text().split()
    assert len(expected) == 2 and expected[1] == ARCHIVE
    assert hashlib.file_digest(archive.open("rb"), "sha256").hexdigest() == expected[0]
    with tarfile.open(archive, "r:gz") as t:
        members = t.getmembers()
        assert len(members) == 2 and {m.name for m in members} == EXPECTED
        assert all(m.isreg() and m.size >= 0 for m in members)
        binary_member = t.getmember("netbird-fixed-origin-proof")
        prov_member = t.getmember("PROVENANCE.txt")
        assert 0 < binary_member.size <= 100_000_000 and 0 < prov_member.size <= 4096
        assert t.extractfile(prov_member).read() == PROVENANCE
        binary = t.extractfile(binary_member).read()
        assert hashlib.sha256(binary).hexdigest() == EXPECTED_BINARY
        # ELF64 little-endian x86-64 executable, not a script or foreign binary.
        assert binary[:6] == b"\x7fELF\x02\x01"
        assert int.from_bytes(binary[18:20], "little") == 62
    print("PUBLISHED_NETBIRD_X_PACKAGE_PROVENANCE_PASS", flush=True)
    return binary


def offline_test_only_preflight(binary):
    require_closed_gates()
    old_sha = rt.CLIENT_SHA256
    assert old_sha != EXPECTED_BINARY
    with tempfile.TemporaryDirectory(prefix="rwx-release-proof-") as directory:
        root = Path(directory)
        artifact_dir = root / "artifacts"
        artifact_dir.mkdir(mode=0o700)
        artifact = artifact_dir / "candidate"
        artifact.write_bytes(binary)
        artifact.chmod(0o700)
        paths = rt.RuntimePaths(
            marker=str(root / "owned" / "marker"),
            fixed=str(root / "owned" / "fixed"),
            artifact=str(artifact),
            stock=str(root / "dummy-stock"),
            socket=str(root / "run" / "daemon.sock"),
            service="rwx-release-proof-test.service",
            dropin=str(root / "dropin" / "99-test.conf"),
        )

        def run():
            generated = rt.preflight_script("https://mesh.example.net", "8.8.4.4",
                                            "a" * 32, paths, installed=False)
            result = subprocess.run(["/bin/sh", "-s"], input=generated, text=True,
                                    capture_output=True, timeout=10)
            assert not (root / "owned").exists()
            assert not (root / "dropin").exists()
            assert not (root / "run").exists()
            return result

        assert run().returncode != 0
        print("UNCHANGED_PRODUCTION_PIN_REJECTS_LAB_PACKAGE_PASS", flush=True)
        try:
            # Only this disposable Python process and synthetic paths.
            # No source file, production metadata, installed runtime, or gates change.
            rt.CLIENT_SHA256 = EXPECTED_BINARY
            result = run()
            assert result.returncode == 0 and "FIXED_RUNTIME_PREFLIGHT_OK" in result.stdout
            artifact.chmod(0o755)
            assert run().returncode != 0
            artifact.chmod(0o700)
            assert run().returncode == 0
            print("LAB_PACKAGE_READ_ONLY_PREFLIGHT_AND_MODE_REJECTION_PASS", flush=True)
        finally:
            rt.CLIENT_SHA256 = old_sha
        assert run().returncode != 0
        print("ORIGINAL_PIN_RESTORED_PASS", flush=True)
    require_closed_gates()
    print("PUBLISHED_PACKAGE_OFFLINE_ONLY_VERIFICATION_PASS", flush=True)


if __name__ == "__main__":
    assert os.geteuid() == 0
    directory = Path(sys.argv[1])
    offline_test_only_preflight(verify_archive(directory / ARCHIVE,
                                               directory / (ARCHIVE + ".sha256")))
