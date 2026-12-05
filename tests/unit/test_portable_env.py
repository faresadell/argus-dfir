"""The portable evidence environment (env/portable/) must stay consistent with the lock it reproduces (env/rootfs.lock.json) and pin every
source it fetches. Static checks of the files; the build and the reproduction itself run in the `portable-evidence` CI job."""
import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DF = (ROOT / "env" / "portable" / "Dockerfile").read_text()
REQ = (ROOT / "env" / "portable" / "requirements.txt").read_text()
LOCK = json.loads((ROOT / "env" / "rootfs.lock.json").read_text())
BUILD = (ROOT / "scripts" / "build_forensic_tools.sh").read_text()
SCRIPT = (ROOT / "scripts" / "portable_env.sh").read_text()


class PortableEnv(unittest.TestCase):
    def test_base_image_is_pinned_by_digest(self):
        bases = re.findall(r"^ARG BASE=(\S+)$", DF, re.M)
        self.assertEqual(len(bases), 1)
        self.assertRegex(bases[0], r"^ubuntu:24\.04@sha256:[0-9a-f]{64}$")
        for line in re.findall(r"^FROM\s+(\S+)", DF, re.M):
            self.assertIn(line, ("${BASE}", "apt-base"), "every stage starts from the pinned base")

    def test_packages_come_from_a_dated_snapshot_and_e2fsprogs_is_the_locks_exact_version(self):
        self.assertRegex(DF, r"ARG SNAPSHOT=\d{8}T\d{6}Z")
        self.assertIn("! grep -q \"archive.ubuntu.com\\|security.ubuntu.com\"", DF, "the live archive must be gone before packages are installed")
        want = LOCK["owners"]["pkg:e2fsprogs"]["version"]
        self.assertIn(f"e2fsprogs={want}", DF)

    def test_the_tracked_tool_versions_equal_the_lock(self):
        tools = LOCK["tools"]
        self.assertIn(f'grep -qx "The Sleuth Kit ver {tools["fls"]["expected_version"]}"', DF)
        self.assertIn(f'grep -qx "qpdf version {tools["qpdf"]["expected_version"]}"', DF)
        self.assertIn(f'[ "$(exiftool -ver)" = "{tools["exiftool"]["expected_version"]}" ]', DF)
        self.assertIn(f'grep -q "^mke2fs {tools["mke2fs"]["expected_version"]} "', DF)
        self.assertIn(f'grep -q "^debugfs {tools["debugfs"]["expected_version"]} "', DF)
        self.assertIn(f'TSK_VER={tools["fls"]["expected_version"]}', BUILD)
        self.assertIn(f'QPDF_VER={tools["qpdf"]["expected_version"]}', BUILD)
        self.assertIn(f'EXIF_SCRIPT_SHA256={tools["exiftool"]["sha256"]}', BUILD, "the exiftool script must be the lock's file")
        self.assertIn(LOCK["thirdparty"]["tsk"]["source_tarball_sha256"], BUILD, "the TSK tarball must be the lock's")

    def test_python_is_313_and_its_tarball_is_pinned(self):
        self.assertRegex(DF, r"ARG PY_URL=https://github\.com/astral-sh/python-build-standalone/releases/download/\d+/cpython-3\.13\.\d+\+\d+-x86_64-unknown-linux-gnu-install_only\.tar\.gz")
        self.assertRegex(DF, r"ARG PY_SHA256=[0-9a-f]{64}")
        self.assertIn('echo "$PY_SHA256  /tmp/python.tgz" | sha256sum -c -', DF)

    def test_python_dependencies_are_hash_pinned_at_the_locks_versions(self):
        self.assertIn("--require-hashes", DF)
        pins = dict(re.findall(r"^([a-z-]+)==(\S+)", REQ, re.M))
        self.assertEqual(pins, {"charset-normalizer": LOCK["thirdparty"]["charset-normalizer"]["version"],
                                "pillow": LOCK["thirdparty"]["pillow"]["version"],
                                "reportlab": LOCK["thirdparty"]["reportlab"]["version"]})
        self.assertEqual(len(re.findall(r"--hash=sha256:[0-9a-f]{64}", REQ)), len(pins))

    def test_the_build_ca_secret_is_only_ever_mounted_never_copied(self):
        mounts = re.findall(r"--mount=type=secret,id=extra_ca[^\s]*", DF)
        self.assertTrue(mounts)
        self.assertTrue(all(m == "--mount=type=secret,id=extra_ca,required=false,mode=0444" for m in mounts), mounts)
        for line in DF.splitlines():
            if re.match(r"\s*(COPY|ADD)\b", line):
                self.assertNotIn("secret", line)
                self.assertNotIn("ca-certificates", line)
        self.assertNotIn("update-ca-certificates", DF, "nothing may be added to the image's trust store")
        self.assertNotRegex(DF, r"cp\s+/run/secrets")

    def test_repro_runs_without_network_on_a_read_only_root_and_never_claims_an_attestation(self):
        self.assertIn("--network none --read-only", SCRIPT)
        self.assertIn("run_capability_tests.py --require-clean", SCRIPT)
        self.assertIn("compare_outputs.py /repo/capabilities /work/src/capabilities", SCRIPT)
        self.assertIn("not an attestation", SCRIPT)
        self.assertNotIn("release_gate.py", SCRIPT)
        self.assertNotIn("--key", SCRIPT, "this script must never handle a signing key")
        self.assertRegex(SCRIPT, r'case "\$cmd" in build\|repro\) ;;', "only build and repro exist: no attest command")


if __name__ == "__main__":
    unittest.main()
