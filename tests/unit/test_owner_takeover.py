"""Phase 22: taking over the release signing key (release_gate.py trust-update, scripts/repro_env.sh attest).

The unit groups use temporary keys outside the repository and a scratch trust file. The docker group runs the real flow end to end in a scratch clone:
generate key -> trust-update (add new, revoke the sandbox key) -> attest INSIDE the pinned container -> commit -> gate INSIDE the container with the new
fingerprint pinned. Docker-dependent tests SKIP LOUDLY without docker; ARGUS_REQUIRE_DOCKER=1 turns that into a failure. No private key is stored in the repo.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GATE = ROOT / "scripts" / "release_gate.py"
SANDBOX_FPR = "sha256:6c4a6c9b67364b508e847a14f76538217dc8f0c162fff9156effc0bb018361d7"


def sh(args, cwd=None, **kw):
    return subprocess.run(args, capture_output=True, text=True, cwd=cwd, **kw)


def keygen(d: Path, name="k"):
    priv, pub = d / f"{name}.key", d / f"{name}.pub"
    r = sh([sys.executable, "-I", "-B", str(GATE), "keygen", "--private", str(priv), "--public", str(pub), "--root", str(ROOT)])
    assert r.returncode == 0, r.stderr
    fpr = r.stdout.split("fingerprint ")[1].split()[0]
    return priv, pub, fpr


class TrustUpdate(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="argus-tu-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.root = self.tmp / "repo"
        (self.root / "release/trust").mkdir(parents=True)
        shutil.copy(ROOT / "release/trust/trusted_keys.json", self.root / "release/trust/trusted_keys.json")
        self.keys = self.tmp / "keys"
        self.keys.mkdir()
        self.priv, self.pub, self.fpr = keygen(self.keys)

    def tu(self, *args):
        return sh([sys.executable, "-I", "-B", str(GATE), "trust-update", "--root", str(self.root), *args])

    def trust(self):
        return json.loads((self.root / "release/trust/trusted_keys.json").read_text())

    def test_the_shipped_trust_file_still_names_only_the_sandbox_key(self):
        t = json.loads((ROOT / "release/trust/trusted_keys.json").read_text())
        self.assertEqual([k["fingerprint"] for k in t["keys"]], [SANDBOX_FPR])

    def test_add_the_new_key_and_revoke_the_sandbox_key(self):
        r = self.tu("--public", str(self.pub), "--id", "owner-1", "--revoked-fingerprint", SANDBOX_FPR)
        self.assertEqual(r.returncode, 0, r.stderr)
        t = self.trust()
        self.assertIn(self.fpr, [k["fingerprint"] for k in t["keys"]])
        self.assertEqual(t["revoked"], [SANDBOX_FPR])
        self.assertIn("OUTSIDE the repository", r.stdout)
        self.assertNotIn("PRIVATE", r.stdout + r.stderr + json.dumps(t))

    def test_the_written_file_loads_and_is_canonical_in_style(self):
        self.tu("--public", str(self.pub), "--id", "owner-1")
        raw = (self.root / "release/trust/trusted_keys.json").read_text()
        self.assertEqual(raw, json.dumps(json.loads(raw), indent=1, sort_keys=True) + "\n")
        r = sh([sys.executable, "-I", "-B", "-c",
                "import sys;sys.path.insert(0,sys.argv[1]);import release_gate as g;t=g.load_trust(sys.argv[2]);print(len(t['keys']),len(t['revoked']))",
                str(ROOT / "scripts"), str(self.root)])
        self.assertEqual(r.stdout.split(), ["2", "0"], r.stderr)

    def test_a_private_key_is_refused_and_the_file_is_untouched(self):
        before = (self.root / "release/trust/trusted_keys.json").read_bytes()
        r = self.tu("--public", str(self.priv), "--id", "owner-1")
        self.assertEqual(r.returncode, 2)
        self.assertIn("private key material", r.stderr)
        self.assertNotIn(self.priv.read_text().splitlines()[1], r.stdout + r.stderr, "the key body must never be echoed")
        self.assertEqual((self.root / "release/trust/trusted_keys.json").read_bytes(), before)

    def test_a_non_ed25519_key_is_refused(self):
        rsa = self.keys / "rsa.pem"
        sh(["openssl", "genpkey", "-algorithm", "ed448", "-out", str(self.keys / "ed448.key")])
        sh(["openssl", "pkey", "-in", str(self.keys / "ed448.key"), "-pubout", "-out", str(rsa)])
        r = self.tu("--public", str(rsa), "--id", "owner-1")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(len(self.trust()["keys"]), 1)

    def test_duplicates_bad_ids_and_garbage_are_refused(self):
        self.assertEqual(self.tu("--public", str(self.pub), "--id", "owner-1").returncode, 0)
        self.assertEqual(self.tu("--public", str(self.pub), "--id", "owner-2").returncode, 1, "same key twice")
        _, pub2, _ = keygen(self.keys, "k2")
        self.assertEqual(self.tu("--public", str(pub2), "--id", "owner-1").returncode, 1, "same id twice")
        self.assertEqual(self.tu("--public", str(pub2), "--id", "bad id!").returncode, 2)
        self.assertEqual(self.tu("--public", str(pub2)).returncode, 2, "id is required")
        junk = self.keys / "junk.pub"
        junk.write_text("not a key")
        self.assertNotEqual(self.tu("--public", str(junk), "--id", "x").returncode, 0)
        self.assertNotEqual(self.tu("--public", str(self.keys / "missing.pub"), "--id", "x").returncode, 0)
        self.assertEqual(self.tu("--revoked-fingerprint", "sha256:zz").returncode, 2)
        self.assertEqual(self.tu().returncode, 2)

    def test_a_revoked_key_can_never_be_added_back(self):
        self.assertEqual(self.tu("--public", str(self.pub), "--id", "owner-1", "--revoked-fingerprint", self.fpr).returncode, 1)
        self.tu("--public", str(self.pub), "--id", "owner-1")
        self.assertEqual(self.tu("--revoked-fingerprint", self.fpr).returncode, 0)
        self.assertEqual(self.tu("--public", str(self.pub), "--id", "owner-9").returncode, 1)

    def test_it_never_leaves_the_repository_without_a_trusted_key(self):
        r = self.tu("--revoked-fingerprint", SANDBOX_FPR)
        self.assertEqual(r.returncode, 1)
        self.assertIn("no trusted, unrevoked key", r.stderr)
        self.assertEqual(self.trust()["revoked"], [])

    def test_a_malformed_existing_trust_file_is_not_edited(self):
        (self.root / "release/trust/trusted_keys.json").write_text("{}")
        r = self.tu("--public", str(self.pub), "--id", "owner-1")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual((self.root / "release/trust/trusted_keys.json").read_text(), "{}")


def docker_ok() -> bool:
    return bool(shutil.which("docker")) and subprocess.run(["docker", "info"], capture_output=True, timeout=60).returncode == 0


class TakeoverInTheContainer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not docker_ok():
            if os.environ.get("ARGUS_REQUIRE_DOCKER") == "1":
                raise AssertionError("ARGUS_REQUIRE_DOCKER=1 but no docker daemon is reachable")
            raise unittest.SkipTest("docker daemon NOT reachable: the in-container attest flow was NOT run")
        if not shutil.which("dpkg-query") or not Path("/home/claude/thirdparty").is_dir():
            raise unittest.SkipTest("lock machine files NOT present: the image cannot be rebuilt here")
        cls.tmp = Path(tempfile.mkdtemp(prefix="argus-to-"))
        r = sh(["bash", str(ROOT / "scripts/repro_env.sh"), "build", "--workdir", str(cls.tmp / "w")], cwd=ROOT, timeout=900)
        if r.returncode != 0:
            raise AssertionError("image build failed:\n" + r.stdout + r.stderr)
        cls.keys = cls.tmp / "keys"
        cls.keys.mkdir(mode=0o700)
        cls.priv, cls.pub, cls.fpr = keygen(cls.keys)
        cls.clone = cls.tmp / "clone"
        sh(["git", "clone", "-q", str(ROOT), str(cls.clone)], check=True)
        g = lambda *a: sh(["git", "-c", "user.name=t", "-c", "user.email=t@t", *a], cwd=cls.clone, check=True)
        r = sh([sys.executable, "-I", "-B", str(GATE), "trust-update", "--root", str(cls.clone), "--public", str(cls.pub), "--id", "owner-test",
                "--revoked-fingerprint", SANDBOX_FPR])
        assert r.returncode == 0, r.stderr
        g("commit", "-qam", "trust the owner key, revoke the sandbox key")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def script(self, cmd, *args, post=(), repo=None):
        """repro_env.sh CMD [script options] --workdir W --repo R [-- gate options]"""
        tail = ["--", *post] if post else []
        return sh(["bash", str(ROOT / "scripts/repro_env.sh"), cmd, *args, "--workdir", str(self.tmp / "w"), "--repo", str(repo or self.clone), *tail],
                  cwd=ROOT, timeout=900)

    def test_01_attest_inside_the_container_then_gate_with_the_pinned_fingerprint(self):
        r = self.script("attest", "--key", str(self.priv), "--identity", "owner-test")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("attested release", r.stdout)
        att = self.clone / "release/attestation"
        self.assertEqual(sorted(p.name for p in att.iterdir()), ["manifest.json", "manifest.json.sig", "receipt.json"])
        self.assertTrue(all(p.stat().st_uid == os.getuid() for p in att.iterdir()), "files must belong to the invoking user, not root")
        body = self.priv.read_text().splitlines()[1]
        for p in att.iterdir():
            self.assertNotIn(body, p.read_text(), "no private key material in the attestation")
        self.assertNotIn(body, r.stdout + r.stderr)
        sh(["git", "-c", "user.name=t", "-c", "user.email=t@t", "add", "-A"], cwd=self.clone, check=True)
        sh(["git", "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "attestation"], cwd=self.clone, check=True)
        g = self.script("gate", post=("--trusted-fingerprint", self.fpr))
        self.assertEqual(g.returncode, 0, g.stdout + g.stderr)
        self.assertIn("RELEASE GATE PASSED", g.stdout)

    def test_02_the_revoked_sandbox_key_and_a_wrong_pin_do_not_pass(self):
        if not (self.clone / "release/attestation/manifest.json").exists():
            self.skipTest("depends on test_01 (NOT run)")
        g = self.script("gate", post=("--trusted-fingerprint", SANDBOX_FPR))
        self.assertNotEqual(g.returncode, 0)
        self.assertNotIn("RELEASE GATE PASSED", g.stdout)

    def test_03_a_change_after_attestation_fails_the_gate(self):
        if not (self.clone / "release/attestation/manifest.json").exists():
            self.skipTest("depends on test_01 (NOT run)")
        d = self.tmp / "tampered"
        sh(["git", "clone", "-q", str(self.clone), str(d)], check=True)
        (d / "README.md").write_text((d / "README.md").read_text() + "\nx\n")
        sh(["git", "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qam", "x"], cwd=d, check=True)
        g = self.script("gate", post=("--trusted-fingerprint", self.fpr), repo=d)
        self.assertNotEqual(g.returncode, 0)
        self.assertNotIn("RELEASE GATE PASSED", g.stdout)

    def test_04_a_key_inside_the_repository_is_refused(self):
        bad = self.clone / "inside.key"
        shutil.copy(self.priv, bad)
        try:
            r = self.script("attest", "--key", str(bad))
            self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
            self.assertIn("outside the repository", r.stderr)
        finally:
            bad.unlink()

    def test_05_a_key_that_is_not_trusted_is_refused_and_writes_nothing(self):
        other, _pub, _ = keygen(self.keys, "other")
        d = self.tmp / "untrusted"
        sh(["git", "clone", "-q", str(self.clone), str(d)], check=True)
        shutil.rmtree(d / "release/attestation", ignore_errors=True)
        sh(["git", "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qam", "drop attestation", "--allow-empty"], cwd=d, check=True)
        r = self.script("attest", "--key", str(other), repo=d)
        self.assertNotEqual(r.returncode, 0, r.stdout)
        self.assertIn("not a trusted, unrevoked key", r.stderr)
        self.assertFalse(any((d / "release/attestation").glob("*")) if (d / "release/attestation").exists() else False)

    def test_06_a_dirty_tree_and_a_missing_key_are_refused(self):
        d = self.tmp / "dirty"
        sh(["git", "clone", "-q", str(self.clone), str(d)], check=True)
        (d / "README.md").write_text("dirty\n")
        r = self.script("attest", "--key", str(self.priv), repo=d)
        self.assertEqual(r.returncode, 1)
        self.assertIn("commit first", r.stderr)
        r = self.script("attest", "--key", str(self.keys / "nope.key"))
        self.assertEqual(r.returncode, 1)
        r = self.script("attest")
        self.assertEqual(r.returncode, 2)


if __name__ == "__main__":
    unittest.main()
