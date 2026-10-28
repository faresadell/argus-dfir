"""Phase 20: release attestation (scripts/release_gate.py) and the unified gate script (scripts/ci_release.sh).

Everything runs on scratch git repositories copied from this checkout with TEMPORARY Ed25519 keys created in a temporary directory outside every
repository; no production key is read or needed. The live release-check inside `verify` is exercised with the injected tool observation (or the real
tools where the unified script is run end to end)."""
import base64
import copy
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests"))
import support  # noqa: E402,F401

from argus_core.analysis import capgen  # noqa: E402


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


RG = load(ROOT / "scripts" / "release_gate.py", "argus_release_gate_t")
REG = load(ROOT / "scripts" / "capability_registry.py", "argus_capreg_att")
X, Q, M, F, P = ("metadata.exiftool.extract", "structure.qpdf.json", "disk.sleuthkit_mmls.mbr_table", "disk.sleuthkit.fls_listing",
                 "disk.sleuthkit_fls_partition.listing")
ALL = {X, Q, M, F, P}
GIT = ["git", "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"]
TMP = None
BASE = None
KEYS = {}
OBS = {}


def sh(cmd, cwd=None, check=True):
    r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    if check and r.returncode != 0:
        raise AssertionError(f"{cmd}: {r.stderr[:400]}")
    return r


def genkey(name):
    priv, pub = TMP / "keys" / f"{name}.key", TMP / "keys" / f"{name}.pub"
    sh(["openssl", "genpkey", "-algorithm", "ed25519", "-out", str(priv)])
    os.chmod(priv, 0o600)
    sh(["openssl", "pkey", "-in", str(priv), "-pubout", "-out", str(pub)])
    return {"priv": priv, "pub": pub, "pem": pub.read_text(), "fpr": RG.pub_fingerprint(pub.read_bytes())}


def write_trust(repo, keys, revoked=()):
    doc = {"schema": 1, "keys": [{"id": k["id"], "fingerprint": k["fpr"], "public_key_pem": k["pem"]} for k in keys], "revoked": list(revoked)}
    p = Path(repo) / RG.TRUST_FILE
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n")


def commit_all(repo, msg):
    sh(["git", "add", "-A"], cwd=repo)
    sh(GIT + ["commit", "-q", "--allow-empty", "-m", msg], cwd=repo)


def setUpModule():
    global TMP, BASE, OBS
    TMP = Path(tempfile.mkdtemp(prefix="argus-att-"))
    (TMP / "keys").mkdir(mode=0o700)
    KEYS["good"] = {**genkey("good"), "id": "good"}
    KEYS["other"] = {**genkey("other"), "id": "other"}
    BASE = TMP / "base"
    shutil.copytree(ROOT, BASE, ignore=shutil.ignore_patterns(".git", "__pycache__", "*.pyc"))
    shutil.rmtree(BASE / RG.ATT_DIR, ignore_errors=True)
    sh(["git", "init", "-q", "-b", "main"], cwd=BASE)
    write_trust(BASE, [KEYS["good"]])
    commit_all(BASE, "code")
    OBS = {t: dict(v) for t, v in json.loads((BASE / "capabilities" / "evidence.json").read_text())["environment"]["observed_tool_versions"].items()}
    rc, msg = RG.attest(BASE, KEYS["good"]["priv"], "test-release", observe=lambda: copy.deepcopy(OBS))
    assert rc == 0, msg
    commit_all(BASE, "attestation")


def tearDownModule():
    shutil.rmtree(TMP, ignore_errors=True)


class Repo(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="argus-att-case-", dir=TMP))
        self.repo = self.dir / "r"
        sh(["git", "clone", "-q", "--local", str(BASE), str(self.repo)])

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def check(self, **kw):
        return RG.verify_attestation(self.repo, **kw)[0]

    def gate(self, **kw):
        return RG.gate(self.repo, observe=lambda: copy.deepcopy(OBS), **kw)

    def att(self, name):
        return self.repo / RG.ATT_DIR / name

    def change(self, rel, fn, msg="change"):
        p = self.repo / rel
        data = p.read_bytes()
        p.write_bytes(fn(data))
        commit_all(self.repo, msg)

    def manifest(self):
        return json.loads(self.att(RG.MANIFEST).read_bytes())

    def resign(self, manifest, key="good", canonical=True, extra=None):
        """Writes `manifest` signed by `key` (a TRUSTED test key unless 'other'): used to build attacks that only the signature check cannot see."""
        mb = RG.canonical(manifest) if canonical else (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
        self.att(RG.MANIFEST).write_bytes(mb)
        self.att(RG.SIGFILE).write_bytes(base64.b64encode(RG.sign_payload(KEYS[key]["priv"], mb)) + b"\n")
        commit_all(self.repo, "resigned")

    def fresh_release(self, text="x"):
        """A new release: content changes, attested again with the good key."""
        (self.repo / "docs" / "RELEASE_NOTE.txt").write_text(text)
        commit_all(self.repo, "content")
        rc, msg = RG.attest(self.repo, KEYS["good"]["priv"], "test-release", observe=lambda: copy.deepcopy(OBS))
        self.assertEqual(rc, 0, msg)
        commit_all(self.repo, "attestation")


class SignAndVerify(Repo):
    def test_a_fresh_attestation_verifies_and_the_gate_passes_only_with_the_live_check(self):
        self.assertEqual(self.check(), [])
        rc, lines = self.gate()
        self.assertEqual(rc, 0, lines)
        self.assertEqual(lines[-1], "RELEASE GATE PASSED")
        rc, lines = self.gate(live=False)
        self.assertEqual(rc, 0)
        self.assertNotIn("RELEASE GATE PASSED", lines)
        self.assertTrue(any("NOT the release gate" in ln for ln in lines))

    def test_the_manifest_binds_commit_tree_gate_registry_and_every_artifact(self):
        m = self.manifest()
        base_commit = sh(["git", "rev-parse", "HEAD~1"], cwd=self.repo).stdout.strip()
        self.assertEqual(m["source"]["commit"], base_commit)
        self.assertEqual(m["source"]["tree"], sh(["git", "rev-parse", "HEAD~1^{tree}"], cwd=self.repo).stdout.strip())
        self.assertEqual(m["source"]["content_digest"], RG.content_digest(self.repo, base_commit))
        self.assertEqual(m["gate"], {"command": "release-check", "result": "pass", "allow_unverified": False, "unverified_accepted": [], "unsupported_declared": []})
        self.assertEqual(m["registry"]["statuses"], {c: "tested" for c in ALL})
        self.assertEqual(set(m["artifacts"]), {"evidence.json", "tool_probe.json", "registry.json", "receipt.json"})
        for name in ("evidence.json", "tool_probe.json", "registry.json"):
            self.assertEqual(m["artifacts"][name], RG.sha256_bytes((self.repo / "capabilities" / name).read_bytes()))
        self.assertEqual(m["artifacts"]["receipt.json"], RG.sha256_bytes(self.att("receipt.json").read_bytes()))
        self.assertEqual(self.manifest()["release_id"], RG.release_id(m))
        self.assertEqual(self.att(RG.MANIFEST).read_bytes(), RG.canonical(m))

    def test_informational_tool_versions_are_recorded_but_labelled_not_covered(self):
        info = self.manifest()["informational_tools"]
        self.assertIn("never compared", info["note"])
        self.assertIn("NOT covered", info["note"])
        self.assertEqual({"perl", "unshare", "note"}, set(info))


class Tampering(Repo):
    def test_a_change_to_any_attested_artifact_is_refused(self):
        for rel, expect in (("capabilities/evidence.json", "evidence.json differs"), ("capabilities/tool_probe.json", "tool_probe.json differs"),
                            ("capabilities/registry.json", "registry.json differs"), (f"{RG.ATT_DIR}/receipt.json", "receipt.json differs")):
            with self.subTest(rel=rel):
                self.tearDown()
                self.setUp()
                self.change(rel, lambda b: b + b" ")
                problems = self.check()
                self.assertTrue(any(expect in p for p in problems), problems)
                rc, lines = self.gate()
                self.assertEqual(rc, 1)
                self.assertNotIn("RELEASE GATE PASSED", lines)

    def test_a_change_to_the_manifest_or_signature_is_refused(self):
        mb = self.att(RG.MANIFEST).read_bytes()
        for label, fn in (("manifest byte", lambda: self.att(RG.MANIFEST).write_bytes(mb.replace(b"tested", b"tested ", 1))),
                          ("signature byte", lambda: self.att(RG.SIGFILE).write_bytes(base64.b64encode(b"\x00" * 64) + b"\n"))):
            with self.subTest(label=label):
                self.tearDown()
                self.setUp()
                fn()
                commit_all(self.repo, "tamper")
                self.assertTrue(self.check())
                self.assertEqual(self.gate()[0], 1)

    def test_any_change_to_the_released_content_is_refused_even_when_no_artifact_changed(self):
        self.change("scripts/capability_registry.py", lambda b: b + b"\n# changed after attestation\n")
        problems = self.check()
        self.assertTrue(any("different release" in p or "content" in p for p in problems), problems)
        self.change("docs/STATUS.md", lambda b: b + b"x")
        self.assertTrue(self.check())

    def test_an_uncommitted_working_tree_is_refused(self):
        (self.repo / "docs" / "UNCOMMITTED.txt").write_text("x")
        problems = self.check()
        self.assertTrue(any("not clean" in p for p in problems), problems)
        self.assertEqual(self.gate()[0], 1)


class Keys(Repo):
    def test_a_signature_by_the_wrong_key_is_refused_whatever_the_manifest_claims(self):
        m = self.manifest()
        # (a) signed by another key while still claiming the trusted fingerprint
        self.resign(m, key="other")
        problems = self.check()
        self.assertTrue(any("signature does not verify" in p for p in problems), problems)
        # (b) signed by another key that names itself: an untrusted signer
        m["signer"]["fingerprint"] = KEYS["other"]["fpr"]
        self.resign(m, key="other")
        problems = self.check()
        self.assertTrue(any("not a trusted key" in p for p in problems), problems)
        self.assertEqual(self.gate()[0], 1)

    def test_pinning_and_out_of_band_keys(self):
        self.assertEqual(self.check(pinned=[KEYS["good"]["fpr"]]), [])
        self.assertTrue(self.check(pinned=[KEYS["other"]["fpr"]]), "a pinned fingerprint that is not the signer's must be refused")
        self.assertEqual(self.check(public_keys=[str(KEYS["good"]["pub"])]), [])
        self.assertTrue(self.check(public_keys=[str(KEYS["other"]["pub"])]))
        # an attacker who also rewrote the repository's trust file is still caught by an out-of-band pin
        write_trust(self.repo, [KEYS["other"]])
        commit_all(self.repo, "attacker trust")
        self.assertTrue(self.check(pinned=[KEYS["good"]["fpr"]]) != [], "content changed too, but the pin is what refuses the substituted trust root")

    def test_a_revoked_key_is_refused_and_rotation_works(self):
        self.assertTrue(self.check(revoked=[KEYS["good"]["fpr"]]))
        write_trust(self.repo, [KEYS["good"], KEYS["other"]], revoked=[KEYS["good"]["fpr"]])
        commit_all(self.repo, "rotate: revoke good, trust other")
        self.assertTrue(any("revoked" in p for p in self.check()))
        # a release attested by the new key after the rotation verifies
        (self.repo / "docs" / "RELEASE_NOTE.txt").write_text("after rotation")
        commit_all(self.repo, "content")
        rc, msg = RG.attest(self.repo, KEYS["other"]["priv"], "rotated", observe=lambda: copy.deepcopy(OBS))
        self.assertEqual(rc, 0, msg)
        commit_all(self.repo, "attestation")
        self.assertEqual(self.check(), [])
        # and the revoked key can no longer attest at all
        rc, msg = RG.attest(self.repo, KEYS["good"]["priv"], "old", observe=lambda: copy.deepcopy(OBS))
        self.assertEqual(rc, 1)
        self.assertIn("not a trusted, unrevoked key", msg)

    def test_an_untrusted_key_cannot_attest(self):
        rc, msg = RG.attest(self.repo, KEYS["other"]["priv"], "x", observe=lambda: copy.deepcopy(OBS))
        self.assertEqual(rc, 1)
        self.assertIn("not a trusted", msg)

    def test_a_private_key_where_a_public_key_is_expected_and_non_ed25519_keys_are_refused(self):
        with self.assertRaises(RG.GateError):
            RG.pub_fingerprint(KEYS["good"]["priv"].read_bytes())
        rsa = TMP / "keys" / "rsa.pub"
        sh(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(TMP / "keys" / "rsa.key")])
        sh(["openssl", "pkey", "-in", str(TMP / "keys" / "rsa.key"), "-pubout", "-out", str(rsa)])
        with self.assertRaises(RG.GateError):
            RG.pub_fingerprint(rsa.read_bytes())

    def test_a_signature_made_for_another_purpose_never_verifies(self):
        mb = self.att(RG.MANIFEST).read_bytes()
        tmp = self.dir / "p"
        tmp.write_bytes(mb)                      # signed WITHOUT the domain prefix
        sh(["openssl", "pkeyutl", "-sign", "-inkey", str(KEYS["good"]["priv"]), "-rawin", "-in", str(tmp), "-out", str(self.dir / "s")])
        self.att(RG.SIGFILE).write_bytes(base64.b64encode((self.dir / "s").read_bytes()) + b"\n")
        commit_all(self.repo, "no domain")
        self.assertTrue(any("signature does not verify" in p for p in self.check()))


class BindingAndReplay(Repo):
    def test_an_attestation_for_a_different_commit_tree_or_history_is_refused(self):
        m = self.manifest()
        for label, change, expect in (("unknown commit", lambda x: x["source"].update(commit="0" * 40), "not in this repository"),
                                      ("other tree", lambda x: x["source"].update(tree="1" * 40), "attested tree"),
                                      ("other digest", lambda x: x["source"].update(content_digest="2" * 64), "digest")):
            with self.subTest(label=label):
                self.tearDown()
                self.setUp()
                mm = copy.deepcopy(m)
                change(mm)
                mm["release_id"] = RG.release_id(mm)
                self.resign(mm)
                problems = self.check()
                self.assertTrue(any(expect in p for p in problems), (label, problems))

    def test_an_attested_commit_on_another_line_of_history_is_refused(self):
        base_commit = self.manifest()["source"]["commit"]
        sh(["git", "checkout", "-q", "-b", "other", "HEAD~1"], cwd=self.repo)
        (self.repo / "docs" / "RELEASE_NOTE.txt").write_text("fork")
        commit_all(self.repo, "fork")
        # restore the attestation of the main line onto the fork
        sh(["git", "checkout", "-q", "main", "--", RG.ATT_DIR], cwd=self.repo)
        commit_all(self.repo, "attestation from elsewhere")
        problems = self.check()
        self.assertTrue(problems)
        self.assertTrue(any("ancestor" in p or "different release" in p for p in problems), problems)
        self.assertIn(base_commit, self.manifest()["source"]["commit"])

    def test_an_old_attestation_cannot_be_replayed_for_a_new_release(self):
        old = {n: self.att(n).read_bytes() for n in (RG.MANIFEST, RG.SIGFILE, RG.RECEIPT)}
        old_id = self.manifest()["release_id"]
        self.fresh_release("a genuinely new release")
        self.assertEqual(self.check(), [])
        new_id = self.manifest()["release_id"]
        self.assertNotEqual(old_id, new_id)
        for n, b in old.items():
            self.att(n).write_bytes(b)
        commit_all(self.repo, "replay the old attestation")
        problems = self.check()
        self.assertTrue(any("different release" in p for p in problems), problems)
        self.assertEqual(self.gate()[0], 1)

    def test_a_stale_capability_artifact_set_is_refused_even_if_the_new_release_is_attested(self):
        self.fresh_release("v2")
        self.assertEqual(self.check(), [])
        self.change("capabilities/evidence.json", lambda b: b.replace(b'"schema": 2', b'"schema":  2', 1))
        self.assertTrue(self.check())

    def test_a_shallow_clone_cannot_prove_the_history_and_fails_closed(self):
        shallow = self.dir / "shallow"
        sh(["git", "clone", "-q", "--depth", "1", "file://" + str(BASE), str(shallow)])
        problems = RG.verify_attestation(shallow)[0]
        self.assertTrue(any("shallow" in p for p in problems), problems)


class FailClosed(Repo):
    def test_missing_attestation_files_are_refused_and_the_gate_never_passes(self):
        for name in (RG.MANIFEST, RG.SIGFILE, RG.RECEIPT):
            with self.subTest(name=name):
                self.tearDown()
                self.setUp()
                self.att(name).unlink()
                commit_all(self.repo, "delete")
                self.assertTrue(any("incomplete" in p for p in self.check()))
                rc, lines = self.gate()
                self.assertEqual(rc, 1)
                self.assertNotIn("RELEASE GATE PASSED", lines)
        self.tearDown()
        self.setUp()
        shutil.rmtree(self.repo / RG.ATT_DIR)
        commit_all(self.repo, "no attestation at all")
        self.assertEqual(self.gate()[0], 1)

    def test_missing_trust_file_and_capability_artifacts_are_refused(self):
        (self.repo / RG.TRUST_FILE).unlink()
        commit_all(self.repo, "no trust")
        self.assertTrue(any("trust" in p for p in self.check()))
        self.tearDown()
        self.setUp()
        (self.repo / "capabilities" / "tool_probe.json").unlink()
        commit_all(self.repo, "no probe")
        self.assertTrue(self.check())

    def test_malformed_input_is_refused(self):
        mb = self.att(RG.MANIFEST).read_bytes()
        m = self.manifest()
        cases = {}
        cases["not json"] = lambda: self.att(RG.MANIFEST).write_bytes(b"{not json")
        cases["empty"] = lambda: self.att(RG.MANIFEST).write_bytes(b"")
        cases["oversized"] = lambda: self.att(RG.MANIFEST).write_bytes(b" " * (RG.LIMITS[RG.MANIFEST] + 1))
        cases["bad base64"] = lambda: self.att(RG.SIGFILE).write_bytes(b"!!!not base64!!!\n")
        cases["empty signature"] = lambda: self.att(RG.SIGFILE).write_bytes(b"\n")
        cases["non canonical base64"] = lambda: self.att(RG.SIGFILE).write_bytes(self.att(RG.SIGFILE).read_bytes().strip() + b"\n\n")
        cases["symlink manifest"] = lambda: (self.att(RG.MANIFEST).unlink(), os.symlink("/etc/passwd", self.att(RG.MANIFEST)))
        for label, fn in cases.items():
            with self.subTest(label=label):
                self.tearDown()
                self.setUp()
                fn()
                commit_all(self.repo, "malformed")
                self.assertTrue(self.check(), label)
                self.assertEqual(self.gate()[0], 1)
        # signed by the trusted key but not in the canonical form, or with an unknown field, or a wrong type: refused before anything is trusted
        for label, mutate, canon in (("pretty printed", lambda x: None, False), ("extra field", lambda x: x.update(extra=1), True),
                                     ("wrong schema", lambda x: x.update(schema=2), True), ("bad hash", lambda x: x["artifacts"].update({"evidence.json": "zz"}), True),
                                     ("missing gate", lambda x: x.pop("gate"), True), ("result fail", lambda x: x["gate"].update(result="fail"), True)):
            with self.subTest(label=label):
                self.tearDown()
                self.setUp()
                mm = copy.deepcopy(m)
                mutate(mm)
                self.resign(mm, canonical=canon)
                self.assertTrue(self.check(), label)
        self.assertEqual(mb, RG.canonical(m))

    def test_malformed_trust_files_are_refused(self):
        for content in (b"{", b'{"schema":1,"keys":[],"revoked":["nope"]}', b'{"schema":2,"keys":[],"revoked":[]}',
                        json.dumps({"schema": 1, "keys": [{"id": "g", "fingerprint": "sha256:" + "0" * 64, "public_key_pem": KEYS["good"]["pem"]}], "revoked": []}).encode()):
            (self.repo / RG.TRUST_FILE).write_bytes(content)
            commit_all(self.repo, "bad trust")
            self.assertTrue(self.check(), content[:40])


class Rule3Preserved(Repo):
    """The attestation never changes Rule 3: `failed` is never attested, even with --allow-unverified; drift is attested only with the flag and says so."""

    def regen(self, cur, fail=None):
        ev = json.loads((self.repo / "capabilities" / "evidence.json").read_text())
        if fail:
            evmap = json.loads((self.repo / "capabilities" / "evidence_map.json").read_text())
            ev["results"][evmap["capabilities"][fail]["tests"][0]["id"]]["outcome"] = "failed"
            (self.repo / "capabilities" / "evidence.json").write_text(capgen.evidence_text(ev))
        for cmd in ("record-probe", "generate"):
            self.assertEqual(REG.main(["--root", str(self.repo), cmd], observe=lambda: copy.deepcopy(cur)), 0)
        commit_all(self.repo, "regenerated")

    def attest(self, flag, cur):
        return RG.attest(self.repo, KEYS["good"]["priv"], "t", allow_unverified=flag, observe=lambda: copy.deepcopy(cur))

    def test_failed_is_never_attested_with_or_without_the_flag(self):
        self.regen(OBS, fail=Q)
        before = {n: self.att(n).read_bytes() for n in (RG.MANIFEST, RG.SIGFILE, RG.RECEIPT)}
        for flag in (False, True):
            rc, msg = self.attest(flag, OBS)
            self.assertEqual(rc, 1)
            self.assertIn("nothing was attested", msg)
            self.assertIn("never waivable", msg)
        self.assertEqual({n: self.att(n).read_bytes() for n in before}, before, "a refused attest never touches the existing attestation files")

    def test_drift_is_attested_only_with_the_flag_and_the_manifest_says_so(self):
        cur = copy.deepcopy(OBS)
        cur["mke2fs"] = {"version": "1.99.0"}
        self.regen(cur)
        rc, msg = self.attest(False, cur)
        self.assertEqual(rc, 1)
        self.assertIn("RELEASE BLOCKED", msg)
        rc, msg = self.attest(True, cur)
        self.assertEqual(rc, 0, msg)
        commit_all(self.repo, "attestation with accepted unverified")
        m = self.manifest()
        self.assertEqual(sorted(m["gate"]["unverified_accepted"]), sorted([F, P, M]))
        self.assertTrue(m["gate"]["allow_unverified"])
        self.assertEqual({c for c, s in m["registry"]["statuses"].items() if s == "unverified"}, {F, P, M})
        self.assertTrue(any("accepted `unverified`" in p for p in RG.verify_attestation(self.repo)[0]), "verify without the flag refuses it")
        self.assertEqual(RG.verify_attestation(self.repo, allow_unverified=True)[0], [])
        rc, lines = RG.gate(self.repo, allow_unverified=True, observe=lambda: copy.deepcopy(cur))
        self.assertEqual(rc, 0, lines)

    def test_drift_that_appears_after_attestation_fails_the_live_gate(self):
        cur = copy.deepcopy(OBS)
        cur["qpdf"] = {"version": "99.0"}
        rc, lines = RG.gate(self.repo, observe=lambda: cur)
        self.assertEqual(rc, 1)
        self.assertTrue(any("live release-check failed" in ln for ln in lines), lines)
        self.assertNotIn("RELEASE GATE PASSED", lines)


class NoKeyLeak(Repo):
    def test_attest_and_verify_never_emit_the_private_key(self):
        key_text = KEYS["good"]["priv"].read_text()
        body = "".join(key_text.splitlines()[1:-1])
        self.assertGreater(len(body), 20)
        self.fresh_release("leak check")
        out = subprocess.run([sys.executable, "-I", "-B", str(self.repo / "scripts" / "release_gate.py"), "attest", "--key", str(KEYS["good"]["priv"]),
                              "--root", str(self.repo)], capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr)
        for stream in (out.stdout, out.stderr):
            self.assertNotIn(body, stream)
            self.assertNotIn("PRIVATE" + " KEY", stream)
        for p in self.repo.rglob("*"):
            if p.is_file() and ".git" not in p.parts and p.stat().st_size < 5_000_000:
                data = p.read_bytes()
                self.assertNotIn(body.encode(), data, str(p))
        tracked = sh(["git", "ls-files", "-z"], cwd=self.repo).stdout.split("\0")
        marker = ("-----BEGIN " + "OPENSSH PRIVATE KEY-----", "-----BEGIN " + "PRIVATE KEY-----")
        self.assertEqual([f for f in tracked if f and f.endswith((".key", ".pem")) and any(mk in (self.repo / f).read_text(errors="replace") for mk in marker)], [])

    def test_key_files_inside_the_repository_are_refused(self):
        inside = self.repo / "release" / "k.key"
        shutil.copy(KEYS["good"]["priv"], inside)
        rc, msg = RG.attest(self.repo, inside, "x", observe=lambda: copy.deepcopy(OBS))
        self.assertEqual(rc, 2)
        self.assertIn("outside the repository", msg)
        rc = RG.main(["keygen", "--root", str(self.repo), "--private", str(self.repo / "a.key"), "--public", str(self.dir / "a.pub")])
        self.assertEqual(rc, 2)

    def test_keygen_writes_a_0600_key_outside_and_prints_only_the_fingerprint(self):
        priv, pub = self.dir / "new.key", self.dir / "new.pub"
        r = subprocess.run([sys.executable, "-I", "-B", str(ROOT / "scripts" / "release_gate.py"), "keygen", "--root", str(self.repo), "--private", str(priv),
                            "--public", str(pub)], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(oct(priv.stat().st_mode & 0o777), "0o600")
        body = "".join(priv.read_text().splitlines()[1:-1])
        self.assertNotIn(body, r.stdout + r.stderr)
        self.assertIn(RG.pub_fingerprint(pub.read_bytes()), r.stdout)
        r2 = subprocess.run([sys.executable, "-I", "-B", str(ROOT / "scripts" / "release_gate.py"), "keygen", "--root", str(self.repo), "--private", str(priv),
                             "--public", str(pub)], capture_output=True, text=True)
        self.assertEqual(r2.returncode, 2, "an existing key is never overwritten")

    def test_the_real_repository_tracks_no_private_key(self):
        marker = ("-----BEGIN " + "OPENSSH PRIVATE KEY-----", "-----BEGIN " + "PRIVATE KEY-----", "-----BEGIN " + "ENCRYPTED PRIVATE KEY-----")
        r = subprocess.run(["git", "-C", str(ROOT), "ls-files", "-z"], capture_output=True, text=True)
        files = [f for f in r.stdout.split("\0") if f] if r.returncode == 0 else [str(p.relative_to(ROOT)) for p in ROOT.rglob("*") if p.is_file()]
        hits = []
        for f in files:
            p = ROOT / f
            if p.is_file() and not p.is_symlink() and p.stat().st_size < 2_000_000:
                t = p.read_bytes()
                if any(m.encode() in t for m in marker):
                    hits.append(f)
        self.assertEqual(hits, [])


class NoRuntimeAttestation(unittest.TestCase):
    def test_the_loader_api_worker_and_sandbox_know_nothing_of_the_attestation(self):
        runtime = [ROOT / "packages/core/argus_core/analysis/capabilities.py", *(ROOT / "services").rglob("*.py"), *(ROOT / "packages/core/argus_core/sandbox").rglob("*.py")]
        offenders = [f"{f.relative_to(ROOT)}: {n}" for f in runtime for n in ("release_gate", "attestation", "trusted_keys", "openssl") if n in f.read_text()]
        self.assertEqual(offenders, [])


class UnifiedScript(Repo):
    """scripts/ci_release.sh run for real (bash, the real installed tools, the scratch repository's own scripts)."""

    def run_script(self, *args):
        return subprocess.run(["bash", str(self.repo / "scripts" / "ci_release.sh"), *args], cwd=self.repo, capture_output=True, text=True, timeout=600)

    def test_success_is_reported_last_and_only_after_the_gate_passed(self):
        r = self.run_script("--tests", "none")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        lines = r.stdout.strip().splitlines()
        self.assertEqual(lines[-1], "CI RELEASE PASSED (tests=none)")
        self.assertIn("RELEASE GATE PASSED", lines[-2])

    def test_a_missing_signature_fails_the_script_with_a_nonzero_exit_and_no_success_line(self):
        self.att(RG.SIGFILE).unlink()
        commit_all(self.repo, "no signature")
        r = self.run_script("--tests", "none")
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn("PASSED", r.stdout)
        self.assertIn("release gate refused", r.stderr)

    def test_a_modified_artifact_and_a_dirty_tree_fail_the_script(self):
        self.change("capabilities/registry.json", lambda b: b + b" ")
        self.assertNotEqual(self.run_script("--tests", "none").returncode, 0)
        self.tearDown()
        self.setUp()
        (self.repo / "docs" / "dirty.txt").write_text("x")
        r = self.run_script("--tests", "none")
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn("PASSED", r.stdout)

    def test_bad_options_and_a_shallow_clone_fail_closed(self):
        self.assertEqual(self.run_script("--tests", "bogus").returncode, 2)
        self.assertEqual(self.run_script("--nope").returncode, 2)
        shallow = self.dir / "sh"
        sh(["git", "clone", "-q", "--depth", "1", "file://" + str(BASE), str(shallow)])
        r = subprocess.run(["bash", str(shallow / "scripts" / "ci_release.sh"), "--tests", "none"], cwd=shallow, capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("shallow", r.stderr)

    def test_the_gate_is_reached_before_any_test_group_runs(self):
        self.att(RG.MANIFEST).unlink()
        commit_all(self.repo, "no manifest")
        r = self.run_script("--tests", "unit")
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn("== tests/unit", r.stdout)

    def test_the_cli_exit_codes_match_the_functions(self):
        ok = subprocess.run([sys.executable, "-I", "-B", str(self.repo / "scripts" / "release_gate.py"), "check-attestation", "--root", str(self.repo)],
                            capture_output=True, text=True)
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertIn("NOT the release gate", ok.stdout)
        self.att(RG.SIGFILE).unlink()
        commit_all(self.repo, "x")
        bad = subprocess.run([sys.executable, "-I", "-B", str(self.repo / "scripts" / "release_gate.py"), "verify", "--root", str(self.repo)], capture_output=True, text=True)
        self.assertEqual(bad.returncode, 1)
        self.assertNotIn("RELEASE GATE PASSED", bad.stdout + bad.stderr)


class ShippedRepository(unittest.TestCase):
    """The committed release/ files of THIS checkout (when an attestation has been committed)."""

    def test_the_shipped_trust_file_is_valid_and_holds_only_public_keys(self):
        t = RG.load_trust(ROOT)
        self.assertTrue(t["keys"], "at least one trusted public key must be shipped")
        for fpr, pem in t["keys"].items():
            self.assertNotIn(b"PRIVATE", pem)
            self.assertEqual(RG.pub_fingerprint(pem), fpr)
        self.assertFalse(set(t["keys"]) & t["revoked"], "a key that is both trusted and revoked is a mistake")

    def test_the_release_directory_layout(self):
        self.assertTrue((ROOT / "scripts" / "release_gate.py").is_file())
        self.assertTrue(os.access(ROOT / "scripts" / "ci_release.sh", os.X_OK))
        if (ROOT / RG.ATT_DIR).exists():
            self.assertEqual({p.name for p in (ROOT / RG.ATT_DIR).iterdir()}, {RG.MANIFEST, RG.SIGFILE, RG.RECEIPT})


if __name__ == "__main__":
    unittest.main()
