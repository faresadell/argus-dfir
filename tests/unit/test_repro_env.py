"""Phase 21: reproducible evidence environment (env/, scripts/repro_env.sh).

Groups: lock/spec consistency, in-container verifier (on synthetic roots), output comparison, builder fail-closed behaviour, runner preconditions,
and - only when a docker daemon is reachable - the real image: build, verify, tamper detection, drift detection, evidence reproduction.
Docker-dependent tests SKIP LOUDLY without docker; ARGUS_REQUIRE_DOCKER=1 (release machine, full regression) turns that skip into a failure.
Nothing here proves the registry's tests passed; test_evidence_is_reproduced_in_the_container runs them and compares the outputs.
"""
from __future__ import annotations

import hashlib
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
ENV = ROOT / "env"


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    sys.modules[name] = m
    spec.loader.exec_module(m)
    return m


BR = _load("build_rootfs", ENV / "build_rootfs.py")
VE = _load("verify_env", ENV / "verify_env.py")
CO = _load("compare_outputs", ENV / "compare_outputs.py")
LOCK = json.loads((ENV / "rootfs.lock.json").read_text())
SPEC = json.loads((ENV / "spec.json").read_text())
SIX = ["debugfs", "exiftool", "fls", "mke2fs", "mmls", "qpdf"]


def docker_ok() -> bool:
    if not shutil.which("docker"):
        return False
    return subprocess.run(["docker", "info"], capture_output=True, timeout=60).returncode == 0


def need_docker(tc):
    if docker_ok():
        return
    if os.environ.get("ARGUS_REQUIRE_DOCKER") == "1":
        tc.fail("ARGUS_REQUIRE_DOCKER=1 but no docker daemon is reachable")
    tc.skipTest("docker daemon NOT reachable: tests of the real evidence image were NOT run")


class LockAndSpec(unittest.TestCase):
    def test_the_lock_pins_exactly_the_six_tracked_tools_with_hashes_and_versions(self):
        tracked = sorted(json.loads((ROOT / "capabilities" / "tools.json").read_text())["tools"])
        self.assertEqual(sorted(LOCK["tools"]), tracked)
        self.assertEqual(sorted(LOCK["tools"]), SIX)
        for t, rec in LOCK["tools"].items():
            self.assertRegex(rec["sha256"], r"^[0-9a-f]{64}$", t)
            self.assertTrue(rec["expected_version"], t)

    def test_pinned_versions_equal_the_versions_observed_by_the_evidence(self):
        """A drift between the environment's pinned versions and the registry's evidence would make the gate fail inside the container."""
        obs = json.loads((ROOT / "capabilities" / "evidence.json").read_text())["environment"]["observed_tool_versions"]
        for t, rec in LOCK["tools"].items():
            self.assertEqual(rec["expected_version"], obs[t]["version"], t)

    def test_lock_is_bound_to_its_spec_and_dockerfile(self):
        self.assertEqual(LOCK["spec_sha256"], hashlib.sha256((ENV / "spec.json").read_bytes()).hexdigest())
        self.assertEqual(LOCK["dockerfile_sha256"], hashlib.sha256((ENV / "Dockerfile").read_bytes()).hexdigest())

    def test_lock_is_canonical_and_complete(self):
        raw = (ENV / "rootfs.lock.json").read_bytes()
        self.assertEqual(raw, BR.canon(json.loads(raw)), "the lock must be the canonical serialisation (never hand-edited)")
        for k in ("tar_sha256", "manifest_sha256", "owners", "packages", "thirdparty", "entries"):
            self.assertIn(k, LOCK)
        for o, rec in LOCK["owners"].items():
            self.assertRegex(rec["digest"], r"^[0-9a-f]{64}$", o)
            if o.startswith("pkg:"):
                self.assertTrue(rec["version"], o)

    def test_undeclared_python_dependencies_found_by_running_the_tests_are_pinned(self):
        for n in ("pillow", "reportlab", "charset-normalizer"):
            self.assertIn("thirdparty:" + n, LOCK["owners"])
            self.assertEqual(LOCK["thirdparty"][n]["version"], SPEC["thirdparty"][n]["version"])

    def test_the_dockerfile_pulls_nothing(self):
        text = (ENV / "Dockerfile").read_text()
        froms = [l.split()[1] for l in text.splitlines() if l.startswith("FROM ")]
        self.assertEqual(froms, ["scratch"])
        self.assertNotIn("RUN ", text)
        self.assertNotIn("curl", text)

    def test_no_secret_material_is_shipped_in_the_environment_files(self):
        for p in list(ENV.iterdir()) + [ROOT / "scripts" / "repro_env.sh"]:
            if p.is_file():
                self.assertNotIn(b"PRIVATE KEY", p.read_bytes(), p.name)


class VerifierOnSyntheticRoots(unittest.TestCase):
    """verify_env.py is the in-container tamper detector; here it runs on a tiny synthetic root with a synthetic lock."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="argus-ve-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.root = self.tmp / "root"
        (self.root / "usr/bin").mkdir(parents=True)
        (self.root / "etc/argus-env").mkdir(parents=True)
        self.tool = self.root / "usr/bin/tool"
        self.tool.write_bytes(b"#!/bin/sh\necho tool\n")
        self.tool.chmod(0o755)
        (self.root / "usr/bin/link").symlink_to("tool")
        h = hashlib.sha256(self.tool.read_bytes()).hexdigest()
        self.manifest = [
            {"p": "etc", "t": "d", "o": "dirs", "m": "0755"}, {"p": "etc/argus-env", "t": "d", "o": "dirs", "m": "0755"},
            {"p": "usr", "t": "d", "o": "dirs", "m": "0755"}, {"p": "usr/bin", "t": "d", "o": "dirs", "m": "0755"},
            {"p": "usr/bin/tool", "t": "f", "o": "pkg:x", "m": "0755", "h": h, "s": self.tool.stat().st_size},
            {"p": "usr/bin/link", "t": "l", "o": "pkg:x", "l": "tool"},
        ]
        for e in self.manifest:
            if e["t"] == "d":
                os.chmod(self.root / e["p"], 0o755)
        self.write_manifest_and_lock()

    def write_manifest_and_lock(self):
        raw = BR.canon(self.manifest)
        (self.root / "etc/argus-env/manifest.json").write_bytes(raw)
        self.lock = {"manifest_sha256": hashlib.sha256(raw).hexdigest(),
                     "tools": {"tool": {"path": "usr/bin/tool", "sha256": self.manifest[4]["h"]}}}
        self.lockfile = self.tmp / "lock.json"
        self.lockfile.write_text(json.dumps(self.lock))

    def run_verify(self):
        r = subprocess.run([sys.executable, "-I", "-B", str(ENV / "verify_env.py"), "--lock", str(self.lockfile), "--root", str(self.root)],
                           capture_output=True, text=True)
        return r.returncode, r.stdout + r.stderr

    def test_a_matching_root_verifies_and_says_it_proves_no_test(self):
        rc, out = self.run_verify()
        self.assertEqual(rc, 0, out)
        self.assertIn("ENV VERIFIED", out)
        self.assertIn("does NOT prove that any test ran", out)

    def test_a_modified_file_is_detected(self):
        self.tool.write_bytes(b"#!/bin/sh\necho evil\n")
        rc, out = self.run_verify()
        self.assertEqual(rc, 1)
        self.assertIn("file differs: usr/bin/tool", out)
        self.assertIn("tool tool differs from the lock", out)

    def test_a_mode_change_is_detected(self):
        self.tool.chmod(0o4755)
        rc, out = self.run_verify()
        self.assertEqual(rc, 1)

    def test_an_added_file_is_detected(self):
        (self.root / "usr/bin/implant").write_bytes(b"x")
        rc, out = self.run_verify()
        self.assertEqual(rc, 1)
        self.assertIn("unlisted file: usr/bin/implant", out)

    def test_an_added_symlink_and_directory_are_detected(self):
        (self.root / "usr/bin/sneaky").symlink_to("/etc/passwd")
        (self.root / "usr/lib").mkdir()
        rc, out = self.run_verify()
        self.assertEqual(rc, 1)
        self.assertIn("unlisted file: usr/bin/sneaky", out)
        self.assertIn("unlisted directory: usr/lib", out)

    def test_a_missing_file_and_a_retargeted_link_are_detected(self):
        (self.root / "usr/bin/link").unlink()
        (self.root / "usr/bin/link").symlink_to("/bin/sh")
        rc, out = self.run_verify()
        self.assertEqual(rc, 1)
        self.assertIn("link differs", out)
        self.tool.unlink()
        rc, out = self.run_verify()
        self.assertIn("missing: usr/bin/tool", out)

    def test_an_edited_manifest_does_not_match_the_lock(self):
        """Tampering with the image's own file list (to hide a change) is caught because the lock pins the manifest's sha256."""
        self.tool.write_bytes(b"#!/bin/sh\necho evil\n")
        self.manifest[4]["h"] = hashlib.sha256(self.tool.read_bytes()).hexdigest()
        self.manifest[4]["s"] = self.tool.stat().st_size
        (self.root / "etc/argus-env/manifest.json").write_bytes(BR.canon(self.manifest))
        rc, out = self.run_verify()
        self.assertEqual(rc, 1)
        self.assertIn("manifest sha256 differs from the lock", out)

    def test_a_missing_manifest_fails_closed(self):
        (self.root / "etc/argus-env/manifest.json").unlink()
        rc, out = self.run_verify()
        self.assertEqual(rc, 1)

    def test_runtime_injected_files_and_mount_points_are_ignored_but_nothing_else(self):
        (self.root / "etc/hosts").write_text("127.0.0.1 localhost\n")
        (self.root / "tmp").mkdir()
        (self.root / "tmp/scratch").write_text("x")
        rc, out = self.run_verify()
        self.assertEqual(rc, 0, out)


class OutputComparison(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="argus-co-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.a, self.b = self.tmp / "a", self.tmp / "b"
        for d in (self.a, self.b):
            d.mkdir()
            for n in CO.DETERMINISTIC:
                (d / n).write_text(f"content of {n}\n")
            (d / "provenance.json").write_text(json.dumps({"tests": {"t1": {"detail": "", "seconds": 1.0}}, "run_at": "A", "platform": "p", "source_commit": "c"}))

    def run_cmp(self):
        r = subprocess.run([sys.executable, "-I", "-B", str(ENV / "compare_outputs.py"), str(self.a), str(self.b)], capture_output=True, text=True)
        return r.returncode, (json.loads(r.stdout) if r.stdout.strip() else None)

    def test_identical_deterministic_files_pass_even_when_provenance_differs(self):
        (self.b / "provenance.json").write_text(json.dumps({"tests": {"t1": {"detail": "x", "seconds": 9.0}}, "run_at": "B", "platform": "q", "source_commit": "d"}))
        rc, rep = self.run_cmp()
        self.assertEqual(rc, 0)
        prov = [r for r in rep["files"] if r["file"] == "provenance.json"][0]
        self.assertEqual(prov["result"], "VOLATILE")
        self.assertEqual(prov["top_level_keys_that_differ"], ["platform", "run_at", "source_commit"], "differences are listed, never hidden")
        self.assertEqual(prov["tests_whose_detail_or_seconds_differ"], 1)

    def test_one_changed_byte_in_each_deterministic_file_fails(self):
        for n in CO.DETERMINISTIC:
            with self.subTest(file=n):
                (self.b / n).write_text(f"content of {n}!\n")
                rc, rep = self.run_cmp()
                self.assertEqual(rc, 1)
                self.assertFalse(rep["deterministic_outputs_reproduced"])
                self.assertEqual([r["result"] for r in rep["files"] if r["file"] == n], ["DIFFERENT"])
                (self.b / n).write_text(f"content of {n}\n")

    def test_missing_files_and_changed_test_ids_fail(self):
        (self.b / "evidence.json").unlink()
        self.assertEqual(self.run_cmp()[0], 1)
        (self.b / "evidence.json").write_text("content of evidence.json\n")
        (self.b / "provenance.json").write_text(json.dumps({"tests": {"t2": {}}}))
        self.assertEqual(self.run_cmp()[0], 1)
        (self.b / "provenance.json").unlink()
        self.assertEqual(self.run_cmp()[0], 1)

    def test_wrong_usage_is_rejected(self):
        r = subprocess.run([sys.executable, "-I", "-B", str(ENV / "compare_outputs.py")], capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)


class BuilderFailsClosed(unittest.TestCase):
    """The builder must refuse to produce a tar for a machine or a spec that does not match the lock. Needs the lock machine's dpkg state."""

    @classmethod
    def setUpClass(cls):
        if not shutil.which("dpkg-query") or not Path(BR.DEFAULT_THIRDPARTY).is_dir():
            raise unittest.SkipTest("lock machine files (dpkg, /home/claude/thirdparty) NOT present: builder tests were NOT run")

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="argus-br-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def run_build(self, lock_doc=None, spec_text=None, dockerfile_text=None):
        """Runs `build` in a scratch copy of env/ so the real files are never touched."""
        d = self.tmp / "env"
        shutil.copytree(ENV, d)
        if lock_doc is not None:
            (d / "rootfs.lock.json").write_bytes(BR.canon(lock_doc))
        if spec_text is not None:
            (d / "spec.json").write_text(spec_text)
        if dockerfile_text is not None:
            (d / "Dockerfile").write_text(dockerfile_text)
        out = self.tmp / "out"
        r = subprocess.run([sys.executable, "-I", "-B", str(d / "build_rootfs.py"), "build", "--out", str(out)], capture_output=True, text=True, timeout=600)
        return r, out

    def test_a_changed_package_version_in_the_lock_refuses_and_writes_no_tar(self):
        lock = json.loads(json.dumps(LOCK))
        pkg = next(o for o in lock["owners"] if o.startswith("pkg:"))
        lock["owners"][pkg]["version"] = "0.0.0-tampered"
        r, out = self.run_build(lock_doc=lock)
        self.assertEqual(r.returncode, 3, r.stderr)
        self.assertIn("does not match env/rootfs.lock.json", r.stderr)
        self.assertFalse((out / "rootfs.tar").exists())

    def test_a_changed_file_digest_in_the_lock_refuses(self):
        lock = json.loads(json.dumps(LOCK))
        lock["owners"]["thirdparty:tsk"]["digest"] = "0" * 64
        r, out = self.run_build(lock_doc=lock)
        self.assertEqual(r.returncode, 3, r.stderr)
        self.assertIn("thirdparty:tsk", r.stderr)
        self.assertFalse((out / "rootfs.tar").exists())

    def test_a_spec_edited_after_locking_refuses_before_touching_the_host(self):
        r, out = self.run_build(spec_text=(ENV / "spec.json").read_text() + "\n ")
        self.assertEqual(r.returncode, 3)
        self.assertIn("spec.json differs", r.stderr)

    def test_a_dockerfile_edited_after_locking_refuses(self):
        r, out = self.run_build(dockerfile_text=(ENV / "Dockerfile").read_text() + "\nENV EXTRA=1\n")
        self.assertEqual(r.returncode, 3)
        self.assertIn("Dockerfile differs", r.stderr)

    def test_a_wrong_tar_hash_in_the_lock_keeps_the_tar_as_rejected(self):
        lock = json.loads(json.dumps(LOCK))
        lock["tar_sha256"] = "f" * 64
        r, out = self.run_build(lock_doc=lock)
        self.assertEqual(r.returncode, 3, r.stderr)
        self.assertFalse((out / "rootfs.tar").exists())
        self.assertTrue((out / "rootfs.tar.REJECTED").exists())

    def test_a_missing_source_tarball_hash_is_a_mismatch(self):
        lock = json.loads(json.dumps(LOCK))
        lock["thirdparty"]["tsk"]["source_tarball_sha256"] = "1" * 64
        r, out = self.run_build(lock_doc=lock)
        self.assertEqual(r.returncode, 3, r.stderr)
        self.assertIn("source tarball hash of tsk differs", r.stderr)

    def test_two_builds_are_byte_identical_and_match_the_lock(self):
        h = []
        for i in (1, 2):
            out = self.tmp / f"b{i}"
            r = subprocess.run([sys.executable, "-I", "-B", str(ENV / "build_rootfs.py"), "build", "--out", str(out)], capture_output=True, text=True, timeout=600)
            self.assertEqual(r.returncode, 0, r.stderr)
            h.append(hashlib.sha256((out / "rootfs.tar").read_bytes()).hexdigest())
        self.assertEqual(h[0], h[1])
        self.assertEqual(h[0], LOCK["tar_sha256"])

    def test_check_tar_detects_a_modified_tar(self):
        t = self.tmp / "x.tar"
        t.write_bytes(b"not the rootfs")
        r = subprocess.run([sys.executable, "-I", "-B", str(ENV / "build_rootfs.py"), "check-tar", str(t)], capture_output=True, text=True)
        self.assertEqual(r.returncode, 3)
        self.assertIn("MISMATCH", r.stdout)


class RunnerPreconditions(unittest.TestCase):
    """scripts/repro_env.sh must fail closed (non-zero, no success line) when its requirements are missing."""

    def run_script(self, args, path=None, cwd=ROOT):
        env = {"PATH": path if path is not None else os.environ["PATH"], "HOME": str(self.tmp)}
        return subprocess.run(["bash", str(ROOT / "scripts" / "repro_env.sh")] + args, capture_output=True, text=True, cwd=cwd, env=env)

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="argus-rr-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def shim_dir(self, docker_script):
        d = self.tmp / "bin"
        d.mkdir(exist_ok=True)
        for tool in ("git", "python3", "bash", "dirname", "sed", "cat", "mkdir", "rm", "env"):
            src = shutil.which(tool)
            if src and not (d / tool).exists():
                (d / tool).symlink_to(src)
        if docker_script is not None:
            (d / "docker").write_text(docker_script)
            (d / "docker").chmod(0o755)
        return str(d)

    def test_unknown_command_and_option_are_usage_errors(self):
        self.assertEqual(self.run_script(["frobnicate"]).returncode, 2)
        self.assertEqual(self.run_script(["build", "--nope"]).returncode, 2)
        self.assertEqual(self.run_script([]).returncode, 2)

    def test_missing_docker_fails_closed(self):
        r = self.run_script(["build"], path=self.shim_dir(None))
        self.assertEqual(r.returncode, 1)
        self.assertIn("docker is required", r.stderr)
        self.assertNotIn("ENV BUILT", r.stdout)

    def test_unreachable_docker_daemon_fails_closed(self):
        r = self.run_script(["build"], path=self.shim_dir("#!/bin/sh\nexit 1\n"))
        self.assertEqual(r.returncode, 1)
        self.assertIn("daemon is not reachable", r.stderr)
        self.assertNotIn("ENV BUILT", r.stdout)

    def test_a_mismatching_host_builds_nothing_and_never_prints_a_success_line(self):
        """docker answers `info` but the lock does not match: the build step must abort before docker build."""
        calls = self.tmp / "docker-calls"
        shim = self.shim_dir(f'#!/bin/sh\necho "$@" >> {calls}\nexit 0\n')
        # a scratch checkout whose lock is tampered
        co = self.tmp / "co"
        shutil.copytree(ROOT / "env", co / "env")
        shutil.copytree(ROOT / "scripts", co / "scripts")
        shutil.copytree(ROOT / "capabilities", co / "capabilities")
        subprocess.run(["git", "init", "-q"], cwd=co, check=True)
        lock = json.loads((co / "env/rootfs.lock.json").read_text())
        lock["owners"]["thirdparty:tsk"]["digest"] = "0" * 64
        (co / "env/rootfs.lock.json").write_bytes(BR.canon(lock))
        r = subprocess.run(["bash", str(co / "scripts/repro_env.sh"), "build", "--workdir", str(self.tmp / "w")], capture_output=True, text=True, cwd=co,
                           env={"PATH": shim, "HOME": str(self.tmp)})
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn("ENV BUILT", r.stdout)
        self.assertNotIn("build", calls.read_text().replace("info", "").split() if calls.exists() else [], "docker build must not run")


@unittest.skipUnless(os.environ.get("ARGUS_SKIP_DOCKER_TESTS") != "1", "explicitly skipped")
class RealImage(unittest.TestCase):
    """The real evidence image. Builds it once (offline) and exercises verify, tamper, drift and reproduction."""

    @classmethod
    def setUpClass(cls):
        if not docker_ok():
            if os.environ.get("ARGUS_REQUIRE_DOCKER") == "1":
                raise AssertionError("ARGUS_REQUIRE_DOCKER=1 but no docker daemon is reachable")
            raise unittest.SkipTest("docker daemon NOT reachable: tests of the real evidence image were NOT run")
        if not shutil.which("dpkg-query") or not Path(BR.DEFAULT_THIRDPARTY).is_dir():
            raise unittest.SkipTest("lock machine files NOT present: the image cannot be rebuilt here")
        cls.tmp = Path(tempfile.mkdtemp(prefix="argus-img-"))
        cls.image = "argus-evidence-env:" + LOCK["tar_sha256"][:16]
        r = subprocess.run(["bash", str(ROOT / "scripts/repro_env.sh"), "build", "--workdir", str(cls.tmp / "w")], capture_output=True, text=True, cwd=ROOT, timeout=900)
        if r.returncode != 0:
            raise AssertionError("image build failed:\n" + r.stdout + r.stderr)
        cls.build_out = r.stdout

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def container(self, cmd, extra=(), repo=ROOT):
        args = ["docker", "run", "--rm", "--network", "none", "--read-only", "--tmpfs", "/work", "--tmpfs", "/tmp", "--cap-drop", "ALL", "--cap-add", "SYS_ADMIN",
                "--security-opt", "no-new-privileges", "-e", "GIT_OPTIONAL_LOCKS=0", "-v", f"{repo}:/repo:ro", "-v", f"{ENV}:/envspec:ro"]
        args += list(extra) + [self.image] + cmd
        return subprocess.run(args, capture_output=True, text=True, timeout=900)

    def test_build_reports_only_what_it_proved(self):
        self.assertIn("ENV BUILT", self.build_out)
        self.assertIn("proves nothing about tests", self.build_out)
        self.assertNotIn("RELEASE GATE PASSED", self.build_out)

    def test_the_image_filesystem_matches_the_lock(self):
        r = self.container(["python3", "-I", "-B", "/envspec/verify_env.py", "--lock", "/envspec/rootfs.lock.json"])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("ENV VERIFIED", r.stdout)

    def test_a_tool_replaced_in_the_container_is_detected(self):
        fake = self.tmp / "qpdf"
        fake.write_text("#!/bin/sh\necho 'qpdf version 11.9.0'\n")
        fake.chmod(0o755)
        r = self.container(["python3", "-I", "-B", "/envspec/verify_env.py", "--lock", "/envspec/rootfs.lock.json"], extra=["-v", f"{fake}:/usr/bin/qpdf:ro"])
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("tool qpdf differs from the lock", r.stderr)

    def test_a_planted_extra_file_is_detected(self):
        planted = self.tmp / "implant"
        planted.write_text("x")
        r = self.container(["python3", "-I", "-B", "/envspec/verify_env.py", "--lock", "/envspec/rootfs.lock.json"], extra=["-v", f"{planted}:/usr/bin/implant:ro"])
        self.assertEqual(r.returncode, 1)
        self.assertIn("unlisted file: usr/bin/implant", r.stderr)

    def test_the_registry_gate_inside_the_container_sees_the_pinned_versions(self):
        r = self.container(["python3", "-I", "-B", "/repo/scripts/capability_registry.py", "release-check"])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        rec = json.loads(r.stdout[r.stdout.index("{"):])
        self.assertEqual(rec["result"], "pass")
        self.assertEqual({t: v for t, v in rec["tools_observed"].items()}, {t: LOCK["tools"][t]["expected_version"] for t in SIX})

    def test_a_different_tool_version_makes_the_gate_fail_closed_inside_the_container(self):
        fake = self.tmp / "qpdf-99"
        fake.write_text("#!/bin/sh\necho 'qpdf version 99.0.0'\n")
        fake.chmod(0o755)
        r = self.container(["python3", "-I", "-B", "/repo/scripts/capability_registry.py", "release-check"], extra=["-v", f"{fake}:/usr/bin/qpdf:ro"])
        self.assertNotEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertNotIn('"result": "pass"', r.stdout)

    def test_a_missing_required_tool_makes_the_gate_fail_closed_inside_the_container(self):
        r = self.container(["sh", "-c", "rm -f /opt/tsk/bin/fls 2>/dev/null; python3 -I -B /repo/scripts/capability_registry.py release-check"],
                           extra=["--tmpfs", "/opt/tsk/bin:exec"])
        self.assertNotEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertNotIn('"result": "pass"', r.stdout)

    def test_the_container_has_no_network(self):
        r = self.container(["python3", "-I", "-B", "-c",
                            "import socket,sys\ntry:\n socket.create_connection(('1.1.1.1',53),2)\n print('CONNECTED')\nexcept OSError: print('no network')\n"])
        self.assertIn("no network", r.stdout)

    def test_evidence_is_reproduced_in_the_container(self):
        """Runs the capability tests in a clean clone inside the container, regenerates probe + registry and compares with the committed files."""
        if subprocess.run(["git", "status", "--porcelain"], cwd=ROOT, capture_output=True, text=True).stdout.strip():
            self.skipTest("working tree is not clean: the reproduction compares committed content (NOT run)")
        r = subprocess.run(["bash", str(ROOT / "scripts/repro_env.sh"), "repro", "--workdir", str(self.tmp / "w")], capture_output=True, text=True, cwd=ROOT, timeout=1800)
        self.assertEqual(r.returncode, 0, r.stdout[-3000:] + r.stderr[-2000:])
        rep = json.loads(r.stdout[r.stdout.rindex('{\n "deterministic'):])
        self.assertTrue(rep["deterministic_outputs_reproduced"])
        self.assertEqual([f["result"] for f in rep["files"] if f["file"] != "provenance.json"], ["IDENTICAL"] * 4)

    def test_a_gate_run_on_an_unattested_head_fails_inside_the_container(self):
        """Inside the container the release gate still demands a valid attestation for the checked-out content."""
        d = self.tmp / "unattested"
        subprocess.run(["git", "clone", "-q", str(ROOT), str(d)], check=True)
        (d / "README.md").write_text((d / "README.md").read_text() + "\nchanged\n")
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qam", "change"], cwd=d, check=True)
        r = subprocess.run(["bash", str(ROOT / "scripts/repro_env.sh"), "gate", "--workdir", str(self.tmp / "w"), "--repo", str(d)], capture_output=True, text=True, cwd=ROOT)
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn("RELEASE GATE PASSED", r.stdout)


if __name__ == "__main__":
    unittest.main()
