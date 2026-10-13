"""UNIT tests of the sandbox configuration code. These check what we GENERATE; they do not prove the kernel enforces
it (that is tests/isolation, which needs root + runc). Nothing here starts a container."""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import support  # noqa: E402,F401

from argus_core.analysis.runner import Limits  # noqa: E402
from argus_core.errors import ValidationError  # noqa: E402
from argus_core.sandbox.oci import build_spec  # noqa: E402
from argus_core.sandbox.rootfs import tree_digest, verify_rootfs, write_manifest  # noqa: E402
from argus_core.sandbox.seccomp import CLONE_NS_FLAGS, DENIED, seccomp_spec  # noqa: E402
from argus_core.sandbox.unsafe import UnsafeLocalBackend  # noqa: E402


def spec(**kw):
    base = dict(argv=["/usr/bin/perl", "-v"], input_dir="/host/in", rootfs="/rf", limits=Limits(), cgroup_path="/argus/x")
    base.update(kw)
    return build_spec(**base)


class OciSpec(unittest.TestCase):
    def test_security_baseline(self):
        s = spec()
        p = s["process"]
        self.assertEqual(p["user"], {"uid": 65534, "gid": 65534})
        self.assertTrue(p["noNewPrivileges"])
        self.assertTrue(all(v == [] for v in p["capabilities"].values()))
        self.assertEqual(set(p["capabilities"]), {"bounding", "effective", "inheritable", "permitted", "ambient"})
        self.assertTrue(s["root"]["readonly"])
        ns = {n["type"] for n in s["linux"]["namespaces"]}
        self.assertEqual(ns, {"pid", "network", "ipc", "uts", "mount", "cgroup"})
        self.assertNotIn("path", [n for n in s["linux"]["namespaces"] if n["type"] == "network"][0])  # fresh, empty netns
        self.assertIn("seccomp", s["linux"])

    def test_only_one_host_path_is_mounted_read_only_and_no_secrets_in_env(self):
        s = spec(input_dir="/host/in")
        binds = [m for m in s["mounts"] if m["type"] == "bind"]
        self.assertEqual([(m["source"], m["destination"]) for m in binds], [("/host/in", "/input")])
        self.assertIn("ro", binds[0]["options"])
        self.assertNotIn("/var/run", json.dumps(s))
        self.assertNotIn("docker", json.dumps(s).lower())
        self.assertTrue(all(not e.startswith("ARGUS_") for e in s["process"]["env"]))
        self.assertEqual(s["process"]["env"], ["PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C", "HOME=/work", "TMPDIR=/tmp"])

    def test_limits_are_translated(self):
        L = Limits(timeout_s=5, cpu_s=7, memory_bytes=123 * 1024**2, max_output_bytes=4096, pids=9, work_bytes=2 * 1024**2)
        s = spec(limits=L)
        rl = {r["type"]: r for r in s["process"]["rlimits"]}
        self.assertEqual(rl["RLIMIT_CPU"]["soft"], 7)
        self.assertEqual(rl["RLIMIT_FSIZE"]["hard"], 4096)
        self.assertEqual(rl["RLIMIT_NPROC"]["hard"], 9)
        self.assertEqual(rl["RLIMIT_CORE"]["hard"], 0)
        self.assertNotIn("RLIMIT_AS", rl)
        self.assertEqual(s["linux"]["resources"]["memory"]["limit"], 123 * 1024**2)
        self.assertEqual(s["linux"]["resources"]["pids"]["limit"], 9)
        tm = [m for m in s["mounts"] if m["destination"] in ("/work", "/tmp")]
        self.assertTrue(all(f"size={2 * 1024**2}" in m["options"] for m in tm))

    def test_user_namespace_is_off_by_default_and_explicit_when_enabled(self):
        self.assertFalse(any(n["type"] == "user" for n in spec()["linux"]["namespaces"]))
        self.assertTrue(any(n["type"] == "user" for n in spec(user_namespace=True)["linux"]["namespaces"]))

    def test_bad_argv_is_refused(self):
        for bad in ([], ["perl"], ["/usr/bin/perl\0"], ["/usr/bin/perl", "a\0b"]):
            with self.assertRaises(ValueError):
                spec(argv=bad)


class Seccomp(unittest.TestCase):
    def test_denylist_shape_is_stated_honestly(self):
        s = seccomp_spec()
        self.assertEqual(s["defaultAction"], "SCMP_ACT_ALLOW")   # a deny-list, not an allow-list
        names = {n for r in s["syscalls"] for n in r["names"]}
        for must in ("mount", "ptrace", "unshare", "setns", "bpf", "keyctl", "init_module", "pivot_root", "clone3"):
            self.assertIn(must, names)
        clone = [r for r in s["syscalls"] if r["names"] == ["clone"]]
        self.assertEqual(sorted(r["args"][0]["value"] for r in clone), sorted(CLONE_NS_FLAGS))
        self.assertIn("clone3", {n for r in s["syscalls"] for n in r["names"]})
        self.assertEqual(len(DENIED), len(set(DENIED)))

    def test_unknown_arch_is_refused(self):
        with self.assertRaises(ValueError):
            seccomp_spec("riscv64")


class RootfsDigest(unittest.TestCase):
    def tree(self):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(__import__("shutil").rmtree, d, True)
        (d / "rootfs" / "usr").mkdir(parents=True)
        (d / "rootfs" / "usr" / "f").write_text("a")
        os.symlink("f", d / "rootfs" / "usr" / "l")
        return d

    def test_digest_detects_content_mode_new_file_and_symlink_changes(self):
        d = self.tree()
        base, _ = tree_digest(d / "rootfs")
        self.assertEqual(base, tree_digest(d / "rootfs")[0])  # deterministic
        for change in (lambda: (d / "rootfs/usr/f").write_text("b"),):
            change()
            self.assertNotEqual(tree_digest(d / "rootfs")[0], base)
            (d / "rootfs/usr/f").write_text("a")
        os.chmod(d / "rootfs/usr/f", 0o755)
        self.assertNotEqual(tree_digest(d / "rootfs")[0], base)
        os.chmod(d / "rootfs/usr/f", 0o644)
        self.assertEqual(tree_digest(d / "rootfs")[0], base)
        (d / "rootfs/usr/new").write_text("x")
        self.assertNotEqual(tree_digest(d / "rootfs")[0], base)
        (d / "rootfs/usr/new").unlink()
        os.unlink(d / "rootfs/usr/l")
        os.symlink("elsewhere", d / "rootfs/usr/l")
        self.assertNotEqual(tree_digest(d / "rootfs")[0], base)

    def test_verify_against_manifest(self):
        d = self.tree()
        self.assertFalse(verify_rootfs(d)[0])  # no manifest
        write_manifest(d, {"rootfs_sha256": tree_digest(d / "rootfs")[0]})
        self.assertTrue(verify_rootfs(d)[0])
        (d / "rootfs/usr/f").write_text("tampered")
        ok, _, why = verify_rootfs(d)
        self.assertFalse(ok)
        self.assertIn("does not match", why)


class UnsafeBackendIsLabelled(unittest.TestCase):
    def test_not_a_sandbox(self):
        b = UnsafeLocalBackend()
        self.assertFalse(b.is_sandbox)
        st = b.status()
        self.assertFalse(st.is_sandbox)
        self.assertIn("NOT a sandbox", " ".join(st.reasons))


if __name__ == "__main__":
    unittest.main()
