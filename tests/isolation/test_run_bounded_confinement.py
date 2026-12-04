"""Execution isolation of external analysis tools (engine/sandboxed.run_bounded + private_run): every restriction is PROVEN by a probe program that tries
the forbidden operation, and each probe has a CONTROL run without the restriction showing the probe would have noticed. A restriction this host
cannot provide is skipped with the reason (NOT passed), and the recorded isolation profile must say it was not in force.

REAL: the kernel's Landlock LSM, network namespaces (unshare), rlimits, process-group kill; probes are separate Python processes."""
import os
import socket
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "core"))
from argus_core.engine import sandboxed as SB  # noqa: E402

PY = os.path.realpath(sys.executable)
# the probe interpreter's own tree, granted read-only like a real tool's tree (flare._tool_root); on CI it lives outside /usr
PY_TREE = [os.path.realpath(sys.base_prefix)]
ABI = SB.landlock_abi()

PROBE = r'''
import os, socket, sys, json
sample, outside = sys.argv[1], sys.argv[2]
res = {}
def t(name, f):
    try:
        f(); res[name] = "allowed"
    except Exception as e:
        res[name] = "denied:" + type(e).__name__
t("read_input", lambda: open(sample, "rb").read())
t("write_input", lambda: open(sample, "ab").write(b"X"))
t("delete_input", lambda: os.unlink(sample))
t("read_outside", lambda: open(outside).read())
t("write_tmp", lambda: open("/tmp/argus-probe-%d" % os.getpid(), "w").write("x"))
t("list_root_home", lambda: os.listdir("/root"))
t("read_parent_environ", lambda: open("/proc/%d/environ" % os.getppid(), "rb").read())
t("signal_parent", lambda: os.kill(os.getppid(), 0))
t("write_home", lambda: open(os.path.join(os.environ["HOME"], "c"), "w").write("x"))
t("write_tmpdir", lambda: open(os.path.join(os.environ["TMPDIR"], "c"), "w").write("x"))
print(json.dumps(res))
'''


def probe(confined: bool):
    import json
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as f:
        f.write("outside the sandbox")
        outside = f.name
    try:
        with SB.private_run(b"sample bytes", "argus-probe-") as pr:
            r = SB.run_bounded([PY, "-I", "-c", PROBE, pr.input, outside], env_extra=pr.env, fsize_mb=1, timeout_s=60,
                               confine=pr.confinement(PY_TREE) if confined else None)
            assert r["exit_code"] == 0, r["stderr"][-400:]
            return json.loads(r["stdout"]), r["isolation"], pr.input_unchanged()
    finally:
        os.unlink(outside)


class Filesystem(unittest.TestCase):
    @unittest.skipUnless(ABI >= 1, "Landlock not available on this kernel/container: filesystem confinement NOT verified")
    def test_confined_process_can_only_read_its_input_and_write_its_private_dirs(self):
        res, iso, unchanged = probe(True)
        self.assertEqual(res["read_input"], "allowed")
        for k in ("write_input", "delete_input", "read_outside", "write_tmp", "list_root_home", "read_parent_environ"):
            self.assertTrue(res[k].startswith("denied"), (k, res[k]))
        self.assertEqual((res["write_home"], res["write_tmpdir"]), ("allowed", "allowed"))
        self.assertTrue(unchanged)
        self.assertTrue(iso["filesystem"]["confined"])
        self.assertIn(f"landlock ABI {ABI}", iso["filesystem"]["mechanism"])

    @unittest.skipUnless(ABI >= 6, "Landlock ABI < 6: signal scoping NOT verified")
    def test_confined_process_cannot_signal_outside(self):
        res, iso, _ = probe(True)
        self.assertTrue(res["signal_parent"].startswith("denied"), res)
        self.assertTrue(iso["signals_and_abstract_sockets_scoped"])

    def test_control_without_confinement_the_probe_sees_everything(self):
        res, iso, unchanged = probe(False)
        self.assertEqual(res["read_outside"], "allowed")             # the probe is capable of noticing a missing restriction
        self.assertEqual(res["signal_parent"], "allowed")
        self.assertFalse(iso["filesystem"]["confined"])
        if os.geteuid() == 0:                                         # root ignores the 0400 mode: only Landlock protects the copy
            self.assertEqual(res["write_input"], "allowed")
            self.assertFalse(unchanged)                               # ... and the hash check catches it

    def test_profile_says_so_when_landlock_is_unavailable(self):
        with mock.patch.object(SB, "landlock_abi", return_value=0):
            _, iso, _ = probe(True)
        self.assertFalse(iso["filesystem"]["confined"])
        self.assertIn("not available", iso["filesystem"]["reason"])
        self.assertNotIn("tcp_denied_by_landlock", iso)

    @unittest.skipUnless(ABI >= 1, "Landlock not available: NOT verified")
    def test_a_confinement_failure_never_runs_the_tool_unconfined(self):
        def boom(*a, **k):
            raise OSError(1, "landlock_restrict_self")
        with mock.patch.object(SB, "_landlock_apply", boom), SB.private_run(b"x", "argus-probe-") as pr:
            with self.assertRaises(Exception):
                SB.run_bounded([PY, "-c", "print('ran')"], env_extra=pr.env, confine=pr.confinement(PY_TREE))


class Network(unittest.TestCase):
    def setUp(self):
        self.srv = socket.socket()
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(4)
        self.port = self.srv.getsockname()[1]
        self.addCleanup(self.srv.close)

    def _connect(self, **kw):
        code = f"import socket; socket.create_connection(('127.0.0.1', {self.port}), timeout=3); print('connected')"
        return SB.run_bounded([PY, "-I", "-c", code], timeout_s=20, **kw)

    def test_control_the_probe_can_connect_when_nothing_restricts_it(self):
        r = self._connect(want_net_isolation=False)
        self.assertEqual(r["stdout"].strip(), b"connected")
        self.assertFalse(r["isolation"]["network_namespace"])

    @unittest.skipUnless(SB.net_isolation_available(), "unshare --net not permitted here: network namespace NOT verified")
    def test_network_namespace_cuts_the_tool_off(self):
        r = self._connect()
        self.assertNotEqual(r["stdout"].strip(), b"connected")
        self.assertTrue(r["isolation"]["network_namespace"])

    @unittest.skipUnless(ABI >= 4, "Landlock ABI < 4: TCP restriction NOT verified")
    def test_landlock_denies_tcp_even_without_a_network_namespace(self):
        with SB.private_run(b"x", "argus-probe-") as pr:
            r = self._connect(want_net_isolation=False, env_extra=pr.env, confine=pr.confinement(PY_TREE))
        self.assertNotEqual(r["stdout"].strip(), b"connected")
        self.assertIn(b"PermissionError", r["stderr"])
        self.assertTrue(r["isolation"]["tcp_denied_by_landlock"])


class Limits(unittest.TestCase):
    def test_timeout_kills_the_whole_process_group(self):
        with tempfile.TemporaryDirectory() as d:
            mark = os.path.join(d, "grandchild-alive")
            grandchild = f"import time; time.sleep(4); open({mark!r}, 'w').write('x')"
            code = f"import subprocess, sys, time; subprocess.Popen([sys.executable, '-c', {grandchild!r}]); time.sleep(60)"
            t0 = time.monotonic()
            r = SB.run_bounded([PY, "-c", code], timeout_s=1.5, fsize_mb=1)
            self.assertTrue(r["timed_out"])
            self.assertLess(time.monotonic() - t0, 15)
            time.sleep(5)
            self.assertFalse(os.path.exists(mark))                     # the grandchild died with the group

    def test_memory_limit(self):
        r = SB.run_bounded([PY, "-c", "b = bytearray(1024 * 1024 * 1024); print('allocated')"], mem_mb=256, timeout_s=30)
        self.assertNotEqual(r["stdout"].strip(), b"allocated")
        self.assertNotEqual(r["exit_code"], 0)

    def test_file_size_limit(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "big")
            r = SB.run_bounded([PY, "-c", f"open({p!r}, 'wb').write(b'x' * (3 << 20)); print('wrote')"], fsize_mb=1, timeout_s=30)
            self.assertNotEqual(r["stdout"].strip(), b"wrote")
            self.assertLessEqual(os.path.getsize(p) if os.path.exists(p) else 0, 1 << 20)

    def test_output_is_capped(self):
        r = SB.run_bounded([PY, "-c", "import sys; sys.stdout.write('x' * 100000)"], max_out=1000, timeout_s=30)
        self.assertTrue(r["truncated"])
        self.assertEqual(len(r["stdout"]), 1000)

    def test_environment_is_scrubbed(self):
        with mock.patch.dict(os.environ, {"ARGUS_PROBE_SECRET": "must-not-leak"}):
            r = SB.run_bounded([PY, "-c", "import os; print(sorted(os.environ))"], timeout_s=30)
        self.assertNotIn(b"ARGUS_PROBE_SECRET", r["stdout"])
        self.assertTrue(r["isolation"]["env_scrubbed"])


if __name__ == "__main__":
    unittest.main()
