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


class Udp(unittest.TestCase):
    """UDP is not covered by Landlock. The seccomp filter denies IPv4/IPv6/packet sockets in confined runs, without needing a network namespace."""

    def setUp(self):
        self.rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.rx.bind(("127.0.0.1", 0))
        self.rx.settimeout(3)
        self.port = self.rx.getsockname()[1]
        self.addCleanup(self.rx.close)

    def _send(self, **kw):
        code = f"import socket; s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.sendto(b'leak', ('127.0.0.1', {self.port})); print('sent')"
        with SB.private_run(b"x", "argus-probe-") as pr:
            return SB.run_bounded([PY, "-I", "-c", code], timeout_s=20, want_net_isolation=False, env_extra=pr.env, **kw)

    def _received(self):
        try:
            return self.rx.recv(16)
        except socket.timeout:
            return None

    def test_control_unconfined_udp_reaches_the_listener(self):
        r = self._send()
        self.assertEqual(r["stdout"].strip(), b"sent")
        self.assertEqual(self._received(), b"leak")                    # the probe can leak data when nothing restricts it

    @unittest.skipUnless(SB.seccomp_inet_supported(), "seccomp filter not supported on this architecture: UDP restriction NOT verified")
    def test_seccomp_denies_udp_without_a_network_namespace(self):
        with SB.private_run(b"x", "argus-probe-") as pr:
            r = self._send(confine=pr.confinement(PY_TREE))
        self.assertNotEqual(r["stdout"].strip(), b"sent")
        self.assertIn(b"PermissionError", r["stderr"])
        self.assertIsNone(self._received())                             # nothing left the sandbox
        self.assertIs(r["isolation"]["inet_sockets_denied_by_seccomp"], True)

    @unittest.skipUnless(SB.seccomp_inet_supported(), "seccomp filter not supported on this architecture: NOT verified")
    def test_unix_sockets_still_work_and_a_filter_failure_never_runs_the_tool(self):
        with SB.private_run(b"x", "argus-probe-") as pr:
            r = SB.run_bounded([PY, "-I", "-c", "import socket; a, b = socket.socketpair(); a.send(b'ok'); print(b.recv(2).decode())"],
                               timeout_s=20, want_net_isolation=False, env_extra=pr.env, confine=pr.confinement(PY_TREE))
            self.assertEqual(r["stdout"].strip(), b"ok")
            def boom():
                raise OSError(1, "prctl(PR_SET_SECCOMP)")
            with mock.patch.object(SB, "_seccomp_deny_inet", boom), self.assertRaises(Exception):
                SB.run_bounded([PY, "-c", "print('ran')"], env_extra=pr.env, confine=pr.confinement(PY_TREE))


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


class ToolInterpreterOutsideSystemPaths(unittest.TestCase):
    """A Python tool whose interpreter lives outside /usr (pyenv, /opt, CI tool caches): the confinement must grant that interpreter's tree, and
    only that, or the tool cannot start. Reproduces the GitHub-runner failure with a copied interpreter in a temporary prefix."""

    @unittest.skipUnless(ABI >= 1, "Landlock not available: NOT verified")
    def test_shebang_interpreter_tree_is_granted_read_only(self):
        import shutil
        from argus_core.engine import flare
        with tempfile.TemporaryDirectory(prefix="argus-pfx-", dir=os.path.expanduser("~")) as d:
            pybin = Path(d) / "opt" / "py" / "bin"
            pybin.mkdir(parents=True)
            interp = pybin / "python3"
            shutil.copy2(PY, interp)
            tool_bin = Path(d) / "venv" / "bin"
            tool_bin.mkdir(parents=True)
            tool = tool_bin / "faketool"
            tool.write_text(f"#!{interp}\nprint('started')\n")
            tool.chmod(0o755)
            roots = flare._tool_read_roots(str(tool))
            self.assertIn(str(Path(d) / "opt" / "py"), roots)
            self.assertNotIn(d, roots)                                # the grant is the interpreter's prefix, not its parent directories
            stdlib = [os.path.realpath(sys.base_prefix)]               # the copied binary still loads its standard library from the original prefix
            with SB.private_run(b"x", "argus-probe-") as pr:
                env = {**pr.env, "PYTHONHOME": stdlib[0]}
                ok = SB.run_bounded([str(tool)], env_extra=env, timeout_s=30, confine=pr.confinement([*roots, *stdlib]))
                try:                                                   # control: without the interpreter's tree Landlock refuses to execute it,
                    ctl = SB.run_bounded([str(tool)], env_extra=env, timeout_s=30,   # either at execve (EACCES from Popen) or as a failed start
                                         confine=pr.confinement([flare._tool_root(str(tool)), *stdlib]))["stdout"].strip()
                except PermissionError:
                    ctl = b"denied at exec"
            self.assertEqual(ok["stdout"].strip(), b"started", ok["stderr"][-300:])
            self.assertNotEqual(ctl, b"started")

    def test_a_grant_never_widens_to_the_root_or_a_top_level_directory(self):
        from argus_core.engine import flare
        env = Path("/usr/bin/env")                                     # prefix /usr: one level, refused (system paths are granted separately)
        if env.resolve().parent.parent == Path("/usr"):
            self.assertIsNone(flare._prefix_of(env))
        with tempfile.TemporaryDirectory() as d:
            self.assertIsNone(flare._prefix_of(Path(d) / "missing"))   # a missing interpreter grants nothing


class ReadRootsNeverWiden(unittest.TestCase):
    """Regression: a tool installed directly under /bin had parent.parent == '/', which would have granted read access to the whole filesystem."""

    def test_tool_roots_of_slash_or_one_level_are_not_granted(self):
        self.assertNotIn("/", SB.tool_read_roots("/bin/sh"))
        for b in ("/bin/fls", "/usr/bin/fls", "/sbin/x"):
            for r in SB.tool_read_roots(b):
                self.assertGreaterEqual(len(Path(r).parts), 3, (b, r))
        self.assertNotIn("/", SB.tool_read_roots("/bin/anything"))

    def test_a_tool_in_its_own_prefix_gets_that_prefix(self):
        with tempfile.TemporaryDirectory() as d:
            b = Path(d) / "tsk" / "bin" / "fls"
            b.parent.mkdir(parents=True)
            b.write_bytes(b"\x7fELF")
            self.assertEqual(SB.tool_read_roots(str(b))[0], str(Path(d) / "tsk"))

    def test_volatility_roots_refuse_top_level_directories(self):
        from argus_core.engine import memanalysis as M
        roots = M.vol_read_roots(("/opt/vol.py", "/srv"))                # a mis-set ARGUS_VOL3_DIR=/opt and deps=/srv
        self.assertNotIn("/opt", roots)
        self.assertNotIn("/srv", roots)
        self.assertNotIn("/", roots)
        for r in roots:
            self.assertGreaterEqual(len(Path(r).parts), 3, r)


if __name__ == "__main__":
    unittest.main()


class NetnsProbeMatchesTheConfinedRun(unittest.TestCase):
    """Regression: the namespace probe ran `unshare --net` WITHOUT no_new_privs, while a confined run sets no_new_privs (Landlock, seccomp) before
    exec'ing unshare. Where unshare works only through a file capability (a non-root host with `setcap cap_sys_admin+ep unshare`), the probe said
    yes, the run recorded network_namespace=true, and then every confined tool failed to start. The probe must answer for the conditions of the run."""

    @staticmethod
    def _unshare_works(no_new_privs: bool) -> bool:
        import shutil
        import subprocess
        u = shutil.which("unshare")
        if u is None:
            return False

        def nnp():
            if SB._libc().prctl(38, 1, 0, 0, 0) != 0:
                raise OSError("prctl")
        try:
            return subprocess.run([u, "--net", "true"], capture_output=True, timeout=10, preexec_fn=nnp if no_new_privs else None).returncode == 0
        except (OSError, subprocess.SubprocessError):
            return False

    def setUp(self):
        SB._NET_OK.clear()
        self.addCleanup(SB._NET_OK.clear)

    def test_the_probe_answers_for_each_condition_separately(self):
        self.assertEqual(SB.net_isolation_available(no_new_privs=True), self._unshare_works(True))
        self.assertEqual(SB.net_isolation_available(no_new_privs=False), self._unshare_works(False))

    def test_a_confined_run_uses_the_namespace_only_if_it_works_under_no_new_privs(self):
        with mock.patch.object(SB, "net_isolation_available", side_effect=lambda no_new_privs=False: not no_new_privs) as probe:
            with SB.private_run(b"x", "argus-t-", "in.bin") as pr:
                r = SB.run_bounded([PY, "-I", "-c", "print(1)"], timeout_s=20, env_extra=pr.env, confine=pr.confinement(PY_TREE))
        confined = r["isolation"]["filesystem"]["confined"] or r["isolation"].get("inet_sockets_denied_by_seccomp")
        if not confined:
            self.skipTest("neither Landlock nor seccomp available: no_new_privs is not set, nothing to check")
        probe.assert_called_with(no_new_privs=True)
        self.assertFalse(r["isolation"].get("network_namespace", False))
        self.assertEqual(r["exit_code"], 0, r)


class EnvironmentSurvivesACapabilityUnshare(unittest.TestCase):
    """Regression: where `unshare` works through a file capability (a non-root host with `setcap cap_sys_admin+ep`), the kernel runs it in
    secure-execution mode and glibc strips TMPDIR (and other "unsafe" variables) before it execs the tool, so the tool lost its private TMPDIR
    and fell back to the shared /tmp. Found by the full suite on a runner whose unshare carries the capability. The environment is now set again
    inside the namespace by /usr/bin/env -i. The real-run checks prove the fix where unshare has a capability (CI) and still hold elsewhere."""
    PRINT_ENV = "import os, json; print(json.dumps(dict(os.environ), sort_keys=True))"

    def test_the_command_sets_the_environment_inside_the_namespace(self):
        from argus_core.analysis.runner import in_network_namespace
        cmd = in_network_namespace("/usr/bin/unshare", {"TMPDIR": "/r/tmp", "HOME": "/r"}, ["/usr/bin/tool", "-x"])
        self.assertEqual(cmd, ["/usr/bin/unshare", "--net", "--", "/usr/bin/env", "-i", "HOME=/r", "TMPDIR=/r/tmp", "/usr/bin/tool", "-x"])
        with self.assertRaises(Exception):                                  # env(1) would read it as an assignment
            in_network_namespace("/usr/bin/unshare", {}, ["/opt/a=b/tool"])

    @unittest.skipUnless(SB.net_isolation_available(), "unshare --net not permitted here: network namespace NOT verified")
    def test_run_bounded_tool_sees_exactly_its_environment_including_tmpdir(self):
        import json
        d = tempfile.mkdtemp()
        env = {"HOME": d, "TMPDIR": d, "XDG_CACHE_HOME": d}
        r = SB.run_bounded([PY, "-I", "-c", self.PRINT_ENV], timeout_s=20, env_extra=env)
        self.assertTrue(r["isolation"]["network_namespace"])
        self.assertEqual(r["exit_code"], 0, r["stderr"])
        self.assertEqual(json.loads(r["stdout"]), {"PATH": "/usr/bin:/bin", "LC_ALL": "C", **env})

    def test_analysis_runner_tool_sees_its_tmpdir(self):
        import json
        from argus_core.analysis import Limits, network_isolation_available, run_isolated
        if not network_isolation_available():
            self.skipTest("unshare --net not permitted here: network namespace NOT verified")
        d = tempfile.mkdtemp()
        r = run_isolated([PY, "-I", "-c", self.PRINT_ENV], cwd=d, limits=Limits(timeout_s=20, cpu_s=20, memory_bytes=1 << 30, max_output_bytes=1 << 20))
        self.assertTrue(r.network_isolated)
        self.assertEqual(json.loads(r.stdout), {"HOME": d, "LANG": "C", "LC_ALL": "C", "PATH": "/usr/bin:/bin", "TMPDIR": d})
