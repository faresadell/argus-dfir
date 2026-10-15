"""Opt-in seccomp ALLOW-list (argus-allowlist-1) in real containers: the whole boundary suite and the real ExifTool run under it, and
a syscall that is not on the list is refused by the kernel filter. Scope of the claim: the list was derived from the pinned ExifTool
workload plus a small baseline; it is an extra layer, not a proof of containment."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import support_sandbox  # noqa: E402
import test_runc_boundaries as base  # noqa: E402

BOX = base

MODE = "allowlist"


def _sockets_unreachable(self):
    """Under the allow-list socket() itself is refused, so connect() sees a bad fd (EBADF=9) instead of ENOENT=2; what must hold is that
    nothing is reachable (never CONNECTED) and no runtime socket path exists inside the container."""
    import socket
    sock_path = Path(self.tmp) / "docker.sock"
    srv = socket.socket(socket.AF_UNIX)
    srv.bind(str(sock_path))
    srv.listen(1)
    self.addCleanup(srv.close)
    paths = [str(sock_path), "/var/run/docker.sock", "/run/docker.sock", "/run/containerd/containerd.sock", "/run/runc"]
    code = "use Socket;" + "".join(
        f'socket(S,PF_UNIX,SOCK_STREAM,0); $r=connect(S,sockaddr_un("{p}")); print "c{i}=".($r?"CONNECTED":$!+0)."\\n"; print "e{i}=".(-e "{p}"?"exists":"absent")."\\n";'
        for i, p in enumerate(paths))
    kv = self.kv(code)
    for i in range(len(paths)):
        self.assertIn(kv[f"c{i}"], ("1", "2", "9"), paths[i])
        self.assertEqual(kv[f"e{i}"], "absent", paths[i])


def _build():
    g = globals()
    for name in ("IdentityAndPrivileges", "FilesystemBoundary", "NetworkBoundary", "ResourceLimits", "RealToolInContainer"):
        c = getattr(base, name)

        def setup(cls):
            cls.backend = support_sandbox.require_runc(seccomp_mode=MODE)
        attrs = {"setUpClass": classmethod(setup), "__module__": __name__}
        if name == "FilesystemBoundary":
            attrs["test_container_runtime_sockets_are_unreachable"] = _sockets_unreachable
        g[f"Allow{name}"] = type(f"Allow{name}", (c,), attrs)


_build()


class AllowlistSpecific(base.Box):
    @classmethod
    def setUpClass(cls):
        cls.backend = support_sandbox.require_runc(seccomp_mode=MODE)

    def test_filter_is_active_and_report_names_the_allowlist_profile(self):
        r = self.perl('open S,"</proc/self/status";while(<S>){print $_ if /^Seccomp:/}')
        self.assertIn("Seccomp:\t2", r.result.stdout.decode())
        self.assertEqual(r.isolation["seccomp"], "argus-allowlist-1")
        self.assertEqual(len(r.isolation["seccomp_sha256"]), 64)

    def test_a_syscall_not_on_the_list_is_refused_with_eperm(self):
        # 253 = inotify_init on x86_64: harmless but not on the allow-list. $! is EPERM (1) when the filter refuses it.
        import platform
        if platform.machine() != "x86_64":
            self.skipTest("syscall number used by this test is x86_64-specific")
        out = self.kv('my $r = syscall(253); print "ret=$r\\nerrno=".($!+0)."\\n";')
        self.assertEqual(out["ret"], "-1")
        self.assertEqual(out["errno"], "1")

    def test_denylist_would_have_allowed_that_syscall(self):
        import platform
        if platform.machine() != "x86_64":
            self.skipTest("x86_64-specific")
        dl = support_sandbox.require_runc(seccomp_mode="denylist")
        r = dl.run(run_id="t", argv=[BOX.PERL, "-e", 'my $r = syscall(253); print "ret=".($r>=0?"fd":"-1")."\\n";'],
                   input_dir=str(self.input), limits=self.limits())
        self.assertEqual(r.result.stdout.decode().strip(), "ret=fd")

    def test_unknown_mode_is_rejected(self):
        from argus_core.sandbox.runc import RuncBackend
        with self.assertRaises(ValueError):
            RuncBackend(base_dir="/x", state_dir="/y", seccomp_mode="permissive")

    def test_allowlist_never_contains_the_dangerous_syscalls_the_denylist_removes(self):
        from argus_core.sandbox.seccomp import ALLOWED, DENIED
        self.assertEqual(sorted(set(ALLOWED) & set(DENIED)), [])


# The worker (claim -> container -> parse -> record) with the allow-list ON, real ExifTool and scripted hostile tools:
import test_worker_runc as _wr  # noqa: E402

for _n in ("RealExifTool", "ScriptedTools", "RootfsTamper"):
    globals()[f"AllowWorker{_n}"] = type(f"AllowWorker{_n}", (getattr(_wr, _n),), {"seccomp_mode": MODE, "__module__": __name__})
del _wr
del base
if __name__ == "__main__":
    unittest.main()
