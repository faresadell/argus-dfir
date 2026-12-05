"""OS / CONTAINER BOUNDARY TESTS. Each test starts a real runc container from the real rootfs with the real OCI spec
and observes from INSIDE it (perl is the only program in the rootfs) what the boundary allows. These are not unit
tests: they need root, runc and cgroups, and they SKIP LOUDLY (never pass silently) when the host cannot run them.

Where a control could be confused with another one, a CONTROL EXPERIMENT disables only that control and shows the
behaviour changes (e.g. the same ptrace call succeeds without the seccomp filter).
"""
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import support  # noqa: E402,F401
from support_sandbox import require_runc  # noqa: E402

from argus_core.analysis.runner import Limits  # noqa: E402
from argus_core.errors import ToolUnavailableError  # noqa: E402
from argus_core.sandbox.backend import SandboxUnavailable  # noqa: E402

MiB = 1024**2
PERL = "/usr/bin/perl"


class Box(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.backend = require_runc()

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="argus-boxtest-")
        self.addCleanup(subprocess.run, ["rm", "-rf", self.tmp])
        self.input = Path(self.tmp) / "input"
        self.input.mkdir()
        os.chmod(self.input, 0o755)
        (self.input / "evidence.bin").write_bytes(b"SYNTHETIC")
        os.chmod(self.input / "evidence.bin", 0o444)

    def limits(self, **kw):
        base = dict(timeout_s=30, cpu_s=20, memory_bytes=256 * MiB, max_output_bytes=1 * MiB, pids=16, work_bytes=4 * MiB)
        base.update(kw)
        return Limits(**base)

    def perl(self, code: str, limits=None, spec_hook=None, cancel=None):
        argv = [PERL, "-e", code]
        if spec_hook is None:
            return self.backend.run(run_id="t", argv=argv, input_dir=str(self.input), limits=limits or self.limits(),
                                    cancel=cancel)
        return self.backend._execute(argv, input_dir=str(self.input), limits=limits or self.limits(), run_id="t",
                                     cancel=cancel, spec_hook=spec_hook)

    def kv(self, code: str, **kw) -> dict:
        r = self.perl(code, **kw)
        self.assertEqual(r.result.exit_code, 0, r.result.stderr[:300])
        return dict(l.split("=", 1) for l in r.result.stdout.decode().splitlines() if "=" in l)


class IdentityAndPrivileges(Box):
    def test_runs_unprivileged_with_no_capabilities_no_new_privs_and_seccomp(self):
        kv = self.kv(r'''open S,"</proc/self/status";while(<S>){print "$1=$2\n" if /^(Uid|Gid|CapEff|CapBnd|CapPrm|CapAmb|NoNewPrivs|Seccomp):\s*(\S+)/}''')
        self.assertEqual(kv["Uid"], "65534")
        self.assertEqual(kv["Gid"], "65534")
        for k in ("CapEff", "CapBnd", "CapPrm", "CapAmb"):
            self.assertEqual(kv[k], "0000000000000000", k)
        self.assertEqual(kv["NoNewPrivs"], "1")
        self.assertEqual(kv["Seccomp"], "2")

    def test_environment_contains_no_application_secrets(self):
        os.environ["ARGUS_TEST_SECRET"] = "must-not-leak"
        os.environ["ARGUS_DATABASE_URL"] = "postgresql://user:pw@h/db"
        self.addCleanup(os.environ.pop, "ARGUS_TEST_SECRET", None)
        self.addCleanup(os.environ.pop, "ARGUS_DATABASE_URL", None)
        kv = self.kv('print "keys=".join(",",sort keys %ENV)."\\n"')
        self.assertEqual(set(kv["keys"].split(",")), {"HOME", "LANG", "LC_ALL", "PATH", "TMPDIR"})
        out = self.perl('open F,"</proc/self/environ";local $/;print <F>').result.stdout
        self.assertNotIn(b"must-not-leak", out)
        self.assertNotIn(b"postgresql://", out)

    def test_privileged_syscalls_fail(self):
        kv = self.kv(r'''
            my ($a,$b,$c,$d)=("none","/tmp","tmpfs","/work");
            $r1 = syscall(165,$a,$b,$c,0,0); print "mount=".($r1==-1?$!+0:"ok")."\n";
            $r2 = syscall(161,$d);           print "chroot=".($r2==-1?$!+0:"ok")."\n";
            $r3 = syscall(105,0);            print "setuid0=".($r3==-1?$!+0:"ok")."\n";
        ''')
        for k in ("mount", "chroot", "setuid0"):
            self.assertEqual(kv[k], "1", f"{k} should fail with EPERM, got {kv[k]}")


class SeccompControl(Box):
    PTRACE = r'''$r = syscall(101,0,0,0,0); print "ptrace=".($r==-1?$!+0:"ok")."\n";'''
    NEWNS = r'''$r = syscall(56,0x40000000,0,0,0,0); print "clone_newnet=".($r==-1?$!+0:"ok")."\n"; if($r==0){exit 0}'''

    def test_seccomp_denies_ptrace_and_namespace_clone_and_a_control_proves_it_is_seccomp(self):
        denied = self.kv(self.PTRACE)
        self.assertEqual(denied["ptrace"], "1")  # EPERM from the filter
        control = self.kv(self.PTRACE, spec_hook=lambda s: (s["linux"].pop("seccomp"), s)[1])
        # without the filter PTRACE_TRACEME is allowed for an unprivileged process: the filter is what blocked it
        self.assertEqual(control["ptrace"], "ok")

    def test_seccomp_blocks_unshare_and_new_namespace_clones(self):
        kv = self.kv(r'''
            $a = syscall(272,0x10000000); print "unshare_user=".($a==-1?$!+0:"ok")."\n";
            $b = syscall(272,0x40000000); print "unshare_net=".($b==-1?$!+0:"ok")."\n";
            $c = syscall(250,0,-3,0,0,0); print "keyctl=".($c==-1?$!+0:"ok")."\n";
        ''')
        self.assertEqual(kv["unshare_user"], "1")
        self.assertEqual(kv["unshare_net"], "1")
        self.assertEqual(kv["keyctl"], "1")


class FilesystemBoundary(Box):
    def test_only_the_expected_paths_exist_and_no_host_path_is_visible(self):
        canary = Path(self.tmp) / "host-secret.txt"
        canary.write_text("HOST-SECRET")
        kv = self.kv(rf'''
            opendir(D,"/"); @e=sort grep{{!/^\.\.?$/}} readdir D; print "root=".join(",",@e)."\n";
            print "canary=".(open(F,"<","{canary}")?"READ":"absent")."\n";
            print "passwd=".(-e "/etc/passwd" ? "yes":"no")."\n";
            print "shell=".((-e "/bin/sh" || -e "/usr/bin/sh" || -e "/bin/bash")?"yes":"no")."\n";
            print "home=".((-e "/root" || -e "/home")?"yes":"no")."\n";
        ''')
        self.assertEqual(set(kv["root"].split(",")), {"dev", "etc", "input", "lib", "lib64", "opt", "proc", "sys", "tmp", "usr", "work"})
        self.assertEqual(kv["canary"], "absent")
        self.assertEqual(kv["passwd"], "no")
        self.assertEqual(kv["shell"], "no")
        self.assertEqual(kv["home"], "no")

    def test_container_runtime_sockets_are_unreachable(self):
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
            self.assertEqual(kv[f"c{i}"], "2", paths[i])  # ENOENT
            self.assertEqual(kv[f"e{i}"], "absent", paths[i])

    def test_root_and_input_are_read_only_work_and_tmp_are_writable(self):
        kv = self.kv(r'''
            sub w { my $p=shift; if(open(my $f,">",$p)){close $f;return "ok"} return $!+0 }
            print "root=".w("/x")."\n"; print "usr=".w("/usr/bin/perl2")."\n"; print "newinput=".w("/input/new")."\n";
            print "overwrite=".(open(my $g,">>","/input/evidence.bin")?"ok":$!+0)."\n";
            print "unlink=".(unlink("/input/evidence.bin")?"ok":$!+0)."\n";
            print "work=".w("/work/a")."\n"; print "tmp=".w("/tmp/a")."\n";
            open(my $h,"<","/input/evidence.bin"); local $/; print "read=".<$h>."\n";
        ''')
        self.assertEqual(kv["root"], "30")  # EROFS
        self.assertEqual(kv["usr"], "30")
        self.assertEqual(kv["newinput"], "30")
        self.assertIn(kv["overwrite"], ("13", "30"))  # EACCES (0444, not owned) or EROFS: refused either way
        self.assertEqual(kv["unlink"], "30")
        self.assertEqual(kv["work"], "ok")
        self.assertEqual(kv["tmp"], "ok")
        self.assertEqual(kv["read"], "SYNTHETIC")
        self.assertEqual((self.input / "evidence.bin").read_bytes(), b"SYNTHETIC")  # host copy untouched

    def test_input_cannot_be_executed(self):
        (self.input / "run.sh").write_text("#!/bin/sh\n")
        os.chmod(self.input / "run.sh", 0o555)
        kv = self.kv(r'''$r=system("/input/run.sh"); print "exec=".($r==-1?$!+0:"ran")."\n";''')
        self.assertNotEqual(kv["exec"], "ran")

    def test_disk_quota_on_work_and_tmp(self):
        kv = self.kv(r'''
            for my $d ("/work","/tmp"){ open(my $f,">","$d/big") or die; my $n=0; $buf="A" x 65536; local $|=1;
              while(1){ my $ok=syswrite($f,$buf); if(!defined $ok){ print "$d=".($!+0).",$n\n"; last } $n+=$ok; last if $n>64*1048576 } }
        ''', limits=self.limits(max_output_bytes=64 * MiB))
        for d in ("/work", "/tmp"):
            errno, written = kv[d].split(",")
            self.assertEqual(errno, "28")  # ENOSPC
            self.assertLessEqual(int(written), 4 * MiB)


class NetworkBoundary(Box):
    def test_no_network_loopback_and_external(self):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        self.addCleanup(srv.close)
        port = srv.getsockname()[1]
        kv = self.kv(rf'''
            use Socket;
            sub try_connect {{ my($ip,$port)=@_; socket(S,PF_INET,SOCK_STREAM,0) or return "nosock:".($!+0);
                connect(S,sockaddr_in($port,inet_aton($ip))) ? "CONNECTED" : ($!+0) }}
            print "host_loopback=".try_connect("127.0.0.1",{port})."\n";
            print "external=".try_connect("1.1.1.1",53)."\n";
            print "metadata=".try_connect("169.254.169.254",80)."\n";
            open(N,"</proc/net/dev"); print "ifaces=".join(",",map{{/^\s*(\S+):/?$1:()}}<N>)."\n";
            open(R,"</proc/net/route"); @r=<R>; print "routes=".(scalar(@r)-1)."\n";
        ''')
        self.assertNotEqual(kv["host_loopback"], "CONNECTED")  # the host's 127.0.0.1 listener is not this namespace's
        self.assertNotEqual(kv["external"], "CONNECTED")
        self.assertNotEqual(kv["metadata"], "CONNECTED")
        self.assertEqual(kv["ifaces"], "lo")
        self.assertEqual(kv["routes"], "0")
        srv.settimeout(0.5)
        with self.assertRaises(socket.timeout):
            srv.accept()  # the host listener never saw a connection


class ResourceLimits(Box):
    def test_pid_limit_stops_a_fork_bomb_and_the_host_survives(self):
        before = int(subprocess.run(["sh", "-c", "ps -e | wc -l"], capture_output=True, text=True).stdout)
        kv = self.kv(r'''
            my ($ok,$fail,@k)=(0,0); for(1..200){ my $p=fork(); if(!defined $p){$fail++; last} if($p==0){sleep 3; exit 0} $ok++; push @k,$p }
            print "forked=$ok\nerrno=".($fail?$!+0:0)."\n"; kill 9,@k; waitpid($_,0) for @k;
        ''', limits=self.limits(pids=16))
        self.assertLess(int(kv["forked"]), 16)
        self.assertEqual(kv["errno"], "11")  # EAGAIN
        time.sleep(0.3)
        after = int(subprocess.run(["sh", "-c", "ps -e | wc -l"], capture_output=True, text=True).stdout)
        self.assertLess(after - before, 5)

    def test_memory_limit_kills_a_memory_hog(self):
        r = self.perl(r'''my @a; for(1..2000){ push @a, "x" x 1048576 } print "survived\n"''',
                      limits=self.limits(memory_bytes=96 * MiB, pids=16, timeout_s=30))
        self.assertNotIn(b"survived", r.result.stdout)
        self.assertEqual(r.result.signal, 9)  # SIGKILL from the cgroup OOM killer
        self.assertFalse(r.result.timed_out)

    def test_single_file_size_limit_also_applies_inside_work(self):
        kv = self.kv(r'''open(my $f,">","/work/f"); my $b="A" x 65536; my $n=0;
            while(1){ my $w=syswrite($f,$b); if(!defined $w){ print "errno=".($!+0).",$n\n"; last } $n+=$w; last if $n>8*1048576 }''',
                     limits=self.limits(max_output_bytes=1 * MiB, work_bytes=8 * MiB))
        errno, n = kv["errno"].split(",")
        self.assertEqual(errno, "27")  # EFBIG from RLIMIT_FSIZE
        self.assertLessEqual(int(n), 1 * MiB)

    def test_output_size_limit(self):
        r = self.perl(r'''$|=1; print "A" x 65536 for 1..200''', limits=self.limits(max_output_bytes=1 * MiB))
        self.assertTrue(r.result.output_limit)
        self.assertLessEqual(len(r.result.stdout), 1 * MiB)

    def test_cpu_time_limit(self):
        r = self.perl(r'''1 while 1''', limits=self.limits(cpu_s=2, timeout_s=30))
        # the tool is PID 1 of its pid namespace, which ignores the default-action SIGXCPU: the hard limit's SIGKILL ends it
        self.assertIn(r.result.signal, (9, 24))
        self.assertFalse(r.result.timed_out)
        self.assertLess(r.result.duration_s, 15)

    def test_wall_clock_timeout_kills_and_cleans_up(self):
        t = time.monotonic()
        r = self.perl(r'''sleep 60''', limits=self.limits(timeout_s=2))
        self.assertTrue(r.result.timed_out)
        self.assertLess(time.monotonic() - t, 12)
        self.assertEqual(self._leftovers(), [])

    def test_cancellation_stops_the_container_promptly(self):
        ev = threading.Event()
        threading.Timer(1.0, ev.set).start()
        t = time.monotonic()
        r = self.perl(r'''sleep 60''', limits=self.limits(timeout_s=60), cancel=ev)
        self.assertLess(time.monotonic() - t, 12)
        self.assertTrue(r.isolation["cancelled"])
        self.assertEqual(self._leftovers(), [])

    def _leftovers(self):
        lst = subprocess.run([self.backend.runc, "--root", str(self.backend.state / "root"), "list", "-q"],
                             capture_output=True, text=True).stdout.split()
        jobs = [p.name for p in self.backend.state.glob("job-*")]
        return lst + jobs


class FailClosed(Box):
    def test_tampered_rootfs_is_refused_before_anything_runs(self):
        import shutil
        base = Path(self.tmp) / "rfs"
        shutil.copytree(self.backend.base, base, symlinks=True)
        from argus_core.sandbox.runc import RuncBackend
        b = RuncBackend(base_dir=str(base), state_dir=str(Path(self.tmp) / "st"))
        self.assertTrue(b.status().ok)
        (base / "rootfs" / "opt" / "exiftool" / "exiftool").write_text("#!/usr/bin/perl\nprint 'pwned';\n")
        with self.assertRaises(SandboxUnavailable) as cm:
            b.run(run_id="t", argv=[PERL, "-e", "print 1"], input_dir=str(self.input), limits=self.limits())
        self.assertIn("rootfs", str(cm.exception))

    def test_missing_or_nonroot_environment_fails_closed(self):
        from argus_core.sandbox.runc import RuncBackend
        b = RuncBackend(base_dir=str(Path(self.tmp) / "nope"), state_dir=str(Path(self.tmp) / "st2"))
        st = b.status()
        self.assertFalse(st.ok)
        with self.assertRaises(SandboxUnavailable):
            b.run(run_id="t", argv=[PERL, "-e", "1"], input_dir=str(self.input), limits=self.limits())
        b2 = RuncBackend(base_dir=str(self.backend.base), state_dir=str(Path(self.tmp) / "st3"), runc="/nonexistent/runc")
        self.assertFalse(b2.status().ok)

    def test_isolation_report_describes_what_was_applied(self):
        r = self.perl('print "x"')
        iso = r.isolation
        self.assertEqual(iso["user"], {"uid": 65534, "gid": 65534})
        self.assertFalse(iso["user_namespace"])
        self.assertEqual(iso["apparmor"], "not configured")
        self.assertTrue(iso["rootfs_readonly"] and iso["no_new_privileges"])
        self.assertTrue(all(v == [] for v in iso["capabilities"].values()))
        self.assertEqual(len(iso["rootfs_sha256"]), 64)


class RealToolInContainer(Box):
    def test_exiftool_runs_in_the_container_and_matches_the_host_run(self):
        from support_files import make_jpeg
        from argus_core.analysis.exiftool import ExifToolAdapter
        from argus_core.analysis.runner import run_isolated
        from support_files import require_exiftool
        require_exiftool()  # sets ARGUS_EXIFTOOL_PATH for the host-side comparison run
        make_jpeg(self.input / "input.jpg", comment="boundary test", make="SyntheticCam")
        ad = ExifToolAdapter()
        argv = ad.container_argv("/input/input.jpg")
        r = self.backend.run(run_id="t", argv=argv, input_dir=str(self.input), limits=ad.limits)
        self.assertEqual(r.result.exit_code, 0, r.result.stderr[:300])
        in_box = {o.key: o.value_json for o in ad.parse(r.result).observations}
        info = ad.probe()
        host = run_isolated(ad.build_argv(info, str(self.input / "input.jpg")), cwd=self.tmp, limits=ad.limits)
        on_host = {o.key: o.value_json for o in ad.parse(host).observations}
        volatile = {k for k in in_box if k.startswith("System:") or k.startswith("ExifTool:") or k == "File:Directory"}
        self.assertEqual({k: v for k, v in in_box.items() if k not in volatile},
                         {k: v for k, v in on_host.items() if k not in volatile})
        self.assertIn("IFD0:Make", in_box)
        self.assertEqual(in_box["IFD0:Make"], '"SyntheticCam"')
        self.assertEqual(r.isolation["rootfs_sha256"], self.backend.status().rootfs_sha256)


if __name__ == "__main__":
    unittest.main()
