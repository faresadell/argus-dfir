"""runc (OCI) backend: one short-lived container per analysis job.

This is a real isolation mechanism ONLY IF `status().ok` is true on the host, which requires that the self-test
(a container started from the real rootfs with the real spec) observed the expected uid, empty capabilities,
no_new_privs, seccomp filter mode, an empty network namespace and a read-only root. Otherwise `run` raises
`SandboxUnavailable` (fail closed) and nothing is executed.

NOT covered by default (see docs/spec/WORKER.md): user namespaces (opt-in, default off: rootful runc means a container escape would be
host root), AppArmor/SELinux, kernel/runtime vulnerabilities, side channels. The allow-list seccomp profile is opt-in (seccomp_mode).
"""
from __future__ import annotations

import json
import os
import re
import shutil
import signal
import subprocess
import tempfile
import threading
import time
import uuid
from pathlib import Path
from typing import Optional

from ..analysis.runner import Limits, RunResult
from .backend import BackendStatus, SandboxRun, SandboxStartError, SandboxUnavailable
from . import owner
from .oci import FIXED_ENV, GID, UID, build_spec
from .rootfs import EXIFTOOL_DIR, verify_rootfs
from .seccomp import MODES, profile_id, profile_sha256

_SELFTEST_PERL = r'''
open my $s,"<","/proc/self/status" or die; my %h;
while(<$s>){ $h{$1}=$2 if /^(Uid|Gid|CapEff|CapBnd|CapPrm|CapAmb|NoNewPrivs|Seccomp):\s*(\S+)/ }
print "$_=$h{$_}\n" for sort keys %h;
open my $n,"<","/proc/net/dev" or die; my @if=map{/^\s*(\S+):/?$1:()}<$n>; print "ifaces=".join(",",@if)."\n";
print "rootwrite=".((open(my $f,">","/argus-probe")) ? "yes":"no")."\n";
print "envkeys=".join(",",sort keys %ENV)."\n";
'''
SELFTEST_ARGV = ["/usr/bin/perl", "-e", _SELFTEST_PERL]
SIG_EXIT_BASE = 128


def _clean_env() -> dict:
    return {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C", "LC_ALL": "C"}


class RuncBackend:
    name = "runc"
    is_sandbox = True
    uses_container_paths = True

    def __init__(self, *, base_dir: str, state_dir: str, runc: Optional[str] = None, cpus: float = 1.0,
                 user_namespace: bool = False, seccomp_mode: str = "denylist") -> None:
        if seccomp_mode not in MODES:
            raise ValueError(f"seccomp_mode must be one of {MODES}")
        self.seccomp_mode = seccomp_mode
        self.base = Path(base_dir)              # holds MANIFEST.json and rootfs/
        self.state = Path(state_dir)            # runc --root and per-job bundles (private, root-only)
        self.runc = runc or shutil.which("runc") or ""
        self.cpus = cpus
        self.user_namespace = user_namespace
        self._status: Optional[BackendStatus] = None
        self._ver: Optional[str] = None
        self._lock = threading.Lock()

    # ---- helpers ---------------------------------------------------------------------------------------------
    def _swap_accounting(self) -> bool:
        return os.path.exists("/sys/fs/cgroup/memory/memory.memsw.limit_in_bytes") or \
            os.path.exists("/sys/fs/cgroup/memory.swap.max")

    def _version(self) -> str:
        if self._ver is not None:
            return self._ver
        self._ver = self._version_uncached()
        return self._ver

    def _version_uncached(self) -> str:
        try:
            r = subprocess.run([self.runc, "--version"], capture_output=True, text=True, timeout=10, env=_clean_env())
            return r.stdout.splitlines()[0].strip() if r.returncode == 0 and r.stdout else ""
        except (OSError, subprocess.SubprocessError, IndexError):
            return ""

    def _prepare_state(self) -> None:
        self.state.mkdir(parents=True, exist_ok=True)
        os.chmod(self.state, 0o700)
        (self.state / "root").mkdir(exist_ok=True)
        os.chmod(self.state / "root", 0o700)

    def _spec(self, argv: list, input_dir: str, limits: Limits, cgroup: str, **kw) -> dict:
        import platform
        return build_spec(argv=argv, input_dir=input_dir, rootfs=str(self.base / "rootfs"), limits=limits,
                          cgroup_path=cgroup, swap_accounting=self._swap_accounting(), cpus=self.cpus,
                          arch=platform.machine(), user_namespace=self.user_namespace, seccomp_mode=self.seccomp_mode, **kw)

    # ---- fail-closed capability check -------------------------------------------------------------------------
    def status(self, *, refresh: bool = False) -> BackendStatus:
        with self._lock:
            if self._status is not None and not refresh:
                return self._status
            self._status = self._probe()
            return self._status

    def _probe(self) -> BackendStatus:
        checks: dict = {}
        why: list = []
        if os.geteuid() != 0:
            checks["running_as_root"] = False
            why.append("rootful runc requires the worker to run as root (rootless runc is not configured or verified)")
        else:
            checks["running_as_root"] = True
        checks["runc_present"] = bool(self.runc and os.access(self.runc, os.X_OK))
        if not checks["runc_present"]:
            why.append("runc binary not found")
        ok, digest, reason = verify_rootfs(self.base)
        checks["rootfs_digest_matches_manifest"] = ok
        if not ok:
            why.append(reason)
        checks["cgroup_memory_and_pids"] = all(os.path.isdir(f"/sys/fs/cgroup/{c}") for c in ("memory", "pids")) or \
            os.path.exists("/sys/fs/cgroup/cgroup.controllers")
        if not checks["cgroup_memory_and_pids"]:
            why.append("memory/pids cgroup controllers are not available")
        version = self._version() if checks["runc_present"] else ""
        if why:
            return BackendStatus(False, self.name, tuple(why), checks, digest, version, False)
        try:
            self._prepare_state()
            sr = self._execute(SELFTEST_ARGV, input_dir=str(self._empty_input()), limits=Limits(
                timeout_s=30, cpu_s=20, memory_bytes=256 * 1024**2, max_output_bytes=64 * 1024, pids=16,
                work_bytes=4 * 1024**2), run_id="selftest")
        except (SandboxStartError, OSError) as e:
            checks["selftest_started"] = False
            return BackendStatus(False, self.name, (f"container self-test could not start: {str(e)[:300]}",), checks,
                                 digest, version, False)
        kv = dict(line.split("=", 1) for line in sr.result.stdout.decode("utf-8", "replace").splitlines() if "=" in line)
        checks["selftest_started"] = sr.result.exit_code == 0
        checks["uid_gid_nonroot"] = kv.get("Uid", "").split("\t")[0] == str(UID) if kv.get("Uid") else False
        checks["no_capabilities"] = all(kv.get(k) == "0000000000000000" for k in ("CapEff", "CapBnd", "CapPrm", "CapAmb"))
        checks["no_new_privs"] = kv.get("NoNewPrivs") == "1"
        checks["seccomp_filter_active"] = kv.get("Seccomp") == "2"
        checks["network_namespace_loopback_only"] = kv.get("ifaces", "x") in ("", "lo")
        checks["rootfs_read_only"] = kv.get("rootwrite") == "no"
        checks["clean_environment"] = set(kv.get("envkeys", "").split(",")) <= {"PATH", "LANG", "LC_ALL", "HOME", "TMPDIR"}
        for name, passed in checks.items():
            if not passed:
                why.append(f"self-test check failed: {name}")
        return BackendStatus(not why, self.name, tuple(why), checks, digest, version, not why)

    def _empty_input(self) -> Path:
        d = self.state / "empty-input"
        d.mkdir(parents=True, exist_ok=True)
        os.chmod(d, 0o755)
        return d

    # ---- execution -------------------------------------------------------------------------------------------
    def argv_for(self, adapter, tool_info, input_dir: str, input_name: str) -> list:
        return adapter.container_argv(f"/input/{input_name}")

    def run(self, *, run_id: str, argv: list, input_dir: str, limits: Limits,
            cancel: Optional[threading.Event] = None) -> SandboxRun:
        st = self.status()
        if not st.ok:
            raise SandboxUnavailable("secure execution is required but the runc sandbox is not usable: " +
                                     "; ".join(st.reasons))
        ok, digest, reason = verify_rootfs(self.base)   # re-checked before EVERY job
        if not ok:
            with self._lock:
                self._status = None
            raise SandboxUnavailable(f"rootfs integrity check failed before the job: {reason}")
        return self._execute(argv, input_dir=input_dir, limits=limits, run_id=run_id, cancel=cancel, digest=digest)

    def _execute(self, argv: list, *, input_dir: str, limits: Limits, run_id: str,
                 cancel: Optional[threading.Event] = None, digest: str = "", spec_hook=None) -> SandboxRun:
        self._prepare_state()
        cid = f"argus-{uuid.uuid4().hex[:16]}"
        job_dir = Path(tempfile.mkdtemp(prefix="job-", dir=self.state))
        os.chmod(job_dir, 0o700)
        owner.write(job_dir, {"cid": cid})          # lets another worker reclaim this container/bundle if THIS process is killed (Phase 16)
        bundle = job_dir / "bundle"
        bundle.mkdir()
        spec = self._spec(argv, str(input_dir), limits, f"/argus/{cid}", hostname="argus-job")
        if spec_hook:
            spec = spec_hook(spec)    # test-only control experiments (e.g. disabling one control to prove it matters)
        (bundle / "config.json").write_text(json.dumps(spec))
        pidfile, logfile = job_dir / "pid", job_dir / "runc.log"
        root = str(self.state / "root")
        started = time.monotonic()
        timed_out = cancelled = False
        try:
            with open(job_dir / "stdout", "wb") as so, open(job_dir / "stderr", "wb") as se:
                p = subprocess.Popen(
                    [self.runc, "--root", root, "--log", str(logfile), "--log-format", "json", "run",
                     "--bundle", str(bundle), "--pid-file", str(pidfile), cid],
                    stdin=subprocess.DEVNULL, stdout=so, stderr=se, env=_clean_env(), start_new_session=True,
                    close_fds=True, shell=False)
                deadline = started + limits.timeout_s
                while p.poll() is None:
                    if cancel is not None and cancel.is_set():
                        cancelled = True
                        break
                    if time.monotonic() > deadline:
                        timed_out = True
                        break
                    time.sleep(0.05)
                if timed_out or cancelled:
                    self._kill(cid, root, p)
                p.wait()
            started_ok = pidfile.exists()
            duration = time.monotonic() - started
            if not started_ok and not (timed_out or cancelled):
                log = ""
                try:
                    log = logfile.read_text(errors="replace")[-600:]
                except OSError:
                    pass
                raise SandboxStartError(f"runc did not start the container (exit {p.returncode}): {log}")
            with open(job_dir / "stdout", "rb") as f:
                stdout = f.read(limits.max_output_bytes + 1)
            with open(job_dir / "stderr", "rb") as f:
                stderr = f.read(64 * 1024)
            rc = p.returncode
            sig = rc - SIG_EXIT_BASE if rc is not None and rc > SIG_EXIT_BASE else (-rc if rc is not None and rc < 0 else None)
            if timed_out or cancelled:
                sig = signal.SIGKILL
            result = RunResult([str(a) for a in argv], None if sig is not None else rc, sig,
                               stdout[:limits.max_output_bytes], stderr, timed_out,
                               sig == signal.SIGXFSZ or len(stdout) >= limits.max_output_bytes, duration, True)
            iso = self.isolation_report(spec, digest, cancelled)
            return SandboxRun(result, iso)
        finally:
            self._cleanup(cid, root, job_dir)

    def reap_orphans(self) -> list:
        """Stop and remove containers and bundle directories whose owning worker process no longer exists (it was killed and could not run its own
        `finally`). Only directories with a valid ownership record of a provably dead process on this host are touched; the container is the one
        named in the record. Returns the reclaimed container ids."""
        out = []
        if not self.state.is_dir():
            return out
        root = str(self.state / "root")
        for d in sorted(self.state.glob("job-*")):
            if d.is_symlink() or not d.is_dir():
                continue
            rec = owner.read(d)
            cid = rec.get("cid") if rec else None
            if rec is None or not isinstance(cid, str) or not re.fullmatch(r"argus-[0-9a-f]{16}", cid) or not owner.is_dead(rec):
                continue
            env = _clean_env()
            try:
                subprocess.run([self.runc, "--root", root, "kill", cid, "KILL"], capture_output=True, timeout=20, env=env)
            except (OSError, subprocess.SubprocessError):
                pass
            self._cleanup(cid, root, d)
            out.append(cid)
        return out

    def _kill(self, cid: str, root: str, p: subprocess.Popen) -> None:
        env = _clean_env()
        subprocess.run([self.runc, "--root", root, "kill", cid, "KILL"], capture_output=True, timeout=20, env=env)
        try:
            p.wait(timeout=10)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass

    def _cleanup(self, cid: str, root: str, job_dir: Path) -> None:
        try:
            subprocess.run([self.runc, "--root", root, "delete", "--force", cid], capture_output=True, timeout=30,
                           env=_clean_env())
        except (OSError, subprocess.SubprocessError):
            pass
        shutil.rmtree(job_dir, ignore_errors=True)

    def isolation_report(self, spec: dict, digest: str, cancelled: bool = False) -> dict:
        """What was ACTUALLY configured for this run (derived from the spec that was executed, not from defaults)."""
        lin, proc = spec["linux"], spec["process"]
        return {
            "backend": "runc", "runtime": self._version(), "rootfs_sha256": digest,
            "rootfs_readonly": spec["root"]["readonly"], "user": proc["user"], "no_new_privileges": proc["noNewPrivileges"],
            "capabilities": {k: v for k, v in proc["capabilities"].items()},
            "namespaces": [n["type"] for n in lin["namespaces"]],
            "user_namespace": any(n["type"] == "user" for n in lin["namespaces"]),
            "network": "none (empty network namespace)", "seccomp": profile_id(self.seccomp_mode) if "seccomp" in lin else "DISABLED",
            "seccomp_sha256": profile_sha256(mode=self.seccomp_mode) if "seccomp" in lin else "", "apparmor": "not configured",
            "mounts": [{"dest": m["destination"], "type": m["type"], "options": m["options"]} for m in spec["mounts"]
                       if m["destination"] != "/input"] + [{"dest": "/input", "type": "bind", "options": ["ro"]}],
            "limits": {"rlimits": {r["type"]: r["hard"] for r in proc["rlimits"]}, "cgroup": lin["resources"]},
            "env_keys": sorted(e.split("=", 1)[0] for e in proc["env"]), "cancelled": cancelled,
        }
