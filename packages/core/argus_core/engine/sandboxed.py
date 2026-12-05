"""Run ONE external, read-only analysis binary on a verified evidence path with hard limits. NOT the worker sandbox: it adds what a plain subprocess can
(no shell, scrubbed environment, rlimits for CPU/memory/file size/processes, wall-clock timeout with process-group kill, capped output, a private network
namespace when `unshare --net` works here) and REPORTS which of these applied, so a result never claims isolation that was not in force.

With `confine=` (see `Confinement` / `private_run`), the process is additionally confined by Landlock (unprivileged Linux LSM, also inside containers
where the seccomp profile allows it): read-only access to the system and tool paths named, read-write access ONLY to the run's private directory,
TCP connect/bind denied (ABI >= 4; UDP is NOT covered by Landlock) and, from ABI 6, no signals to and no abstract-socket connections with processes
outside the sandbox. The input is a 0400 copy in a private 0700 directory with its own HOME and TMPDIR; its hash is re-checked after the run. Every
mechanism is probed, and the result's `isolation` records what was ACTUALLY enforced, including what was not."""
from __future__ import annotations

import contextlib
import ctypes
import hashlib
import os
import tempfile
from dataclasses import dataclass, field
import resource
import shutil
import signal
import subprocess
import threading
from pathlib import Path
from typing import Optional

MAX_OUT = 512 * 1024
_NET_OK: dict = {}


def net_isolation_available(no_new_privs: bool = False) -> bool:
    """True when `unshare --net` can start a process here, probed once per condition with a real run. `no_new_privs=True` probes it the way a
    confined run starts it: after PR_SET_NO_NEW_PRIVS, which makes the kernel ignore file capabilities. Where unshare works only through a file
    capability (a non-root host with `setcap cap_sys_admin+ep`), it works unconfined but NOT for a confined run."""
    if no_new_privs not in _NET_OK:
        u = shutil.which("unshare")

        def nnp() -> None:
            if _libc().prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
                raise OSError(ctypes.get_errno(), "prctl(PR_SET_NO_NEW_PRIVS)")
        try:
            _NET_OK[no_new_privs] = u is not None and subprocess.run([u, "--net", "true"], capture_output=True, timeout=5,
                                                                     preexec_fn=nnp if no_new_privs else None).returncode == 0
        except (OSError, subprocess.SubprocessError):
            _NET_OK[no_new_privs] = False
    return _NET_OK[no_new_privs]


# ---- Landlock ------------------------------------------------------------------------------------------------------------------------------
_SYS_CREATE, _SYS_ADD_RULE, _SYS_RESTRICT = 444, 445, 446        # same numbers on x86_64 and aarch64 (asm-generic)
_PR_SET_NO_NEW_PRIVS = 38
_FS_READ = (1 << 0) | (1 << 2) | (1 << 3)                         # EXECUTE | READ_FILE | READ_DIR
_LANDLOCK: Optional[int] = None
SYSTEM_READ_PATHS = ("/usr", "/lib", "/lib64", "/bin", "/sbin", "/etc/ld.so.cache", "/etc/ld.so.conf", "/etc/ld.so.conf.d", "/etc/localtime",
                     "/etc/nsswitch.conf", "/etc/passwd", "/etc/group", "/etc/mime.types", "/dev/null", "/dev/zero", "/dev/urandom", "/dev/random")


def _libc():
    return ctypes.CDLL(None, use_errno=True)


def landlock_abi() -> int:
    """Landlock ABI version usable here (0 = none). Probed once."""
    global _LANDLOCK
    if _LANDLOCK is None:
        try:
            v = _libc().syscall(_SYS_CREATE, None, ctypes.c_size_t(0), ctypes.c_uint32(1))   # LANDLOCK_CREATE_RULESET_VERSION
            _LANDLOCK = int(v) if v > 0 else 0
        except (OSError, AttributeError):
            _LANDLOCK = 0
    return _LANDLOCK


def _fs_all(abi: int) -> int:
    bits = (1 << 13) - 1                                          # ABI 1: EXECUTE .. MAKE_SYM
    if abi >= 2:
        bits |= 1 << 13                                           # REFER
    if abi >= 3:
        bits |= 1 << 14                                           # TRUNCATE
    if abi >= 5:
        bits |= 1 << 15                                           # IOCTL_DEV
    return bits


@dataclass
class Confinement:
    read: list = field(default_factory=list)                     # extra read-only paths (tool install, rule sets)
    write: list = field(default_factory=list)                    # read-write paths (the private run directory)
    deny_tcp: bool = True
    deny_inet: bool = True                                       # seccomp: no IPv4/IPv6/packet sockets at all (covers UDP, which Landlock does not)


def _landlock_apply(conf: Confinement, abi: int) -> None:
    """In the child, before exec. Any failure aborts the exec (the tool never runs unconfined when confinement was promised)."""
    libc = _libc()
    fs_all = _fs_all(abi)
    net = (1 | 2) if (conf.deny_tcp and abi >= 4) else 0              # BIND_TCP | CONNECT_TCP, no rule => denied
    scoped = (1 | 2) if abi >= 6 else 0                               # ABSTRACT_UNIX_SOCKET | SIGNAL
    attr = (ctypes.c_uint64 * 3)(fs_all, net, scoped)
    size = 24 if abi >= 6 else 16 if abi >= 4 else 8
    fd = libc.syscall(_SYS_CREATE, ctypes.byref(attr), ctypes.c_size_t(size), ctypes.c_uint32(0))
    if fd < 0:
        raise OSError(ctypes.get_errno(), "landlock_create_ruleset")

    class _PB(ctypes.Structure):
        _pack_ = 1
        _fields_ = [("allowed_access", ctypes.c_uint64), ("parent_fd", ctypes.c_int32)]
    file_rights = ((1 << 0) | (1 << 1) | (1 << 2) | (1 << 14) | (1 << 15)) & fs_all     # rights that apply to a file (others are dir-only: EINVAL)
    for paths, rights in ((list(SYSTEM_READ_PATHS) + list(conf.read), _FS_READ), (list(conf.write), fs_all)):
        for pth in paths:
            try:
                pfd = os.open(pth, os.O_PATH | os.O_CLOEXEC)
            except OSError:
                continue                                              # absent on this system: nothing to allow
            try:
                if os.path.isdir(f"/proc/self/fd/{pfd}"):
                    acc = rights
                else:
                    acc = rights & file_rights
                    if pth.startswith("/dev/"):
                        acc |= 1 << 1                                 # /dev/null and friends may be written
                pb = _PB(acc, pfd)
                if libc.syscall(_SYS_ADD_RULE, fd, 1, ctypes.byref(pb), 0) != 0:   # LANDLOCK_RULE_PATH_BENEATH
                    raise OSError(ctypes.get_errno(), f"landlock_add_rule {pth}")
            finally:
                os.close(pfd)
    if libc.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "PR_SET_NO_NEW_PRIVS")
    if libc.syscall(_SYS_RESTRICT, fd, 0) != 0:
        raise OSError(ctypes.get_errno(), "landlock_restrict_self")
    os.close(fd)


@dataclass
class PrivateRun:
    dir: str
    input: str
    input_sha256: str

    @property
    def env(self) -> dict:
        return {"HOME": os.path.join(self.dir, "home"), "TMPDIR": os.path.join(self.dir, "tmp"), "XDG_CACHE_HOME": os.path.join(self.dir, "home", ".cache")}

    def confinement(self, read: "list | None" = None) -> Confinement:
        return Confinement(read=[os.path.join(self.dir, "input"), *(read or [])], write=[os.path.join(self.dir, x) for x in ("home", "tmp", "out")])

    def input_unchanged(self) -> bool:
        return input_unchanged(self.input, self.input_sha256)


@contextlib.contextmanager
def private_run(data: bytes, prefix: str, name: str = "sample.bin"):
    """A private 0700 run directory: input/<name> (a 0400 COPY of the bytes: the evidence itself is never exposed), home/, tmp/, out/.
    Yields a PrivateRun; removed afterwards. Its `confinement()` gives write access to home/, tmp/ and out/ only: input/ stays read-only even
    for a process running as root (file modes alone do not stop root; Landlock does)."""
    d = tempfile.mkdtemp(prefix=prefix)
    try:
        os.chmod(d, 0o700)
        for sub in ("input", "home", "tmp", "out"):
            os.mkdir(os.path.join(d, sub), 0o700)
        target = os.path.join(d, "input", name)
        with open(target, "wb") as f:
            f.write(data)
        os.chmod(target, 0o400)
        os.chmod(os.path.join(d, "input"), 0o500)
        yield PrivateRun(d, target, hashlib.sha256(data).hexdigest())
    finally:
        with contextlib.suppress(OSError):
            os.chmod(os.path.join(d, "input"), 0o700)
        shutil.rmtree(d, ignore_errors=True)


def input_unchanged(path: str, sha256: str) -> bool:
    try:
        with open(path, "rb") as f:
            return hashlib.sha256(f.read()).hexdigest() == sha256
    except OSError:
        return False


def tool_root(binary: str) -> str:
    """Directory tree the tool needs to read: the virtualenv (or prefix) holding bin/<tool>."""
    return str(Path(binary).absolute().parent.parent)


def prefix_of(exe: Path) -> "str | None":
    """Installation prefix of an executable (<prefix>/bin/<exe>, symlinks resolved). Refuses '/' and one-level prefixes, so a grant can never widen
    to the whole filesystem or a top-level directory such as /home."""
    try:
        real = exe.resolve(strict=True)
    except OSError:
        return None
    pre = real.parent.parent
    return str(pre) if len(pre.parts) >= 3 else None


def tool_read_roots(binary: str) -> list:
    """Read-only roots a tool needs besides the system paths: its own tree, plus the tree of the interpreter that runs it. A Python entry point
    names its interpreter in the shebang, and a virtualenv's bin/python links to a base installation that may live outside /usr (pyenv, /opt,
    CI tool caches). Without it Landlock (correctly) refuses to execute the interpreter and the tool cannot start."""
    own = tool_root(binary)
    roots = [own] if len(Path(own).parts) >= 3 else []                # /bin/<tool> -> '/', /usr/bin/<tool> -> '/usr': never granted as a tree
                                                                      # (system paths already cover /usr and /bin; '/' would expose everything)
    cands = [Path(binary).absolute().parent / "python3", Path(binary).absolute().parent / "python"]
    try:
        with open(binary, "rb") as f:
            head = f.read(256)
        if head.startswith(b"#!"):
            first = head[2:].split(b"\n", 1)[0].strip().split()
            if first and os.path.basename(first[0]) == b"env" and len(first) > 1:
                found = shutil.which(os.fsdecode(first[1]))
                if found:
                    cands.insert(0, Path(found))
            elif first:
                cands.insert(0, Path(os.fsdecode(first[0])))
    except OSError:
        pass
    for c in cands:
        if c.is_absolute() and c.exists():
            pre = prefix_of(c)
            if pre and pre not in roots:
                roots.append(pre)
    return roots


# ---- seccomp: deny Internet and packet sockets (UDP included) ----------------------------------------------------------------------------
# Landlock restricts TCP bind/connect only; a network namespace needs privileges most containers lack. This filter makes socket(2) fail with
# EACCES for AF_INET, AF_INET6 and AF_PACKET, and refuses io_uring (which can create sockets without socket(2)) and any syscall made through a
# non-native ABI (i386 compat, x32), so the filter cannot be sidestepped. Unix sockets and netlink stay available.
_SECCOMP_ARCH = {"x86_64": (0xC000003E, 41, 425), "aarch64": (0xC00000B7, 198, 425)}   # (AUDIT_ARCH, __NR_socket, __NR_io_uring_setup)


def seccomp_inet_supported() -> bool:
    return os.uname().machine in _SECCOMP_ARCH


def _seccomp_deny_inet() -> None:
    """In the child, before exec (NO_NEW_PRIVS is set first). Raises on failure: the exec is then aborted."""
    import errno
    import struct
    arch, nr_socket, nr_uring = _SECCOMP_ARCH[os.uname().machine]
    LD, JEQ, RET = 0x20, 0x15, 0x06                                   # BPF_LD|BPF_W|BPF_ABS, BPF_JMP|BPF_JEQ|BPF_K, BPF_RET|BPF_K
    JGE = 0x35                                                        # BPF_JMP|BPF_JGE|BPF_K
    ALLOW, DENY = 0x7FFF0000, 0x00050000 | errno.EACCES               # SECCOMP_RET_ALLOW, SECCOMP_RET_ERRNO|EACCES
    prog = [
        (LD, 0, 0, 4),                                                # A = arch
        (JEQ, 1, 0, arch),                                            # native ABI -> continue
        (RET, 0, 0, DENY),                                            # any other ABI: refused
        (LD, 0, 0, 0),                                                # A = nr
        (JGE, 0, 1, 0x40000000),                                      # x32 syscall numbers
        (RET, 0, 0, DENY),
        (JEQ, 0, 1, nr_uring),
        (RET, 0, 0, DENY),
        (JEQ, 1, 0, nr_socket),
        (RET, 0, 0, ALLOW),
        (LD, 0, 0, 16),                                               # A = low 32 bits of args[0] (domain)
        (JEQ, 3, 0, 2),                                               # AF_INET
        (JEQ, 2, 0, 10),                                              # AF_INET6
        (JEQ, 1, 0, 17),                                              # AF_PACKET
        (RET, 0, 0, ALLOW),
        (RET, 0, 0, DENY),
    ]
    raw = b"".join(struct.pack("HBBI", c, jt, jf, k) for c, jt, jf, k in prog)
    buf = ctypes.create_string_buffer(raw, len(raw))

    class SockFprog(ctypes.Structure):
        _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]
    fp = SockFprog(len(prog), ctypes.cast(buf, ctypes.c_void_p))
    libc = _libc()
    if libc.prctl(38, 1, 0, 0, 0) != 0:                               # PR_SET_NO_NEW_PRIVS
        raise OSError(ctypes.get_errno(), "prctl(PR_SET_NO_NEW_PRIVS)")
    if libc.prctl(22, 2, ctypes.byref(fp), 0, 0) != 0:                # PR_SET_SECCOMP, SECCOMP_MODE_FILTER
        raise OSError(ctypes.get_errno(), "prctl(PR_SET_SECCOMP)")


def run_bounded(argv: list, *, timeout_s: float = 60.0, max_out: int = MAX_OUT, mem_mb: int = 1024, cpu_s: int = 60, nproc: int = 64,
                want_net_isolation: bool = True, env_extra: "dict | None" = None, fsize_mb: int = 0, confine: "Confinement | None" = None) -> dict:
    """-> {exit_code, stdout, stderr, timed_out, truncated, isolation: {...}}. Never raises for a non-zero exit; raises OSError if the binary cannot start."""
    iso = {"shell": False, "env_scrubbed": True, "rlimits": {"as_mb": mem_mb, "cpu_s": cpu_s, "nproc": nproc, "fsize_mb": min(max(fsize_mb, 0), 64),
                                                                                                         "note": "no data can be written; empty files could still be created" if fsize_mb <= 0 else "file writes capped per file at fsize_mb"}, "timeout_s": timeout_s,
           "network_namespace": False}
    cmd = list(argv)
    abi = landlock_abi() if confine is not None else 0
    if confine is None:
        iso["filesystem"] = {"confined": False, "reason": "not requested by this adapter"}
    elif abi:
        iso["filesystem"] = {"confined": True, "mechanism": f"landlock ABI {abi}", "read_write": list(confine.write),
                             "read_only": [x for x in list(SYSTEM_READ_PATHS) + list(confine.read) if os.path.exists(x)]}
        iso["tcp_denied_by_landlock"] = bool(confine.deny_tcp and abi >= 4)
        iso["signals_and_abstract_sockets_scoped"] = abi >= 6
    else:
        iso["filesystem"] = {"confined": False, "reason": "Landlock is not available on this kernel / container (no filesystem confinement)"}
    use_seccomp = confine is not None and confine.deny_inet and seccomp_inet_supported()
    if confine is not None:
        iso["inet_sockets_denied_by_seccomp"] = use_seccomp            # covers UDP; False means only Landlock (TCP) and the namespace (if any) apply
    sets_nnp = bool(confine is not None and abi) or use_seccomp                      # limits() sets no_new_privs before exec'ing unshare
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "HOME": "/nonexistent", **(env_extra or {})}
    if want_net_isolation and net_isolation_available(no_new_privs=sets_nnp):
        from ..analysis.runner import in_network_namespace                          # sets env again inside: a capability unshare strips TMPDIR
        cmd = in_network_namespace(shutil.which("unshare") or "unshare", env, cmd)
        iso["network_namespace"] = True

    def limits() -> None:
        resource.setrlimit(resource.RLIMIT_AS, (mem_mb << 20, mem_mb << 20))
        resource.setrlimit(resource.RLIMIT_CPU, (cpu_s, cpu_s))
        fs = min(max(fsize_mb, 0), 64) << 20
        resource.setrlimit(resource.RLIMIT_FSIZE, (fs, fs))                         # by default the tool may not write files; a caller may allow a small cap (e.g. a private cache dir)
        resource.setrlimit(resource.RLIMIT_NPROC, (nproc, nproc))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        if confine is not None and abi:
            _landlock_apply(confine, abi)
        if use_seccomp:
            _seccomp_deny_inet()

    p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, preexec_fn=limits, start_new_session=True, close_fds=True)
    out: list = []
    err: list = []
    trunc = {"v": False}

    def pump(stream, sink: list) -> None:
        n = 0
        for chunk in iter(lambda: stream.read(8192), b""):
            if n < max_out:
                sink.append(chunk[:max_out - n])
            n += len(chunk)
            if n > max_out:
                trunc["v"] = True

    ts = [threading.Thread(target=pump, args=(p.stdout, out), daemon=True), threading.Thread(target=pump, args=(p.stderr, err), daemon=True)]
    for t in ts:
        t.start()
    timed_out = False
    try:
        p.wait(timeout=timeout_s)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        p.wait()
    for t in ts:
        t.join(2)
    for s_ in (p.stdout, p.stderr):
        s_.close()
    return {"exit_code": p.returncode, "stdout": b"".join(out), "stderr": b"".join(err), "timed_out": timed_out, "truncated": trunc["v"], "isolation": iso}
