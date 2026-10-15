"""Seccomp profile for analysis containers.

Two profiles exist. "denylist" (default, argus-denylist-1) is described next; "allowlist" (opt-in, argus-allowlist-1) is at the
bottom of this file: default action ERRNO(EPERM) with an explicit list of syscalls observed for the pinned ExifTool workload
(strace over several file types) plus a minimal libc/runtime baseline. It is validated by running the real tool and the boundary
suite in a real container (tests/isolation/test_seccomp_allowlist.py), NOT proven complete for every input: a new ExifTool version
or an unusual file may need a syscall that is not listed and then fails closed (the job fails with a tool error, it does not run
unfiltered). Treat it as an additional layer, not as proof of containment.

The default profile is a DENY-LIST over `defaultAction: SCMP_ACT_ALLOW`, not an allow-list. It removes syscalls that are
dangerous for a container (mounting, namespace creation, tracing other processes, kernel modules, keyrings, bpf, ...),
and relies on the other controls (no capabilities, no_new_privs, read-only rootfs, pid/net/mount namespaces, cgroups)
for the rest. See the allow-list profile below for the opt-in alternative.
"""
from __future__ import annotations

import hashlib
import json

PROFILE_ID = "argus-denylist-1"
EPERM, ENOSYS = 1, 38

DENIED = (
    "mount", "umount", "umount2", "pivot_root", "chroot", "ptrace", "process_vm_readv", "process_vm_writev",
    "kexec_load", "kexec_file_load", "bpf", "perf_event_open", "userfaultfd", "unshare", "setns", "keyctl",
    "add_key", "request_key", "reboot", "swapon", "swapoff", "init_module", "finit_module", "delete_module",
    "open_by_handle_at", "name_to_handle_at", "acct", "quotactl", "settimeofday", "clock_settime", "adjtimex",
    "clock_adjtime", "iopl", "ioperm", "syslog", "move_mount", "open_tree", "fsopen", "fsconfig", "fsmount",
    "fspick", "mount_setattr", "lookup_dcookie", "uselib", "pciconfig_read", "pciconfig_write", "mbind",
    "migrate_pages", "move_pages", "set_mempolicy", "get_kernel_syms", "nfsservctl", "create_module",
)
# clone() with any of these flags creates a new namespace: refused (CLONE_NEWNS, NEWCGROUP, NEWUTS, NEWIPC, NEWUSER,
# NEWPID, NEWNET). The mask/value pair means "(arg0 & flag) == flag".
CLONE_NS_FLAGS = (0x00020000, 0x02000000, 0x04000000, 0x08000000, 0x10000000, 0x20000000, 0x40000000)


def seccomp_spec(arch: str = "x86_64") -> dict:
    arches = {"x86_64": ["SCMP_ARCH_X86_64", "SCMP_ARCH_X86", "SCMP_ARCH_X32"],
              "aarch64": ["SCMP_ARCH_AARCH64", "SCMP_ARCH_ARM"]}
    if arch not in arches:
        raise ValueError(f"no seccomp profile defined for architecture {arch!r}")
    rules = [{"names": list(DENIED), "action": "SCMP_ACT_ERRNO", "errnoRet": EPERM},
             {"names": ["clone3"], "action": "SCMP_ACT_ERRNO", "errnoRet": ENOSYS}]
    for flag in CLONE_NS_FLAGS:
        rules.append({"names": ["clone"], "action": "SCMP_ACT_ERRNO", "errnoRet": EPERM,
                      "args": [{"index": 0, "value": flag, "valueTwo": flag, "op": "SCMP_CMP_MASKED_EQ"}]})
    return {"defaultAction": "SCMP_ACT_ALLOW", "architectures": arches[arch], "syscalls": rules}


# Observed with `strace -f` for `perl exiftool -j -G1 -a -struct <file>` over jpg/png/pdf/binary/text/missing inputs and `-ver`:
_OBSERVED = (
    "access", "arch_prctl", "brk", "close", "execve", "exit_group", "fcntl", "fstat", "getegid", "geteuid", "getgid", "getrandom",
    "getuid", "ioctl", "lseek", "mmap", "mprotect", "munmap", "newfstatat", "openat", "pread64", "prlimit64", "read", "readlink",
    "rseq", "rt_sigaction", "rt_sigprocmask", "set_robust_list", "set_tid_address", "write",
)
# Minimal runtime/libc baseline that the traced runs did not happen to hit (other libc/perl versions, other code paths):
_BASELINE = (
    "exit", "futex", "getdents64", "stat", "lstat", "statx", "getcwd", "clock_gettime", "clock_getres", "gettimeofday", "nanosleep",
    "clock_nanosleep", "dup", "dup2", "dup3", "pipe", "pipe2", "poll", "ppoll", "select", "pselect6", "getpid", "gettid", "getppid",
    "uname", "sigaltstack", "rt_sigreturn", "madvise", "mremap", "faccessat", "faccessat2", "readlinkat", "getrlimit", "sysinfo",
    "times", "readv", "writev", "pwrite64", "ftruncate", "fsync", "fdatasync", "unlink", "unlinkat", "mkdir", "mkdirat", "rmdir",
    "rename", "renameat", "renameat2", "getpgrp", "getsid", "umask", "chdir", "fchdir", "open", "creat", "fadvise64", "fallocate",
    "lseek", "geteuid", "getrusage", "get_robust_list", "sched_yield", "sched_getaffinity", "socketpair", "wait4", "waitid",
    "clone", "fork", "vfork", "kill", "tgkill", "tkill", "getgroups", "capget", "prctl", "membarrier", "setpgid", "setsid", "alarm",
    "getitimer", "setitimer", "link", "linkat", "symlink", "symlinkat", "chmod", "fchmod", "fchmodat", "utimensat", "utime",
    "openat2", "fstatfs", "statfs", "epoll_create1", "epoll_ctl", "epoll_wait", "epoll_pwait", "eventfd2", "getpeername", "getsockname", "getsockopt", "setsockopt",
)
ALLOWED = tuple(sorted(set(_OBSERVED) | set(_BASELINE)))
ALLOW_PROFILE_ID = "argus-allowlist-1"


def allowlist_spec(arch: str = "x86_64") -> dict:
    """Default ERRNO(EPERM); only ALLOWED syscalls pass. Namespace-creating clone() flags stay refused; clone3 -> ENOSYS so libc falls back."""
    arches = {"x86_64": ["SCMP_ARCH_X86_64"], "aarch64": ["SCMP_ARCH_AARCH64"]}
    if arch not in arches:
        raise ValueError(f"no seccomp profile defined for architecture {arch!r}")
    rules = [{"names": ["clone3"], "action": "SCMP_ACT_ERRNO", "errnoRet": ENOSYS}]
    for flag in CLONE_NS_FLAGS:
        rules.append({"names": ["clone"], "action": "SCMP_ACT_ERRNO", "errnoRet": EPERM,
                      "args": [{"index": 0, "value": flag, "valueTwo": flag, "op": "SCMP_CMP_MASKED_EQ"}]})
    rules.append({"names": [n for n in ALLOWED if n != "clone"], "action": "SCMP_ACT_ALLOW"})
    rules.append({"names": ["clone"], "action": "SCMP_ACT_ALLOW"})
    return {"defaultAction": "SCMP_ACT_ERRNO", "defaultErrnoRet": EPERM, "architectures": arches[arch], "syscalls": rules}


MODES = ("denylist", "allowlist")


def profile_for(mode: str, arch: str = "x86_64") -> dict:
    if mode == "denylist":
        return seccomp_spec(arch)
    if mode == "allowlist":
        return allowlist_spec(arch)
    raise ValueError(f"unknown seccomp mode {mode!r}")


def profile_id(mode: str) -> str:
    return PROFILE_ID if mode == "denylist" else ALLOW_PROFILE_ID


def profile_sha256(arch: str = "x86_64", mode: str = "denylist") -> str:
    return hashlib.sha256(json.dumps(profile_for(mode, arch), sort_keys=True).encode()).hexdigest()
