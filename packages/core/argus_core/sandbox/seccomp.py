"""Seccomp profile for analysis containers.

IMPORTANT: this is a DENY-LIST over `defaultAction: SCMP_ACT_ALLOW`, not an allow-list. It removes syscalls that are
dangerous for a container (mounting, namespace creation, tracing other processes, kernel modules, keyrings, bpf, ...),
and relies on the other controls (no capabilities, no_new_privs, read-only rootfs, pid/net/mount namespaces, cgroups)
for the rest. A tight allow-list profile for the ExifTool workload has NOT been built or tested.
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


def profile_sha256(arch: str = "x86_64") -> str:
    return hashlib.sha256(json.dumps(seccomp_spec(arch), sort_keys=True).encode()).hexdigest()
