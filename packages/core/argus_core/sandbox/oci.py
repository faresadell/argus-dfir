"""OCI runtime spec generation (pure function: no I/O, fully unit-testable).

Applied to every analysis container:
  * process: uid/gid 65534, empty capability sets (bounding/effective/permitted/inheritable/ambient), noNewPrivileges,
    fixed environment (no ARGUS_* variables), rlimits (CPU, FSIZE, NPROC, NOFILE, CORE=0). No RLIMIT_AS: runc applies rlimits to its own Go init process before
    exec, and an address-space limit makes that fail (observed here); memory is bounded by the memory cgroup instead
  * root: read-only; no /bin/sh in it (see rootfs.py)
  * mounts: /proc, minimal /dev, tmpfs /tmp and /work (size capped, nosuid, nodev), the verified evidence COPY at
    /input read-only (nosuid, nodev, noexec). No host path other than that one directory is visible; there is no
    /sys, no container-engine socket, no home directory, no application data directory.
  * namespaces: pid, network (empty: no interface is configured), ipc, uts, mount, cgroup. user namespace only when
    requested (opt-in, off by default; see docs/spec/WORKER.md).
  * cgroups: memory (+swap when accounting exists), pids, cpu quota
  * seccomp deny-list by default, allow-list opt-in (seccomp.py). AppArmor/SELinux: NOT configured here.
"""
from __future__ import annotations

from ..analysis.runner import Limits
from .seccomp import profile_for

UID = GID = 65534
CAP_SETS = ("bounding", "effective", "inheritable", "permitted", "ambient")
FIXED_ENV = ["PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C", "HOME=/work", "TMPDIR=/tmp"]
CPU_PERIOD = 100_000


def build_spec(*, argv: list, input_dir: str, rootfs: str, limits: Limits, cgroup_path: str, hostname: str = "argus-job",
               swap_accounting: bool = False, seccomp: bool = True, arch: str = "x86_64", cpus: float = 1.0,
               user_namespace: bool = False, seccomp_mode: str = "denylist") -> dict:
    if not argv or not str(argv[0]).startswith("/") or any("\x00" in str(a) for a in argv):
        raise ValueError("argv must be absolute-path argv without NUL bytes")
    work = limits.work_bytes
    spec = {
        "ociVersion": "1.0.2",
        "process": {
            "terminal": False,
            "user": {"uid": UID, "gid": GID},
            "args": [str(a) for a in argv],
            "env": list(FIXED_ENV),
            "cwd": "/work",
            "capabilities": {k: [] for k in CAP_SETS},
            "noNewPrivileges": True,
            "rlimits": [
                {"type": "RLIMIT_CPU", "hard": int(limits.cpu_s) + 1, "soft": int(limits.cpu_s)},  # the tool is PID 1 of its pid namespace, which ignores
                # SIGXCPU (default action), so in practice the hard limit's SIGKILL ends it
                {"type": "RLIMIT_FSIZE", "hard": int(limits.max_output_bytes), "soft": int(limits.max_output_bytes)},
                {"type": "RLIMIT_NPROC", "hard": int(limits.pids), "soft": int(limits.pids)},
                {"type": "RLIMIT_NOFILE", "hard": 256, "soft": 256},
                {"type": "RLIMIT_CORE", "hard": 0, "soft": 0},
            ],
        },
        "root": {"path": rootfs, "readonly": True},
        "hostname": hostname,
        "mounts": [
            {"destination": "/proc", "type": "proc", "source": "proc", "options": ["nosuid", "noexec", "nodev"]},
            {"destination": "/dev", "type": "tmpfs", "source": "tmpfs",
             "options": ["nosuid", "noexec", "strictatime", "mode=755", "size=64k"]},
            {"destination": "/tmp", "type": "tmpfs", "source": "tmpfs",
             "options": ["nosuid", "nodev", "noexec", "mode=1777", f"size={work}"]},
            {"destination": "/work", "type": "tmpfs", "source": "tmpfs",
             "options": ["nosuid", "nodev", "noexec", f"uid={UID}", f"gid={GID}", "mode=0700", f"size={work}"]},
            {"destination": "/input", "type": "bind", "source": input_dir,
             "options": ["rbind", "ro", "nosuid", "nodev", "noexec"]},
        ],
        "linux": {
            "namespaces": [{"type": t} for t in ("pid", "network", "ipc", "uts", "mount", "cgroup")],
            "cgroupsPath": cgroup_path,
            "resources": {
                "memory": {"limit": int(limits.memory_bytes), **({"swap": int(limits.memory_bytes)} if swap_accounting else {})},
                "pids": {"limit": int(limits.pids)},
                "cpu": {"quota": int(CPU_PERIOD * cpus), "period": CPU_PERIOD},
            },
            "maskedPaths": ["/proc/kcore", "/proc/keys", "/proc/latency_stats", "/proc/timer_list",
                            "/proc/sched_debug", "/proc/scsi", "/sys/firmware"],
            "readonlyPaths": ["/proc/asound", "/proc/bus", "/proc/fs", "/proc/irq", "/proc/sys", "/proc/sysrq-trigger"],
        },
    }
    if user_namespace:
        spec["linux"]["namespaces"].append({"type": "user"})
        spec["linux"]["uidMappings"] = [{"containerID": 0, "hostID": 100000, "size": 65536}]
        spec["linux"]["gidMappings"] = [{"containerID": 0, "hostID": 100000, "size": 65536}]
    if seccomp:
        spec["linux"]["seccomp"] = profile_for(seccomp_mode, arch)
    return spec
