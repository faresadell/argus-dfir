"""Ownership records for per-attempt leftovers (Phase 16, hardened in Phase 17).

A worker process that is killed (SIGKILL, OOM-kill of the worker, host reboot) cannot run its own cleanup: its sandbox container keeps running
with nobody enforcing the timeout, and its sandbox bundle, job workspace and raw output stay on disk. Every such directory therefore carries an
`owner` record naming the process that created it, and any process ON THE SAME NODE (a worker, or the stand-alone reconciler) may reclaim a
directory whose owner is PROVABLY dead.

A record identifies its owner by (host, boot id, PID-namespace id, pid, process start time). `classify` returns:
  alive      same host, same boot, same PID namespace (or a legacy record without them) and the process exists with the recorded start time
  dead       same host and the process is gone, is a zombie or has another start time (pid reuse); OR the record is from a PREVIOUS BOOT of this
             host: no process survives a reboot
  ambiguous  everything else: another host, another PID namespace on the same boot (the pid means nothing here), a record from a boot we cannot
             compare, malformed or missing records. Ambiguous resources are never touched.
Only `dead` allows destructive cleanup. When in doubt the owner is not dead."""
from __future__ import annotations

import json
import os
import shutil
import socket
import tempfile
from pathlib import Path
from typing import Optional

OWNER_FILE = "owner"


def _starttime(pid: int) -> Optional[str]:
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
    except OSError:
        return None
    # the command name is in parentheses and may contain spaces; everything after the LAST ')' is positional
    rest = stat.rsplit(")", 1)[1].split()
    return rest[19] if len(rest) > 19 else None          # field 22 (starttime): index 19 after state


def boot_id() -> Optional[str]:
    try:
        return Path("/proc/sys/kernel/random/boot_id").read_text().strip() or None
    except OSError:
        return None


def pid_namespace() -> Optional[str]:
    try:
        return os.readlink("/proc/self/ns/pid")
    except OSError:
        return None


def current(extra: Optional[dict] = None) -> dict:
    pid = os.getpid()
    return {"host": socket.gethostname(), "boot": boot_id(), "pidns": pid_namespace(), "pid": pid, "start": _starttime(pid), **(extra or {})}


def write_to(path: Path, extra: Optional[dict] = None) -> None:
    """Atomically write an ownership record to `path` (a regular file next to the thing it describes; Phase 18 uses it for ingest intents and API
    upload spool files). The record is complete or absent: it is written under a temporary name and renamed."""
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(current(extra)))
    os.replace(tmp, path)


def write(directory: Path, extra: Optional[dict] = None) -> None:
    tmp = directory / f".{OWNER_FILE}.tmp"
    tmp.write_text(json.dumps(current(extra)))
    os.replace(tmp, directory / OWNER_FILE)


def read(directory: Path) -> Optional[dict]:
    return read_file(directory / OWNER_FILE)


def read_file(path: Path) -> Optional[dict]:
    """The validated record stored in `path`, or None when it is missing, unreadable or malformed (a caller must treat None as ambiguous)."""
    try:
        rec = json.loads(path.read_text())
    except (OSError, ValueError):
        return None
    if not isinstance(rec, dict) or not isinstance(rec.get("pid"), int) or isinstance(rec.get("pid"), bool) or not isinstance(rec.get("host"), str) \
            or not isinstance(rec.get("start"), str) or not rec["start"]:
        return None
    if any(rec.get(k) is not None and not isinstance(rec.get(k), str) for k in ("boot", "pidns")):
        return None
    return rec


def classify(rec: dict) -> str:
    """"alive" | "dead" | "ambiguous" (see the module docstring)."""
    if rec.get("host") != socket.gethostname():
        return "ambiguous"
    boot = rec.get("boot")
    if boot is not None:
        here = boot_id()
        if here is None:
            return "ambiguous"
        if boot != here:
            return "dead"                                  # a previous boot of this host: nothing survives a reboot
    ns = rec.get("pidns")
    if ns is not None and ns != pid_namespace():
        return "ambiguous"                                 # the pid is meaningless from another PID namespace
    try:
        stat = Path(f"/proc/{rec['pid']}/stat").read_text()
    except FileNotFoundError:
        return "dead"
    except OSError:
        return "ambiguous"
    rest = stat.rsplit(")", 1)[1].split()
    if rest and rest[0] in ("Z", "X"):
        return "dead"                                      # a zombie has released everything the record is about
    if len(rest) > 19 and rest[19] != rec["start"]:
        return "dead"                                      # same pid, different process
    return "alive"


def is_dead(rec: dict) -> bool:
    """True only when the owning process is provably gone (see `classify`)."""
    return classify(rec) == "dead"


def make_dir(parent: Path, prefix: str, extra: Optional[dict] = None) -> Path:
    """Create `parent/<prefix><random>` (mode 0700) that ALREADY holds its ownership record: the directory is built under a hidden name and renamed
    into place, so a `job-*` directory never exists without a record (a crash in between leaves only a hidden `.new-*` directory WITH a record)."""
    tmp = Path(tempfile.mkdtemp(prefix=".new-", dir=parent))
    os.chmod(tmp, 0o700)
    try:
        write(tmp, extra)
        for _ in range(100):
            final = parent / (prefix + os.urandom(6).hex())
            try:
                os.rename(tmp, final)                      # atomic; fails if `final` exists (never overwrites)
                return final
            except OSError:
                if not final.exists():
                    raise
        raise OSError("could not allocate a directory name")
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        raise


def remove_tree(directory: Path) -> bool:
    """Remove a directory so that an interruption can be resumed: everything EXCEPT the ownership record goes first, the record last. A crash in
    the middle leaves a directory that still names its (dead) owner and is finished by the next reconciliation. Never follows symlinks.
    Returns True when the directory is gone."""
    ok = True
    try:
        entries = list(directory.iterdir())
    except OSError:
        return not directory.exists()
    for e in entries:
        if e.name == OWNER_FILE:
            continue
        try:
            if e.is_dir() and not e.is_symlink():
                shutil.rmtree(e)
            else:
                e.unlink()
        except OSError:
            ok = False
    if not ok:
        return False
    try:
        (directory / OWNER_FILE).unlink(missing_ok=True)
        directory.rmdir()
    except OSError:
        return False
    return True
