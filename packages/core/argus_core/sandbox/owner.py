"""Ownership records for per-job leftovers (Phase 16).

A worker process that is killed (SIGKILL, OOM-kill of the worker, power loss of the process) cannot run its own cleanup: its sandbox container
keeps running with nobody enforcing the timeout, and its sandbox bundle and job workspace stay on disk. Every such directory therefore carries an
`owner` record naming the process that created it. Any worker on the SAME host may reclaim a directory whose owner process no longer exists.

Safety rules (each is tested):
  * the record identifies a process by (host, pid, start time from /proc): a reused pid has a different start time, so it never looks "alive";
  * a record from ANOTHER host is never judged (the pid means nothing here) and the directory is left alone;
  * a directory WITHOUT a readable record is never reclaimed by this mechanism (the existing age-gated sweep still applies to workspaces);
  * nothing is judged dead unless /proc says the process is gone (or a zombie): when in doubt the owner is considered alive."""
from __future__ import annotations

import json
import os
import socket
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


def current(extra: Optional[dict] = None) -> dict:
    pid = os.getpid()
    return {"host": socket.gethostname(), "pid": pid, "start": _starttime(pid), **(extra or {})}


def write(directory: Path, extra: Optional[dict] = None) -> None:
    tmp = directory / f".{OWNER_FILE}.tmp"
    tmp.write_text(json.dumps(current(extra)))
    os.replace(tmp, directory / OWNER_FILE)


def read(directory: Path) -> Optional[dict]:
    try:
        rec = json.loads((directory / OWNER_FILE).read_text())
    except (OSError, ValueError):
        return None
    if not isinstance(rec, dict) or not isinstance(rec.get("pid"), int) or not isinstance(rec.get("host"), str) or not rec.get("start"):
        return None
    return rec


def is_dead(rec: dict) -> bool:
    """True only when the owning process is provably gone on THIS host."""
    if rec["host"] != socket.gethostname():
        return False
    try:
        stat = Path(f"/proc/{rec['pid']}/stat").read_text()
    except FileNotFoundError:
        return True
    except OSError:
        return False
    rest = stat.rsplit(")", 1)[1].split()
    if rest and rest[0] in ("Z", "X"):
        return True                                        # a zombie has released everything the record is about
    return len(rest) > 19 and rest[19] != rec["start"]     # same pid, different process
