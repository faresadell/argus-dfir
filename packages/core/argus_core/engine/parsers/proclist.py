"""ARGUS process-list snapshot (`argus.process_list/1`, written by the reference endpoint agent from Linux /proc). PURE: text in, dicts out.

The snapshot is untrusted input like any evidence: every field is type-checked, records that do not fit are counted and skipped, never repaired.
Command lines are reduced to a redacted, printable string here (linuxart.redact), so tool output and reports never carry a password typed on a
command line; the collected evidence file itself is unchanged.

Derived flags are facts about one record, not verdicts:
  deleted_exe      the exe link ends in ' (deleted)': the file was removed or replaced after the process started
  memfd_exe        the exe link points to '/memfd:...': the program runs from an anonymous memory file
  writable_exe     the executable is under /tmp, /var/tmp, /dev/shm or /run/shm
  kthread_mimic    argv[0] looks like a kernel thread name ('[...]') but the parent is neither 0 nor kthreadd (2)
  classes          command-line pattern classes shared with shell history (reverse shell, download-and-execute, ...)"""
from __future__ import annotations

import json
import re
from typing import Optional

from .linuxart import WRITABLE, classify_cmd, ips_in, redact

FORMAT = "argus.process_list/1"
MAX_PROCS = 20_000
_ISO = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
SHELLS = ("sh", "bash", "dash", "zsh", "ksh", "ash", "csh", "tcsh", "fish", "busybox", "nc", "ncat", "netcat", "socat")
SERVICES = re.compile(r"^(?:nginx|apache2?|httpd|lighttpd|caddy|php-fpm[\d.]*|php-cgi|java|tomcat\d*|node|uwsgi|gunicorn|mysqld|mariadbd|postgres|"
                      r"redis-server|mongod|exim4?|postfix|dovecot|vsftpd|proftpd|named|squid|jenkins)$")


def detect(head: bytes) -> bool:
    return head.lstrip()[:40].replace(b" ", b"").startswith(b'{"format":"' + FORMAT.encode())


def _int(v) -> Optional[int]:
    return v if isinstance(v, int) and not isinstance(v, bool) and 0 <= v < 1 << 32 else None


def _str(v, n: int) -> Optional[str]:
    return "".join(c if c.isprintable() else "?" for c in v[:n]) if isinstance(v, str) else None


def _iso(v) -> Optional[str]:
    return v if isinstance(v, str) and _ISO.match(v) else None


def parse(text: str) -> dict:
    try:
        d = json.loads(text)
    except ValueError as e:
        raise ValueError(f"process list is not valid JSON: {str(e)[:120]}")
    if not isinstance(d, dict) or d.get("format") != FORMAT or not isinstance(d.get("processes"), list):
        raise ValueError(f"not an {FORMAT} snapshot")
    procs, bad = [], 0
    for p in d["processes"][:MAX_PROCS]:
        pid = _int(p.get("pid")) if isinstance(p, dict) else None
        if pid is None:
            bad += 1
            continue
        argv = [a for a in p.get("cmdline") or [] if isinstance(a, str)] if isinstance(p.get("cmdline"), list) else []
        joined = " ".join(argv)
        exe = _str(p.get("exe"), 1024)
        name = _str(p.get("name"), 64) or ""
        ppid = _int(p.get("ppid"))
        a0 = argv[0] if argv else ""
        base = (exe or "").removesuffix(" (deleted)").rsplit("/", 1)[-1] or a0.rsplit("/", 1)[-1] or name
        procs.append({"pid": pid, "ppid": ppid, "uid": _int(p.get("uid")), "name": name, "state": _str(p.get("state"), 4), "start_time": _iso(p.get("start_time")),
                      "exe": exe, "exe_error": _str(p.get("exe_error"), 120), "cwd": _str(p.get("cwd"), 1024), "base": base[:64],
                      "cmdline": redact(joined, 300), "cmdline_truncated": p.get("cmdline_truncated") is True, "ips": ips_in(joined),
                      "deleted_exe": bool(exe and exe.endswith(" (deleted)")), "memfd_exe": bool(exe and exe.startswith("/memfd:")),
                      "writable_exe": bool(exe and exe.startswith(WRITABLE)),
                      "kthread_mimic": a0.startswith("[") and a0.rstrip().endswith("]") and ppid not in (0, 2, None) and pid != 2,
                      "classes": classify_cmd(joined)})
    by = {p["pid"]: p for p in procs}
    for p in procs:
        par = by.get(p["ppid"])
        p["parent_name"] = par["base"] if par else None
        p["shell_under_service"] = bool(par and p["base"] in SHELLS and SERVICES.match(par["base"] or par["name"]))
    return {"format": "process_list", "host": _str(d.get("host"), 255), "taken_at": _iso(d.get("taken_at")), "boot_time": _iso(d.get("boot_time")),
            "kernel": _str(d.get("kernel"), 100), "euid": _int(d.get("euid")), "truncated": d.get("truncated") is True or len(d["processes"]) > MAX_PROCS,
            "processes_seen": _int(d.get("processes_seen")), "errors": [e[:200] for e in d.get("errors") or [] if isinstance(e, str)][:20],
            "unreadable_exe": sum(1 for p in procs if p["exe"] is None and p["exe_error"]), "malformed": bad, "entries": procs, "unmatched_lines": bad}
