"""Linux auth log (sshd / sudo / useradd) line parser. Recognises only the lines it can match; every other line is counted, never interpreted.
Timestamps: RFC3339 (with offset) is usable; the traditional `Mon DD HH:MM:SS` form carries NO year and NO zone and is therefore reported as such."""
from __future__ import annotations

import re
from typing import Optional

MAX_LINES = 200_000
RFC3339 = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:?\d{2}))\s+(\S+)\s+([A-Za-z0-9_.\-]+)(?:\[(\d+)\])?:\s(.*)$")
LEGACY = re.compile(r"^([A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s+(\S+)\s+([A-Za-z0-9_.\-]+)(?:\[(\d+)\])?:\s(.*)$")
IP = r"((?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]{2,39})"
FAILED = re.compile(r"^Failed (\S+) for (invalid user )?(\S+) from " + IP + r" port (\d+)")
ACCEPTED = re.compile(r"^Accepted (\S+) for (\S+) from " + IP + r" port (\d+)")
INVALID = re.compile(r"^Invalid user (\S+) from " + IP)
SUDO = re.compile(r"^\s*(\S+) : (?:.*?; )?USER=(\S+) ; COMMAND=(.*)$")
USERADD = re.compile(r"^new user: name=([^,\s]+)")


def parse(text: str) -> dict:
    events, other, nolines = [], 0, 0
    legacy = rfc = 0
    lines = text.splitlines()
    truncated = len(lines) > MAX_LINES
    for n, line in enumerate(lines[:MAX_LINES], 1):
        m = RFC3339.match(line)
        ts_kind = "rfc3339"
        if m:
            rfc += 1
        else:
            m = LEGACY.match(line)
            ts_kind = "legacy"
            if m:
                legacy += 1
        if not m:
            nolines += bool(line.strip())
            continue
        ts, host, prog, pid, msg = m.groups()
        base = {"line": n, "ts": ts, "ts_kind": ts_kind, "host": host[:100], "program": prog[:50], "pid": pid}
        e: Optional[dict] = None
        if prog.startswith("sshd"):
            if (f := FAILED.match(msg)):
                e = {"kind": "ssh_failed", "method": f.group(1), "user": f.group(3)[:64], "invalid_user": bool(f.group(2)), "ip": f.group(4), "port": int(f.group(5))}
            elif (a := ACCEPTED.match(msg)):
                e = {"kind": "ssh_accepted", "method": a.group(1), "user": a.group(2)[:64], "ip": a.group(3), "port": int(a.group(4))}
            elif (i := INVALID.match(msg)):
                e = {"kind": "ssh_invalid_user", "user": i.group(1)[:64], "ip": i.group(2)}
        elif prog == "sudo" and (s := SUDO.match(msg)):
            e = {"kind": "sudo", "user": s.group(1)[:64], "target_user": s.group(2)[:64], "command": s.group(3)[:200]}
        elif prog == "useradd" and (u := USERADD.match(msg)):
            e = {"kind": "user_created", "user": u.group(1)[:64]}
        if e is None:
            other += 1
            continue
        events.append({**base, **e})
    return {"lines": len(lines), "events": events, "unmatched_lines": nolines, "other_matched_lines": other, "rfc3339_lines": rfc, "legacy_lines": legacy,
            "truncated": truncated}
