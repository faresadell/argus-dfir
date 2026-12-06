"""ARGUS network-connections snapshot (`argus.network_connections/1`, written by the reference endpoint agent from Linux /proc/net and the
socket links under /proc/<pid>/fd). PURE: text in, dicts out. Every field is type-checked; records that do not fit are counted, not repaired.

Derived per socket (facts, not verdicts): whether the remote address is external (netlogs.is_public: outside private, CGNAT, loopback,
link-local, multicast and reserved ranges), whether the listener is bound to every interface, and the owner's executable flags shared with
the process list (deleted, memfd, world-writable)."""
from __future__ import annotations

import ipaddress
import json
from typing import Optional

from .linuxart import WRITABLE
from .netlogs import is_public
from .proclist import SHELLS

FORMAT = "argus.network_connections/1"
MAX_CONNS = 50_000
PROTOS = ("tcp", "tcp6", "udp", "udp6")


def detect(head: bytes) -> bool:
    return head.lstrip()[:48].replace(b" ", b"").startswith(b'{"format":"' + FORMAT.encode())


def _ip(v) -> Optional[str]:
    try:
        return str(ipaddress.ip_address(v)) if isinstance(v, str) else None
    except ValueError:
        return None


def _port(v) -> Optional[int]:
    return v if isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= 65535 else None


def parse(text: str) -> dict:
    try:
        d = json.loads(text)
    except ValueError as e:
        raise ValueError(f"network snapshot is not valid JSON: {str(e)[:120]}")
    if not isinstance(d, dict) or d.get("format") != FORMAT or not isinstance(d.get("connections"), list):
        raise ValueError(f"not an {FORMAT} snapshot")
    out, bad = [], 0
    for c in d["connections"][:MAX_CONNS]:
        if not isinstance(c, dict) or c.get("proto") not in PROTOS:
            bad += 1
            continue
        la, ra, lp, rp = _ip(c.get("local_ip")), _ip(c.get("remote_ip")), _port(c.get("local_port")), _port(c.get("remote_port"))
        if None in (la, ra, lp, rp):
            bad += 1
            continue
        p = c.get("process") if isinstance(c.get("process"), dict) else None
        exe = p.get("exe")[:1024] if p and isinstance(p.get("exe"), str) else None
        name = p.get("name")[:64] if p and isinstance(p.get("name"), str) else None
        base = (exe or "").removesuffix(" (deleted)").rsplit("/", 1)[-1] or name or ""
        state = str(c.get("state") or "")[:16]
        out.append({"proto": c["proto"], "local_ip": la, "local_port": lp, "remote_ip": ra, "remote_port": rp, "state": state,
                    "uid": c.get("uid") if isinstance(c.get("uid"), int) else None,
                    "pid": p.get("pid") if p and isinstance(p.get("pid"), int) else None, "name": name, "exe": exe, "base": base[:64],
                    "external": rp != 0 and is_public(ra), "listen_all": state in ("LISTEN", "UNCONN") and la in ("0.0.0.0", "::"),
                    "shell": base in SHELLS, "deleted_exe": bool(exe and exe.endswith(" (deleted)")),
                    "memfd_exe": bool(exe and exe.startswith("/memfd:")), "writable_exe": bool(exe and exe.startswith(WRITABLE))})
    return {"format": "network_connections", "host": d.get("host")[:255] if isinstance(d.get("host"), str) else None,
            "taken_at": d.get("taken_at") if isinstance(d.get("taken_at"), str) else None, "euid": d.get("euid") if isinstance(d.get("euid"), int) else None,
            "truncated": d.get("truncated") is True or len(d["connections"]) > MAX_CONNS, "unowned": sum(1 for c in out if c["pid"] is None),
            "malformed": bad, "entries": out, "unmatched_lines": bad}
