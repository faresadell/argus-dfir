"""Linux login records: utmp / wtmp / btmp files (glibc `struct utmp`, 384 bytes per record on x86-64 and aarch64). PURE: bytes in, dicts out.

Per record: type, PID, terminal line, user, remote host, session, time (seconds + microseconds, UTC), and the IPv4/IPv6 address. The file name
is not known (classification is by content), so what a file is follows from what it holds: wtmp keeps logins, logouts and boots; btmp keeps
failed logins (LOGIN_PROCESS records written by the authentication stack); utmp is the current-sessions table.

Signs of editing are reported as facts, not verdicts:
  zeroed_runs     all-zero records between valid ones (tools that "zap" entries overwrite them with zeros)
  time_reversals  a record more than an hour older than the one before it, other than across a recorded clock change (NEW_TIME/OLD_TIME)
Records whose structure does not fit are counted and skipped."""
from __future__ import annotations

import ipaddress
import struct
from datetime import datetime, timezone

RECORD = 384
MAX_RECORDS = 200_000
TYPES = {0: "EMPTY", 1: "RUN_LVL", 2: "BOOT_TIME", 3: "NEW_TIME", 4: "OLD_TIME", 5: "INIT_PROCESS", 6: "LOGIN_PROCESS", 7: "USER_PROCESS",
         8: "DEAD_PROCESS", 9: "ACCOUNTING"}
_FMT = "<hxxi32s4s32s256shhiii16s20x"
_EARLIEST, _LATEST = 315532800, 7258118400                       # 1980-01-01 .. 2200-01-01


def _s(b: bytes) -> str:
    t = b.split(b"\0", 1)[0].decode("utf-8", "replace")
    return "".join(c if c.isprintable() else "?" for c in t)


def _one(b: bytes):
    typ, pid, line, uid_, user, host, _term, _exit, session, sec, usec, addr = struct.unpack(_FMT, b)
    if typ not in TYPES or not (_EARLIEST <= sec < _LATEST) or not 0 <= usec < 1_000_000:
        return None
    ip = None
    if addr[4:] == b"\0" * 12 and addr[:4] != b"\0" * 4:
        ip = str(ipaddress.IPv4Address(addr[:4]))
    elif addr != b"\0" * 16:
        ip = str(ipaddress.IPv6Address(addr))
    t = datetime.fromtimestamp(sec, timezone.utc).replace(microsecond=usec)
    return {"type": TYPES[typ], "pid": pid, "line": _s(line)[:32], "id": _s(uid_)[:4], "user": _s(user)[:32], "host": _s(host)[:256],
            "session": session, "time": t.strftime("%Y-%m-%dT%H:%M:%S.%fZ"), "epoch": sec, "ip": ip}


def detect(head: bytes, size: int) -> bool:
    if size < RECORD or size % RECORD or len(head) < RECORD:
        return False
    r = _one(head[:RECORD])
    return r is not None and r["type"] != "EMPTY" and (bool(r["user"]) or bool(r["line"]) or r["type"] in ("BOOT_TIME", "RUN_LVL"))


def parse(data: bytes) -> dict:
    if len(data) < RECORD:
        raise ValueError("shorter than one login record")
    n = min(len(data) // RECORD, MAX_RECORDS)
    recs, bad, zero_idx = [], 0, []
    for i in range(n):
        b = data[i * RECORD:(i + 1) * RECORD]
        if b == b"\0" * RECORD:
            zero_idx.append(i)
            continue
        r = _one(b)
        if r is None:
            bad += 1
            continue
        r["index"] = i
        recs.append(r)
    if not recs:
        raise ValueError("no valid login record")
    first, last = recs[0]["index"], recs[-1]["index"]
    zeroed = [i for i in zero_idx if first < i < last]               # zeros between valid records, not trailing preallocation
    runs, start = [], None
    for k, i in enumerate(zeroed):
        if start is None:
            start = i
        if k + 1 == len(zeroed) or zeroed[k + 1] != i + 1:
            runs.append({"from_index": start, "to_index": i, "records": i - start + 1})
            start = None
    reversals, prev = [], None
    for r in recs:
        if prev is not None and r["epoch"] < prev["epoch"] - 3600 and prev["type"] not in ("NEW_TIME", "OLD_TIME") and r["type"] not in ("NEW_TIME", "OLD_TIME"):
            reversals.append({"index": r["index"], "time": r["time"], "previous_time": prev["time"], "seconds_back": prev["epoch"] - r["epoch"]})
        prev = r
    kinds: dict = {}
    for r in recs:
        kinds[r["type"]] = kinds.get(r["type"], 0) + 1
    return {"format": "utmp", "records": recs, "by_type": kinds, "malformed": bad, "zeroed_runs": runs[:100], "zeroed_records": len(zeroed),
            "time_reversals": reversals[:100], "truncated": len(data) // RECORD > MAX_RECORDS, "trailing_bytes": len(data) % RECORD,
            "entries": recs, "unmatched_lines": bad}
