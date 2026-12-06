"""NTFS change journal ($Extend\\$UsnJrnl:$J) as an extracted file. PURE: bytes in, dicts out; bounds-checked, read-only.

Reads USN_RECORD_V2 and V3 (the layouts Windows writes for file changes): file and parent reference, USN, FILETIME, reason flags, attributes,
name. V4 records (range tracking, no name) are counted and skipped. Zero runs (the sparse, already-purged part of the journal, and page
padding) are skipped 8 bytes at a time; anything else that is not a valid record is counted and skipped, never interpreted.

What a record shows: a change of that reason to a file of that NAME in the directory with that parent reference, at that time. It does NOT
give a full path (that needs the $MFT of the same volume, at the same time) or the content. The journal is circular: it keeps days to weeks
on a busy system, and older changes are gone."""
from __future__ import annotations

import re
import struct

from .mft import is_executable
from .winutil import filetime

MAX_RECORDS = 1_000_000
_NONZERO = re.compile(rb"[^\x00]")
REASONS = ((0x1, "DATA_OVERWRITE"), (0x2, "DATA_EXTEND"), (0x4, "DATA_TRUNCATION"), (0x10, "NAMED_DATA_OVERWRITE"), (0x20, "NAMED_DATA_EXTEND"),
           (0x40, "NAMED_DATA_TRUNCATION"), (0x100, "FILE_CREATE"), (0x200, "FILE_DELETE"), (0x400, "EA_CHANGE"), (0x800, "SECURITY_CHANGE"),
           (0x1000, "RENAME_OLD_NAME"), (0x2000, "RENAME_NEW_NAME"), (0x4000, "INDEXABLE_CHANGE"), (0x8000, "BASIC_INFO_CHANGE"),
           (0x10000, "HARD_LINK_CHANGE"), (0x20000, "COMPRESSION_CHANGE"), (0x40000, "ENCRYPTION_CHANGE"), (0x80000, "OBJECT_ID_CHANGE"),
           (0x100000, "REPARSE_POINT_CHANGE"), (0x200000, "STREAM_CHANGE"), (0x400000, "TRANSACTED_CHANGE"), (0x800000, "INTEGRITY_CHANGE"),
           (0x80000000, "CLOSE"))
CREATE, DELETE, RENAME_OLD, RENAME_NEW, BASIC_INFO = 0x100, 0x200, 0x1000, 0x2000, 0x8000
COMMON_EXT = {"tmp", "log", "etl", "db", "dat", "json", "xml", "txt", "ini", "bak", "old", "new", "partial", "crdownload", "lock", "pf", "evtx",
              "jfm", "chk", "cab", "pri", "mui", "dll", "exe"}
BURST_WINDOW_S = 300
RENAME_BURST_MIN = 100
DELETE_BURST_MIN = 500


def reasons(mask: int) -> list:
    return [n for b, n in REASONS if mask & b]


def _rec(b: bytes, pos: int):
    """(record dict | None, length) at pos, or (None, 0) when the bytes there are not a valid V2/V3/V4 record."""
    if pos + 60 > len(b):
        return None, 0
    ln, major, minor = struct.unpack_from("<IHH", b, pos)
    if ln < 60 or ln % 8 or ln > 4096 or pos + ln > len(b) or minor != 0:
        return None, 0
    if major == 4:
        return None, ln                                             # range-tracking record: no name, counted by the caller
    if major == 2:
        frn, par, usn, ts, reason, _src, _sec, attrs, nlen, noff = struct.unpack_from("<QQqqIIIIHH", b, pos + 8)
        fr, pr, need = frn & 0xFFFFFFFFFFFF, par & 0xFFFFFFFFFFFF, 60
    elif major == 3:
        if pos + 76 > len(b):
            return None, 0
        frn = int.from_bytes(b[pos + 8:pos + 24], "little")
        par = int.from_bytes(b[pos + 24:pos + 40], "little")
        usn, ts, reason, _src, _sec, attrs, nlen, noff = struct.unpack_from("<qqIIIIHH", b, pos + 40)
        fr, pr, need = frn & 0xFFFFFFFFFFFF, par & 0xFFFFFFFFFFFF, 76
    else:
        return None, 0
    if noff < need or nlen % 2 or noff + nlen > ln or usn < 0 or not reason:
        return None, 0
    when = filetime(ts)
    if when is None:
        return None, 0
    name = b[pos + noff:pos + noff + nlen].decode("utf-16-le", "replace")
    return {"usn": usn, "time": when, "raw_time": ts, "record": fr, "parent": pr, "reason": reason, "attributes": attrs,
            "name": "".join(c if c.isprintable() else "?" for c in name)[:255], "version": major}, ln


def detect(head: bytes) -> bool:
    """A non-sparse export starts with a record. A $J that still holds its sparse zero region cannot be recognised by its first bytes."""
    r, _ = _rec(head, 0)
    return r is not None


def parse(data: bytes) -> dict:
    recs, bad, v4, zeros, pos = [], 0, 0, 0, 0
    n = len(data)
    while pos + 8 <= n and len(recs) < MAX_RECORDS:
        if data[pos:pos + 8] == b"\0" * 8:                       # zero run: sparse region or page padding
            m = _NONZERO.search(data, pos)
            nxt = n if m is None else max(pos + 8, m.start() // 8 * 8)
            zeros += nxt - pos
            pos = nxt
            continue
        r, ln = _rec(data, pos)
        if ln == 0:
            bad += 1
            pos += 8
            continue
        if r is None:
            v4 += 1
        else:
            recs.append(r)
        pos += ln
    if not recs and not v4:
        raise ValueError("no USN change-journal record found in the part read" + (" (only zeros: the journal's sparse region; export $J without it)" if zeros >= n - 8 else ""))
    return {"records": recs, "v4_records": v4, "unparsed_8byte_units": bad, "zero_bytes": zeros, "truncated": len(recs) >= MAX_RECORDS}


def summarize(p: dict) -> dict:
    """Bounded tool output: counts by reason, the records the rules look at (capped, with full counts), bursts."""
    recs = p["records"]
    by_reason: dict = {}
    for r in recs:
        for name in reasons(r["reason"]):
            by_reason[name] = by_reason.get(name, 0) + 1
    exe_del = [r for r in recs if r["reason"] & DELETE and is_executable(r["name"])]
    exe_new = [r for r in recs if r["reason"] & CREATE and is_executable(r["name"])]
    renames_to_exe = [r for r in recs if r["reason"] & RENAME_NEW and is_executable(r["name"])]
    # bursts: per fixed window, renames to one uncommon new extension, and deletions
    win: dict = {}
    for r in recs:
        b = r["raw_time"] // (BURST_WINDOW_S * 10_000_000)
        if r["reason"] & RENAME_NEW and "." in r["name"]:
            ext = r["name"].rsplit(".", 1)[1].lower()[:20]
            if ext and ext not in COMMON_EXT:
                win.setdefault(("rename", b, ext), []).append(r)
        if r["reason"] & DELETE and r["reason"] & 0x80000000:      # count a deletion once, on its CLOSE record
            win.setdefault(("delete", b, ""), []).append(r)
    bursts = []
    for (kind, _b, ext), lst in win.items():
        if (kind == "rename" and len(lst) >= RENAME_BURST_MIN) or (kind == "delete" and len(lst) >= DELETE_BURST_MIN):
            bursts.append({"kind": kind, "extension": ext or None, "count": len(lst), "first": min(x["time"] for x in lst),
                           "last": max(x["time"] for x in lst), "first_usn": min(x["usn"] for x in lst), "examples": sorted({x["name"] for x in lst})[:5]})
    slim = lambda r: {k: r[k] for k in ("usn", "time", "record", "parent", "name", "version")} | {"reasons": reasons(r["reason"])}  # noqa: E731
    sel = {"executable_deleted": exe_del, "executable_created": exe_new, "renamed_to_executable": renames_to_exe}
    times = [r["time"] for r in recs]
    return {"records": len(recs), "v4_records": p["v4_records"], "unparsed_8byte_units": p["unparsed_8byte_units"], "zero_bytes": p["zero_bytes"],
            "truncated": p["truncated"], "first_time": min(times) if times else None, "last_time": max(times) if times else None,
            "first_usn": recs[0]["usn"] if recs else None, "last_usn": recs[-1]["usn"] if recs else None, "by_reason": by_reason,
            "counts": {k: len(v) for k, v in sel.items()}, "selected": {k: [slim(r) for r in _dedupe(v)[:200]] for k, v in sel.items()},
            "bursts": sorted(bursts, key=lambda x: x["first"])[:50]}


def _dedupe(lst: list) -> list:
    """One entry per (file record, name, reason group): a file change produces several journal records (open, write, CLOSE)."""
    seen, out = set(), []
    for r in lst:
        k = (r["record"], r["name"].lower(), bool(r["reason"] & DELETE), bool(r["reason"] & CREATE))
        if k not in seen:
            seen.add(k)
            out.append(r)
    return out
