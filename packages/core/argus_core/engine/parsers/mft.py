"""NTFS Master File Table ($MFT) as an extracted file (KAPE, FTK Imager, `icat`). PURE: bytes in, dicts out; bounds-checked, read-only.

Per record: the update-sequence fixup is applied and checked (a torn record is counted, not interpreted); the header (in use, directory,
sequence, base record); $STANDARD_INFORMATION times; every $FILE_NAME (Win32 name preferred over DOS); $DATA size and named data streams
(alternate data streams). A small resident `Zone.Identifier` stream is read as text (ZoneId, HostUrl/ReferrerUrl without query strings),
because that is where Windows records that a file came from the internet.

Paths are rebuilt from $FILE_NAME parent references. A parent whose sequence number no longer matches has been reused: such a path is
marked `<orphan>` instead of being attached to the wrong directory.

NOT handled (reported, never guessed): attribute lists spread over extension records ($ATTRIBUTE_LIST is noted, not followed), non-resident
attribute content (runs point into the volume, which an extracted $MFT does not contain), $LogFile/$UsnJrnl, slack space, and $I30 index entries.
A deleted record keeps whatever its last state was until reused: its times and name are as they were, not when it was deleted."""
from __future__ import annotations

import re
from typing import Optional

from .winutil import filetime, u

MAX_RECORDS = 300_000
NAMESPACE_PREF = {1: 0, 3: 0, 0: 1, 2: 2}           # Win32, Win32&DOS, POSIX, DOS
_ZONE = re.compile(r"^\s*(ZoneId|HostUrl|ReferrerUrl)\s*=\s*(.*?)\s*$", re.M | re.I)


def detect(head: bytes) -> bool:
    if len(head) < 0x40 or head[:4] != b"FILE":
        return False
    usa, cnt, first, used, alloc = u(head, 4, "<H"), u(head, 6, "<H"), u(head, 0x14, "<H"), u(head, 0x18, "<I"), u(head, 0x1C, "<I")
    return alloc in (1024, 4096) and 0x28 <= usa < 0x60 and cnt == alloc // 512 + 1 and 0x30 <= first < 0x100 and first < used <= alloc


def _fixup(rec: bytearray) -> bool:
    usa, cnt = u(rec, 4, "<H"), u(rec, 6, "<H")
    if usa + 2 * cnt > len(rec) or cnt < 2:
        return False
    usn = rec[usa:usa + 2]
    for i in range(1, cnt):
        end = i * 512
        if end > len(rec):
            return False
        if rec[end - 2:end] != usn:
            return False
        rec[end - 2:end] = rec[usa + 2 * i:usa + 2 * i + 2]
    return True


def _strip(url: str) -> str:
    return url.split("?", 1)[0].split("#", 1)[0][:300]


def _record(rec: bytes, num: int) -> dict:
    flags, seq, first, used = u(rec, 0x16, "<H"), u(rec, 0x10, "<H"), u(rec, 0x14, "<H"), u(rec, 0x18, "<I")
    base = u(rec, 0x20, "<Q") & 0xFFFFFFFFFFFF
    out = {"record": num, "seq": seq, "in_use": bool(flags & 1), "is_dir": bool(flags & 2), "base_record": base, "si": None, "names": [], "size": None,
           "streams": [], "zone": None, "attribute_list": False}
    pos, guard = first, 0
    while pos + 16 <= min(used, len(rec)) and guard < 64:
        guard += 1
        typ = u(rec, pos, "<I")
        if typ == 0xFFFFFFFF:
            break
        ln = u(rec, pos + 4, "<I")
        if ln < 16 or pos + ln > len(rec):
            raise ValueError("attribute runs past the record")
        nonres, nlen, noff = rec[pos + 8], rec[pos + 9], u(rec, pos + 10, "<H")
        aname = rec[pos + noff:pos + noff + 2 * nlen].decode("utf-16-le", "replace") if nlen else ""
        content = b""
        if not nonres:
            csize, coff = u(rec, pos + 0x10, "<I"), u(rec, pos + 0x14, "<H")
            if pos + coff + csize > pos + ln:
                raise ValueError("resident content runs past its attribute")
            content = rec[pos + coff:pos + coff + csize]
        if typ == 0x10 and len(content) >= 32:
            c, m, mm, a = (u(content, i * 8, "<Q") for i in range(4))
            out["si"] = {"created": filetime(c), "modified": filetime(m), "mft_modified": filetime(mm), "accessed": filetime(a),
                         "raw": [c, m, mm, a]}
        elif typ == 0x20:
            out["attribute_list"] = True
        elif typ == 0x30 and len(content) >= 66:
            parent = u(content, 0, "<Q")
            n = content[64]
            name = content[66:66 + 2 * n].decode("utf-16-le", "replace")
            c, m, mm, a = (u(content, 8 + i * 8, "<Q") for i in range(4))
            out["names"].append({"name": "".join(ch if ch.isprintable() else "?" for ch in name), "namespace": content[65],
                                 "parent": parent & 0xFFFFFFFFFFFF, "parent_seq": parent >> 48, "created": filetime(c), "modified": filetime(m),
                                 "mft_modified": filetime(mm), "accessed": filetime(a), "raw": [c, m, mm, a]})
        elif typ == 0x80:
            size = u(rec, pos + 0x30, "<Q") if nonres and ln >= 0x38 else len(content)
            if aname:
                out["streams"].append({"name": aname[:120], "size": size, "resident": not nonres})
                if aname.lower() == "zone.identifier" and not nonres and len(content) <= 4096:
                    txt = content.decode("utf-8", "replace")
                    kv = {k.lower(): v for k, v in _ZONE.findall(txt)}
                    out["zone"] = {"zone_id": int(kv["zoneid"]) if kv.get("zoneid", "").strip().isdigit() else None,
                                   "host_url": _strip(kv.get("hosturl", "")), "referrer_url": _strip(kv.get("referrerurl", ""))}
            else:
                out["size"] = size
        pos += ln
    return out


def parse(data: bytes) -> dict:
    if not detect(data[:1024]):
        raise ValueError("not an NTFS $MFT (no FILE record header at offset 0)")
    rsize = u(data, 0x1C, "<I")
    total = len(data) // rsize
    truncated = total > MAX_RECORDS
    recs: dict = {}
    torn = empty = bad = 0
    for i in range(min(total, MAX_RECORDS)):
        raw = data[i * rsize:(i + 1) * rsize]
        if raw[:4] != b"FILE":
            empty += 1                                    # never-used slots are zeroed; 'BAAD' marks a record NTFS itself found corrupt
            continue
        rec = bytearray(raw)
        if not _fixup(rec):
            torn += 1
            continue
        try:
            recs[i] = _record(bytes(rec), i)
        except ValueError:
            bad += 1
    names = {}
    for n, r in recs.items():
        if r["names"] and not r["base_record"]:
            names[n] = min(r["names"], key=lambda x: NAMESPACE_PREF.get(x["namespace"], 3))

    def path(n: int) -> str:
        parts, cur, seen = [], n, set()
        while True:
            fn = names.get(cur)
            if fn is None:
                return "<orphan>\\" + "\\".join(reversed(parts)) if parts else "<orphan>"
            if cur == 5:                                  # record 5 is the root directory
                return "\\" + "\\".join(reversed(parts))
            parts.append(fn["name"])
            par = fn["parent"]
            if par in seen or len(parts) > 255:
                return "<loop>\\" + "\\".join(reversed(parts))
            seen.add(par)
            pr = recs.get(par)
            if pr is None or (fn["parent_seq"] and pr["seq"] != fn["parent_seq"]):
                return "<orphan>\\" + "\\".join(reversed(parts))
            cur = par

    files = []
    for n, r in sorted(recs.items()):
        if r["base_record"] or n not in names:
            continue
        fn = names[n]
        files.append({"record": n, "seq": r["seq"], "in_use": r["in_use"], "is_dir": r["is_dir"], "name": fn["name"], "path": path(n),
                      "size": r["size"], "si": r["si"], "fn": {k: fn[k] for k in ("created", "modified", "mft_modified", "accessed", "raw")},
                      "streams": r["streams"], "zone": r["zone"], "attribute_list": r["attribute_list"]})
    return {"record_size": rsize, "records": min(total, MAX_RECORDS), "records_total": total, "parsed": len(recs), "torn": torn, "unused": empty,
            "malformed": bad, "truncated": truncated, "files": files}


def zero_fraction(raw: Optional[list]) -> bool:
    """All four FILETIMEs set with no sub-second part: typical of tools that set times with second precision."""
    return bool(raw) and all(v and v % 10_000_000 == 0 for v in raw)


EXEC_EXT = (".exe", ".dll", ".scr", ".com", ".pif", ".sys", ".ps1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".lnk", ".msi", ".jar")
CAPS = {"timestomp": 100, "subsecond": 100, "deleted": 150, "zone": 100, "streams": 50}


def is_executable(name: str) -> bool:
    return name.lower().endswith(EXEC_EXT)


def _compact(f: dict) -> dict:
    si = f["si"] or {}
    return {"record": f["record"], "seq": f["seq"], "in_use": f["in_use"], "path": f["path"][:300], "name": f["name"][:120], "size": f["size"],
            "si_created": si.get("created"), "si_modified": si.get("modified"), "si_mft_modified": si.get("mft_modified"),
            "fn_created": f["fn"]["created"], "fn_modified": f["fn"]["modified"], "zone": f["zone"],
            "streams": [s for s in f["streams"] if s["name"].lower() != "zone.identifier"][:5]}


def summarize(p: dict) -> dict:
    """Bounded tool output: counts plus the records the rules look at. Every list is capped and its full count reported, so a cut is never silent."""
    files = [f for f in p["files"] if not f["is_dir"]]
    sel: dict = {k: [] for k in CAPS}
    for f in files:
        si, fnr = (f["si"] or {}).get("raw"), f["fn"]["raw"]
        if si and si[0] and fnr[0] and si[0] + 10_000_000 < fnr[0]:
            sel["timestomp"].append(f)
        if zero_fraction(si) and not zero_fraction(fnr):
            sel["subsecond"].append(f)
        if not f["in_use"]:
            sel["deleted"].append(f)
        if f["zone"] is not None:
            sel["zone"].append(f)
        if any(s["name"].lower() != "zone.identifier" for s in f["streams"]):
            sel["streams"].append(f)
    sel["deleted"].sort(key=lambda f: (not is_executable(f["name"]), f["record"]))     # executables first, so a cap drops the least relevant
    sel["zone"].sort(key=lambda f: (not is_executable(f["name"]), -((f["zone"] or {}).get("zone_id") or 0), f["record"]))
    out = {k: v for k, v in p.items() if k != "files"}
    out["files"] = len(files)
    out["directories"] = sum(1 for f in p["files"] if f["is_dir"])
    out["deleted_files"] = len(sel["deleted"])
    out["counts"] = {k: len(v) for k, v in sel.items()}
    out["selected"] = {k: [_compact(f) for f in v[:CAPS[k]]] for k, v in sel.items()}
    out["capped"] = sorted(k for k, v in sel.items() if len(v) > CAPS[k])
    return out
