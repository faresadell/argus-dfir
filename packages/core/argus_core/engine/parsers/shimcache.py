"""Application Compatibility Cache ("ShimCache") from a SYSTEM hive: the AppCompatCache value of each control set. PURE: hive in, dicts out.

Formats (written from the publicly documented layouts):
  win10        header size 0x30 or 0x34; entries signed '10ts': path, FILETIME, data
  win8         header size 0x80; entries signed '00ts' (8.0) or '10ts' (8.1): path, [package,] insertion flags, shim flags, FILETIME, data
  win7_x64     magic 0xBADC0FEE, 128-byte header, 48-byte entries pointing into the value
  win7_x86     magic 0xBADC0FEE, 128-byte header, 32-byte entries
Older layouts (XP, Vista/2008) are reported as unsupported, never guessed.

What an entry shows, and what it does NOT:
  * the path was seen by the compatibility infrastructure (the file existed on that system);
  * the FILETIME is the FILE's last-modified time ($STANDARD_INFORMATION) when it was cached, NOT a run time;
  * on Windows 10/11 there is no execution indicator at all. On 7/8 an insertion flag is kept as recorded; it is not proof of execution.
  * the cache is written to the registry at shutdown: entries since the last shutdown are absent from a hive copied off a live system.
Position 0 is the most recently inserted or updated entry."""
from __future__ import annotations

import struct
from typing import Optional

from .winutil import filetime

MAX_ENTRIES = 10_000


def _path(raw: bytes) -> str:
    s = raw.decode("utf-16-le", "replace").rstrip("\x00")
    s = "".join(c if c.isprintable() else "?" for c in s)
    return s[4:] if s.startswith("\\??\\") else s


def _win10(b: bytes, start: int) -> tuple:
    out, pos = [], start
    while pos + 12 <= len(b) and len(out) < MAX_ENTRIES:
        if b[pos:pos + 4] != b"10ts":
            return out, f"unexpected entry signature at offset {pos}"
        (size,) = struct.unpack_from("<I", b, pos + 8)
        body = b[pos + 12:pos + 12 + size]
        if len(body) < size or size < 14:
            return out, f"entry at offset {pos} runs past the value"
        (plen,) = struct.unpack_from("<H", body, 0)
        if 2 + plen + 12 > len(body):
            return out, f"entry at offset {pos} has an implausible path size"
        path = _path(body[2:2 + plen])
        (ft,) = struct.unpack_from("<Q", body, 2 + plen)
        (dlen,) = struct.unpack_from("<I", body, 10 + plen)
        out.append({"position": len(out), "path": path, "last_modified": filetime(ft) if ft else None, "data_size": dlen, "insert_flags": None})
        pos += 12 + size
    return out, None


def _win8(b: bytes, sig81: bool) -> tuple:
    out, pos = [], 128
    while pos + 12 <= len(b) and len(out) < MAX_ENTRIES:
        if b[pos:pos + 4] not in (b"00ts", b"10ts"):
            return out, f"unexpected entry signature at offset {pos}"
        (size,) = struct.unpack_from("<I", b, pos + 8)
        body = b[pos + 12:pos + 12 + size]
        if len(body) < size:
            return out, f"entry at offset {pos} runs past the value"
        try:
            (plen,) = struct.unpack_from("<H", body, 0)
            o = 2 + plen
            path = _path(body[2:o])
            if b[pos:pos + 4] == b"10ts":                       # 8.1: package name follows the path
                (pk,) = struct.unpack_from("<H", body, o)
                o += 2 + pk
            ins, _shim, ft = struct.unpack_from("<IIQ", body, o)
        except struct.error:
            return out, f"entry at offset {pos} is truncated"
        out.append({"position": len(out), "path": path, "last_modified": filetime(ft) if ft else None, "data_size": None, "insert_flags": ins})
        pos += 12 + size
    return out, None


def _win7(b: bytes) -> tuple:
    (count,) = struct.unpack_from("<I", b, 4)
    if count > MAX_ENTRIES:
        return [], "implausible entry count"
    # x64 entries are 48 bytes, x86 entries 32: decide by whether the first path offset lands inside the value with both layouts
    for size, fmt, arch in ((48, "<HHIQQIIQQ", "x64"), (32, "<HHIQIIII", "x86")):
        ok, out = True, []
        for i in range(count):
            at = 128 + i * size
            if at + size > len(b):
                ok = False
                break
            f = struct.unpack_from(fmt, b, at)
            ln = f[0]
            poff, ft, ins = (f[3], f[4], f[5]) if arch == "x64" else (f[2], f[3], f[4])
            if poff + ln > len(b) or poff < 128 + count * size or ln % 2:
                ok = False
                break
            out.append({"position": i, "path": _path(b[poff:poff + ln]), "last_modified": filetime(ft) if ft else None, "data_size": None, "insert_flags": ins})
        if ok:
            return out, None, arch
    return [], "entry table does not fit the value in either the x64 or the x86 layout", None


def parse_value(b: bytes) -> dict:
    """{format, entries, error}. format is None when the layout is not one listed above."""
    if len(b) < 8:
        return {"format": None, "entries": [], "error": "value too short"}
    (h,) = struct.unpack_from("<I", b, 0)
    if h in (0x30, 0x34) and b[h:h + 4] == b"10ts":
        e, err = _win10(b, h)
        return {"format": "win10", "entries": e, "error": err}
    if h == 0x80 and b[128:132] in (b"00ts", b"10ts"):
        e, err = _win8(b, b[128:132] == b"10ts")
        return {"format": "win8", "entries": e, "error": err}
    if h == 0xBADC0FEE:
        e, err, arch = _win7(b)
        return {"format": f"win7_{arch}" if arch else "win7", "entries": e, "error": err}
    if h in (0xDEADBEEF, 0xBADC0FFE):
        return {"format": None, "entries": [], "error": "Windows XP / Vista / 2008 layout: not supported"}
    return {"format": None, "entries": [], "error": f"unrecognised AppCompatCache header 0x{h:08x}"}


def from_hive(h) -> Optional[dict]:
    """AppCompatCache of every ControlSetNNN in a SYSTEM hive, current control set first. None when the hive has no such value."""
    sel = h.find("Select")
    current: Optional[int] = None
    if sel is not None:
        raw = h.raw_value(sel, "Current", limit=16)
        if raw and len(raw) >= 4:
            current = int.from_bytes(raw[:4], "little")
    sets = []
    for k in h.children(h.root()):
        nm = k["name"]
        if nm.lower().startswith("controlset") and nm[10:].isdigit():
            sets.append((int(nm[10:]), k))
    sets.sort(key=lambda t: (t[0] != current, t[0]))
    out = []
    for n, k in sets:
        ac = h.find("Control\\Session Manager\\AppCompatCache", k)
        if ac is None:
            continue
        raw = h.raw_value(ac, "AppCompatCache")
        if raw is None:
            continue
        p = parse_value(raw)
        out.append({"control_set": n, "current": n == current, "key_last_written": ac["last_written"], "value_size": len(raw), **p})
    return {"current_control_set": current, "sets": out} if out else None
