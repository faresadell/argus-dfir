"""ShellBags: the folders a user's Explorer windows have shown, kept as shell item lists under BagMRU in UsrClass.dat (Vista and later) or
NTUSER.DAT. PURE over an opened hive: read-only, bounded.

Shell items are decoded per libyal libfwsi "Windows Shell Item format": root folder (0x1F, a shell folder GUID), volume (0x20-0x2F, a drive
name such as C:\\), file entry (0x30-0x3F: size, attributes, FAT modification time, primary name; with the 0xBEEF0004 extension block:
FAT creation and access times, NTFS file reference from version 7, long name), network location (0x40-0x4F: UNC path or network name).
Any other item is reported by its class byte, never guessed. The FAT times are what the format documentation calls UTC, at two-second
resolution, and describe the FOLDER at the time the item was recorded, not when the user opened it.

What a ShellBag shows: that the folder was shown in Explorer (or a common file dialog) for this user. The key last-write times say when
each BagMRU key last changed; which child that change was for is not recorded by the key itself and is not inferred here."""
from __future__ import annotations

import struct
import uuid
from datetime import datetime, timezone
from typing import Optional

MAX_ENTRIES = 20_000
MAX_DEPTH = 64
ROOTS = ("Local Settings\\Software\\Microsoft\\Windows\\Shell\\BagMRU", "Software\\Microsoft\\Windows\\Shell\\BagMRU",
         "Software\\Microsoft\\Windows\\ShellNoRoam\\BagMRU")
FOLDERS = {"20d04fe0-3aea-1069-a2d8-08002b30309d": "My Computer", "208d2c60-3aea-1069-a2d7-08002b30309d": "Network",
           "645ff040-5081-101b-9f08-00aa002f954e": "Recycle Bin", "59031a47-3f72-44a7-89c5-5595fe6b30ee": "User files",
           "031e4825-7b94-4dc3-b131-e946b44c8dd5": "Libraries", "21ec2020-3aea-1069-a2dd-08002b30309d": "Control Panel",
           "450d8fba-ad25-11d0-98a8-0800361b1103": "My Documents", "f02c1a0d-be21-4350-88b0-7367fc96ef3c": "Network",
           "679f85cb-0220-4080-b29b-5540cc05aab6": "Quick access", "b4bfcc3a-db2c-424c-b029-7fe99a87c641": "Desktop",
           "374de290-123f-4565-9164-39c4925e467b": "Downloads", "088e3905-0323-4b02-9826-5d99428e115f": "Downloads"}


def fat_time(v: int) -> Optional[str]:
    """FAT date (low 16 bits) and time (high 16 bits) to ISO 8601, or None when unset or invalid."""
    d, t = v & 0xFFFF, v >> 16
    if not d:
        return None
    try:
        x = datetime(1980 + (d >> 9), (d >> 5) & 15, d & 31, t >> 11, (t >> 5) & 63, (t & 31) * 2, tzinfo=timezone.utc)
    except ValueError:
        return None
    return x.strftime("%Y-%m-%dT%H:%M:%SZ")


def _clean(s: str, n: int = 512) -> str:
    return "".join(c if c.isprintable() else "?" for c in s)[:n]


def _cstr(b: bytes, pos: int, unicode: bool) -> tuple:
    if unicode:
        end = pos
        while end + 1 < len(b) and b[end:end + 2] != b"\0\0":
            end += 2
        return b[pos:end].decode("utf-16-le", "replace"), end + 2
    end = b.find(b"\0", pos)
    end = len(b) if end < 0 else end
    return b[pos:end].decode("cp1252", "replace"), end + 1


def _beef0004(b: bytes, start: int) -> Optional[dict]:
    """The file entry extension block, searched for after the primary name (its position depends on the name's padding)."""
    at = b.find(b"\x04\x00\xef\xbe", start)
    if at < 4:
        return None
    e = at - 4
    size, ver = struct.unpack_from("<HH", b, e)
    if size < 20 or e + size > len(b):
        return None
    out = {"version": ver, "created": fat_time(struct.unpack_from("<I", b, e + 8)[0]), "accessed": fat_time(struct.unpack_from("<I", b, e + 12)[0]),
           "mft_entry": None, "mft_sequence": None, "long_name": None}
    if ver >= 7 and size >= 28:
        ref = int.from_bytes(b[e + 20:e + 28], "little")
        out["mft_entry"], out["mft_sequence"] = ref & 0xFFFFFFFFFFFF, ref >> 48
    name_at = {3: 20, 7: 38, 8: 42}.get(ver, 46 if ver >= 9 else None)
    if name_at is not None and e + name_at < e + size:
        name, _ = _cstr(b[:e + size], e + name_at, True)
        out["long_name"] = _clean(name) or None
    return out


def item(b: bytes) -> dict:
    """One shell item (its 2-byte size included). Unknown classes come back as kind 'other' with the class byte."""
    if len(b) < 3:
        raise ValueError("shell item shorter than its header")
    cls = b[2]
    if cls == 0x1F and len(b) >= 20:
        g = str(uuid.UUID(bytes_le=b[4:20]))
        return {"kind": "root", "class": cls, "guid": g, "name": FOLDERS.get(g, "{" + g + "}")}
    t = cls & 0x70
    if t == 0x20:
        if cls & 1 and len(b) >= 4:
            name, _ = _cstr(b[:23], 3, False)
            return {"kind": "volume", "class": cls, "name": _clean(name, 20).rstrip("\\") + "\\"}
        g = str(uuid.UUID(bytes_le=b[4:20])) if len(b) >= 20 else None
        return {"kind": "volume", "class": cls, "name": "{" + g + "}" if g else "(volume)", "guid": g}
    if t == 0x30 and len(b) >= 15:
        size, mod, attrs = struct.unpack_from("<IIH", b, 4)
        uni = bool(cls & 4)
        name, end = _cstr(b, 14, uni)
        if not uni and (end - 14) % 2:
            end += 1                                               # ASCII primary name is padded to 16 bits
        ext = _beef0004(b, end)
        long_name = ext["long_name"] if ext else None
        return {"kind": "file_entry", "class": cls, "is_dir": bool(cls & 1) or bool(attrs & 0x10), "name": long_name or _clean(name),
                "short_name": _clean(name), "size": size, "attributes": attrs, "modified": fat_time(mod),
                "created": ext["created"] if ext else None, "accessed": ext["accessed"] if ext else None,
                "mft_entry": ext["mft_entry"] if ext else None, "mft_sequence": ext["mft_sequence"] if ext else None,
                "extension_version": ext["version"] if ext else None}
    if t == 0x40 and len(b) >= 6:
        loc, _ = _cstr(b, 5, False)
        return {"kind": "network", "class": cls, "name": _clean(loc)}
    return {"kind": "other", "class": cls, "name": f"[shell item class 0x{cls:02X}]"}


def join(parts: list) -> str:
    """Display path from the items from the root down: starts at the last volume or network location; root folders name the start otherwise."""
    start = max((i for i, p in enumerate(parts) if p["kind"] in ("volume", "network")), default=None)
    if start is None:
        return "\\".join(p["name"] for p in parts)
    head = parts[start]["name"].rstrip("\\")
    rest = [p["name"] for p in parts[start + 1:]]
    return "\\".join([head] + rest) if rest else head + ("\\" if parts[start]["kind"] == "volume" else "")


def from_hive(h) -> Optional[dict]:
    """{root, entries, errors, truncated} for the first BagMRU found, or None when the hive has none."""
    for rel in ROOTS:
        top = h.find(rel)
        if top is not None:
            break
    else:
        return None
    entries, errors = [], []

    def walk(k, parts, depth, kp):
        if depth > MAX_DEPTH or len(entries) >= MAX_ENTRIES:
            return
        kids = {c["name"]: c for c in h.children(k)}
        for v in h.values(k):
            if not v["name"].isdigit() or v["type"] != "REG_BINARY":
                continue
            blob = h.raw_value(k, v["name"], 1 << 16)
            if not blob or len(blob) < 3:
                continue
            n = struct.unpack_from("<H", blob, 0)[0]
            try:
                it = item(blob[:n] if 3 <= n <= len(blob) else blob)
            except ValueError as e:
                errors.append(f"{k['name']}\\{v['name']}: {e}"[:200])
                continue
            path = parts + [it]
            entries.append({"path": join(path), "item": it, "key": v["name"], "key_path": f"{kp}value {v['name']}".lstrip("\\"), "depth": depth + 1, "key_last_written": kids[v["name"]]["last_written"]
                            if v["name"] in kids else None, "parent_last_written": k["last_written"]})
            if len(entries) >= MAX_ENTRIES:
                return
            if v["name"] in kids:
                walk(kids[v["name"]], path, depth + 1, f"{kp}{v['name']}\\")

    try:
        walk(top, [], 0, "")
    except ValueError as e:
        errors.append(str(e)[:200])
    return {"root": rel, "entries": entries, "errors": errors[:50], "truncated": len(entries) >= MAX_ENTRIES}
