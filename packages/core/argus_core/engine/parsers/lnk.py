"""Windows shortcut (.lnk, MS-SHLLINK) parser: header times/attributes, target size, LinkInfo (volume + local base path), string data, TrackerDataBlock (machine name, droid ids).
The target ID list (shell items) is NOT decoded. Timestamps are FILETIME (UTC) and describe the TARGET file at the time the link was written, not the link file itself."""
from __future__ import annotations

import uuid

from .winutil import filetime, u

LNK_CLSID = bytes.fromhex("0114020000000000c000000000000046")
DRIVE = {0: "unknown", 1: "no root", 2: "removable", 3: "fixed", 4: "network", 5: "cdrom", 6: "ramdisk"}


def is_lnk(head: bytes) -> bool:
    return len(head) >= 20 and head[:4] == b"\x4c\x00\x00\x00" and head[4:20] == LNK_CLSID


def _cstr(data: bytes, off: int) -> str:
    if off < 0 or off >= len(data):
        raise ValueError("string offset out of range")
    end = data.find(b"\x00", off)
    return data[off:end if end >= 0 else len(data)].decode("cp1252", "replace")


def parse(data: bytes) -> dict:
    if not is_lnk(data[:20]) or len(data) < 76:
        raise ValueError("not a Windows shortcut (header/CLSID mismatch)")
    flags = u(data, 0x14, "<I")
    out: dict = {"flags": flags, "file_attributes": u(data, 0x18, "<I"), "created": filetime(u(data, 0x1C, "<Q")), "accessed": filetime(u(data, 0x24, "<Q")),
                 "written": filetime(u(data, 0x2C, "<Q")), "target_size": u(data, 0x34, "<I"), "show_command": u(data, 0x3C, "<I"), "local_path": None, "volume": None, "network_share": None,
                 "name": None, "relative_path": None, "working_dir": None, "arguments": None, "icon_location": None, "tracker": None, "errors": []}
    pos = 76
    try:
        if flags & 1:                                              # HasLinkTargetIDList (skipped, not decoded)
            pos += 2 + u(data, pos, "<H")
        if flags & 2:                                              # HasLinkInfo
            li = pos
            size, hdr, lflags, vol_off, base_off, net_off = (u(data, li + i, "<I") for i in (0, 4, 8, 12, 16, 20))
            if size < 28 or li + size > len(data):
                raise ValueError("LinkInfo size out of range")
            if lflags & 1:
                out["volume"] = {"drive_type": DRIVE.get(u(data, li + vol_off + 4, "<I"), "?"), "serial": f"{u(data, li + vol_off + 8, '<I'):08X}",
                                 "label": _cstr(data, li + vol_off + u(data, li + vol_off + 12, "<I"))}
                out["local_path"] = _cstr(data, li + base_off)
            if lflags & 2:
                out["network_share"] = _cstr(data, li + net_off + u(data, li + net_off + 8, "<I"))
            pos = li + size
        uni = bool(flags & 0x80)
        for bit, key in ((4, "name"), (8, "relative_path"), (0x10, "working_dir"), (0x20, "arguments"), (0x40, "icon_location")):
            if flags & bit:
                n = u(data, pos, "<H")
                pos += 2
                nb = n * (2 if uni else 1)
                if pos + nb > len(data):
                    raise ValueError("string data past end")
                out[key] = data[pos:pos + nb].decode("utf-16-le" if uni else "cp1252", "replace")
                pos += nb
        while pos + 8 <= len(data):                                # ExtraData blocks
            bsize, sig = u(data, pos, "<I"), u(data, pos + 4, "<I")
            if bsize < 4:
                break
            if sig == 0xA0000003 and bsize >= 0x60:
                machine = data[pos + 16:pos + 32].split(b"\x00", 1)[0].decode("ascii", "replace")
                out["tracker"] = {"machine_id": machine, "volume_droid": str(uuid.UUID(bytes_le=data[pos + 32:pos + 48])), "file_droid": str(uuid.UUID(bytes_le=data[pos + 48:pos + 64]))}
            pos += bsize
    except ValueError as e:
        out["errors"].append(str(e)[:120])
    return out


def length(data: bytes, pos: int = 0) -> int:
    """Byte length of the Shell Link that starts at pos, from its structure (MS-SHLLINK: header, ID list, LinkInfo, string data, extra data up to
    the terminal block). Needed where links are stored back to back with no size field (custom destinations Jump Lists). Raises ValueError when
    the structure does not fit inside data."""
    end = len(data)
    if pos + 76 > end or not is_lnk(data[pos:pos + 20]):
        raise ValueError("no Shell Link header at this position")
    flags = u(data, pos + 0x14, "<I")
    p = pos + 76
    if flags & 1:
        if p + 2 > end:
            raise ValueError("ID list size past end")
        p += 2 + u(data, p, "<H")
    if flags & 2:
        if p + 4 > end:
            raise ValueError("LinkInfo size past end")
        size = u(data, p, "<I")
        if size < 28:
            raise ValueError("LinkInfo size out of range")
        p += size
    width = 2 if flags & 0x80 else 1
    for bit in (4, 8, 0x10, 0x20, 0x40):
        if flags & bit:
            if p + 2 > end:
                raise ValueError("string data past end")
            p += 2 + u(data, p, "<H") * width
    while True:
        if p + 4 > end:
            raise ValueError("extra data runs past the end without a terminal block")
        bsize = u(data, p, "<I")
        if bsize < 4:
            p += 4                                                 # terminal block
            break
        p += bsize
    if p > end:
        raise ValueError("Shell Link runs past the end")
    return p - pos
