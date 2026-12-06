"""Windows custom destinations Jump List (*.customDestinations-ms): the lists an application builds itself (custom categories and user tasks).
PURE: bytes in, dict out; bounded, read-only.

Layout per libyal dtformats "Jump lists format" (rev. 0.0.8): a 12-byte header (format version 2, number of categories, 4 empty bytes), then
categories. A category starts with its type (0 = custom category with a UTF-16 name, 1 = known category identified by number: 1 frequent,
2 recent, 2 = user tasks); custom categories and user tasks carry a count and that many entries; every category ends with the footer
signature 0xbabffbab. An entry is a class identifier followed by the object's data; for 00021401-0000-0000-c000-000000000046 that data is a
Shell Link (LNK), read with the product's LNK parser. Links have no size field, so each link's length is taken from its own structure.
An entry of any other class cannot be sized: reading stops there and says so. The file carries no time of its own; an LNK's times describe
its target. The application is identified by the file name's AppID, which a content upload does not carry."""
from __future__ import annotations

import struct

from . import lnk as LK

VERSION = 2
FOOTER = 0xBABFFBAB
MAX_CATEGORIES = 256
MAX_ENTRIES = 2000
KNOWN = {1: "frequent", 2: "recent"}
TYPES = {0: "custom", 1: "known", 2: "tasks"}
_ENTRY = LK.LNK_CLSID + b"\x4c\x00\x00\x00" + LK.LNK_CLSID         # class identifier of an LNK entry, then the LNK header itself


def detect(head: bytes, size: int) -> bool:
    if size < 16 or len(head) < 16:
        return False
    ver, ncat, unk, typ = struct.unpack_from("<IIII", head, 0)
    if ver != VERSION or not 0 < ncat <= MAX_CATEGORIES or unk != 0 or typ not in TYPES:
        return False
    return _ENTRY in head or struct.pack("<I", FOOTER) in head


def _clean(s: str, n: int) -> str:
    return "".join(c if c.isprintable() else "?" for c in s)[:n]


def parse(data: bytes) -> dict:
    if len(data) < 12:
        raise ValueError("shorter than the custom destinations header")
    ver, ncat, _unk = struct.unpack_from("<III", data, 0)
    if ver != VERSION:
        raise ValueError(f"custom destinations format version {ver} is not interpreted")
    if not 0 < ncat <= MAX_CATEGORIES:
        raise ValueError(f"category count {ncat} out of range")
    cats, errors, pos, total = [], [], 12, 0

    def need(n):
        if pos + n > len(data):
            raise ValueError("structure runs past the end of the file")

    try:
        for ci in range(ncat):
            need(4)
            typ, = struct.unpack_from("<I", data, pos)
            pos += 4
            if typ not in TYPES:
                raise ValueError(f"category {ci + 1}: unknown category type {typ}")
            cat = {"index": ci + 1, "type": TYPES[typ], "name": None, "known": None, "declared": 0, "entries": []}
            cats.append(cat)
            if typ == 1:
                need(4)
                kid, = struct.unpack_from("<I", data, pos)
                pos += 4
                cat["known"] = KNOWN.get(kid, f"unknown ({kid})")
            else:
                if typ == 0:
                    need(2)
                    nch, = struct.unpack_from("<H", data, pos)
                    pos += 2
                    need(2 * nch)
                    cat["name"] = _clean(data[pos:pos + 2 * nch].decode("utf-16-le", "replace"), 256)
                    pos += 2 * nch
                need(4)
                n, = struct.unpack_from("<I", data, pos)
                pos += 4
                cat["declared"] = n
                for ei in range(n):
                    need(16)
                    if data[pos:pos + 16] != LK.LNK_CLSID:
                        raise ValueError(f"category {ci + 1} entry {ei + 1}: object class is not a Shell Link; it cannot be sized, reading stopped")
                    ln = LK.length(data, pos + 16)
                    if total < MAX_ENTRIES:
                        k = LK.parse(data[pos + 16:pos + 16 + ln])
                        cat["entries"].append({"entry": ei + 1, "offset": pos, "target": k["local_path"] or k["network_share"] or k["relative_path"],
                                               "name": _clean(k["name"] or "", 256) or None, "arguments": (k["arguments"] or "")[:4096],
                                               "working_dir": k["working_dir"], "created": k["created"], "accessed": k["accessed"],
                                               "written": k["written"], "size": k["target_size"], "volume": k["volume"], "tracker": k["tracker"],
                                               "errors": k["errors"][:5]})
                    total += 1
                    pos += 16 + ln
            need(4)
            foot, = struct.unpack_from("<I", data, pos)
            if foot != FOOTER:
                raise ValueError(f"category {ci + 1}: footer signature missing at offset {pos}")
            pos += 4
    except ValueError as e:
        errors.append(str(e)[:200])
    if not cats:
        raise ValueError(errors[0] if errors else "no category read")
    if not errors and pos != len(data):
        errors.append(f"{len(data) - pos} byte(s) after the last category")
    return {"version": ver, "categories_declared": ncat, "categories": cats, "entries_total": total, "truncated": total > MAX_ENTRIES, "errors": errors}
