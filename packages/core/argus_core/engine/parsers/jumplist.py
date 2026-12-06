"""Windows Jump List (*.automaticDestinations-ms): a compound file holding a DestList stream and hexadecimally numbered streams, each a
Shell Link (LNK). PURE: bytes in, dict out; bounded, read-only.

LNK streams are parsed with the product's LNK parser. DestList layout per libyal dtformats "Jump lists format" (rev. 0.0.8): a 32-byte header
(format version at 0: 1 = Windows 7/8, 3 and 4 = Windows 10; entry count at 4; pinned count at 8), then entries with the hostname at 72
(16 bytes ASCII), entry number at 88, last modification FILETIME at 100, pin status at 108 (-1 = not pinned), and the path character count
at 112 (version 1) or 128 (version 2 and later), the UTF-16 path after it, and 4 trailing bytes from version 2 on.
What is NOT claimed: the meaning of fields that source marks unknown (including a possible access count), and a link between an entry
number and a stream name (not stated by the source). The application is identified by the file name's AppID, which a content upload
does not carry."""
from __future__ import annotations

import re
import struct

from . import lnk as LK
from .cfb import CFB
from .winutil import filetime

MAX_ENTRIES = 2000
_HEXNAME = re.compile(r"^[1-9a-f][0-9a-f]*$")


def detect_streams(c: CFB) -> bool:
    names = [p for p, e in c.walk() if e["type"] == "stream"]
    return "DestList" in names and all(n == "DestList" or _HEXNAME.match(n) for n in names)


def destlist(b: bytes) -> dict:
    if len(b) == 0:
        return {"version": None, "entries": [], "declared": 0, "pinned_declared": 0, "errors": []}
    if len(b) < 32:
        raise ValueError("DestList shorter than its header")
    ver, n, pinned = struct.unpack_from("<III", b, 0)
    if ver not in (1, 2, 3, 4):
        return {"version": ver, "entries": [], "declared": n, "pinned_declared": pinned, "errors": [f"DestList format version {ver} is not interpreted"]}
    fixed, path_at = (114, 112) if ver == 1 else (130, 128)
    out, errors, pos = [], [], 32
    while pos < len(b) and len(out) < min(n, MAX_ENTRIES):
        if pos + fixed > len(b):
            errors.append(f"entry {len(out)} truncated")
            break
        host = b[pos + 72:pos + 88].split(b"\0", 1)[0].decode("ascii", "replace")
        num, = struct.unpack_from("<I", b, pos + 88)
        ft, = struct.unpack_from("<Q", b, pos + 100)
        pin, = struct.unpack_from("<i", b, pos + 108)
        nch, = struct.unpack_from("<H", b, pos + path_at)
        end = pos + fixed + 2 * nch
        if end > len(b):
            errors.append(f"entry {len(out)} path runs past the stream")
            break
        path = b[pos + fixed:end].decode("utf-16-le", "replace")
        out.append({"entry_number": num, "hostname": "".join(c if c.isprintable() else "?" for c in host), "modified": filetime(ft),
                    "pinned": pin >= 0, "path": "".join(c if c.isprintable() else "?" for c in path)[:1024]})
        pos = end + (4 if ver >= 2 else 0)
    if len(out) < min(n, MAX_ENTRIES) and not errors:
        errors.append(f"{n} entries declared, {len(out)} read")
    return {"version": ver, "entries": out, "declared": n, "pinned_declared": pinned, "errors": errors}


def parse(data: bytes) -> dict:
    c = CFB(data)
    if not detect_streams(c):
        raise ValueError("compound file is not a Jump List (needs a DestList stream and hexadecimally numbered streams only)")
    links, errors = [], []
    dl = None
    for p, e in c.walk():
        if e["type"] != "stream":
            continue
        if p == "DestList":
            try:
                dl = destlist(c.read(e))
            except ValueError as x:
                errors.append(f"DestList: {x}")
            continue
        try:
            k = LK.parse(c.read(e))
        except ValueError as x:
            errors.append(f"stream {p}: {x}"[:200])
            continue
        links.append({"stream": p, "target": k["local_path"] or k["network_share"] or k["relative_path"], "arguments": (k["arguments"] or "")[:1024],
                      "created": k["created"], "accessed": k["accessed"], "written": k["written"], "size": k["target_size"], "volume": k["volume"],
                      "tracker": k["tracker"], "errors": k["errors"][:5]})
    links.sort(key=lambda x: int(x["stream"], 16))
    return {"destlist": dl or {"version": None, "entries": [], "declared": 0, "pinned_declared": 0, "errors": ["no DestList read"]},
            "links": links[:MAX_ENTRIES], "links_total": len(links), "errors": errors[:50]}
