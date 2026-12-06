"""Windows Recycle Bin metadata file ($I...), Vista and later. PURE: bytes in, dict out; bounds-checked, read-only.

Layout (documented by its structure, two versions):
  version 1 (Vista, 7, 8, 8.1):  int64 version=1, int64 original size, FILETIME deletion time, 520 bytes UTF-16 path (MAX_PATH)  -> 544 bytes
  version 2 (Windows 10, 11):    int64 version=2, int64 original size, FILETIME deletion time, uint32 path length in characters
                                 (with the terminating NUL), UTF-16 path                                                           -> 28 + 2n bytes
What it shows: the file that was at PATH, of SIZE bytes, was moved to the Recycle Bin at that time. The content is in the matching $R file
(not read here). The owner is the SID of the $Recycle.Bin sub-folder, which a single file does not carry."""
from __future__ import annotations

import struct

from .winutil import filetime

V1_SIZE = 544
MAX_CHARS = 32_767


def _path_ok(p: str) -> bool:
    return len(p) >= 3 and (p[1:3] == ":\\" and p[0].isalpha() or p.startswith("\\\\")) and all(c.isprintable() for c in p)


def parse(data: bytes) -> dict:
    if len(data) < 24:
        raise ValueError("shorter than a Recycle Bin $I header")
    version, size, ft = struct.unpack_from("<qqq", data, 0)
    if version == 1:
        if len(data) != V1_SIZE:
            raise ValueError(f"version 1 $I file must be {V1_SIZE} bytes, not {len(data)}")
        raw = data[24:V1_SIZE]
    elif version == 2:
        if len(data) < 30:
            raise ValueError("version 2 $I file too short for its path length")
        n = struct.unpack_from("<I", data, 24)[0]
        if not 2 <= n <= MAX_CHARS or len(data) != 28 + 2 * n:
            raise ValueError("version 2 $I path length does not match the file size")
        raw = data[28:28 + 2 * n]
    else:
        raise ValueError(f"unknown $I version {version}")
    path = raw.decode("utf-16-le", "replace").split("\x00", 1)[0]
    when = filetime(ft)
    if size < 0 or when is None or not _path_ok(path):
        raise ValueError("not a valid $I record (size, deletion time or path out of range)")
    return {"version": version, "original_size": size, "deleted": when, "original_path": path[:1024],
            "name": path.rsplit("\\", 1)[-1][:255]}


def detect(head: bytes, size: int) -> bool:
    if size > 28 + 2 * MAX_CHARS or len(head) < min(size, 2048) or len(head) < 30:
        return False
    try:
        parse(head[:size])
    except ValueError:
        return False
    return True
