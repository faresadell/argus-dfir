"""Shared helpers for Windows artifact parsers. Every reader is bounds-checked and raises ValueError, never IndexError/struct.error."""
from __future__ import annotations

import datetime as _dt
import struct

EPOCH_DELTA_100NS = 116444736000000000        # 1601-01-01 -> 1970-01-01 in 100 ns units


def u(data: bytes, off: int, fmt: str):
    n = struct.calcsize(fmt)
    if off < 0 or off + n > len(data):
        raise ValueError("read past end of data")
    return struct.unpack_from(fmt, data, off)[0]


def filetime(v: int):
    """FILETIME -> ISO-8601 UTC (microsecond precision) or None for 0 / out-of-range values (never guessed)."""
    if v <= 0:
        return None
    try:
        t = _dt.datetime(1601, 1, 1, tzinfo=_dt.timezone.utc) + _dt.timedelta(microseconds=v // 10)
    except (OverflowError, ValueError):
        return None
    if not (1980 <= t.year <= 2200):                 # a value outside this window is far more likely corruption than a real timestamp
        return None
    return t.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z" if v % 10_000 == 0 else t.strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"


def utf16(data: bytes, off: int, nbytes: int) -> str:
    if off < 0 or nbytes < 0 or off + nbytes > len(data):
        raise ValueError("string past end of data")
    return data[off:off + nbytes].decode("utf-16-le", "replace").split("\x00", 1)[0]
