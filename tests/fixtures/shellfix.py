"""Shell items and BagMRU trees laid out from libyal libfwsi "Windows Shell Item format": SYNTHETIC test data, not taken from a Windows system."""
import struct
import uuid

import winfix as W

MY_COMPUTER = "20d04fe0-3aea-1069-a2d8-08002b30309d"


def fat(y, mo, d, h=0, mi=0, s=0):
    return ((h << 11 | mi << 5 | s // 2) << 16) | ((y - 1980) << 9 | mo << 5 | d)


def _sized(body: bytes) -> bytes:
    return struct.pack("<H", len(body) + 2) + body


def root(guid=MY_COMPUTER, sort=0x50):
    return _sized(bytes([0x1F, sort]) + uuid.UUID(guid).bytes_le)


def volume(letter="C:\\"):
    return _sized(bytes([0x2F]) + letter.encode("ascii").ljust(20, b"\0") + b"\0" * 2)


def folder(short, long=None, *, version=9, modified=0, created=0, accessed=0, mft=(1234, 5), attrs=0x10):
    nm = short.encode("cp1252") + b"\0"
    if len(nm) % 2:
        nm += b"\0"
    head = struct.pack("<BBIIH", 0x31, 0, 0, modified, attrs) + nm
    ext = b""
    if version is not None:
        body = struct.pack("<HHIIIH", 0, version, 0xBEEF0004, created, accessed, 0x14 if version == 3 else 0x2E)
        if version >= 7:
            body += b"\0\0" + struct.pack("<Q", mft[0] | mft[1] << 48) + b"\0" * 8
        body += b"\0\0"                                            # localized name offset
        if version >= 9:
            body += b"\0" * 4
        if version >= 8:
            body += b"\0" * 4
        body += ((long or short) + "\0").encode("utf-16-le")
        body += struct.pack("<H", 2 + len(head))                   # first extension block offset
        ext = struct.pack("<H", len(body)) + body[2:]
    return _sized(head + ext + b"\0\0")


def network(unc, cls=0xC3):
    return _sized(bytes([cls, 1, 0]) + unc.encode("ascii") + b"\0" + b"\0" * 2)


def other(cls=0x74, payload=b"\x10\x20\x30"):
    return _sized(bytes([cls]) + payload)


def bagmru(tree, ts=W.ft(2024, 6, 1, 3, 4, 5), path="Local Settings\\Software\\Microsoft\\Windows\\Shell"):
    """tree: [(item_bytes, [children...]), ...] -> a UsrClass-style hive with BagMRU at path."""
    def node(name, items):
        vals = [(str(i), W.reg_bin(it)) for i, (it, _k) in enumerate(items)]
        mru = struct.pack("<" + "I" * (len(items) + 1), *range(len(items)), 0xFFFFFFFF)
        vals.append(("MRUListEx", W.reg_bin(mru)))
        return {"name": name, "ts": ts, "values": vals, "children": [node(str(i), k) for i, (_it, k) in enumerate(items) if k]}
    parts = path.split("\\")
    n = node("BagMRU", tree)
    for p in reversed(parts):
        n = {"name": p, "ts": ts, "children": [n]}
    return W.build_hive({"name": "ROOT", "ts": ts, "children": [n]}, name="UsrClass.dat")
