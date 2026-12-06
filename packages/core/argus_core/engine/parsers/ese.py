"""Extensible Storage Engine (ESE / JET Blue) database reader: file header, page B+-trees, the catalog (MSysObjects), table records (fixed,
variable and tagged columns), long values and column compression (7-bit and LZXPRESS). PURE: bytes in, rows out; read-only and bounded.

Layout per libyal libesedb "Extensible Storage Engine (ESE) Database File (EDB) format"; LZXPRESS is the plain LZ77 variant of [MS-XCA].
Supported: format version 0x620, page sizes 4, 8, 16 and 32 KiB. Not supported, and reported rather than guessed: transaction logs (a
database that was not cleanly shut down may lack recent changes), checksum verification (pages are read as they are), multi-valued
columns beyond their first value, and indexes (tables are read in key order from their own B+-tree). Every read is bounds-checked; a
structure that does not fit raises ValueError."""
from __future__ import annotations

import struct
import uuid
from datetime import datetime, timedelta, timezone
from typing import Iterator, Optional

SIGNATURE = b"\xef\xcd\xab\x89"
MAX_PAGES_PER_TREE = 200_000
MAX_DEPTH = 32
MAX_LV = 4 << 20
CATALOG_PAGE = 4
LEAF, ROOT, SPACE, INDEX, LONGVAL, NEWFMT = 0x2, 0x1, 0x20, 0x40, 0x80, 0x2000
FIXED_SIZE = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 4, 7: 8, 8: 8, 14: 4, 15: 8, 16: 16, 17: 2}
COLTYPE = {1: "bit", 2: "ubyte", 3: "short", 4: "long", 5: "currency", 6: "float", 7: "double", 8: "datetime", 9: "binary", 10: "text",
           11: "long_binary", 12: "long_text", 14: "ulong", 15: "longlong", 16: "guid", 17: "ushort"}
_CATALOG_FIXED = ((1, "ObjidTable", 4), (2, "Type", 3), (3, "Id", 4), (4, "ColtypOrPgnoFDP", 4), (5, "SpaceUsage", 4), (6, "Flags", 4),
                  (7, "PagesOrLocale", 4), (8, "RootFlag", 1), (9, "RecordOffset", 3), (10, "LCMapFlags", 4), (11, "KeyMost", 3), (12, "LVChunkMax", 4))


def detect(head: bytes) -> bool:
    """ESE file header: the signature at offset 4, format version 0x620 and a supported page size (at offset 236)."""
    if len(head) < 240 or head[4:8] != SIGNATURE:
        return False
    ver, = struct.unpack_from("<I", head, 8)
    size, = struct.unpack_from("<I", head, 236)
    return ver == 0x620 and size in (4096, 8192, 16384, 32768)


def lzxpress(src: bytes, size: int) -> bytes:
    """[MS-XCA] plain LZ77 decompression, bounded by the declared output size."""
    out = bytearray()
    i, flags, nflags, half = 0, 0, 0, None
    n = len(src)
    while len(out) < size:
        if nflags == 0:
            if i + 4 > n:
                break
            flags, = struct.unpack_from("<I", src, i)
            i += 4
            nflags = 32
        nflags -= 1
        if not flags & (1 << nflags):
            if i >= n:
                break
            out.append(src[i])
            i += 1
            continue
        if i + 2 > n:
            break
        mt, = struct.unpack_from("<H", src, i)
        i += 2
        length, offset = mt & 7, (mt >> 3) + 1
        if length == 7:
            if half is None:
                if i >= n:
                    raise ValueError("LZXPRESS: truncated length")
                length, half = src[i] & 15, i
                i += 1
            else:
                length, half = src[half] >> 4, None
            if length == 15:
                if i >= n:
                    raise ValueError("LZXPRESS: truncated length")
                length = src[i]
                i += 1
                if length == 255:
                    if i + 2 > n:
                        raise ValueError("LZXPRESS: truncated length")
                    length, = struct.unpack_from("<H", src, i)
                    i += 2
                    if length == 0:
                        if i + 4 > n:
                            raise ValueError("LZXPRESS: truncated length")
                        length, = struct.unpack_from("<I", src, i)
                        i += 4
                    if length < 22:
                        raise ValueError("LZXPRESS: invalid length")
                    length -= 22
                length += 15
            length += 7
        length += 3
        if offset > len(out):
            raise ValueError("LZXPRESS: match before the start of the output")
        for _ in range(min(length, size - len(out))):
            out.append(out[-offset])
    return bytes(out)


def decompress(b: bytes) -> tuple:
    """(data, kind) for a compressed column value: LZXPRESS when the leading byte is 0x18, a 7-bit stream otherwise. What other lead byte values
    mean is not settled in the public documentation, so they are not interpreted."""
    if not b:
        return b, "empty"
    if b[0] == 0x18:
        if len(b) < 3:
            raise ValueError("compressed value shorter than its header")
        size, = struct.unpack_from("<H", b, 1)
        return lzxpress(b[3:], size), "lzxpress"
    bits, nbits, out = 0, 0, bytearray()
    for x in b[1:]:
        bits |= x << nbits
        nbits += 8
        while nbits >= 7:
            out.append(bits & 0x7F)
            bits >>= 7
            nbits -= 7
    return bytes(out), "7bit"                                     # the stream's padding bits can add a final NUL: text values drop it


def ole_date(v: float) -> Optional[str]:
    """OLE automation date (days since 1899-12-30, UTC as SRUM writes it) to ISO 8601."""
    if not (0 < v < 2958466):
        return None
    t = datetime(1899, 12, 30, tzinfo=timezone.utc) + timedelta(days=v)
    return t.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def filetime(v: int) -> Optional[str]:
    if v <= 0 or v >= 0x7FFFFFFFFFFFFFFF:
        return None
    try:
        t = datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=v // 10)
    except OverflowError:
        return None
    return t.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


class Database:
    def __init__(self, data: bytes) -> None:
        if len(data) < 668 or data[4:8] != SIGNATURE:
            raise ValueError("not an ESE database (no 0x89ABCDEF signature)")
        self.d = data
        self.version, = struct.unpack_from("<I", data, 8)
        self.state, = struct.unpack_from("<I", data, 52)
        self.revision, self.page_size = struct.unpack_from("<II", data, 232)
        if self.version != 0x620:
            raise ValueError(f"ESE format version 0x{self.version:x} is not supported")
        if self.page_size not in (4096, 8192, 16384, 32768):
            raise ValueError(f"page size {self.page_size} is not supported")
        self.large = self.page_size >= 16384 and self.revision >= 0x11
        self.header_size = 80 if self.large else 40
        self.pages = len(data) // self.page_size - 1
        self.state_name = {1: "just_created", 2: "dirty_shutdown", 3: "clean_shutdown", 4: "being_converted", 5: "force_detach"}.get(self.state, str(self.state))
        self.tables: dict = {}
        self._lv_cache: dict = {}
        self._catalog()

    # ---- pages ------------------------------------------------------------------------------------------------------------------
    def page(self, n: int) -> tuple:
        if not 0 < n <= self.pages:
            raise ValueError(f"page {n} outside the file")
        off = (n + 1) * self.page_size
        p = self.d[off:off + self.page_size]
        flags, = struct.unpack_from("<I", p, 36)
        ntags, = struct.unpack_from("<H", p, 34)
        if self.revision >= 0x122 or self.large:
            ntags &= 0x0FFF
        return p, flags, ntags, struct.unpack_from("<I", p, 20)[0]

    def tags(self, p: bytes, ntags: int) -> list:
        out, end = [], self.page_size
        mask = 0x7FFF if self.large else 0x1FFF
        for i in range(ntags):
            at = end - 4 * (i + 1)
            if at < self.header_size:
                raise ValueError("page tags overlap the header")
            size, off = struct.unpack_from("<HH", p, at)
            flags = 0 if self.large else off >> 13
            off, size = off & mask, size & mask
            s = self.header_size + off
            if s + size > self.page_size:
                raise ValueError("page value outside the page")
            v = p[s:s + size]
            if self.large and i > 0 and len(v) >= 2:
                flags = v[1] >> 5
                v = bytes([v[0], v[1] & 0x1F]) + v[2:]
            out.append((flags, v))
        return out

    def leaf_entries(self, root: int) -> Iterator[tuple]:
        """(key, data, tag flags) of every non-defunct leaf entry of the B+-tree rooted at page `root`, in page order."""
        seen: set = set()

        def walk(n, depth):
            if depth > MAX_DEPTH:
                raise ValueError("B+-tree too deep")
            if n in seen or len(seen) >= MAX_PAGES_PER_TREE:
                return
            seen.add(n)
            p, flags, ntags, _nxt = self.page(n)
            ts = self.tags(p, ntags)
            if not ts:
                return
            common = ts[0][1]
            for tflags, v in ts[1:]:
                pos, ck = 0, 0
                if tflags & 0x4:
                    ck, = struct.unpack_from("<H", v, 0)
                    pos = 2
                if pos + 2 > len(v):
                    continue
                lk, = struct.unpack_from("<H", v, pos)
                pos += 2
                key = common[:ck] + v[pos:pos + lk]
                pos += lk
                if flags & LEAF:
                    if not tflags & 0x2:
                        yield key, v[pos:], tflags
                else:
                    if pos + 4 > len(v):
                        raise ValueError("branch entry without a child page")
                    child, = struct.unpack_from("<I", v, pos)
                    yield from walk(child, depth + 1)

        yield from walk(root, 0)

    # ---- records ----------------------------------------------------------------------------------------------------------------
    def record(self, data: bytes, columns: list, lv_root: Optional[int] = None) -> dict:
        """Column values of one record. columns: [{id, name, type, size, codepage}] sorted by id."""
        if len(data) < 4:
            raise ValueError("record shorter than its header")
        last_fixed, last_var, var_off = data[0], data[1], struct.unpack_from("<H", data, 2)[0]
        out: dict = {}
        pos = 4
        fixed = [c for c in columns if c["id"] <= 127]
        offs: dict = {}
        for c in sorted(fixed, key=lambda c: c["id"]):
            if c["id"] > last_fixed:
                break
            offs[c["id"]] = pos
            pos += c["size"]
        nulls = data[pos:var_off] if var_off >= pos else b""
        for c in fixed:
            if c["id"] in offs:
                bit = c["id"] - 1
                if bit // 8 < len(nulls) and nulls[bit // 8] & (1 << (bit % 8)):
                    out[c["name"]] = None
                    continue
                o = offs[c["id"]]
                out[c["name"]] = self._value(data[o:o + c["size"]], c)
        nvar = max(0, last_var - 127)
        if var_off + 2 * nvar > len(data):
            raise ValueError("variable column array outside the record")
        start, prev = var_off + 2 * nvar, 0
        bycol = {c["id"]: c for c in columns}
        for k in range(nvar):
            e, = struct.unpack_from("<H", data, var_off + 2 * k)
            end = e & 0x7FFF
            c = bycol.get(128 + k)
            if c is not None and not e & 0x8000:
                out[c["name"]] = self._value(data[start + prev:start + end], c)
            prev = end
        tag_start = start + prev
        if tag_start + 4 <= len(data):
            first_off = struct.unpack_from("<H", data, tag_start + 2)[0] & 0x3FFF
            ntag = min(first_off // 4, (len(data) - tag_start) // 4)
            ents = [struct.unpack_from("<HH", data, tag_start + 4 * i) for i in range(ntag)]
            for i, (cid, raw) in enumerate(ents):
                o = raw & 0x3FFF
                e = (ents[i + 1][1] & 0x3FFF) if i + 1 < ntag else len(data) - tag_start
                v = data[tag_start + o:tag_start + e] if tag_start + o <= len(data) else b""
                c = bycol.get(cid)
                if c is None or not v:
                    continue
                tflags = 0
                if self.large or raw & 0x4000 or self.revision < 9:
                    tflags, v = v[0], v[1:]
                try:
                    out[c["name"]] = self._tagged(v, tflags, c, lv_root)
                except ValueError as x:
                    out[c["name"]] = None
                    out.setdefault("_errors", []).append(f"{c['name']}: {x}"[:160])
        return out

    def _tagged(self, v: bytes, tflags: int, c: dict, lv_root):
        if tflags & 0x4:                                           # stored in a long value
            if lv_root is None:
                raise ValueError("long value without a long value tree")
            v = self.long_value(lv_root, v)
        if tflags & 0x8:                                           # multi value: first value only
            if tflags & 0x10:
                v = v[1:1 + v[0]] if v else b""
            elif len(v) >= 2:
                first, = struct.unpack_from("<H", v, 0)
                nxt = struct.unpack_from("<H", v, 2)[0] if first > 2 and len(v) >= 4 else len(v)
                v = v[first & 0x7FFF:(nxt & 0x7FFF) if first > 2 else len(v)]
        if tflags & 0x2:
            v, _kind = decompress(v)
        return self._value(v, c)

    def long_value(self, lv_root: int, ref: bytes) -> bytes:
        if lv_root not in self._lv_cache:
            segs: dict = {}
            for key, data, _f in self.leaf_entries(lv_root):
                if len(key) >= 8:
                    segs.setdefault(key[:4], []).append((struct.unpack(">I", key[4:8])[0], data))
            self._lv_cache[lv_root] = segs
        lvid = bytes(reversed(ref[:4])) if len(ref) >= 4 else ref
        parts = sorted(self._lv_cache[lv_root].get(lvid, []))
        if not parts:
            raise ValueError("long value not found")
        out = b"".join(d for _o, d in parts)
        return out[:MAX_LV]

    def _value(self, b: bytes, c: dict):
        t = c["type"]
        try:
            if t == 1:
                return b[0] != 0 if b else None
            if t in (2,):
                return b[0]
            if t == 3:
                return struct.unpack("<h", b[:2])[0]
            if t == 17:
                return struct.unpack("<H", b[:2])[0]
            if t == 4:
                return struct.unpack("<i", b[:4])[0]
            if t == 14:
                return struct.unpack("<I", b[:4])[0]
            if t in (5, 15):
                return struct.unpack("<q", b[:8])[0]
            if t == 6:
                return struct.unpack("<f", b[:4])[0]
            if t == 7:
                return struct.unpack("<d", b[:8])[0]
            if t == 8:
                return ole_date(struct.unpack("<d", b[:8])[0])
            if t == 16:
                return str(uuid.UUID(bytes_le=b[:16]))
        except struct.error:
            return None
        if t in (10, 12):
            if c.get("codepage") == 1200:
                return b.decode("utf-16-le", "replace").rstrip("\0")
            return b.decode("cp1252", "replace").rstrip("\0")
        return b

    # ---- catalog ----------------------------------------------------------------------------------------------------------------
    def _catalog(self) -> None:
        cols = [{"id": i, "name": n, "type": t, "size": FIXED_SIZE[t]} for i, n, t in _CATALOG_FIXED]
        cols.append({"id": 128, "name": "Name", "type": 10, "size": 0, "codepage": 0})
        by_obj: dict = {}
        for _key, data, _f in self.leaf_entries(CATALOG_PAGE):
            r = self.record(data, cols)
            by_obj.setdefault(r.get("ObjidTable"), []).append(r)
        for objid, rs in by_obj.items():
            t = next((r for r in rs if r.get("Type") == 1), None)
            if t is None:
                continue
            columns = sorted(({"id": r["Id"], "name": r["Name"], "type": r["ColtypOrPgnoFDP"], "size": r["SpaceUsage"] if r["ColtypOrPgnoFDP"] in (9, 10)
                               else FIXED_SIZE.get(r["ColtypOrPgnoFDP"], r["SpaceUsage"] or 0), "codepage": r["PagesOrLocale"]}
                              for r in rs if r.get("Type") == 2), key=lambda c: c["id"])
            lv = next((r["ColtypOrPgnoFDP"] for r in rs if r.get("Type") == 4), None)
            self.tables[t["Name"]] = {"objid": objid, "root": t["ColtypOrPgnoFDP"], "columns": columns, "lv_root": lv}

    def rows(self, table: str, limit: int = 1_000_000) -> Iterator[dict]:
        t = self.tables.get(table)
        if t is None:
            raise ValueError(f"no table {table!r}")
        for n, (_key, data, _f) in enumerate(self.leaf_entries(t["root"])):
            if n >= limit:
                return
            yield self.record(data, t["columns"], t["lv_root"])
