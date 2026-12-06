"""Extensible Storage Engine databases laid out from libyal libesedb "ESE Database File (EDB) format": SYNTHETIC test data (file header,
leaf and branch pages, catalog, fixed/variable/tagged columns, long values, 7-bit compression), not taken from a Windows system."""
import struct
import uuid
from datetime import datetime, timezone

PAGE = 4096
SIG = b"\xef\xcd\xab\x89"
FIXED = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 4, 7: 8, 8: 8, 14: 4, 15: 8, 16: 16, 17: 2}
CATALOG = [(1, 4), (2, 3), (3, 4), (4, 4), (5, 4), (6, 4), (7, 4), (8, 1), (9, 3), (10, 4), (11, 3), (12, 4)]


def ole(y, mo, d, h=0, mi=0):
    return (datetime(y, mo, d, h, mi, tzinfo=timezone.utc) - datetime(1899, 12, 30, tzinfo=timezone.utc)).total_seconds() / 86400


def seven_bit(text: str) -> bytes:
    """7-bit compressed ASCII column value (leading byte 0x08: 7-bit, 8-bit characters)."""
    bits, nbits, out = 0, 0, bytearray([0x08])
    for c in text.encode("ascii"):
        bits |= (c & 0x7F) << nbits
        nbits += 7
        while nbits >= 8:
            out.append(bits & 0xFF)
            bits >>= 8
            nbits -= 8
    if nbits:
        out.append(bits & 0xFF)
    return bytes(out)


def _pack(t, v):
    if v is None:
        return b""
    if t == 1:
        return bytes([0xFF if v else 0])
    if t == 2:
        return bytes([v])
    if t == 3:
        return struct.pack("<h", v)
    if t == 17:
        return struct.pack("<H", v)
    if t == 4:
        return struct.pack("<i", v)
    if t == 14:
        return struct.pack("<I", v)
    if t in (5, 15):
        return struct.pack("<q", v)
    if t == 6:
        return struct.pack("<f", v)
    if t in (7, 8):
        return struct.pack("<d", v)
    if t == 16:
        return uuid.UUID(v).bytes_le
    if t in (10, 12) and isinstance(v, str):
        return v.encode("utf-16-le")
    return bytes(v)


def record(cols, values) -> bytes:
    """cols: [(id, type)] ; values: {id: value | ("raw", flags, bytes)}. Fixed ids 1..127, variable 128..255, tagged 256+."""
    fixed = sorted(c for c in cols if c[0] <= 127)
    var = sorted(c for c in cols if 128 <= c[0] <= 255)
    tagged = sorted(c for c in cols if c[0] >= 256 and values.get(c[0]) is not None)
    last_fixed = max((i for i, _t in fixed if values.get(i) is not None), default=0)
    last_var = max((i for i, _t in var if values.get(i) is not None), default=127)
    body, nulls = b"", bytearray((last_fixed + 7) // 8)
    for i, t in fixed:
        if i > last_fixed:
            break
        v = values.get(i)
        if v is None:
            nulls[(i - 1) // 8] |= 1 << ((i - 1) % 8)
            body += b"\0" * FIXED[t]
        else:
            body += _pack(t, v)
    var_off = 4 + len(body) + len(nulls)
    ends, vdata = b"", b""
    for i in range(128, last_var + 1):
        t = dict(var).get(i)
        v = values.get(i)
        if v is None or t is None:
            ends += struct.pack("<H", len(vdata) | 0x8000)
            continue
        vdata += _pack(t, v)
        ends += struct.pack("<H", len(vdata))
    tags, tdata = b"", b""
    for i, t in tagged:
        v = values[i]
        flags, b = (v[1], v[2]) if isinstance(v, tuple) and v[0] == "raw" else (None, _pack(t, v))
        off = 4 * len(tagged) + len(tdata)
        tags += struct.pack("<HH", i, off | (0x4000 if flags is not None else 0))
        tdata += (bytes([flags]) if flags is not None else b"") + b
    return struct.pack("<BBH", last_fixed, last_var, var_off) + body + bytes(nulls) + ends + vdata + tags + tdata


def page(values, flags, nxt=0) -> bytes:
    """values: [(tag flags, bytes)] with tag 0 first (the common key / root header)."""
    p = bytearray(PAGE)
    struct.pack_into("<III", p, 16, 0, nxt, 0)
    struct.pack_into("<H", p, 34, len(values))
    struct.pack_into("<I", p, 36, flags)
    off = 0
    for i, (tf, v) in enumerate(values):
        at = 40 + off
        assert at + len(v) <= PAGE - 4 * len(values), "page overflow"
        p[at:at + len(v)] = v
        struct.pack_into("<HH", p, PAGE - 4 * (i + 1), len(v), off | (tf << 13))
        off += len(v)
    return bytes(p)


def leaf_entry(key: bytes, data: bytes) -> tuple:
    return 0, struct.pack("<H", len(key)) + key + data


class Builder:
    def __init__(self):
        self.pages = {}
        self.next = 5
        self.catalog = []          # (key, record)
        self.objid = 2

    def alloc(self):
        n = self.next
        self.next += 1
        return n

    def tree(self, entries, per_leaf=40, defunct=()):
        """Write a B+-tree of leaf entries [(key, data)]; returns its root page. More than per_leaf entries make a branch root."""
        chunks = [entries[i:i + per_leaf] for i in range(0, len(entries), per_leaf)] or [[]]
        root = self.alloc()
        if len(chunks) == 1:
            vals = [(0, b"\0" * 16)] + [(2 if k in defunct else 0, leaf_entry(k, d)[1]) for k, d in chunks[0]]
            self.pages[root] = page(vals, 0x3)
            return root
        kids = []
        for ch in chunks:
            n = self.alloc()
            self.pages[n] = page([(0, b"")] + [(2 if k in defunct else 0, leaf_entry(k, d)[1]) for k, d in ch], 0x2)
            kids.append((ch[-1][0], n))
        self.pages[root] = page([(0, b"\0" * 16)] + [(0, struct.pack("<H", len(k)) + k + struct.pack("<I", n)) for k, n in kids], 0x5)
        return root

    def _cat(self, objid, typ, cid, coltyp, space, locale, name):
        vals = {1: objid, 2: typ, 3: cid, 4: coltyp, 5: space, 6: 0, 7: locale, 8: 0, 9: 0, 10: 0, 11: 0, 12: 0, 128: name.encode("ascii")}
        cols = CATALOG + [(128, 10)]
        self.catalog.append((struct.pack(">IHI", objid, typ, cid), record(cols, vals)))

    def table(self, name, columns, rows, per_leaf=40, long_values=None, defunct_rows=()):
        """columns: [(id, name, type, codepage)] ; rows: [{id: value}] ; long_values: {lvid: bytes} stored in segments of 1000 bytes."""
        self.objid += 1
        oid = self.objid
        cols = [(i, t) for i, _n, t, _c in columns]
        ents = [(struct.pack(">I", n + 1), record(cols, r)) for n, r in enumerate(rows)]
        root = self.tree(ents, per_leaf, defunct={struct.pack(">I", n + 1) for n in defunct_rows})
        self._cat(oid, 1, oid, root, 0, 0, name)
        for i, n, t, cp in columns:
            self._cat(oid, 2, i, t, FIXED.get(t, 0), cp, n)
        if long_values:
            lv = []
            for lvid, b in sorted(long_values.items()):
                lv.append((struct.pack(">I", lvid), struct.pack("<II", 1, len(b))))
                for o in range(0, len(b), 1000):
                    lv.append((struct.pack(">II", lvid, o), b[o:o + 1000]))
            self._cat(oid, 4, oid, self.tree(lv, per_leaf), 0, 0, name + "_LV")
        return oid

    def build(self, state=3, revision=0x14, version=0x620, page_size=PAGE) -> bytes:
        self.pages[4] = page([(0, b"\0" * 16)] + [leaf_entry(k, r) for k, r in sorted(self.catalog)], 0x3)
        last = max(self.pages)
        out = bytearray((last + 2) * PAGE)
        struct.pack_into("<4sI", out, 4, SIG, version)
        struct.pack_into("<I", out, 52, state)
        struct.pack_into("<II", out, 232, revision, page_size)
        out[PAGE:2 * PAGE] = out[:PAGE]
        for n, p in self.pages.items():
            out[(n + 1) * PAGE:(n + 2) * PAGE] = p
        return bytes(out)


# ---- SRUM --------------------------------------------------------------------------------------------------------------------------
NETWORK = "{973F5D5C-1D90-4944-BE8E-24B94231A174}"
APP_RESOURCE = "{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}"
IDMAP_COLS = [(1, "IdType", 2, 0), (2, "IdIndex", 4, 0), (256, "IdBlob", 11, 0)]
NET_COLS = [(1, "AutoIncId", 4, 0), (2, "TimeStamp", 8, 0), (3, "AppId", 4, 0), (4, "UserId", 4, 0), (5, "InterfaceLuid", 15, 0),
            (6, "L2ProfileId", 4, 0), (7, "L2ProfileFlags", 4, 0), (8, "BytesSent", 15, 0), (9, "BytesRecvd", 15, 0)]
APP_COLS = [(1, "AutoIncId", 4, 0), (2, "TimeStamp", 8, 0), (3, "AppId", 4, 0), (4, "UserId", 4, 0), (5, "ForegroundCycleTime", 15, 0),
            (6, "BackgroundCycleTime", 15, 0), (7, "FaceTime", 15, 0), (8, "ForegroundBytesRead", 15, 0), (9, "ForegroundBytesWritten", 15, 0)]


def sid_bytes(s: str) -> bytes:
    p = s.split("-")
    subs = [int(x) for x in p[3:]]
    return bytes([1, len(subs)]) + int(p[2]).to_bytes(6, "big") + struct.pack("<" + "I" * len(subs), *subs)


def srum(apps, users, net_rows, app_rows, *, state=3, per_leaf=40, extra_tables=()):
    """apps: {id: path} ; users: {id: SID} ; net_rows: [(ts, app, user, sent, recvd)] ; app_rows: [(ts, app, user, fg_cycles, bytes_read)]."""
    b = Builder()
    idm = [{1: 0, 2: i, 256: p} for i, p in apps.items()] + [{1: 3, 2: i, 256: sid_bytes(s)} for i, s in users.items()]
    for r in idm:
        if isinstance(r[256], str):
            r[256] = (r[256] + "\0").encode("utf-16-le")
    b.table("MSysObjids", [(1, "objid", 4, 0)], [])
    b.table("SruDbIdMapTable", IDMAP_COLS, idm, per_leaf)
    b.table(NETWORK, NET_COLS, [{1: n + 1, 2: ts, 3: a, 4: u, 5: 1, 6: 0, 7: 0, 8: s, 9: rv} for n, (ts, a, u, s, rv) in enumerate(net_rows)], per_leaf)
    b.table(APP_RESOURCE, APP_COLS, [{1: n + 1, 2: ts, 3: a, 4: u, 5: c, 6: 0, 7: 0, 8: rd, 9: 0} for n, (ts, a, u, c, rd) in enumerate(app_rows)], per_leaf)
    for name, cols, rows in extra_tables:
        b.table(name, cols, rows, per_leaf)
    return b.build(state=state)


# ---- WebCache ----------------------------------------------------------------------------------------------------------------------
CONTAINERS_COLS = [(1, "ContainerId", 15, 0), (2, "SetId", 4, 0), (3, "Flags", 4, 0), (128, "Name", 10, 1200), (129, "Directory", 10, 1200)]
ENTRY_COLS = [(1, "EntryId", 15, 0), (2, "ContainerId", 15, 0), (3, "AccessCount", 4, 0), (4, "AccessedTime", 15, 0), (5, "ModifiedTime", 15, 0),
              (256, "Url", 12, 1200), (257, "ResponseHeaders", 11, 0)]


def ft(y, mo, d, h=0, mi=0, s=0):
    return int((datetime(y, mo, d, h, mi, s, tzinfo=timezone.utc) - datetime(1601, 1, 1, tzinfo=timezone.utc)).total_seconds() * 10_000_000)


def download_blob(*strings) -> bytes:
    """A binary header followed by NUL-terminated UTF-16 strings, as the iedownload records observed in a real WebCacheV01.dat."""
    return b"\x89\0\0\0\x0b\0\0\0" + b"\0" * 200 + b"".join((s + "\0").encode("utf-16-le") for s in strings)


def webcache(containers, user="alice", state=3):
    """containers: [(id, name, [(url, accessed_ft, modified_ft, count, response_bytes_or_None)])]."""
    b = Builder()
    b.table("Containers", CONTAINERS_COLS, [{1: cid, 2: 0, 3: 0, 128: name, 129: f"C:\\Users\\{user}\\AppData\\Local\\Microsoft\\Windows\\{name}\\"}
                                            for cid, name, _r in containers])
    for cid, _name, rows in containers:
        b.table(f"Container_{cid}", ENTRY_COLS, [{1: n + 1, 2: cid, 3: c, 4: a, 5: m, 256: u, 257: resp} for n, (u, a, m, c, resp) in enumerate(rows)])
    return b.build(state=state)
