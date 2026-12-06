"""SYNTHETIC, reproducible Windows artifact builders, written from the public format specifications (MS-SHLLINK, the regf and SCCA layouts) and kept independent of the parsers:
test ground truth is chosen here as constants, never read back from a parser. These prove the parsers honour the documented layouts; they are NOT captures from a real Windows machine."""
from __future__ import annotations

import struct
import uuid

EPOCH = 116444736000000000


def ft(y, mo, d, h=0, mi=0, s=0, us=0):
    import datetime as dt
    t = dt.datetime(y, mo, d, h, mi, s, us, tzinfo=dt.timezone.utc)
    return EPOCH + int((t - dt.datetime(1970, 1, 1, tzinfo=dt.timezone.utc)).total_seconds()) * 10_000_000 + us * 10


def _pad(b, n=8):
    return b + b"\x00" * (-len(b) % n)


# ---- registry (regf) ---------------------------------------------------------------------------------------------------------------
class _Hbin:
    def __init__(self):
        self.buf = bytearray()

    def alloc(self, payload: bytes) -> int:
        body = _pad(payload + b"", 8)
        total = len(body) + 4
        total += -total % 8
        off = 0x20 + len(self.buf)
        self.buf += struct.pack("<i", -total) + body + b"\x00" * (total - 4 - len(body))
        return off


def reg_sz(s):
    return 1, (s + "\x00").encode("utf-16-le")


def reg_dword(n):
    return 4, struct.pack("<I", n)


def reg_bin(b):
    return 3, b


def build_hive(tree: dict, name="SYNTH") -> bytes:
    """tree = {"name", "ts": FILETIME, "values": [(name, (type, bytes))], "children": [tree...]}"""
    h = _Hbin()

    def write(node, parent):
        kids = [write(c, None) for c in node.get("children", [])]
        vals = []
        for vname, (typ, blob) in node.get("values", []):
            nm = vname.encode("ascii")
            if len(blob) <= 4:
                dsize, doff = 0x80000000 | len(blob), int.from_bytes(blob.ljust(4, b"\x00"), "little")
            elif len(blob) > 16344:                                                   # big data: db cell -> segment list -> 16344-byte segments
                segs = [h.alloc(blob[i:i + 16344]) for i in range(0, len(blob), 16344)]
                sl = h.alloc(b"".join(struct.pack("<I", x) for x in segs))
                dsize, doff = len(blob), h.alloc(b"db" + struct.pack("<HI", len(segs), sl))
            else:
                dsize, doff = len(blob), h.alloc(blob)
            vals.append(h.alloc(b"vk" + struct.pack("<HIIIHH", len(nm), dsize, doff, typ, 1, 0) + nm))
        vlist = h.alloc(b"".join(struct.pack("<I", v) for v in vals)) if vals else 0xFFFFFFFF
        slist = h.alloc(b"lh" + struct.pack("<H", len(kids)) + b"".join(struct.pack("<II", k, 0) for k in kids)) if kids else 0xFFFFFFFF
        nm = node["name"].encode("ascii")
        nk = bytearray(0x4C) + nm
        nk[0:2] = b"nk"
        struct.pack_into("<HQ", nk, 2, 0x20, node.get("ts", 0))                       # flags: ASCII name
        struct.pack_into("<IIIIIII", nk, 0x10, 0xFFFFFFFF, len(kids), 0, slist, 0xFFFFFFFF, len(vals), vlist)
        struct.pack_into("<H", nk, 0x48, len(nm))
        return h.alloc(bytes(nk))

    root = write(tree, None)
    body = bytes(h.buf)
    size = max(4096, -(-(len(body) + 0x20 + 8) // 4096) * 4096)
    free = size - 0x20 - len(body)
    hbin = b"hbin" + struct.pack("<II", 0, size) + b"\x00" * 20 + body + struct.pack("<i", free) + b"\x00" * (free - 4)
    base = bytearray(4096)
    base[0:4] = b"regf"
    struct.pack_into("<IIQIIII", base, 4, 1, 1, ft(2024, 3, 9, 10, 0, 0), 1, 5, 0, 1)
    struct.pack_into("<II", base, 0x24, root, size)
    base[0x30:0x30 + 2 * len(name)] = name.encode("utf-16-le")
    x = 0
    for i in range(127):
        x ^= struct.unpack_from("<I", base, i * 4)[0]
    struct.pack_into("<I", base, 0x1FC, 0xFFFFFFFE if x == 0xFFFFFFFF else (1 if x == 0 else x))
    return bytes(base) + hbin


# ---- AppCompatCache (ShimCache) values ---------------------------------------------------------------------------------------------
def _u16(p):
    return p.encode("utf-16-le")


def shim_win10(entries, header=0x34):
    """entries: [(path, FILETIME)]. Windows 10/11 layout: header, then '10ts' + unknown + size + (path len, path, FILETIME, data len, data)."""
    out = bytearray(struct.pack("<I", header) + b"\x00" * (header - 4))
    for path, t in entries:
        p = _u16(path)
        data = b"\x01\x02"
        body = struct.pack("<H", len(p)) + p + struct.pack("<QI", t, len(data)) + data
        out += b"10ts" + struct.pack("<II", 0x12345678, len(body)) + body
    return bytes(out)


def shim_win81(entries):
    """Windows 8.1 layout: 128-byte header, '10ts' entries with path, package name, insertion flags, shim flags, FILETIME, data."""
    out = bytearray(struct.pack("<I", 0x80) + b"\x00" * 124)
    for path, t, flags in entries:
        p, pk = _u16(path), _u16("")
        body = struct.pack("<H", len(p)) + p + struct.pack("<H", len(pk)) + pk + struct.pack("<IIQI", flags, 0, t, 0)
        out += b"10ts" + struct.pack("<II", 0, len(body)) + body
    return bytes(out)


def shim_win7(entries, x64=True):
    """Windows 7 layout: magic 0xBADC0FEE, count, 128-byte header, fixed-size entries (48 x64 / 32 x86), then the UTF-16 paths."""
    size = 48 if x64 else 32
    paths = [_u16(p) for p, _, _ in entries]
    base = 128 + size * len(entries)
    table, blob, off = b"", b"", base
    for (path, t, flags), p in zip(entries, paths):
        if x64:
            table += struct.pack("<HHIQQIIQQ", len(p), len(p) + 2, 0, off, t, flags, 0, 0, 0)
        else:
            table += struct.pack("<HHIQIIII", len(p), len(p) + 2, off, t, flags, 0, 0, 0)
        blob += p
        off += len(p)
    return struct.pack("<II", 0xBADC0FEE, len(entries)) + b"\x00" * 120 + table + blob


def system_hive(shim: bytes, current=1, extra_sets=()):
    """A SYSTEM hive with Select\\Current and ControlSet00N\\Control\\Session Manager\\AppCompatCache\\AppCompatCache."""
    def cs(n, value):
        return {"name": f"ControlSet{n:03d}", "children": [{"name": "Control", "children": [{"name": "Session Manager", "children": [
            {"name": "AppCompatCache", "ts": ft(2024, 3, 9, 9, 0), "values": [("AppCompatCache", reg_bin(value))]}]}]}]}
    kids = [{"name": "Select", "values": [("Current", reg_dword(current))]}, cs(current, shim)] + [cs(n, v) for n, v in extra_sets]
    return build_hive({"name": "ROOT", "ts": ft(2024, 3, 9), "children": kids}, name="SYSTEM")


# ---- LNK ---------------------------------------------------------------------------------------------------------------------------
def build_lnk(*, local_path, created, accessed, written, size, args=None, workdir=None, machine="WORKSTATION-7", vol_serial=0xA1B2C3D4, label="OS", unicode_strings=True):
    flags = 0x2 | 0x8 | 0x10 | (0x20 if args else 0) | (0x80 if unicode_strings else 0) | 0x1
    hdr = struct.pack("<I16sIIQQQIIIHHII", 0x4C, bytes.fromhex("0114020000000000c000000000000046"), flags, 0x20, created, accessed, written, size, 0, 1, 0, 0, 0, 0)
    idlist = struct.pack("<H", 2) + b"\x00\x00"
    lbl = label.encode("ascii") + b"\x00"
    vol = struct.pack("<IIII", 16 + len(lbl), 3, vol_serial, 16) + lbl
    base = local_path.encode("cp1252") + b"\x00"
    li_hdr = 28
    li = struct.pack("<IIIIIII", li_hdr + len(vol) + len(base) + 1, li_hdr, 1, li_hdr, li_hdr + len(vol), 0, li_hdr + len(vol) + len(base)) + vol + base + b"\x00"

    def sd(s):
        return struct.pack("<H", len(s)) + (s.encode("utf-16-le") if unicode_strings else s.encode("cp1252"))
    # HasName (0x04) is not set; the first string is RELATIVE_PATH, then WORKING_DIR, then ARGUMENTS
    strings = sd(".\\" + local_path.rsplit("\\", 1)[-1]) + sd(workdir or "C:\\") + (sd(args) if args else b"")
    tracker = struct.pack("<IIII", 0x60, 0xA0000003, 0x58, 0) + machine.encode("ascii").ljust(16, b"\x00") + uuid.UUID("11111111-2222-3333-4444-555555555555").bytes_le \
        + uuid.UUID("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee").bytes_le + b"\x00" * 32
    tracker = tracker[:0x60]
    return hdr + idlist + li + strings + tracker + struct.pack("<I", 0)


# ---- Prefetch ----------------------------------------------------------------------------------------------------------------------
def build_prefetch(version, *, exe, path_hash, run_count, last_runs, files, volume_device, volume_serial, volume_created):
    hdr_len = {17: 0x98, 23: 0xF0, 26: 0xF8}[version]
    vstride = 40 if version == 17 else 104
    names = b"".join((f + "\x00").encode("utf-16-le") for f in files)
    n_off = hdr_len
    v_off = n_off + len(names)
    v_off += -v_off % 8
    dev = (volume_device + "\x00").encode("utf-16-le")
    vol = struct.pack("<IIQI", vstride, len(volume_device) + 1, volume_created, volume_serial).ljust(vstride, b"\x00")      # device-path offset is relative to the volumes block
    body = bytearray(hdr_len)
    struct.pack_into("<I4sI", body, 0, version, b"SCCA", 0x0F)
    body[0x10:0x10 + 60] = (exe + "\x00").encode("utf-16-le").ljust(60, b"\x00")[:60]
    struct.pack_into("<II", body, 0x4C, int(path_hash, 16), 0)
    struct.pack_into("<IIIIIIII", body, 0x54, hdr_len, 0, hdr_len, 0, n_off, len(names), v_off, 1)
    struct.pack_into("<I", body, 0x74, len(vol) + len(dev))
    if version == 17:
        struct.pack_into("<Q", body, 0x78, last_runs[0])
        struct.pack_into("<I", body, 0x90, run_count)
    elif version == 23:
        struct.pack_into("<Q", body, 0x80, last_runs[0])
        struct.pack_into("<I", body, 0x98, run_count)
    else:
        for i, t in enumerate(last_runs[:8]):
            struct.pack_into("<Q", body, 0x80 + 8 * i, t)
        struct.pack_into("<I", body, 0xD0, run_count)
    out = bytes(body) + names
    out += b"\x00" * (v_off - len(out)) + vol + dev
    out = bytearray(out)
    struct.pack_into("<I", out, 0x0C, len(out))
    return bytes(out)


# ---- EVTX ----------------------------------------------------------------------------------------------------------------------------
import zlib  # noqa: E402

_T_STR, _T_U8, _T_U16, _T_U32, _T_U64, _T_FT = 1, 4, 6, 8, 10, 17


class _Chunk:
    def __init__(self):
        self.b = bytearray(0x200)
        self.names = {}
        self.templates = {}


def _name_field(ch, buf_pos, nm):
    """Name field to be written at absolute chunk position buf_pos: inline struct when first seen, else a back-reference."""
    if nm in ch.names:
        return struct.pack("<I", ch.names[nm])
    ch.names[nm] = buf_pos + 4
    enc = nm.encode("utf-16-le")
    return struct.pack("<I", buf_pos + 4) + struct.pack("<IHH", 0, 0, len(nm)) + enc + b"\x00\x00"


def _val_tok(spec):
    if spec[0] == "lit":
        s = spec[1]
        return b"\x05\x01" + struct.pack("<H", len(s)) + s.encode("utf-16-le")
    return struct.pack("<BHB", 0x0D, spec[1], spec[2])          # ("sub", index, type)


def _element(ch, base, nm, attrs, content):
    """Serialise one element whose first byte is at absolute chunk position `base`. content items: ("el", nm, attrs, content) | ("sub", idx, type) | ("t", text)."""
    has_attr = bool(attrs)
    out = bytearray()
    out += struct.pack("<BHI", 0x41 if has_attr else 0x01, 0xFFFF, 0)
    out += _name_field(ch, base + len(out), nm)
    if has_attr:
        ab = bytearray()
        for an, spec in attrs:
            ab += b"\x06"
            ab += _name_field(ch, base + len(out) + 4 + len(ab), an)
            ab += _val_tok(spec)
        out += struct.pack("<I", len(ab)) + ab
    if not content:
        out += b"\x03"
    else:
        out += b"\x02"
        for item in content:
            if item[0] == "el":
                out += _element(ch, base + len(out), item[1], item[2], item[3])
            elif item[0] == "sub":
                out += struct.pack("<BHB", 0x0D, item[1], item[2])
            else:
                out += b"\x05\x01" + struct.pack("<H", len(item[1])) + item[1].encode("utf-16-le")
        out += b"\x04"
    struct.pack_into("<I", out, 3, len(out) - 7)
    return bytes(out)


def _template_body(ch, base, data_names, embedded=False):
    sub = lambda i, t: ("sub", i, t)  # noqa: E731
    system = ("el", "System", [], [
        ("el", "Provider", [("Name", ("sub", 0, _T_STR))], []), ("el", "EventID", [], [sub(1, _T_U16)]), ("el", "Level", [], [sub(2, _T_U8)]),
        ("el", "TimeCreated", [("SystemTime", ("sub", 3, _T_FT))], []), ("el", "EventRecordID", [], [sub(4, _T_U64)]),
        ("el", "Execution", [("ProcessID", ("sub", 5, _T_U32)), ("ThreadID", ("sub", 6, _T_U32))], []), ("el", "Channel", [], [sub(7, _T_STR)]),
        ("el", "Computer", [], [sub(8, _T_STR)]), ("el", "Security", [("UserID", ("sub", 9, _T_STR))], [])])
    data = ("el", "EventData", [], [("el", "Data", [("Name", ("lit", n))], [sub(10 + i, _T_STR)]) for i, n in enumerate(data_names)])
    body = b"\x0f\x01\x01\x00" + _element(ch, base + 4, "Event", [("xmlns", ("lit", "http://schemas.microsoft.com/win/2004/08/events/event"))],
                                           [system, sub(10, 0x21) if embedded else data])
    return body + b"\x00"


def _embedded_eventdata(ch, start, items):
    """An embedded BinXml value (type 0x21) whose first byte lands at chunk offset `start`: its own template instance (EventData), defined inline
    the first time and BACK-REFERENCED by chunk offset afterwards, as Windows writes it."""
    names = tuple(n for n, _ in items)
    key = ("embedded",) + names
    out = bytearray(b"\x0f\x01\x01\x00")
    if key in ch.templates:
        out += struct.pack("<BBII", 0x0C, 1, 99, ch.templates[key])
    else:
        def_pos = start + len(out) + 10
        ch.templates[key] = def_pos
        sub = lambda i: ("sub", i, _T_STR)  # noqa: E731
        body = _element(ch, def_pos + 24, "EventData", [], [("el", "Data", [("Name", ("lit", n))], [sub(i)]) for i, n in enumerate(names)]) + b"\x00"
        out += struct.pack("<BBII", 0x0C, 1, 99, def_pos) + struct.pack("<I", 0) + b"\x00" * 16 + struct.pack("<I", len(body)) + body
    vals = [(str(v) + "\x00").encode("utf-16-le") for _, v in items]
    out += struct.pack("<I", len(vals)) + b"".join(struct.pack("<HBB", len(v), _T_STR, 0) for v in vals) + b"".join(vals)
    return bytes(out)


def build_evtx(events, *, corrupt_chunk_crc=False, embedded_eventdata=False):
    """events: list of dicts(provider,event_id,level,ts,record_id,pid,tid,channel,computer,sid,data=[(name,value)...]). One chunk (enough for tests)."""
    ch = _Chunk()
    rp = 0x200
    first_id = events[0]["record_id"]
    total = 0
    last_start = rp
    for e in events:
        rec = bytearray(b"\x2a\x2a\x00\x00" + struct.pack("<IQQ", 0, e["record_id"], e["ts"]))
        names = tuple(n for n, _ in e["data"])
        s16 = lambda s: (s + "\x00").encode("utf-16-le")  # noqa: E731
        vals = [(_T_STR, s16(e["provider"])), (_T_U16, struct.pack("<H", e["event_id"])), (_T_U8, bytes([e["level"]])), (_T_FT, struct.pack("<Q", e["ts"])),
                (_T_U64, struct.pack("<Q", e["record_id"])), (_T_U32, struct.pack("<I", e.get("pid", 4))), (_T_U32, struct.pack("<I", e.get("tid", 8))),
                (_T_STR, s16(e["channel"])), (_T_STR, s16(e["computer"])), (_T_STR, s16(e.get("sid", "S-1-5-18")))]
        if not embedded_eventdata:
            vals += [(_T_STR, s16(str(v))) for _, v in e["data"]]
        rec += b"\x0f\x01\x01\x00"
        tid = len(names) + 1
        names = ("outer-embedded",) if embedded_eventdata else names
        if names in ch.templates:
            rec += struct.pack("<BBII", 0x0C, 1, tid, ch.templates[names])
        else:
            def_pos = rp + len(rec) + 10
            ch.templates[names] = def_pos
            body = _template_body(ch, def_pos + 24, names, embedded=embedded_eventdata)
            rec += struct.pack("<BBII", 0x0C, 1, tid, def_pos) + struct.pack("<I", 0) + b"\x00" * 16 + struct.pack("<I", len(body)) + body
        if embedded_eventdata:                       # value 10 is embedded BinXml: its absolute position is known once the others are laid out
            start = rp + len(rec) + 4 + 4 * (len(vals) + 1) + sum(len(v) for _, v in vals)
            vals.append((0x21, _embedded_eventdata(ch, start, e["data"])))
        rec += struct.pack("<I", len(vals)) + b"".join(struct.pack("<HBB", len(v), t, 0) for t, v in vals) + b"".join(v for _, v in vals)
        total = len(rec) + 4
        struct.pack_into("<I", rec, 4, total)
        rec += struct.pack("<I", total)
        ch.b += b"\x00" * (rp - len(ch.b))
        ch.b += rec
        last_start = rp
        rp += total
    free = rp
    last_id = events[-1]["record_id"]
    ch.b[0:8] = b"ElfChnk\x00"
    struct.pack_into("<QQQQIII", ch.b, 8, first_id, last_id, first_id, last_id, 128, last_start, free)
    struct.pack_into("<I", ch.b, 0x34, (zlib.crc32(bytes(ch.b[0x200:free])) & 0xFFFFFFFF) ^ (1 if corrupt_chunk_crc else 0))
    ch.b = bytearray(ch.b) + b"\x00" * (0x10000 - len(ch.b))
    struct.pack_into("<I", ch.b, 0x7C, zlib.crc32(bytes(ch.b[:0x78]) + bytes(ch.b[0x80:0x200])) & 0xFFFFFFFF)
    hdr = bytearray(4096)
    hdr[0:8] = b"ElfFile\x00"
    struct.pack_into("<QQQIHHHH", hdr, 8, 0, 0, last_id + 1, 128, 1, 3, 4096, 1)
    struct.pack_into("<I", hdr, 0x7C, zlib.crc32(bytes(hdr[:120])) & 0xFFFFFFFF)
    return bytes(hdr) + bytes(ch.b)


# ---- NTFS $MFT (SYNTHETIC records built from the documented FILE record / attribute layouts) ---------------------------------------------------------
def _mft_attr(typ, content=b"", name="", nonres_size=None, attr_id=0):
    nm = name.encode("utf-16-le")
    if nonres_size is not None:                                    # non-resident $DATA: header with sizes and an empty run list
        hdr = struct.pack("<IIBBHHH", typ, 0, 1, len(name), 0x40, 0, attr_id) + struct.pack("<QQHHI", 0, 0, 0x40 + len(nm), 0, 0)
        hdr += struct.pack("<QQQ", nonres_size, nonres_size, nonres_size)
        body = _pad(hdr + nm + b"\x00")
    else:
        coff = (0x18 + len(nm) + 7) & ~7
        hdr = struct.pack("<IIBBHHHIHBB", typ, 0, 0, len(name), 0x18, 0, attr_id, len(content), coff, 0, 0)
        body = _pad(hdr + nm.ljust(coff - 0x18, b"\0") + content)
    return body[:4] + struct.pack("<I", len(body)) + body[8:]


def mft_record(num, *, name=None, parent=5, parent_seq=None, seq=1, in_use=True, is_dir=False, si=None, fn=None, size=None, streams=(), dos_name=None,
               base=0, torn=False):
    """One 1024-byte FILE record with fixups applied. si/fn: four FILETIMEs (created, modified, mft_modified, accessed). streams: (name, bytes) resident
    or (name, int) non-resident size."""
    attrs = b""
    si = si or (0, 0, 0, 0)
    attrs += _mft_attr(0x10, struct.pack("<4Q", *si) + b"\0" * 40)
    for nm, ns in ([(dos_name, 2)] if dos_name else []) + ([(name, 1)] if name is not None else []):
        f = fn or si
        attrs += _mft_attr(0x30, struct.pack("<Q4QQQII", parent | ((parent_seq if parent_seq is not None else (5 if parent == 5 else 1)) << 48), *f, 0, size or 0, 0, 0)
                           + bytes([len(nm), ns]) + nm.encode("utf-16-le"))
    if not is_dir:
        attrs += _mft_attr(0x80, nonres_size=size or 0) if size and size > 600 else _mft_attr(0x80, b"\0" * (size or 0))
    for sn, sv in streams:
        attrs += _mft_attr(0x80, nonres_size=sv, name=sn) if isinstance(sv, int) else _mft_attr(0x80, sv, name=sn)
    first = 0x38
    used = first + len(attrs) + 8
    rec = bytearray(1024)
    flags = (1 if in_use else 0) | (2 if is_dir else 0)
    struct.pack_into("<4sHHQHHHHIIQHHI", rec, 0, b"FILE", 0x30, 3, 0, seq, 1, first, flags, used, 1024, base, 0, 0, num)
    rec[first:first + len(attrs)] = attrs
    rec[first + len(attrs):first + len(attrs) + 4] = b"\xff\xff\xff\xff"
    usn = b"\x07\x00"
    rec[0x30:0x32] = usn
    for i in (1, 2):
        end = i * 512
        rec[0x30 + 2 * i:0x32 + 2 * i] = rec[end - 2:end]
        rec[end - 2:end] = usn if not (torn and i == 2) else b"\x99\x99"
    return bytes(rec)


def build_mft(records: dict, total=None) -> bytes:
    """records: {number: bytes of mft_record}. Slots 0 ($MFT) and 5 (root) are filled in when absent; others stay zeroed (never used)."""
    t0 = ft(2022, 1, 10, 9, 0, 0, 123456)
    recs = dict(records)
    recs.setdefault(0, mft_record(0, name="$MFT", parent=5, si=(t0,) * 4))
    recs.setdefault(5, mft_record(5, name=".", parent=5, is_dir=True, seq=5, parent_seq=5, si=(t0,) * 4))
    n = total or max(recs) + 1
    return b"".join(recs.get(i, b"\0" * 1024) for i in range(n))


# ---- NTFS $UsnJrnl:$J (SYNTHETIC USN_RECORD_V2/V3 built from the documented layouts) -----------------------------------------------------
def usn_record(usn, ts, reason, name, record=1000, parent=500, version=2, attrs=0x20):
    nm = name.encode("utf-16-le")
    if version == 2:
        body = struct.pack("<IHHQQqqIIIIHH", 0, 2, 0, record | (1 << 48), parent | (1 << 48), usn, ts, reason, 0, 0, attrs, len(nm), 60) + nm
    else:
        body = struct.pack("<IHH", 0, 3, 0) + (record | (1 << 48)).to_bytes(16, "little") + (parent | (1 << 48)).to_bytes(16, "little") \
            + struct.pack("<qqIIIIHH", usn, ts, reason, 0, 0, attrs, len(nm), 76) + nm
    body = _pad(body)
    return struct.pack("<I", len(body)) + body[4:]


def build_usn(records, sparse=0, pad_pages=True):
    """records: list of usn_record bytes. Optional leading zeros (the sparse region); records are packed into 4096-byte pages like NTFS."""
    out, page = bytearray(b"\0" * sparse), bytearray()
    for r in records:
        if pad_pages and len(page) + len(r) > 4096:
            out += page.ljust(4096, b"\0")
            page = bytearray()
        page += r
    out += page
    return bytes(out)


def recycle_i(path: str, size: int, deleted_ft: int, version: int = 2) -> bytes:
    """A Recycle Bin $I file: version 1 (Vista-8.1, fixed 520-byte path) or version 2 (Windows 10/11, length-prefixed path)."""
    import struct
    if version == 1:
        return struct.pack("<qqq", 1, size, deleted_ft) + path.encode("utf-16-le")[:518].ljust(520, b"\0")
    p = (path + "\0").encode("utf-16-le")
    return struct.pack("<qqqI", 2, size, deleted_ft, len(p) // 2) + p


def task_xml(*, command="C:\\Windows\\System32\\cleanmgr.exe", arguments="", user="S-1-5-18", hidden=False, date="2024-06-01T03:04:05",
             uri="\\Microsoft\\Windows\\DiskCleanup\\SilentCleanup", triggers="<LogonTrigger><Enabled>true</Enabled></LogonTrigger>",
             encoding="utf-16") -> bytes:
    """A Task Scheduler task definition as Windows stores it (UTF-16 with BOM by default)."""
    x = (f'<?xml version="1.0" encoding="UTF-16"?>\n<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">\n'
         f"  <RegistrationInfo><Date>{date}</Date><Author>CORP\\bob</Author><URI>{uri}</URI></RegistrationInfo>\n"
         f"  <Triggers>{triggers}</Triggers>\n"
         f'  <Principals><Principal id="Author"><UserId>{user}</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>\n'
         f"  <Settings><Hidden>{'true' if hidden else 'false'}</Hidden><Enabled>true</Enabled></Settings>\n"
         f'  <Actions Context="Author"><Exec><Command>{command}</Command><Arguments>{arguments}</Arguments></Exec></Actions>\n</Task>\n')
    return x.encode(encoding)


def custom_dest(categories, *, version=2, footer=0xBABFFBAB, trailing=b"") -> bytes:
    """A custom destinations Jump List (*.customDestinations-ms) per the libyal dtformats layout: header (version, category count, 4 empty bytes),
    then per category its type, its body and the footer signature. categories: ("custom", name, [lnk, ...]) / ("known", 1|2) / ("tasks", [lnk, ...]);
    an entry given as (clsid_bytes, data) is written with that class identifier instead of the Shell Link one."""
    import struct
    lnk_clsid = bytes.fromhex("0114020000000000c000000000000046")
    out = struct.pack("<III", version, len(categories), 0)

    def entries(lst):
        b = struct.pack("<I", len(lst))
        for e in lst:
            b += (e[0] + e[1]) if isinstance(e, tuple) else (lnk_clsid + e)
        return b
    for c in categories:
        if c[0] == "custom":
            nm = c[1].encode("utf-16-le")
            out += struct.pack("<IH", 0, len(c[1])) + nm + entries(c[2])
        elif c[0] == "known":
            out += struct.pack("<II", 1, c[1])
        else:
            out += struct.pack("<I", 2) + entries(c[1])
        out += struct.pack("<I", footer)
    return out + trailing
