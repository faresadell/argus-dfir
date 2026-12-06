"""A minimal Compound File Binary WRITER for SYNTHETIC test fixtures (MS-CFB): flat root storage, small streams in the mini stream, large
ones in regular sectors. Options exercise version 4 (4096-byte sectors), DIFAT sectors and corrupt chains. Not used by the product."""
import struct

END, FREE, FATS, DIFS = 0xFFFFFFFE, 0xFFFFFFFF, 0xFFFFFFFD, 0xFFFFFFFC


def _dirent(name, typ, start, size, child=0xFFFFFFFF, right=0xFFFFFFFF):
    n = (name + "\0").encode("utf-16-le") if name is not None else b""
    return (n.ljust(64, b"\0") + struct.pack("<HBB", len(n), typ, 1) + struct.pack("<III", 0xFFFFFFFF, right, child) + b"\0" * 16 + b"\0" * 4
            + b"\0" * 16 + struct.pack("<IQ", start, size))


def build(streams, *, version=3, difat_fat_sectors=0, cycle=False):
    """streams: [(name, bytes)]. difat_fat_sectors: how many FAT sectors to list in a DIFAT sector instead of the header."""
    ss = 512 if version == 3 else 4096
    per = ss // 4
    small = [(n, b) for n, b in streams if len(b) < 4096]
    mini, mfat, mstart = b"", [], {}
    for n, b in small:
        k = max(1, (len(b) + 63) // 64)
        mstart[n] = len(mfat)
        mfat += [len(mfat) + i + 1 for i in range(k - 1)] + [END]
        mini += b.ljust(k * 64, b"\0")
    blobs = {}                                                          # name -> bytes laid in regular sectors
    nent = len(streams) + 1 + len({'/'.join(n.split('/')[:k]) for n, _ in streams for k in range(1, n.count('/') + 1)})
    dir_bytes = nent * 128
    plan = [("dir", dir_bytes), ("minifat", len(mfat) * 4), ("ministream", len(mini))] + [(n, len(b)) for n, b in streams if len(b) >= 4096]
    secs = {k: max(1, (v + ss - 1) // ss) if v else 0 for k, v in plan}
    content = sum(secs.values())
    nfat = 1
    while (content + nfat + (1 if difat_fat_sectors else 0)) > nfat * per:
        nfat += 1
    nfat = max(nfat, difat_fat_sectors + 1 if difat_fat_sectors else nfat)
    ndifat = 1 if difat_fat_sectors else 0
    fat = [FATS] * nfat + [DIFS] * ndifat
    starts = {}
    for k, _ in plan:
        if not secs[k]:
            starts[k] = END
            continue
        s0 = len(fat)
        starts[k] = s0
        fat += [s0 + i + 1 for i in range(secs[k] - 1)] + [END]
    if cycle:
        fat[starts["dir"]] = starts["dir"]                             # the directory chain points at itself
    fat += [FREE] * (nfat * per - len(fat))
    # directory: root, then one entry per storage and stream; each parent's children are chained through right-sibling links
    nodes = [("", None)]                                                # (path, stream name or None for storages/root)
    for n, _b in streams:
        parts = n.split("/")
        for k in range(1, len(parts)):
            sp = "/".join(parts[:k])
            if (sp, None) not in nodes:
                nodes.append((sp, None))
        nodes.append((n, n))
    idx = {path: i for i, (path, _s) in enumerate(nodes)}
    kids = {}
    for i, (path, _s) in enumerate(nodes[1:], 1):
        kids.setdefault(path.rsplit("/", 1)[0] if "/" in path else "", []).append(i)
    ents = []
    for i, (path, sname) in enumerate(nodes):
        ch = kids.get(path, [])
        child = ch[0] if ch else 0xFFFFFFFF
        parent = path.rsplit("/", 1)[0] if "/" in path else ""
        sib = kids.get(parent, []) if i else []
        right = sib[sib.index(i) + 1] if i and sib.index(i) + 1 < len(sib) else 0xFFFFFFFF
        if i == 0:
            ents.append(_dirent("Root Entry", 5, starts["ministream"], len(mini), child=child))
        elif sname is None:
            ents.append(_dirent(path.rsplit("/", 1)[-1], 1, 0, 0, child=child, right=right))
        else:
            b = dict(streams)[sname]
            ents.append(_dirent(path.rsplit("/", 1)[-1], 2, mstart[sname] if len(b) < 4096 else starts[sname], len(b), right=right))
    assert len(idx) == len(nodes)
    data = {"dir": b"".join(ents), "minifat": struct.pack(f"<{len(mfat)}I", *mfat) if mfat else b"", "ministream": mini}
    data.update({n: b for n, b in streams if len(b) >= 4096})
    header_fat = list(range(nfat))
    difat_list = header_fat[nfat - difat_fat_sectors:] if difat_fat_sectors else []
    header_fat = header_fat[:nfat - difat_fat_sectors] if difat_fat_sectors else header_fat
    hdr = bytes.fromhex("d0cf11e0a1b11ae1") + b"\0" * 16 + struct.pack("<HHHHH", 0x3E, version, 0xFFFE, 9 if version == 3 else 12, 6) + b"\0" * 6
    hdr += struct.pack("<IIIIIIIII", secs["dir"] if version == 4 else 0, nfat, starts["dir"], 0, 4096, starts["minifat"], secs["minifat"],
                       nfat if ndifat else END, ndifat)
    hdr += struct.pack("<109I", *(header_fat + [FREE] * (109 - len(header_fat))))
    out = [hdr.ljust(ss, b"\0")]
    fat_bytes = struct.pack(f"<{len(fat)}I", *fat)
    out += [fat_bytes[i * ss:(i + 1) * ss] for i in range(nfat)]
    if ndifat:
        out.append(struct.pack(f"<{per}I", *(difat_list + [FREE] * (per - 1 - len(difat_list)) + [END])))
    for k, _ in plan:
        if secs[k]:
            out.append(data[k].ljust(secs[k] * ss, b"\0"))
    return b"".join(out)


def destlist(entries, version=4):
    """DestList per libyal dtformats (rev. 0.0.8). entries: [(entry_number, hostname, filetime, pinned, path)]."""
    pinned = sum(1 for e in entries if e[3])
    out = struct.pack("<IIIfIIII", version, len(entries), pinned, 0.0, len(entries), 0, len(entries), 0)
    for num, host, ftv, pin, path in entries:
        p = path.encode("utf-16-le")
        head = b"\0" * 8 + b"\x11" * 64 + host.encode("ascii")[:16].ljust(16, b"\0") + struct.pack("<IIf", num, 0, 0.0) + struct.pack("<Qi", ftv, 0 if pin else -1)
        if version == 1:
            out += head + struct.pack("<H", len(path)) + p
        else:
            out += head + struct.pack("<II", 0, 3) + b"\0" * 8 + struct.pack("<H", len(path)) + p + b"\0" * 4
    return out


def jumplist(links, entries, version=4, **kw):
    """links: [bytes of an LNK]; streams are named 1, 2, ... in hexadecimal, like Windows names them."""
    return build([("DestList", destlist(entries, version))] + [(format(i + 1, "x"), b) for i, b in enumerate(links)], **kw)


def vba_compress(data: bytes) -> bytes:
    """MS-OVBA container without back-references: full 4096-byte chunks as raw chunks (header 0x3FFF), a shorter last chunk as literal tokens
    (valid, never smaller). Enough for fixtures, and checked against a published vector. A last chunk over 3640 bytes cannot be written this way."""
    out = bytearray(b"\x01")
    for i in range(0, max(len(data), 1), 4096):
        chunk = data[i:i + 4096]
        if len(chunk) == 4096:
            out += struct.pack("<H", 0x3FFF) + chunk
            continue
        if len(chunk) > 3640:
            raise ValueError("fixture compressor: last chunk too long for literal tokens")
        body = bytearray()
        for j in range(0, len(chunk), 8):
            body += b"\x00" + chunk[j:j + 8]
        out += struct.pack("<H", 0xB000 | (len(body) + 2 - 3)) + body
    return bytes(out)


def vba_project(modules, *, prefix="Macros", codepage=1252, cache=b"\xcc" * 50):
    """[(module_name, source)] -> streams for a VBA storage at <prefix>/VBA: a dir stream and one stream per module (cache bytes + source)."""
    rec = lambda rid, val: struct.pack("<HI", rid, len(val)) + val                       # noqa: E731
    base = f"{prefix}/VBA" if prefix else "VBA"                                          # OOXML vbaProject.bin keeps VBA at its root
    d = rec(0x0001, struct.pack("<I", 1)) + rec(0x0003, struct.pack("<H", codepage)) + rec(0x0004, b"Project")
    d += struct.pack("<HIIH", 0x0009, 4, 1, 1)                                         # PROJECTVERSION: Size field 4, 6 bytes of data
    d += rec(0x000F, struct.pack("<H", len(modules))) + rec(0x0013, b"\xff\xff")
    streams = []
    for name, src in modules:
        n = name.encode(f"cp{codepage}")
        d += rec(0x0019, n) + rec(0x001A, n) + rec(0x0032, name.encode("utf-16-le")) + rec(0x0031, struct.pack("<I", len(cache))) + rec(0x002B, b"")
        streams.append((f"{base}/{name}", cache + vba_compress(src.encode(f"cp{codepage}"))))
    d += rec(0x0010, b"")
    return [(f"{base}/dir", vba_compress(d)), (f"{base}/_VBA_PROJECT", b"\xcc\x61\xff\xff\x00\x00\x00")] + streams
