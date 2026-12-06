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

