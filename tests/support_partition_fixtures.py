"""Raw DOS/MBR disks for the Phase 12 tests (partition-aware filesystem analysis). Genuine ext2/ext3/ext4 filesystems built by mke2fs/debugfs
(support_files.make_ext_image) are copied into partitions of a hand-assembled MBR (support_mmls_fixtures: struct.pack, no fdisk; labelled
simplification). Same inputs give the same bytes (fixed UUID, fake time)."""
from pathlib import Path

import support_files as sf
import support_mmls_fixtures as mf

FILES_A = {"docs/a.txt": (b"hello\n", 1714557600), "docs/b.txt": (b"bee\n", 1714557601), "top.bin": (b"x" * 300, 1714557700)}
FILES_B = {"other/c.txt": (b"cee\n", 1714558000), "top2.bin": (b"y" * 100, 1714558100)}
P1, P2 = 2048, 8192
SECTORS = mf.DISK_SECTORS                          # 8 MiB disks


def build(d: Path) -> dict:
    """name -> disk path (and 'fs_<fstype>[_b]' -> the bare filesystem image used inside).
    one_ext4 / one_ext3 / one_ext2   one primary partition at sector 2048 (type 0x83) holding that filesystem (known files FILES_A)
    multi                            ext4(FILES_A)@2048 and ext3(FILES_B)@8192, both 0x83
    beyond_end                       `multi` cut at 5 MiB: partition 2 starts inside the image but ends beyond it (mmls lists it)
    fs_bigger_than_partition         ext4 of 2 MiB inside a partition of only 1 MiB (the filesystem declares more than the partition has)
    zeros_typed_linux                type 0x83 but only zero bytes (no filesystem)
    ext_typed_ntfs                   a genuine ext4 in a partition typed 0x07 (the type code lies)
    overlap                          two 0x83 entries that overlap (the first holds ext4)
    extended                         primary ext4 + an extended container with one logical ext4 (table 1)
    four_primary                     four primary 0x83 partitions: ext4, ext3, ext2 and zeros"""
    out = {}
    fs = {t: sf.make_ext_image(d / f"fs_{t}.img", FILES_A, fstype=t) for t in ("ext4", "ext3", "ext2")}
    fs_b = sf.make_ext_image(d / "fs_ext3_b.img", FILES_B, fstype="ext3")
    for t, p in fs.items():
        out[f"fs_{t}"] = p
    out["fs_ext3_b"] = fs_b
    a, b = fs["ext4"].read_bytes(), fs_b.read_bytes()
    na, nb = len(a) // 512, len(b) // 512

    def put(name, data):
        p = d / f"{name}.img"
        p.write_bytes(data)
        out[name] = p

    for t in ("ext4", "ext3", "ext2"):
        data = fs[t].read_bytes()
        put(f"one_{t}", mf.disk(mf.mbr([mf.ent(0x80, 0x83, P1, len(data) // 512)]), {P1: data}))
    multi = mf.disk(mf.mbr([mf.ent(0x80, 0x83, P1, na), mf.ent(0, 0x83, P2, nb)]), {P1: a, P2: b})
    put("multi", multi)
    put("beyond_end", multi[: 5 * 1024 * 1024])
    put("fs_bigger_than_partition", mf.disk(mf.mbr([mf.ent(0x80, 0x83, P1, na // 2)]), {P1: a[: (na // 2) * 512]}))
    put("zeros_typed_linux", mf.disk(mf.mbr([mf.ent(0x80, 0x83, P1, na)]), {}))
    put("ext_typed_ntfs", mf.disk(mf.mbr([mf.ent(0x80, 0x07, P1, na)]), {P1: a}))
    put("overlap", mf.disk(mf.mbr([mf.ent(0x80, 0x83, P1, na), mf.ent(0, 0x83, 4000, na)]), {P1: a}))
    ebr = mf.mbr([mf.ent(0, 0x83, 1, nb - 1)])
    put("extended", mf.disk(mf.mbr([mf.ent(0x80, 0x83, P1, na), mf.ent(0, 0x05, P2, 8192)]), {P1: a, P2: ebr, P2 + 1: b[: (nb - 1) * 512]}))
    e2, e3 = fs["ext2"].read_bytes(), fs["ext3"].read_bytes()
    put("four_primary", mf.disk(mf.mbr([mf.ent(0x80, 0x83, 2048, na), mf.ent(0, 0x83, 2048 + 4096, len(e3) // 512),
                                         mf.ent(0, 0x83, 2048 + 8192, len(e2) // 512), mf.ent(0, 0x83, 2048 + 12288, 1024)]),
                                {2048: a, 2048 + 4096: e3, 2048 + 8192: e2}))
    return out
