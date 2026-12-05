"""Defines the inputs of the recorded REAL mmls fixtures (tests/fixtures/mmls). Every image is a raw 8 MiB disk: a hand-assembled MBR (struct.pack, the
layout is documented in the adapter) in sector 0 and GENUINE ext4 filesystems (built by mke2fs, see support_files.make_ext_image) copied into the
partitions at the stated sectors. Derived images change ONE thing and say so. The MBR is written by this module, not by fdisk/sfdisk (neither is
guaranteed to be present); that is a labelled simplification: the tables are minimal (CHS fields zero, no boot code)."""
import struct
from pathlib import Path

import support_files as sf

DISK_SECTORS = 16384                      # 8 MiB
P1, P2 = 2048, 8192                       # start sectors; each ext4 image is 2 MiB = 4096 sectors


def ent(boot: int, typ: int, start: int, n: int) -> bytes:
    return struct.pack("<B3sB3sII", boot, b"\0\0\0", typ, b"\0\0\0", start, n)


def mbr(ents, sig: bytes = b"\x55\xaa") -> bytes:
    m = bytearray(512)
    for i, e in enumerate(ents):
        m[446 + 16 * i:462 + 16 * i] = e
    m[510:512] = sig
    return bytes(m)


def disk(sector0: bytes, parts: dict, total=DISK_SECTORS) -> bytes:
    """parts: {start sector: content}"""
    img = bytearray(total * 512)
    img[0:512] = sector0
    for start, data in parts.items():
        img[start * 512:start * 512 + len(data)] = data
    return bytes(img)


def build(d: Path) -> dict:
    """name -> image path.
    two_ext4       two primary 0x83 partitions at 2048 and 8192, each a genuine ext4 (the healthy reference)
    one_ext4_swap  p1 genuine ext4 (0x83), p2 typed 0x82 (swap) with zero content
    typed_not_ext  p1 typed 0x83 but filled with zero bytes (label without a filesystem)
    four_primary   four primary partitions (2 genuine ext4, 2 zero-filled 0x83), no gap bigger than 0
    overlap        two_ext4 with p2's start moved to 4000 (overlaps p1)
    zero_len       two_ext4 with p2's length set to 0 (type 0x83 stays)
    extended       p1 ext4 + an extended partition (0x05) holding one logical 0x83 partition (own EBR at sector 8192)
    beyond_end     two_ext4 cut at 5 MiB: p2 starts inside the image but ends beyond it
    trunc_fatal    two_ext4 cut at 3000 bytes: both partitions start beyond the end (mmls refuses, exit 1)
    badsig         two_ext4 with the 0x55AA signature removed (kind detection must refuse it)
    gpt_protective an MBR whose only entry is type 0xEE (kind detection must refuse it)
    ntfs_boot      a sector with an NTFS OEM id and the 0x55AA signature (not an MBR)
    ext_with_55aa  a bare ext4 whose first sector also carries a plausible MBR (ambiguous; treated as ext_fs)"""
    a = sf.make_ext_image(d / "part.img").read_bytes()
    n = len(a) // 512
    out = {}

    def put(name, data):
        p = d / f"{name}.img"
        p.write_bytes(data)
        out[name] = p

    base = disk(mbr([ent(0x80, 0x83, P1, n), ent(0, 0x83, P2, n)]), {P1: a, P2: a})
    put("two_ext4", base)
    put("one_ext4_swap", disk(mbr([ent(0x80, 0x83, P1, n), ent(0, 0x82, P2, n)]), {P1: a}))
    put("typed_not_ext", disk(mbr([ent(0x80, 0x83, P1, n)]), {}))
    put("four_primary", disk(mbr([ent(0x80, 0x83, 2048, n), ent(0, 0x83, 4096 + 2048, n), ent(0, 0x83, 8192 + 2048, 1024), ent(0, 0x83, 12288 + 2048, 1024)]),
                             {2048: a, 4096 + 2048: a}))
    put("overlap", disk(mbr([ent(0x80, 0x83, P1, n), ent(0, 0x83, 4000, n)]), {P1: a}))
    put("zero_len", disk(mbr([ent(0x80, 0x83, P1, n), ent(0, 0x83, P2, 0)]), {P1: a, P2: a}))
    ebr = mbr([ent(0, 0x83, 1, n - 1)])
    put("extended", disk(mbr([ent(0x80, 0x83, P1, n), ent(0, 0x05, P2, 8192)]), {P1: a, P2: ebr, P2 + 1: a[: (n - 1) * 512]}))
    put("beyond_end", base[: 5 * 1024 * 1024])
    put("trunc_fatal", base[:3000])
    put("badsig", disk(mbr([ent(0x80, 0x83, P1, n), ent(0, 0x83, P2, n)], sig=b"\0\0"), {P1: a, P2: a}))
    put("gpt_protective", disk(mbr([ent(0, 0xEE, 1, DISK_SECTORS - 1)]), {}))
    ntfs = bytearray(512)
    ntfs[0:3] = b"\xeb\x52\x90"
    ntfs[3:11] = b"NTFS    "
    ntfs[446:462] = ent(0x80, 0x83, P1, n)       # even with a table-looking region, the NTFS OEM id wins
    ntfs[510:512] = b"\x55\xaa"
    put("ntfs_boot", disk(bytes(ntfs), {}))
    amb = bytearray(a)
    amb[446:462] = ent(0x80, 0x83, 100, 100)
    amb[510:512] = b"\x55\xaa"
    put("ext_with_55aa", bytes(amb))
    return out
