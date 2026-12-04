"""ext2/3/4 superblock reader (the 1024 bytes at offset 1024). Read-only metadata: nothing about files, directories or deleted data is claimed."""
from __future__ import annotations

import struct
import uuid
from datetime import datetime, timezone
from typing import Optional

# Names are the ones dumpe2fs prints (e2fsprogs lib/e2p/feature.c); bits as in the kernel's ext4.h. Checked against real images in tests/unit.
COMPAT = {0x1: "dir_prealloc", 0x2: "imagic_inodes", 0x4: "has_journal", 0x8: "ext_attr", 0x10: "resize_inode", 0x20: "dir_index"}
INCOMPAT = {0x2: "filetype", 0x4: "needs_recovery", 0x8: "journal_dev", 0x10: "meta_bg", 0x40: "extent", 0x80: "64bit", 0x200: "flex_bg", 0x400: "ea_inode",
            0x2000: "metadata_csum_seed", 0x10000: "encrypt", 0x20000: "casefold"}
RO_COMPAT = {0x1: "sparse_super", 0x2: "large_file", 0x4: "btree_dir", 0x8: "huge_file", 0x10: "uninit_bg", 0x20: "dir_nlink", 0x40: "extra_isize", 0x100: "quota",
             0x400: "metadata_csum"}


def _t(v: int) -> Optional[str]:
    return datetime.fromtimestamp(v, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if v else None


def _names(v: int, table: dict) -> list:
    return sorted(n for b, n in table.items() if v & b)


def parse(data: bytes) -> dict:
    sb = data[1024:2048]
    if len(sb) < 264 or struct.unpack("<H", sb[56:58])[0] != 0xEF53:
        raise ValueError("no ext2/3/4 superblock (magic 0xEF53 at offset 1080)")
    (inodes, blocks_lo, _r, free_lo, free_inodes, first_data, log_bs) = struct.unpack("<7I", sb[0:28])
    bpg, _fpg, ipg, mtime, wtime = struct.unpack("<5I", sb[32:52])
    mnt, max_mnt, magic, state, errors = struct.unpack("<HhHHH", sb[52:62])
    lastcheck, = struct.unpack("<I", sb[64:68])
    rev, = struct.unpack("<I", sb[76:80])
    compat, incompat, ro = struct.unpack("<3I", sb[92:104])
    if log_bs > 6:
        raise ValueError("implausible block size in the superblock")
    bs = 1024 << log_bs
    blocks = blocks_lo
    if incompat & 0x80:
        blocks |= struct.unpack("<I", sb[336:340])[0] << 32
    feats = _names(compat, COMPAT) + _names(incompat, INCOMPAT) + _names(ro, RO_COMPAT)
    mkfs, = struct.unpack("<I", sb[264:268]) if len(sb) >= 268 else (0,)
    fs_type = "ext4" if incompat & (0x40 | 0x80 | 0x200) or ro & (0x8 | 0x20 | 0x40) else "ext3" if compat & 0x4 else "ext2"
    return {"fs_type_guess": fs_type, "block_size": bs, "blocks": blocks, "block_count_bytes": blocks * bs, "inodes": inodes, "free_inodes": free_inodes, "revision": rev,
            "uuid": str(uuid.UUID(bytes=bytes(sb[104:120]))), "label": bytes(sb[120:136]).split(b"\0")[0].decode("utf-8", "replace")[:16],
            "last_mounted_path": bytes(sb[136:200]).split(b"\0")[0].decode("utf-8", "replace")[:64], "mount_count": mnt,
            "state": {"clean": bool(state & 1), "errors_detected": bool(state & 2), "orphans_being_recovered": bool(state & 4)},
            "features": feats, "needs_recovery": bool(incompat & 0x4),
            "times": {"mkfs": _t(mkfs), "last_mount": _t(mtime), "last_write": _t(wtime), "last_check": _t(lastcheck)}}
