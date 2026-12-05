"""Defines the inputs of the recorded REAL Sleuth Kit fixtures (tests/fixtures/sleuthkit) so the integration test can rebuild and compare them."""
import hashlib
from pathlib import Path

import support_files as sf

WEIRD = {"nl\nname": (b"a", 1714557601), "tab\tname": (b"b", 1714557602), "ünï.txt": (b"c", 1714557603),
         "\udcff\udcfebad": (b"d", 1714557604), "fake (deleted)": (b"e", 1714557605), "x -> y": (b"f", 1714557606)}


def junk() -> bytes:
    return b"".join(hashlib.sha256(b"argus-junk-%d" % i).digest() for i in range(128))      # 4096 reproducible pseudo-random bytes


def build_all(d: Path) -> dict:
    """name -> image path"""
    out = {"basic": sf.make_ext_image(d / "basic.img", delete=("big.bin",), links={"link": "docs/a.txt"}),
           "weird": sf.make_ext_image(d / "weird.img", WEIRD, links={"sl": "a -> b"})}
    (d / "junk.img").write_bytes(junk())
    out["junk"] = d / "junk.img"
    (d / "truncated.img").write_bytes(out["basic"].read_bytes()[:100000])
    out["truncated"] = d / "truncated.img"
    return out


# ---- Phase 11: damaged / partial images (REAL images built from a healthy one by documented byte-level changes) --------------------------------
QFILES = {f"d{i}/f{j}": (b"data%d" % j * 50, 1714557600 + j) for i in range(4) for j in range(10)}    # 4 dirs x 10 files


def _blocks(img: Path, path: str) -> list:
    import subprocess
    out = subprocess.run(["debugfs", "-R", f"blocks {path}", str(img)], capture_output=True, text=True).stdout.split()
    return [int(x) for x in out]


def build_quality(d: Path) -> dict:
    """name -> image path. Every image is derived from `q_ok` (a healthy 4 MiB ext4, 4 directories x 10 files) by ONE change:
    zero_dir       the data block of /d1 zeroed (10 entries unreachable)         root_zero   the data block(s) of / zeroed
    garbage_dir    the data block of /d2 overwritten with a byte ramp             trunc_half  second half of the image cut off (metadata is in the first half)
    trunc_10k      cut to 10 KiB                                                  gdt_zero    group descriptor table zeroed
    inodes_ff      first 8 KiB of the inode table set to 0xFF                    recovery    superblock INCOMPAT_RECOVER flag set (journal 'needs recovery')
    err_state      superblock state = ERROR_FS                                    longer      100000 zero bytes appended
    deleted        /d3/f0 removed with debugfs (an honest, consistent deletion)
    deleted10      all of /d0 removed with debugfs (10 unallocated entries still named in the directory)
    deleted10_zero deleted10 with the /d0 directory block then zeroed: TSK still finds the 10 unallocated inodes but can only list them as
                   /$OrphanFiles/OrphanFile-<inode> (names and directory lost)
    mtime_edit     /d3/f0 mtime changed with debugfs: a legitimate-looking listing with a WRONG timestamp (undetectable by design)"""
    import struct
    import subprocess
    base = sf.make_ext_image(d / "q_ok.img", QFILES, size="4M")
    data = base.read_bytes()
    out = {"ok": base}

    def put(name, b):
        p = d / f"q_{name}.img"
        p.write_bytes(bytes(b))
        out[name] = p

    def zero_blocks(path, fill=None):
        b = bytearray(data)
        for blk in _blocks(base, path):
            b[blk * 1024:(blk + 1) * 1024] = fill or b"\0" * 1024
        return b

    put("zero_dir", zero_blocks("/d1"))
    put("root_zero", zero_blocks("/"))
    put("garbage_dir", zero_blocks("/d2", bytes(range(256)) * 4))
    put("trunc_half", data[:len(data) // 2])
    put("trunc_10k", data[:10240])
    b = bytearray(data)
    b[2048:3072] = b"\0" * 1024
    put("gdt_zero", b)
    itable = struct.unpack_from("<I", data, 2048 + 8)[0]
    b = bytearray(data)
    b[itable * 1024:itable * 1024 + 8192] = b"\xff" * 8192
    put("inodes_ff", b)
    b = bytearray(data)
    struct.pack_into("<I", b, 1024 + 96, struct.unpack_from("<I", b, 1024 + 96)[0] | 0x4)
    put("recovery", b)
    b = bytearray(data)
    struct.pack_into("<H", b, 1024 + 58, 2)
    put("err_state", b)
    put("longer", data + b"\0" * 100000)
    files = dict(QFILES)
    sf.make_ext_image(d / "q_deleted.img", files, size="4M", delete=("d3/f0",))
    out["deleted"] = d / "q_deleted.img"
    sf.make_ext_image(d / "q_deleted10.img", files, size="4M", delete=tuple(f"d0/f{j}" for j in range(10)))
    out["deleted10"] = d / "q_deleted10.img"
    b = bytearray(out["deleted10"].read_bytes())
    for blk in _blocks(out["deleted10"], "/d0"):
        b[blk * 1024:(blk + 1) * 1024] = b"\0" * 1024
    put("deleted10_zero", b)
    import shutil
    shutil.copy(base, d / "q_mtime_edit.img")
    subprocess.run(["debugfs", "-w", "-R", "sif /d3/f0 mtime @1600000000", str(d / "q_mtime_edit.img")], check=True, capture_output=True,
                   env={**__import__("os").environ, "E2FSPROGS_FAKE_TIME": str(sf.EXT_FAKE_TIME),
                        "PATH": __import__("os").environ.get("PATH", "") + ":/usr/sbin:/sbin"})
    out["mtime_edit"] = d / "q_mtime_edit.img"
    return out
