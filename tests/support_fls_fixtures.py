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
