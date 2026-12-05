"""Stdlib-only twin of argus_core.engine.flare.tree_sha256, for scripts/install_flare_tools.sh (which runs before ARGUS's dependencies exist).
tests/integration/test_engine_flare.py checks that both give the same digest.   usage: flare_tree_hash.py DIR SUFFIX...  ->  "<sha256> <count>" """
import hashlib
import sys
from pathlib import Path


def tree_sha256(root: Path, suffixes: tuple) -> tuple:
    h, n = hashlib.sha256(), 0
    for p in sorted(x for x in root.rglob("*") if x.is_file() and not x.is_symlink() and x.suffix in suffixes):
        h.update(p.relative_to(root).as_posix().encode() + b"\0" + hashlib.sha256(p.read_bytes()).hexdigest().encode() + b"\n")
        n += 1
    return h.hexdigest(), n


if __name__ == "__main__":
    d, c = tree_sha256(Path(sys.argv[1]), tuple(sys.argv[2:]))
    print(d, c)
