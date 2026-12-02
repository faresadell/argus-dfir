"""fls deleted-listing parser (FIXTURE text in the documented `fls -r -d -p` format) and the secret-free guarantees of the recovery module."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "core"))
from argus_core.engine import recovery as R  # noqa: E402


class Parse(unittest.TestCase):
    def test_only_deleted_regular_files_and_realloc_flag(self):
        out = (b"r/r * 12:\ttools/payload.exe\n" b"r/r * 13(realloc):\ttools/notes.txt\n" b"d/d * 14:\ttools/olddir\n" b"l/l * 15:\ttools/link\n"
               b"garbage line\n" b"r/r * 99999999999999999999:\tbig\n")
        files, other = R.parse_fls_deleted(out)
        self.assertEqual([(f["inode"], f["path"], f["realloc"]) for f in files], [(12, "tools/payload.exe", False), (13, "tools/notes.txt", True), (99999999999999999999, "big", False)])
        self.assertEqual(other, 3)

    def test_hostile_lines_never_raise(self):
        import os, random
        rnd = random.Random(3)
        for _ in range(300):
            R.parse_fls_deleted(bytes(rnd.randrange(256) for _ in range(rnd.randint(0, 200))))
        R.parse_fls_deleted(b"r/r * 1:\t" + b"\xff" * 2000)

    def test_limits_are_the_documented_ones(self):
        self.assertEqual((R.MAX_FILES, R.MAX_FILE_BYTES, R.MAX_IMAGE), (25, 8 * 1024 * 1024, 64 * 1024 * 1024))


if __name__ == "__main__":
    unittest.main()
