"""Recycle Bin $I parser on SYNTHETIC files built from the documented version 1 and 2 layouts (tests/fixtures/winfix.py): FIXTURE tests, not
files copied from a real Windows system."""
import struct
import sys
import unittest
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parents[1] / "fixtures"), str(Path(__file__).resolve().parents[2] / "packages" / "core")]
import winfix as W  # noqa: E402
from argus_core.engine.classify import classify_head  # noqa: E402
from argus_core.engine.parsers import recyclebin as RB  # noqa: E402

T = W.ft(2024, 6, 1, 3, 4, 5, 0)
P = "C:\\Users\\alice\\Downloads\\invoice.pdf.exe"


class Parse(unittest.TestCase):
    def test_both_versions_and_classifier(self):
        for v in (1, 2):
            d = W.recycle_i(P, 73_728, T, version=v)
            self.assertEqual(len(d), 544 if v == 1 else 28 + 2 * (len(P) + 1))
            self.assertEqual(RB.parse(d), {"version": v, "original_size": 73_728, "deleted": "2024-06-01T03:04:05.000Z", "original_path": P,
                                           "name": "invoice.pdf.exe"})
            self.assertEqual(classify_head(d[:2048], len(d))["evidence_type"], "windows_recycle_bin")
        unc = W.recycle_i("\\\\fs1\\share\\x.ps1", 10, T)
        self.assertEqual(RB.parse(unc)["name"], "x.ps1")

    def test_rejections(self):
        good = W.recycle_i(P, 1, T)
        bad = [good + b"\0\0",                                                  # size does not match the length field
               W.recycle_i(P, 1, T, version=1)[:-2],                            # version 1 must be 544 bytes
               struct.pack("<q", 3) + good[8:],                                 # unknown version
               W.recycle_i(P, -1, T),                                           # negative size
               W.recycle_i(P, 1, 0),                                            # no deletion time
               W.recycle_i("relative\\path.txt", 1, T),                         # not an absolute path
               W.recycle_i("C:\\a\x07b", 1, T)]                                 # control character
        for d in bad:
            with self.assertRaises(ValueError):
                RB.parse(d)
            self.assertFalse(RB.detect(d[:2048], len(d)))
        self.assertNotEqual(classify_head(b"\x02" + b"\0" * 600, 601)["evidence_type"], "windows_recycle_bin")


if __name__ == "__main__":
    unittest.main()
