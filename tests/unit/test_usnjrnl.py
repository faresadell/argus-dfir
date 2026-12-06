"""NTFS change journal parser on SYNTHETIC USN_RECORD_V2/V3 records built from the documented layouts (tests/fixtures/winfix.py): FIXTURE tests,
not captures from a real volume."""
import struct
import sys
import unittest
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parents[1] / "fixtures"), str(Path(__file__).resolve().parents[2] / "packages" / "core")]
import winfix as W  # noqa: E402
from argus_core.engine.classify import classify_head  # noqa: E402
from argus_core.engine.parsers import usnjrnl as UJ  # noqa: E402

T = W.ft(2024, 6, 1, 3, 0, 0, 500)
CLOSE = 0x80000000


class Parse(unittest.TestCase):
    def test_v2_v3_reasons_and_classifier(self):
        d = W.build_usn([W.usn_record(100, T, 0x100, "a.exe"), W.usn_record(200, T + 10_000_000, 0x200 | CLOSE, "b.ps1", version=3),
                         W.usn_record(300, T, 0x1000, "old.txt"), W.usn_record(301, T, 0x2000, "new.txt")])
        self.assertEqual(classify_head(d[:2048], len(d))["evidence_type"], "ntfs_usnjrnl")
        p = UJ.parse(d)
        self.assertEqual([(r["usn"], r["name"], r["version"]) for r in p["records"]], [(100, "a.exe", 2), (200, "b.ps1", 3), (300, "old.txt", 2), (301, "new.txt", 2)])
        self.assertEqual(UJ.reasons(p["records"][1]["reason"]), ["FILE_DELETE", "CLOSE"])
        self.assertEqual(p["records"][0]["time"], "2024-06-01T03:00:00.000500Z")
        self.assertEqual((p["records"][0]["record"], p["records"][0]["parent"]), (1000, 500))

    def test_sparse_region_padding_and_garbage(self):
        recs = [W.usn_record(i, T, 0x100, f"f{i}.txt") for i in range(200)]                    # crosses several 4096-byte pages
        d = W.build_usn(recs, sparse=1 << 20)
        self.assertEqual(classify_head(d[:2048], len(d))["evidence_type"], "unknown")      # leading sparse zeros: not recognisable by head
        p = UJ.parse(d)
        self.assertEqual(len(p["records"]), 200)
        self.assertGreaterEqual(p["zero_bytes"], 1 << 20)
        junk = W.build_usn(recs[:2]) + b"\x11" * 16 + W.build_usn(recs[2:4], pad_pages=False)
        p = UJ.parse(junk)
        self.assertEqual((len(p["records"]), p["unparsed_8byte_units"]), (4, 2))
        with self.assertRaises(ValueError) as cm:
            UJ.parse(b"\0" * 8192)
        self.assertIn("sparse", str(cm.exception))

    def test_v4_counted_and_bad_lengths_refused(self):
        v4 = struct.pack("<IHH", 64, 4, 0) + b"\x01" * 56
        p = UJ.parse(W.build_usn([W.usn_record(1, T, 0x100, "x.txt")], pad_pages=False) + v4)
        self.assertEqual((len(p["records"]), p["v4_records"]), (1, 1))
        bad = bytearray(W.usn_record(1, T, 0x100, "x.txt"))
        bad[0:4] = (5000).to_bytes(4, "little")
        self.assertFalse(UJ.detect(bytes(bad)))

    def test_summary_bursts_and_dedupe(self):
        recs = [W.usn_record(10, T, 0x200, "tool.exe", record=7), W.usn_record(11, T, 0x200 | CLOSE, "tool.exe", record=7)]   # one deletion, two records
        recs += [W.usn_record(1000 + i, T + i * 10_000_000, 0x2000, f"doc{i}.docx.lockbit3") for i in range(120)]
        recs += [W.usn_record(5000 + i, T + i * 1_000_000, 0x2000, f"x{i}.tmp") for i in range(150)]                         # common extension
        recs += [W.usn_record(9000 + i, T, 0x200 | CLOSE, f"c{i}.cache") for i in range(498)]           # + tool.exe = 499: below the threshold
        s = UJ.summarize(UJ.parse(W.build_usn(recs)))
        self.assertEqual([x["name"] for x in s["selected"]["executable_deleted"]], ["tool.exe"])
        self.assertEqual([(b["kind"], b["extension"], b["count"]) for b in s["bursts"]], [("rename", "lockbit3", 120)])
        self.assertEqual(s["by_reason"]["RENAME_NEW_NAME"], 270)


if __name__ == "__main__":
    unittest.main()
