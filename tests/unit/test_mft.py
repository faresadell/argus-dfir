"""NTFS $MFT parser on SYNTHETIC records built from the documented FILE record and attribute layouts (tests/fixtures/winfix.py): FIXTURE tests, not
captures from a real volume."""
import sys
import unittest
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parents[1] / "fixtures"), str(Path(__file__).resolve().parents[2] / "packages" / "core")]
import winfix as W  # noqa: E402
from argus_core.engine.classify import classify_head  # noqa: E402
from argus_core.engine.parsers import mft as MF  # noqa: E402

T = W.ft(2024, 3, 1, 8, 30, 0, 1234)
OLD = W.ft(2019, 1, 1, 0, 0, 0)


def tree(extra=None):
    recs = {30: W.mft_record(30, name="Users", is_dir=True, seq=2, si=(T,) * 4),
            31: W.mft_record(31, name="bob", is_dir=True, parent=30, parent_seq=2, si=(T,) * 4),
            32: W.mft_record(32, name="Downloads", is_dir=True, parent=31, si=(T,) * 4)}
    recs.update(extra or {})
    return W.build_mft(recs)


class Parse(unittest.TestCase):
    def test_classifier_and_paths(self):
        d = tree({40: W.mft_record(40, name="report.docx", parent=32, si=(T,) * 4, size=2000, dos_name="REPORT~1.DOC")})
        self.assertEqual(classify_head(d[:2048], len(d))["evidence_type"], "ntfs_mft")
        p = MF.parse(d)
        f = {x["record"]: x for x in p["files"]}
        self.assertEqual(f[40]["path"], "\\Users\\bob\\Downloads\\report.docx")         # Win32 name chosen over the DOS 8.3 name
        self.assertEqual(f[40]["size"], 2000)                                           # non-resident $DATA real size
        self.assertEqual(f[0]["path"], "\\$MFT")
        self.assertEqual(f[40]["si"]["created"], "2024-03-01T08:30:00.001234Z")
        self.assertEqual((p["torn"], p["malformed"], p["truncated"]), (0, 0, False))

    def test_deleted_reused_parent_and_torn_records(self):
        d = tree({40: W.mft_record(40, name="tool.exe", parent=32, in_use=False, si=(T,) * 4, size=9000),
                  41: W.mft_record(41, name="x.txt", parent=32, parent_seq=7, si=(T,) * 4),      # parent 32 has sequence 1: reused, not attached
                  42: W.mft_record(42, name="torn.txt", parent=32, torn=True)})
        p = MF.parse(d)
        f = {x["record"]: x for x in p["files"]}
        self.assertFalse(f[40]["in_use"])
        self.assertEqual(f[41]["path"], "<orphan>\\x.txt")
        self.assertNotIn(42, f)
        self.assertEqual(p["torn"], 1)

    def test_streams_and_zone_identifier_without_query_string(self):
        zone = b"[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://mail.example/inbox?id=9\r\nHostUrl=https://dl.example/a.exe?sig=SECRET\r\n"
        d = tree({40: W.mft_record(40, name="a.exe", parent=32, si=(T,) * 4, size=100, streams=[("Zone.Identifier", zone), ("payload", 70000)])})
        f = next(x for x in MF.parse(d)["files"] if x["record"] == 40)
        self.assertEqual(f["zone"], {"zone_id": 3, "host_url": "https://dl.example/a.exe", "referrer_url": "https://mail.example/inbox"})
        self.assertEqual([(s["name"], s["size"], s["resident"]) for s in f["streams"]], [("Zone.Identifier", len(zone), True), ("payload", 70000, False)])
        self.assertNotIn("SECRET", repr(f))

    def test_summary_selects_rule_candidates_and_reports_caps(self):
        recs = {40: W.mft_record(40, name="stomp.dll", parent=32, si=(OLD,) * 4, fn=(T,) * 4),
                41: W.mft_record(41, name="normal.txt", parent=32, si=(T,) * 4)}
        recs.update({100 + i: W.mft_record(100 + i, name=f"d{i}.tmp", parent=32, in_use=False, si=(T,) * 4) for i in range(160)})
        recs[400] = W.mft_record(400, name="gone.exe", parent=32, in_use=False, si=(T,) * 4)
        s = MF.summarize(MF.parse(tree(recs)))
        self.assertEqual([x["name"] for x in s["selected"]["timestomp"]], ["stomp.dll"])
        self.assertEqual([x["name"] for x in s["selected"]["subsecond"]], ["stomp.dll"])
        self.assertEqual(s["counts"]["deleted"], 161)
        self.assertEqual(len(s["selected"]["deleted"]), MF.CAPS["deleted"])
        self.assertEqual(s["selected"]["deleted"][0]["name"], "gone.exe")              # executables first, so the cap drops the least relevant
        self.assertEqual(s["capped"], ["deleted"])

    def test_not_an_mft_and_bad_attributes(self):
        with self.assertRaises(ValueError):
            MF.parse(b"\0" * 4096)
        self.assertEqual(classify_head(b"FILE" + b"\0" * 2000, 4096)["evidence_type"], "unknown")       # 'FILE' alone is not enough
        bad = bytearray(W.mft_record(40, name="x", parent=5, si=(T,) * 4))
        bad[0x38 + 4:0x38 + 8] = (5000).to_bytes(4, "little")                           # first attribute claims to run past the record
        p = MF.parse(W.build_mft({40: bytes(bad)}))
        self.assertEqual(p["malformed"], 1)


if __name__ == "__main__":
    unittest.main()
