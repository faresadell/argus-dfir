"""AppCompatCache (ShimCache) on SYNTHETIC SYSTEM hives built from the documented layouts (tests/fixtures/winfix.py): FIXTURE tests, not captures
from a real Windows machine."""
import sys
import unittest
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parents[1] / "fixtures"), str(Path(__file__).resolve().parents[2] / "packages" / "core")]
import winfix as W  # noqa: E402
from argus_core.engine.parsers import regf as RG  # noqa: E402
from argus_core.engine.parsers import shimcache as SC  # noqa: E402

T1, T2 = W.ft(2024, 3, 1, 8, 30), W.ft(2023, 11, 5, 17, 0, 1)


class Formats(unittest.TestCase):
    def test_win10_both_header_sizes(self):
        for hdr in (0x30, 0x34):
            p = SC.parse_value(W.shim_win10([("\\??\\C:\\Users\\bob\\AppData\\Local\\Temp\\x.exe", T1), ("C:\\Windows\\System32\\cmd.exe", T2)], header=hdr))
            self.assertEqual((p["format"], p["error"]), ("win10", None))
            self.assertEqual([e["path"] for e in p["entries"]], ["C:\\Users\\bob\\AppData\\Local\\Temp\\x.exe", "C:\\Windows\\System32\\cmd.exe"])
            self.assertEqual(p["entries"][0]["last_modified"], "2024-03-01T08:30:00.000Z")
            self.assertIsNone(p["entries"][0]["insert_flags"])                     # Windows 10 records no execution flag

    def test_win81(self):
        p = SC.parse_value(W.shim_win81([("C:\\a.exe", T1, 2), ("C:\\b.exe", T2, 0)]))
        self.assertEqual(p["format"], "win8")
        self.assertEqual([(e["path"], e["insert_flags"]) for e in p["entries"]], [("C:\\a.exe", 2), ("C:\\b.exe", 0)])

    def test_win7_x64_and_x86(self):
        for x64, fmt in ((True, "win7_x64"), (False, "win7_x86")):
            p = SC.parse_value(W.shim_win7([("C:\\Temp\\evil.exe", T1, 2), ("C:\\Windows\\notepad.exe", T2, 0)], x64=x64))
            self.assertEqual(p["format"], fmt, fmt)
            self.assertEqual([e["path"] for e in p["entries"]], ["C:\\Temp\\evil.exe", "C:\\Windows\\notepad.exe"], fmt)
            self.assertEqual(p["entries"][1]["last_modified"], "2023-11-05T17:00:01.000Z", fmt)

    def test_unsupported_and_corrupt_are_reported_not_guessed(self):
        self.assertIn("XP", SC.parse_value(b"\xef\xbe\xad\xde" + b"\0" * 64)["error"])
        self.assertIsNone(SC.parse_value(b"\x01\x02\x03\x04" + b"\0" * 64)["format"])
        good = W.shim_win10([("C:\\a.exe", T1), ("C:\\b.exe", T2)])
        cut = SC.parse_value(good[:-6])
        self.assertEqual([e["path"] for e in cut["entries"]], ["C:\\a.exe"])          # the intact entry is kept
        self.assertIn("runs past", cut["error"])


class FromHive(unittest.TestCase):
    def test_current_control_set_first_and_big_data_value(self):
        many = [(f"C:\\Users\\bob\\Downloads\\tool{i:04d}.exe", T1) for i in range(300)]       # > 16344 bytes: stored as big data (db)
        blob = W.shim_win10(many)
        self.assertGreater(len(blob), 16344)
        hive = W.system_hive(blob, current=2, extra_sets=[(1, W.shim_win10([("C:\\old.exe", T2)]))])
        h = RG.parse(hive)
        sc = h["shimcache"]
        self.assertEqual(h["errors"], [])
        self.assertEqual(sc["current_control_set"], 2)
        self.assertEqual([(s["control_set"], s["current"], len(s["entries"])) for s in sc["sets"]], [(2, True, 300), (1, False, 1)])
        self.assertEqual(sc["sets"][0]["entries"][299]["path"], "C:\\Users\\bob\\Downloads\\tool0299.exe")

    def test_other_hives_have_none(self):
        h = RG.parse(W.build_hive({"name": "ROOT", "children": [{"name": "Software"}]}, name="SOFTWARE"))
        self.assertIsNone(h["shimcache"])


if __name__ == "__main__":
    unittest.main()
