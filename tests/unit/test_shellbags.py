"""ShellBags on SYNTHETIC shell items and hives laid out from libyal libfwsi (tests/fixtures/shellfix.py): FIXTURE tests, not data from a
Windows system."""
import sys
import unittest
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parents[1] / "fixtures"), str(Path(__file__).resolve().parents[2] / "packages" / "core")]
import shellfix as S  # noqa: E402
from argus_core.engine.parsers import regf as RG  # noqa: E402
from argus_core.engine.parsers import shellbags as SB  # noqa: E402


class Items(unittest.TestCase):
    def test_fat_time(self):
        self.assertEqual(SB.fat_time(S.fat(2024, 6, 1, 3, 4, 6)), "2024-06-01T03:04:06Z")
        self.assertIsNone(SB.fat_time(0))
        self.assertIsNone(SB.fat_time(S.fat(2024, 13, 1)))

    def test_root_volume_network_other(self):
        self.assertEqual(SB.item(S.root())["name"], "My Computer")
        self.assertEqual(SB.item(S.root("01234567-89ab-cdef-0123-456789abcdef"))["name"], "{01234567-89ab-cdef-0123-456789abcdef}")
        self.assertEqual(SB.item(S.volume("E:\\")), {"kind": "volume", "class": 0x2F, "name": "E:\\"})
        self.assertEqual(SB.item(S.network("\\\\fs1\\finance"))["name"], "\\\\fs1\\finance")
        self.assertEqual(SB.item(S.other()), {"kind": "other", "class": 0x74, "name": "[shell item class 0x74]"})
        with self.assertRaises(ValueError):
            SB.item(b"\x02\x00")

    def test_file_entry_extension_versions(self):
        for v, ref in ((9, (1234, 5)), (8, (77, 2)), (7, (9, 1)), (3, None)):
            it = SB.item(S.folder("PROJEC~1", "Project Files", version=v, modified=S.fat(2024, 5, 1, 10), created=S.fat(2023, 1, 2),
                                  accessed=S.fat(2024, 6, 1), mft=ref or (0, 0)))
            self.assertEqual((it["name"], it["short_name"], it["extension_version"]), ("Project Files", "PROJEC~1", v))
            self.assertEqual((it["modified"], it["created"], it["accessed"]), ("2024-05-01T10:00:00Z", "2023-01-02T00:00:00Z", "2024-06-01T00:00:00Z"))
            self.assertEqual((it["mft_entry"], it["mft_sequence"]), ref or (None, None))
            self.assertTrue(it["is_dir"])
        plain = SB.item(S.folder("DATA", version=None))
        self.assertEqual((plain["name"], plain["created"], plain["extension_version"]), ("DATA", None, None))
        odd = SB.item(S.folder("ABC", "Abc folder"))                      # ASCII name with padding byte before the extension block
        self.assertEqual(odd["name"], "Abc folder")


class Hive(unittest.TestCase):
    def test_paths_from_bagmru(self):
        h = RG.Hive(S.bagmru([(S.root(), [(S.volume("C:\\"), [(S.folder("Users", None), [(S.folder("alice"), [])]),
                                                              (S.folder("TOOLS~1", "Tools"), [])])]),
                              (S.network("\\\\10.0.0.5\\C$"), [(S.folder("Windows"), [(S.folder("Temp"), [])])]),
                              (S.other(), [])]))
        sb = SB.from_hive(h)
        self.assertEqual(sb["root"], SB.ROOTS[0])
        paths = [e["path"] for e in sb["entries"]]
        self.assertEqual(paths, ["My Computer", "C:\\", "C:\\Users", "C:\\Users\\alice", "C:\\Tools", "\\\\10.0.0.5\\C$",
                                 "\\\\10.0.0.5\\C$\\Windows", "\\\\10.0.0.5\\C$\\Windows\\Temp", "[shell item class 0x74]"])
        self.assertEqual(sb["errors"], [])
        e = next(x for x in sb["entries"] if x["path"] == "C:\\Users")
        self.assertEqual((e["depth"], e["key"], e["key_last_written"]), (3, "0", "2024-06-01T03:04:05.000Z"))

    def test_hive_without_bagmru(self):
        import winfix as W
        self.assertIsNone(SB.from_hive(RG.Hive(W.build_hive({"name": "ROOT", "children": [{"name": "Software"}]}))))

    def test_ntuser_location(self):
        h = RG.Hive(S.bagmru([(S.root(), [])], path="Software\\Microsoft\\Windows\\Shell"))
        self.assertEqual(SB.from_hive(h)["root"], SB.ROOTS[1])


if __name__ == "__main__":
    unittest.main()
