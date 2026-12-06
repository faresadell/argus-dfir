"""Custom destinations Jump List parser on SYNTHETIC files built from the libyal dtformats layout (tests/fixtures/winfix.py): FIXTURE tests,
not files copied from a real Windows system. The LNK length walker is checked against every LNK the fixtures can build."""
import struct
import sys
import unittest
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parents[1] / "fixtures"), str(Path(__file__).resolve().parents[2] / "packages" / "core")]
import winfix as W  # noqa: E402
from argus_core.engine.classify import classify_head  # noqa: E402
from argus_core.engine.parsers import customdest as CD  # noqa: E402
from argus_core.engine.parsers import lnk as LK  # noqa: E402

T = W.ft(2024, 6, 1, 3, 4, 5)


def lnk(path, args=None, unicode_strings=True):
    return W.build_lnk(local_path=path, created=T, accessed=T, written=T, size=4096, args=args, unicode_strings=unicode_strings)


class LnkLength(unittest.TestCase):
    def test_length_matches_built_links(self):
        for args in (None, "-nop -w hidden -enc AAAA"):
            for uni in (True, False):
                b = lnk("C:\\Users\\bob\\AppData\\Local\\Temp\\a.exe", args, uni)
                self.assertEqual(LK.length(b), len(b))
                self.assertEqual(LK.length(b"xx" + b + b"trailing", 2), len(b))

    def test_length_refuses_truncation_and_non_links(self):
        b = lnk("C:\\x.exe")
        for bad in (b[:-1], b[:-4], b[:80], b"\0" * 100):
            with self.assertRaises(ValueError):
                LK.length(bad)


class Parse(unittest.TestCase):
    def test_categories_entries_and_classifier(self):
        d = W.custom_dest([("custom", "Pinned servers", [lnk("\\\\10.0.0.5\\C$\\Windows\\Temp\\svc.exe"), lnk("C:\\Docs\\plan.docx")]),
                           ("known", 2),
                           ("tasks", [lnk("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "-nop -w hidden -enc AAAA")])])
        p = CD.parse(d)
        self.assertEqual(p["errors"], [])
        self.assertEqual((p["version"], p["categories_declared"], p["entries_total"]), (2, 3, 3))
        c = p["categories"]
        self.assertEqual([x["type"] for x in c], ["custom", "known", "tasks"])
        self.assertEqual(c[0]["name"], "Pinned servers")
        self.assertEqual(c[1]["known"], "recent")
        self.assertEqual([e["target"] for e in c[0]["entries"]], ["\\\\10.0.0.5\\C$\\Windows\\Temp\\svc.exe", "C:\\Docs\\plan.docx"])
        self.assertEqual(c[2]["entries"][0]["arguments"], "-nop -w hidden -enc AAAA")
        self.assertEqual(c[0]["entries"][0]["created"], "2024-06-01T03:04:05.000Z")
        self.assertEqual(classify_head(d[:2048], len(d))["evidence_type"], "windows_custom_destinations")

    def test_known_only_file(self):
        d = W.custom_dest([("known", 1)])
        p = CD.parse(d)
        self.assertEqual((p["categories"][0]["known"], p["entries_total"], p["errors"]), ("frequent", 0, []))
        self.assertTrue(CD.detect(d, len(d)))

    def test_unsized_class_stops_with_error(self):
        other = (bytes(16), b"\x01\x02\x03\x04")
        p = CD.parse(W.custom_dest([("tasks", [lnk("C:\\a.exe"), other])]))
        self.assertEqual(p["entries_total"], 1)
        self.assertIn("not a Shell Link", p["errors"][0])

    def test_structural_errors_are_reported(self):
        good = W.custom_dest([("tasks", [lnk("C:\\a.exe")])])
        self.assertIn("footer signature missing", CD.parse(W.custom_dest([("tasks", [lnk("C:\\a.exe")])], footer=0))["errors"][0])
        self.assertIn("after the last category", CD.parse(good + b"\0\0")["errors"][0])
        self.assertTrue(CD.parse(good[:-10])["errors"])
        with self.assertRaises(ValueError):
            CD.parse(W.custom_dest([("tasks", [])], version=1))
        with self.assertRaises(ValueError):
            CD.parse(struct.pack("<III", 2, 0, 0))

    def test_classifier_rejections(self):
        for d in (struct.pack("<IIII", 2, 1, 0, 9) + b"\xab\xfb\xbf\xba",          # unknown category type
                  struct.pack("<IIII", 2, 1, 7, 2) + b"\xab\xfb\xbf\xba",          # non-empty reserved field
                  struct.pack("<IIII", 2, 1, 0, 2) + b"\0" * 64,                    # neither an LNK entry nor a footer in the head
                  struct.pack("<IIII", 3, 1, 0, 2) + b"\xab\xfb\xbf\xba"):          # other version
            self.assertFalse(CD.detect(d, len(d)))
            self.assertNotEqual(classify_head(d, len(d))["evidence_type"], "windows_custom_destinations")


if __name__ == "__main__":
    unittest.main()
