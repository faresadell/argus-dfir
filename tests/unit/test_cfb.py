"""Compound File Binary reader. Oracle: files written by LibreOffice (an independent MS-CFB writer) from text this test controls; skipped when
LibreOffice is not installed. Edge cases (version 4, DIFAT, cycles, truncation) use the SYNTHETIC writer in tests/fixtures/cfbfix.py.
Jump List tests use synthetic DestList data laid out per libyal dtformats: they show the parser and that reading agree, not that real
Windows files were checked."""
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parents[1] / "fixtures"), str(Path(__file__).resolve().parents[2] / "packages" / "core")]
import cfbfix as C  # noqa: E402
import winfix as W  # noqa: E402
from argus_core.engine.classify import classify_head  # noqa: E402
from argus_core.engine.parsers import jumplist as JL  # noqa: E402
from argus_core.engine.parsers.cfb import CFB  # noqa: E402

SOFFICE = shutil.which("soffice")


class LibreOfficeOracle(unittest.TestCase):
    @unittest.skipUnless(SOFFICE, "LibreOffice not installed")
    def test_doc_and_xls_written_by_libreoffice(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p / "big.txt").write_text("".join(f"line {i:05d} marker-{i * 7919 % 100003}\n" for i in range(4000)))
            (p / "t.csv").write_text("a,b\n1,ORACLE_CELL\n")
            env = {"HOME": d, "PATH": "/usr/bin:/bin"}
            for src, fmt in (("big.txt", "doc"), ("t.csv", "xls:MS Excel 97")):
                subprocess.run([SOFFICE, "--headless", f"-env:UserInstallation=file://{d}/profile", "--convert-to", fmt, "--outdir", d, str(p / src)],
                               env=env, capture_output=True, timeout=180, check=True)
            doc = (p / "big.doc").read_bytes()
            self.assertEqual(classify_head(doc[:2048], len(doc))["evidence_type"], "ole_compound_file")
            c = CFB(doc)
            paths = [x for x, _ in c.walk()]
            self.assertTrue({"WordDocument", "1Table", "\x05SummaryInformation"} <= set(paths), paths)
            word = c.read(c.find("WordDocument"))
            self.assertGreater(len(word), 4096)                                          # regular sectors, not the mini stream
            self.assertIn(f"line 03999 marker-{3999 * 7919 % 100003}".encode("utf-16-le"), word)
            self.assertIn(b"line 00000".decode().encode("utf-16-le"), word)
            si = c.read(c.find("\x05SummaryInformation"))                                 # a mini-stream stream
            self.assertEqual(len(si), c.find("\x05SummaryInformation")["size"])
            xls = CFB((p / "t.xls").read_bytes())
            self.assertIn(b"ORACLE_CELL", xls.read(xls.find("Workbook")))
            self.assertFalse(JL.detect_streams(c))


class Synthetic(unittest.TestCase):
    ST = [("small", b"abc" * 10), ("big", bytes(range(256)) * 400), ("tiny", b"")]

    def test_versions_and_difat(self):
        for kw in ({}, {"version": 4}, {"difat_fat_sectors": 1}):
            c = CFB(C.build(self.ST, **kw))
            self.assertEqual({p: c.read(e) for p, e in c.walk()}, dict(self.ST), kw)

    def test_corruption_is_refused_not_misread(self):
        good = C.build(self.ST)
        with self.assertRaisesRegex(ValueError, "cyclic"):
            CFB(C.build(self.ST, cycle=True))
        for bad in (good[:600], b"\0" * 8 + good[8:], good[:26] + b"\x05\x00" + good[28:]):
            with self.assertRaises(ValueError):
                c = CFB(bad)
                [c.read(e) for _, e in c.walk()]


class JumpList(unittest.TestCase):
    def test_destlist_versions_and_links(self):
        t = W.ft(2024, 6, 1, 3, 0, 0)
        targets = ["C:\\Users\\alice\\Downloads\\payroll.xlsm", "\\\\10.0.0.9\\c$\\tools\\p.exe"]
        links = [W.build_lnk(local_path=x, created=t, accessed=t, written=t, size=5000) for x in targets]
        for v in (1, 3, 4):
            p = JL.parse(C.jumplist(links, [(1, "WS-7", t, False, targets[0]), (2, "WS-7", t + 10_000_000, True, targets[1])], version=v))
            self.assertEqual([(e["entry_number"], e["hostname"], e["modified"], e["pinned"], e["path"]) for e in p["destlist"]["entries"]],
                             [(1, "WS-7", "2024-06-01T03:00:00.000Z", False, targets[0]), (2, "WS-7", "2024-06-01T03:00:01.000Z", True, targets[1])])
            self.assertEqual([x["target"] for x in p["links"]], targets)
            self.assertEqual((p["errors"], p["destlist"]["errors"]), ([], []))
        trunc = C.destlist([(1, "WS-7", t, False, targets[0])])[:-10]
        self.assertTrue(JL.destlist(trunc)["errors"])
        with self.assertRaises(ValueError):
            JL.parse(C.build([("DestList", b""), ("notahexname", b"x")]))


if __name__ == "__main__":
    unittest.main()
