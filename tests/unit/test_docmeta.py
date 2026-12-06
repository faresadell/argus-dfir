"""Document metadata parser + agent rules on SYNTHETIC fixtures (tests/fixtures/docfix.py). FIXTURE tests: no real document and no reference tool (exiftool) was used."""
import random
import sys
import unittest
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parents[1] / "fixtures"), str(Path(__file__).resolve().parents[2] / "packages" / "core")]
import docfix as D  # noqa: E402
from argus_core.engine.classify import classify_head  # noqa: E402
from argus_core.engine.parsers import docmeta as M  # noqa: E402


class Pdf(unittest.TestCase):
    def test_info_dates_and_risk_names(self):
        d = M.parse(D.pdf({"Author": "A. Writer", "Producer": "synth", "CreationDate": "D:20240102030405+02'00'", "ModDate": "D:20240102030405Z"},
                          b"/OpenAction << /S /JavaScript /JS (app.alert\\(1\\)) >> /Names << /URI (http://example.test/a?x=1#f) >>", eofs=2))
        self.assertEqual((d["info"]["Author"], d["info"]["CreationDate"], d["info"]["ModDate"]), ("A. Writer", "2024-01-02T01:04:05Z", "2024-01-02T03:04:05Z"))
        self.assertEqual((d["risk_names"]["OpenAction"], d["risk_names"]["JavaScript"], d["risk_names"]["JS"], d["eof_markers"]), (1, 1, 1, 2))
        self.assertEqual(M.parse(D.pdf(extra=b"/URI (http://example.test/a?x=1#f)"))["uris"], ["http://example.test/a"])      # query and fragment dropped

    def test_plain_pdf_has_no_risk(self):
        d = M.parse(D.pdf({"Title": "t"}))
        self.assertEqual({k: v for k, v in d["risk_names"].items() if v}, {})
        self.assertFalse(d["objstm"])

    def test_js_name_does_not_match_javascript_prefix_twice(self):
        d = M.parse(D.pdf(extra=b"/JavaScript"))
        self.assertEqual((d["risk_names"]["JavaScript"], d["risk_names"]["JS"]), (1, 0))


class Ooxml(unittest.TestCase):
    def test_properties_macro_and_external_template(self):
        d = M.parse(D.ooxml("docx", core={"dc:creator": "alice", "cp:lastModifiedBy": "bob", "dcterms:created": "2024-01-01T10:00:00Z", "dcterms:modified": "2024-01-02T10:00:00Z"},
                            app={"Application": "Synth Office", "Company": "Example"}, macro=True, ct_extra='<Override ContentType="application/vnd.ms-word.document.macroEnabled.main+xml"/>',
                            rels=[("attachedTemplate", "https://example.test/t.dotm?token=SECRET"), ("hyperlink", "https://example.test/x")], embeddings=("o1.bin",)))
        self.assertEqual((d["kind"], d["properties"]["creator"], d["properties"]["last_modified_by"], d["properties"]["application"]), ("docx", "alice", "bob", "Synth Office"))
        self.assertTrue(d["macro_project"] and d["macro_enabled_type"])
        self.assertEqual([x["target"] for x in d["external_relationships"]], ["https://example.test/t.dotm", "https://example.test/x"])     # secret query dropped
        self.assertEqual(d["embedded_objects"], ["word/embeddings/o1.bin"])

    def test_kinds(self):
        self.assertEqual([M.parse(D.ooxml(k))["kind"] for k in ("docx", "xlsx", "pptx")], ["docx", "xlsx", "pptx"])

    def test_zip_without_content_types_is_rejected(self):
        import io, zipfile
        b = io.BytesIO()
        with zipfile.ZipFile(b, "w") as z:
            z.writestr("a.txt", "x")
        with self.assertRaises(ValueError):
            M.parse(b.getvalue())

    def test_classifier_recognises_the_package_but_not_a_plain_zip(self):
        import io, zipfile
        o = D.ooxml("docx")
        self.assertEqual(classify_head(o[:2048], len(o))["evidence_type"], "office_document")
        b = io.BytesIO()
        with zipfile.ZipFile(b, "w") as z:
            z.writestr("a.txt", "x")
        self.assertEqual(classify_head(b.getvalue()[:2048], len(b.getvalue()))["evidence_type"], "archive")


class Jpeg(unittest.TestCase):
    def test_exif_fields_and_gps_both_endians(self):
        for e in ("<", ">"):
            d = M.parse(D.jpeg(gps=(30.0444, 31.2357), e=e))
            self.assertEqual((d["make"], d["model"], d["software"], d["datetime"]), ("SyntheticCam", "SC-1", "synth 1.0", "2024:03:05 12:00:00"), e)
            self.assertAlmostEqual(d["gps"]["lat"], 30.0444, places=3)
            self.assertAlmostEqual(d["gps"]["lon"], 31.2357, places=3)

    def test_no_gps_and_south_west(self):
        self.assertIsNone(M.parse(D.jpeg())["gps"])
        g = M.parse(D.jpeg(gps=(-33.8688, -70.5)))["gps"]
        self.assertTrue(g["lat"] < 0 and g["lon"] < 0)

    def test_jpeg_without_exif(self):
        self.assertFalse(M.parse(b"\xff\xd8\xff\xdb\x00\x02\xff\xd9")["exif"])


class Hostile(unittest.TestCase):
    def test_fuzz_only_valueerror(self):
        rnd = random.Random(23)
        seeds = [D.pdf({"Author": "a"}), D.ooxml("docx", core={"dc:creator": "a"}, macro=True), D.jpeg(gps=(1.5, 2.5))]
        for s in seeds:
            for _ in range(400):
                b = bytearray(s)
                for _ in range(rnd.randint(1, 12)):
                    b[rnd.randrange(len(b))] = rnd.randrange(256)
                if rnd.random() < 0.3:
                    b = b[:rnd.randrange(len(b))]
                try:
                    M.parse(bytes(b))
                except ValueError:
                    pass

    def test_garbage(self):
        for b in (b"", b"PK", b"PK\x03\x04" + b"\x00" * 50, b"\xff\xd8\xff", b"\xff\xd8\xff\xe1\x00\x10Exif\x00\x00II*\x00\xff\xff\xff\xff", b"%PDF-"):
            try:
                M.parse(b)
            except ValueError:
                pass
        with self.assertRaises(ValueError):
            M.parse(b"hello")

    def test_zip_entry_count_limit(self):
        import io, zipfile
        b = io.BytesIO()
        with zipfile.ZipFile(b, "w") as z:
            z.writestr("[Content_Types].xml", "<Types/>")
            for i in range(M.MAX_ZIP_ENTRIES + 1):
                z.writestr(f"f{i}", "")
        with self.assertRaises(ValueError):
            M.parse(b.getvalue())


if __name__ == "__main__":
    unittest.main()


class OoxmlVba(unittest.TestCase):
    def test_vba_project_bin_read_corrupt_and_oversize(self):
        import cfbfix as CF
        from argus_core.engine.parsers import docmeta as DM
        src = 'Attribute VB_Name = "M"\r\nSub AutoOpen()\r\n  Shell "calc"\r\nEnd Sub\r\n'
        v = DM.parse_ooxml(D.ooxml("docx", macro=CF.build(CF.vba_project([("M", src)], prefix=""))))["vba"]
        self.assertEqual((v["read"], v["modules"][0]["autoexec"], sorted(v["modules"][0]["indicators"])), (True, ["autoopen"], ["shell"]))
        bad = DM.parse_ooxml(D.ooxml("docx", macro=True))["vba"]
        self.assertFalse(bad["read"])
        self.assertIn("not read", bad["errors"][0])
        big = DM.parse_ooxml(D.ooxml("docx", macro=b"\0" * (DM.MAX_VBA_BIN + 1)))["vba"]
        self.assertEqual((big["read"], big["errors"]), (False, ["vbaProject.bin larger than 16 MiB, encrypted or corrupt: not read"]))
