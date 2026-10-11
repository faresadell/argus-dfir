"""ExifTool adapter against the REAL ExifTool on real (synthetic) files. Skipped loudly if ExifTool is missing."""
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import support  # noqa: E402,F401
import support_files  # noqa: E402

from argus_core.analysis import identify, run_isolated  # noqa: E402
from argus_core.analysis.exiftool import MAX_OBSERVATIONS, MAX_VALUE_CHARS, ExifToolAdapter  # noqa: E402
from argus_core.analysis.runner import RunResult  # noqa: E402
from argus_core.errors import ToolUnavailableError  # noqa: E402


class ExifToolAdapterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        support_files.require_exiftool()
        cls.adapter = ExifToolAdapter()
        cls.info = cls.adapter.probe()

    def setUp(self):
        self.d = Path(tempfile.mkdtemp(prefix="argus-et-"))
        self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)

    def analyze(self, path: Path, name: str):
        inp = self.d / ("input" + Path(name).suffix)
        shutil.copyfile(path, inp)
        r = run_isolated(self.adapter.build_argv(self.info, str(inp)), cwd=str(self.d), limits=self.adapter.limits)
        return r, self.adapter.parse(r)

    def values(self, parsed):
        return {o.key: json.loads(o.value_json) for o in parsed.observations}

    def test_probe_reports_real_version(self):
        self.assertRegex(self.info.version, r"^\d+\.\d+$")
        self.assertTrue(Path(self.info.path).is_file())

    def test_jpeg_exif_and_comment_are_reported_exactly(self):
        p = support_files.make_jpeg(self.d / "s.jpg", comment="ARGUS-COMMENT", make="ARGUS-MAKE")
        r, out = self.analyze(p, "s.jpg")
        self.assertEqual(r.exit_code, 0)
        self.assertTrue(r.network_isolated)
        self.assertFalse(out.failed, out.error)
        v = self.values(out)
        self.assertEqual(v["IFD0:Make"], "ARGUS-MAKE")
        self.assertEqual(v["File:FileType"], "JPEG")
        self.assertEqual(v["File:ImageWidth"], 16)
        self.assertEqual(v["File:ImageHeight"], 12)
        self.assertIn("ARGUS-COMMENT", json.dumps(v))

    def test_png_and_pdf(self):
        _, png = self.analyze(support_files.make_png(self.d / "s.png", (7, 5)), "s.png")
        v = self.values(png)
        self.assertEqual((v["File:FileType"], v["PNG:ImageWidth"], v["PNG:ImageHeight"]), ("PNG", 7, 5))
        _, pdf = self.analyze(support_files.make_pdf(self.d / "s.pdf", "My Title", "Jane Synthetic"), "s.pdf")
        v = self.values(pdf)
        self.assertEqual((v["PDF:Title"], v["PDF:Author"]), ("My Title", "Jane Synthetic"))

    def test_file_without_metadata_yields_only_what_the_tool_reports(self):
        p = support_files.make_png(self.d / "plain.png")
        _, out = self.analyze(p, "plain.png")
        self.assertFalse(any(o.key.startswith(("EXIF", "IFD0", "GPS")) for o in out.observations))

    def test_corrupt_content_is_reported_as_failure_not_hidden(self):
        bad = self.d / "bad.jpg"
        bad.write_bytes(b"\xff\xd8\xff\xe0" + b"\x00garbage" * 3)  # looks like JPEG, is not
        r, out = self.analyze(bad, "bad.jpg")
        self.assertTrue(out.failed or any(o.kind == "tool_message" for o in out.observations),
                        "a corrupt file must surface an error or warning from the tool")

    def test_unrecognised_file_is_a_failure(self):
        junk = self.d / "junk.bin"
        junk.write_bytes(b"\x00\x01\x02 not a known format" * 10)
        _, out = self.analyze(junk, "junk.bin")
        self.assertTrue(out.failed)
        self.assertTrue(out.error)

    def test_accepts_only_declared_kinds(self):
        ok = identify(support_files.make_jpeg(self.d / "a.jpg"), "a.jpg")
        self.assertTrue(self.adapter.accepts(ok))
        (self.d / "z.zip").write_bytes(b"PK\x03\x04" + b"\0" * 50)
        self.assertFalse(self.adapter.accepts(identify(self.d / "z.zip", "z.zip")))

    def test_missing_tool_raises_unavailable(self):
        import os
        old = os.environ["ARGUS_EXIFTOOL_PATH"]
        os.environ["ARGUS_EXIFTOOL_PATH"] = str(self.d / "nope")
        try:
            with self.assertRaises(ToolUnavailableError):
                ExifToolAdapter().probe()
        finally:
            os.environ["ARGUS_EXIFTOOL_PATH"] = old


class ParserOnlyTests(unittest.TestCase):
    """Parser logic with hand-built RunResults. These test the PARSER's handling of shapes, not ExifTool."""
    def res(self, stdout: bytes, code=0):
        return RunResult(["x"], code, None, stdout, b"", False, False, 0.0, True)

    def test_malformed_json_is_failed(self):
        out = ExifToolAdapter().parse(self.res(b"not json"))
        self.assertTrue(out.failed)
        self.assertEqual(out.observations, [])

    def test_error_tag_marks_failure_and_is_kept_as_message(self):
        doc = json.dumps([{"SourceFile": "x", "ExifTool:Error": "File format error"}]).encode()
        out = ExifToolAdapter().parse(self.res(doc, 1))
        self.assertTrue(out.failed)
        self.assertEqual(out.error, "File format error")
        self.assertEqual(out.observations[0].kind, "tool_message")

    def test_limits_truncate_and_flag(self):
        row = {f"G:K{i:05d}": i for i in range(MAX_OBSERVATIONS + 10)}
        row["G:Big"] = "x" * (MAX_VALUE_CHARS * 2)
        out = ExifToolAdapter().parse(self.res(json.dumps([row]).encode()))
        self.assertTrue(out.truncated)
        self.assertLessEqual(len(out.observations), MAX_OBSERVATIONS)

    def test_empty_output_is_failed(self):
        self.assertTrue(ExifToolAdapter().parse(self.res(b"")).failed)
        self.assertTrue(ExifToolAdapter().parse(self.res(b"[]")).failed)


if __name__ == "__main__":
    unittest.main()
