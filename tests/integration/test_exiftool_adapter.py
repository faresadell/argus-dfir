"""Runs the REAL ExifTool through the adapter on real (synthetic) files. Skipped loudly if ExifTool is missing."""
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
from argus_core.analysis.exiftool import ExifToolAdapter  # noqa: E402
from argus_core.analysis.runner import RunResult  # noqa: E402
from argus_core.errors import ToolUnavailableError  # noqa: E402


def fake_result(stdout=b"", exit_code=0):
    return RunResult(["x"], exit_code, None, stdout, b"", False, False, 0.0, True)


class ExifToolAdapterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        support_files.require_exiftool()
        cls.adapter = ExifToolAdapter()
        cls.info = cls.adapter.probe()

    def setUp(self):
        self.d = Path(tempfile.mkdtemp(prefix="argus-et-"))
        self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)

    def run_on(self, src: Path, name: str):
        inp = self.d / name
        shutil.copy(src, inp)
        r = run_isolated(self.adapter.build_argv(self.info, str(inp)), cwd=str(self.d), limits=self.adapter.limits)
        return r, self.adapter.parse(r)

    @staticmethod
    def val(parsed, key):
        for o in parsed.observations:
            if o.key == key:
                return json.loads(o.value_json)
        raise KeyError(key)

    def test_probe_reports_real_version(self):
        self.assertRegex(self.info.version, r"^\d+\.\d+$")
        self.assertTrue(self.info.path)

    def test_jpeg_metadata_matches_what_was_written(self):
        src = support_files.make_jpeg(self.d / "src.jpg", make="ARGUS-TEST-MAKER", comment="synthetic comment", size=(16, 12))
        r, p = self.run_on(src, "input.jpg")
        self.assertEqual(r.exit_code, 0)
        self.assertTrue(r.network_isolated)
        self.assertFalse(p.failed, p.error)
        self.assertEqual(self.val(p, "IFD0:Make"), "ARGUS-TEST-MAKER")
        self.assertEqual(self.val(p, "File:ImageWidth"), 16)
        self.assertEqual(self.val(p, "File:ImageHeight"), 12)
        self.assertEqual(self.val(p, "File:FileType"), "JPEG")

    def test_png_and_pdf(self):
        r, p = self.run_on(support_files.make_png(self.d / "s.png", size=(10, 7)), "input.png")
        self.assertEqual((self.val(p, "PNG:ImageWidth"), self.val(p, "PNG:ImageHeight")), (10, 7))
        r, p = self.run_on(support_files.make_pdf(self.d / "s.pdf", title="T-ARGUS", author="A-ARGUS"), "input.pdf")
        self.assertEqual(self.val(p, "PDF:Title"), "T-ARGUS")
        self.assertEqual(self.val(p, "PDF:Author"), "A-ARGUS")

    def test_corrupt_file_is_reported_as_failed_not_clean(self):
        bad = self.d / "bad.jpg"
        bad.write_bytes(b"\xff\xd8\xff\xe0not really a jpeg" + b"\x00" * 50)
        r, p = self.run_on(bad, "input.jpg")
        self.assertTrue(p.failed or any(o.kind == "tool_message" for o in p.observations),
                        "a corrupt file must surface an error or warning, never a silent empty result")

    def test_unrecognised_content_is_an_error(self):
        junk = self.d / "junk.bin"
        junk.write_bytes(b"\x00\x01plain bytes, no format")
        r, p = self.run_on(junk, "input.jpg")
        self.assertTrue(p.failed)
        self.assertTrue(p.error)

    def test_parse_rejects_non_json_and_unexpected_shapes(self):
        for out in (b"", b"not json", b"[]", b"[1]", b'{"a":1}'):
            p = self.adapter.parse(fake_result(out))
            self.assertTrue(p.failed, out)
            self.assertEqual(p.observations, [])

    def test_parse_caps_observation_count_and_value_size(self):
        rows = {f"G:T{i:05d}": i for i in range(6000)}
        rows["G:Big"] = "x" * 20000
        p = self.adapter.parse(fake_result(json.dumps([rows]).encode()))
        self.assertTrue(p.truncated)
        self.assertEqual(len(p.observations), 5000)
        big = [o for o in p.observations if o.key == "G:Big"]
        self.assertTrue(not big or "truncated" in big[0].value_json)

    def test_missing_tool_is_unavailable_not_faked(self):
        import os
        old = os.environ["ARGUS_EXIFTOOL_PATH"]
        os.environ["ARGUS_EXIFTOOL_PATH"] = "/nonexistent/exiftool"
        try:
            with self.assertRaises(ToolUnavailableError):
                ExifToolAdapter().probe()
        finally:
            os.environ["ARGUS_EXIFTOOL_PATH"] = old

    def test_accepts_only_declared_kinds(self):
        j = support_files.make_jpeg(self.d / "a.jpg")
        z = self.d / "a.zip"
        z.write_bytes(b"PK\x03\x04" + b"\0" * 64)
        self.assertTrue(self.adapter.accepts(identify(j, "a.jpg")))
        self.assertFalse(self.adapter.accepts(identify(z, "a.zip")))


if __name__ == "__main__":
    unittest.main()
