"""Runs the REAL qpdf. Skipped loudly when missing (ARGUS_REQUIRE_QPDF=1 makes that a failure).
Also re-generates tests/fixtures/qpdf and compares: if qpdf's output format drifts, the recorded real fixtures no longer match and this fails."""
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import support  # noqa: E402,F401
import support_files  # noqa: E402

from argus_core.analysis import run_isolated  # noqa: E402
from argus_core.analysis.qpdf import QpdfAdapter  # noqa: E402
from argus_core.errors import ToolUnavailableError  # noqa: E402

FIX = Path(__file__).resolve().parents[1] / "fixtures" / "qpdf"
INFO = {
    "tz": {"Title": "T", "Author": "A", "Creator": "C", "Producer": "P", "CreationDate": "D:20240501100000+02'00'", "ModDate": "D:20240501120000Z"},
    "notz": {"CreationDate": "D:20240501100000"},
    "incomplete": {"CreationDate": "D:202405"},
    "garbage": {"CreationDate": "D:garbage"},
    "none": {"Title": "x"},
}


class QpdfReal(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        support_files.require_qpdf()
        cls.ad = QpdfAdapter()
        cls.info = cls.ad.probe()

    def setUp(self):
        self.d = Path(tempfile.mkdtemp(prefix="argus-qpdf-"))
        self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)

    def run_on(self, path: Path):
        r = run_isolated(self.ad.build_argv(self.info, str(path)), cwd=str(self.d), limits=self.ad.limits)
        return r, self.ad.parse(r)

    def test_probe_reports_the_exact_installed_version(self):
        real = subprocess.run([self.info.path, "--version"], capture_output=True, text=True).stdout
        self.assertEqual(self.info.version, re.match(r"qpdf version (\d+\.\d+\.\d+)", real).group(1))
        self.assertRegex(self.info.version, r"^\d+\.\d+\.\d+$")

    def test_missing_tool_is_unavailable_not_faked(self):
        import os
        old = os.environ.get("ARGUS_QPDF_PATH")
        os.environ["ARGUS_QPDF_PATH"] = "/nonexistent/qpdf"
        try:
            with self.assertRaises(ToolUnavailableError):
                QpdfAdapter().probe()
        finally:
            os.environ["ARGUS_QPDF_PATH"] = old

    def test_recorded_real_fixtures_still_match_the_installed_qpdf(self):
        if self.info.version != "11.9.0":
            self.skipTest(f"fixtures were recorded on qpdf 11.9.0; installed is {self.info.version} (format comparison not meaningful)")
        for name, info in INFO.items():
            p = support_files.make_info_pdf(self.d / f"{name}.pdf", info)
            r, _ = self.run_on(p)
            self.assertEqual(r.exit_code, int((FIX / f"{name}.exit").read_text()), name)
            self.assertEqual(r.stdout, (FIX / f"{name}.json").read_bytes(), name)
        tz = (self.d / "tz.pdf").read_bytes()
        damaged = self.d / "damaged.pdf"
        damaged.write_bytes(tz[:-40])
        recovered = self.d / "recovered.pdf"
        recovered.write_bytes(re.sub(rb"startxref\n\d+", b"startxref\n7", tz))
        for name, p in (("damaged", damaged), ("recovered", recovered)):
            r, _ = self.run_on(p)
            self.assertEqual(r.exit_code, int((FIX / f"{name}.exit").read_text()), name)
            self.assertEqual(r.stdout, (FIX / f"{name}.json").read_bytes(), name)
            self.assertEqual(r.stderr.decode().replace(str(self.d), "<dir>"), (FIX / f"{name}.stderr").read_text(), name)

    def test_live_run_parses_and_preserves_the_stated_zone(self):
        p = support_files.make_info_pdf(self.d / "input.pdf", INFO["tz"])
        r, parsed = self.run_on(p)
        self.assertEqual(r.exit_code, 0)
        self.assertTrue(r.network_isolated)
        self.assertFalse(parsed.failed, parsed.error)
        vals = {o.key: o.value_json for o in parsed.observations}
        self.assertEqual(vals["Info:CreationDate"], '"u:D:20240501100000+02\'00\'"')

    def test_encrypted_and_hostile_inputs_fail_honestly(self):
        src = support_files.make_info_pdf(self.d / "src.pdf", INFO["tz"])
        enc = self.d / "enc.pdf"
        subprocess.run([self.info.path, "--encrypt", "userpw-not-secret", "ownerpw-not-secret", "256", "--", str(src), str(enc)], check=True)
        r, parsed = self.run_on(enc)
        self.assertTrue(parsed.failed)
        self.assertIn("invalid password", parsed.error)
        junk = self.d / "junk.pdf"
        junk.write_bytes(b"%PDF-1.4\n" + b"\x00\xff" * 200)
        r, parsed = self.run_on(junk)
        self.assertTrue(parsed.failed)
        self.assertEqual(parsed.observations, [])
        empty = self.d / "empty.pdf"
        empty.write_bytes(b"")
        r, parsed = self.run_on(empty)
        self.assertTrue(parsed.failed)


if __name__ == "__main__":
    unittest.main()
