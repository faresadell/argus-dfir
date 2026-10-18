"""Runs the REAL Sleuth Kit `fls` on REAL ext4 images built by mke2fs. Skips loudly if fls or e2fsprogs is missing (ARGUS_REQUIRE_FLS=1 makes that
a failure). Also re-generates tests/fixtures/sleuthkit and compares: drift in the tool's output format, or in the image builder, is detected."""
import hashlib
import json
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
import support_fls_fixtures as fx  # noqa: E402

from argus_core.analysis import identify, run_isolated  # noqa: E402
from argus_core.analysis.sleuthkit import SleuthKitFlsAdapter  # noqa: E402
from argus_core.errors import ToolUnavailableError  # noqa: E402

FIX = Path(__file__).resolve().parents[1] / "fixtures" / "sleuthkit"


class SleuthKitReal(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        support_files.require_fls()
        support_files.require_ext_tools()
        cls.ad = SleuthKitFlsAdapter()
        cls.info = cls.ad.probe()

    def setUp(self):
        self.d = Path(tempfile.mkdtemp(prefix="argus-fls-"))
        self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)

    def run_on(self, path):
        r = run_isolated(self.ad.build_argv(self.info, str(path)), cwd=str(self.d), limits=self.ad.limits)
        return r, self.ad.parse(r)

    def test_probe_reports_the_exact_installed_version(self):
        real = subprocess.run([self.info.path, "-V"], capture_output=True, text=True).stdout
        self.assertEqual(self.info.version, re.match(r"The Sleuth Kit ver (\d+\.\d+\.\d+)", real).group(1))

    def test_missing_tool_is_unavailable_not_faked(self):
        import os
        old = os.environ.get("ARGUS_FLS_PATH")
        os.environ["ARGUS_FLS_PATH"] = "/nonexistent/fls"
        try:
            with self.assertRaises(ToolUnavailableError):
                SleuthKitFlsAdapter().probe()
        finally:
            os.environ["ARGUS_FLS_PATH"] = old

    def test_image_builder_is_reproducible_and_matches_the_recorded_hashes(self):
        imgs = {**fx.build_all(self.d), **{f"q_{n}": p for n, p in fx.build_quality(self.d).items()}}
        meta = json.loads((FIX / "images.json").read_text())
        got = {n: hashlib.sha256(p.read_bytes()).hexdigest() for n, p in imgs.items()}
        self.assertEqual(got, {n: m["image_sha256"] for n, m in meta.items()},
                         "image bytes differ from the recorded ones: a different e2fsprogs build? re-record tests/fixtures/sleuthkit")

    def test_the_images_are_identified_as_ext_fs_and_junk_is_not(self):
        imgs = fx.build_all(self.d)
        self.assertEqual(identify(imgs["basic"], "x.img").kind, "ext_fs")
        self.assertEqual(identify(imgs["junk"], "x.img").kind, "unknown")
        pdf = support_files.make_info_pdf(self.d / "a.pdf", {"Title": "x"})
        self.assertEqual(identify(pdf, "a.pdf").kind, "pdf")

    def test_recorded_real_fixtures_still_match_the_installed_tool(self):
        if self.info.version != "4.14.0":
            self.skipTest(f"fixtures were recorded with fls 4.14.0; installed is {self.info.version}")
        for name, p in {**fx.build_all(self.d), **{f"q_{n}": p for n, p in fx.build_quality(self.d).items()}}.items():
            r, _ = self.run_on(p)
            self.assertEqual(r.exit_code, int((FIX / f"{name}.exit").read_text()), name)
            self.assertEqual(r.stdout, (FIX / f"{name}.body").read_bytes(), name)
            self.assertEqual(r.stderr.decode().replace(str(self.d), "<dir>"), (FIX / f"{name}.stderr").read_bytes().decode(), name)

    def test_live_run_parses_through_the_adapter_and_is_network_isolated(self):
        img = support_files.make_ext_image(self.d / "input.img", delete=("big.bin",))
        r, p = self.run_on(img)
        self.assertEqual(r.exit_code, 0)
        self.assertTrue(r.network_isolated)
        self.assertFalse(p.failed, p.error)
        keys = {o.key for o in p.observations}
        self.assertIn("fls:summary", keys)
        entries = [json.loads(o.value_json) for o in p.observations if o.key.startswith("fls:entry:")]
        self.assertEqual({e["path"] for e in entries}, {"/lost+found", "/big.bin", "/docs", "/docs/a.txt", "/odd|name dir", "/odd|name dir/b.txt", "/$OrphanFiles"})

    def test_the_tool_never_modifies_the_image(self):
        img = support_files.make_ext_image(self.d / "input.img")
        before = hashlib.sha256(img.read_bytes()).hexdigest()
        self.run_on(img)
        self.assertEqual(hashlib.sha256(img.read_bytes()).hexdigest(), before)

    def test_a_filesystem_with_more_entries_than_the_cap_is_flagged_truncated_by_the_real_tool_output(self):
        from argus_core.analysis.sleuthkit import MAX_ENTRIES
        n = MAX_ENTRIES + 200
        files = {f"d/f{i:05d}": (b"", 1714557600) for i in range(n)}
        img = support_files.make_ext_image(self.d / "many.img", files, size="16M", inodes=n + 64)
        r, p = self.run_on(img)
        self.assertEqual(r.exit_code, 0)
        self.assertFalse(p.failed, p.error)
        self.assertTrue(p.truncated)
        self.assertEqual(len([o for o in p.observations if o.key.startswith("fls:entry:")]), MAX_ENTRIES)
        summ = json.loads([o for o in p.observations if o.key == "fls:summary"][0].value_json)
        self.assertEqual((summ["entries_recorded"], summ["truncated"]), (MAX_ENTRIES, True))

    def test_output_over_the_limit_is_cut_by_the_runner_and_the_run_does_not_pass_as_complete(self):
        from dataclasses import replace
        img = support_files.make_ext_image(self.d / "o.img")
        tiny = replace(self.ad.limits, max_output_bytes=200)
        r = run_isolated(self.ad.build_argv(self.info, str(img)), cwd=str(self.d), limits=tiny)
        self.assertTrue(r.output_limit or r.exit_code != 0 or r.signal is not None, "an output-limit breach must be visible")
        p = self.ad.parse(r)
        self.assertTrue(p.failed)

    def test_hostile_inputs_fail_honestly(self):
        junk = self.d / "junk.img"
        junk.write_bytes(fx.junk())
        r, p = self.run_on(junk)
        self.assertTrue(p.failed)
        self.assertEqual(p.observations, [])
        empty = self.d / "empty.img"
        empty.write_bytes(b"")
        r, p = self.run_on(empty)
        self.assertTrue(p.failed)
        corrupt = self.d / "corrupt.img"                               # a valid superblock followed by destroyed metadata
        data = bytearray(support_files.make_ext_image(self.d / "c.img").read_bytes())
        data[2048:200000] = b"\xa5" * (200000 - 2048)
        corrupt.write_bytes(bytes(data))
        r, p = self.run_on(corrupt)                                    # either an honest failure or a (possibly partial) listing: never a crash/hang
        self.assertIn(r.exit_code, (0, 1))
        self.assertFalse(r.timed_out)


if __name__ == "__main__":
    unittest.main()
