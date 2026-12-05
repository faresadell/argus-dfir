"""Runs the REAL Sleuth Kit `mmls` on REAL disk images (hand-assembled MBR + genuine ext4 partitions). Skips loudly without mmls / e2fsprogs
(ARGUS_REQUIRE_FLS=1 turns that into a failure). Also rebuilds tests/fixtures/mmls and compares: drift in the tool, the builder or e2fsprogs is detected.
Unit-level synthetic cases are in tests/unit/test_mmls_adapter.py and are labelled there."""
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
import support_mmls_fixtures as fx  # noqa: E402

from argus_core.analysis import identify, run_isolated  # noqa: E402
from argus_core.analysis.mmls import SleuthKitMmlsAdapter  # noqa: E402
from argus_core.errors import ToolUnavailableError  # noqa: E402

FIX = Path(__file__).resolve().parents[1] / "fixtures" / "mmls"
REFUSED = ("badsig", "gpt_protective", "ntfs_boot", "ext_with_55aa")


class MmlsReal(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        support_files.require_mmls()
        support_files.require_ext_tools()
        cls.ad = SleuthKitMmlsAdapter()
        cls.info = cls.ad.probe()
        cls.dir = Path(tempfile.mkdtemp(prefix="argus-mmls-"))
        cls.imgs = fx.build(cls.dir)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.dir, ignore_errors=True)

    def run_on(self, name):
        p = self.imgs[name]
        r = run_isolated(self.ad.build_argv(self.info, str(p)), cwd=str(self.dir), limits=self.ad.limits)
        return r, self.ad.parse_with_input(r, str(p))

    def obs(self, po):
        return {o.key: json.loads(o.value_json) for o in po.observations}

    def test_probe_reports_the_installed_version(self):
        real = subprocess.run([self.info.path, "-V"], capture_output=True, text=True).stdout
        self.assertEqual(self.info.version, re.match(r"The Sleuth Kit ver (\d+\.\d+\.\d+)", real).group(1))

    def test_missing_tool_is_unavailable_not_faked(self):
        import os
        old = os.environ.get("ARGUS_MMLS_PATH")
        os.environ["ARGUS_MMLS_PATH"] = "/nonexistent/mmls"
        try:
            with self.assertRaises(ToolUnavailableError):
                SleuthKitMmlsAdapter().probe()
        finally:
            os.environ["ARGUS_MMLS_PATH"] = old

    def test_image_builder_is_reproducible_and_matches_the_recorded_hashes(self):
        meta = json.loads((FIX / "images.json").read_text())
        got = {n: {"image_sha256": hashlib.sha256(p.read_bytes()).hexdigest(), "image_size": p.stat().st_size} for n, p in self.imgs.items()}
        self.assertEqual(got, meta, "image bytes differ from the recorded ones: a different e2fsprogs build? re-record tests/fixtures/mmls")

    def test_fresh_tool_output_equals_the_recorded_output_for_every_recorded_image(self):
        for n in self.imgs:
            if not (FIX / f"{n}.exit").exists():
                continue
            with self.subTest(image=n):
                r, _ = self.run_on(n)
                self.assertEqual(r.exit_code, int((FIX / f"{n}.exit").read_text()))
                self.assertEqual(r.stdout, (FIX / f"{n}.out").read_bytes(), "mmls output format drift: re-validate the parser")
                self.assertEqual(r.stderr.replace(str(self.imgs[n]).encode(), b"<IMG>"), (FIX / f"{n}.stderr").read_bytes())

    def test_kind_detection(self):
        for n, kind in {"two_ext4": "mbr_disk", "extended": "mbr_disk", "overlap": "mbr_disk", "beyond_end": "mbr_disk", "trunc_fatal": "mbr_disk",
                        "badsig": "unknown", "gpt_protective": "unknown", "ntfs_boot": "unknown", "ext_with_55aa": "ext_fs"}.items():
            with self.subTest(image=n):
                self.assertEqual(identify(self.imgs[n], f"{n}.img").kind, kind)
        self.assertTrue(any("GPT" in x for x in identify(self.imgs["gpt_protective"], "a.img").notes))
        self.assertTrue(any("AMBIGUOUS" in x for x in identify(self.imgs["ext_with_55aa"], "a.img").notes))

    def test_healthy_two_partition_disk(self):
        r, po = self.run_on("two_ext4")
        self.assertEqual((r.exit_code, r.stderr, po.failed), (0, b"", False))
        o = self.obs(po)
        parts = [v for k, v in o.items() if k.startswith("mmls:row:") and v["kind"] == "partition"]
        self.assertEqual([(p["table"], p["entry"], p["start_sector"], p["end_sector"], p["length_sectors"], p["type_code"]) for p in parts],
                         [(0, 0, 2048, 6143, 4096, 0x83), (0, 1, 8192, 12287, 4096, 0x83)])
        q = o["mmls:quality"]
        self.assertEqual((q["table_quality"], q["completeness_verified"]), ("no_issue_detected", False))
        self.assertEqual([x["code"] for x in q["reasons"]], ["sector_size_assumed_512"])
        # the partitions really are ext4 at the stated offsets (independent of the tool): superblock magic 0xEF53 at start*512+1080
        raw = self.imgs["two_ext4"].read_bytes()
        for p in parts:
            self.assertEqual(raw[p["start_sector"] * 512 + 1080:p["start_sector"] * 512 + 1082], b"\x53\xef")

    def test_overlapping_partitions_exit_zero_silently_and_are_flagged_uncertain(self):
        r, po = self.run_on("overlap")
        self.assertEqual((r.exit_code, r.stderr), (0, b""))                                    # the tool says nothing
        q = self.obs(po)["mmls:quality"]
        self.assertEqual(q["table_quality"], "uncertain")
        self.assertIn("partition_overlap", [x["code"] for x in q["reasons"]])

    def test_a_zero_length_entry_is_silently_not_listed_by_the_tool_and_is_flagged(self):
        r, po = self.run_on("zero_len")
        self.assertEqual((r.exit_code, r.stderr), (0, b""))
        o = self.obs(po)
        self.assertEqual(len([v for k, v in o.items() if k.startswith("mmls:row:") and v["kind"] == "partition"]), 1)
        self.assertIn("zero_length_entry", [x["code"] for x in o["mmls:quality"]["reasons"]])
        self.assertEqual(o["mmls:quality"]["table_quality"], "uncertain")

    def test_extended_partition_is_listed_but_marked_not_independently_validated(self):
        r, po = self.run_on("extended")
        o = self.obs(po)
        slots = [v["slot"] for k, v in o.items() if k.startswith("mmls:row:") and v["kind"] == "partition"]
        self.assertEqual(slots, ["000:000", "001:000"])
        self.assertEqual(o["mmls:quality"]["table_quality"], "uncertain")
        self.assertIn("extended_partition", [x["code"] for x in o["mmls:quality"]["reasons"]])

    def test_partition_beyond_the_end_of_a_truncated_image_is_listed_and_flagged(self):
        r, po = self.run_on("beyond_end")
        self.assertEqual((r.exit_code, r.stderr), (0, b""))
        q = self.obs(po)["mmls:quality"]
        self.assertEqual(q["table_quality"], "uncertain")
        self.assertIn("partition_beyond_image", [x["code"] for x in q["reasons"]])

    def test_a_label_without_a_filesystem_is_only_info_never_a_verdict(self):
        r, po = self.run_on("typed_not_ext")
        q = self.obs(po)["mmls:quality"]
        self.assertEqual(q["table_quality"], "no_issue_detected")                              # documented: the type code is a label
        self.assertIn("linux_type_without_ext_magic", [x["code"] for x in q["reasons"]])

    def test_a_fatal_tool_error_fails_the_run_and_stores_nothing(self):
        r, po = self.run_on("trunc_fatal")
        self.assertEqual(r.exit_code, 1)
        self.assertTrue(po.failed)
        self.assertEqual(po.observations, [])

    def test_nothing_is_said_about_files_inside_partitions(self):
        _r, po = self.run_on("two_ext4")
        self.assertFalse([k for k in self.obs(po) if k.startswith("fls:")])
        self.assertIn("filesystem contents of any partition", self.obs(po)["mmls:quality"]["not_covered"])


if __name__ == "__main__":
    unittest.main()
