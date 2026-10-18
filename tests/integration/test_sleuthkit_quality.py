"""Result-quality metadata (Phase 11) on REAL damaged/partial ext4 images, listed by the REAL `fls`. The images are built from a healthy one by the
documented byte-level changes in tests/support_fls_fixtures.py::build_quality. What is asserted here is also what is NOT claimed: exit status 0
never makes a listing "complete" (completeness_verified is always false), and corruption the tool and the superblock checks cannot reveal stays
invisible (see the mtime_edit case)."""
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import support  # noqa: E402,F401
import support_files  # noqa: E402
import support_fls_fixtures as fx  # noqa: E402

from argus_core.analysis import run_isolated  # noqa: E402
from argus_core.analysis.sleuthkit import EXIT_STATUS_MEANING, SleuthKitFlsAdapter  # noqa: E402


class Quality(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        support_files.require_fls()
        support_files.require_ext_tools()
        cls.ad = SleuthKitFlsAdapter()
        cls.info = cls.ad.probe()
        cls.dir = Path(tempfile.mkdtemp(prefix="argus-q-"))
        cls.imgs = fx.build_quality(cls.dir)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.dir, ignore_errors=True)

    def run_on(self, name):
        p = self.imgs[name]
        r = run_isolated(self.ad.build_argv(self.info, str(p)), cwd=str(self.dir), limits=self.ad.limits)
        po = self.ad.parse_with_input(r, str(p))
        return r, po

    def quality(self, name):
        r, po = self.run_on(name)
        self.assertFalse(po.failed, f"{name}: {po.error}")
        q = json.loads([o for o in po.observations if o.key == "fls:quality"][0].value_json)
        entries = [json.loads(o.value_json) for o in po.observations if o.key.startswith("fls:entry:")]
        return r, q, entries

    @staticmethod
    def codes(q):
        return {x["code"] for x in q["reasons"]}

    def test_a_healthy_image_has_no_issue_detected_but_is_never_called_complete(self):
        r, q, _ = self.quality("ok")
        self.assertEqual((r.exit_code, r.stderr), (0, b""))
        self.assertEqual((q["listing_quality"], q["reasons"]), ("no_issue_detected", []))
        self.assertIs(q["completeness_verified"], False)                      # ALWAYS false: fls has no completeness check
        self.assertEqual(q["exit_status_meaning"], EXIT_STATUS_MEANING)
        self.assertEqual((q["checks"]["allocated_inodes_reached"], q["checks"]["expected_reachable_inodes"]), (45, 45))

    def test_a_zeroed_directory_block_exits_0_silently_and_the_inode_check_catches_it(self):
        r, q, e = self.quality("zero_dir")
        self.assertEqual((r.exit_code, r.stderr), (0, b""))                   # the tool itself says nothing
        self.assertEqual(len(e), 36)                                          # 10 entries are gone
        self.assertEqual(q["listing_quality"], "known_incomplete")
        self.assertEqual(self.codes(q), {"inode_shortfall"})
        self.assertIn("10 allocated inode(s) are not in the listing", q["reasons"][0]["detail"])

    def test_a_zeroed_root_directory_lists_nothing_with_exit_0(self):
        r, q, e = self.quality("root_zero")
        self.assertEqual((r.exit_code, len(e)), (0, 1))                       # only $OrphanFiles
        self.assertEqual((q["listing_quality"], self.codes(q)), ("known_incomplete", {"inode_shortfall"}))
        self.assertEqual(q["checks"]["allocated_inodes_reached"], 0)

    def test_garbage_in_a_directory_block_is_caught_the_same_way(self):
        r, q, e = self.quality("garbage_dir")
        self.assertEqual(r.exit_code, 0)
        self.assertEqual((q["listing_quality"], self.codes(q)), ("known_incomplete", {"inode_shortfall"}))

    def test_a_truncated_image_with_an_intact_tree_is_uncertain_not_incomplete(self):
        r, q, e = self.quality("trunc_half")
        self.assertEqual(len(e), 46)                                          # the listing IS complete here ...
        self.assertEqual((q["listing_quality"], self.codes(q)), ("uncertain", {"image_shorter_than_declared"}))   # ... but data blocks are missing

    def test_fatal_tool_errors_fail_the_run_and_record_no_listing(self):
        for name in ("trunc_10k", "gdt_zero", "inodes_ff"):
            r, po = self.run_on(name)
            self.assertEqual(r.exit_code, 1, name)
            self.assertTrue(po.failed, name)
            self.assertEqual(po.observations, [], name)

    def test_journal_needs_recovery_and_error_state_make_the_listing_uncertain(self):
        _, q, e = self.quality("recovery")
        self.assertEqual((q["listing_quality"], self.codes(q), len(e)), ("uncertain", {"journal_needs_recovery"}, 46))
        _, q, _ = self.quality("err_state")
        self.assertEqual((q["listing_quality"], self.codes(q)), ("uncertain", {"fs_error_state"}))

    def test_trailing_bytes_are_information_only(self):
        _, q, _ = self.quality("longer")
        self.assertEqual((q["listing_quality"], self.codes(q)), ("no_issue_detected", {"image_longer_than_declared"}))
        self.assertEqual(q["reasons"][0]["severity"], "info")

    def test_an_honest_deletion_keeps_the_accounting_consistent(self):
        _, q, e = self.quality("deleted")
        self.assertEqual(q["listing_quality"], "no_issue_detected")
        self.assertEqual((q["checks"]["allocated_inodes_reached"], q["checks"]["expected_reachable_inodes"]), (44, 44))
        self.assertTrue([x for x in e if x["path"] == "/d3/f0" and x["deleted_marker"]])

    def test_a_lost_directory_turns_deleted_entries_into_orphans_and_that_is_reported(self):
        _, qa, ea = self.quality("deleted10")
        _, qb, eb = self.quality("deleted10_zero")
        self.assertEqual(qa["listing_quality"], "no_issue_detected")
        paths = {x["path"] for x in eb}
        self.assertFalse([p for p in paths if p.startswith("/d0/f")])         # the real names are gone ...
        self.assertEqual(len([p for p in paths if p.startswith("/$OrphanFiles/OrphanFile-")]), 10)   # ... TSK shows placeholders
        self.assertEqual((qb["listing_quality"], self.codes(qb)), ("uncertain", {"orphan_entries"}))

    def test_corruption_that_neither_the_tool_nor_the_checks_can_see_stays_invisible(self):
        """A changed inode timestamp is a perfectly well-formed listing. Nothing here detects it; the result must NOT be presented as verified."""
        _, q, e = self.quality("mtime_edit")
        self.assertEqual(q["listing_quality"], "no_issue_detected")
        self.assertIs(q["completeness_verified"], False)
        self.assertEqual([x["mtime"] for x in e if x["path"] == "/d3/f0"], [1600000000])


if __name__ == "__main__":
    unittest.main()
