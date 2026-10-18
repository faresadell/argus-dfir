"""Partition-aware filesystem analysis with the REAL Sleuth Kit `fls`/`mmls` 4.14.0 on REAL disk images (hand-assembled MBR + genuine ext2/3/4 built by
mke2fs). Covers: fls offset semantics (sectors), the bounded view, strict validation (real images and SYNTHETIC metadata, labelled), determinism, and that
the evidence is never modified. Worker/runc, graph, API and PostgreSQL levels are in tests/isolation, tests/graph and tests/api."""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import support  # noqa: E402,F401
import support_files  # noqa: E402
import support_partition_fixtures as pf  # noqa: E402

from argus_core.analysis import partition as P  # noqa: E402
from argus_core.analysis.mmls import SleuthKitMmlsAdapter  # noqa: E402
from argus_core.analysis.runner import run_isolated  # noqa: E402
from argus_core.analysis.sleuthkit import SleuthKitPartitionFlsAdapter  # noqa: E402


def attrs(start, length, *, entry=0, table=0, typ=0x83, **over):
    a = {"scheme": "dos", "table": table, "entry": entry, "type_code": typ, "start_sector": start, "length_sectors": length,
         "end_sector": start + length - 1, "sector_size_bytes": 512}
    a.update(over)
    return a


class PartitionReal(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        support_files.require_fls()
        support_files.require_mmls()
        support_files.require_ext_tools()
        cls.dir = Path(tempfile.mkdtemp(prefix="argus-p12-"))
        cls.imgs = pf.build(cls.dir)
        cls.fls = support_files.fls_path()
        cls.ad = SleuthKitPartitionFlsAdapter()
        cls.info = cls.ad.probe()

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.dir, ignore_errors=True)

    def setUp(self):
        self.w = Path(tempfile.mkdtemp(prefix="argus-p12w-"))
        self.addCleanup(shutil.rmtree, self.w, ignore_errors=True)

    def sha(self, name):
        return hashlib.sha256(self.imgs[name].read_bytes()).hexdigest()

    def run_fls(self, *args):
        return subprocess.run([self.fls, *args], capture_output=True)

    def view_of(self, name, entry=0):
        mm = SleuthKitMmlsAdapter()
        r = run_isolated(mm.build_argv(mm.probe(), str(self.imgs[name])), cwd=str(self.w), limits=mm.limits)
        rows = [json.loads(o.value_json) for o in mm.parse(r).observations if o.key.startswith("mmls:row:")]
        row = [x for x in rows if x["kind"] == "partition" and x["table"] == 0 and x["entry"] == entry][0]
        a = attrs(row["start_sector"], row["length_sectors"], entry=entry, typ=row["type_code"])
        sel = P.resolve("art-1", a, str(self.imgs[name]))
        dest = self.w / f"view-{name}-{entry}.img"
        return sel, dest, P.make_view(str(self.imgs[name]), sel, str(dest))

    # ---- offset semantics, verified with the real tool ---------------------------------------------------------------------------------
    def test_fls_offset_is_counted_in_512_byte_sectors_and_equals_the_bounded_view(self):
        for t in ("ext4", "ext3", "ext2"):
            with self.subTest(fs=t):
                name = f"one_{t}"
                sel, dest, _sha = self.view_of(name)
                whole = self.run_fls("-f", "ext", "-r", "-p", "-m", "/", "-o", str(sel.start_sector), str(self.imgs[name]))
                view = self.run_fls("-f", "ext", "-r", "-p", "-m", "/", str(dest))
                self.assertEqual((whole.returncode, view.returncode), (0, 0))
                self.assertEqual(whole.stdout, view.stdout)
                self.assertTrue(view.stdout)
                bytes_as_sectors = self.run_fls("-f", "ext", "-r", "-p", "-m", "/", "-o", str(sel.start_byte), str(self.imgs[name]))
                self.assertNotEqual(bytes_as_sectors.returncode, 0)                      # a BYTE offset is not what -o takes
                off_by_one = self.run_fls("-f", "ext", "-r", "-p", "-m", "/", "-o", str(sel.start_sector + 1), str(self.imgs[name]))
                self.assertNotEqual(off_by_one.returncode, 0)

    def test_known_entries_of_each_filesystem_type_inside_a_partition(self):
        for t in ("ext4", "ext3", "ext2"):
            with self.subTest(fs=t):
                sel, dest, _ = self.view_of(f"one_{t}")
                r = run_isolated(self.ad.build_argv(self.info, str(dest)), cwd=str(self.w), limits=self.ad.limits)
                po = self.ad.parse_with_input(r, str(dest))
                self.assertFalse(po.failed, po.error)
                ents = {json.loads(o.value_json)["path"]: json.loads(o.value_json) for o in po.observations if o.key.startswith("fls:entry:")}
                for path in ("/docs/a.txt", "/docs/b.txt", "/top.bin", "/docs"):
                    self.assertIn(path, ents)
                self.assertEqual((ents["/docs/a.txt"]["mtime"], ents["/docs/a.txt"]["size"], ents["/top.bin"]["size"]), (1714557600, 6, 300))
                q = [json.loads(o.value_json) for o in po.observations if o.key == "fls:quality"][0]
                self.assertIs(q["completeness_verified"], False)
                self.assertEqual(q["checks"]["superblock"]["image_size_bytes"], sel.length_bytes)    # quality is judged against the PARTITION

    def test_two_partitions_give_two_distinct_listings(self):
        out = {}
        for entry in (0, 1):
            sel, dest, _ = self.view_of("multi", entry)
            r = run_isolated(self.ad.build_argv(self.info, str(dest)), cwd=str(self.w), limits=self.ad.limits)
            out[entry] = {json.loads(o.value_json)["path"] for o in self.ad.parse(r).observations if o.key.startswith("fls:entry:")}
        self.assertIn("/docs/a.txt", out[0])
        self.assertNotIn("/other/c.txt", out[0])
        self.assertIn("/other/c.txt", out[1])
        self.assertNotIn("/docs/a.txt", out[1])

    def test_four_primary_partitions_resolve_and_the_zero_filled_one_is_refused(self):
        for entry in (0, 1, 2):
            self.view_of("four_primary", entry)
        with self.assertRaises(P.PartitionRejected) as cm:
            self.view_of("four_primary", 3)
        self.assertEqual(cm.exception.code, "not_ext_filesystem")

    # ---- the view ------------------------------------------------------------------------------------------------------------------------
    def test_the_view_is_exactly_the_partition_bytes_read_only_and_the_evidence_is_untouched(self):
        before = self.sha("multi")
        mtime = self.imgs["multi"].stat().st_mtime_ns
        sel, dest, sha = self.view_of("multi", 1)
        raw = self.imgs["multi"].read_bytes()
        self.assertEqual(dest.read_bytes(), raw[sel.start_byte:sel.start_byte + sel.length_bytes])
        self.assertEqual(sha, hashlib.sha256(dest.read_bytes()).hexdigest())
        self.assertEqual(dest.stat().st_mode & 0o777, 0o444)
        self.assertEqual((self.sha("multi"), self.imgs["multi"].stat().st_mtime_ns), (before, mtime))
        with self.assertRaises(P.PartitionRejected):                                  # never overwrites an existing file
            P.make_view(str(self.imgs["multi"]), sel, str(dest))
        self.assertEqual(sha, hashlib.sha256(dest.read_bytes()).hexdigest())

    def test_repeated_runs_are_deterministic(self):
        shas, outs = set(), set()
        for i in range(3):
            sel = P.resolve("a", attrs(pf.P1, pf.SECTORS and 4096), str(self.imgs["multi"]))
            dest = self.w / f"v{i}.img"
            shas.add(P.make_view(str(self.imgs["multi"]), sel, str(dest)))
            outs.add(self.run_fls("-f", "ext", "-r", "-p", "-m", "/", str(dest)).stdout)
        self.assertEqual((len(shas), len(outs)), (1, 1))

    def test_a_filesystem_larger_than_its_partition_is_listed_but_flagged(self):
        sel, dest, _ = self.view_of("fs_bigger_than_partition")
        r = run_isolated(self.ad.build_argv(self.info, str(dest)), cwd=str(self.w), limits=self.ad.limits)
        po = self.ad.parse_with_input(r, str(dest))
        if po.failed:                                       # the real tool may refuse a cut filesystem; either way no clean listing exists
            self.assertNotEqual(r.exit_code, 0)
            return
        q = [json.loads(o.value_json) for o in po.observations if o.key == "fls:quality"][0]
        self.assertNotEqual(q["listing_quality"], "no_issue_detected")
        self.assertIn("image_shorter_than_declared", [x["code"] for x in q["reasons"]])

    # ---- rejections with REAL images -------------------------------------------------------------------------------------------------------
    def rejected(self, name, a):
        with self.assertRaises(P.PartitionRejected) as cm:
            P.resolve("x", a, str(self.imgs[name]))
        return cm.exception.code

    def test_real_layouts_that_must_be_refused(self):
        self.assertEqual(self.rejected("beyond_end", attrs(pf.P2, 4096, entry=1)), "partition_end_beyond_evidence")
        self.assertEqual(self.rejected("overlap", attrs(pf.P1, 4096)), "overlapping_partitions")
        self.assertEqual(self.rejected("overlap", attrs(4000, 4096, entry=1)), "overlapping_partitions")
        self.assertEqual(self.rejected("extended", attrs(8193, 4000, table=1, entry=0)), "logical_partition_unsupported")
        self.assertEqual(self.rejected("zeros_typed_linux", attrs(pf.P1, 4096)), "not_ext_filesystem")
        self.assertEqual(self.rejected("ext_typed_ntfs", attrs(pf.P1, 4096, typ=0x07)), "unsupported_partition_type")
        self.assertEqual(self.rejected("multi", attrs(pf.P1 + 1, 4095)), "mbr_mismatch")                       # offset not what the table says
        self.assertEqual(self.rejected("multi", attrs(pf.P2, 4096, entry=0)), "mbr_mismatch")                  # wrong entry
        self.assertEqual(self.rejected("multi", attrs(pf.P1, 4096, typ=0x82)), "mbr_mismatch")                 # wrong type
        self.assertEqual(self.rejected("one_ext4", attrs(0, 4097)), "partition_in_mbr")

    def test_a_primary_partition_next_to_an_extended_container_is_accepted(self):
        P.resolve("x", attrs(pf.P1, 4096), str(self.imgs["extended"]))

    def test_an_image_without_an_mbr_is_refused(self):
        self.assertEqual(self.rejected("fs_ext4", attrs(2, 100)), "mbr_unreadable")

    # ---- SYNTHETIC metadata (no real tool can print these): every one must be refused before any file is touched -------------------------
    def test_synthetic_malformed_or_overflow_prone_metadata(self):
        base = attrs(pf.P1, 4096)
        cases = {
            "negative start": {**base, "start_sector": -1}, "negative length": {**base, "length_sectors": -4096},
            "zero length": {**base, "length_sectors": 0, "end_sector": pf.P1 - 1},
            "bool start": {**base, "start_sector": True}, "float start": {**base, "start_sector": 2048.0}, "string start": {**base, "start_sector": "2048"},
            "none length": {**base, "length_sectors": None}, "missing end": {k: v for k, v in base.items() if k != "end_sector"},
            "end inconsistent": {**base, "end_sector": base["end_sector"] + 1},
            "start overflow": {**base, "start_sector": 2**63, "end_sector": 2**63 + 4095},
            "length overflow": {**base, "length_sectors": 2**64, "end_sector": pf.P1 + 2**64 - 1},
            "entry out of range": {**base, "entry": 4}, "type out of range": {**base, "type_code": 256},
        }
        for n, a in cases.items():
            with self.subTest(case=n):
                with self.assertRaises(P.PartitionRejected) as cm:
                    P.resolve("x", a, str(self.imgs["multi"]))
                self.assertIn(cm.exception.code, ("bad_partition_metadata", "logical_partition_unsupported"))
        for n, a in {"4096-byte sectors": {**base, "sector_size_bytes": 4096}, "gpt": {**base, "scheme": "gpt"}}.items():
            with self.subTest(case=n):
                with self.assertRaises(P.PartitionRejected) as cm:
                    P.resolve("x", a, str(self.imgs["multi"]))
                self.assertEqual(cm.exception.code, "unsupported_scheme_or_sector_size")
        self.assertEqual(self.rejected("multi", attrs(2**48, 2**48)), "partition_start_beyond_evidence")          # consistent, huge, but not inside the file
        self.assertEqual(self.rejected("multi", attrs(2**40, 4096)), "partition_start_beyond_evidence")
        self.assertEqual(self.rejected("multi", attrs(2**40, 2**40)), "partition_start_beyond_evidence")
        self.assertEqual(self.rejected("multi", attrs(pf.P1, 2**24)), "partition_end_beyond_evidence")        # huge length, start inside
        with self.assertRaises(P.PartitionRejected) as cm:
            P.resolve("x", "not a dict", str(self.imgs["multi"]))
        self.assertEqual(cm.exception.code, "bad_partition_metadata")

    def test_a_missing_or_unreadable_evidence_file_is_a_structured_rejection(self):
        with self.assertRaises(P.PartitionRejected) as cm:
            P.resolve("x", attrs(pf.P1, 4096), str(self.w / "nope.img"))
        self.assertEqual(cm.exception.code, "evidence_read_failed")

    def test_every_documented_rejection_code_is_reachable_or_listed(self):
        self.assertEqual(set(P.REJECTION_CODES), {"bad_partition_metadata", "unsupported_scheme_or_sector_size", "logical_partition_unsupported",
                                                  "partition_in_mbr", "partition_start_beyond_evidence", "partition_end_beyond_evidence",
                                                  "partition_too_large", "mbr_unreadable", "mbr_mismatch", "overlapping_partitions",
                                                  "unsupported_partition_type", "not_ext_filesystem", "evidence_read_failed"})

    def test_truncated_disk_with_the_partition_cut_off_is_refused(self):
        cut = self.w / "cut.img"
        cut.write_bytes(self.imgs["one_ext4"].read_bytes()[: (pf.P1 + 100) * 512])
        with self.assertRaises(P.PartitionRejected) as cm:
            P.resolve("x", attrs(pf.P1, 4096), str(cut))
        self.assertEqual(cm.exception.code, "partition_end_beyond_evidence")
        cut.write_bytes(self.imgs["one_ext4"].read_bytes()[: pf.P1 * 512 - 10])
        with self.assertRaises(P.PartitionRejected) as cm:
            P.resolve("x", attrs(pf.P1, 4096), str(cut))
        self.assertEqual(cm.exception.code, "partition_start_beyond_evidence")


if __name__ == "__main__":
    unittest.main()
