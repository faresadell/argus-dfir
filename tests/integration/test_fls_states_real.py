"""Phase 13: allocation / unallocated / reallocated / orphan states of REAL Sleuth Kit 4.14.0 `fls` output on REAL ext2/3/4 images built with
mke2fs + debugfs (reproducible, see support_files.make_ext_image), compared with what the parser and the independent long-format cross-check say.
Tests marked SYNTHETIC feed hand-written lines to the pure parser functions; everything else runs the real tool. The kernel-deletion test needs
`mount -o loop` (root) and is SKIPPED (reported as not run) when that is unavailable."""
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

from argus_core.analysis import sleuthkit as sk  # noqa: E402
from argus_core.analysis.runner import RunResult, run_isolated  # noqa: E402

FILES = {"a/keep.txt": (b"AAAA\n", 1700000000), "a/gone.txt": (b"x" * 3000, 1700000001), "b/other.txt": (b"BBB\n", 1700000002),
         "c/dgone.txt": (b"CC\n", 1700000003), "d/spoof (deleted)": (b"S\n", 1700000004)}
DELETE, RMDIR, REUSE = ("a/gone.txt", "c/dgone.txt"), ("c",), {"b/reused.txt": b"NEW\n"}


def obs_map(po):
    ents = {}
    for o in po.observations:
        if o.key.startswith("fls:entry:"):
            e = json.loads(o.value_json)
            ents.setdefault(e["path"], []).append(e)
    return ents


class RealStates(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        support_files.require_fls()
        support_files.require_ext_tools()
        cls.dir = Path(tempfile.mkdtemp(prefix="argus-p13-"))
        cls.ad = sk.SleuthKitFlsAdapter()
        cls.info = cls.ad.probe()
        cls.images = {t: support_files.make_ext_image(cls.dir / f"st.{t}", FILES, delete=DELETE, rmdir=RMDIR, reuse=REUSE, fstype=t)
                      for t in ("ext2", "ext3", "ext4")}

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.dir, ignore_errors=True)

    def run_both(self, img):
        r = run_isolated(self.ad.build_argv(self.info, str(img)), cwd=str(self.dir), limits=self.ad.limits)
        x = run_isolated(self.ad.crosscheck_build_argv(self.info, str(img)), cwd=str(self.dir), limits=self.ad.limits)
        self.assertEqual((r.exit_code, x.exit_code), (0, 0))
        return r, x, self.ad.parse_with_input(r, str(img), crosscheck=x)

    def test_states_on_ext2_ext3_ext4_match_the_tool_output(self):
        for t, img in self.images.items():
            with self.subTest(fs=t):
                _r, _x, po = self.run_both(img)
                self.assertFalse(po.failed, po.error)
                m = obs_map(po)
                keep = m["/a/keep.txt"][0]
                self.assertEqual((keep["allocation"], keep["metadata_attribution"], keep["crosscheck"], keep["size"]),
                                 ("allocated_name", "inode_of_entry", "confirmed", 5))
                self.assertEqual((keep["parent_resolution"], keep["derived_parent_path"]), ("unique_path_match", "/a"))
                self.assertEqual(keep["derived_parent_inode"], m["/a"][0]["inode"])
                self.assertEqual(m["/a"][0]["parent_resolution"], "root")
                gone = m["/a/gone.txt"][0]                     # deleted, then its inode was reused by /b/reused.txt
                reused = m["/b/reused.txt"][0]
                self.assertEqual((gone["allocation"], gone["metadata_attribution"], gone["crosscheck"]),
                                 ("unallocated_name_inode_reallocated", "reallocated_inode", "confirmed"))
                self.assertEqual(gone["inode"], reused["inode"])
                self.assertEqual(gone["size"], 4)              # the tool prints the NEW file's size under the old name: raw value kept, attribution says so
                self.assertNotEqual(gone["size"], 3000)
                self.assertEqual((reused["allocation"], reused["metadata_attribution"]), ("allocated_name", "inode_of_entry"))
                cdir, cfile = m["/c"][0], m["/c/dgone.txt"][0]
                self.assertEqual((cdir["allocation"], cdir["meta_type"]), ("unallocated_name", "directory"))
                self.assertEqual((cfile["allocation"], cfile["metadata_attribution"], cfile["parent_resolution"], cfile["derived_parent_inode"]),
                                 ("unallocated_name", "unallocated_inode", "unique_path_match", cdir["inode"]))
                for e in sum(m.values(), []):
                    self.assertNotIn("deletion_time", e)
                    self.assertNotIn("dtime", e)

    def test_a_name_ending_in_deleted_is_not_silently_read_as_deleted(self):
        """REAL case: an ALLOCATED file whose own name is `spoof (deleted)`. The body listing cannot tell it from a deleted entry; the long listing can."""
        for t, img in self.images.items():
            with self.subTest(fs=t):
                r, x, po = self.run_both(img)
                self.assertIn(b"/d/spoof (deleted)|", r.stdout)
                self.assertIn(b"r/r 20:\td/spoof (deleted)\t", x.stdout.replace(b"r/r 2", b"r/r 2"))   # allocated: no `*`
                e = obs_map(po)["/d/spoof (deleted)"][0]
                self.assertEqual((e["allocation"], e["crosscheck"]), ("ambiguous", "disagrees"))
                self.assertIn("flags_disagree", e["ambiguity"])
                self.assertEqual(e["metadata_attribution"], "unverified")
                q = [json.loads(o.value_json) for o in po.observations if o.key == "fls:quality"][0]
                self.assertEqual(q["listing_quality"], "uncertain")
                self.assertIn("crosscheck_disagreement", [x["code"] for x in q["reasons"]])
                self.assertFalse(q["completeness_verified"])

    def test_without_the_second_execution_nothing_is_confirmed_and_quality_says_so(self):
        img = self.images["ext4"]
        r = run_isolated(self.ad.build_argv(self.info, str(img)), cwd=str(self.dir), limits=self.ad.limits)
        po = self.ad.parse_with_input(r, str(img))
        e = obs_map(po)["/a/keep.txt"][0]
        self.assertNotIn("crosscheck", e)
        q = [json.loads(o.value_json) for o in po.observations if o.key == "fls:quality"][0]
        self.assertEqual(q["checks"]["crosscheck_status"], "not_performed")
        st = [json.loads(o.value_json) for o in po.observations if o.key == "fls:states"][0]
        self.assertEqual(st["crosscheck"], {"not_performed": st["entries"]})
        self.assertEqual(st["content_recovered"], 0)

    def test_failed_or_cut_off_second_execution_is_recorded_not_hidden(self):
        img = self.images["ext4"]
        r = run_isolated(self.ad.build_argv(self.info, str(img)), cwd=str(self.dir), limits=self.ad.limits)
        x = run_isolated(self.ad.crosscheck_build_argv(self.info, str(img)), cwd=str(self.dir), limits=self.ad.limits)
        cases = {"non-zero exit": RunResult(x.argv, 1, None, x.stdout, b"boom", False, False, 0.1, True),
                 "timeout": RunResult(x.argv, None, 9, x.stdout, b"", True, False, 0.1, True),
                 "output cap": RunResult(x.argv, 0, None, x.stdout, b"", False, True, 0.1, True),
                 "cut off": RunResult(x.argv, 0, None, x.stdout[:-5], b"", False, False, 0.1, True),
                 "fewer lines": RunResult(x.argv, 0, None, b"".join(x.stdout.splitlines(True)[:-1]), b"", False, False, 0.1, True)}
        for label, xr in cases.items():
            with self.subTest(label):
                po = self.ad.parse_with_input(r, str(img), crosscheck=xr)
                self.assertFalse(po.failed)                    # the primary listing is still a valid observation set...
                rec = [json.loads(o.value_json) for o in po.observations if o.key == "fls:crosscheck"][0]
                self.assertEqual(rec["status"], "not_available")
                self.assertEqual(rec["stdout_sha256"], hashlib.sha256(xr.stdout).hexdigest())
                ents = sum(obs_map(po).values(), [])
                self.assertTrue(all(e["crosscheck"] == "not_available" for e in ents))   # ...but no entry claims to be confirmed
                q = [json.loads(o.value_json) for o in po.observations if o.key == "fls:quality"][0]
                self.assertNotEqual(q["listing_quality"], "no_issue_detected")

    def test_deterministic_repeated_runs(self):
        img = self.images["ext4"]
        a = self.run_both(img)
        b = self.run_both(img)
        self.assertEqual(a[0].stdout, b[0].stdout)
        self.assertEqual(a[1].stdout, b[1].stdout)
        self.assertEqual([(o.key, o.value_json) for o in a[2].observations if not o.key.startswith("fls:crosscheck")],
                         [(o.key, o.value_json) for o in b[2].observations if not o.key.startswith("fls:crosscheck")])

    def test_evidence_image_is_not_modified(self):
        img = self.images["ext3"]
        before = hashlib.sha256(img.read_bytes()).hexdigest()
        self.run_both(img)
        self.assertEqual(hashlib.sha256(img.read_bytes()).hexdigest(), before)


class RealKernelDeletion(unittest.TestCase):
    """A file removed by the REAL Linux kernel (loop mount, `rm`, unmount): the directory entry is zeroed, so the inode surfaces only as a TSK ORPHAN
    PLACEHOLDER. The test asserts states, not bytes (the kernel stamps real clock times)."""
    @classmethod
    def setUpClass(cls):
        support_files.require_fls()
        support_files.require_ext_tools()
        if os.geteuid() != 0 or not shutil.which("mount") or not shutil.which("umount"):
            raise unittest.SkipTest("NOT RUN: kernel-deletion test needs root and mount/umount (loop mount)")
        cls.dir = Path(tempfile.mkdtemp(prefix="argus-p13k-"))
        cls.ad = sk.SleuthKitFlsAdapter()
        cls.info = cls.ad.probe()
        cls.imgs = {}
        env = {**os.environ, "PATH": os.environ.get("PATH", "") + ":/usr/sbin:/sbin"}
        for t in ("ext2", "ext4"):
            img, mnt = cls.dir / f"k.{t}", cls.dir / f"m.{t}"
            mnt.mkdir()
            subprocess.run(["mke2fs", "-q", "-F", "-t", t, "-b", "1024", "-O", "^has_journal", str(img), "2M"], check=True, env=env, capture_output=True)
            mounted = subprocess.run(["mount", "-o", "loop", str(img), str(mnt)], capture_output=True, env=env)
            if mounted.returncode != 0:
                raise unittest.SkipTest("NOT RUN: loop mount is not available here: " + mounted.stderr.decode()[:120])
            try:
                (mnt / "d").mkdir()
                (mnt / "d" / "victim.txt").write_bytes(b"q" * 5000)
                (mnt / "d" / "keep.txt").write_bytes(b"hi\n")
                os.sync()
                (mnt / "d" / "victim.txt").unlink()
                os.sync()
            finally:
                subprocess.run(["umount", str(mnt)], capture_output=True, env=env)
            cls.imgs[t] = img

    @classmethod
    def tearDownClass(cls):
        if hasattr(cls, "dir"):
            shutil.rmtree(cls.dir, ignore_errors=True)

    def test_kernel_deleted_file_is_an_orphan_placeholder_not_a_recovered_name(self):
        for t, img in self.imgs.items():
            with self.subTest(fs=t):
                r = run_isolated(self.ad.build_argv(self.info, str(img)), cwd=str(self.dir), limits=self.ad.limits)
                x = run_isolated(self.ad.crosscheck_build_argv(self.info, str(img)), cwd=str(self.dir), limits=self.ad.limits)
                po = self.ad.parse_with_input(r, str(img), crosscheck=x)
                self.assertFalse(po.failed, po.error)
                m = obs_map(po)
                self.assertNotIn("/d/victim.txt", m)            # the original name is gone from the directory: it is not invented
                orphans = [e for p, es in m.items() for e in es if p.startswith("/$OrphanFiles/OrphanFile-")]
                self.assertEqual(len(orphans), 1)
                o = orphans[0]
                self.assertEqual((o["name_origin"], o["allocation"], o["name_type"], o["parent_resolution"]),
                                 ("tsk_orphan_placeholder", "unallocated_name", "unknown", "orphan_placeholder"))
                self.assertEqual(o["crosscheck"], "confirmed")
                self.assertNotIn("derived_parent_inode", o)
                self.assertEqual(m["/d/keep.txt"][0]["allocation"], "allocated_name")
                q = [json.loads(v.value_json) for v in po.observations if v.key == "fls:quality"][0]
                self.assertIn("orphan_entries", [c["code"] for c in q["reasons"]])


class SyntheticParser(unittest.TestCase):
    """SYNTHETIC: hand-written lines in the format of tsk_fs_name_print_mac / tsk_fs_name_print_long (sleuthkit-4.14.0 source); no tool is run."""
    def body(self, *lines):
        return [sk.parse_line(l.encode()) for l in lines]

    def test_metadata_unavailable_is_not_a_zero_size_file(self):
        e = sk.parse_line(b"0|/x (deleted)|5|r/----------|0|0|0|0|0|0|0")
        self.assertEqual((e["metadata"], e["metadata_attribution"], e["allocation"]), ("unavailable", "none", "unallocated_name"))
        for k in ("size", "uid", "gid", "mtime"):
            self.assertNotIn(k, e)

    def test_name_type_and_inode_type_are_both_kept_and_a_mismatch_is_flagged(self):
        e = sk.parse_line(b"0|/x|5|r/drwxr-xr-x|0|0|1024|1|1|1|1")
        self.assertEqual((e["name_type"], e["meta_type"]), ("file", "directory"))
        self.assertEqual(e["ambiguity"], ["type_mismatch"])

    def test_unknown_indicators_are_refused_or_preserved_never_normalised(self):
        for bad in (b"0|/x (deleted-ish)|5|r/rrw-r--r--|0|0|1|1|1|1|1", ):
            e = sk.parse_line(bad)
            self.assertEqual(e["allocation"], "allocated_name")        # an unknown suffix is part of the NAME, not a state
            self.assertEqual(e["path"], "/x (deleted-ish)")
        for bad in (b"1|/x|5|r/rrw-r--r--|0|0|1|1|1|1|1", b"0|/x|5|zz/rrw-r--r--|0|0|1|1|1|1|1", b"0|/x|-5|r/rrw-r--r--|0|0|1|1|1|1|1",
                    b"0|/x|99999999999999999999999|r/rrw-r--r--|0|0|1|1|1|1|1", b"0|x|5|r/rrw-r--r--|0|0|1|1|1|1|1", b"0|/x|5|r/rrw-r--r--|0|0|1"):
            with self.assertRaises(sk.BodyFileError, msg=bad):
                sk.parse_line(bad)

    def test_orphan_namespace_needs_a_virtual_parent_and_matching_inode(self):
        real = self.body("0|/$OrphanFiles|257|V/V---------|0|0|0|0|0|0|0", "0|/$OrphanFiles/OrphanFile-13 (deleted)|13|-/rrw-r--r--|0|0|0|1|1|1|1")
        sk.annotate_listing(real)
        self.assertEqual(real[1]["name_origin"], "tsk_orphan_placeholder")
        fake_dir = self.body("0|/$OrphanFiles|20|d/drwxr-xr-x|0|0|1024|1|1|1|1", "0|/$OrphanFiles/OrphanFile-13 (deleted)|13|-/rrw-r--r--|0|0|0|1|1|1|1")
        sk.annotate_listing(fake_dir)                                   # a REAL directory with that name: not TSK's namespace
        self.assertEqual(fake_dir[1]["name_origin"], "directory_entry")
        self.assertIn("orphan_namespace_unconfirmed", fake_dir[1]["ambiguity"])
        wrong_inode = self.body("0|/$OrphanFiles|257|V/V---------|0|0|0|0|0|0|0", "0|/$OrphanFiles/OrphanFile-14 (deleted)|13|-/rrw-r--r--|0|0|0|1|1|1|1")
        sk.annotate_listing(wrong_inode)
        self.assertEqual(wrong_inode[1]["name_origin"], "directory_entry")

    def test_parent_is_resolved_only_when_unique(self):
        es = self.body("0|/c|17|d/drwxr-xr-x|0|0|1|1|1|1|1", "0|/c (deleted)|30|d/drwxr-xr-x|0|0|1|1|1|1|1", "0|/c/f|18|r/rrw-r--r--|0|0|1|1|1|1|1",
                       "0|/z/f|19|r/rrw-r--r--|0|0|1|1|1|1|1")
        sk.annotate_listing(es)
        self.assertEqual(es[2]["parent_resolution"], "ambiguous_path_match")      # a live and a deleted "/c": no parent inode is claimed
        self.assertNotIn("derived_parent_inode", es[2])
        self.assertEqual(es[3]["parent_resolution"], "not_in_listing")

    def test_long_line_parser_is_strict(self):
        ok = b"r/r * 13(realloc):\ta/gone.txt\t1\t1\t1\t1\t4\t0\t0"
        self.assertEqual(sk.parse_long_line(ok), {"name_char": "r", "meta_char": "r", "deleted": True, "inode": 13, "realloc": True, "path": "a/gone.txt"})
        for bad in (b"", b"garbage", b"r/r 13:\ta\t1\t1", b"r/r 13:\ta\t1\t1\t1\t1\tx\t0\t0", b"r/r  13:\ta\t1\t1\t1\t1\t4\t0\t0", b"r/r *13:\ta\t1\t1\t1\t1\t4\t0\t0"):
            with self.assertRaises(sk.BodyFileError, msg=bad):
                sk.parse_long_line(bad)

    def test_crosscheck_disagreement_kinds(self):
        body = ["0|/a|12|d/drwxr-xr-x|0|0|1|1|1|1|1", "0|/a/f (deleted)|13|r/rrw-r--r--|0|0|1|1|1|1|1"]
        def run(long_lines, total=2):
            es = self.body(*body)
            return es, sk.apply_crosscheck(es, total, ("\n".join(long_lines) + "\n").encode())
        es, rec = run(["d/d 12:\ta\t1\t1\t1\t1\t1\t0\t0", "r/r * 13:\ta/f\t1\t1\t1\t1\t1\t0\t0"])
        self.assertEqual((rec["status"], [e["crosscheck"] for e in es]), ("confirmed", ["confirmed", "confirmed"]))
        for label, ll in (("inode", ["d/d 12:\ta\t1\t1\t1\t1\t1\t0\t0", "r/r * 14:\ta/f\t1\t1\t1\t1\t1\t0\t0"]),
                          ("types", ["d/d 12:\ta\t1\t1\t1\t1\t1\t0\t0", "r/d * 13:\ta/f\t1\t1\t1\t1\t1\t0\t0"]),
                          ("realloc", ["d/d 12:\ta\t1\t1\t1\t1\t1\t0\t0", "r/r * 13(realloc):\ta/f\t1\t1\t1\t1\t1\t0\t0"]),
                          ("path", ["d/d 12:\ta\t1\t1\t1\t1\t1\t0\t0", "r/r * 13:\ta/g\t1\t1\t1\t1\t1\t0\t0"]),
                          ("not deleted", ["d/d 12:\ta\t1\t1\t1\t1\t1\t0\t0", "r/r 13:\ta/f\t1\t1\t1\t1\t1\t0\t0"]),
                          ("garbage line", ["d/d 12:\ta\t1\t1\t1\t1\t1\t0\t0", "garbage"])):
            es, rec = run(ll)
            self.assertEqual(rec["status"], "disagreement", label)
            self.assertEqual((es[0]["crosscheck"], es[1]["crosscheck"], es[1]["allocation"]), ("confirmed", "disagrees", "ambiguous"), label)
        es, rec = run(["d/d 12:\ta\t1\t1\t1\t1\t1\t0\t0"], total=2)
        self.assertEqual(rec["status"], "not_available")
        self.assertTrue(all(e["crosscheck"] == "not_available" for e in es))
        es = self.body(*body)
        self.assertEqual(sk.apply_crosscheck(es, 2, b"no newline")["status"], "not_available")


if __name__ == "__main__":
    unittest.main()
