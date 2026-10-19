"""Sleuth Kit `fls` adapter + normalizer WITHOUT executing the tool. Two kinds of input, kept apart:
  REAL       recorded output of fls 4.14.0 on real ext4 images (tests/fixtures/sleuthkit, see its README; the integration test re-generates them)
  SYNTHETIC  written inline (marked) to reach parser branches real output cannot safely produce."""
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import support  # noqa: E402,F401

from argus_core.analysis import default_registry  # noqa: E402
from argus_core.analysis.registry import PLANNED  # noqa: E402
from argus_core.analysis.runner import RunResult  # noqa: E402
from argus_core.analysis.sleuthkit import MAX_ENTRIES, BodyFileError, SleuthKitFlsAdapter, assess_quality, inspect_ext_superblock, parse_line, parse_version  # noqa: E402
from argus_core.graph.normalize import SleuthKitFlsNormalizer, RunInput, epoch_time  # noqa: E402
from argus_core.models import AnalysisRun, EvidenceRecord, Observation  # noqa: E402

FIX = Path(__file__).resolve().parents[1] / "fixtures" / "sleuthkit"
ad = SleuthKitFlsAdapter()


def real(name):
    return RunResult(["fls"], int((FIX / f"{name}.exit").read_text()), None, (FIX / f"{name}.body").read_bytes(),
                     (FIX / f"{name}.stderr").read_bytes(), False, False, 0.0, True)


def synthetic(stdout, exit_code=0, stderr=b""):
    return RunResult(["fls"], exit_code, None, stdout, stderr, False, False, 0.0, True)


def entries(parsed):
    return {o.key: json.loads(o.value_json) for o in parsed.observations if o.key.startswith("fls:entry:")}


def by_path(parsed):
    return {e["path"]: e for e in entries(parsed).values()}


class Parsing(unittest.TestCase):
    def test_version(self):
        self.assertEqual(parse_version(b"The Sleuth Kit ver 4.14.0\n"), "4.14.0")                 # REAL text
        for junk in (b"", b"fls 4.14.0", b"The Sleuth Kit ver four\n", b"x\nThe Sleuth Kit ver 4.14.0\n"):   # SYNTHETIC
            self.assertEqual(parse_version(junk), "", junk)

    def test_real_listing_basic_image(self):
        p = ad.parse(real("basic"))
        self.assertFalse(p.failed, p.error)
        e = by_path(p)
        legacy_keys = {"gid", "uid", "inode", "mode", "type", "size", "atime", "mtime", "ctime", "crtime", "path", "name_encoding"}
        self.assertEqual({k: v for k, v in e["/docs/a.txt"].items() if k in legacy_keys},       # the Phase 10 fields are unchanged (no printed_name: nothing interpreted)
                         {"gid": 0, "uid": 0, "inode": 14, "mode": "r/rrw-r--r--", "type": "file", "size": 6,
                          "atime": 1714557600, "mtime": 1714557600, "ctime": 1714600000, "crtime": 1714600000,
                          "path": "/docs/a.txt", "name_encoding": "utf-8"})
        # Phase 13 additions (documented in docs/spec/ANALYSIS.md): states, types, metadata attribution, derived parent
        self.assertEqual({k: v for k, v in e["/docs/a.txt"].items() if k not in legacy_keys},
                         {"name_type": "file", "meta_type": "file", "allocation": "allocated_name", "name_origin": "directory_entry",
                          "metadata": "available", "metadata_attribution": "inode_of_entry", "derived_parent_path": "/docs",
                          "derived_parent_inode": e["/docs"]["inode"], "parent_resolution": "unique_path_match"})
        self.assertTrue(e["/big.bin"]["deleted_marker"])
        self.assertEqual(e["/big.bin"]["size"], 5000)
        self.assertEqual((e["/link"]["type"], e["/link"]["link_target"]), ("symlink", "docs/a.txt"))
        self.assertEqual(e["/odd|name dir/b.txt"]["inode"], 17)                                      # a real '|' inside a name
        self.assertEqual(e["/$OrphanFiles"]["type"], "virtual")
        self.assertNotIn("mtime", e["/$OrphanFiles"])                                                # TSK printed 0: nothing invented
        summ = [json.loads(o.value_json) for o in p.observations if o.key == "fls:summary"][0]
        self.assertEqual((summ["entries_recorded"], summ["truncated"]), (8, False))
        self.assertTrue(all(o.kind == "metadata" for o in p.observations))

    def test_real_weird_names(self):
        e = by_path(ad.parse(real("weird")))
        self.assertIn("/nl^name", e)                                                                 # TSK replaced the newline by '^' (lossy)
        self.assertIn("/tab^name", e)
        self.assertEqual(e["/ünï.txt"]["name_encoding"], "utf-8")
        bad = [v for v in e.values() if v["name_encoding"] != "utf-8"]
        self.assertEqual(len(bad), 1)
        self.assertEqual(bad[0]["name_encoding"], "invalid_utf8_escaped")
        self.assertEqual(bad[0]["path"], "/\\xff\\xfebad")
        self.assertTrue(e["/fake"]["deleted_marker"])                                                # documented ambiguity: an ALLOCATED file named
        self.assertEqual(e["/fake"]["printed_name"], "/fake (deleted)")                              # 'fake (deleted)' looks deleted; the printed text is kept
        self.assertEqual(e["/x -> y"]["type"], "file")                                               # ' -> ' in a REGULAR file name is just a name
        sl = e["/sl -> a -> b"]
        self.assertEqual((sl["type"], sl.get("link_ambiguous")), ("symlink", True))                  # two ' -> ': not split, not guessed
        self.assertNotIn("link_target", sl)

    def test_real_truncated_image_lists_a_partial_tree_with_exit_0_and_the_adapter_cannot_know(self):
        p = ad.parse(real("truncated"))
        self.assertFalse(p.failed)                                                                    # limitation, documented in ANALYSIS.md
        self.assertLess(len(entries(p)), len(entries(ad.parse(real("basic")))) + 1)

    def test_real_errors_fail_honestly(self):
        p = ad.parse(real("junk"))
        self.assertTrue(p.failed)
        self.assertEqual(p.observations, [])
        self.assertIn("Invalid magic value", p.error)
        self.assertIn("exit code 1", p.error)

    def test_synthetic_malformed_output_is_rejected_whole(self):
        good = b"0|/a|12|r/rrw-r--r--|0|0|1|1|2|3|4\n"
        self.assertFalse(ad.parse(synthetic(good)).failed)
        for name, out in {"empty": b"", "blank": b"\n\n", "no newline": good[:-1], "short": b"0|/a|12|r/rrw-r--r--|0|0|1|1|2|3\n",
                          "md5": b"d41d8cd98f00b204e9800998ecf8427e|/a|12|r/rrw-r--r--|0|0|1|1|2|3|4\n",
                          "bad mode": b"0|/a|12|nonsense|0|0|1|1|2|3|4\n", "bad int": b"0|/a|1x|r/rrw-r--r--|0|0|1|1|2|3|4\n",
                          "negative size": b"0|/a|12|r/rrw-r--r--|0|0|-1|1|2|3|4\n", "relative": b"0|a|12|r/rrw-r--r--|0|0|1|1|2|3|4\n",
                          "huge time": b"0|/a|12|r/rrw-r--r--|0|0|1|99999999999999|2|3|4\n",
                          "second line bad": good + b"garbage\n", "binary": b"\x00\x01\x02\n"}.items():
            p = ad.parse(synthetic(out))
            self.assertTrue(p.failed, name)
            self.assertEqual(p.observations, [], name)

    def test_synthetic_a_hostile_name_cannot_forge_fixed_fields(self):
        e = parse_line(b"0|/x|9|r/rrw-r--r--|1|1|1|0|0|0|0|99|r/rrw-r--r--|7|7|7|1|1|1|1")           # name = '/x|9|r/rrw-r--r--|1|1|1|0|0|0|0'
        self.assertEqual((e["inode"], e["size"], e["uid"]), (99, 7, 7))
        self.assertEqual(e["path"], "/x|9|r/rrw-r--r--|1|1|1|0|0|0|0")
        with self.assertRaises(BodyFileError):
            parse_line(b"0|/x|9|r/rrw-r--r--|1|1|1|0|0|0|0|99")

    def test_synthetic_entry_cap_is_flagged_and_remaining_lines_are_still_validated(self):
        lines = b"".join(b"0|/f%d|%d|r/rrw-r--r--|0|0|1|1|2|3|4\n" % (i, i + 12) for i in range(MAX_ENTRIES + 5))
        p = ad.parse(synthetic(lines))
        self.assertTrue(p.truncated)
        self.assertEqual(len(entries(p)), MAX_ENTRIES)
        self.assertTrue(ad.parse(synthetic(lines + b"junk\n")).failed)

    def test_stderr_becomes_a_tool_message(self):
        p = ad.parse(synthetic(b"0|/a|12|r/rrw-r--r--|0|0|1|1|2|3|4\n", stderr=b"some warning\n"))      # SYNTHETIC stderr
        self.assertEqual([(o.kind, o.key) for o in p.observations if o.kind == "tool_message"], [("tool_message", "fls:warnings")])

    def test_argv_is_fixed_no_shell_and_no_client_input(self):
        self.assertEqual(ad.container_argv("/input/input.img"), ["/opt/fls/fls", "-f", "ext", "-r", "-p", "-m", "/", "/input/input.img"])
        self.assertEqual(ad.container_version_argv(), ["/opt/fls/fls", "-V"])
        from argus_core.analysis.adapter import ToolInfo
        self.assertEqual(ad.build_argv(ToolInfo("/x/fls", "4.14.0", ("/x/fls",)), "/w/input.img"),
                         ["/x/fls", "-f", "ext", "-r", "-p", "-m", "/", "/w/input.img"])

    def test_registry(self):
        reg = default_registry()
        row = [r for r in reg.catalog() if r["tool"] == "sleuthkit"][0]
        self.assertTrue(row["integrated"])
        self.assertEqual((row["kinds"], row["profile"]), (["ext_fs"], "sleuthkit-fls"))
        self.assertNotIn("sleuthkit", PLANNED)
        self.assertIn("autopsy", PLANNED)


class QualityLogic(unittest.TestCase):
    """SYNTHETIC superblocks / entries: branches of assess_quality and inspect_ext_superblock that real images (tests/integration/
    test_sleuthkit_quality.py) do not reach."""
    SB = {"readable": True, "image_size_bytes": 1000, "declared_size_bytes": 1000, "block_size": 1024, "inodes_count": 100, "free_inodes_count": 85,
          "first_ino": 11, "revision": 1, "state": 1, "feature_incompat": 0x2, "incompat_names": ["filetype"], "incompat_unknown_mask": 0}

    @staticmethod
    def ents(n):
        return [{"inode": 11 + i, "path": f"/f{i}", "type": "file"} for i in range(n)]

    def q(self, ents, sb=None, **kw):
        kw.setdefault("truncated_by_cap", False)
        kw.setdefault("exit_code", 0)
        kw.setdefault("stderr", "")
        return assess_quality(ents, self.SB if sb is None else sb, **kw)

    def test_consistent_accounting_is_no_issue_and_never_verified(self):
        q = self.q(self.ents(5))                                             # used 15, reserved 10 -> 5 expected
        self.assertEqual((q["listing_quality"], q["completeness_verified"]), ("no_issue_detected", False))

    def test_shortfall_excess_cap_warnings_and_unreadable_superblock(self):
        self.assertEqual(self.q(self.ents(3))["listing_quality"], "known_incomplete")
        q = self.q(self.ents(7))
        self.assertEqual((q["listing_quality"], [r["code"] for r in q["reasons"]]), ("uncertain", ["inode_excess"]))
        q = self.q(self.ents(5), truncated_by_cap=True)
        self.assertEqual((q["listing_quality"], [r["code"] for r in q["reasons"]]), ("known_incomplete", ["listing_truncated_by_cap"]))
        q = self.q(self.ents(5), stderr="warning")
        self.assertEqual((q["listing_quality"], [r["code"] for r in q["reasons"]]), ("uncertain", ["tool_warnings"]))
        q = self.q(self.ents(5), sb={"readable": False, "error": "x"})
        self.assertEqual((q["listing_quality"], [r["code"] for r in q["reasons"]]), ("uncertain", ["superblock_unreadable"]))

    def test_deleted_virtual_and_hardlinked_entries_are_counted_correctly(self):
        e = self.ents(5) + [{"inode": 99, "path": "/gone", "type": "file", "deleted_marker": True}, {"inode": 257, "path": "/$OrphanFiles", "type": "virtual"},
                            {"inode": 11, "path": "/hardlink-to-f0", "type": "file"}]
        self.assertEqual(self.q(e)["listing_quality"], "no_issue_detected")  # unique allocated inodes = 5

    def test_unvalidated_features_make_the_listing_uncertain(self):
        for bit in (0x8000, 0x10000, 0x20000):
            sb = {**self.SB, "feature_incompat": 0x2 | bit}
            self.assertEqual(self.q(self.ents(5), sb=sb)["listing_quality"], "uncertain", hex(bit))
        sb = {**self.SB, "incompat_unknown_mask": 0x800000}
        self.assertEqual(self.q(self.ents(5), sb=sb)["listing_quality"], "uncertain")

    def test_superblock_inspection_never_raises_on_hostile_files(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            cases = {"empty": b"", "short": b"\x00" * 1500, "no magic": b"\x00" * 4096, "missing": None}
            for name, data in cases.items():
                p = Path(d) / name
                if data is not None:
                    p.write_bytes(data)
                r = inspect_ext_superblock(str(p))
                self.assertFalse(r["readable"], name)
            import struct
            bad = bytearray(4096)
            struct.pack_into("<H", bad, 1024 + 56, 0xEF53)                   # magic ok, everything else zero: block count 0 -> inconsistent
            (Path(d) / "zero").write_bytes(bytes(bad))
            self.assertFalse(inspect_ext_superblock(str(Path(d) / "zero"))["readable"])
            struct.pack_into("<I", bad, 1024 + 4, 100)
            struct.pack_into("<I", bad, 1024 + 24, 99)                       # block size 2^99
            (Path(d) / "huge").write_bytes(bytes(bad))
            self.assertFalse(inspect_ext_superblock(str(Path(d) / "huge"))["readable"])


def _item(name, case="case-1", ev="ev-1", quality="auto"):
    """RunInput over REAL recorded entries. The `fls:quality` observation needs the image's superblock, which a unit test does not have (images
    are built in the integration tests), so it is built from a SYNTHETIC superblock dict unless quality=None (a run recorded before Phase 11)."""
    p = ad.parse(real(name))
    if quality is not None:
        ents = [json.loads(o.value_json) for o in p.observations if o.key.startswith("fls:entry:")]
        sb = quality if isinstance(quality, dict) else {"readable": False, "error": "synthetic: no superblock in a unit test"}
        from argus_core.analysis.adapter import ObservationData
        p.observations.append(ObservationData("metadata", "fls:quality", json.dumps(assess_quality(ents, sb, truncated_by_cap=False, exit_code=0, stderr=""))))
    obs = tuple(Observation(f"o-{i}", "run-1", case, ev, o.kind, o.key, o.value_json, "t") for i, o in enumerate(p.observations))
    run = AnalysisRun("run-1", case, ev, "sleuthkit", "4.14.0", "/x", "1", "completed", "u", "t", "t", "0" * 64, "0" * 64, [], 0, {}, {},
                      "", "", None, len(obs), False)
    rec = EvidenceRecord(ev, case, "d.img", "rel", 1, "a" * 64, "b" * 40, "c" * 32, "", {}, "u", "t", "available")
    return RunInput(run, rec, obs)


class Normalizer(unittest.TestCase):
    nz = SleuthKitFlsNormalizer()

    def test_real_basic_image(self):
        arts, notes = self.nz.normalize(_item("basic"))
        entries = [x for x in arts if x.type == "filesystem_entry"]          # Phase 13: one filesystem_entry per listed entry, asserted separately
        arts = [x for x in arts if x.type == "filesystem_timestamp"]
        self.assertTrue(entries and all(x.attrs["content"] == "not_examined" for x in entries))
        self.assertEqual(notes, [])
        self.assertEqual({a.attrs["listing"] for a in arts}, {"uncertain"})                    # SYNTHETIC quality (unreadable superblock)
        self.assertTrue(all(len(a.observation_ids) == 2 for a in arts))                        # entry observation + the quality observation
        a = [x for x in arts if x.attrs["path"] == "/docs/a.txt"]
        self.assertEqual(sorted(x.attrs["meaning"] for x in a), ["filesystem access time (atime)", "filesystem creation time (crtime)",
                                                                  "filesystem inode change time (ctime)", "filesystem modification time (mtime)"])
        m = [x for x in a if x.time["field"] == "mtime"][0]
        self.assertEqual((m.type, m.time["original"], m.time["utc"], m.time["basis"]), ("filesystem_timestamp", "1714557600",
                                                                                           "2024-05-01T10:00:00.000000Z", "epoch_utc"))
        self.assertEqual((m.attrs["inode"], m.attrs["entry_type"], m.attrs["size_bytes"], m.attrs["state"], m.attrs["fs_type"]),
                         (14, "file", 6, "listed", "ext"))
        self.assertEqual((m.tool, m.tool_version, m.normalizer, m.schema_version, m.record_ref), ("sleuthkit", "4.14.0", "sleuthkit-fls", 5, "fls:inode:14"))
        self.assertEqual(m.raw[0]["key"].startswith("fls:entry:"), True)
        self.assertEqual(len(m.observation_ids), 2)
        self.assertFalse([x for x in arts if x.attrs["path"].startswith("/$Orphan")])                # virtual entry: nothing
        big = [x for x in arts if x.attrs["path"] == "/big.bin"]
        self.assertTrue(big and all(x.attrs["state"] == "deleted_marker" for x in big))
        self.assertEqual(len(arts), len({x.id for x in arts}))                                       # ids unique

    def test_missing_times_yield_no_artifacts_not_defaults(self):
        arts, _ = self.nz.normalize(_item("basic"))
        arts = [x for x in arts if x.type == "filesystem_timestamp"]           # (Phase 13: filesystem_entry artifacts carry no time block)
        self.assertFalse([x for x in arts if x.time["utc"].startswith("1970")])
        self.assertEqual(sum(1 for x in arts if x.attrs["path"] == "/docs/a.txt"), 4)

    def test_real_weird_names_invalid_utf8_gets_a_note_and_no_artifact(self):
        arts, notes = self.nz.normalize(_item("weird"))
        self.assertEqual(len(notes), 1)
        self.assertIn("not valid UTF-8", notes[0].reason)
        self.assertFalse([x for x in arts if "\\x" in x.attrs["path"]])
        self.assertTrue([x for x in arts if x.attrs["path"] == "/ünï.txt"])

    def test_synthetic_unrepresentable_time_is_a_note(self):
        self.assertIsNone(epoch_time(2**40, "mtime"))
        self.assertEqual(epoch_time(0, "mtime").utc, "1970-01-01T00:00:00.000000Z")
        base = _item("basic")
        obs = tuple(Observation(o.id, o.run_id, o.case_id, o.evidence_id, o.kind, o.key,
                                json.dumps({**json.loads(o.value), "mtime": 2**39}) if o.key == "fls:entry:000004" else o.value, o.created_at)
                    for o in base.observations)
        arts, notes = self.nz.normalize(RunInput(base.run, base.evidence, obs))
        self.assertTrue(any("mtime is not a representable time" in n.reason for n in notes))

    def test_a_run_recorded_before_phase_11_has_no_quality_and_says_so(self):
        arts, notes = self.nz.normalize(_item("basic", quality=None))
        self.assertTrue(arts)
        self.assertTrue(all("listing" not in a.attrs for a in arts))                           # nothing invented
        self.assertTrue(any("no fls:quality observation" in n.reason for n in notes))

    def test_deterministic(self):
        a1, _ = self.nz.normalize(_item("basic"))
        a2, _ = self.nz.normalize(_item("basic"))
        self.assertEqual([x.id for x in a1], [x.id for x in a2])


if __name__ == "__main__":
    unittest.main()
