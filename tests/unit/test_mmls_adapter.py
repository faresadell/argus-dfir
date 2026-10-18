"""Sleuth Kit `mmls` adapter + normalizer WITHOUT executing the tool. Two kinds of input, kept apart:
  REAL       recorded output of mmls 4.14.0 on real images (tests/fixtures/mmls; the integration test re-generates and compares them)
  SYNTHETIC  written inline (marked) to reach parser/quality branches real output cannot safely produce."""
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import support  # noqa: E402,F401

from argus_core.analysis.adapter import ObservationData  # noqa: E402
from argus_core.analysis.filetype import identify, mbr_entries  # noqa: E402
from argus_core.analysis.mmls import MAX_ROWS, MmlsFormatError, SleuthKitMmlsAdapter, assess_quality, parse_row  # noqa: E402
from argus_core.analysis.runner import RunResult  # noqa: E402
from argus_core.graph.normalize import RunInput, SleuthKitMmlsNormalizer  # noqa: E402
from argus_core.graph.schema import TYPES  # noqa: E402
from argus_core.models import AnalysisRun, EvidenceRecord, Observation  # noqa: E402

FIX = Path(__file__).resolve().parents[1] / "fixtures" / "mmls"
ad = SleuthKitMmlsAdapter()
HEAD = b"DOS Partition Table\nOffset Sector: 0\nUnits are in 512-byte sectors\n\n      Slot      Start        End          Length       Description\n"
ROW_META = b"000:  Meta      0000000000   0000000000   0000000001   Primary Table (#0)\n"
ROW_P = b"001:  000:000   0000002048   0000006143   0000004096   Linux (0x83)\n"


def real(name):
    return RunResult(["mmls"], int((FIX / f"{name}.exit").read_text()), None, (FIX / f"{name}.out").read_bytes(), (FIX / f"{name}.stderr").read_bytes(),
                     False, False, 0.0, True)


def synthetic(stdout, exit_code=0, stderr=b""):
    return RunResult(["mmls"], exit_code, None, stdout, stderr, False, False, 0.0, True)


class Parsing(unittest.TestCase):
    def test_real_outputs_parse_and_rows_are_sequential(self):
        for n in ("two_ext4", "overlap", "zero_len", "extended", "beyond_end", "four_primary", "one_ext4_swap", "typed_not_ext"):
            with self.subTest(image=n):
                p = ad.parse(real(n))
                self.assertFalse(p.failed, p.error)
                keys = [o.key for o in p.observations]
                self.assertEqual(keys[0], "mmls:header")
                self.assertEqual(keys[-1], "mmls:summary")

    def test_real_fatal_run_is_a_failure_without_observations(self):
        p = ad.parse(real("trunc_fatal"))
        self.assertTrue(p.failed)
        self.assertEqual(p.observations, [])
        self.assertIn("Starting sector too large", p.error)

    def test_real_extended_output_keeps_the_container_as_meta_not_as_a_partition(self):
        rows = [json.loads(o.value_json) for o in ad.parse(real("extended")).observations if o.key.startswith("mmls:row:")]
        ext = [r for r in rows if r.get("type_code") == 0x05]
        self.assertEqual([r["kind"] for r in ext], ["meta"])

    # ---- SYNTHETIC malformed outputs: every one must be rejected whole -------------------------------------------------------------------
    def test_synthetic_malformed_outputs_are_rejected(self):
        good = HEAD + ROW_META + ROW_P
        cases = {
            "empty": b"", "no trailing newline": good[:-1], "wrong scheme": good.replace(b"DOS Partition Table", b"GUID Partition Table"),
            "wrong offset": good.replace(b"Offset Sector: 0", b"Offset Sector: 63"), "4096 sectors": good.replace(b"512-byte", b"4096-byte"),
            "no header columns": good.replace(b"Slot", b"Slut"), "no rows": HEAD,
            "bad row": HEAD + ROW_META + b"001:  000:000   0000002048   banana\n",
            "length mismatch": HEAD + ROW_META + b"001:  000:000   0000002048   0000006143   0000000010   Linux (0x83)\n",
            "end before start": HEAD + ROW_META + b"001:  000:000   0000006143   0000002048   0000000001   Linux (0x83)\n",
            "index gap": HEAD + ROW_META + b"005:  000:000   0000002048   0000006143   0000004096   Linux (0x83)\n",
            "control char in description": HEAD + ROW_META + b"001:  000:000   0000002048   0000006143   0000004096   Linux\x07 (0x83)\n",
            "invalid utf8": HEAD + ROW_META + b"001:  000:000   0000002048   0000006143   0000004096   \xff\xfe\n",
            "extra line": good + b"hello\n",
        }
        for name, out in cases.items():
            with self.subTest(case=name):
                p = ad.parse(synthetic(out))
                self.assertTrue(p.failed, name)
                self.assertEqual(p.observations, [], name)

    def test_synthetic_too_many_rows_are_rejected_not_truncated(self):
        out = HEAD + b"".join(b"%03d:  -------   0000000000   0000000000   0000000001   Unallocated\n" % (i % 1000) for i in range(MAX_ROWS + 1))
        self.assertTrue(ad.parse(synthetic(out)).failed)

    def test_synthetic_nonzero_exit_is_a_failure_even_with_plausible_stdout(self):
        self.assertTrue(ad.parse(synthetic(HEAD + ROW_META + ROW_P, exit_code=1, stderr=b"boom")).failed)

    def test_synthetic_stderr_is_kept_as_a_warning_observation(self):
        p = ad.parse(synthetic(HEAD + ROW_META + ROW_P, stderr=b"something odd\n"))
        self.assertIn("mmls:warnings", [o.key for o in p.observations])

    def test_parse_row_rejects_garbage_directly(self):
        with self.assertRaises(MmlsFormatError):
            parse_row(b"garbage")


class KindDetection(unittest.TestCase):
    """SYNTHETIC sector-0 bytes for the plausibility test (real images are in the integration test)."""

    def sector(self, entries, sig=b"\x55\xaa"):
        import struct
        s = bytearray(512)
        for i, (boot, typ, start, n) in enumerate(entries):
            s[446 + 16 * i:462 + 16 * i] = struct.pack("<B3sB3sII", boot, b"\0\0\0", typ, b"\0\0\0", start, n)
        s[510:512] = sig
        return bytes(s)

    def test_plausible_and_implausible_tables(self):
        self.assertIsNotNone(mbr_entries(self.sector([(0x80, 0x83, 2048, 100)])))
        self.assertIsNone(mbr_entries(self.sector([(0x80, 0x83, 2048, 100)], sig=b"\x00\x00")))
        self.assertIsNone(mbr_entries(self.sector([(0x55, 0x83, 2048, 100)])))                  # invalid boot flag
        self.assertIsNone(mbr_entries(self.sector([])))                                          # no partition at all
        self.assertIsNone(mbr_entries(self.sector([(0, 0xEE, 1, 100)])))                         # GPT protective MBR
        self.assertIsNone(mbr_entries(self.sector([(0, 0x83, 2048, 0)])))                        # only zero-length entries
        self.assertIsNone(mbr_entries(b"\x55\xaa"))                                              # short

    def test_fat_and_ntfs_boot_sectors_with_a_table_looking_region_are_not_mbrs(self):
        for off, mark in ((3, b"NTFS    "), (54, b"FAT16"), (82, b"FAT32")):
            s = bytearray(self.sector([(0x80, 0x83, 2048, 100)]))
            s[off:off + len(mark)] = mark
            self.assertIsNone(mbr_entries(bytes(s)), mark)


class QualityLogic(unittest.TestCase):
    """SYNTHETIC inputs for branches the real tool cannot be driven into (e.g. disagreement between the MBR and mmls)."""

    @staticmethod
    def rows(*parts):
        return [{"index": i, "kind": "partition", "slot": f"000:{i:03d}", "table": 0, "entry": i, "start_sector": s, "end_sector": s + n - 1,
                 "length_sectors": n, "description": "x", "type_code": 0x83} for i, (s, n) in enumerate(parts)]

    @staticmethod
    def mbr(*ents, size=8 * 1024 * 1024):
        return {"readable": True, "image_size_bytes": size, "entries": [{"entry": i, "boot_flag": 0, "type_code": t, "start_sector": s, "sectors": n,
                                                                         "ext_magic": True} for i, (t, s, n) in enumerate(ents)]}

    def codes(self, q):
        return {r["code"]: r["severity"] for r in q["reasons"]}

    def test_consistent_table_has_no_issue_detected_and_never_verified(self):
        q = assess_quality(self.rows((2048, 100)), self.mbr((0x83, 2048, 100)), exit_code=0, stderr="")
        self.assertEqual((q["table_quality"], q["completeness_verified"]), ("no_issue_detected", False))

    def test_mbr_entry_missing_from_the_listing_is_known_incomplete(self):
        q = assess_quality(self.rows((2048, 100)), self.mbr((0x83, 2048, 100), (0x83, 4096, 100)), exit_code=0, stderr="")
        self.assertEqual((q["table_quality"], self.codes(q)["table_disagreement"]), ("known_incomplete", "incomplete"))

    def test_listed_partition_the_mbr_does_not_hold_is_known_incomplete(self):
        q = assess_quality(self.rows((2048, 100), (4096, 100)), self.mbr((0x83, 2048, 100)), exit_code=0, stderr="")
        self.assertEqual(q["table_quality"], "known_incomplete")

    def test_unreadable_mbr_and_stderr_are_uncertain(self):
        q = assess_quality(self.rows((2048, 100)), {"readable": False, "error": "x"}, exit_code=0, stderr="warn")
        self.assertEqual((q["table_quality"], sorted(set(self.codes(q)) - {"sector_size_assumed_512"})), ("uncertain", ["mbr_unreadable", "tool_warnings"]))

    def test_partition_end_beyond_image_is_uncertain(self):
        q = assess_quality(self.rows((2048, 100)), self.mbr((0x83, 2048, 100), size=2048 * 512), exit_code=0, stderr="")
        self.assertEqual(q["table_quality"], "uncertain")


def _item(name, quality=True):
    p = ad.parse(real(name))
    obs = list(p.observations)
    if quality:
        rows = [json.loads(o.value_json) for o in obs if o.key.startswith("mmls:row:")]
        obs.append(ObservationData("metadata", "mmls:quality", json.dumps(assess_quality(rows, {"readable": False, "error": "synthetic"}, exit_code=0, stderr=""))))
    obs = tuple(Observation(f"o-{i}", "run-1", "case-1", "ev-1", o.kind, o.key, o.value_json, "t") for i, o in enumerate(obs))
    run = AnalysisRun("run-1", "case-1", "ev-1", "sleuthkit_mmls", "4.14.0", "/x", "1", "completed", "u", "t", "t", "0" * 64, "0" * 64, [], 0, {}, {},
                      "", "", None, len(obs), False)
    rec = EvidenceRecord("ev-1", "case-1", "d.img", "rel", 1, "a" * 64, "b" * 40, "c" * 32, "", {}, "u", "t", "available")
    return RunInput(run, rec, obs)


class Normalizer(unittest.TestCase):
    nz = SleuthKitMmlsNormalizer()

    def test_real_two_partition_table_yields_two_disk_partitions_and_nothing_for_meta_or_unallocated(self):
        arts, notes = self.nz.normalize(_item("two_ext4"))
        self.assertEqual(notes, [])
        self.assertEqual([(a.type, a.attrs["start_sector"], a.attrs["length_sectors"], a.attrs["type_code"], a.schema_version) for a in arts],
                         [("disk_partition", 2048, 4096, 0x83, 4), ("disk_partition", 8192, 4096, 0x83, 4)])
        self.assertTrue(all(a.time is None and len(a.observation_ids) == 2 for a in arts))      # row + quality observation
        self.assertEqual({a.attrs["table_quality"] for a in arts}, {"uncertain"})               # SYNTHETIC quality (no MBR available in a unit test)

    def test_extended_container_is_not_a_partition(self):
        arts, _ = self.nz.normalize(_item("extended"))
        self.assertEqual(sorted(a.attrs["start_sector"] for a in arts), [2048, 8193])

    def test_run_without_quality_gets_a_note_and_no_table_quality(self):
        arts, notes = self.nz.normalize(_item("two_ext4", quality=False))
        self.assertTrue(arts and not any("table_quality" in a.attrs for a in arts))
        self.assertTrue(any("not assessed" in n.reason for n in notes))

    def test_schema_has_the_type_introduced_in_version_4(self):
        self.assertEqual(TYPES["disk_partition"]["since"], 4)

    def test_ids_are_deterministic(self):
        a1, _ = self.nz.normalize(_item("two_ext4"))
        a2, _ = self.nz.normalize(_item("two_ext4"))
        self.assertEqual([a.id for a in a1], [a.id for a in a2])


if __name__ == "__main__":
    unittest.main()
