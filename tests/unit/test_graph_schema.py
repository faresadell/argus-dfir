"""Schema, timestamp and normalizer rules (pure functions; no database)."""
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "core"))
from argus_core.errors import ValidationError  # noqa: E402
from argus_core.graph.normalize import ExifToolNormalizer, EvidenceRecordNormalizer, RunInput  # noqa: E402
from argus_core.graph.schema import (SCHEMA_VERSION, TYPES, build_artifact, fingerprint, validate_attrs,  # noqa: E402
                                     validate_time)
from argus_core.graph.timeutil import parse_offset, parse_timestamp  # noqa: E402
from argus_core.models import AnalysisRun, EvidenceRecord, Observation  # noqa: E402

CASE, EV, RUN = "c" * 8, "e" * 8, "r" * 8


def obs(i, key, value, kind="metadata"):
    return Observation(f"o{i}", RUN, CASE, EV, kind, key, json.dumps(value), "t")


def run(tool="exiftool"):
    return AnalysisRun(RUN, CASE, EV, tool, "13.59", "/x", "1", "completed", "u", "t", "t", "a" * 64, "a" * 64, [], 0, {}, {})


def evidence():
    return EvidenceRecord(EV, CASE, "photo.jpg", "rel", 10, "a" * 64, "b" * 40, "c" * 32, "src", {}, "u", "t", "available")


class Time(unittest.TestCase):
    def test_utc_only_when_the_source_states_the_offset(self):
        self.assertEqual(parse_timestamp("2024:05:01 10:22:33+02:00").utc, "2024-05-01T08:22:33.000000Z")
        self.assertEqual(parse_timestamp("2024:05:01 10:22:33Z").utc, "2024-05-01T10:22:33.000000Z")
        t = parse_timestamp("2024:05:01 10:22:33")
        self.assertEqual((t.utc, t.basis), (None, "no_timezone"))                     # never assumed UTC or local
        self.assertEqual(t.original, "2024:05:01 10:22:33")

    def test_companion_offset_is_used_and_labelled(self):
        t = parse_timestamp("2024:05:01 10:22:33", companion_offset="-05:00")
        self.assertEqual((t.utc, t.basis, t.offset_minutes), ("2024-05-01T15:22:33.000000Z", "companion_offset", -300))
        self.assertEqual(parse_timestamp("2024:05:01 10:22:33", companion_offset="junk").basis, "no_timezone")
        # an own offset wins over a conflicting companion
        self.assertEqual(parse_timestamp("2024:05:01 10:22:33+01:00", companion_offset="-05:00").utc, "2024-05-01T09:22:33.000000Z")

    def test_invalid_dates_are_unparseable_not_corrected(self):
        for bad in ("0000:00:00 00:00:00", "2024:02:30 10:00:00Z", "2024:13:01 10:00:00Z", "yesterday", "", "2024:05:01 25:00:00Z"):
            t = parse_timestamp(bad)
            self.assertEqual((t.utc, t.basis), (None, "unparseable"), bad)
        self.assertEqual(parse_timestamp(12345).basis, "unparseable")

    def test_fractional_seconds_and_iso_form(self):
        self.assertEqual(parse_timestamp("2024-05-01T10:22:33.5-0530").utc, "2024-05-01T15:52:33.500000Z")

    def test_offset_parser_is_strict(self):
        self.assertEqual((parse_offset("+05:30"), parse_offset("Z"), parse_offset("-0800")), (330, 0, -480))
        for bad in ("z", "+25:00", "+05:61", "05:00", "", None):
            self.assertIsNone(parse_offset(bad), bad)

    def test_dst_ambiguity_is_not_resolved_without_an_offset(self):
        a = parse_timestamp("2024:10:27 02:30:00")     # ambiguous local time in many zones
        self.assertIsNone(a.utc)


class Schema(unittest.TestCase):
    def test_unknown_attributes_and_nulls_are_refused(self):
        with self.assertRaises(ValidationError):
            validate_attrs("process", {"pid": 1, "nonsense": "x"})
        with self.assertRaises(ValidationError):
            validate_attrs("process", {"pid": 1, "name": None})
        with self.assertRaises(ValidationError):
            validate_attrs("process", {"name": "x"})                                   # required pid missing
        with self.assertRaises(ValidationError):
            validate_attrs("nope", {})
        with self.assertRaises(ValidationError):
            validate_attrs("host", {})                                                 # empty carries no information

    def test_strict_value_validation(self):
        self.assertEqual(validate_attrs("ip_address", {"address": "2001:0db8:0000:0000:0000:0000:0000:0001"})["address"], "2001:db8::1")
        for t, a in (("ip_address", {"address": "999.1.1.1"}), ("ip_address", {"address": "10.0.0.1/8"}),
                     ("network_connection", {"local_ip": "10.0.0.1", "remote_ip": "10.0.0.2", "local_port": 70000}),
                     ("network_connection", {"local_ip": "10.0.0.1", "remote_ip": "10.0.0.2", "protocol": "TCP"}),
                     ("process", {"pid": True}), ("process", {"pid": -1}), ("file", {"sha256": "A" * 64}),
                     ("file", {"name": "a\x00b"})):
            with self.assertRaises(ValidationError, msg=str(a)):
                validate_attrs(t, a)

    def test_time_block_rules(self):
        validate_time({"original": "x", "utc": None, "basis": "no_timezone"})
        for bad in ({"original": "x", "utc": "2024-01-01T00:00:00.000000Z", "basis": "no_timezone"},    # UTC without a stated offset
                    {"original": "x", "utc": None, "basis": "explicit_offset"},
                    {"original": "x", "basis": "guessed", "utc": None}, {"basis": "no_timezone"}, {"original": "x", "utc": None, "basis": "no_timezone", "extra": 1}):
            with self.assertRaises(ValidationError):
                validate_time(bad)

    def test_ids_and_fingerprints_are_deterministic(self):
        kw = dict(case_id=CASE, evidence_id=EV, run_id=RUN, source_kind="observation", observation_ids=("o2", "o1"), type_="device",
                  attrs={"make": "X"}, time=None, raw=(), normalizer="n", normalizer_version="1", tool="t", tool_version="1")
        a, b = build_artifact(**kw), build_artifact(**{**kw, "observation_ids": ("o1", "o2")})
        self.assertEqual(a.id, b.id)
        self.assertEqual(a.fingerprint, fingerprint("device", {"make": "X"}))
        self.assertNotEqual(a.id, build_artifact(**{**kw, "case_id": "other"}).id)           # ids never collide across cases
        self.assertNotEqual(a.fingerprint, fingerprint("device", {"make": "Y"}))
        self.assertEqual(a.schema_version, 1)                                                 # a type keeps the version that introduced it

    def test_bumping_the_global_schema_version_does_not_change_ids_or_fingerprints_of_existing_types(self):
        """Phase 10/11 regression: SCHEMA_VERSION went 1 -> 2 -> 3 -> 4 -> 5 -> 6 (new type, new attribute, another new type, new attributes of the first type, a third new type). Rows written under version 1 must stay byte-identical, otherwise a
        recompute fails with 'artifact id exists with different content'. The golden values were computed with the Phase 9 code."""
        self.assertEqual(SCHEMA_VERSION, 6)       # Phase 13: new type filesystem_entry; existing types keep their version, ids and fingerprints (asserted below)
        self.assertEqual(fingerprint("device", {"make": "X"}), "7e2f2a1f3ed07a15cdb3f3e482abdeca0afc9a144e73eb6d1d9148718b2dbbd4")
        a = build_artifact(case_id="c", evidence_id="e", run_id="r", source_kind="observation", observation_ids=("o1",), type_="device",
                           attrs={"make": "X"}, time=None, raw=(), normalizer="n", normalizer_version="1", tool="t", tool_version="1")
        self.assertEqual((a.id, a.schema_version), ("6677c6fe-a668-554f-83e2-41c079849b4e", 1))
        from argus_core.graph.schema import type_version
        self.assertEqual({t: type_version(t) for t in TYPES}, {**{t: 1 for t in TYPES}, "filesystem_timestamp": 5, "disk_partition": 4, "filesystem_entry": 6})   # a changed shape (new attr) = new version for that type only

    def test_phase13_keeps_filesystem_timestamp_fingerprint(self):
        """Golden value computed with the Phase 12 schema (commit c49e9f2) for the same attributes: Phase 13 must not change it."""
        attrs = {"path": "/a/b.txt", "inode": 12, "entry_type": "file", "meaning": "modified", "size_bytes": 5, "fs_type": "ext",
                 "state": "listed", "listing": "uncertain"}
        self.assertEqual(fingerprint("filesystem_timestamp", attrs), "a36dd2f11a986aaf255e1c196b48906267c71f902b920730f3841cc71d40e8f7")
        self.assertEqual(fingerprint("filesystem_timestamp", {**attrs, "allocation": "allocated"}), "a36dd2f11a986aaf255e1c196b48906267c71f902b920730f3841cc71d40e8f7")   # new optional attrs are not identity

    def test_source_kind_consistency(self):
        base = dict(case_id=CASE, evidence_id=EV, type_="device", attrs={"make": "X"}, time=None, raw=(), normalizer="n",
                    normalizer_version="1", tool="t", tool_version="1")
        with self.assertRaises(ValidationError):
            build_artifact(run_id=RUN, source_kind="observation", observation_ids=(), **base)    # no supporting observation
        with self.assertRaises(ValidationError):
            build_artifact(run_id=None, source_kind="observation", observation_ids=("o",), **base)
        with self.assertRaises(ValidationError):
            build_artifact(run_id=RUN, source_kind="evidence_record", observation_ids=(), **base)
        with self.assertRaises(ValidationError):
            build_artifact(run_id=None, source_kind="other", observation_ids=(), **base)

    def test_every_type_has_consistent_identity_and_required_fields(self):
        for name, spec in TYPES.items():
            self.assertTrue(set(spec["identity"]) <= set(spec["attrs"]), name)
            self.assertTrue(set(spec["required"]) <= set(spec["attrs"]), name)


class Normalizers(unittest.TestCase):
    def test_evidence_record_becomes_a_file_artifact_without_a_run(self):
        (a,), notes = EvidenceRecordNormalizer().normalize(RunInput(run(), evidence(), ()))
        self.assertEqual((a.type, a.source_kind, a.run_id, a.observation_ids), ("file", "evidence_record", None, ()))
        self.assertEqual((a.attrs["sha256"], a.attrs["name"]), ("a" * 64, "photo.jpg"))
        self.assertEqual(notes, [])

    def test_exiftool_timestamps_keep_original_text_basis_and_raw(self):
        o = [obs(1, "ExifIFD:DateTimeOriginal", "2024:05:01 10:22:33"), obs(2, "ExifIFD:OffsetTimeOriginal", "+02:00"),
             obs(3, "IFD0:ModifyDate", "2024:05:02 11:00:00"), obs(4, "PDF:CreateDate", "2024:05:03 12:00:00Z"),
             obs(5, "IFD0:Make", "ACME"), obs(6, "IFD0:Model", "Cam 1")]
        arts, notes = ExifToolNormalizer().normalize(RunInput(run(), evidence(), tuple(o)))
        by = {(a.type, a.attrs.get("field")): a for a in arts}
        cap = by[("content_timestamp", "ExifIFD:DateTimeOriginal")]
        self.assertEqual((cap.time["original"], cap.time["utc"], cap.time["basis"]), ("2024:05:01 10:22:33", "2024-05-01T08:22:33.000000Z", "companion_offset"))
        self.assertEqual(cap.observation_ids, ("o1", "o2"))                                         # both source observations are cited
        self.assertEqual([r["key"] for r in cap.raw], ["ExifIFD:DateTimeOriginal", "ExifIFD:OffsetTimeOriginal"])
        mod = by[("content_timestamp", "IFD0:ModifyDate")]
        self.assertEqual((mod.time["utc"], mod.time["basis"]), (None, "no_timezone"))               # no offset anywhere: not anchored
        self.assertEqual(by[("content_timestamp", "PDF:CreateDate")].time["basis"], "explicit_offset")
        dev = by[("device", None)]
        self.assertEqual(dev.attrs, {"make": "ACME", "model": "Cam 1"})                              # no serial invented
        self.assertEqual(notes, [])

    def test_filesystem_times_of_the_analysis_copy_never_become_artifacts(self):
        o = [obs(1, "File:FileModifyDate", "2026:10:15 10:00:00+00:00"), obs(2, "File:FileAccessDate", "2026:10:15 10:00:00+00:00"),
             obs(3, "File:FileInodeChangeDate", "2026:10:15 10:00:00+00:00")]
        arts, _ = ExifToolNormalizer().normalize(RunInput(run(), evidence(), tuple(o)))
        self.assertEqual(arts, [])

    def test_bad_values_are_skipped_with_a_note_and_never_coerced(self):
        o = [obs(1, "ExifIFD:DateTimeOriginal", 20240501), obs(2, "IFD0:Make", {"nested": 1}), obs(3, "ExifIFD:CreateDate", "0000:00:00 00:00:00")]
        arts, notes = ExifToolNormalizer().normalize(RunInput(run(), evidence(), tuple(o)))
        self.assertEqual([a.type for a in arts], ["content_timestamp"])                              # only the unparseable-but-preserved one
        self.assertEqual(arts[0].time["basis"], "unparseable")
        self.assertEqual(len(notes), 2)

    def test_tool_messages_are_not_metadata(self):
        o = [obs(1, "ExifTool:Warning", "x", kind="tool_message"), obs(2, "IFD0:Make", "ACME", kind="tool_message")]
        arts, _ = ExifToolNormalizer().normalize(RunInput(run(), evidence(), tuple(o)))
        self.assertEqual(arts, [])

    def test_normalizing_twice_is_identical(self):
        o = tuple([obs(1, "IFD0:Make", "ACME"), obs(2, "ExifIFD:DateTimeOriginal", "2024:05:01 10:22:33Z")])
        a1, _ = ExifToolNormalizer().normalize(RunInput(run(), evidence(), o))
        a2, _ = ExifToolNormalizer().normalize(RunInput(run(), evidence(), tuple(reversed(o))))
        self.assertEqual(sorted(a1, key=lambda a: a.id), sorted(a2, key=lambda a: a.id))


if __name__ == "__main__":
    unittest.main()
