"""Timeline v2 and the Phase 14 correlation rules. Artifacts are SYNTHETIC TEST DATA built directly with the schema (the real-tool path is
covered in tests/graph/test_graph_timeline_real.py and tests/api/test_api_timeline.py); these tests exercise the semantics on exact inputs."""
import random
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "core"))
from argus_core.errors import ValidationError  # noqa: E402
from argus_core.graph.rules import RULES, run_rules  # noqa: E402
from argus_core.graph.schema import build_artifact  # noqa: E402
from argus_core.graph.timeline import MAX_LIMIT, TIMELINE_RULE, build_timeline, canon_utc  # noqa: E402

CASE = "case-1"
_n = [0]


def art(type_, attrs, time=None, evidence="ev-1", run="run-1", case=CASE):
    _n[0] += 1
    return build_artifact(case_id=case, evidence_id=evidence, run_id=run, source_kind="observation", observation_ids=(f"obs-{_n[0]}",),
                          type_=type_, attrs=attrs, time=time, raw=({"key": "k", "value": _n[0]},), normalizer="test-only", normalizer_version="1",
                          tool="synthetic-test", tool_version="0", index=_n[0])


def ct(original, utc, basis, field="F", **kw):
    return {"original": original, "utc": utc, "basis": basis, "field": field, **kw}


def content(time, meaning="created", field="F", **kw):
    return art("content_timestamp", {"field": field, "meaning": meaning}, time, **kw)


class Interpretation(unittest.TestCase):
    def test_each_basis_has_an_explicit_interpretation_and_no_invented_precision(self):
        a = content(ct("2024-05-01 10:00:00+02:00", "2024-05-01T08:00:00.000000Z", "explicit_offset", offset_minutes=120))
        b = content(ct("2024-05-01 10:00:00.123456+00:00", "2024-05-01T10:00:00.123456Z", "explicit_offset", offset_minutes=0))
        c = content(ct("2024:05:01 10:00:00", None, "no_timezone"))
        d = content(ct("0000:00:00 00:00:00", None, "unparseable"))
        e = art("filesystem_timestamp", {"path": "/f", "inode": 12, "entry_type": "file", "meaning": "filesystem modification time (mtime)",
                                         "fs_type": "ext", "state": "listed"}, ct("1700000000", "2023-11-14T22:13:20.000000Z", "epoch_utc", field="mtime"))
        t = build_timeline([a, b, c, d, e])
        by = {x["artifact_id"]: x for x in t["entries"] + t["unanchored"]}
        self.assertEqual(by[a.id]["interpretation"], "reported_with_offset")
        self.assertEqual(by[a.id]["recorded_resolution"], "whole_seconds")
        self.assertEqual(by[b.id]["recorded_resolution"], "fraction_digits:6")
        self.assertEqual(by[c.id]["interpretation"], "ambiguous_no_timezone")
        self.assertEqual(by[d.id]["interpretation"], "uninterpretable")
        self.assertEqual(by[e.id]["interpretation"], "derived_epoch")
        self.assertEqual(by[e.id]["recorded_resolution"], "whole_seconds")
        self.assertEqual({x["artifact_id"] for x in t["entries"]}, {a.id, b.id, e.id})

    def test_timezone_less_invalid_and_missing_values_are_never_dated_and_keep_the_raw_text(self):
        c = content(ct("2024:05:01 10:00:00", None, "no_timezone"))
        d = content(ct("0000:00:00 00:00:00", None, "unparseable"))
        t = build_timeline([c, d])
        self.assertEqual(t["entries"], [])
        self.assertEqual({x["original"] for x in t["unanchored"]}, {"2024:05:01 10:00:00", "0000:00:00 00:00:00"})
        for x in t["unanchored"]:
            self.assertNotIn("utc", x)                           # no substitute time of any kind
            self.assertTrue(x["limitations"])
        # artifacts without any time block are not part of the timeline at all
        self.assertEqual(build_timeline([art("file", {"sha256": "a" * 64})]), build_timeline([]))

    def test_deleted_marker_is_never_called_a_deletion_time_and_entries_without_time_are_listed_apart(self):
        ts = art("filesystem_timestamp", {"path": "/gone", "inode": 13, "entry_type": "file", "meaning": "filesystem inode change time (ctime)",
                                          "fs_type": "ext", "state": "deleted_marker", "listing": "uncertain"},
                 ct("1700000000", "2023-11-14T22:13:20.000000Z", "epoch_utc", field="ctime"))
        en = art("filesystem_entry", {"path": "/gone2", "inode": 14, "allocation": "unallocated_name_inode_reallocated"})
        t = build_timeline([ts, en])
        txt = " ".join(t["entries"][0]["limitations"])
        self.assertIn("NOT a deletion time", txt)
        self.assertIn("NOT a creation time", txt)
        self.assertIn("uncertain", txt)
        self.assertEqual(t["entries"][0]["quality"], "uncertain")
        u = t["unanchored"][0]
        self.assertEqual((u["type"], u["interpretation"], u["original"], u["basis"]), ("filesystem_entry", "no_time_attributed", None, None))


class OrderingAndBounds(unittest.TestCase):
    def setUp(self):
        self.arts = [content(ct("x", f"2024-05-01T10:00:{i % 7:02d}.000000Z", "explicit_offset"), field=f"F{i}") for i in range(20)]

    def test_order_is_deterministic_whatever_the_input_order_and_equal_instants_are_marked(self):
        base = build_timeline(self.arts)
        for seed in range(5):
            shuffled = self.arts[:]
            random.Random(seed).shuffle(shuffled)
            self.assertEqual(build_timeline(shuffled), base)
        keys = [(e["utc"], e["artifact_id"]) for e in base["entries"]]
        self.assertEqual(keys, sorted(keys))
        self.assertTrue(all(e["same_instant_count"] >= 2 for e in base["entries"]))
        self.assertEqual(sum(1 for e in base["entries"] if e["utc"].endswith("00.000000Z")), 3)

    def test_paging_is_bounded_and_totals_count_everything(self):
        t = build_timeline(self.arts, limit=7, offset=14)
        self.assertEqual((len(t["entries"]), t["totals"]), (6, {"anchored": 20, "unanchored": 0}))
        self.assertIsNone(t["paging"]["entries"]["next_offset"])
        t0 = build_timeline(self.arts, limit=7)
        self.assertEqual(t0["paging"]["entries"]["next_offset"], 7)
        pages = [build_timeline(self.arts, limit=7, offset=o)["entries"] for o in (0, 7, 14)]
        self.assertEqual([e["artifact_id"] for p in pages for e in p], [e["artifact_id"] for e in build_timeline(self.arts)["entries"]])

    def test_malformed_limits_and_bounds_are_refused(self):
        for kw in ({"limit": 0}, {"limit": MAX_LIMIT + 1}, {"offset": -1}, {"limit": "5"}, {"limit": True}, {"undated_limit": 0},
                   {"start_utc": "yesterday"}, {"end_utc": "2024-13-01T00:00:00Z"}, {"start_utc": "2024-05-02T00:00:00Z", "end_utc": "2024-05-01T00:00:00Z"}):
            with self.assertRaises(ValidationError, msg=str(kw)):
                build_timeline(self.arts, **kw)

    def test_query_bounds_compare_as_instants_not_as_text(self):
        a = content(ct("x", "2024-05-01T12:00:00.000000Z", "explicit_offset"))
        self.assertEqual(canon_utc("2024-05-01T12:00:00Z"), "2024-05-01T12:00:00.000000Z")
        for kw in ({"start_utc": "2024-05-01T12:00:00Z"}, {"end_utc": "2024-05-01T12:00:00Z"}):
            self.assertEqual(len(build_timeline([a], **kw)["entries"]), 1)                 # the boundary instant is inside both bounds
        self.assertEqual(build_timeline([a], start_utc="2024-05-01T12:00:00.000001Z")["entries"], [])

    def test_version_and_explicit_rules_are_part_of_the_answer(self):
        t = build_timeline([])
        self.assertEqual(t["rule"], TIMELINE_RULE)
        self.assertEqual(TIMELINE_RULE["version"], "2")
        self.assertIn("tie-break", t["sorting"]["anchored"])
        self.assertTrue(any("causation" in x for x in t["limitations"]))


def fe(path, inode, alloc="allocated_name", ev="ev-1", run="run-1", part=None, part_art=None):
    attrs = {"path": path, "inode": inode, "allocation": alloc}
    if part is not None:
        attrs["partition_start_sector"] = part
    if part_art is not None:
        attrs["partition_artifact_id"] = part_art
    return art("filesystem_entry", attrs, evidence=ev, run=run)


def fts(path, inode, ev="ev-1", run="run-1", part=None, field="mtime"):
    attrs = {"path": path, "inode": inode, "entry_type": "file", "meaning": "filesystem modification time (mtime)", "fs_type": "ext", "state": "listed"}
    if part is not None:
        attrs["partition_start_sector"] = part
    return art("filesystem_timestamp", attrs, ct("1700000000", "2023-11-14T22:13:20.000000Z", "epoch_utc", field=field), evidence=ev, run=run)


def dp(start, ev="ev-1", length=2048):
    return art("disk_partition", {"scheme": "dos", "table": 0, "entry": 1, "type_code": 131, "start_sector": start, "end_sector": start + length - 1,
                                  "length_sectors": length, "sector_size_bytes": 512}, evidence=ev, run="run-mmls")


class Correlation(unittest.TestCase):
    def ents(self, r, type_):
        return [e for e in r.entities if e.type == type_]

    def test_entry_and_its_timestamps_share_one_listing_identity_only_inside_one_run(self):
        e, t1, t2 = fe("/a.txt", 12), fts("/a.txt", 12), fts("/a.txt", 12, field="ctime")
        other_run, other_ev = fts("/a.txt", 12, run="run-2"), fts("/a.txt", 12, ev="ev-2")
        r = run_rules(CASE, [e, t1, t2, other_run, other_ev])
        ent = self.ents(r, "fs_listing_entry")
        self.assertEqual(len(ent), 1)
        self.assertEqual({m.artifact_id for m in r.memberships if m.entity_id == ent[0].id}, {e.id, t1.id, t2.id})
        self.assertTrue(any(n["rule"] == "fs_entry_identity" and other_run.id in n["artifact_ids"] and other_ev.id in n["artifact_ids"] for n in r.notes))
        self.assertEqual(r.relationships, [])                    # a grouping, never a causal or same-file claim across runs

    def test_similar_names_sizes_times_or_directories_alone_never_match(self):
        a, b = fts("/a.txt", 12), fts("/a.txt", 13)              # same path and time, different inode
        c, d = fe("/a.txt", 99), fe("/b.txt", 12)                # entries that share only the path, or only the inode, with a timestamp
        r = run_rules(CASE, [a, b, c, d])
        self.assertEqual([m for m in r.memberships if m.rule_id == "fs_entry_identity"], [])

    def test_two_entries_for_one_key_are_not_guessed_between(self):
        r = run_rules(CASE, [fe("/a", 5), fe("/a", 5, alloc="unallocated_name"), fts("/a", 5)])
        self.assertEqual(self.ents(r, "fs_listing_entry"), [])

    def test_partition_membership_requires_exactly_one_matching_partition(self):
        p, e1, e2 = dp(2048), fe("/a", 12, part=2048), fe("/b", 13, part=4096)
        r = run_rules(CASE, [p, e1, e2])
        ent = self.ents(r, "disk_partition")
        self.assertEqual(len(ent), 1)
        self.assertEqual({m.artifact_id for m in r.memberships if m.entity_id == ent[0].id}, {p.id, e1.id})
        self.assertTrue(any(n["rule"] == "partition_membership" and e2.id in n["artifact_ids"] for n in r.notes))

    def test_ambiguous_or_contradicting_partition_is_not_associated(self):
        p1, p2 = dp(2048), dp(2048, length=4096)                 # two table readings with the same start sector
        r = run_rules(CASE, [p1, p2, fe("/a", 12, part=2048)])
        self.assertEqual(self.ents(r, "disk_partition"), [])
        p = dp(2048)
        r2 = run_rules(CASE, [p, fe("/a", 12, part=2048, part_art="some-other-artifact")])
        self.assertEqual(self.ents(r2, "disk_partition"), [])
        r3 = run_rules(CASE, [p, fe("/a", 12, part=2048, part_art=p.id)])
        self.assertEqual(len(self.ents(r3, "disk_partition")), 1)

    def test_partition_never_crosses_evidence_or_cases(self):
        p = dp(2048, ev="ev-2")
        r = run_rules(CASE, [p, fe("/a", 12, part=2048, ev="ev-1")])
        self.assertEqual(self.ents(r, "disk_partition"), [])
        foreign = dp(2048, ev="ev-1", )
        other = build_artifact(case_id="case-2", evidence_id="ev-1", run_id="run-1", source_kind="observation", observation_ids=("o",),
                               type_="filesystem_entry", attrs={"path": "/a", "inode": 1, "allocation": "allocated_name", "partition_start_sector": 2048},
                               time=None, raw=({"key": "k", "value": 1},), normalizer="t", normalizer_version="1", tool="t", tool_version="0", index=1)
        self.assertEqual(self.ents(run_rules(CASE, [foreign, other]), "disk_partition"), [])

    def test_rules_are_documented_with_limitations_and_versions(self):
        for rid in ("fs_entry_identity", "partition_membership"):
            self.assertEqual(RULES[rid].version, "1")
            self.assertEqual(RULES[rid].assurance, ("exact_identity",))
            self.assertTrue(RULES[rid].limitations)

    def test_output_is_deterministic(self):
        arts = [dp(2048), fe("/a", 12, part=2048), fts("/a", 12, part=2048), fe("/b", 13, part=2048), fts("/b", 13, part=2048)]
        r1 = run_rules(CASE, arts)
        r2 = run_rules(CASE, list(reversed(arts)))
        self.assertEqual([e.id for e in r1.entities], [e.id for e in r2.entities])
        self.assertEqual(r1.memberships, r2.memberships)


if __name__ == "__main__":
    unittest.main()
