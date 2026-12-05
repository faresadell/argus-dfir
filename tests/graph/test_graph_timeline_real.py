"""Phase 14 on REAL `fls` output of REAL ext4 images (the Phase 13 images: allocated, deleted, reallocated and name-ending-in-"(deleted)" entries):
timeline v2 semantics, correlation identities, Phase 13 -> 14 staleness with history kept, failed recomputation with older valid results."""
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_graph_fs_states as base  # noqa: E402

from argus_core.graph import engine, rules  # noqa: E402
from argus_core.graph.freshness import Freshness  # noqa: E402


class RealTimeline(base.FsStates):
    def tl(self, **kw):
        return self.svc.graph_timeline(self.alice, self.case.id, **kw)

    def test_real_listing_times_are_derived_epoch_ordered_and_undated_entries_are_separate(self):
        rec, p = self.image()
        self.record(rec, p)
        self.compute()
        t = self.tl()
        self.assertEqual(t["rule"]["version"], "2")
        self.assertTrue(t["entries"])
        self.assertEqual({e["type"] for e in t["entries"]}, {"filesystem_timestamp"})
        self.assertEqual({(e["interpretation"], e["recorded_resolution"], e["basis"]) for e in t["entries"]}, {("derived_epoch", "whole_seconds", "epoch_utc")})
        keys = [(e["utc"], e["artifact_id"]) for e in t["entries"]]
        self.assertEqual(keys, sorted(keys))
        for e in t["entries"]:
            self.assertEqual(e["freshness"], "current")
            self.assertEqual((e["tool"], e["tool_version"]), ("sleuthkit", self.info.version))
            self.assertEqual(self.svc.repo.get_artifact(e["artifact_id"]).run_id, e["run_id"])
        # ties between several times of one file (equal instants) are marked, and their order is the artifact id
        ties = [e for e in t["entries"] if e["same_instant_count"] > 1]
        self.assertTrue(ties)
        # deletion markers: the time is never presented as a deletion time
        dg = [e for e in t["entries"] if e["label"].startswith("filesystem_timestamp: /c/dgone.txt")]
        self.assertTrue(dg and all(any("NOT a deletion time" in x for x in e["limitations"]) for e in dg))
        # reallocated and ambiguous names carry no time, are not placed on the axis, and say why
        und = {e["label"]: e for e in t["unanchored"]}
        gone = und["filesystem_entry: /a/gone.txt"]
        self.assertEqual((gone["interpretation"], gone["allocation"]), ("no_time_attributed", "unallocated_name_inode_reallocated"))
        self.assertIn("another file", " ".join(gone["limitations"]))
        self.assertIn("filesystem_entry: /d/spoof (deleted)", und)
        self.assertFalse(any("/a/gone.txt" in e["label"] for e in t["entries"]))
        self.assertFalse(any("/d/spoof" in e["label"] for e in t["entries"]))
        # raw preservation: the original recorded text is the tool's number
        self.assertTrue(all(e["original"].isdigit() for e in t["entries"]))

    def test_listing_entry_identity_groups_entry_and_times_and_never_crosses_images(self):
        a, pa = self.image("a.img")
        self.record(a, pa)
        b, pb = self.image("b.img")                                  # the same content in a second image: same paths, same times
        self.record(b, pb)
        self.compute()
        ents = self.svc.repo.entities_for_case(self.case.id, type="fs_listing_entry")
        self.assertTrue(ents)
        mem = self.svc.repo.memberships_for_case(self.case.id)
        arts = {x.id: x for x in self.arts()}
        for e in ents:
            ms = [m for m in mem if m.entity_id == e.id]
            self.assertEqual({m.rule_id for m in ms}, {"fs_entry_identity"})
            self.assertEqual(len({arts[m.artifact_id].evidence_id for m in ms}), 1)          # identical paths in two images are NOT merged by this rule
            self.assertEqual(len({arts[m.artifact_id].run_id for m in ms}), 1)
            self.assertEqual(sum(arts[m.artifact_id].type == "filesystem_entry" for m in ms), 1)
        self.assertEqual(len(ents), 2 * len({x.attrs["path"] for x in arts.values() if x.type == "filesystem_timestamp"}))
        self.assertEqual(self.rels("conflicting_timestamps"), [])

    def test_phase13_graph_runs_become_stale_history_is_kept_and_old_ids_are_unchanged(self):
        rec, p = self.image()
        self.record(rec, p)
        orig = engine.rule_versions

        def phase13_versions(*a, **k):                                 # what a Phase 13 server recorded: no Phase 14 rules, timeline rule 1
            rv = orig(*a, **k)
            rv["rules"] = {k2: v for k2, v in rv["rules"].items() if k2 not in ("fs_entry_identity", "partition_membership")}
            rv["timeline"] = "1"
            return rv
        noop = lambda *a, **k: None                                    # noqa: E731
        with mock.patch.object(engine, "rule_versions", phase13_versions), mock.patch.object(rules, "rule_fs_entry_identity", noop), \
                mock.patch.object(rules, "rule_partition_membership", noop):
            old = self.compute()
        self.assertEqual(old["state"], "succeeded")
        old_ids = {a.id: a.fingerprint for a in self.arts()}
        old_fp_ts = {a.id: a.fingerprint for a in self.arts(type="filesystem_timestamp")}
        self.assertEqual(self.svc.repo.entities_for_case(self.case.id, type="fs_listing_entry"), [])
        fr = Freshness(self.svc.repo, self.case.id)
        self.assertEqual(fr.latest_status["status"], "stale")
        details = " ".join(r["detail"] for r in fr.latest_status["reasons"] if r["code"] == "version_changed")
        self.assertIn("timeline 1 -> 2", details)
        self.assertIn("fs_entry_identity", details)
        tl_stale = self.tl()
        self.assertEqual({e["freshness"] for e in tl_stale["entries"]}, {"stale"})              # still shown, labelled, never as current
        new = self.compute()
        self.assertEqual(new["state"], "succeeded")
        fr = Freshness(self.svc.repo, self.case.id)
        self.assertEqual(fr.run(old["run"])["status"], "superseded")
        self.assertEqual(fr.latest_status["status"], "current")
        now = {a.id: a.fingerprint for a in self.arts()}
        self.assertTrue(old_ids.items() <= now.items())                                         # no artifact id or fingerprint changed, none removed
        self.assertEqual(old_fp_ts, {i: f for i, f in now.items() if i in old_fp_ts})
        self.assertTrue(self.svc.repo.entities_for_case(self.case.id, type="fs_listing_entry"))
        self.assertEqual(len(self.svc.repo.graph_runs_for_case(self.case.id)), 2)               # both runs are kept
        self.assertEqual({e["freshness"] for e in self.tl()["entries"]}, {"current"})

    def test_failed_recompute_keeps_the_older_valid_result_visible(self):
        rec, p = self.image()
        self.record(rec, p)
        self.compute()
        before = self.tl()
        runs = len(self.svc.repo.graph_runs_for_case(self.case.id))
        with mock.patch.object(engine, "run_rules", side_effect=RuntimeError("boom (test)")):
            st = self.svc.request_graph(self.alice, self.case.id, None)
            self.graph_worker("w2").run_graph_once()
        self.assertNotEqual(self.svc.repo.graph_request_state(st["request"].id)["state"], "succeeded")
        after = self.tl()
        self.assertEqual(before["entries"], after["entries"])
        self.assertEqual(before["totals"], after["totals"])
        self.assertEqual(Freshness(self.svc.repo, self.case.id).latest_status["status"], "current")
        self.assertGreaterEqual(len(self.svc.repo.graph_runs_for_case(self.case.id)), runs)    # a failed run may be recorded as failed; nothing is lost


for _n in dir(base.FsStates):                    # the Phase 13 tests are not repeated here
    if _n.startswith("test_") and _n not in RealTimeline.__dict__:
        setattr(RealTimeline, _n, None)
del base
if __name__ == "__main__":
    unittest.main()
