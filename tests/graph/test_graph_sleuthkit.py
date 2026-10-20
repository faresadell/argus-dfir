"""Graph correlation over REAL Sleuth Kit `fls` output on REAL ext4 images. Each image is built by mke2fs/debugfs, run through the real tool with the
real adapter, recorded as an analysis run, then the real worker computes the graph. Nothing is synthetic tool output. Skips loudly if fls or
e2fsprogs is missing. Also reused on real PostgreSQL (see test_graph_postgres.py)."""
import json
import sys
import unittest
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import support_files  # noqa: E402
from support_graph import GraphCase  # noqa: E402

from argus_core.analysis import run_isolated  # noqa: E402
from argus_core.analysis.sleuthkit import SleuthKitFlsAdapter  # noqa: E402
from argus_core.graph.freshness import Freshness  # noqa: E402
from argus_core.graph.normalize import SleuthKitFlsNormalizer  # noqa: E402
from argus_core.models import AnalysisRun, Observation  # noqa: E402

A = {"docs/a.txt": (b"hello\n", 1714557600), "same.bin": (b"x" * 100, 1714557700), "chg.txt": (b"v1", 1714557800)}
B = {"docs/a.txt": (b"hello\n", 1714557600), "same.bin": (b"y" * 100, 1714557700), "chg.txt": (b"v2-longer", 1714557900),
     "new.txt": (b"n", 1714558000)}


class RealFlsGraph(GraphCase):
    def setUp(self):
        super().setUp()
        support_files.require_fls()
        support_files.require_ext_tools()
        self.ad = SleuthKitFlsAdapter()
        self.info = self.ad.probe()
        self.nz = list(self.nz) + [SleuthKitFlsNormalizer()]

    def image(self, name, files, **kw):
        p = support_files.make_ext_image(self.tmp / name, files, **kw)
        return self.svc.ingest(self.alice, self.case.id, p), p

    def record(self, rec, path, *, case=None):
        r = run_isolated(self.ad.build_argv(self.info, str(path)), cwd=str(self.tmp), limits=self.ad.limits)
        parsed = self.ad.parse_with_input(r, str(path))
        self.assertFalse(parsed.failed, parsed.error)
        run_id, now = str(uuid.uuid4()), self.clock()
        obs = [Observation(str(uuid.uuid4()), run_id, rec.case_id, rec.id, o.kind, o.key, o.value_json, now) for o in parsed.observations]
        run = AnalysisRun(run_id, rec.case_id, rec.id, self.ad.name, self.info.version, self.info.path, self.ad.adapter_version, "completed",
                          "user:alice", now, now, rec.sha256, rec.sha256, list(r.argv), r.exit_code, {}, {}, "", "", None, len(obs), False)
        self.wsvc._anchor(self.wsvc.repo.record_analysis(run, obs))
        return run, obs

    def fs_arts(self, **kw):
        return self.svc.repo.artifacts_for_case(self.case.id, type="filesystem_timestamp", **kw)

    def states(self):
        return self.svc.repo.entities_for_case(self.case.id, type="fs_entry_state")

    def test_filesystem_timestamps_become_artifacts_with_the_exact_tool_values(self):
        a, pa = self.image("a.img", A, delete=("same.bin",))
        self.record(a, pa)
        self.assertEqual(self.compute()["state"], "succeeded")
        arts = [x for x in self.fs_arts() if x.attrs["path"] == "/docs/a.txt"]
        self.assertEqual(len(arts), 4)
        m = [x for x in arts if x.time["field"] == "mtime"][0]
        self.assertEqual((m.time["utc"], m.time["basis"], m.time["original"]), ("2024-05-01T10:00:00.000000Z", "epoch_utc", "1714557600"))
        self.assertEqual((m.tool, m.tool_version, m.schema_version), ("sleuthkit", self.info.version, 5))   # Phase 12: filesystem_timestamp type version 3 -> 5 (new partition attributes)
        dele = [x for x in self.fs_arts() if x.attrs["path"] == "/same.bin"]
        self.assertTrue(dele and all(x.attrs["state"] == "deleted_marker" for x in dele))
        self.assertTrue(m.observation_ids)                                                    # artifact -> observation -> run chain
        self.assertTrue(m.raw[0]["value"]["path"] == "/docs/a.txt")

    def test_timeline_contains_the_filesystem_times_in_utc_order(self):
        a, pa = self.image("a.img", A)
        self.record(a, pa)
        self.compute()
        tl = self.svc.graph_timeline(self.alice, self.case.id)
        ids = {x.id for x in self.fs_arts()}
        fs = [e for e in tl["entries"] if e["artifact_id"] in ids]
        self.assertEqual(len(fs), len(ids))                                                   # every anchored filesystem time is on the timeline
        self.assertEqual({e["freshness"] for e in fs}, {"current"})
        utcs = [e["utc"] for e in tl["entries"]]
        self.assertEqual(utcs, sorted(utcs))
        # Phase 14: listing entries carry no time and are shown apart as "no time attributed"; nothing else is undated here
        self.assertEqual({e["type"] for e in tl["unanchored"]}, {"filesystem_entry"})
        self.assertEqual({e["interpretation"] for e in tl["unanchored"]}, {"no_time_attributed"})
        self.assertTrue(all("utc" not in e for e in tl["unanchored"]))

    def test_same_path_size_and_mtime_in_two_images_group_but_changes_do_not(self):
        a, pa = self.image("a.img", A)
        b, pb = self.image("b.img", B)
        self.record(a, pa)
        self.record(b, pb)
        self.compute()
        keys = sorted(e.key for e in self.states())
        self.assertEqual(len(keys), 2)                                                        # docs/a.txt (unchanged) and same.bin (same size+mtime)
        self.assertTrue(any('"/docs/a.txt"' in k for k in keys) and any('"/same.bin"' in k for k in keys))
        self.assertFalse(any("chg.txt" in k or "new.txt" in k for k in keys))                 # size/mtime changed, or only in one image
        for e in self.states():
            mem = self.svc.repo.memberships_for_case(self.case.id, entity_id=e.id)
            self.assertEqual({self.svc.repo.get_artifact(m.artifact_id).evidence_id for m in mem}, {a.id, b.id})
            self.assertTrue(all(m.rule_id == "fs_entry_match" and m.rule_version == "1" for m in mem))
        self.assertEqual([r for r in self.rels() if r.rule_id == "fs_entry_match"], [])       # membership only: no relationship is claimed

    def test_content_is_not_compared_so_the_rule_says_so(self):
        from argus_core.graph.rules import RULES
        self.assertIn("NOT compared", RULES["fs_entry_match"].limitations)
        self.assertEqual(RULES["fs_entry_match"].assurance, ("bounded_inference",))

    def test_one_image_alone_and_deleted_entries_never_form_a_state(self):
        a, pa = self.image("a.img", A, delete=("docs/a.txt",))
        b, pb = self.image("b.img", A, delete=("docs/a.txt",))
        self.record(a, pa)
        self.record(b, pb)
        self.compute()
        self.assertFalse([e for e in self.states() if "/docs/a.txt" in e.key])                # both deleted: not evaluated
        self.assertTrue([e for e in self.states() if "/same.bin" in e.key])

    def test_reproducible_ids_and_digest(self):
        a, pa = self.image("a.img", A)
        self.record(a, pa)
        s1 = self.compute()
        ids1 = sorted(x.id for x in self.fs_arts())
        s2 = self.compute()
        self.assertEqual(ids1, sorted(x.id for x in self.fs_arts()))
        self.assertEqual(s1["run"].input_digest, s2["run"].input_digest)

    def test_quarantined_image_drops_out_of_current_results(self):
        from support import tamper_byte
        a, pa = self.image("a.img", A)
        b, pb = self.image("b.img", B)
        self.record(a, pa)
        self.record(b, pb)
        self.compute()
        fr = Freshness(self.svc.repo, self.case.id)
        self.assertEqual({fr.artifact(x)["status"] for x in self.fs_arts()}, {"current"})
        tamper_byte(self.svc.store.path_for(b.storage_relpath), 5000)
        self.assertEqual(self.svc.verify(self.alice, b.id).result, "mismatch")
        fr = Freshness(self.svc.repo, self.case.id)
        status = {x.evidence_id: fr.artifact(x)["status"] for x in self.fs_arts()}
        self.assertEqual(status[b.id], "source_unavailable")
        self.assertEqual(status[a.id], "stale")                                               # the run no longer matches the data
        ents = self.states()
        self.assertTrue(ents)
        self.assertIn("source_unavailable", {fr.membership(m)["status"] for e in ents
                                             for m in self.svc.repo.memberships_for_case(self.case.id, entity_id=e.id)})

    def test_a_new_run_of_the_same_image_supersedes_by_freshness_and_keeps_history(self):
        a, pa = self.image("a.img", A)
        self.record(a, pa)
        r1 = self.compute()
        b, pb = self.image("b.img", B)
        self.record(b, pb)
        self.assertEqual(Freshness(self.svc.repo, self.case.id).latest_status["status"], "stale")
        r2 = self.compute()
        fr = Freshness(self.svc.repo, self.case.id)
        self.assertEqual(fr.run(r1["run"])["status"], "superseded")
        self.assertEqual(fr.run(r2["run"])["status"], "current")

    def test_nothing_crosses_cases(self):
        a, pa = self.image("a.img", A)
        self.record(a, pa)
        self.compute()
        other = self.svc.ingest(self.bob, self.bob_case.id, pa)                                # same bytes, another case
        self.record(other, pa)
        self.compute(case=self.bob_case, who=self.bob)
        self.assertEqual(self.states(), [])                                                    # alice's case has one image only
        self.assertEqual(self.svc.repo.entities_for_case(self.bob_case.id, type="fs_entry_state"), [])
        ids = {x.id for x in self.fs_arts()}
        self.assertFalse(ids & {x.id for x in self.svc.repo.artifacts_for_case(self.bob_case.id, type="filesystem_timestamp")})

    # ---- Phase 11: result quality ------------------------------------------------------------------------------------------------------------
    def damaged(self):
        import support_fls_fixtures as fx
        return fx.build_quality(self.tmp)

    def test_listing_quality_reaches_every_artifact_and_the_report_for_damaged_images(self):
        imgs = self.damaged()
        ok = self.svc.ingest(self.alice, self.case.id, imgs["ok"])
        bad = self.svc.ingest(self.alice, self.case.id, imgs["zero_dir"])
        rec_ = self.svc.ingest(self.alice, self.case.id, imgs["recovery"])
        for r, k in ((ok, "ok"), (bad, "zero_dir"), (rec_, "recovery")):
            self.record(r, imgs[k])
        self.compute()
        by = {}
        for a in self.fs_arts():
            by.setdefault(a.evidence_id, set()).add(a.attrs["listing"])
        self.assertEqual(by, {ok.id: {"no_issue_detected"}, bad.id: {"known_incomplete"}, rec_.id: {"uncertain"}})
        art = self.fs_arts()[0]
        self.assertEqual(len(art.observation_ids), 2)                                         # the entry AND the quality observation are cited
        qobs = [o for o in self.svc.repo.observations_for_run(art.run_id) if o.key == "fls:quality"]
        self.assertEqual(len(qobs), 1)
        self.assertIn(qobs[0].id, art.observation_ids)
        text = " ".join(json.loads(self.svc.generate_report(self.alice, self.case.id).content_json)["limitations"])
        self.assertIn("filesystem listing quality 'known_incomplete'", text)
        self.assertIn("filesystem listing quality 'uncertain'", text)
        self.assertIn("filesystem listing quality 'no_issue_detected'", text)
        self.assertIn("Completeness of the listing is NOT verified", text)

    def test_a_normalizer_change_makes_the_graph_run_stale_and_old_rows_are_superseded_but_kept(self):
        from unittest import mock
        a, pa = self.image("a.img", A)
        with mock.patch.object(SleuthKitFlsNormalizer, "version", "1"):                      # what Phase 10 wrote: v1 normalizer, no quality
            run_old = self.compute()
            self.record(a, pa)
            run_old = self.compute()
        old = {x.id for x in self.fs_arts()}
        self.assertTrue(old)
        fr = Freshness(self.svc.repo, self.case.id)
        self.assertEqual(fr.latest_status["status"], "stale")                                 # code now runs normalizer v2
        self.assertIn("sleuthkit-fls", fr.latest_status["reasons"][0]["detail"])
        self.assertEqual(fr.latest_status["reasons"][0]["code"], "version_changed")
        new_run = self.compute()
        new = {x.id for x in self.fs_arts()} - old
        self.assertTrue(new and old <= {x.id for x in self.fs_arts()})                        # history preserved, nothing deleted
        fr = Freshness(self.svc.repo, self.case.id)
        by = {x.id: fr.artifact(x)["status"] for x in self.fs_arts()}
        self.assertEqual({by[i] for i in old}, {"superseded"})
        self.assertEqual({by[i] for i in new}, {"current"})
        self.assertEqual(fr.run(run_old["run"])["status"], "superseded")

    def test_the_report_carries_the_correlation_and_its_limits(self):
        a, pa = self.image("a.img", A)
        b, pb = self.image("b.img", B)
        self.record(a, pa)
        self.record(b, pb)
        self.compute()
        c = json.loads(self.svc.generate_report(self.alice, self.case.id).content_json)["correlations"]
        self.assertEqual(c["status"], "computed")
        self.assertEqual(c["graph_run"]["freshness"]["status"], "current")
        text = json.dumps(c)
        self.assertIn("fs_entry_state", text)
        self.assertIn("filesystem_timestamp", text)
        self.assertIn("fs_entry_match", text)


if __name__ == "__main__":
    unittest.main()
