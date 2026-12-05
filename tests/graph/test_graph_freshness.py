"""Freshness of stored graph results (graph/freshness.py): which rows describe the case as the latest run left it. Runs on SQLite here and,
via test_graph_postgres.py, on real PostgreSQL 16 with one role and with split API/worker roles. Records come from the TEST-DOUBLE tool
`test-sys` (support_graph.py); the logic under test (versions, digests, evidence state, run ordering) is real."""
import dataclasses
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support_graph import GraphCase, conn, hev  # noqa: E402


class FreshnessLogic(GraphCase):
    def seed(self):
        e2 = self.new_ev("f2.jpg", make="F2")
        self.seed_run(self.rec, [conn("h1", "10.0.0.1", 5000, "10.0.0.2", 80, "2024-05-01T10:05:00Z"), hev("h1", 1, "2024-05-01T10:00:00Z")])
        self.seed_run(e2, [conn("h2", "10.0.0.2", 80, "10.0.0.1", 5000, "2024-05-01T10:05:02Z"), hev("h1", 1, "2024-05-01T10:00:07Z")])
        return e2

    def fr(self):
        return self.svc.graph_freshness(self.alice, self.case.id)

    @staticmethod
    def bumped(version="2"):
        from argus_core.graph import rules
        b = dict(rules.RULES)
        b["connection_peer"] = dataclasses.replace(rules.RULES["connection_peer"], version=version)
        return mock.patch.dict(rules.RULES, b, clear=True)

    def statuses(self, fr):
        return {"rels": sorted({(r.rule_id, r.rule_version, fr.relationship(r)["status"]) for r in self.rels()}),
                "arts": sorted({fr.artifact(a)["status"] for a in self.arts()})}

    def test_a_global_schema_bump_for_a_new_type_does_not_demote_rows_of_older_types(self):
        """Phase 10 regression (found by the first integration that needed a new type): comparing every row with the GLOBAL schema version made
        all existing artifacts `superseded` as soon as SCHEMA_VERSION went 1 -> 2. A row is judged against the version that introduced its type."""
        from unittest import mock
        from argus_core.graph import schema
        self.seed()
        self.compute()
        self.assertEqual(self.statuses(self.fr())["arts"], ["current"])
        self.assertTrue(all(a.schema_version == 1 for a in self.arts()))
        self.assertGreater(schema.SCHEMA_VERSION, 1)                 # bumped in Phases 10, 11 (the point: rows of version-1 types stay current)
        # the opposite direction still works: if a type's own version changes, rows written under the old one are superseded
        patched = {**schema.TYPES, "file": {**schema.TYPES["file"], "since": 3}}
        with mock.patch.dict(schema.TYPES, patched, clear=True):
            fr = self.fr()
            st = {a.type: fr.artifact(a)["status"] for a in self.arts()}
            self.assertEqual(st["file"], "superseded")

    def test_no_run_means_no_latest_and_no_rows(self):
        fr = self.fr()
        self.assertIsNone(fr.latest)
        self.assertIsNone(fr.latest_status)
        self.assertEqual(self.rels(), [])

    def test_a_fresh_run_is_current_and_all_its_rows_are_current(self):
        self.seed()
        self.compute()
        fr = self.fr()
        self.assertEqual((fr.latest_status["status"], fr.latest_status["reasons"]), ("current", []))
        s = self.statuses(fr)
        self.assertEqual({x[2] for x in s["rels"]}, {"current"})
        self.assertEqual(s["arts"], ["current"])
        self.assertTrue(fr.latest_status["rule_versions"]["rules"])             # versions are reported, not just a flag
        self.assertEqual(fr.latest_status["current_versions"]["rules"], fr.latest_status["rule_versions"]["rules"])

    def test_new_evidence_makes_the_latest_run_stale_with_a_reason_and_rows_stale_not_current(self):
        self.seed()
        self.compute()
        self.new_ev("f3.jpg", make="F3")
        fr = self.fr()
        self.assertEqual(fr.latest_status["status"], "stale")
        self.assertEqual([r["code"] for r in fr.latest_status["reasons"]], ["input_data_changed"])
        s = self.statuses(fr)
        self.assertEqual({x[2] for x in s["rels"]}, {"stale"})                  # still shown, never presented as confirmed
        self.assertEqual(s["arts"], ["stale"])

    def test_recomputation_supersedes_the_earlier_run_but_keeps_its_row(self):
        self.seed()
        first = self.compute()["run"]
        self.new_ev("f4.jpg", make="F4")
        second = self.compute(wid="w2")["run"]
        fr = self.fr()
        self.assertEqual(fr.latest.id, second.id)
        self.assertEqual(fr.latest_status["status"], "current")
        old = fr.run(self.svc.repo.get_graph_run(first.id))
        self.assertEqual((old["status"], old["superseded_by"]), ("superseded", second.id))
        self.assertEqual([r["code"] for r in old["reasons"]], ["newer_run_exists"])
        self.assertEqual(len(self.svc.repo.graph_runs_for_case(self.case.id)), 2)   # history preserved

    def test_a_rule_version_bump_makes_the_run_stale_and_old_version_rows_superseded_after_recompute(self):
        self.seed()
        self.compute()
        v1 = {r.id for r in self.rels() if r.rule_id == "connection_peer"}
        self.assertTrue(v1)
        with self.bumped():
            fr = self.fr()
            self.assertEqual(fr.latest_status["status"], "stale")
            self.assertEqual([(r["code"], r["detail"]) for r in fr.latest_status["reasons"]], [("version_changed", "rule connection_peer 1 -> 2")])
            self.assertEqual({fr.relationship(r)["status"] for r in self.rels()}, {"stale"})    # computed under 1, server runs 2
            self.compute(wid="w2")
            fr = self.fr()
            self.assertEqual(fr.latest_status["status"], "current")
            for r in self.rels():
                st = fr.relationship(r)
                if r.rule_id == "connection_peer":
                    self.assertEqual((r.rule_version, st["status"]), ("1", "superseded") if r.id in v1 else ("2", "current"), r.id)
                    if r.id in v1:
                        self.assertEqual(st["reasons"][0]["code"], "version_superseded")
                else:
                    self.assertEqual(st["status"], "current")

    def test_quarantined_evidence_invalidates_exactly_the_rows_that_depend_on_it(self):
        e2 = self.seed()
        self.compute()
        from support import tamper_byte
        tamper_byte(self.svc.store.path_for(e2.storage_relpath), 10)
        self.assertEqual(self.svc.verify(self.alice, e2.id).result, "mismatch")
        fr = self.fr()
        self.assertEqual(fr.latest_status["status"], "stale")
        self.assertEqual(fr.latest_status["reasons"][0]["code"], "input_data_changed")
        self.assertIn(e2.id, fr.latest_status["reasons"][0]["detail"])                     # says which evidence is unavailable
        for a in self.arts():
            want = "source_unavailable" if a.evidence_id == e2.id else "stale"
            self.assertEqual(fr.artifact(a)["status"], want, a.id)
        for r in self.rels():                                                              # every relationship here used both sources
            self.assertEqual(fr.relationship(r)["status"], "source_unavailable", r.id)
        mem = self.svc.repo.memberships_for_case(self.case.id)
        self.assertTrue({fr.membership(m)["status"] for m in mem} <= {"stale", "source_unavailable"})
        for e in self.svc.repo.entities_for_case(self.case.id):
            self.assertIn(fr.entity(e, [m for m in mem if m.entity_id == e.id])["status"], ("stale", "source_unavailable"))

    def test_timeline_hides_unavailable_and_superseded_by_default_and_labels_every_entry(self):
        e2 = self.seed()
        self.compute()
        full = self.svc.graph_timeline(self.alice, self.case.id)
        self.assertEqual(full["history_omitted"], 0)
        self.assertEqual({e["freshness"] for e in full["entries"] + full["unanchored"]}, {"current"})
        from support import tamper_byte
        tamper_byte(self.svc.store.path_for(e2.storage_relpath), 10)
        self.svc.verify(self.alice, e2.id)
        t = self.svc.graph_timeline(self.alice, self.case.id)
        self.assertTrue(t["history_omitted"] > 0)
        self.assertFalse({e["evidence_id"] for e in t["entries"] + t["unanchored"]} & {e2.id})
        self.assertEqual({e["freshness"] for e in t["entries"] + t["unanchored"]}, {"stale"})
        h = self.svc.graph_timeline(self.alice, self.case.id, include_history=True)
        self.assertEqual(h["history_omitted"], 0)
        self.assertIn("source_unavailable", {e["freshness"] for e in h["entries"] + h["unanchored"]})
        self.assertEqual(t["freshness"]["status"], "stale")

    def test_latest_follows_recording_order_not_wall_clocks(self):
        """Two workers with disagreeing clocks: the run recorded LAST is the latest even though its timestamps are OLDER."""
        import uuid
        from argus_core.graph.engine import compute_case_graph
        from argus_core.graph.model import GraphRequest, GraphRun
        self.seed()
        first = self.compute()["run"]
        comp = compute_case_graph(self.wsvc.repo, self.case.id, normalizers=self.graph_worker("w9").graph_normalizers)
        req = GraphRequest(str(uuid.uuid4()), self.case.id, "user:x", "2026-01-01T00:00:00.000001+00:00", comp.params)
        self.svc.repo.request_graph(req, max_pending=5)
        older = GraphRun(str(uuid.uuid4()), req.id, self.case.id, "skewed", "succeeded", "2001-01-01T00:00:00.000001+00:00",
                         "2001-01-01T00:00:01.000001+00:00", comp.params, comp.input_digest, comp.rule_versions, comp.counts(), comp.notes)
        self.wsvc.repo.record_graph_result(older, comp.artifacts, comp.entities, comp.memberships, comp.relationships)
        runs = self.svc.repo.graph_runs_for_case(self.case.id)
        self.assertEqual([r.id for r in runs], [first.id, older.id])
        self.assertEqual([r.seq for r in runs], sorted(r.seq for r in runs))
        self.assertTrue(runs[0].seq >= 1 and runs[1].seq > runs[0].seq)
        self.assertEqual(self.fr().latest.id, older.id)                          # recorded last, although its clock says 2001
        self.assertEqual(self.fr().run(runs[0])["status"], "superseded")

    def test_freshness_is_case_scoped(self):
        self.seed()
        self.compute()
        self.seed_run(self.bob_rec, [hev("hB", 4242, "2024-05-01T10:00:00Z")])
        self.compute(case=self.bob_case, who=self.bob)
        fr = self.svc.graph_freshness(self.bob, self.bob_case.id)
        self.assertEqual(fr.latest.case_id, self.bob_case.id)
        self.assertEqual({fr.artifact(a)["status"] for a in self.svc.repo.artifacts_for_case(self.bob_case.id)}, {"current"})
        from argus_core.errors import AuthorizationError
        with self.assertRaises(AuthorizationError):
            self.svc.graph_freshness(self.bob, self.case.id)


if __name__ == "__main__":
    unittest.main()
