"""Phase 15: the timeline is filtered, ordered and bounded by the DATABASE. Rows here are SYNTHETIC (tests/support_timeline_data.py: real
repository, real parents, artifact rows written directly), so the comparison against the in-memory reference and the paging/consistency rules can
be checked on many equal instants and on data larger than any real tool run produces. SQLite and PostgreSQL 16 (also split roles) through
tests/graph/test_graph_postgres.py."""
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support_graph import GraphCase  # noqa: E402
import support_timeline_data as sd  # noqa: E402

from argus_core.errors import ValidationError  # noqa: E402
from argus_core.graph import cursor as cur  # noqa: E402
from argus_core.graph.freshness import VISIBLE_BY_DEFAULT, Freshness  # noqa: E402
from argus_core.graph.normalize import SleuthKitFlsNormalizer  # noqa: E402
from argus_core.graph.timeline import build_timeline  # noqa: E402


class TimelineDb(GraphCase):
    def setUp(self):
        super().setUp()
        self.nz = list(self.nz) + [SleuthKitFlsNormalizer()]                      # the run records its version: older-version rows become superseded
        self.ev2 = self.new_ev("t2.jpg", make="T2")
        self.ev3 = self.new_ev("t3.jpg", make="T3")
        self.evs = [self.rec.id, self.ev2.id, self.ev3.id]
        self.compute()                                                          # a succeeded graph run: freshness needs a "latest" run
        self.run_id = self.svc.repo.graph_runs_for_case(self.case.id)[-1].id

    def fill(self, n, **kw):
        sd.insert(self.wsvc.repo, sd.rows(self.case.id, self.evs, self.run_id, n, **kw))

    def tl(self, **kw):
        return self.svc.graph_timeline(self.alice, self.case.id, **kw)

    def walk(self, section="entries", limit=7, **kw):
        """All items of one section via cursors, as (ids, pages)."""
        ids, pages, c = [], 0, None
        ckey, lkey = ("cursor", "limit") if section == "entries" else ("undated_cursor", "undated_limit")
        while True:
            r = self.tl(**{lkey: limit, ckey: c}, **kw)
            ids += [e["artifact_id"] for e in r[section]]
            pages += 1
            c = r["paging"][section]["next_cursor"]
            if c is None:
                return ids, pages

    def reference(self, *, evidence_id=None, include_history=False, start=None, end=None):
        """Phase 14 semantics, in memory: every artifact judged by Freshness.artifact_head, then build_timeline."""
        fr = Freshness(self.svc.repo, self.case.id)
        arts, omitted = [], 0
        for a in self.svc.repo.artifacts_for_case(self.case.id, evidence_id=evidence_id):
            st = fr.artifact(a)["status"]
            if st not in VISIBLE_BY_DEFAULT and not include_history:
                omitted += 1
                continue
            arts.append(a)
        t = build_timeline(arts, start_utc=start, end_utc=end, limit=1000, undated_limit=1000)
        return t, omitted, {a.id: a for a in arts}

    # ---- the SQL path equals the in-memory reference ------------------------------------------------------------------
    def test_database_path_equals_the_in_memory_reference_including_ties_and_history(self):
        self.fill(900, distinct_instants=7, stale_every=11)                       # 7 distinct instants over ~630 dated rows, ~9% superseded
        for kw in ({}, {"include_history": True}, {"evidence_id": self.ev2.id}, {"start": "2024-01-20T00:00:00Z", "end": "2024-02-20T00:00:00Z"},
                   {"evidence_id": self.ev3.id, "include_history": True, "start": "2024-02-01T00:00:00Z"}):
            ref, omitted, _ = self.reference(evidence_id=kw.get("evidence_id"), include_history=kw.get("include_history", False),
                                              start=kw.get("start"), end=kw.get("end"))
            got = self.tl(limit=1000, undated_limit=1000, **kw)
            self.assertEqual([e["artifact_id"] for e in got["entries"]], [e["artifact_id"] for e in ref["entries"]], kw)
            self.assertEqual([e["artifact_id"] for e in got["unanchored"]], [e["artifact_id"] for e in ref["unanchored"]], kw)
            self.assertEqual([e["same_instant_count"] for e in got["entries"]], [e["same_instant_count"] for e in ref["entries"]], kw)
            self.assertEqual(got["totals"], ref["totals"], kw)
            for g, r in zip(got["entries"] + got["unanchored"], ref["entries"] + ref["unanchored"]):
                for k in ("interpretation", "original", "basis", "recorded_resolution", "limitations", "type", "label", "observation_ids"):
                    self.assertEqual(g.get(k), r.get(k), (kw, k))
            if not kw.get("include_history"):
                self.assertEqual(got["history_omitted"], omitted, kw)
            else:
                self.assertEqual(got["history_omitted"], 0)
        # the history actually is hidden by the SQL predicate (and was not an empty set to begin with)
        self.assertGreater(self.tl(limit=1)["history_omitted"], 50)

    def test_quarantined_evidence_is_hidden_by_the_sql_predicate_like_by_the_reference(self):
        self.fill(300, distinct_instants=9)
        from support import tamper_byte
        tamper_byte(self.svc.store.path_for(self.ev3.storage_relpath), 10)
        self.svc.verify(self.alice, self.ev3.id)                                    # integrity failure -> the item is quarantined
        for hist in (False, True):
            ref, omitted, _ = self.reference(include_history=hist)
            got = self.tl(limit=1000, undated_limit=1000, include_history=hist)
            self.assertEqual([e["artifact_id"] for e in got["entries"]], [e["artifact_id"] for e in ref["entries"]])
            self.assertEqual([e["artifact_id"] for e in got["unanchored"]], [e["artifact_id"] for e in ref["unanchored"]])
            self.assertEqual(got["history_omitted"], omitted)
            self.assertEqual(self.ev3.id in {e["evidence_id"] for e in got["entries"]}, hist)
            if hist:
                self.assertIn("source_unavailable", {e["freshness"] for e in got["entries"]})

    def test_cursor_walk_over_equal_instants_neither_skips_nor_repeats(self):
        self.fill(700, distinct_instants=5)
        ref, _, _ = self.reference()
        want = [e["artifact_id"] for e in ref["entries"]]
        self.assertLess(len({e["utc"] for e in ref["entries"]}), 10)                # lots of ties
        for lim in (1, 3, 50, 999):
            ids, pages = self.walk(limit=lim)
            self.assertEqual(ids, want, lim)
            self.assertEqual(pages, -(-len(want) // lim) if lim < len(want) else 1)
        uids, _ = self.walk("unanchored", limit=13)
        self.assertEqual(uids, [e["artifact_id"] for e in ref["unanchored"]])
        by_offset = []
        for off in range(0, len(want), 100):
            by_offset += [e["artifact_id"] for e in self.tl(limit=100, offset=off)["entries"]]
        self.assertEqual(by_offset, want)                                           # offset paging still works on unchanged data

    # ---- cursors are strict and bound to the case and the query --------------------------------------------------------
    def test_cursors_are_validated_and_bound_to_case_and_query(self):
        self.fill(60, distinct_instants=4)
        r = self.tl(limit=5, undated_limit=2)
        c, uc = r["paging"]["entries"]["next_cursor"], r["paging"]["unanchored"]["next_cursor"]
        self.assertTrue(c and uc)
        self.assertEqual(len(self.tl(limit=5, cursor=c)["entries"]), 5)
        bad = [c[:-1] + ("0" if c[-1] != "0" else "1"), c[:10] + "A" + c[11:], "x", "", c + c, "..", c.split(".")[0], "a" * 800 + ".0123456789abcdef",
               c.split(".")[0] + "." + "0" * 16, "e30.0123456789abcdef"]
        for b in bad:
            if b == c:
                continue
            with self.assertRaises(ValidationError, msg=b[:30]):
                self.tl(limit=5, cursor=b)
        for kw in ({"evidence_id": self.ev2.id}, {"include_history": True}, {"start": "2024-01-01T00:00:00Z"}, {"end": "2025-01-01T00:00:00Z"}):
            with self.assertRaises(ValidationError, msg=str(kw)):
                self.tl(limit=5, cursor=c, **kw)                                    # another query
        with self.assertRaises(ValidationError):
            self.tl(limit=5, undated_cursor=c)                                      # a dated-section cursor in the undated section
        with self.assertRaises(ValidationError):
            self.tl(limit=5, cursor=c, offset=5)                                    # both at once
        other = self.svc.create_case(self.alice, "Other case of the same user")
        with self.assertRaises(ValidationError):
            self.svc.graph_timeline(self.alice, other.id, limit=5, cursor=c)        # another case, same user and permission
        from argus_core.errors import AuthorizationError
        with self.assertRaises(AuthorizationError):
            self.svc.graph_timeline(self.bob, self.case.id, limit=5, cursor=c)      # a valid cursor is not a capability
        # a hand-made cursor for a position of the user's choosing is accepted (it is a position, not a secret) but stays inside this case/query
        digest = cur.query_digest("entries", None, None, None, False)
        mine = cur.encode(self.case.id, "entries", digest, ("2024-02-01T00:00:00.000000Z", "00000000-0000-0000-0000-000000000000"))
        got = self.tl(limit=1000, cursor=mine)
        self.assertTrue(all(e["utc"] >= "2024-02-01T00:00:00.000000Z" for e in got["entries"]))
        self.assertTrue(all(self.svc.repo.get_artifact(e["artifact_id"]).case_id == self.case.id for e in got["entries"]))

    # ---- consistency between pages --------------------------------------------------------------------------------------
    def test_paging_while_rows_are_inserted_or_become_stale_documents_what_is_guaranteed(self):
        self.fill(400, distinct_instants=50)
        first = self.tl(limit=40)
        seen = [e["artifact_id"] for e in first["entries"]]
        cursor = first["paging"]["entries"]["next_cursor"]
        last_key = (first["entries"][-1]["utc"], first["entries"][-1]["artifact_id"])
        # (1) rows are added: some sort BEFORE the position, some after
        self.fill(60, seed=99, offset=10_000, distinct_instants=50)
        # (2) an outdated-version batch appears at the same instants: hidden by default, so it must not show up in the walk either
        sd.insert(self.wsvc.repo, sd.rows(self.case.id, self.evs, self.run_id, 30, seed=98, offset=30_000, distinct_instants=50, stale_every=1))
        rest, c = [], cursor
        while c:
            r = self.tl(limit=40, cursor=c)
            rest += [(e["utc"], e["artifact_id"]) for e in r["entries"]]
            c = r["paging"]["entries"]["next_cursor"]
        allids = seen + [i for _, i in rest]
        self.assertEqual(len(allids), len(set(allids)))                              # GUARANTEE: a cursor never repeats a row
        self.assertTrue(all(k > last_key for k in rest))                             # GUARANTEE: everything after the position, in order
        self.assertEqual(rest, sorted(rest))
        now = {e["artifact_id"] for e in self.tl(limit=1000)["entries"]}
        new_after = {i for u, i in rest} - set(seen)
        self.assertTrue(new_after <= now)
        # NOT guaranteed: rows inserted BEFORE the position are not shown by this walk although they exist now (no snapshot)
        missed = now - set(allids)
        self.assertGreater(len(missed), 0)
        self.assertTrue(all((self.svc.repo.get_artifact(i).time["utc"], i) <= last_key for i in missed))
        # offset paging on the same change repeats rows: documented as unstable
        self.fill(1, seed=7, offset=20_000)
        base = [e["artifact_id"] for e in self.tl(limit=20, offset=0)["entries"]]
        shifted = [e["artifact_id"] for e in self.tl(limit=20, offset=20)["entries"]]
        self.assertEqual(len(base), 20)
        self.assertEqual(len(shifted), 20)

    def test_a_graph_free_change_of_freshness_hides_rows_on_the_next_request_only(self):
        self.fill(300, stale_every=0)
        r = self.tl(limit=50)
        c = r["paging"]["entries"]["next_cursor"]
        # an outdated-version batch is added: invisible by default, visible with history, counted as omitted, and never breaks the walk
        sd.insert(self.wsvc.repo, sd.rows(self.case.id, self.evs, self.run_id, 40, seed=5, offset=50_000, stale_every=1))
        got = self.tl(limit=1000, cursor=c)
        self.assertTrue(got["entries"])
        self.assertEqual({e["freshness"] for e in got["entries"]}, {"current"})
        self.assertGreaterEqual(got["history_omitted"], 30)      # the 32 filesystem rows of the batch (the content rows use a current version)
        hist = self.tl(limit=1000, include_history=True)
        self.assertIn("superseded", {e["freshness"] for e in hist["entries"]})

    # ---- bounded work -----------------------------------------------------------------------------------------------------
    def test_only_the_requested_page_is_materialised(self):
        self.fill(3000, distinct_instants=30)
        from argus_core.repository_graph import GraphRepositoryMixin
        built = []
        orig = GraphRepositoryMixin._artifact
        with mock.patch.object(GraphRepositoryMixin, "_artifact", lambda self, r, o: (built.append(1), orig(self, r, o))[1]):
            r = self.tl(limit=25, undated_limit=10)
        self.assertEqual(len(r["entries"]), 25)
        self.assertLessEqual(len(built), 26 + 11)
        self.assertGreater(r["totals"]["anchored"], 2000)
        with self.assertRaises(ValidationError):
            self.tl(limit=1001)
        with self.assertRaises(ValidationError):
            self.tl(offset=100_001)

    def test_cases_never_see_each_others_rows(self):
        self.fill(120)
        other = self.svc.create_case(self.alice, "Second case")
        oe = self.svc.ingest(self.alice, other.id, self.photo)
        self.compute(case=other)
        run = self.svc.repo.graph_runs_for_case(other.id)[-1].id
        sd.insert(self.wsvc.repo, sd.rows(other.id, [oe.id], run, 50, seed=3))
        mine = {e["artifact_id"] for e in self.tl(limit=1000)["entries"]}
        theirs = {e["artifact_id"] for e in self.svc.graph_timeline(self.alice, other.id, limit=1000)["entries"]}
        self.assertTrue(mine and theirs and not (mine & theirs))
        self.assertEqual(self.svc.graph_timeline(self.alice, other.id, evidence_id=self.rec.id)["totals"], {"anchored": 0, "unanchored": 0})


if __name__ == "__main__":
    unittest.main()
