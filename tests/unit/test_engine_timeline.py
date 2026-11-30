"""Timeline events, timestamp normalisation, finding support links and request-level aggregation. UNIT: literal inputs, deterministic, no I/O.
(The same rules are exercised with a REAL qpdf run in tests/integration/test_engine_pdf_agent.py.)"""
import sys
import unittest
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parents[2] / "packages" / "core")]
from argus_core.engine.orchestrator import consolidate  # noqa: E402
from argus_core.engine.results import EvidenceRef, Result, validate_result  # noqa: E402
from argus_core.engine.timeline import TimestampError, make_event, parse_timestamp  # noqa: E402
from argus_core.errors import ValidationError  # noqa: E402

SHA = "a" * 64
REF = EvidenceRef("ev1", SHA)


class Parse(unittest.TestCase):
    def test_offsets_are_applied_and_the_source_string_is_kept(self):
        p = parse_timestamp("D:20240315101500+02'00'", kind="pdf")
        self.assertEqual((p["source_timestamp"], p["normalized_utc"], p["timezone_basis"], p["offset_minutes"]), ("D:20240315101500+02'00'", "2024-03-15T08:15:00Z", "offset", 120))
        self.assertEqual(parse_timestamp("2024-03-15T10:15:00-0330", kind="iso")["normalized_utc"], "2024-03-15T13:45:00Z")
        self.assertEqual(parse_timestamp("2024-03-15T23:30:00-02:00")["normalized_utc"], "2024-03-16T01:30:00Z")           # crosses midnight
        self.assertEqual(parse_timestamp("D:20240315101500Z", kind="pdf")["timezone_basis"], "utc")

    def test_no_offset_means_unplaced_never_assumed_utc(self):
        for raw, kind in (("2024-03-15 10:15:00", "iso"), ("2024-03-15T10:15", "iso"), ("D:20240315101500", "pdf"), ("2024-03-15", "iso")):
            p = parse_timestamp(raw, kind=kind)
            self.assertIsNone(p["normalized_utc"], raw)
            self.assertEqual(p["timezone_basis"], "unknown")
            self.assertTrue(p["notes"])

    def test_an_explicit_assumption_is_recorded_and_flagged(self):
        p = parse_timestamp("2024-03-15 10:15:00", assume_utc=True)
        self.assertEqual((p["normalized_utc"], p["timezone_basis"], p["uncertain"]), ("2024-03-15T10:15:00Z", "assumed:UTC", True))
        self.assertFalse(parse_timestamp("2024-03-15T10:15:00Z")["uncertain"])

    def test_precision_is_never_inflated(self):
        self.assertEqual([parse_timestamp(r, kind=k)["precision"] for r, k in (("D:2024", "pdf"), ("D:202403", "pdf"), ("D:20240315", "pdf"), ("D:2024031510", "pdf"),
                                                                           ("D:202403151015", "pdf"), ("D:20240315101500Z", "pdf"))],
                         ["year", "month", "day", "hour", "minute", "second"])
        self.assertEqual(parse_timestamp("2024-03-15T10:15:00.123Z")["precision"], "millisecond")
        self.assertEqual(parse_timestamp("2024-03-15T10:15:00.123Z")["normalized_utc"], "2024-03-15T10:15:00.123Z")
        self.assertEqual(parse_timestamp("2024-03-15T10:15:00.123456Z")["precision"], "microsecond")
        self.assertEqual(parse_timestamp("2024-03-15", assume_utc=True)["precision"], "day")

    def test_epoch_seconds_are_utc_and_bounded(self):
        p = parse_timestamp(1700000000, kind="epoch_seconds")
        self.assertEqual((p["normalized_utc"], p["timezone_basis"]), ("2023-11-14T22:13:20Z", "utc"))
        for bad in (-1, 10 ** 12, float("nan"), True, "1700000000"):
            with self.assertRaises(TimestampError):
                parse_timestamp(bad, kind="epoch_seconds")

    def test_garbage_and_impossible_dates_are_rejected_not_guessed(self):
        for raw, kind in (("", "iso"), ("yesterday", "iso"), ("2024-13-01T00:00:00Z", "iso"), ("2024-02-30", "iso"), ("D:20240315101500+25'00'", "pdf"),
                          ("20240315", "pdf"), ("D:2024031", "pdf"), (None, "iso"), ("x" * 100, "iso"), ("2024-03-15T10:15:00Z", "nope")):
            with self.assertRaises(ValidationError, msg=repr(raw)):
                parse_timestamp(raw, kind=kind)


class Event(unittest.TestCase):
    def test_an_event_needs_evidence_and_a_real_timestamp(self):
        with self.assertRaises(ValidationError):
            make_event("pdf.created", "x", "D:2024", ts_kind="pdf", basis=[])
        with self.assertRaises(TimestampError):
            make_event("pdf.created", "x", "", ts_kind="pdf", basis=[REF])
        with self.assertRaises(ValidationError):
            make_event("Bad Kind", "x", "D:2024", ts_kind="pdf", basis=[REF])

    def test_event_id_is_deterministic_and_content_based(self):
        a = make_event("pdf.created", "d", "D:20240315101500Z", ts_kind="pdf", basis=[REF], source_field="Info:CreationDate")
        b = make_event("pdf.created", "different wording", "D:20240315101500Z", ts_kind="pdf", basis=[REF], source_field="Info:CreationDate")
        c = make_event("pdf.created", "d", "D:20240315101501Z", ts_kind="pdf", basis=[REF], source_field="Info:CreationDate")
        d = make_event("pdf.created", "d", "D:20240315101500Z", ts_kind="pdf", basis=[EvidenceRef("ev2", SHA)], source_field="Info:CreationDate")
        self.assertEqual(a.event_id(), b.event_id())
        self.assertEqual(len({a.event_id(), c.event_id(), d.event_id()}), 3)
        e = make_event("pdf.created", "d", "2024-03-15 10:15:00", ts_kind="iso", basis=[REF])
        self.assertFalse(e.placed)


class ResultRules(unittest.TestCase):
    def test_finding_support_must_be_an_observation_of_the_same_result(self):
        r = Result("ok")
        r.observation("saw X", basis=[REF])
        oid = r.items[0].item_id()
        r.finding("X is present", basis=[REF], supported_by=[oid])
        d = validate_result(r, allowed_evidence=frozenset({"ev1"}))
        self.assertEqual(d["items"][1]["supported_by"], [oid])
        bad = Result("ok")
        bad.finding("X", basis=[REF], supported_by=["0" * 24])
        with self.assertRaises(ValidationError):
            validate_result(bad, allowed_evidence=None)
        bad2 = Result("ok")
        bad2.observation("o", basis=[REF])
        bad2.items[0].supported_by = [bad2.items[0].item_id()]
        with self.assertRaises(ValidationError):
            validate_result(bad2, allowed_evidence=None)

    def test_a_finding_without_a_hash_gets_a_warning_and_without_evidence_is_refused(self):
        r = Result("ok").finding("F", basis=[EvidenceRef("ev1")])
        self.assertTrue(any("integrity hash" in w for w in validate_result(r, allowed_evidence=None)["warnings"]))
        with self.assertRaises(ValidationError):
            validate_result(Result("ok").finding("F", basis=[]), allowed_evidence=None)

    def test_timeline_events_must_stay_in_scope_and_are_serialised(self):
        r = Result("ok")
        r.timeline_event("pdf.created", "c", "D:20240315101500Z", ts_kind="pdf", basis=[REF], source_field="Info:CreationDate")
        d = validate_result(r, allowed_evidence=frozenset({"ev1"}))
        self.assertEqual(d["timeline"][0]["normalized_utc"], "2024-03-15T10:15:00Z")
        self.assertTrue(d["timeline"][0]["placed"])
        with self.assertRaises(ValidationError):
            validate_result(r, allowed_evidence=frozenset({"other"}))

    def test_item_ids_distinguish_kind_data_and_evidence_but_not_object_identity(self):
        def one(kind, data=None, ref=REF):
            r = Result("ok")
            getattr(r, kind)("same", **({"basis": [ref]} | ({"confidence": 0.5} if kind == "hypothesis" else {}))) if kind != "observation" else r.observation("same", basis=[ref], data=data)
            return r.items[0].item_id()
        self.assertEqual(one("finding"), one("finding"))
        self.assertNotEqual(one("finding"), one("hypothesis"))
        self.assertNotEqual(one("observation", {"a": 1}), one("observation", {"a": 2}))
        self.assertNotEqual(one("observation"), one("observation", ref=EvidenceRef("ev2", SHA)))


def task(node, items=(), timeline=(), state="completed", code=None, msg=None):
    r = Result("ok")
    r.items = list(items)
    r.timeline = list(timeline)
    from argus_core.engine.results import validate_result as v
    return {"id": f"id-{node}", "node": node, "state": state, "agent_id": "a", "attempt": 1, "error_code": code, "error_message": msg,
            "result": {"result": v(r, allowed_evidence=None)} if state == "completed" else None}


class Aggregate(unittest.TestCase):
    def obs(self, title="o", **kw):
        r = Result("ok").observation(title, basis=[REF], **kw)
        return r.items[0]

    def test_duplicates_across_tasks_merge_and_keep_every_source(self):
        out = consolidate("completed", [task("b", [self.obs()]), task("a", [self.obs()]), task("c", [self.obs("other")])])
        self.assertEqual([o["title"] for o in out["observations"]], ["o", "other"])
        self.assertEqual(out["observations"][0]["source"]["node"], "a")
        self.assertEqual([s["node"] for s in out["observations"][0]["also_from"]], ["b"])

    def test_order_of_tasks_does_not_change_the_result(self):
        ts = [task("a", [self.obs("x")]), task("b", [self.obs("y")]), task("c", [self.obs("x")])]
        self.assertEqual(consolidate("completed", ts), consolidate("completed", list(reversed(ts))))

    def test_findings_and_hypotheses_are_never_merged(self):
        f = Result("ok").finding("same", basis=[REF]).items[0]
        h = Result("ok").hypothesis("same", confidence=0.4, basis=[REF]).items[0]
        out = consolidate("completed", [task("a", [f]), task("b", [h])])
        self.assertEqual((len(out["findings"]), len(out["hypotheses"])), (1, 1))

    def test_timeline_is_deduplicated_ordered_and_unplaced_events_are_kept_apart(self):
        e = lambda raw, k="iso", kind="x.y", f="": make_event(kind, "d", raw, ts_kind=k, basis=[REF], source_field=f)   # noqa: E731
        late, early, dup, naive = e("2024-05-01T00:00:00Z"), e("2024-01-01T00:00:00Z"), e("2024-05-01T00:00:00Z"), e("2024-03-03 10:00:00")
        out = consolidate("completed", [task("a", timeline=[late, naive]), task("b", timeline=[early, dup])])
        self.assertEqual([x["normalized_utc"] for x in out["timeline"]], ["2024-01-01T00:00:00Z", "2024-05-01T00:00:00Z"])
        self.assertEqual([x["source_timestamp"] for x in out["timeline_unplaced"]], ["2024-03-03 10:00:00"])
        self.assertEqual(out["timeline"][1]["also_from"][0]["node"], "b")

    def test_skipped_tasks_are_listed_as_skipped_and_failures_as_errors(self):
        out = consolidate("completed", [task("a", state="cancelled", code="condition_not_met", msg="no"), task("b", state="cancelled", code="dependency_skipped", msg="d"),
                                        task("c", state="failed", code="tool_failed", msg="boom"), task("d", state="cancelled", code="cancelled_by_request", msg="x")])
        self.assertEqual([s["node"] for s in out["skipped"]], ["a", "b"])
        self.assertEqual([e["node"] for e in out["errors"]], ["c", "d"])


if __name__ == "__main__":
    unittest.main()


class FromGraphTime(unittest.TestCase):
    """FIXTURE: time blocks in the shape the graph worker stores (graph/timeutil.py)"""
    from argus_core.engine.results import EvidenceRef as _R
    B = [_R("E1", "a" * 64)]

    def ev(self, t, kind="content_timestamp"):
        from argus_core.engine.timeline import event_from_graph_time
        return event_from_graph_time(kind, "x", t, basis=self.B)

    def test_explicit_offset_is_placed(self):
        e = self.ev({"original": "D:20200101120000+02'00'", "utc": "2020-01-01T10:00:00Z", "basis": "explicit_offset", "offset_minutes": 120, "field": "Info:CreationDate"})
        self.assertEqual((e.normalized_utc, e.timezone_basis, e.offset_minutes, e.placed), ("2020-01-01T10:00:00Z", "offset", 120, True))

    def test_no_timezone_is_unplaced_never_assumed(self):
        e = self.ev({"original": "2020-01-01 10:00:00", "utc": None, "basis": "no_timezone"})
        self.assertEqual((e.normalized_utc, e.timezone_basis, e.placed), (None, "unknown", False))

    def test_unparseable_and_empty_yield_no_event(self):
        from argus_core.engine.timeline import TimestampError
        for t in ({"original": "garbage", "utc": None, "basis": "unparseable"}, {"original": "", "utc": None, "basis": "epoch_utc"}, {}):
            with self.assertRaises(TimestampError):
                self.ev(t)

    def test_no_zone_with_a_utc_value_is_rejected_and_bad_utc_too(self):
        from argus_core.errors import ValidationError
        for t in ({"original": "x", "utc": "2020-01-01T10:00:00Z", "basis": "no_timezone"}, {"original": "x", "utc": "2020-13-01T10:00:00Z", "basis": "epoch_utc"}):
            with self.assertRaises(ValidationError):
                self.ev(t)

    def test_same_instant_and_field_is_one_event_whatever_the_kind(self):
        t = {"original": "D:20200101100000Z", "utc": "2020-01-01T10:00:00Z", "basis": "explicit_offset", "offset_minutes": 0, "field": "Info:ModDate"}
        self.assertEqual(self.ev(t, "pdf.modified").event_id(), self.ev(t, "content_timestamp").event_id())

    def test_evidence_basis_is_mandatory(self):
        from argus_core.engine.timeline import event_from_graph_time
        from argus_core.errors import ValidationError
        with self.assertRaises(ValidationError):
            event_from_graph_time("content_timestamp", "x", {"original": "x", "utc": "2020-01-01T10:00:00Z", "basis": "epoch_utc"}, basis=[])
