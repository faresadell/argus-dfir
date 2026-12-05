"""Correlation rules on artifacts. Process / network / host-event artifacts here are SYNTHETIC TEST DATA built directly with the
schema (no shipped normalizer produces them yet); the rules are exercised for correct and incorrect matches, not validated on real
process or network evidence."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "core"))
from argus_core.graph.rules import RULES, run_rules  # noqa: E402
from argus_core.graph.schema import build_artifact  # noqa: E402
from argus_core.graph.timeline import build_timeline  # noqa: E402

CASE = "case-1"


def tm(utc=None, original="x", basis=None):
    if utc is None:
        return {"original": original, "utc": None, "basis": basis or "no_timezone"}
    return {"original": original, "utc": utc, "basis": "explicit_offset"}


_n = [0]


def art(type_, attrs, time=None, evidence="ev-1", case=CASE, run="run-1"):
    _n[0] += 1
    return build_artifact(case_id=case, evidence_id=evidence, run_id=run, source_kind="observation", observation_ids=(f"obs-{_n[0]}",),
                          type_=type_, attrs=attrs, time=time, raw=({"key": "k", "value": _n[0]},), normalizer="test-only", normalizer_version="1",
                          tool="synthetic-test", tool_version="0", index=_n[0])


def u(sec, base="2024-05-01T10:00:%02d.000000Z"):
    return base % sec


class FileHash(unittest.TestCase):
    def test_same_hash_across_evidence_items_is_one_entity_with_both_artifacts(self):
        a, b = art("file", {"sha256": "a" * 64, "name": "x.bin"}, evidence="ev-1"), art("file", {"sha256": "a" * 64, "name": "copy.bin"}, evidence="ev-2")
        c = art("file", {"sha256": "b" * 64}, evidence="ev-3")
        r = run_rules(CASE, [a, b, c])
        self.assertEqual(len(r.entities), 2)
        e = next(e for e in r.entities if e.key == "sha256:" + "a" * 64)
        self.assertEqual({m.artifact_id for m in r.memberships if m.entity_id == e.id}, {a.id, b.id})
        self.assertTrue(all(m.rule_id == "file_hash_match" and m.rule_version == "1" for m in r.memberships))
        self.assertEqual(r.relationships, [])

    def test_missing_hash_is_not_evaluated_and_reported(self):
        a = art("file", {"name": "no-hash.bin"})
        r = run_rules(CASE, [a])
        self.assertEqual(r.entities, [])
        self.assertEqual(r.notes[0]["artifact_ids"], [a.id])

    def test_other_cases_artifacts_are_ignored(self):
        mine, other = art("file", {"sha256": "a" * 64}), art("file", {"sha256": "a" * 64}, case="case-2")
        r = run_rules(CASE, [mine, other])
        self.assertEqual({m.artifact_id for m in r.memberships}, {mine.id})
        self.assertNotEqual(run_rules("case-2", [other]).entities[0].id, r.entities[0].id)   # identical hash: different entity per case


class Processes(unittest.TestCase):
    def test_same_host_pid_and_start_time_match_but_pid_reuse_does_not(self):
        a = art("process", {"host": "h1", "pid": 100, "name": "a.exe"}, tm(u(1)), evidence="ev-1")
        b = art("process", {"host": "h1", "pid": 100, "name": "a.exe"}, tm(u(1)), evidence="ev-2")
        reused = art("process", {"host": "h1", "pid": 100, "name": "b.exe"}, tm(u(30)))
        other_host = art("process", {"host": "h2", "pid": 100, "name": "a.exe"}, tm(u(1)))
        r = run_rules(CASE, [a, b, reused, other_host])
        ents = {e.key: {m.artifact_id for m in r.memberships if m.entity_id == e.id} for e in r.entities}
        self.assertEqual(len(ents), 3)
        self.assertIn({a.id, b.id}, ents.values())

    def test_pid_alone_or_unanchored_start_is_never_matched(self):
        a = art("process", {"host": "h1", "pid": 7}, tm(None))                 # start time without a stated offset
        b = art("process", {"pid": 7}, tm(u(1)))                                # no host
        c = art("process", {"host": "h1", "pid": 7})                            # no time at all
        r = run_rules(CASE, [a, b, c])
        self.assertEqual(r.entities, [])
        self.assertEqual(sorted(r.notes[0]["artifact_ids"]), sorted([a.id, b.id, c.id]))


class HostEvents(unittest.TestCase):
    def ev(self, utc, record=5, host="h1", evidence="ev-1"):
        return art("host_event", {"host": host, "provider": "Security", "record_id": record, "event_id": 4624}, tm(utc) if utc else tm(None), evidence=evidence)

    def test_duplicate_records_share_an_entity_without_conflict(self):
        r = run_rules(CASE, [self.ev(u(1), evidence="ev-1"), self.ev(u(1), evidence="ev-2")])
        self.assertEqual((len(r.entities), len(r.relationships)), (1, 0))
        self.assertEqual(len(r.memberships), 2)                                 # both records kept

    def test_conflicting_timestamps_are_recorded_not_resolved(self):
        a, b, c = self.ev(u(1), evidence="ev-1"), self.ev(u(9), evidence="ev-2"), self.ev(None, evidence="ev-3")
        r = run_rules(CASE, [a, b, c])
        (rel,) = r.relationships
        self.assertEqual((rel.rel_type, rel.assurance, rel.src_entity_id, rel.dst_entity_id), ("conflicting_timestamps", "conflict", r.entities[0].id, r.entities[0].id))
        self.assertEqual(set(rel.supports), {a.id, b.id})
        self.assertEqual(rel.explanation["not_compared"], [c.id])               # unanchored member is listed, not guessed
        self.assertEqual(len(r.memberships), 3)

    def test_different_record_ids_or_hosts_are_different_entities(self):
        r = run_rules(CASE, [self.ev(u(1)), self.ev(u(1), record=6), self.ev(u(1), host="h2")])
        self.assertEqual(len(r.entities), 3)


class Connections(unittest.TestCase):
    def conn(self, host, lip, lport, rip, rport, utc, proto="tcp", pid=None, evidence=None):
        attrs = {"host": host, "protocol": proto, "local_ip": lip, "local_port": lport, "remote_ip": rip, "remote_port": rport}
        if pid is not None:
            attrs["pid"] = pid
        return art("network_connection", attrs, tm(utc), evidence=evidence or f"ev-{host}")

    def test_reversed_endpoints_within_window_pair_up_as_bounded_inference(self):
        a = self.conn("h1", "10.0.0.1", 50000, "10.0.0.2", 443, u(1))
        b = self.conn("h2", "10.0.0.2", 443, "10.0.0.1", 50000, u(3))
        r = run_rules(CASE, [a, b])
        (rel,) = r.relationships
        self.assertEqual((rel.rel_type, rel.assurance, set(rel.supports)), ("connection_peer", "bounded_inference", {a.id, b.id}))
        self.assertEqual((rel.explanation["time_delta_seconds"], rel.explanation["window_seconds"]), (2.0, 5))
        self.assertIn("circumstantial", rel.explanation["note"])

    def test_non_matches(self):
        a = self.conn("h1", "10.0.0.1", 50000, "10.0.0.2", 443, u(1))
        cases = {"outside window": self.conn("h2", "10.0.0.2", 443, "10.0.0.1", 50000, u(20)),
                 "different port": self.conn("h2", "10.0.0.2", 443, "10.0.0.1", 50001, u(2)),
                 "different protocol": self.conn("h2", "10.0.0.2", 443, "10.0.0.1", 50000, u(2), proto="udp"),
                 "same host": self.conn("h1", "10.0.0.2", 443, "10.0.0.1", 50000, u(2)),
                 "not reversed": self.conn("h2", "10.0.0.1", 50000, "10.0.0.2", 443, u(2))}
        for why, b in cases.items():
            self.assertEqual(run_rules(CASE, [a, b]).relationships, [], why)

    def test_window_is_a_parameter_and_is_validated(self):
        a = self.conn("h1", "10.0.0.1", 50000, "10.0.0.2", 443, u(1))
        b = self.conn("h2", "10.0.0.2", 443, "10.0.0.1", 50000, u(20))
        self.assertEqual(len(run_rules(CASE, [a, b], {"peer_window_seconds": 30}).relationships), 1)
        for bad in (-1, 99999, True, "5"):
            with self.assertRaises(ValueError):
                run_rules(CASE, [a, b], {"peer_window_seconds": bad})

    def test_unanchored_or_hostless_connections_are_not_evaluated(self):
        a = self.conn("h1", "10.0.0.1", 50000, "10.0.0.2", 443, u(1))
        b = art("network_connection", {"host": "h2", "protocol": "tcp", "local_ip": "10.0.0.2", "local_port": 443, "remote_ip": "10.0.0.1", "remote_port": 50000}, tm(None))
        c = art("network_connection", {"protocol": "tcp", "local_ip": "10.0.0.2", "local_port": 443, "remote_ip": "10.0.0.1", "remote_port": 50000}, tm(u(2)))
        r = run_rules(CASE, [a, b, c])
        self.assertEqual(r.relationships, [])
        self.assertEqual(sorted(r.notes[0]["artifact_ids"]), sorted([b.id, c.id]))

    def test_ambiguity_records_every_candidate_and_prefers_none(self):
        a = self.conn("h1", "10.0.0.1", 50000, "10.0.0.2", 443, u(1))
        b1 = self.conn("h2", "10.0.0.2", 443, "10.0.0.1", 50000, u(2), evidence="ev-1")
        b2 = self.conn("h3", "10.0.0.2", 443, "10.0.0.1", 50000, u(3))
        self.assertEqual(len(run_rules(CASE, [a, b1, b2]).relationships), 2)

    def test_process_attribution_needs_exactly_one_candidate(self):
        p1 = art("process", {"host": "h1", "pid": 10, "name": "a"}, tm(u(0)))
        c = self.conn("h1", "10.0.0.1", 50000, "10.0.0.2", 443, u(5), pid=10)
        r = run_rules(CASE, [p1, c])
        (rel,) = [x for x in r.relationships if x.rel_type == "process_connection"]
        self.assertEqual((rel.assurance, set(rel.supports)), ("bounded_inference", {p1.id, c.id}))
        p2 = art("process", {"host": "h1", "pid": 10, "name": "b"}, tm(u(2)))             # pid reuse before the connection: ambiguous
        r2 = run_rules(CASE, [p1, p2, c])
        self.assertEqual([x for x in r2.relationships if x.rel_type == "process_connection"], [])
        self.assertTrue(any("not attributed" in n["reason"] for n in r2.notes))
        late = art("process", {"host": "h1", "pid": 10, "name": "late"}, tm(u(30)))      # started AFTER the connection
        self.assertEqual([x for x in run_rules(CASE, [late, c]).relationships if x.rel_type == "process_connection"], [])


class Determinism(unittest.TestCase):
    def test_result_is_independent_of_input_order_and_reproducible(self):
        arts = [art("file", {"sha256": "a" * 64}), art("file", {"sha256": "a" * 64}, evidence="ev-2"),
                art("process", {"host": "h", "pid": 1}, tm(u(1))), art("network_connection", {"host": "h", "protocol": "tcp", "local_ip": "10.0.0.1", "local_port": 1, "remote_ip": "10.0.0.2", "remote_port": 2, "pid": 1}, tm(u(3)))]
        r1, r2 = run_rules(CASE, arts), run_rules(CASE, list(reversed(arts)))
        self.assertEqual((r1.entities, r1.memberships, r1.relationships), (r2.entities, r2.memberships, r2.relationships))

    def test_every_rule_documents_inputs_matching_and_limitations(self):
        for rid, info in RULES.items():
            self.assertTrue(all(getattr(info, f) for f in ("requires", "matching", "limitations", "assurance", "title")), rid)
            self.assertEqual(info.id, rid)


class Timeline(unittest.TestCase):
    def test_orders_anchored_entries_and_separates_unanchored_ones(self):
        a = art("content_timestamp", {"field": "f1", "meaning": "claim"}, tm(u(5), "2024:05:01 10:00:05Z"))
        b = art("content_timestamp", {"field": "f2", "meaning": "claim"}, tm(u(1), "2024:05:01 10:00:01Z"))
        c = art("content_timestamp", {"field": "f3", "meaning": "claim"}, tm(None, "2024:05:01 09:00:00"), evidence="ev-9")
        d = art("device", {"make": "X"})                                              # no time block: not on the timeline
        t = build_timeline([a, b, c, d])
        self.assertEqual([e["utc"] for e in t["entries"]], [u(1), u(5)])
        self.assertEqual([e["artifact_id"] for e in t["unanchored"]], [c.id])
        self.assertEqual(t["unanchored"][0]["original"], "2024:05:01 09:00:00")        # kept verbatim, not placed
        self.assertTrue(all(e["statement"] == "embedded_claim" for e in t["entries"]))
        self.assertEqual(t, build_timeline([d, c, b, a]))
        self.assertEqual([e["utc"] for e in build_timeline([a, b], start_utc=u(2))["entries"]], [u(5)])
        self.assertEqual(build_timeline([a, b], evidence_ids={"nope"})["entries"], [])


if __name__ == "__main__":
    unittest.main()
