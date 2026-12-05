"""Evidence graph: correct and incorrect correlations, duplicates, conflicts, timestamps, provenance, authorization at execution,
idempotence, reports. Runs the REAL service, repository, worker and rules; the process/network/host-event records come from the
TEST-DOUBLE tool `test-sys` (see support_graph.py) because no shipped normalizer produces them. The same bodies run on real
PostgreSQL 16 in test_graph_postgres.py."""
import json
import sys
import unittest
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support_graph import GraphCase, conn, hev, proc  # noqa: E402

from argus_core.errors import AuthorizationError, EvidenceIntegrityError, NotFoundError, ValidationError  # noqa: E402


class FileHashes(GraphCase):
    def test_identical_bytes_in_two_evidence_items_become_one_file_content_entity(self):
        dup = self.svc.ingest(self.alice, self.case.id, self.photo)               # same bytes, second evidence item
        st = self.compute()
        self.assertEqual(st["state"], "succeeded")
        ents = self.svc.repo.entities_for_case(self.case.id, type="file_content")
        self.assertEqual(len(ents), 1)
        self.assertEqual(ents[0].key, f"sha256:{self.rec.sha256}")
        mem = self.svc.repo.memberships_for_case(self.case.id, entity_id=ents[0].id)
        self.assertEqual(len(mem), 2)
        arts = {a.id: a for a in self.arts(type="file")}
        self.assertEqual({arts[m.artifact_id].evidence_id for m in mem}, {self.rec.id, dup.id})
        self.assertTrue(all(m.rule_id == "file_hash_match" and m.rule_version == "1" for m in mem))
        # duplicates are kept as separate artifacts (never merged); the engine only groups them
        from argus_core.graph.engine import duplicate_groups
        self.assertEqual(len(duplicate_groups(self.arts())), 1)
        self.assertEqual(len(arts), 2)

    def test_different_bytes_never_share_an_entity(self):
        other = self.new_ev("other.jpg", make="DIFFERENT")
        self.assertNotEqual(other.sha256, self.rec.sha256)
        self.compute()
        self.assertEqual(len(self.svc.repo.entities_for_case(self.case.id, type="file_content")), 2)
        self.assertTrue(all(len(self.svc.repo.memberships_for_case(self.case.id, entity_id=e.id)) == 1
                            for e in self.svc.repo.entities_for_case(self.case.id)))

    def test_same_bytes_in_another_case_are_never_linked(self):
        self.compute()
        self.compute(case=self.bob_case, who=self.bob)
        a = {e.id for e in self.svc.repo.entities_for_case(self.case.id)}
        b = {e.id for e in self.svc.repo.entities_for_case(self.bob_case.id)}
        self.assertTrue(a and b and not (a & b))                                    # same sha256, different case -> different entities
        for case_id in (self.case.id, self.bob_case.id):
            for m in self.svc.repo.memberships_for_case(case_id):
                self.assertEqual(self.svc.repo.get_artifact(m.artifact_id).case_id, case_id)


class Network(GraphCase):
    def setUp(self):
        super().setUp()
        self.e1, self.e2, self.e3 = self.rec, self.new_ev("n2.jpg", make="N2"), self.new_ev("n3.jpg", make="N3")

    def test_reversed_endpoints_within_the_window_pair_up_as_bounded_inference(self):
        self.seed_run(self.e1, [conn("h1", "10.0.0.1", 5000, "10.0.0.2", 80, "2024-05-01T10:05:00Z")])
        self.seed_run(self.e2, [conn("h2", "10.0.0.2", 80, "10.0.0.1", 5000, "2024-05-01T10:05:03Z")])
        self.compute()
        (r,) = self.rels("connection_peer")
        self.assertEqual((r.assurance, r.rule_id, r.rule_version), ("bounded_inference", "connection_peer", "1"))
        self.assertEqual(r.explanation["time_delta_seconds"], 3.0)
        self.assertEqual(len(r.supports), 2)
        v = self.svc.get_relationship(self.alice, r.id)
        self.assertEqual(v["independent_sources"], 2)                                # two distinct evidence items
        self.assertIn("Circumstantial, not proof", v["interpretation"])
        self.assertEqual(v["epistemic"], "inferred")                                 # bounded inference is never labelled verified
        self.assertTrue(v["source_observation_ids"])

    def test_pairs_outside_the_window_or_on_one_host_or_with_other_ports_do_not_match(self):
        self.seed_run(self.e1, [conn("h1", "10.0.0.1", 5000, "10.0.0.2", 80, "2024-05-01T10:05:00Z"),
                                conn("h1", "10.0.0.2", 80, "10.0.0.1", 5000, "2024-05-01T10:05:01Z")])   # same host: not two ends
        self.seed_run(self.e2, [conn("h2", "10.0.0.2", 80, "10.0.0.1", 5000, "2024-05-01T10:06:00Z"),    # 60 s later
                                conn("h2", "10.0.0.2", 81, "10.0.0.1", 5000, "2024-05-01T10:05:01Z")])   # other port
        self.compute()
        self.assertEqual(self.rels("connection_peer"), [])

    def test_the_window_is_a_request_parameter_and_is_recorded(self):
        self.seed_run(self.e1, [conn("h1", "10.0.0.1", 5000, "10.0.0.2", 80, "2024-05-01T10:05:00Z")])
        self.seed_run(self.e2, [conn("h2", "10.0.0.2", 80, "10.0.0.1", 5000, "2024-05-01T10:05:30Z")])
        self.compute()
        self.assertEqual(self.rels("connection_peer"), [])
        st = self.compute(params={"peer_window_seconds": 60})
        self.assertEqual(st["run"].params["peer_window_seconds"], 60)
        self.assertEqual(len(self.rels("connection_peer")), 1)

    def test_connections_without_an_anchored_time_are_not_evaluated_and_say_so(self):
        self.seed_run(self.e1, [conn("h1", "10.0.0.1", 5000, "10.0.0.2", 80, "2024-05-01 10:05:00")])        # no zone: not UTC
        self.seed_run(self.e2, [conn("h2", "10.0.0.2", 80, "10.0.0.1", 5000, "2024-05-01 10:05:00")])
        st = self.compute()
        self.assertEqual(self.rels(), [])
        self.assertTrue(any(n["rule"] == "connection_peer" for n in st["run"].notes))

    def test_process_connection_is_created_only_for_one_unambiguous_process(self):
        self.seed_run(self.e1, [proc("h1", 100, "2024-05-01T09:00:00Z", "good.exe"), proc("h1", 200, "2024-05-01T09:00:00Z"),
                                proc("h1", 200, "2024-05-01T09:30:00Z")])                  # pid 200 was reused
        self.seed_run(self.e2, [conn("h1", "10.0.0.1", 5000, "10.0.0.2", 80, "2024-05-01T10:00:00Z", pid=100),
                                conn("h1", "10.0.0.1", 5001, "10.0.0.2", 80, "2024-05-01T10:00:00Z", pid=200),   # ambiguous
                                conn("h1", "10.0.0.1", 5002, "10.0.0.2", 80, "2024-05-01T08:00:00Z", pid=100),   # before it started
                                conn("h1", "10.0.0.1", 5003, "10.0.0.2", 80, "2024-05-01T10:00:00Z", pid=999)])  # unknown pid
        st = self.compute()
        pc = self.rels("process_connection")
        self.assertEqual(len(pc), 1)
        ent = {e.id: e for e in self.svc.repo.entities_for_case(self.case.id)}
        self.assertIn("h1|100|", ent[pc[0].src_entity_id].key)
        self.assertTrue(any("not attributed" in n["reason"] for n in st["run"].notes))

    def test_a_process_without_an_anchored_start_is_never_matched_on_pid_alone(self):
        self.seed_run(self.e1, [proc("h1", 100, "2024-05-01 09:00:00")])                    # unknown zone
        self.seed_run(self.e2, [conn("h1", "10.0.0.1", 5000, "10.0.0.2", 80, "2024-05-01T10:00:00Z", pid=100)])
        self.compute()
        self.assertEqual(self.rels("process_connection"), [])
        self.assertEqual(self.svc.repo.entities_for_case(self.case.id, type="process"), [])


class Conflicts(GraphCase):
    def test_the_same_event_record_with_different_times_is_recorded_as_a_conflict_not_resolved(self):
        e2 = self.new_ev("c2.jpg", make="C2")
        self.seed_run(self.rec, [hev("h1", 77, "2024-05-01T10:00:00Z")])
        self.seed_run(e2, [hev("h1", 77, "2024-05-01T10:00:09Z"), hev("h1", 78, "2024-05-01T11:00:00Z")])
        self.compute()
        (c,) = self.rels("conflicting_timestamps")
        self.assertEqual(c.assurance, "conflict")
        self.assertEqual(c.explanation["times"], ["2024-05-01T10:00:00.000000Z", "2024-05-01T10:00:09.000000Z"])
        self.assertIn("no value is preferred", c.explanation["note"])
        self.assertEqual(len(self.svc.repo.entities_for_case(self.case.id, type="host_event")), 2)   # record 78 is a separate entity
        self.assertEqual(len(c.supports), 2)

    def test_agreeing_times_and_unanchored_times_produce_no_conflict(self):
        e2 = self.new_ev("c3.jpg", make="C3")
        self.seed_run(self.rec, [hev("h1", 1, "2024-05-01T10:00:00Z"), hev("h1", 2, "2024-05-01 10:00:00")])
        self.seed_run(e2, [hev("h1", 1, "2024-05-01T10:00:00Z"), hev("h1", 2, "2024-05-01T13:00:00Z")])  # 2: one side has no zone
        self.compute()
        self.assertEqual(self.rels("conflicting_timestamps"), [])
        # the unanchored member of record 2 is listed as not compared when a conflict does exist
        e3 = self.new_ev("c4.jpg", make="C4")
        self.seed_run(e3, [hev("h1", 1, "2024-05-01T10:00:05Z")])
        self.compute()
        self.assertEqual(len(self.rels("conflicting_timestamps")), 1)


class Timestamps(GraphCase):
    def test_exif_time_is_utc_only_with_a_stated_offset_otherwise_unanchored(self):
        self.exif_run(self.rec, **{"ExifIFD:DateTimeOriginal": "2024:05:01 10:00:00", "ExifIFD:OffsetTimeOriginal": "+02:00",
                                   "ExifIFD:CreateDate": "2024:05:01 10:00:00",                       # no offset field at all
                                   "IFD0:ModifyDate": "0000:00:00 00:00:00"})                         # EXIF "unknown"
        self.compute()
        by_field = {a.time["field"]: a for a in self.arts(type="content_timestamp")}
        a = by_field["ExifIFD:DateTimeOriginal"]
        self.assertEqual((a.time["basis"], a.time["utc"], a.time["offset_minutes"]), ("companion_offset", "2024-05-01T08:00:00.000000Z", 120))
        self.assertEqual(a.time["original"], "2024:05:01 10:00:00")                                    # the original text is kept
        b = by_field["ExifIFD:CreateDate"]
        self.assertEqual((b.time["basis"], b.time["utc"]), ("no_timezone", None))
        c = by_field["IFD0:ModifyDate"]
        self.assertEqual((c.time["basis"], c.time["utc"]), ("unparseable", None))
        tl = self.svc.graph_timeline(self.alice, self.case.id)
        self.assertEqual([e["artifact_id"] for e in tl["entries"]], [a.id])                            # only the anchored one is ordered
        self.assertEqual({e["artifact_id"] for e in tl["unanchored"]}, {b.id, c.id})
        self.assertEqual(tl["entries"][0]["statement"], "embedded_claim")                              # a claim in the file, not an event

    def test_file_system_dates_of_the_working_copy_never_enter_the_graph(self):
        self.exif_run(self.rec, **{"File:FileModifyDate": "2024:05:01 10:00:00+00:00", "File:FileAccessDate": "2024:05:01 10:00:00+00:00",
                                   "IFD0:Make": "ACME"})
        self.compute()
        self.assertEqual([a.type for a in self.arts() if a.source_kind == "observation"], ["device"])

    def test_timeline_is_ordered_by_utc_across_sources_and_filterable(self):
        e2 = self.new_ev("t2.jpg", make="T2")
        self.seed_run(self.rec, [hev("h1", 1, "2024-05-01T12:00:00+02:00")])                           # == 10:00 UTC
        self.seed_run(e2, [hev("h2", 2, "2024-05-01T09:30:00Z"), hev("h2", 3, "2024-05-01T11:00:00Z")])
        self.compute()
        tl = self.svc.graph_timeline(self.alice, self.case.id)
        self.assertEqual([e["utc"] for e in tl["entries"]],
                         ["2024-05-01T09:30:00.000000Z", "2024-05-01T10:00:00.000000Z", "2024-05-01T11:00:00.000000Z"])
        sub = self.svc.graph_timeline(self.alice, self.case.id, start="2024-05-01T10:00:00.000000Z", end="2024-05-01T10:30:00.000000Z")
        self.assertEqual(len(sub["entries"]), 1)
        only = self.svc.graph_timeline(self.alice, self.case.id, evidence_id=e2.id)
        self.assertEqual({e["evidence_id"] for e in only["entries"]}, {e2.id})


class Normalization(GraphCase):
    def test_invalid_records_yield_no_artifact_and_the_raw_observation_stays_untouched(self):
        run, obs = self.seed_run(self.rec, [{"type": "process", "attrs": {"host": "h", "pid": -5}},          # invalid pid
                                            {"type": "process", "attrs": {"host": "h", "pid": 1, "bogus": "x"}},   # unknown attribute
                                            {"type": "ip_address", "attrs": {"address": "999.1.1.1"}},
                                            {"type": "process", "attrs": {"host": "h", "pid": None}},               # null is not "unknown"
                                            hev("h", 1, "2024-05-01T10:00:00Z")])
        st = self.compute()
        self.assertEqual([a.type for a in self.arts() if a.source_kind == "observation"], ["host_event"])
        self.assertEqual(sum(1 for n in st["run"].notes if n["rule"] == "normalize"), 4)
        stored = {o.key: o.value for o in self.svc.repo.observations_for_run(run.id)}
        self.assertEqual(stored, {o.key: o.value for o in obs})                                         # raw observations unchanged

    def test_failed_runs_and_quarantined_evidence_produce_no_artifacts(self):
        self.seed_run(self.rec, [hev("h", 1, "2024-05-01T10:00:00Z")], status="failed")
        e2 = self.new_ev("q.jpg", make="Q")
        self.seed_run(e2, [hev("h", 2, "2024-05-01T10:00:00Z")])
        from support import tamper_byte
        tamper_byte(self.svc.store.path_for(e2.storage_relpath), 10)
        self.assertEqual(self.svc.verify(self.alice, e2.id).result, "mismatch")                              # integrity failure -> quarantine
        self.assertEqual(self.svc.repo.get_evidence(e2.id).state, "quarantined")
        st = self.compute()
        types = {a.evidence_id for a in self.arts() if a.source_kind == "observation"}
        self.assertEqual(types, set())                                                                  # failed run + quarantined evidence: nothing
        self.assertTrue(any("quarantined" in n["reason"] for n in st["run"].notes))
        self.assertTrue(any("ended 'failed'" in n["reason"] for n in st["run"].notes))


class Provenance(GraphCase):
    def test_every_artifact_traces_to_evidence_run_tool_and_observation(self):
        run, obs = self.seed_run(self.rec, [proc("h1", 5, "2024-05-01T10:00:00Z")])
        self.compute()
        (a,) = [x for x in self.arts() if x.type == "process"]
        d = self.svc.artifact_provenance(self.alice, a.id)
        self.assertEqual(d["evidence"]["id"], self.rec.id)
        self.assertEqual((d["run"]["id"], d["run"]["tool"], d["run"]["tool_version"]), (run.id, "test-sys", "1.0"))
        self.assertEqual([o["id"] for o in d["observations"]], [obs[0].id])
        self.assertEqual(d["observations"][0]["value"], obs[0].value)                                   # verbatim
        self.assertEqual(d["raw"][0]["value"]["attrs"]["pid"], 5)
        self.assertEqual((a.normalizer, a.normalizer_version, a.record_ref), ("test-sysrecords", "1", "rec:000"))
        ev_art = [x for x in self.arts(type="file") if x.evidence_id == self.rec.id][0]
        self.assertEqual((ev_art.source_kind, ev_art.run_id, ev_art.observation_ids), ("evidence_record", None, ()))

    def test_unsupported_claims_are_refused_by_the_repository(self):
        from argus_core.graph.model import Relationship, relationship_id
        e2 = self.new_ev("p2.jpg", make="P2")
        self.seed_run(self.rec, [hev("h1", 1, "2024-05-01T10:00:00Z")])
        self.seed_run(e2, [hev("h1", 1, "2024-05-01T10:00:05Z")])
        comp = self._computation()
        run = self._run(comp)
        bogus = Relationship("rel-1", self.case.id, "x", "1", "conflicting_timestamps", comp.entities[0].id, comp.entities[0].id,
                             "conflict", {}, ())
        with self.assertRaisesRegex(ValidationError, "supporting artifact"):
            self.wsvc.repo.record_graph_result(run, comp.artifacts, comp.entities, comp.memberships, [bogus])
        self.assertEqual(self.svc.repo.artifacts_for_case(self.case.id), [])                            # rolled back: nothing was written
        self.assertEqual(self.svc.repo.graph_runs_for_case(self.case.id), [])

    def _computation(self):
        from argus_core.graph.engine import compute_case_graph
        return compute_case_graph(self.svc.repo, self.case.id, normalizers=self.nz)

    def _run(self, comp, case=None):
        from argus_core.graph.model import GraphRequest, GraphRun
        req = GraphRequest(str(uuid.uuid4()), (case or self.case).id, "user:alice", self.clock(), comp.params)
        self.svc.repo.request_graph(req, max_pending=5)
        return GraphRun(str(uuid.uuid4()), req.id, (case or self.case).id, "w1", "succeeded", self.clock(),
                        self.clock(), comp.params, comp.input_digest, comp.rule_versions, comp.counts(), [])

    def test_an_artifact_citing_an_observation_of_another_run_or_case_is_refused(self):
        import dataclasses
        run_a, obs_a = self.seed_run(self.rec, [hev("h1", 1, "2024-05-01T10:00:00Z")])
        run_b, obs_b = self.seed_run(self.bob_rec, [hev("h9", 9, "2024-05-01T10:00:00Z")])
        comp = self._computation()
        mine = [a for a in comp.artifacts if a.type == "host_event"][0]
        for bad in (dataclasses.replace(mine, observation_ids=(obs_b[0].id,)),                           # another case's observation
                    dataclasses.replace(mine, run_id=run_b.id),                                          # another case's run
                    dataclasses.replace(mine, observation_ids=())):                                      # no source at all
            run = self._run(comp)
            with self.assertRaises(ValidationError):
                self.wsvc.repo.record_graph_result(run, [bad], [], [], [])
        self.assertEqual(self.svc.repo.artifacts_for_case(self.case.id), [])
        self.assertEqual(self.svc.repo.graph_runs_for_case(self.case.id), [])


class Authorization(GraphCase):
    def test_only_case_members_with_the_permission_can_request_or_read(self):
        self.seed_run(self.rec, [hev("h1", 1, "2024-05-01T10:00:00Z")])
        self.compute()
        art = self.arts(type="host_event")[0]
        ent = self.svc.repo.entities_for_case(self.case.id)[0]
        calls = [lambda: self.svc.request_graph(self.bob, self.case.id),
                 lambda: self.svc.list_artifacts(self.bob, self.case.id), lambda: self.svc.get_artifact(self.bob, art.id),
                 lambda: self.svc.artifact_provenance(self.bob, art.id), lambda: self.svc.list_entities(self.bob, self.case.id),
                 lambda: self.svc.get_entity(self.bob, ent.id), lambda: self.svc.list_relationships(self.bob, self.case.id),
                 lambda: self.svc.graph_timeline(self.bob, self.case.id), lambda: self.svc.list_graph_runs(self.bob, self.case.id)]
        for call in calls:
            with self.assertRaises((AuthorizationError, NotFoundError)):
                call()
        for call in (lambda: self.svc.request_graph(self.admin, self.case.id), lambda: self.svc.list_artifacts(self.admin, self.case.id)):
            with self.assertRaises(AuthorizationError):
                call()                                                                                    # admins do not read case data

    def test_an_id_of_another_case_looks_like_a_missing_one(self):
        self.compute(case=self.bob_case, who=self.bob)
        bob_art = self.svc.repo.artifacts_for_case(self.bob_case.id)[0]
        bob_ent = self.svc.repo.entities_for_case(self.bob_case.id)[0]
        def outcome(call):
            try:
                call()
            except Exception as e:  # noqa: BLE001
                return type(e).__name__, str(e)
            return None
        for other, missing in ((lambda: self.svc.get_artifact(self.alice, bob_art.id), lambda: self.svc.get_artifact(self.alice, "nope")),
                               (lambda: self.svc.get_entity(self.alice, bob_ent.id), lambda: self.svc.get_entity(self.alice, "nope")),
                               (lambda: self.svc.artifact_provenance(self.alice, bob_art.id), lambda: self.svc.artifact_provenance(self.alice, "nope"))):
            self.assertIsNotNone(outcome(other))
            self.assertEqual(outcome(other), outcome(missing))                                            # no existence oracle

    def test_access_revoked_after_the_request_means_nothing_is_computed(self):
        self.svc.grant_case_access(self.alice, self.case.id, self.bob.subject_id)
        st = self.svc.request_graph(self.bob, self.case.id)
        self.svc.revoke_case_access(self.alice, self.case.id, self.bob.subject_id)
        self.assertTrue(self.graph_worker().run_graph_once())
        fin = self.svc.repo.graph_request_state(st["request"].id)
        self.assertEqual(fin["state"], "failed")
        run = self.svc.repo.graph_runs_for_case(self.case.id)[0]
        self.assertEqual(run.error, "final:not_authorized_at_execution:case_access_revoked")
        self.assertEqual((self.arts(), self.svc.repo.entities_for_case(self.case.id)), ([], []))
        self.assertIn("graph_run_failed", self.audit_actions())

    def test_disabled_requester_is_refused_at_execution(self):
        self.svc.grant_case_access(self.alice, self.case.id, self.bob.subject_id)
        st = self.svc.request_graph(self.bob, self.case.id)
        self.svc.set_user_disabled(self.admin, self.bob.subject_id, True)
        self.graph_worker().run_graph_once()
        self.assertEqual(self.svc.repo.graph_runs_for_case(self.case.id)[0].error,
                         "final:not_authorized_at_execution:requester_disabled")
        self.assertEqual(self.svc.repo.graph_request_state(st["request"].id)["state"], "failed")

    def test_requests_are_bounded_and_deduplicated(self):
        a = self.svc.request_graph(self.alice, self.case.id)
        b = self.svc.request_graph(self.alice, self.case.id)
        self.assertEqual(a["request"].id, b["request"].id)                                                # same case + params: one pending request
        for bad in ({"peer_window_seconds": -1}, {"peer_window_seconds": 99999}, {"bogus": 1}, {"peer_window_seconds": True}):
            with self.assertRaises(ValidationError):
                self.svc.request_graph(self.alice, self.case.id, bad)


class Idempotence(GraphCase):
    def test_recomputation_yields_identical_ids_digest_and_no_duplicate_rows(self):
        self.new_ev("i2.jpg", make="I2")
        self.seed_run(self.rec, [proc("h1", 1, "2024-05-01T10:00:00Z")])
        first = self.compute()
        ids1 = ([a.id for a in self.arts()], [e.id for e in self.svc.repo.entities_for_case(self.case.id)])
        second = self.compute(wid="w2")
        self.assertEqual(first["run"].input_digest, second["run"].input_digest)
        self.assertEqual(first["run"].counts, second["run"].counts)
        ids2 = ([a.id for a in self.arts()], [e.id for e in self.svc.repo.entities_for_case(self.case.id)])
        self.assertEqual(ids1, ids2)                                                                      # no duplicate rows
        self.assertEqual(len(self.svc.repo.graph_runs_for_case(self.case.id)), 2)

    def test_the_whole_computation_is_reproducible_byte_for_byte(self):
        self.new_ev("rp.jpg", make="RP")
        self.seed_run(self.rec, [conn("h1", "10.0.0.1", 5000, "10.0.0.2", 80, "2024-05-01T10:05:00Z"), hev("h1", 1, "2024-05-01T10:00:00Z")])
        self.seed_run(self.new_ev("rp2.jpg", make="RP2"), [conn("h2", "10.0.0.2", 80, "10.0.0.1", 5000, "2024-05-01T10:05:02Z")])
        from argus_core.graph.engine import compute_case_graph
        def snap():
            c = compute_case_graph(self.svc.repo, self.case.id, normalizers=self.graph_worker("w9").graph_normalizers)
            return json.dumps([c.input_digest, c.rule_versions, c.counts(), [repr(x) for x in (c.artifacts, c.entities, c.memberships,
                               c.relationships)], c.notes], sort_keys=True, default=str)
        self.assertEqual(snap(), snap())
        self.compute()
        self.assertEqual(snap(), snap())                                          # storing a run does not change what a recomputation yields

    def test_new_evidence_changes_the_digest_and_adds_only_new_rows(self):
        a = self.compute()
        n1 = len(self.arts())
        self.new_ev("i3.jpg", make="I3")
        b = self.compute()
        self.assertNotEqual(a["run"].input_digest, b["run"].input_digest)
        self.assertGreater(len(self.arts()), n1)

    def test_graph_rows_are_append_only(self):
        e2 = self.new_ev("ao.jpg", make="AO")
        self.seed_run(self.rec, [hev("h1", 1, "2024-05-01T10:00:00Z")])
        self.seed_run(e2, [hev("h1", 1, "2024-05-01T10:00:05Z")])
        self.compute()
        self.assertTrue(self.rels())                                                                       # every table below has rows
        for sql in ("UPDATE artifacts SET type='x'", "DELETE FROM artifacts", "UPDATE entities SET key='x'", "DELETE FROM relationships",
                    "UPDATE graph_runs SET status='failed'", "DELETE FROM graph_requests",
                    "DELETE FROM relationship_support", "DELETE FROM entity_artifacts", "DELETE FROM artifact_sources"):
            with self.assertRaises(Exception) as cm:
                self.raw_sql(sql)
            self.assertRegex(str(cm.exception), "append-only|is append-only")

    def raw_sql(self, sql):
        repo = self.svc.repo
        conn = repo._connect()
        try:
            conn.execute(sql)
        finally:
            conn.close()


class Reports(GraphCase):
    def seed_interesting(self):
        e2 = self.new_ev("r2.jpg", make="R2")
        self.seed_run(self.rec, [conn("h1", "10.0.0.1", 5000, "10.0.0.2", 80, "2024-05-01T10:05:00Z"), hev("h1", 1, "2024-05-01T10:00:00Z")])
        self.seed_run(e2, [conn("h2", "10.0.0.2", 80, "10.0.0.1", 5000, "2024-05-01T10:05:02Z"), hev("h1", 1, "2024-05-01T10:00:07Z")])
        self.exif_run(self.rec, **{"ExifIFD:DateTimeOriginal": "2024:05:01 10:00:00"})

    def content(self, report):
        return json.loads(report.content_json)

    def test_report_without_a_correlation_run_says_so(self):
        c = self.content(self.svc.generate_report(self.alice, self.case.id))
        self.assertEqual(c["correlations"], {"status": "not_computed"})
        self.assertTrue(any("NO correlations" in x for x in c["limitations"]))
        self.assertEqual(c["report_format_version"], 3)

    def test_report_lists_correlations_with_their_supporting_evidence(self):
        self.seed_interesting()
        self.compute()
        c = self.content(self.svc.generate_report(self.alice, self.case.id))["correlations"]
        self.assertEqual((c["status"], c["graph_run"]["stale"]), ("computed", False))
        types = {r["rel_type"] for r in c["relationships"]}
        self.assertEqual(types, {"connection_peer", "conflicting_timestamps"})
        for r in c["relationships"]:
            self.assertTrue(r["supporting_artifacts"])
            self.assertIn(r["assurance"], ("bounded_inference", "conflict"))
            self.assertEqual(r["epistemic"], {"bounded_inference": "inferred", "conflict": "conflict"}[r["assurance"]])
            self.assertEqual(r["independent_sources"], 2)
            for a in r["supporting_artifacts"]:
                self.assertTrue(a["observation_ids"] and a["tool"] == "test-sys")
        db_ids = {r.id for r in self.svc.repo.relationships_for_case(self.case.id)}
        self.assertEqual({r["id"] for r in c["relationships"]}, db_ids)                                  # report == database
        self.assertEqual(c["graph_run"]["counts"], self.svc.repo.graph_runs_for_case(self.case.id)[0].counts)
        self.assertTrue(any("not proof of causation" in x for x in self.content(self.svc.generate_report(self.alice, self.case.id))["limitations"]))
        self.assertEqual((len(c["timeline"]["entries"]), len(c["timeline"]["unanchored"])), (4, 1))   # 4 anchored records; EXIF time has no zone

    def test_reports_are_reproducible_from_the_same_graph_run(self):
        self.seed_interesting()
        self.compute()
        a, b = (self.content(self.svc.generate_report(self.alice, self.case.id)) for _ in range(2))
        for x in (a, b):
            x.pop("generated_at")
        self.assertEqual(json.dumps(a, sort_keys=True), json.dumps(b, sort_keys=True))

    def test_report_marks_a_stale_graph_after_new_evidence(self):
        self.compute()
        self.new_ev("r9.jpg", make="R9")
        c = self.content(self.svc.generate_report(self.alice, self.case.id))
        self.assertTrue(c["correlations"]["graph_run"]["stale"])
        self.assertTrue(any("STALE" in x for x in c["limitations"]))

    def test_report_never_contains_another_cases_graph_data(self):
        self.seed_interesting()
        self.compute()
        self.seed_run(self.bob_rec, [hev("hB", 4242, "2024-05-01T10:00:00Z")])
        self.compute(case=self.bob_case, who=self.bob)
        text = self.svc.generate_report(self.alice, self.case.id).content_json
        self.assertNotIn('"record_id":4242', text)                      # NOT the bare digits: a random uuid can contain them
        self.assertNotIn('"host":"hB"', text)
        self.assertNotIn(self.bob_case.id, text)
        self.assertNotIn(self.bob_rec.id, text)

    def test_a_rule_version_change_makes_the_run_stale_and_the_new_run_supersedes_it(self):
        import dataclasses
        from unittest import mock
        from argus_core.graph import rules
        self.seed_interesting()
        self.compute()
        v1 = {r.id for r in self.rels()}
        self.assertTrue(v1)
        bumped = dict(rules.RULES)
        bumped["connection_peer"] = dataclasses.replace(rules.RULES["connection_peer"], version="2")
        with mock.patch.dict(rules.RULES, bumped, clear=True):
            c = self.content(self.svc.generate_report(self.alice, self.case.id))
            self.assertTrue(c["correlations"]["graph_run"]["stale"])
            self.assertEqual(c["correlations"]["graph_run"]["stale_versions_changed"], ["rule connection_peer 1 -> 2"])
            self.assertFalse(c["correlations"]["graph_run"]["stale_data_changed"])
            self.assertTrue(any("STALE" in x and "connection_peer" in x for x in c["limitations"]))
            self.compute(wid="w2")                                                  # recomputation under the new rule version
            v2 = {r.id for r in self.rels() if r.rule_version == "2"}
            self.assertTrue(v2 and not (v2 & v1))                                   # new ids: the old rows are not rewritten
            self.assertTrue(v1 <= {r.id for r in self.rels()})                      # append-only history is kept
            c2 = self.content(self.svc.generate_report(self.alice, self.case.id))["correlations"]
            self.assertFalse(c2["graph_run"]["stale"])
            shown = {r["id"] for r in c2["relationships"]}
            self.assertEqual(shown, {r.id for r in self.rels() if r.rule_version == "2" or r.rule_id != "connection_peer"})
            self.assertFalse(shown & {i for i in v1 if any(r.id == i and r.rule_id == "connection_peer" for r in self.rels())})
            self.assertTrue(any("not shown" in x for x in self.content(self.svc.generate_report(self.alice, self.case.id))["limitations"]))

    def test_report_leaves_out_graph_rows_of_evidence_that_was_quarantined_after_the_run(self):
        self.seed_interesting()
        self.compute()
        e2 = [e for e in self.svc.repo.list_evidence(self.case.id) if e.original_filename == "r2.jpg"][0]
        from support import tamper_byte
        tamper_byte(self.svc.store.path_for(e2.storage_relpath), 10)
        self.assertEqual(self.svc.verify(self.alice, e2.id).result, "mismatch")
        c = self.content(self.svc.generate_report(self.alice, self.case.id))
        g = c["correlations"]
        self.assertTrue(g["graph_run"]["stale"])                                    # data changed since the run
        for r in g["relationships"]:
            self.assertNotIn(e2.id, {a["evidence_id"] for a in r["supporting_artifacts"]})
        self.assertFalse(g["relationships"])                                        # every relationship needed the quarantined evidence
        self.assertTrue(self.rels())                                                # still stored, still in the API

    def test_a_rejected_record_is_a_failed_attempt_not_an_endless_silent_retry(self):
        from unittest import mock
        self.seed_interesting()
        st = self.svc.request_graph(self.alice, self.case.id, None)
        w = self.graph_worker("w1")
        with mock.patch.object(w.repo, "record_graph_result", side_effect=ValidationError("rejected for test")):
            for _ in range(3):
                self.assertTrue(w.run_graph_once())
            self.assertFalse(w.run_graph_once())                                   # attempts exhausted: nothing left to pick up
        state = self.svc.repo.graph_request_state(st["request"].id)
        self.assertEqual((state["state"], state["failed_attempts"], state["run"]), ("failed", 3, None))
        self.assertEqual(self.arts(), [])
        self.assertEqual(self.rels(), [])

    def test_pdf_renders_with_a_correlations_section_and_old_reports_still_render(self):
        try:
            import reportlab  # noqa: F401
        except ImportError:
            self.skipTest("reportlab not installed")
        self.seed_interesting()
        self.compute()
        rp = self.svc.generate_report(self.alice, self.case.id)
        self.assertTrue(self.svc.render_report_pdf(self.alice, rp.id).startswith(b"%PDF"))
        from argus_core import reporting
        old = self.content(rp)
        old.pop("correlations")
        old["report_format_version"] = 1
        self.assertTrue(reporting.render_pdf(old, "0" * 64).startswith(b"%PDF"))


if __name__ == "__main__":
    unittest.main()
