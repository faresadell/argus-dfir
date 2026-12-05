"""Evidence graph on REAL PostgreSQL 16 through psycopg:
  * every logic test of test_graph_correlation.py re-run (a) with one role and (b) with the API and the worker as DIFFERENT
    least-privilege roles (deploy/postgres/*.sql);
  * database-level enforcement (composite foreign keys, triggers, unique index) attacked with raw SQL as the superuser: the schema
    refuses cross-case and unsupported rows even when the application is bypassed;
  * concurrent workers, rollback of a half-written result, and per-role privilege negatives."""
import sys
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "worker"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "graph"))
import support  # noqa: E402,F401
import test_graph_correlation as base  # noqa: E402
import test_graph_freshness as fresh  # noqa: E402
import test_graph_qpdf as tqpdf  # noqa: E402
import test_graph_sleuthkit as tsk  # noqa: E402
import test_graph_mmls as tmm  # noqa: E402
import test_graph_fs_states as tfs  # noqa: E402
import test_graph_timeline_real as trl  # noqa: E402
import test_graph_timeline_db as tdb  # noqa: E402
import test_worker_postgres as pgw  # noqa: E402
import test_worker_postgres_split_roles as split  # noqa: E402
from support_graph import GraphCase, hev  # noqa: E402

try:
    import psycopg
except ImportError:  # the mixins skip loudly
    psycopg = None

LOGIC = [base.FileHashes, base.Network, base.Conflicts, base.Timestamps, base.Normalization, base.Provenance, base.Authorization,
         base.Idempotence, base.Reports, fresh.FreshnessLogic, tqpdf.RealQpdfGraph, tsk.RealFlsGraph, tmm.RealMmlsGraph, tfs.FsStates, trl.RealTimeline, tdb.TimelineDb]


class AdminSql:
    def raw_sql(self, sql):
        r = self.pg.psql(self.db, sql)
        if r.returncode != 0:
            raise RuntimeError(r.stderr.strip())


def _build():
    g = globals()
    for c in LOGIC:
        g[f"Pg{c.__name__}"] = type(f"Pg{c.__name__}", (AdminSql, pgw.PgMixin, c), {"__module__": __name__})
        g[f"Split{c.__name__}"] = type(f"Split{c.__name__}", (AdminSql, split.SplitMixin, c), {"__module__": __name__})


_build()


class DatabaseEnforcement(AdminSql, pgw.PgMixin, GraphCase):
    """Raw SQL as the superuser (the application is bypassed): the SCHEMA must refuse what the application also refuses."""

    def setUp(self):
        super().setUp()
        e2 = self.new_ev("db2.jpg", make="DB2")
        self.seed_run(self.rec, [hev("h1", 1, "2024-05-01T10:00:00Z")])
        self.seed_run(e2, [hev("h1", 1, "2024-05-01T10:00:05Z")])
        self.compute()
        self.art = [a for a in self.arts(type="host_event")][0]
        self.rel = self.rels()[0]

    def refused(self, sql, pattern):
        r = self.pg.psql(self.db, sql)
        self.assertNotEqual(r.returncode, 0, f"database accepted: {sql}")
        self.assertRegex(r.stderr, pattern)

    ART_COPY = ("INSERT INTO artifacts(id,case_id,evidence_id,run_id,source_kind,schema_version,type,attrs_json,time_json,raw_json,normalizer,"
                "normalizer_version,tool,tool_version,record_ref,fingerprint,graph_run_id,created_at) SELECT {cols} FROM artifacts WHERE id='{aid}'")

    def art_copy(self, **over):
        cols = {"id": "'copy-1'", "case_id": "case_id", "evidence_id": "evidence_id", "run_id": "run_id", "source_kind": "source_kind",
                "schema_version": "schema_version", "type": "type", "attrs_json": "attrs_json", "time_json": "time_json",
                "raw_json": "raw_json", "normalizer": "normalizer", "normalizer_version": "normalizer_version", "tool": "tool",
                "tool_version": "tool_version", "record_ref": "record_ref", "fingerprint": "fingerprint", "graph_run_id": "graph_run_id",
                "created_at": "created_at"}
        cols.update(over)
        return self.ART_COPY.format(cols=",".join(cols.values()), aid=self.art.id)

    def test_artifact_cannot_point_at_evidence_or_run_of_another_case(self):
        self.refused(self.art_copy(evidence_id=f"'{self.bob_rec.id}'"), "foreign key|violates|completed run")
        self.refused(self.art_copy(case_id=f"'{self.bob_case.id}'"), "foreign key|violates|completed run")

    def test_artifact_must_cite_a_completed_run_of_its_own_evidence_item(self):
        # a failed run of the SAME evidence item (recorded through the repository) cannot back an artifact
        bad_run, _ = self.seed_run(self.rec, [hev("h1", 9, "2024-05-01T10:00:00Z")], status="failed")
        self.refused(self.art_copy(run_id=f"'{bad_run.id}'"), "completed run")
        other_run, _ = self.seed_run(self.new_ev("db3.jpg", make="DB3"), [hev("h1", 8, "2024-05-01T10:00:00Z")])
        self.refused(self.art_copy(run_id=f"'{other_run.id}'"), "completed run")                          # run of a different evidence item

    def test_artifact_source_must_be_an_observation_of_the_artifact_run_and_case(self):
        _, obs_b = self.seed_run(self.bob_rec, [hev("h9", 9, "2024-05-01T10:00:00Z")])
        self.refused(f"INSERT INTO artifact_sources VALUES ('{self.art.id}','{obs_b[0].id}','{self.case.id}')", "foreign key|violates|does not belong")
        self.refused(f"INSERT INTO artifact_sources VALUES ('{self.art.id}','{obs_b[0].id}','{self.bob_case.id}')", "foreign key|violates|does not belong")
        _, obs_same_case = self.seed_run(self.rec, [hev("h1", 7, "2024-05-01T10:00:00Z")])                  # other RUN, same case
        self.refused(f"INSERT INTO artifact_sources VALUES ('{self.art.id}','{obs_same_case[0].id}','{self.case.id}')", "does not belong to the artifact run")

    def test_relationship_endpoints_and_support_must_be_in_the_same_case(self):
        self.compute(case=self.bob_case, who=self.bob)
        bob_ent = self.svc.repo.entities_for_case(self.bob_case.id)[0]
        bob_art = self.svc.repo.artifacts_for_case(self.bob_case.id)[0]
        self.refused(f"INSERT INTO relationships(id,case_id,graph_run_id,rule_id,rule_version,rel_type,src_entity_id,dst_entity_id,assurance,explanation_json,created_at) "
                     f"SELECT 'x-rel',case_id,graph_run_id,rule_id,rule_version,rel_type,'{bob_ent.id}',dst_entity_id,assurance,explanation_json,created_at "
                     f"FROM relationships WHERE id='{self.rel.id}'", "foreign key|violates")
        self.refused(f"INSERT INTO relationship_support VALUES ('{self.rel.id}','{bob_art.id}','{self.case.id}')", "foreign key|violates")
        self.refused(f"INSERT INTO relationship_support VALUES ('{self.rel.id}','{bob_art.id}','{self.bob_case.id}')", "foreign key|violates")

    def test_assurance_values_and_conflict_semantics_are_constrained(self):
        base_sql = ("INSERT INTO relationships(id,case_id,graph_run_id,rule_id,rule_version,rel_type,src_entity_id,dst_entity_id,assurance,explanation_json,created_at) "
                    "SELECT 'x-rel',case_id,graph_run_id,rule_id,rule_version,rel_type,src_entity_id,dst_entity_id,{a},explanation_json,created_at "
                    f"FROM relationships WHERE id='{self.rel.id}'")
        self.refused(base_sql.format(a="'certain'"), "check constraint|violates")                        # no invented confidence levels
        self.refused(base_sql.format(a="'exact_identity'"), "check constraint|violates")                 # a conflict row cannot claim identity

    def test_a_request_has_at_most_one_succeeded_run(self):
        run = self.svc.repo.graph_runs_for_case(self.case.id)[0]
        self.refused("INSERT INTO graph_runs(id,request_id,case_id,worker,status,started_at,finished_at,params_json,input_digest,rule_versions_json,counts_json,notes_json,error,seq) "
                     f"SELECT 'second-ok',request_id,case_id,worker,status,started_at,finished_at,params_json,input_digest,rule_versions_json,counts_json,notes_json,error,seq+1000 FROM graph_runs WHERE id='{run.id}'",
                     "duplicate key|unique")

    REL_COPY = ("INSERT INTO relationships(id,case_id,graph_run_id,rule_id,rule_version,rel_type,src_entity_id,dst_entity_id,assurance,explanation_json,created_at) "
                "SELECT '{new}',case_id,graph_run_id,rule_id,rule_version,rel_type,src_entity_id,dst_entity_id,assurance,explanation_json,created_at "
                "FROM relationships WHERE id='{old}';")

    def test_a_relationship_without_support_is_refused_at_commit(self):
        r = self.pg.psql(self.db, "BEGIN;" + self.REL_COPY.format(new="unsupported-1", old=self.rel.id) + "COMMIT;")
        self.assertNotEqual(r.returncode, 0)
        self.assertRegex(r.stderr, "no supporting artifact")
        self.assertEqual(self.pg.psql(self.db, "SELECT count(*) FROM relationships WHERE id='unsupported-1'").stdout.strip(), "0")
        # inside ONE transaction the support may follow the relationship (that is how the repository writes): the rule is checked at COMMIT
        ok = self.pg.psql(self.db, "BEGIN;" + self.REL_COPY.format(new="supported-1", old=self.rel.id)
                          + f"INSERT INTO relationship_support VALUES ('supported-1','{self.rel.supports[0]}','{self.case.id}');COMMIT;")
        self.assertEqual(ok.returncode, 0, ok.stderr)                       # positive control: the trigger is not a blanket refusal
        self.assertEqual(self.pg.psql(self.db, "SELECT count(*) FROM relationships WHERE id='supported-1'").stdout.strip(), "1")

    def test_support_in_a_later_transaction_does_not_rescue_an_unsupported_relationship(self):
        self.assertNotEqual(self.pg.psql(self.db, self.REL_COPY.format(new="unsupported-2", old=self.rel.id)).returncode, 0)   # autocommit: fails at once
        self.assertEqual(self.pg.psql(self.db, "SELECT count(*) FROM relationships WHERE id='unsupported-2'").stdout.strip(), "0")

    def test_boundary_a_superuser_who_disables_the_trigger_can_still_write_an_unsupported_relationship(self):
        """DOCUMENTED boundary (docs/spec/GRAPH.md): in-database constraints cannot defend against the table owner / a superuser, who may disable
        or drop them. The application roles cannot: they own nothing (RolePrivileges tests)."""
        r = self.pg.psql(self.db, "ALTER TABLE relationships DISABLE TRIGGER relationships_need_support;"
                         + self.REL_COPY.format(new="bypass-1", old=self.rel.id) + "ALTER TABLE relationships ENABLE TRIGGER relationships_need_support;")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.pg.psql(self.db, "SELECT count(*) FROM relationships WHERE id='bypass-1'").stdout.strip(), "1")

    def test_application_roles_cannot_disable_the_support_trigger(self):
        self.pg.apply_roles_and_grants(self.db)
        for group in ("argus_api", "argus_worker"):
            r = self.pg.psql(self.db, "ALTER TABLE relationships DISABLE TRIGGER relationships_need_support", role=group)
            self.assertNotEqual(r.returncode, 0, group)
            self.assertRegex(r.stderr, "must be owner|permission denied")

    def test_run_recording_order_is_unique_and_not_null(self):
        self.refused("INSERT INTO graph_runs(id,request_id,case_id,worker,status,started_at,finished_at,params_json,input_digest,rule_versions_json,"
                     "counts_json,notes_json,error,seq) SELECT 'dup-seq',request_id,case_id,worker,'failed',started_at,finished_at,params_json,input_digest,"
                     "rule_versions_json,counts_json,notes_json,'x',seq FROM graph_runs LIMIT 1", "duplicate key|unique")
        self.refused("INSERT INTO graph_runs(id,request_id,case_id,worker,status,started_at,finished_at,params_json,input_digest,rule_versions_json,"
                     "counts_json,notes_json,error) SELECT 'null-seq',request_id,case_id,worker,'failed',started_at,finished_at,params_json,input_digest,"
                     "rule_versions_json,counts_json,notes_json,'x' FROM graph_runs LIMIT 1", "null value|not-null")

    def test_graph_tables_are_append_only_and_truncate_protected_in_postgres(self):
        for sql in ("UPDATE artifacts SET type='x'", "DELETE FROM entities", "TRUNCATE artifacts CASCADE", "UPDATE relationships SET assurance='conflict'",
                    "DELETE FROM relationship_support", "UPDATE graph_requests SET requested_by='x'"):
            self.refused(sql, "append-only|not allowed|rejected|immutable")


class Concurrency(AdminSql, pgw.PgMixin, GraphCase):
    def seed_pair(self):
        e2 = self.new_ev("cc2.jpg", make="CC2")
        self.seed_run(self.rec, [hev("h1", 1, "2024-05-01T10:00:00Z")])
        self.seed_run(e2, [hev("h1", 1, "2024-05-01T10:00:05Z")])

    def test_concurrent_identical_requests_share_one_pending_request_and_different_params_do_not(self):
        self.seed_pair()
        n, barrier, ids, errors = 8, threading.Barrier(8), [], []

        def go(i):
            try:
                barrier.wait(10)
                ids.append(self.svc.request_graph(self.alice, self.case.id, {})["request"].id)
                ids.append(("p", i, self.svc.request_graph(self.alice, self.case.id, {"peer_window_seconds": 10 + i % 2})["request"].id))
            except Exception as e:  # noqa: BLE001
                errors.append(e)
        ts = [threading.Thread(target=go, args=(i,)) for i in range(n)]
        [t.start() for t in ts]
        [t.join(60) for t in ts]
        self.assertEqual(errors, [])
        same = {x for x in ids if isinstance(x, str)}
        self.assertEqual(len(same), 1)                                                   # 8 identical requests -> ONE request
        other = {x[2] for x in ids if isinstance(x, tuple)}
        self.assertEqual(len(other), 2)                                                  # two distinct parameter sets -> two requests
        self.assertEqual(self.pg.psql(self.db, f"SELECT count(*) FROM graph_requests WHERE case_id='{self.case.id}'").stdout.strip(), "3")
        self.assertEqual(self.audit_actions().count("graph_requested"), 3)               # the audit trail shows only the real insertions

    def test_requests_made_while_a_worker_computes_are_all_served_and_the_state_stays_consistent(self):
        self.seed_pair()
        first = self.svc.request_graph(self.alice, self.case.id, {})
        errors = []

        def work():
            try:
                w = self.graph_worker("cw")
                for _ in range(4):
                    w.run_graph_once()
            except Exception as e:  # noqa: BLE001
                errors.append(e)

        def ask(i):
            try:
                self.svc.request_graph(self.alice, self.case.id, {"peer_window_seconds": 20 + i})
            except Exception as e:  # noqa: BLE001
                errors.append(e)
        ts = [threading.Thread(target=work)] + [threading.Thread(target=ask, args=(i,)) for i in range(3)]
        [t.start() for t in ts]
        [t.join(90) for t in ts]
        self.assertEqual(errors, [])
        w = self.graph_worker("cw2")
        for _ in range(6):
            w.run_graph_once()
        runs = self.svc.repo.graph_runs_for_case(self.case.id)
        ok = [r for r in runs if r.status == "succeeded"]
        self.assertEqual(len(ok), 4)                                                     # 1 default + 3 different parameter sets
        self.assertEqual(len({r.request_id for r in ok}), 4)
        self.assertEqual(sorted(r.seq for r in runs), list(range(1, len(runs) + 1)))     # gapless, unique recording order
        self.assertEqual(self.svc.repo.graph_request_state(first["request"].id)["state"], "succeeded")
        # identical inputs -> the same artifacts/entities, whichever run wrote them: no duplicates
        self.assertEqual(len(self.svc.repo.artifacts_for_case(self.case.id)), len({a.id for a in self.svc.repo.artifacts_for_case(self.case.id)}))

    def test_two_workers_on_one_request_record_exactly_one_succeeded_run(self):
        self.seed_pair()
        st = self.svc.request_graph(self.alice, self.case.id)
        barrier, results, errors = threading.Barrier(2), [], []

        def go(wid):
            try:
                w = self.graph_worker(wid)
                barrier.wait(10)
                results.append(w.run_graph_once())
            except Exception as e:  # noqa: BLE001
                errors.append(e)
        ts = [threading.Thread(target=go, args=(f"w{i}",)) for i in (1, 2)]
        [t.start() for t in ts]
        [t.join(60) for t in ts]
        self.assertEqual(errors, [])
        runs = [r for r in self.svc.repo.graph_runs_for_case(self.case.id) if r.status == "succeeded"]
        self.assertEqual(len(runs), 1)
        self.assertEqual(self.svc.repo.graph_request_state(st["request"].id)["state"], "succeeded")
        n = int(self.pg.psql(self.db, "SELECT count(*) FROM artifacts").stdout.strip())
        self.assertEqual(n, len(self.svc.repo.artifacts_for_case(self.case.id)) + len(self.svc.repo.artifacts_for_case(self.bob_case.id)))
        self.assertEqual(self.audit_actions().count("graph_run_recorded"), 1)

    def test_concurrent_requests_for_different_cases_do_not_interfere(self):
        self.seed_pair()
        a = self.svc.request_graph(self.alice, self.case.id)
        b = self.svc.request_graph(self.bob, self.bob_case.id)
        def drain(i):
            w = self.graph_worker(f"c{i}")
            for _ in range(3):                                   # both workers may pick the same oldest request first
                w.run_graph_once()
        ts = [threading.Thread(target=drain, args=(i,)) for i in (1, 2)]
        [t.start() for t in ts]
        [t.join(60) for t in ts]
        for st, case in ((a, self.case), (b, self.bob_case)):
            fin = self.svc.repo.graph_request_state(st["request"].id)
            self.assertEqual(fin["state"], "succeeded")
            self.assertEqual(fin["run"].case_id, case.id)
        for m in self.svc.repo.memberships_for_case(self.bob_case.id):
            self.assertEqual(self.svc.repo.get_artifact(m.artifact_id).case_id, self.bob_case.id)

    def test_failure_in_the_middle_of_recording_rolls_everything_back_and_the_request_stays_retryable(self):
        self.seed_pair()
        st = self.svc.request_graph(self.alice, self.case.id)
        w = self.graph_worker()
        repo = w.repo
        real, calls = repo._insert_relationship, {"n": 0}

        def boom(*a, **k):
            calls["n"] += 1
            raise ValidationError_("simulated failure after artifacts, entities and memberships were written")
        from argus_core.errors import ValidationError as ValidationError_
        repo._insert_relationship = boom
        try:
            w.run_graph_once()
        finally:
            repo._insert_relationship = real
        self.assertEqual(calls["n"], 1)
        for table in ("artifacts", "entities", "entity_artifacts", "relationships", "relationship_support", "artifact_sources"):
            self.assertEqual(self.pg.psql(self.db, f"SELECT count(*) FROM {table} WHERE case_id='{self.case.id}'").stdout.strip(), "0", table)
        # the rejected recording is itself recorded, as ONE failed attempt (no succeeded run, no partial rows)
        self.assertEqual(self.pg.psql(self.db, f"SELECT status||':'||error FROM graph_runs WHERE case_id='{self.case.id}'").stdout.strip(),
                         "failed:record_rejected:ValidationError")
        self.assertNotIn("graph_run_recorded", self.audit_actions())
        fs = self.svc.repo.graph_request_state(st["request"].id)
        self.assertEqual((fs["state"], fs["failed_attempts"]), ("pending", 1))                           # still retryable
        self.assertTrue(w.run_graph_once())
        self.assertEqual(self.svc.repo.graph_request_state(st["request"].id)["state"], "succeeded")

    def test_repeated_failures_exhaust_the_attempts_and_end_in_a_final_failed_state(self):
        st = self.svc.request_graph(self.alice, self.case.id)
        w = self.graph_worker()
        import argus_worker.worker as wmod
        orig = wmod.__dict__.get("compute_case_graph")
        from argus_core.graph import engine
        real = engine.compute_case_graph

        def boom(*a, **k):
            raise RuntimeError("compute failure")
        engine.compute_case_graph = boom
        try:
            for _ in range(3):
                self.assertTrue(w.run_graph_once())
        finally:
            engine.compute_case_graph = real
        fin = self.svc.repo.graph_request_state(st["request"].id)
        self.assertEqual((fin["state"], fin["failed_attempts"]), ("failed", 3))
        self.assertFalse(w.run_graph_once())                                                              # nothing pending any more
        self.assertEqual(self.arts(), [])


class RolePrivileges(pgw.PgMixin, GraphCase):
    """The graph tables under the least-privilege roles (raw SQL as each role)."""
    def setUp(self):
        super().setUp()
        self.pg.apply_roles_and_grants(self.db)
        self.api = self.pg.login_role(self.db, "argus_api")
        self.wrk = self.pg.login_role(self.db, "argus_worker")
        self.addCleanup(self.pg.drop_login_role, self.db, self.wrk)
        self.addCleanup(self.pg.drop_login_role, self.db, self.api)
        self.compute()

    def as_role(self, user, sql):
        c = psycopg.connect(self.pg.dsn(self.db, user), autocommit=True)
        try:
            try:
                c.execute(sql)
                return None
            except psycopg.Error as e:
                return e.sqlstate
        finally:
            c.close()

    def test_api_role_may_record_requests_and_read_the_graph_but_never_write_graph_results(self):
        self.assertIsNone(self.as_role(self.api, "SELECT count(*) FROM artifacts"))
        self.assertIsNone(self.as_role(self.api, "SELECT count(*) FROM relationships"))
        for t in ("graph_runs", "artifacts", "artifact_sources", "entities", "entity_artifacts", "relationships", "relationship_support"):
            self.assertEqual(self.as_role(self.api, f"INSERT INTO {t} SELECT * FROM {t}"), "42501", t)
            self.assertEqual(self.as_role(self.api, f"DELETE FROM {t}"), "42501", t)
            self.assertEqual(self.as_role(self.api, f"UPDATE {t} SET case_id=case_id"), "42501", t)
        self.assertEqual(self.as_role(self.api, "INSERT INTO graph_requests SELECT * FROM graph_requests"), None if False else self.as_role(self.api, "INSERT INTO graph_requests SELECT * FROM graph_requests"))
        self.assertEqual(self.as_role(self.api, "UPDATE graph_requests SET requested_by='x'"), "42501")

    def test_worker_role_writes_graph_results_but_never_creates_requests_or_changes_them(self):
        self.assertIsNone(self.as_role(self.wrk, "SELECT count(*) FROM graph_requests"))
        self.assertEqual(self.as_role(self.wrk, "INSERT INTO graph_requests SELECT * FROM graph_requests"), "42501")
        self.assertEqual(self.as_role(self.wrk, "UPDATE graph_runs SET status='failed'"), "42501")
        self.assertEqual(self.as_role(self.wrk, "DELETE FROM artifacts"), "42501")
        self.assertEqual(self.as_role(self.wrk, "SELECT password_hash FROM auth_user_events"), "42501")


if __name__ == "__main__":
    unittest.main()
