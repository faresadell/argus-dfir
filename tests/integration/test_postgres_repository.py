"""PostgresRepository tests.

Part 1 (always runs, needs no driver): control-flow tests with a RECORDING FAKE connection. They check
lock ordering, rollback and the schema gate. They do NOT prove the class works with psycopg or a server.

Part 2 (needs psycopg AND a real server): the shared repository contract run against real PostgreSQL.
Reported as skipped with a reason, or failing when ARGUS_REQUIRE_POSTGRES=1.
"""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import support  # noqa: E402,F401
from support_pg import get_cluster, skip_or_fail  # noqa: E402
from argus_core.auth import UnconfiguredAuthenticator  # noqa: E402
from test_repository_contract import RepositoryContract  # noqa: E402

from argus_core.config import Config  # noqa: E402
from argus_core.errors import ConfigError, SchemaError  # noqa: E402
from argus_core.repository_api import EvidenceRepository  # noqa: E402
from argus_core.repository_pg import PostgresRepository, shipped_migrations  # noqa: E402
from argus_core.service import EvidenceService  # noqa: E402

try:
    import psycopg  # noqa: F401
    HAVE_PSYCOPG = True
except ImportError:
    HAVE_PSYCOPG = False


class FakeCursor:
    def __init__(self, rows=None, rowcount=0):
        self._rows, self.rowcount = rows or [], rowcount

    def fetchone(self):
        return self._rows[0] if self._rows else None

    def fetchall(self):
        return list(self._rows)


class FakeConn:
    def __init__(self, log, responder=None, fail_on=None):
        self.log, self.responder, self.fail_on, self.closed = log, responder, fail_on, False

    def execute(self, sql, params=()):
        self.log.append(sql.split("\n")[0][:70])
        if self.fail_on and self.fail_on in sql:
            raise RuntimeError("injected failure")
        return self.responder(sql, params) if self.responder else FakeCursor()

    def close(self):
        self.closed = True
        self.log.append("<close>")


def repo_with(log, **kw):
    conns = []

    def connect():
        c = FakeConn(log, **kw)
        conns.append(c)
        return c

    r = PostgresRepository(connect=connect, verify_schema=False)
    r._conns = conns
    return r


class PostgresControlFlowWithFake(unittest.TestCase):
    def test_implements_interface_and_hides_dsn(self):
        r = repo_with([])
        self.assertIsInstance(r, EvidenceRepository)
        self.assertEqual(repr(r), "PostgresRepository()")

    def test_placeholder_translation(self):
        r = repo_with([])
        self.assertEqual(r._q("SELECT a FROM t WHERE x=? AND y=?"), "SELECT a FROM t WHERE x=%s AND y=%s")

    def test_audit_append_locks_before_reading_last_entry_and_commits(self):
        log = []
        repo_with(log).append_audit("t", "a", "x", "case", "c", {})
        order = [i for i, s in enumerate(log)]
        begin = log.index("BEGIN")
        lock = next(i for i, s in enumerate(log) if "pg_advisory_xact_lock" in s)
        read = next(i for i, s in enumerate(log) if s.startswith("SELECT seq, entry_hash FROM audit_log"))
        insert = next(i for i, s in enumerate(log) if s.startswith("INSERT INTO audit_log"))
        commit = log.index("COMMIT")
        self.assertTrue(begin < lock < read < insert < commit, log)
        self.assertEqual(log[-1], "<close>")
        self.assertNotIn("ROLLBACK", log)

    def test_failure_inside_transaction_rolls_back_and_closes(self):
        log = []
        r = repo_with(log, fail_on="INSERT INTO audit_log")
        with self.assertRaises(RuntimeError):
            r.append_audit("t", "a", "x", "case", "c", {})
        self.assertIn("ROLLBACK", log)
        self.assertNotIn("COMMIT", log)
        self.assertTrue(r._conns[0].closed)

    def test_failed_commit_rolls_back_attempt_and_propagates(self):
        log = []
        r = repo_with(log, fail_on="COMMIT")
        with self.assertRaises(RuntimeError):
            r.append_audit("t", "a", "x", "case", "c", {})
        self.assertIn("ROLLBACK", log)

    def test_custody_append_uses_per_evidence_lock_key(self):
        keys = []

        def responder(sql, params):
            if "pg_advisory_xact_lock" in sql:
                keys.append(params[0])
            return FakeCursor()

        r = repo_with([], responder=responder)
        from argus_core.models import EvidenceRecord
        rec = EvidenceRecord("e1", "c1", "f", "evidence/e1/original", 1, "a" * 64, "b" * 40, "c" * 32, "s", {},
                             "u", "t", "available")
        r.register_evidence(rec)
        self.assertEqual(keys, ["argus:custody:e1", "argus:audit"])

    def test_without_driver_or_dsn_construction_fails_with_clear_error(self):
        with self.assertRaises(ConfigError):
            PostgresRepository()  # no DSN
        if not HAVE_PSYCOPG:
            with self.assertRaises(ConfigError) as cm:
                PostgresRepository("postgresql://u@h/db")
            self.assertIn("psycopg", str(cm.exception))
            cfg = Config.from_env({"ARGUS_DATA_DIR": tempfile.gettempdir() + "/argus-nodriver",
                                   "ARGUS_DB_BACKEND": "postgres", "ARGUS_DATABASE_URL": "postgresql://u@h/db"})
            with self.assertRaises(ConfigError):
                EvidenceService.from_config(cfg, UnconfiguredAuthenticator())


class SchemaGate(unittest.TestCase):
    EXPECTED = shipped_migrations()

    def gate(self, rows=None, raises=False):
        def responder(sql, params):
            if raises:
                raise RuntimeError('relation "schema_migrations" does not exist')
            return FakeCursor(rows)
        return lambda: PostgresRepository(connect=lambda: FakeConn([], responder=responder))

    def test_matching_schema_is_accepted(self):
        self.assertTrue(self.EXPECTED)
        self.gate(list(self.EXPECTED.items()))()

    def test_missing_table_unknown_extra_changed_or_absent_versions_are_refused(self):
        v1 = next(iter(self.EXPECTED))
        cases = {
            "table missing": self.gate(raises=True),
            "nothing applied": self.gate([]),
            "checksum changed": self.gate([(v1, "0" * 64)]),
            "db is newer than code": self.gate(list(self.EXPECTED.items()) + [(99, "f" * 64)]),
        }
        for label, make in cases.items():
            with self.assertRaises(SchemaError, msg=label):
                make()

    def test_no_shipped_migrations_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(SchemaError):
                PostgresRepository(connect=lambda: FakeConn([]), migrations_dir=Path(d))


class StatementsPrepareOnRealServer(unittest.TestCase):
    """Needs a real server but NOT the driver: every SQL statement PostgresRepository emits is PREPAREd
    on a migrated PostgreSQL database, so syntax, table/column names and parameter typing are checked by the
    real planner (nothing is executed and no parameter values are involved)."""

    @classmethod
    def setUpClass(cls):
        cls.pg = get_cluster()

    @staticmethod
    def capture():
        from argus_core.models import (AnalysisRun, Case, EvidenceRecord, Finding, FindingReview, Observation,
                                       ReportRecord, SessionRecord)
        sql = []

        def responder(statement, params):
            sql.append(statement)
            return FakeCursor(rows=[], rowcount=1)

        r = PostgresRepository(connect=lambda: FakeConn([], responder=responder), verify_schema=False)
        case = Case("c1", "n", "d", "u", "t")
        rec = EvidenceRecord("e1", "c1", "f", "evidence/e1/original", 1, "a" * 64, "b" * 40, "c" * 32, "s", {},
                             "u", "t", "available")
        run = AnalysisRun("r1", "c1", "e1", "exiftool", "13", "/x", "1", "completed", "u", "t", "t", "a" * 64, "a" * 64,
                          [], 0, {}, {}, "", "", None, 1, False)
        obs = Observation("o1", "r1", "c1", "e1", "metadata", "k", "1", "t")
        fin = Finding("f1", "c1", "t", "d", "observation", "u", "t", ("o1",))
        rep = ReportRecord("rp1", "c1", "u", "t", "{}", "a" * 64)
        for call in (lambda: r.create_case(case), lambda: r.register_evidence(rec),
                     lambda: r.record_verification(evidence_id="e1", expected="x", computed=None, result="mismatch",
                                                   context="manual", actor="a", at="t", detail="", quarantine=True),
                     lambda: r.record_verification(evidence_id="e1", expected="x", computed="x", result="match",
                                                   context="manual", actor="a", at="t", detail="", quarantine=False),
                     lambda: r.append_audit("t", "a", "x", "case", "c1", {}),
                     lambda: r.get_case("c1"), lambda: r.get_evidence("e1"), lambda: r.custody_events("e1"),
                     lambda: r.custody_chain("e1"), lambda: r.audit_chain(), lambda: r.integrity_checks("e1"),
                     lambda: r.record_case_access(case_id="c1", subject="s", action="grant", by_actor="a", at="t"),
                     lambda: r.has_case_access("c1", "s"), lambda: r.case_members("c1"), lambda: r.cases_for("s"),
                     lambda: r.list_evidence("c1"),
                     lambda: r.record_analysis(run, [obs]), lambda: r.get_run("r1"),
                     lambda: r.runs_for_evidence("e1"), lambda: r.observations_for_run("r1"),
                     lambda: r.observations_by_ids(["o1"]), lambda: r.create_finding(fin),
                     lambda: r.get_finding("f1"), lambda: r.findings_for_case("c1"),
                     lambda: r.review_finding(FindingReview("1", "f1", "u2", "confirmed", "", "t")),
                     lambda: r.reviews_for_finding("f1"), lambda: r.record_report(rep),
                     lambda: r.get_report("rp1"), lambda: r.reports_for_case("c1"),
                     lambda: r.create_user(subject_id="s", username="Alice", username_norm="alice", roles=("examiner",),
                                           password_hash="h", at="t", by_actor="a", bootstrap=True),
                     lambda: r.get_user_by_name("alice"), lambda: r.get_user("s"), lambda: r.list_users(),
                     lambda: r.append_user_event(subject_id="s", action="set_roles", by_actor="a", at="t", roles=("admin",)),
                     lambda: r.invalidating_events_since("s", 1),
                     lambda: r.record_login(username_norm="alice", subject_id="s", success=True, at="t", detail="ok",
                                            session=SessionRecord("a" * 64, "s", "t", "t2", 2)),
                     lambda: r.record_login(username_norm="x", subject_id=None, success=False, at="t", detail="u"),
                     lambda: r.recent_logins("alice", 5), lambda: r.get_session("a" * 64),
                     lambda: r.revoke_session(token_hash="a" * 64, at="t", reason="logout", actor="a"),
                     # threat hunting (migration 0015)
                     lambda: r.create_ioc_set({"id": "s1", "case_id": "c1", "name": "n", "format": "csv", "source_sha256": "a" * 64, "iocs": [],
                                               "unsupported": [], "created_by": "u", "created_at": "t"}),
                     lambda: r.get_ioc_set_row("s1"), lambda: r.ioc_sets_of_case("c1"),
                     lambda: r.create_hunt({"id": "h1", "case_id": "c1", "title": "t", "kind": "query", "hypothesis": "", "definition": {},
                                            "attack": [], "created_by": "u", "created_at": "t"}),
                     lambda: r.get_hunt_row("h1"), lambda: r.hunts_of_cases(["c1", "c2"]),
                     lambda: r.append_hunt_event("h1", "note", {"text": "x"}, "u", "t", "c1"), lambda: r.hunt_events("h1"),
                     lambda: r.record_hunt_run({"id": "r1", "hunt_id": "h1", "case_id": "c1", "status": "no_data", "match_count": 0,
                                                "examined": 0, "result": {}, "actor": "u", "at": "t"}),
                     lambda: r.get_hunt_run_row("r1"), lambda: r.hunt_runs_of("h1"), lambda: r.latest_hunt_runs_of_case("c1"),
                     # endpoint fleet (migration 0016)
                     lambda: r.create_enrollment_token({"id": "t1", "token_sha256": "a" * 64, "label": "l", "created_by": "u", "created_at": "t",
                                                        "expires_at": "t2"}),
                     lambda: r.enrollment_tokens(), lambda: r.enrollment_token_by_hash("a" * 64), lambda: r.revoke_enrollment_token("t1", "u", "t"),
                     lambda: r.enroll_endpoint({"id": "e1", "enrollment_token_id": "t1", "credential_sha256": "b" * 64, "hostname": "h", "os": "linux",
                                                "arch": "x", "agent_version": "1", "enrolled_at": "t"}),
                     lambda: r.list_endpoints(), lambda: r.get_endpoint_row("e1"), lambda: r.endpoint_by_credential("b" * 64),
                     lambda: r.revoke_endpoint("e1", "r", "u", "t"), lambda: r.record_heartbeat("e1", "t", "1", {}),
                     lambda: r.create_collection_job({"id": "j1", "case_id": "c1", "endpoint_id": "e1", "profile_id": "p", "profile_version": "1",
                                                      "profile_sha256": "c" * 64, "reason": "r", "requires_approval": False, "requested_by": "u",
                                                      "requested_at": "t", "expires_at": "t2", "signed": {}, "signature": "s"}),
                     lambda: r.get_collection_job_row("j1"), lambda: r.collection_jobs_of_cases(["c1", "c2"]),
                     lambda: r.collection_jobs_of_endpoint("e1"), lambda: r.append_collection_event("j1", "delivered", {}, "u", "t", "c1"),
                     lambda: r.collection_events("j1")):
            try:
                call()
            except Exception:  # noqa: BLE001 - NotFound on empty fake rows is expected; SQL was already captured
                pass
        sql.extend(StatementsPrepareOnRealServer.capture_queue())
        return sql

    @staticmethod
    def capture_queue():
        """Queue methods branch on stored state, so a tiny stateful fake feeds each branch the rows it needs."""
        from argus_core.models import AnalysisJob, AnalysisRun, Observation, RawOutput, RunProvenance
        sql = []
        state = {"state": "queued", "active": False, "expired": False}

        def responder(statement, params):
            sql.append(statement)
            st = statement
            if "SELECT case_id FROM evidence_items" in st:
                return FakeCursor(rows=[("c1",)])
            if "SELECT id FROM analysis_jobs WHERE evidence_id" in st:
                return FakeCursor(rows=[("j1",)] if state["active"] else [])
            if "SELECT COUNT(*)" in st:
                return FakeCursor(rows=[(0,)])
            if "FROM analysis_jobs WHERE id" in st:
                return FakeCursor(rows=[("j1", "c1", "e1", "exiftool", "p", "u", "t", 3)])
            if "FROM analysis_job_events WHERE job_id=? ORDER BY id DESC".replace("?", "%s") in st:
                return FakeCursor(rows=[(state["state"], "t", "w1", 1, "9999", "t", None, "{}")])
            if "e.lease_expires_at <=" in st:
                return FakeCursor(rows=[("j1",)] if state["expired"] else [])
            if "e.state='queued'" in st:
                return FakeCursor(rows=[("j1",)])
            return FakeCursor(rows=[], rowcount=1)

        r = PostgresRepository(connect=lambda: FakeConn([], responder=responder), verify_schema=False)
        job = AnalysisJob("j1", "c1", "e1", "exiftool", "p", "u", "2026-01-01T00:00:00.000000+00:00", 3)
        run = AnalysisRun("r1", "c1", "e1", "exiftool", "13", "/x", "1", "completed", "u", "t", "t", "a" * 64, "a" * 64,
                          [], 0, {}, {}, "", "", None, 1, False)
        obs = Observation("o1", "r1", "c1", "e1", "metadata", "k", "1", "t")
        prov = RunProvenance("r1", "j1", "w1", 1, "runc", "a" * 64, "p", {})
        raw = [RawOutput("r1", "stdout", "j1/stdout.bin", 1, "b" * 64, False)]
        N = "2026-01-01T00:00:00.000000+00:00"
        steps = [("queued", False, False, lambda: r.submit_job(job, max_queued=5)),
                 ("queued", True, False, lambda: r.submit_job(job, max_queued=5)),
                 ("queued", False, True, lambda: r.claim_job("w1", N, 30)),
                 ("running", False, False, lambda: r.heartbeat_job("j1", "w1", N, 30)),
                 ("queued", False, False, lambda: r.request_cancel("j1", "u", N)),
                 ("running", False, False, lambda: r.request_cancel("j1", "u", N)),
                 ("cancel_requested", False, False, lambda: r.finish_cancelled("j1", "w1", N, {})),
                 ("running", False, False, lambda: r.release_job("j1", "w1", N, retryable=True, reason="x", detail={})),
                 ("running", False, False, lambda: r.fail_job("j1", "w1", N, "x", {})),
                 ("running", False, False, lambda: r.record_job_result("j1", "w1", N, run, [obs], prov, raw)),
                 ("running", False, False, lambda: r.get_job("j1")), ("running", False, False, lambda: r.jobs_for_evidence("e1")),
                 ("running", False, False, lambda: r.job_events("j1")), ("running", False, False, lambda: r.get_provenance("r1")),
                 ("running", False, False, lambda: r.raw_outputs_for_run("r1")),
                 ("running", False, False, lambda: r.record_worker_status("w1", N, {})),
                 ("running", False, False, lambda: r.latest_worker_statuses())]
        for st, active, expired, call in steps:
            state.update(state=st, active=active, expired=expired)
            try:
                call()
            except Exception:  # noqa: BLE001 - statements are what matters here
                pass
        return sql

    def test_every_emitted_statement_prepares_against_the_real_schema(self):
        statements = self.capture()
        skip = ("BEGIN", "COMMIT", "ROLLBACK")
        unique = sorted({s for s in statements if s not in skip})
        self.assertGreater(len(unique), 60, "capture looks incomplete")
        self.assertTrue(any("analysis_job_events" in u for u in unique) and any("run_raw_outputs" in u for u in unique))
        script = []
        for i, st in enumerate(unique):
            n = 0
            out = []
            for part in st.split("%s"):
                out.append(part)
                n += 1
                out.append(f"${n}")
            text = "".join(out[:-1])  # drop the trailing placeholder added after the last piece
            script.append(f"PREPARE s{i} AS {text};")
        db = self.pg.create_db()
        self.addCleanup(self.pg.drop_db, db)
        self.assertEqual(self.pg.migrate(db).returncode, 0)
        r = self.pg.psql(db, "\n".join(script))
        self.assertEqual(r.returncode, 0, f"{r.stderr}\n--- statements:\n" + "\n".join(unique))

    def test_prepare_check_detects_a_wrong_column(self):
        db = self.pg.create_db()
        self.addCleanup(self.pg.drop_db, db)
        self.assertEqual(self.pg.migrate(db).returncode, 0)
        r = self.pg.psql(db, "PREPARE bad AS SELECT no_such_column FROM custody_events WHERE evidence_id=$1;")
        self.assertNotEqual(r.returncode, 0)


# ---------------------------------------------------------------------------------------------------
# Part 2: real server + real driver
# ---------------------------------------------------------------------------------------------------
class PostgresContractTests(RepositoryContract, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not HAVE_PSYCOPG:
            skip_or_fail("psycopg is not installed (pip install -r requirements/postgres.txt); "
                         "PostgresRepository was NOT exercised")
        cls.pg = get_cluster()

    def make_repo(self):
        db = self.pg.create_db()
        self.addCleanup(self.pg.drop_db, db)
        r = self.pg.migrate(db)
        self.assertEqual(r.returncode, 0, r.stderr)
        return PostgresRepository(self.pg.dsn(db))

    def test_schema_gate_against_real_database(self):
        db = self.pg.create_db()
        self.addCleanup(self.pg.drop_db, db)
        with self.assertRaises(SchemaError):
            PostgresRepository(self.pg.dsn(db))  # not migrated yet


if __name__ == "__main__":
    unittest.main()
