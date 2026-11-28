"""Least-privilege roles for the agent/tool ENGINE tables on a REAL PostgreSQL 16 server, driven with the real `psql` client.

Why psql and not psycopg: psycopg is not installable in every environment (here PyPI is blocked), and test_postgres_roles.py (driver path)
is then SKIPPED. These tests need only the server binaries and the psql client, so the privilege model is still exercised for real:
the real migrations, the real roles.sql / grants_*.sql, a temporary database, and `SET ROLE argus_api | argus_worker | <observer>`
(a superuser session assumes the role, so the role's own privileges and every trigger apply exactly as for a login member).
The read-only observer role is created by the test itself (no such role ships): SELECT only.
Skipped loudly (failed with ARGUS_REQUIRE_POSTGRES=1) when no server is available. Nothing here is mocked."""
import sys
import unittest
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import support  # noqa: E402,F401
from support_pg import get_cluster, skip_or_fail  # noqa: E402

CASE = "11111111-1111-4111-8111-111111111111"
SEED = f"INSERT INTO cases VALUES ('{CASE}','case','d','user:u1','t');"
REQ = f"INSERT INTO engine_requests(id,case_id,requested_by,requested_at,status,params_json) VALUES ('r1','{CASE}','user:u1','t','queued','{{}}')"
TASK = (f"INSERT INTO engine_tasks(id,request_id,case_id,node,capability,spec_json,state,max_attempts,timeout_s,created_at,updated_at) "
        f"VALUES ('t1','r1','{CASE}','n','evidence.describe','{{}}','queued',1,30,'t','t')")
EVENT = ("INSERT INTO engine_task_events(task_id,seq,at,actor,event,details_json,prev_hash,entry_hash) "
         "VALUES ('t1',{seq},'t','a','{ev}','{{}}',repeat('0',64),repeat('{h}',64))")
EXPLAIN_DENIED = "permission denied"


class EngineRoles(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            cls.pg = get_cluster()
        except unittest.SkipTest:
            raise
        except Exception as e:  # noqa: BLE001
            skip_or_fail(f"no PostgreSQL server: {e}")

    def setUp(self):
        self.db = self.pg.create_db()
        self.addCleanup(self.pg.drop_db, self.db)
        self.assertEqual(self.pg.migrate(self.db).returncode, 0)
        self.pg.apply_roles_and_grants(self.db)
        self.obs = f"argus_t_obs_{uuid.uuid4().hex[:8]}"
        r = self.pg.psql(self.db, f"CREATE ROLE {self.obs} NOLOGIN; "
                                  f"GRANT SELECT ON engine_requests, engine_tasks, engine_task_events, analysis_jobs, analysis_job_events TO {self.obs};")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.addCleanup(self._drop_obs)
        self.sql(None, SEED)

    def _drop_obs(self):
        self.pg.psql(self.db, f"DROP OWNED BY {self.obs}; DROP ROLE IF EXISTS {self.obs}")

    # -- helpers ------------------------------------------------------------------------------------------------------------------------
    def sql(self, role, stmt):
        """Commits. Returns the CompletedProcess (returncode 0 = every statement succeeded as `role`)."""
        return self.pg.psql(self.db, stmt, role=role)

    def ok(self, role, stmt):
        r = self.sql(role, stmt)
        self.assertEqual(r.returncode, 0, f"expected success as {role}: {stmt}\n{r.stderr}")
        return r.stdout.strip()

    def would_succeed(self, role, stmt):
        r = self.sql(role, f"BEGIN; {stmt}; ROLLBACK;")
        self.assertEqual(r.returncode, 0, f"expected success as {role}: {stmt}\n{r.stderr}")

    def denied(self, role, stmt, text=EXPLAIN_DENIED):
        r = self.sql(role, f"BEGIN; {stmt}; ROLLBACK;")
        self.assertNotEqual(r.returncode, 0, f"expected rejection as {role}: {stmt}")
        self.assertIn(text, r.stderr, f"wrong rejection reason as {role}: {stmt}\n{r.stderr}")

    def value(self, q):
        return self.ok(None, q)

    def submit(self):
        self.ok("argus_api", f"{REQ}; {TASK}; " + EVENT.format(seq=1, ev="task.queued", h="1"))

    # -- API / submitter ----------------------------------------------------------------------------------------------------------------
    def test_api_role_submits_and_may_only_set_the_cancel_flag(self):
        self.submit()
        self.assertEqual(self.value("SELECT status||','||(SELECT state FROM engine_tasks) FROM engine_requests"), "queued,queued")
        self.ok("argus_api", "UPDATE engine_requests SET cancel_requested=1 WHERE id='r1'")
        for stmt in ("UPDATE engine_requests SET status='running' WHERE id='r1'",
                     "UPDATE engine_requests SET lease_owner='x' WHERE id='r1'",
                     "UPDATE engine_requests SET result_json='{}' WHERE id='r1'",
                     "UPDATE engine_tasks SET state='validated' WHERE id='t1'",
                     "UPDATE engine_tasks SET result_json='{}' WHERE id='t1'",
                     "UPDATE engine_task_events SET event='x' WHERE task_id='t1'",
                     "DELETE FROM engine_task_events", "DELETE FROM engine_tasks", "DELETE FROM engine_requests",
                     "TRUNCATE engine_task_events"):
            self.denied("argus_api", stmt)

    # -- worker / runner ----------------------------------------------------------------------------------------------------------------
    def test_worker_role_runs_tasks_but_cannot_create_work_or_cancel(self):
        self.submit()
        for stmt in (REQ.replace("'r1'", "'r2'"), TASK.replace("'t1'", "'t2'").replace("'n'", "'m'"),
                     "UPDATE engine_requests SET cancel_requested=1 WHERE id='r1'",
                     "UPDATE engine_requests SET params_json='{\"x\":1}' WHERE id='r1'",
                     "UPDATE engine_tasks SET spec_json='{\"x\":1}' WHERE id='t1'",
                     "UPDATE engine_task_events SET event='x' WHERE task_id='t1'", "DELETE FROM engine_task_events",
                     "DELETE FROM engine_tasks", "DELETE FROM engine_requests", "TRUNCATE engine_task_events",
                     "UPDATE audit_log SET actor='x'", "DELETE FROM audit_log"):
            self.denied("argus_worker", stmt)
        # lease the request, walk the task along the legal path, appending events
        self.ok("argus_worker", "UPDATE engine_requests SET status='running', lease_owner='runner-1', lease_expires_at='t9' WHERE id='r1'")
        for i, (a, b) in enumerate((("queued", "validated"), ("validated", "assigned"), ("assigned", "running"), ("running", "completed")), start=2):
            self.ok("argus_worker", f"UPDATE engine_tasks SET state='{b}', updated_at='t{i}' WHERE id='t1' AND state='{a}'; "
                    + EVENT.format(seq=i, ev=f"task.{b}", h=str(i)))
        self.ok("argus_worker", "UPDATE engine_requests SET status='completed', finished_at='t9' WHERE id='r1'")
        self.assertEqual(self.value("SELECT state FROM engine_tasks"), "completed")
        self.assertEqual(self.value("SELECT count(*) FROM engine_task_events"), "5")

    def test_illegal_transitions_and_terminal_changes_are_rejected_by_the_database(self):
        self.submit()
        self.denied("argus_worker", "UPDATE engine_tasks SET state='running' WHERE id='t1'", "illegal engine task transition")   # queued -> running
        self.denied("argus_worker", "UPDATE engine_tasks SET state='completed' WHERE id='t1'", "illegal engine task transition")
        self.denied(None, "UPDATE engine_tasks SET state='running' WHERE id='t1'", "illegal engine task transition")              # superuser too
        self.denied(None, "UPDATE engine_tasks SET max_attempts=2 WHERE id='t1'", "definition is immutable")
        self.ok("argus_worker", "UPDATE engine_tasks SET state='cancelled' WHERE id='t1'")
        for role in ("argus_worker", None):                                       # terminal: nothing moves it, not even a superuser
            self.denied(role, "UPDATE engine_tasks SET state='queued' WHERE id='t1'", "terminal")
            self.denied(role, "UPDATE engine_tasks SET error_code='x' WHERE id='t1'", "terminal")
            self.denied(role, "DELETE FROM engine_tasks WHERE id='t1'", "permission denied" if role else "append-only")
        self.ok("argus_worker", "UPDATE engine_requests SET status='cancelled', finished_at='t' WHERE id='r1'")
        self.denied(None, "UPDATE engine_requests SET status='running' WHERE id='r1'", "terminal")
        self.denied(None, "UPDATE engine_task_events SET event='x'", "append-only")

    def test_state_change_and_event_are_one_transaction(self):
        self.submit()
        r = self.sql("argus_worker", "BEGIN; UPDATE engine_tasks SET state='validated' WHERE id='t1'; "
                     + EVENT.format(seq=2, ev="task.validated", h="2") + "; ROLLBACK;")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.value("SELECT state FROM engine_tasks"), "queued")
        self.assertEqual(self.value("SELECT count(*) FROM engine_task_events"), "1")
        # a failing statement inside the transaction (duplicate event seq) leaves no half-applied state change
        r = self.sql("argus_worker", "BEGIN; UPDATE engine_tasks SET state='validated' WHERE id='t1'; "
                     + EVENT.format(seq=1, ev="dup", h="3") + "; COMMIT;")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.value("SELECT state FROM engine_tasks"), "queued")

    # -- observer, isolation, queue interplay ---------------------------------------------------------------------------------------------
    def test_read_only_observer_reads_everything_and_changes_nothing(self):
        self.submit()
        for q in ("SELECT count(*) FROM engine_requests", "SELECT count(*) FROM engine_tasks", "SELECT count(*) FROM engine_task_events",
                  "SELECT count(*) FROM analysis_jobs"):
            self.would_succeed(self.obs, q)
        for stmt in (REQ.replace("'r1'", "'r2'"), "UPDATE engine_requests SET cancel_requested=1", "UPDATE engine_tasks SET state='cancelled'",
                     EVENT.format(seq=9, ev="x", h="4"), "DELETE FROM engine_task_events", "TRUNCATE engine_tasks",
                     "SELECT * FROM auth_users", "SELECT * FROM audit_log"):
            self.denied(self.obs, stmt)

    def test_roles_cannot_reach_each_others_privileges_or_the_schema(self):
        self.submit()
        for role in ("argus_api", "argus_worker"):
            for stmt in ("ALTER TABLE engine_tasks DISABLE TRIGGER engine_tasks_guard", "DROP TRIGGER engine_tasks_guard ON engine_tasks",
                         "DROP TABLE engine_tasks", "CREATE TABLE evil(x int)"):
                r = self.sql(role, f"BEGIN; {stmt}; ROLLBACK;")
                self.assertNotEqual(r.returncode, 0, f"{role} must not run: {stmt}")
        # (a SET ROLE inside a superuser-driven psql session proves nothing, so membership is checked directly)
        self.assertEqual(self.value("SELECT pg_has_role('argus_api','argus_worker','member') OR pg_has_role('argus_worker','argus_api','member')"), "f")

    def test_api_enqueued_analysis_job_is_claimable_by_the_worker_only(self):
        """The worker-backed engine tool relies on exactly this split: API role enqueues, worker role claims/leases."""
        ev = "22222222-2222-4222-8222-222222222222"
        self.sql(None, f"INSERT INTO evidence_items(id,case_id,original_filename,storage_relpath,size_bytes,sha256,sha1,md5,source_description,"
                       f"acquisition_json,uploaded_by,uploaded_at,state) VALUES ('{ev}','{CASE}','f','p',5,repeat('a',64),repeat('b',40),repeat('c',32),'s','{{}}','u','t','available')")
        job = f"INSERT INTO analysis_jobs VALUES ('j1','{CASE}','{ev}','qpdf','p','user:u1','t',3); " \
              "INSERT INTO analysis_job_events(job_id,state,at,actor,attempt,available_at,detail_json) VALUES ('j1','queued','t','user:u1',0,'t','{}')"
        self.denied("argus_worker", job)
        self.ok("argus_api", job)
        claim = ("INSERT INTO analysis_job_events(job_id,state,at,actor,worker,attempt,lease_expires_at,detail_json) "
                 "VALUES ('j1','running','t','worker:w','w',1,'t2','{}')")
        self.denied("argus_api", claim, "may not record job state running")          # database-side rule (migration 0005), not just a grant
        self.ok("argus_worker", claim)
        self.assertEqual(self.value("SELECT state FROM analysis_job_events WHERE job_id='j1' ORDER BY id DESC LIMIT 1"), "running")

    def test_fairness_claim_query_and_lease_release_work_for_the_worker_role_on_postgres(self):
        """The exact SQL shapes of EngineRepositoryMixin.claim_engine_request (fairness ORDER BY) and release_engine_lease, as the worker role."""
        c2 = "33333333-3333-4333-8333-333333333333"
        self.sql(None, f"INSERT INTO cases VALUES ('{c2}','c2','d','user:u1','t');")
        ins = "INSERT INTO engine_requests(id,case_id,requested_by,requested_at,status,params_json) VALUES ('{id}','{c}','user:u1','{t}','queued','{{}}')"
        self.ok("argus_api", "; ".join([ins.format(id="a1", c=CASE, t="t1"), ins.format(id="a2", c=CASE, t="t2"), ins.format(id="b1", c=c2, t="t3")]))
        pick = ("SELECT id FROM engine_requests WHERE status IN ('queued','running') AND (lease_owner IS NULL OR lease_expires_at<'t5') "
                "ORDER BY (SELECT COUNT(*) FROM engine_requests q WHERE q.case_id=engine_requests.case_id AND q.status='running' AND q.lease_owner IS NOT NULL "
                "AND q.lease_expires_at>='t5'), requested_at, id LIMIT 1")
        self.assertEqual(self.ok("argus_worker", pick), "a1")
        self.ok("argus_worker", "UPDATE engine_requests SET status='running', lease_owner='r1', lease_expires_at='t9' WHERE id='a1'")
        self.assertEqual(self.ok("argus_worker", pick), "b1")                       # case 1 holds a lease: case 2 goes first
        self.ok("argus_worker", "UPDATE engine_requests SET lease_owner=NULL, lease_expires_at=NULL WHERE id='a1' AND lease_owner='r1' AND status='running'")
        self.assertEqual(self.ok("argus_worker", pick), "a1")                       # released: claimable at once again

if __name__ == "__main__":
    unittest.main()
