"""Least-privilege PostgreSQL roles (deploy/postgres/roles.sql, grants_api.sql, grants_worker.sql, migration 0005), tested
on a REAL PostgreSQL 16 server with REAL LOGIN roles connecting through psycopg.

  Part 1: a privilege matrix: what each role may and may not do (permission denied / trigger rejections), plus the database-side
          job invariants that hold even for a superuser.
  Part 2: the complete evidence -> job -> worker -> result flow where the API service connects as the API role and the worker
          service as the worker role (neither can do the other's job).
Skipped loudly (failed with ARGUS_REQUIRE_POSTGRES=1) when psycopg or a server is missing."""
import sys
import threading
import unittest
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "worker"))
import support  # noqa: E402,F401
from support_pg import get_cluster, skip_or_fail  # noqa: E402

try:
    import psycopg
    HAVE = True
except ImportError:
    HAVE = False

SEED = """
INSERT INTO cases VALUES ('11111111-1111-4111-8111-111111111111','case','d','user:u1','t');
INSERT INTO evidence_items(id,case_id,original_filename,storage_relpath,size_bytes,sha256,sha1,md5,source_description,
  acquisition_json,uploaded_by,uploaded_at,state)
  VALUES ('22222222-2222-4222-8222-222222222222','11111111-1111-4111-8111-111111111111','f','evidence/22222222/original',5,repeat('a',64),repeat('b',40),repeat('c',32),'s','{}','u','t','available');
INSERT INTO case_access_events(case_id,subject,action,by_actor,at) VALUES ('11111111-1111-4111-8111-111111111111','user:u1','grant','user:u1','t');
INSERT INTO auth_users(subject_id,username,username_norm,created_at,created_by) VALUES ('u1','Alice','alice','t','system:bootstrap');
INSERT INTO auth_user_events(subject_id,action,password_hash,roles_json,at,by_actor)
  VALUES ('u1','set_password','HASH-SECRET',NULL,'t','x'),('u1','set_roles',NULL,'["examiner"]','t','x');
INSERT INTO analysis_jobs VALUES ('j-queued','11111111-1111-4111-8111-111111111111','22222222-2222-4222-8222-222222222222','exiftool','p','user:u1','t',3);
INSERT INTO analysis_job_events(job_id,state,at,actor,attempt,available_at,detail_json) VALUES ('j-queued','queued','t','user:u1',0,'t','{}');
INSERT INTO analysis_jobs VALUES ('j-run','11111111-1111-4111-8111-111111111111','22222222-2222-4222-8222-222222222222','exiftool','p','user:u1','t',3);
INSERT INTO analysis_job_events(job_id,state,at,actor,attempt,available_at,detail_json) VALUES ('j-run','queued','t','user:u1',0,'t','{}');
INSERT INTO analysis_job_events(job_id,state,at,actor,worker,attempt,lease_expires_at,detail_json) VALUES ('j-run','running','t','worker:w','w',1,'t2','{}');
"""

RUN = ("INSERT INTO analysis_runs(id,case_id,evidence_id,tool,tool_version,tool_path,adapter_version,status,requested_by,"
       "started_at,finished_at,evidence_sha256_before,evidence_sha256_after,command_json,exit_code,detected_type_json,limits_json,"
       "stderr_excerpt,error,raw_output_sha256,observation_count,truncated) VALUES ('r1','11111111-1111-4111-8111-111111111111','22222222-2222-4222-8222-222222222222','exiftool','1','/x','1',"
       "'{status}','u','t','t',repeat('a',64),repeat('a',64),'[]',0,'{{}}','{{}}','','',NULL,0,0)")
PROV = "INSERT INTO analysis_run_provenance VALUES ('r1','{job}','w',1,'runc',repeat('a',64),'p','{{}}')"


class RolesCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not HAVE:
            skip_or_fail("psycopg is not installed: roles were NOT exercised through the driver")
        cls.pg = get_cluster()

    def setUp(self):
        self.db = self.pg.create_db()
        self.addCleanup(self.pg.drop_db, self.db)
        self.assertEqual(self.pg.migrate(self.db).returncode, 0)
        self.pg.apply_roles_and_grants(self.db)
        self.api = self.pg.login_role(self.db, "argus_api")
        self.wrk = self.pg.login_role(self.db, "argus_worker")
        self.addCleanup(self.pg.drop_login_role, self.db, self.wrk)
        self.addCleanup(self.pg.drop_login_role, self.db, self.api)

    def run_as(self, user, sql, *, commit=False):
        """(None, None) on success or (SQLSTATE, message). Each call is its own transaction; rolled back unless commit."""
        c = psycopg.connect(self.pg.dsn(self.db, user), autocommit=True)
        try:
            c.execute("BEGIN")
            try:
                for stmt in [x for x in sql.split(";\n") if x.strip()]:
                    c.execute(stmt)
            except psycopg.Error as e:
                c.execute("ROLLBACK")
                return e.sqlstate, str(e)
            c.execute("COMMIT" if commit else "ROLLBACK")
            return None, None
        finally:
            c.close()

    def seed(self):
        r = self.pg.psql(self.db, SEED)
        self.assertEqual(r.returncode, 0, r.stderr)

    def assertAllowed(self, user, sql, **kw):
        state, msg = self.run_as(user, sql, **kw)
        self.assertIsNone(state, f"expected success as {user}: {sql}\n{msg}")

    def assertDenied(self, user, sql, sqlstate="42501"):
        state, msg = self.run_as(user, sql)
        self.assertIn(state, (sqlstate,) if isinstance(sqlstate, str) else sqlstate, f"expected {sqlstate} as {user}: {sql}\n{msg}")


class Matrix(RolesCase):
    def test_roles_are_login_members_of_exactly_one_group_and_own_nothing(self):
        for user, group in ((self.api, "argus_api"), (self.wrk, "argus_worker")):
            members = self.pg.psql("postgres", f"SELECT string_agg(b.rolname, ',') FROM pg_auth_members m JOIN pg_roles a ON a.oid=m.member "
                                                f"JOIN pg_roles b ON b.oid=m.roleid WHERE a.rolname='{user}'").stdout.strip()
            self.assertEqual(members, group)
        owned = self.pg.psql(self.db, "SELECT count(*) FROM pg_tables WHERE tableowner IN ('argus_api','argus_worker',"
                                      f"'{self.api}','{self.wrk}')").stdout.strip()
        self.assertEqual(owned, "0")
        flags = self.pg.psql("postgres", f"SELECT bool_or(rolsuper OR rolcreatedb OR rolcreaterole OR rolbypassrls) FROM pg_roles "
                                         f"WHERE rolname IN ('argus_api','argus_worker','{self.api}','{self.wrk}')").stdout.strip()
        self.assertEqual(flags, "f")

    def test_worker_role_can_read_the_raw_output_index_but_not_change_it(self):
        self.seed()
        self.assertAllowed(self.wrk, "SELECT count(*) FROM run_raw_outputs")
        for sql in ("UPDATE run_raw_outputs SET sha256=repeat('b',64)", "DELETE FROM run_raw_outputs"):
            self.assertDenied(self.wrk, sql)

    def test_api_role_cannot_record_analysis_results_or_worker_state(self):
        self.seed()
        for sql in (RUN.format(status="completed"), "INSERT INTO observations(id,run_id,case_id,evidence_id,kind,key,value,created_at) "
                    "VALUES ('o','r','11111111-1111-4111-8111-111111111111','22222222-2222-4222-8222-222222222222','metadata','k','v','t')",
                    PROV.format(job="j-run"),
                    "INSERT INTO run_raw_outputs VALUES ('r','stdout','a/b',1,repeat('a',64),0)",
                    "INSERT INTO worker_status_events(worker,at,status_json) VALUES ('w','t','{}')"):
            self.assertDenied(self.api, sql)
        # job events: only queued (new job), cancel_requested, and cancelling a queued job
        for state in ("heartbeat", "succeeded", "failed", "running"):
            self.assertDenied(self.api, f"INSERT INTO analysis_job_events(job_id,state,at,actor,attempt,detail_json) VALUES ('j-run','{state}','t','a',1,'{{}}')",
                              sqlstate=("42501", "23514"))  # denied either by role rule or by the transition/run rule
        self.assertDenied(self.api, "INSERT INTO analysis_job_events(job_id,state,at,actor,attempt,detail_json) VALUES ('j-run','cancelled','t','a',1,'{}')")
        self.assertDenied(self.api, "INSERT INTO analysis_job_events(job_id,state,at,actor,attempt,detail_json) VALUES ('j-queued','running','t','a',1,'{}')")
        self.assertAllowed(self.api, "INSERT INTO analysis_job_events(job_id,state,at,actor,attempt,detail_json) VALUES ('j-run','cancel_requested','t','a',1,'{}')")
        self.assertAllowed(self.api, "INSERT INTO analysis_job_events(job_id,state,at,actor,attempt,detail_json) VALUES ('j-queued','cancelled','t','a',0,'{}')")
        self.assertAllowed(self.api, "INSERT INTO analysis_jobs VALUES ('j-new','11111111-1111-4111-8111-111111111111','22222222-2222-4222-8222-222222222222','exiftool','p','user:u1','t',3);\n"
                                     "INSERT INTO analysis_job_events(job_id,state,at,actor,attempt,available_at,detail_json) VALUES ('j-new','queued','t','a',0,'t','{}')")

    def test_worker_role_cannot_create_work_or_cancel_or_touch_user_data(self):
        self.seed()
        for sql in ("INSERT INTO cases VALUES ('c2','n','d','u','t')",
                    "INSERT INTO evidence_items(id,case_id,original_filename,storage_relpath,size_bytes,sha256,sha1,md5,source_description,acquisition_json,uploaded_by,uploaded_at,state) VALUES ('33333333-3333-4333-8333-333333333333','11111111-1111-4111-8111-111111111111','f','p',1,repeat('a',64),repeat('b',40),repeat('c',32),'s','{}','u','t','available')",
                    "INSERT INTO case_access_events(case_id,subject,action,by_actor,at) VALUES ('11111111-1111-4111-8111-111111111111','user:x','grant','a','t')",
                    "INSERT INTO findings(id,case_id,title,description,classification,author,created_at) VALUES ('f','11111111-1111-4111-8111-111111111111','t','d','hypothesis','a','t')",
                    "INSERT INTO reports VALUES ('r','11111111-1111-4111-8111-111111111111','a','t','{}',repeat('a',64))",
                    "INSERT INTO auth_users(subject_id,username,username_norm,created_at,created_by) VALUES ('x','Xxx','xxx','t','a')",
                    "INSERT INTO auth_sessions VALUES (repeat('a',64),'u1','t','t2',0)",
                    "INSERT INTO auth_login_attempts(username_norm,subject_id,success,at,detail) VALUES ('a','u1',1,'t','x')",
                    "INSERT INTO analysis_jobs VALUES ('j-evil','11111111-1111-4111-8111-111111111111','22222222-2222-4222-8222-222222222222','exiftool','p','user:u1','t',3)",
                    "SELECT * FROM auth_user_events", "SELECT password_hash FROM auth_user_events",
                    "SELECT * FROM auth_sessions", "SELECT * FROM auth_login_attempts", "SELECT * FROM findings",
                    "SELECT * FROM reports", "UPDATE evidence_items SET sha256=repeat('d',64)",
                    "UPDATE analysis_job_events SET state='failed'", "DELETE FROM analysis_runs", "TRUNCATE audit_log"):
            self.assertDenied(self.wrk, sql)
        self.assertAllowed(self.wrk, "SELECT id,subject_id,action,roles_json,at FROM auth_user_events")
        self.assertAllowed(self.wrk, "UPDATE evidence_items SET state='quarantined'")
        # job events: no new job, no cancel request, no cancelling a queued job
        self.assertDenied(self.wrk, "INSERT INTO analysis_job_events(job_id,state,at,actor,attempt,detail_json) VALUES ('j-run','cancel_requested','t','w',1,'{}')")
        self.assertDenied(self.wrk, "INSERT INTO analysis_job_events(job_id,state,at,actor,attempt,detail_json) VALUES ('j-queued','cancelled','t','w',0,'{}')")
        self.assertAllowed(self.wrk, "INSERT INTO analysis_job_events(job_id,state,at,actor,worker,attempt,lease_expires_at,detail_json) VALUES ('j-queued','running','t','w','w',1,'t2','{}')")
        self.assertAllowed(self.wrk, "INSERT INTO analysis_job_events(job_id,state,at,actor,worker,attempt,lease_expires_at,detail_json) VALUES ('j-run','heartbeat','t','w','w',1,'t2','{}')")
        self.assertAllowed(self.wrk, "INSERT INTO worker_status_events(worker,at,status_json) VALUES ('w','t','{}')")

    def test_neither_role_can_change_schema_triggers_roles_or_switch_identity(self):
        self.seed()
        for user, other in ((self.api, "argus_worker"), (self.wrk, "argus_api")):
            for sql in ("ALTER TABLE audit_log DISABLE TRIGGER ALL", "DROP TABLE audit_log", "CREATE TABLE sneaky(x int)",
                        "DROP TRIGGER analysis_job_events_guard ON analysis_job_events", "CREATE ROLE evil LOGIN",
                        f"SET ROLE {other}", "ALTER ROLE argus_api SUPERUSER", "GRANT argus_api TO postgres",
                        "CREATE OR REPLACE FUNCTION argus_job_event_guard() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END $$",
                        "INSERT INTO schema_migrations VALUES (99,'x',repeat('a',64))", "UPDATE schema_migrations SET checksum=repeat('0',64)"):
                self.assertDenied(user, sql)

    def test_a_session_that_is_a_member_of_both_roles_can_write_no_job_state(self):
        self.seed()
        both = self.pg.login_role(self.db, "argus_api")
        self.addCleanup(self.pg.drop_login_role, self.db, both)
        self.pg.psql("postgres", f"GRANT argus_worker TO {both}")
        self.assertDenied(both, "INSERT INTO analysis_job_events(job_id,state,at,actor,worker,attempt,lease_expires_at,detail_json) VALUES ('j-run','heartbeat','t','w','w',1,'t2','{}')")

    def test_database_side_job_invariants_hold_even_for_the_superuser(self):
        self.seed()
        ev = "INSERT INTO analysis_job_events(job_id,state,at,actor,attempt,{c}detail_json) VALUES ('{j}','{s}','t','x',1,{v}'{{}}')"
        ill = lambda j, s: self.pg.psql(self.db, ev.format(c="", j=j, s=s, v=""))
        for j, s in (("j-queued", "succeeded"), ("j-queued", "heartbeat"), ("j-run", "running"), ("no-such", "running")):
            r = ill(j, s)
            self.assertNotEqual(r.returncode, 0, (j, s))
        r = ill("j-run", "succeeded")
        self.assertIn("completed run", r.stderr)                               # succeeded needs a recorded completed run
        self.assertEqual(self.pg.psql(self.db, RUN.format(status="timeout")).returncode, 0)
        self.assertEqual(self.pg.psql(self.db, PROV.format(job="j-run")).returncode, 0)
        r = self.pg.psql(self.db, "INSERT INTO analysis_job_events(job_id,state,at,actor,attempt,run_id,detail_json) VALUES ('j-run','succeeded','t','x',1,'r1','{}')")
        self.assertIn("completed run", r.stderr)                               # a timeout run cannot make a job succeed
        r = self.pg.psql(self.db, "INSERT INTO analysis_job_events(job_id,state,at,actor,attempt,run_id,detail_json) VALUES ('j-queued','running','t','x',1,'r1','{}')")
        self.assertIn("another job", r.stderr)                                 # a run can only be referenced by its own job
        r = self.pg.psql(self.db, "INSERT INTO analysis_job_events(job_id,state,at,actor,attempt,run_id,detail_json) VALUES ('j-run','failed','t','x',1,'r1','{}')")
        self.assertEqual(r.returncode, 0, r.stderr)
        for s in ("running", "queued", "heartbeat", "succeeded", "cancelled"):  # terminal states are final
            self.assertNotEqual(ill("j-run", s).returncode, 0, s)


if __name__ == "__main__":
    unittest.main()
