"""Verifies migrations/postgres/*.sql and deploy/postgres/grants.sql against a REAL PostgreSQL server,
driven through psql. See tests/support_pg.py for how the server is obtained (or why tests are skipped)."""
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support_pg import MIGRATIONS, get_cluster  # noqa: E402

CASE = "11111111-1111-4111-8111-111111111111"
EV = "22222222-2222-4222-8222-222222222222"
EV2 = "33333333-3333-4333-8333-333333333333"
H = "a" * 64
Z = "0" * 64
H1, H2, H3 = "1" * 64, "2" * 64, "3" * 64

SEED_CASE = f"INSERT INTO cases VALUES ('{CASE}','c','d','tester','t');"


def evidence_sql(eid=EV, parent=None, rel=None, extra_cols="", extra_vals=""):
    rel = rel or f"evidence/{eid}/original"
    return (f"INSERT INTO evidence_items(id,case_id,original_filename,storage_relpath,size_bytes,sha256,sha1,md5,"
            f"source_description,acquisition_json,uploaded_by,uploaded_at,state{extra_cols}) VALUES "
            f"('{eid}','{CASE}','f','{rel}',5,'{H}','{'b' * 40}','{'c' * 32}','s','{{}}','u','t','available'{extra_vals});")


def custody_sql(seq, prev, h, eid=EV):
    return f"INSERT INTO custody_events VALUES ('{eid}',{seq},'t','a','uploaded','{{}}','{prev}','{h}');"


def audit_sql(seq, prev, h):
    return f"INSERT INTO audit_log VALUES ({seq},'t','a','x','case','{CASE}','{{}}','{prev}','{h}');"


CHECK_SQL = (f"INSERT INTO integrity_checks(evidence_id,algo,expected,computed,result,context,actor,at,detail) "
             f"VALUES ('{EV}','sha256','{H}','{H}','match','manual','a','t','');")


class PgBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pg = get_cluster()  # SkipTest (explicit reason) or AssertionError if required but unavailable

    def setUp(self):
        self.db = self.pg.create_db()
        self.addCleanup(self.pg.drop_db, self.db)
        r = self.pg.migrate(self.db)
        self.assertEqual(r.returncode, 0, r.stderr)

    def run_sql(self, sql, role=None):
        return self.pg.psql(self.db, sql, role=role)

    def ok(self, sql, role=None):
        r = self.run_sql(sql, role)
        self.assertEqual(r.returncode, 0, f"expected success\nSQL: {sql}\nSTDERR: {r.stderr}")
        return r.stdout

    def rejected(self, sql, fragment, role=None):
        r = self.run_sql(sql, role)
        self.assertNotEqual(r.returncode, 0, f"expected failure\nSQL: {sql}\nSTDOUT: {r.stdout}")
        self.assertIn(fragment, r.stderr, f"SQL: {sql}\nSTDERR: {r.stderr}")

    def seed(self):
        self.ok(SEED_CASE + evidence_sql() + custody_sql(1, Z, H1) + audit_sql(1, Z, H1) + CHECK_SQL)


AUTH_TABLES = ("auth_users", "auth_user_events", "auth_sessions", "auth_session_revocations", "auth_login_attempts")
JOB_TABLES = ("analysis_jobs", "analysis_job_events", "analysis_run_provenance", "run_raw_outputs",
              "worker_status_events", "analysis_job_inputs")
GRAPH_TABLES = ("graph_requests", "graph_runs", "artifacts", "artifact_sources", "entities", "entity_artifacts", "relationships",
                "relationship_support")
ENGINE_TABLES = ("engine_requests", "engine_tasks", "engine_task_events")
CASE_TABLES = ("case_events",)  # migration 0011
LICENSE_TABLES = ("license_installs",)  # migration 0012
INCIDENT_TABLES = ("incidents", "incident_events", "incident_tasks", "incident_task_events")  # migration 0013
RETENTION_TABLES = ("legal_holds", "disposal_requests", "disposal_events", "evidence_disposals")  # migration 0014
HUNT_TABLES = ("ioc_sets", "hunts", "hunt_events", "hunt_runs")  # migration 0015
FLEET_TABLES = ("endpoint_enrollment_tokens", "endpoint_token_revocations", "endpoints", "endpoint_revocations", "collection_jobs",
                "collection_job_events")  # migration 0016 (append-only); endpoint_status is the one mutable table
IDENTITY_TABLES = ("auth_mfa_events", "auth_mfa_uses", "auth_external_identities", "auth_external_identity_revocations", "oidc_auth_requests",
                   "oidc_auth_request_uses")  # migration 0017 (append-only)
PHASE3_TABLES = ("case_access_events", "analysis_runs", "observations", "findings", "finding_observations",
                 "finding_reviews", "reports")


class MigrationRunnerTests(PgBase):
    def test_applied_once_checksum_recorded_and_rerun_is_noop(self):
        out = self.ok("SELECT version, name, checksum FROM schema_migrations")
        sha = shutil.which("sha256sum") and __import__("subprocess").run(
            ["sha256sum", str(MIGRATIONS / "0001_initial.sql")], capture_output=True, text=True).stdout.split()[0]
        expected = []
        for f in sorted(MIGRATIONS.glob("[0-9][0-9][0-9][0-9]_*.sql")):
            digest = __import__("hashlib").sha256(f.read_bytes()).hexdigest()
            expected.append(f"{int(f.name[:4])}|{f.name}|{digest}")
        self.assertEqual(out.strip().splitlines(), expected)
        self.assertEqual(len(expected), 17)
        r = self.pg.migrate(self.db)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("skip   0001_initial.sql", r.stdout)
        self.assertIn("skip   0002_analysis_workflow.sql", r.stdout)
        self.assertIn("skip   0003_authentication.sql", r.stdout)
        self.assertIn("skip   0004_analysis_jobs.sql", r.stdout)
        self.assertIn("skip   0005_job_event_guards.sql", r.stdout)
        self.assertIn("skip   0006_evidence_graph.sql", r.stdout)
        self.assertIn("skip   0007_graph_relationship_support.sql", r.stdout)
        self.assertIn("skip   0008_analysis_job_inputs.sql", r.stdout)
        self.assertIn("skip   0009_raw_output_crosscheck_stream.sql", r.stdout)
        self.assertIn("skip   0010_engine.sql", r.stdout)
        self.assertIn("skip   0011_case_lifecycle.sql", r.stdout)
        self.assertIn("skip   0012_licensing.sql", r.stdout)
        self.assertIn("skip   0013_incident_response.sql", r.stdout)
        self.assertIn("skip   0014_retention.sql", r.stdout)
        self.assertIn("skip   0015_threat_hunting.sql", r.stdout)
        self.assertIn("skip   0016_endpoints.sql", r.stdout)
        self.assertEqual(self.ok("SELECT count(*) FROM schema_migrations").strip(), "17")

    def test_modified_applied_migration_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            m = Path(d) / "m"
            shutil.copytree(MIGRATIONS, m)
            db2 = self.pg.create_db()
            self.addCleanup(self.pg.drop_db, db2)
            self.assertEqual(self.pg.migrate(db2, m).returncode, 0)
            with open(m / "0001_initial.sql", "a") as f:
                f.write("\n-- tampered after apply\n")
            r = self.pg.migrate(db2, m)
            self.assertEqual(r.returncode, 3)
            self.assertIn("was modified after it was applied", r.stderr)

    def test_failing_migration_rolls_back_and_stops(self):
        with tempfile.TemporaryDirectory() as d:
            m = Path(d)
            (m / "0001_a.sql").write_text("CREATE TABLE ok_a (x int);\n")
            (m / "0002_b.sql").write_text("CREATE TABLE half_b (x int);\nSELECT 1/0;\n")
            (m / "0003_c.sql").write_text("CREATE TABLE never_c (x int);\n")
            db2 = self.pg.create_db()
            self.addCleanup(self.pg.drop_db, db2)
            r = self.pg.migrate(db2, m)
            self.assertNotEqual(r.returncode, 0)
            tables = self.pg.psql(db2, "SELECT string_agg(tablename, ',' ORDER BY tablename) "
                                       "FROM pg_tables WHERE schemaname='public'").stdout.strip()
            self.assertEqual(tables, "ok_a,schema_migrations")  # half_b rolled back, never_c never ran
            versions = self.pg.psql(db2, "SELECT string_agg(version::text, ',') FROM schema_migrations").stdout.strip()
            self.assertEqual(versions, "1")

    def test_empty_migrations_directory_is_an_error(self):
        with tempfile.TemporaryDirectory() as d:
            db2 = self.pg.create_db()
            self.addCleanup(self.pg.drop_db, db2)
            r = self.pg.migrate(db2, Path(d))
            self.assertEqual(r.returncode, 4)


class SchemaObjectsTests(PgBase):
    def test_tables_triggers_and_indexes_exist(self):
        tables = set(self.ok("SELECT tablename FROM pg_tables WHERE schemaname='public'").split())
        self.assertEqual(tables, {"cases", "evidence_items", "integrity_checks", "custody_events", "audit_log",
                                  "schema_migrations"} | set(PHASE3_TABLES) | set(AUTH_TABLES) | set(JOB_TABLES) | set(GRAPH_TABLES) | set(ENGINE_TABLES) | set(CASE_TABLES) | set(LICENSE_TABLES) | set(INCIDENT_TABLES) | set(RETENTION_TABLES) | set(HUNT_TABLES) | set(FLEET_TABLES) | set(IDENTITY_TABLES) | {"endpoint_status"})
        triggers = set(self.ok("SELECT tgname FROM pg_trigger WHERE NOT tgisinternal").split())
        for t in ("custody_events_append_only", "custody_events_no_truncate", "audit_log_append_only",
                  "audit_log_no_truncate", "integrity_checks_append_only", "integrity_checks_no_truncate",
                  "evidence_items_no_delete", "evidence_items_no_truncate", "evidence_items_update_guard",
                  "custody_events_link_guard", "audit_log_link_guard", "case_events_append_only", "case_events_no_truncate",
                  "license_installs_append_only", "license_installs_no_truncate") + tuple(
                      f"{t}_{k}" for t in INCIDENT_TABLES + RETENTION_TABLES + HUNT_TABLES + FLEET_TABLES + IDENTITY_TABLES for k in ("append_only", "no_truncate")):
            self.assertIn(t, triggers)
        indexes = set(self.ok("SELECT indexname FROM pg_indexes WHERE schemaname='public'").split())
        for i in ("evidence_items_case_idx", "evidence_items_sha256_idx", "integrity_checks_evidence_idx",
                  "audit_log_object_idx", "case_events_case"):
            self.assertIn(i, indexes)


class ConstraintTests(PgBase):
    def test_value_constraints(self):
        self.ok(SEED_CASE)
        bad = [
            ("bad uuid", evidence_sql(eid="not-a-uuid"), "violates check constraint"),
            ("bad sha256", evidence_sql().replace(H, "zz"), "violates check constraint"),
            ("negative size", evidence_sql().replace(",5,'", ",-1,'"), "violates check constraint"),
            ("bad state", evidence_sql().replace("'available'", "'deleted'"), "violates check constraint"),
            ("empty case name", f"INSERT INTO cases VALUES ('{EV2}','  ','d','u','t');", "violates check constraint"),
        ]
        for label, sql, frag in bad:
            r = self.run_sql(sql)
            self.assertNotEqual(r.returncode, 0, label)
            self.assertIn(frag, r.stderr, label)

    def test_foreign_keys(self):
        self.rejected(evidence_sql(), "foreign key")  # case missing
        self.ok(SEED_CASE)
        self.rejected(custody_sql(1, Z, H1), "foreign key")  # evidence missing

    def test_derived_evidence_lineage_is_all_or_nothing(self):
        self.ok(SEED_CASE + evidence_sql())
        self.rejected(evidence_sql(eid=EV2, extra_cols=",parent_evidence_id", extra_vals=f",'{EV}'"),
                      "violates check constraint")
        self.ok(evidence_sql(eid=EV2, extra_cols=",parent_evidence_id,derivation_kind,derivation_job_id,derived_path",
                             extra_vals=f",'{EV}','archive_member','job-1','a/b.txt'"))

    def test_integrity_check_enums(self):
        self.ok(SEED_CASE + evidence_sql())
        self.rejected(CHECK_SQL.replace("'match'", "'maybe'"), "violates check constraint")
        self.rejected(CHECK_SQL.replace("'manual'", "'whenever'"), "violates check constraint")


class AppendOnlyTests(PgBase):
    def test_incident_tables_are_append_only(self):
        self.ok(SEED_CASE)
        case = self.ok("SELECT id FROM cases LIMIT 1").strip()
        self.ok(f"INSERT INTO incidents VALUES ('i1','{case}','t','malware','','high','p1',NULL,'u','t');"
                "INSERT INTO incident_events(incident_id,kind,payload_json,actor,at) VALUES ('i1','update','{}','u','t');"
                "INSERT INTO incident_tasks VALUES ('k1','i1',NULL,NULL,'t','contain','contain','endpoint.isolate',1,'','','u','t');"
                "INSERT INTO incident_task_events(task_id,kind,payload_json,actor,at) VALUES ('k1','approved','{}','u','t');")
        for t in ("incidents", "incident_events", "incident_tasks", "incident_task_events"):
            self.rejected(f"DELETE FROM {t}", "append-only")
            self.rejected(f"TRUNCATE {t} CASCADE", "append-only")
        self.rejected("UPDATE incident_task_events SET kind='rejected'", "append-only")
        self.rejected("UPDATE incidents SET severity='low'", "append-only")
        self.rejected("INSERT INTO incident_task_events(task_id,kind,payload_json,actor,at) VALUES ('k1','self_approved','{}','u','t')",
                      "violates check constraint")
        self.rejected("INSERT INTO incident_events(incident_id,kind,payload_json,actor,at) VALUES ('i1','update','not json','u','t')", "json")

    def test_retention_tables_are_append_only(self):
        self.ok(SEED_CASE + evidence_sql())
        case = self.ok("SELECT id FROM cases LIMIT 1").strip()
        self.ok(f"INSERT INTO legal_holds(case_id,action,reason,actor,at) VALUES ('{case}','place','litigation','admin','t');"
                f"INSERT INTO disposal_requests VALUES ('d1','{case}','retention elapsed','{{}}','admin','t');"
                "INSERT INTO disposal_events(request_id,kind,detail_json,actor,at) VALUES ('d1','approved','{}','admin2','t');"
                f"INSERT INTO evidence_disposals VALUES ('{EV}','{case}','d1','{H}',5,'admin','t');")
        for t in ("legal_holds", "disposal_requests", "disposal_events", "evidence_disposals"):
            self.rejected(f"DELETE FROM {t}", "append-only")
            self.rejected(f"TRUNCATE {t} CASCADE", "append-only")
        self.rejected("UPDATE legal_holds SET action='release'", "append-only")
        self.rejected("UPDATE evidence_disposals SET sha256=sha256", "append-only")
        self.rejected(f"INSERT INTO legal_holds(case_id,action,reason,actor,at) VALUES ('{case}','lift','x','admin','t')", "violates check constraint")
        self.rejected(f"INSERT INTO legal_holds(case_id,action,reason,actor,at) VALUES ('{case}','place','  ','admin','t')", "violates check constraint")
        self.rejected("INSERT INTO disposal_events(request_id,kind,detail_json,actor,at) VALUES ('d1','self_approved','{}','a','t')",
                      "violates check constraint")

    def test_hunt_tables_are_append_only(self):
        self.ok(SEED_CASE)
        case = self.ok("SELECT id FROM cases LIMIT 1").strip()
        self.ok(f"INSERT INTO ioc_sets VALUES ('s1','{case}','feed','csv','{H}','[]','[]','u','t');"
                f"INSERT INTO hunts VALUES ('h1','{case}','Sudo','library','','{{}}','[]','u','t');"
                "INSERT INTO hunt_events(hunt_id,kind,payload_json,actor,at) VALUES ('h1','note','{}','u','t');"
                f"INSERT INTO hunt_runs VALUES ('r1','h1','{case}','no_data',0,0,'{{}}','u','t');")
        for t in HUNT_TABLES:
            self.rejected(f"DELETE FROM {t}", "append-only")
            self.rejected(f"TRUNCATE {t} CASCADE", "append-only")
        self.rejected("UPDATE hunt_runs SET status='matches'", "append-only")
        self.rejected("UPDATE hunts SET title='x'", "append-only")
        self.rejected(f"INSERT INTO hunt_runs VALUES ('r2','h1','{case}','clean',0,0,'{{}}','u','t')", "violates check constraint")
        self.rejected(f"INSERT INTO hunts VALUES ('h2','{case}','x','shell','','{{}}','[]','u','t')", "violates check constraint")
        self.rejected(f"INSERT INTO ioc_sets VALUES ('s2','{case}','feed','csv','nothex','[]','[]','u','t')", "violates check constraint")

    def test_fleet_tables_are_append_only_and_single_use(self):
        self.ok(SEED_CASE)
        case = self.ok("SELECT id FROM cases LIMIT 1").strip()
        self.ok(f"INSERT INTO endpoint_enrollment_tokens VALUES ('t1','{H}','web','admin','t','t2');"
                f"INSERT INTO endpoint_enrollment_tokens VALUES ('t2','{'b' * 64}','web','admin','t','t2');"
                "INSERT INTO endpoint_token_revocations VALUES ('t2','admin','t');"
                f"INSERT INTO endpoints VALUES ('e1','t1','{'c' * 64}','web1','linux','x86_64','1.0','t');"
                "INSERT INTO endpoint_status VALUES ('e1','t','1.0','{}');"
                "UPDATE endpoint_status SET last_seen='t3' WHERE endpoint_id='e1';"
                f"INSERT INTO collection_jobs VALUES ('j1','{case}','e1','linux_auth_logs','1','{H}','why',0,'u','t','t2','{{}}','sig');"
                "INSERT INTO collection_job_events(job_id,kind,detail_json,actor,at) VALUES ('j1','delivered','{}','endpoint:e1','t');"
                "INSERT INTO endpoint_revocations VALUES ('e1','rebuilt','admin','t');")
        for t in FLEET_TABLES:
            self.rejected(f"DELETE FROM {t}", "append-only")
            self.rejected(f"TRUNCATE {t} CASCADE", "append-only")
        self.rejected("UPDATE endpoints SET credential_sha256=credential_sha256", "append-only")
        self.rejected("UPDATE collection_job_events SET kind='completed'", "append-only")
        self.rejected(f"INSERT INTO endpoints VALUES ('e2','t1','{'d' * 64}','web2','linux','x86_64','1.0','t')", "duplicate key")   # one token, one endpoint
        self.rejected(f"INSERT INTO endpoints VALUES ('e3','t2','{'e' * 64}','w','bsd','x86_64','1.0','t')", "violates check constraint")
        self.rejected("INSERT INTO collection_job_events(job_id,kind,detail_json,actor,at) VALUES ('j1','executed','{}','x','t')",
                      "violates check constraint")
        self.rejected(f"INSERT INTO endpoint_enrollment_tokens VALUES ('t3','plaintext-token','x','a','t','t2')", "violates check constraint")

    def test_identity_tables_are_append_only_and_single_use(self):
        u = "s-mfa-1"
        self.ok(f"INSERT INTO auth_users(subject_id,username,username_norm,created_at,created_by) VALUES ('{u}','mfa1','mfa1','t','admin');"
                f"INSERT INTO auth_mfa_events(subject_id,action,secret_enc,at,by_actor) VALUES ('{u}','enroll','v1:abc','t','user:{u}');"
                f"INSERT INTO auth_mfa_events(subject_id,action,recovery_json,at,by_actor) VALUES ('{u}','activate','[]','t','user:{u}');"
                f"INSERT INTO auth_mfa_uses(subject_id,kind,ref,at) VALUES ('{u}','totp','100','t');"
                f"INSERT INTO auth_external_identities VALUES ('x1','{u}','https://idp','sub1','admin','t');"
                "INSERT INTO auth_external_identity_revocations VALUES ('x1','admin','t');"
                f"INSERT INTO oidc_auth_requests VALUES ('{'a' * 64}','{'n' * 32}','{'v' * 64}','t','t2');"
                f"INSERT INTO oidc_auth_request_uses VALUES ('{'a' * 64}','t');")
        for t in IDENTITY_TABLES:
            self.rejected(f"DELETE FROM {t}", "append-only")
            self.rejected(f"TRUNCATE {t} CASCADE", "append-only")
        self.rejected("UPDATE auth_mfa_events SET action='reset'", "append-only")
        self.rejected(f"INSERT INTO auth_mfa_uses(subject_id,kind,ref,at) VALUES ('{u}','totp','100','t')", "duplicate key")  # a step once
        self.rejected(f"INSERT INTO oidc_auth_request_uses VALUES ('{'a' * 64}','t')", "duplicate key")                    # a state once
        self.rejected(f"INSERT INTO auth_mfa_events(subject_id,action,secret_enc,at,by_actor) VALUES ('{u}','enroll','PLAINSECRET','t','x')",
                      "violates check constraint")                                                                         # never plaintext
        self.rejected(f"INSERT INTO auth_mfa_events(subject_id,action,at,by_actor) VALUES ('{u}','enroll','t','x')", "violates check constraint")
        self.rejected(f"INSERT INTO oidc_auth_requests VALUES ('raw-state','{'n' * 32}','{'v' * 64}','t','t2')", "violates check constraint")

    def test_license_installs_are_append_only(self):
        self.ok("INSERT INTO license_installs(license_id,document,document_sha256,installed_by,installed_at) "
                f"VALUES ('L-1','{{}}','{'a' * 64}','admin','2027-01-01T00:00:00+00:00');")
        self.rejected("UPDATE license_installs SET license_id='L-2'", "append-only")
        self.rejected("DELETE FROM license_installs", "append-only")
        self.rejected("TRUNCATE license_installs", "append-only")
        self.rejected(f"INSERT INTO license_installs(license_id,document,document_sha256,installed_by,installed_at) "
                      f"VALUES ('L-3','{{}}','not-a-hash','admin','t');", "violates check constraint")

    def test_update_delete_truncate_rejected_even_for_superuser(self):
        self.seed()
        for table, update in (("custody_events", "SET actor='x'"), ("audit_log", "SET actor='x'"),
                              ("integrity_checks", "SET result='mismatch'")):
            self.rejected(f"UPDATE {table} {update}", "append-only")
            self.rejected(f"DELETE FROM {table}", "append-only")
            self.rejected(f"TRUNCATE {table}", "append-only")
        self.rejected("DELETE FROM evidence_items", "append-only")
        self.rejected("TRUNCATE evidence_items CASCADE", "append-only")

    def test_known_limitation_owner_can_disable_triggers(self):
        """Documented weakness, asserted so nobody mistakes triggers for protection against the owner."""
        self.seed()
        self.ok("ALTER TABLE custody_events DISABLE TRIGGER custody_events_append_only;"
                "UPDATE custody_events SET actor='forged';")
        self.assertEqual(self.ok("SELECT actor FROM custody_events").strip(), "forged")
        # ...which is why the app role must not own the tables and anchors must exist off-database.


class EvidenceGuardTests(PgBase):
    def test_immutable_columns(self):
        self.seed()
        for assign in (f"sha256='{'d' * 64}'", "size_bytes=6", "original_filename='other'",
                       "uploaded_by='someone-else'", "storage_relpath='evidence/x/original'",
                       "acquisition_json='{\"a\":1}'", "uploaded_at='later'", f"case_id='{CASE}', md5='{'e' * 32}'"):
            self.rejected(f"UPDATE evidence_items SET {assign}", "immutable column change rejected")

    def test_quarantine_is_one_way(self):
        self.seed()
        self.ok("UPDATE evidence_items SET state='quarantined'")
        self.rejected("UPDATE evidence_items SET state='available'", "quarantine is sticky")
        self.ok("UPDATE evidence_items SET state='quarantined'")  # idempotent no-op is fine
        self.assertEqual(self.ok("SELECT state FROM evidence_items").strip(), "quarantined")

    def test_noop_update_of_other_columns_allowed(self):
        self.seed()
        self.ok(f"UPDATE evidence_items SET sha256='{H}'")


class ChainLinkageTests(PgBase):
    def test_custody_chain_must_be_contiguous_and_linked(self):
        self.ok(SEED_CASE + evidence_sql())
        self.rejected(custody_sql(2, Z, H1), "linkage violation")        # must start at 1
        self.rejected(custody_sql(1, H1, H1), "linkage violation")       # first entry must link to genesis
        self.ok(custody_sql(1, Z, H1))
        self.rejected(custody_sql(1, Z, H2), "linkage violation")        # fork at seq 1 (PK is the 2nd defence)
        self.rejected(custody_sql(2, Z, H2), "linkage violation")        # wrong prev_hash
        self.rejected(custody_sql(3, H1, H2), "linkage violation")       # gap
        self.ok(custody_sql(2, H1, H2))
        self.ok(custody_sql(3, H2, H3))
        self.assertEqual(self.ok("SELECT count(*) FROM custody_events").strip(), "3")

    def test_chains_are_independent_per_evidence(self):
        self.ok(SEED_CASE + evidence_sql() + evidence_sql(eid=EV2))
        self.ok(custody_sql(1, Z, H1, EV) + custody_sql(1, Z, H2, EV2))

    def test_audit_chain_must_be_contiguous_and_linked(self):
        self.rejected(audit_sql(2, Z, H1), "linkage violation")
        self.ok(audit_sql(1, Z, H1))
        self.rejected(audit_sql(2, Z, H2), "linkage violation")
        self.ok(audit_sql(2, H1, H2))

    def test_hash_format_enforced(self):
        self.ok(SEED_CASE + evidence_sql())
        self.rejected(custody_sql(1, Z, "short"), "violates check constraint")


class LeastPrivilegeTests(PgBase):
    ROLE = "argus_app_t"

    def setUp(self):
        super().setUp()
        self.pg.apply_roles_and_grants(self.db)
        self.ROLE = self.pg.login_role(self.db, "argus_api")      # the API role: the former single "app role"
        self.addCleanup(self.pg.drop_login_role, self.db, self.ROLE)

    def test_app_role_can_do_exactly_what_the_service_needs(self):
        a = self.ROLE
        self.ok(SEED_CASE, role=a)
        self.ok(evidence_sql() + custody_sql(1, Z, H1) + audit_sql(1, Z, H1), role=a)
        self.ok(CHECK_SQL, role=a)  # identity column insert needs no extra sequence grant
        self.ok("UPDATE evidence_items SET state='quarantined'", role=a)
        self.assertEqual(self.ok("SELECT count(*) FROM custody_events", role=a).strip(), "1")
        self.ok("SELECT version FROM schema_migrations", role=a)

    def test_app_role_cannot_rewrite_history_or_the_schema(self):
        self.seed()
        a = self.ROLE
        for sql in (f"UPDATE evidence_items SET sha256='{'d' * 64}'", "UPDATE evidence_items SET size_bytes=1",
                    "UPDATE custody_events SET actor='x'", "UPDATE audit_log SET actor='x'",
                    "UPDATE integrity_checks SET result='mismatch'", "DELETE FROM evidence_items",
                    "DELETE FROM custody_events", "DELETE FROM audit_log", "TRUNCATE custody_events",
                    "TRUNCATE audit_log", "TRUNCATE evidence_items CASCADE",
                    "INSERT INTO schema_migrations VALUES (99,'x','" + H + "')",
                    "UPDATE schema_migrations SET checksum='" + Z + "'",
                    "DELETE FROM schema_migrations"):
            self.rejected(sql, "permission denied", role=a)
        for sql, frag in (("ALTER TABLE custody_events DISABLE TRIGGER ALL", "must be owner"),
                          ("DROP TABLE audit_log", "must be owner"),
                          ("DROP TRIGGER custody_events_append_only ON custody_events", "must be owner"),
                          ("CREATE TABLE sneaky (x int)", "permission denied")):
            self.rejected(sql, frag, role=a)

    def test_app_role_still_subject_to_triggers(self):
        self.seed()
        self.ok("UPDATE evidence_items SET state='quarantined'", role=self.ROLE)
        self.rejected("UPDATE evidence_items SET state='available'", "quarantine is sticky", role=self.ROLE)
        self.rejected(custody_sql(5, H1, H2), "linkage violation", role=self.ROLE)


P3_SEED = (SEED_CASE + evidence_sql() + """
INSERT INTO case_access_events(case_id,subject,action,by_actor,at)
  SELECT id,'user:u1','grant','user:u1','t' FROM cases;
INSERT INTO analysis_runs(id,case_id,evidence_id,tool,tool_version,tool_path,adapter_version,status,requested_by,
  started_at,finished_at,evidence_sha256_before,evidence_sha256_after,command_json,exit_code,detected_type_json,
  limits_json,stderr_excerpt,error,raw_output_sha256,observation_count,truncated)
  SELECT 'r1',case_id,id,'exiftool','13.59','/x','1','completed','user:u1','t','t',sha256,sha256,'[]',0,'{}','{}','','',
         NULL,1,0 FROM evidence_items;
INSERT INTO observations(id,run_id,case_id,evidence_id,kind,key,value,created_at)
  SELECT 'o1','r1',case_id,id,'metadata','File:FileType','"JPEG"','t' FROM evidence_items;
INSERT INTO findings(id,case_id,title,description,classification,author,created_at)
  SELECT 'f1',case_id,'t','d','observation','user:u1','t' FROM evidence_items;
INSERT INTO finding_observations(finding_id,observation_id) VALUES ('f1','o1');
INSERT INTO finding_reviews(finding_id,reviewer,decision,comment,at) VALUES ('f1','user:u2','confirmed','','t');
INSERT INTO reports(id,case_id,generated_by,generated_at,content_json,content_sha256)
  SELECT 'rp1',case_id,'user:u1','t','{}',repeat('a',64) FROM evidence_items;
""")


UPD = {"case_access_events": "subject", "analysis_runs": "tool", "observations": "key", "findings": "title",
       "finding_observations": "finding_id", "finding_reviews": "reviewer", "reports": "generated_by"}


class Phase3SchemaTests(PgBase):
    def test_new_tables_are_append_only_even_for_the_owner(self):
        self.ok(P3_SEED)
        for t in PHASE3_TABLES:
            self.rejected(f"UPDATE {t} SET {UPD[t]}={UPD[t]}", "append-only", None)
            self.rejected(f"DELETE FROM {t}", "append-only", None)
            self.rejected(f"TRUNCATE {t} CASCADE", "append-only", None)

    def test_value_constraints(self):
        self.ok(P3_SEED)
        self.rejected("INSERT INTO findings(id,case_id,title,description,classification,author,created_at) "
                      "SELECT 'f2',id,'t','d','conclusion','a','t' FROM cases", "violates check constraint")
        self.rejected("INSERT INTO finding_reviews(finding_id,reviewer,decision,comment,at) "
                      "VALUES ('f1','x','maybe','','t')", "violates check constraint")
        self.rejected("INSERT INTO case_access_events(case_id,subject,action,by_actor,at) "
                      "SELECT id,'s','steal','a','t' FROM cases", "violates check constraint")
        self.rejected("INSERT INTO observations(id,run_id,case_id,evidence_id,kind,key,value,created_at) "
                      "VALUES ('o9','nope','x','y','k','k','v','t')", "violates foreign key")

    def test_app_role_may_only_select_and_insert_the_new_tables(self):
        self.pg.apply_roles_and_grants(self.db)
        role = self.pg.login_role(self.db, "argus_api")
        self.addCleanup(self.pg.drop_login_role, self.db, role)
        self.ok(P3_SEED)  # seeded by the administrator: the API role cannot record analysis results (see the next test)
        self.ok(SEED_FINDING_BY_API, role=role)   # identity columns work without separate sequence grants
        for t in PHASE3_TABLES:
            self.ok(f"SELECT count(*) FROM {t}", role=role)
            self.rejected(f"UPDATE {t} SET {UPD[t]}={UPD[t]}", "permission denied", role)
            self.rejected(f"DELETE FROM {t}", "permission denied", role)
            self.rejected(f"TRUNCATE {t}", "permission denied", role)


SEED_FINDING_BY_API = ("INSERT INTO findings(id,case_id,title,description,classification,author,created_at) "
                       "SELECT 'f2',case_id,'t','d','hypothesis','user:u1','t' FROM evidence_items;")

AUTH_SEED = (SEED_CASE + """
INSERT INTO auth_users(subject_id,username,username_norm,created_at,created_by) VALUES ('s1','Alice','alice','t','system:bootstrap');
INSERT INTO auth_user_events(subject_id,action,password_hash,roles_json,at,by_actor)
  VALUES ('s1','set_password','argon2id$v=1$m=64,t=1,p=1$AAAA$AAAA',NULL,'t','x'),('s1','set_roles',NULL,'["examiner"]','t','x');
INSERT INTO auth_sessions(token_hash,subject_id,issued_at,expires_at,event_watermark) VALUES (repeat('a',64),'s1','t','t2',2);
INSERT INTO auth_session_revocations(token_hash,at,reason) VALUES (repeat('a',64),'t','logout');
INSERT INTO auth_login_attempts(username_norm,subject_id,success,at,detail) VALUES ('alice','s1',1,'t','ok');
""")
AUTH_UPD = {"auth_users": "username", "auth_user_events": "action", "auth_sessions": "subject_id",
            "auth_session_revocations": "reason", "auth_login_attempts": "detail"}


class AuthSchemaTests(PgBase):
    def test_auth_tables_are_append_only_even_for_the_owner(self):
        self.ok(AUTH_SEED)
        for t in AUTH_TABLES:
            self.rejected(f"UPDATE {t} SET {AUTH_UPD[t]}={AUTH_UPD[t]}", "append-only", None)
            self.rejected(f"DELETE FROM {t}", "append-only", None)
            self.rejected(f"TRUNCATE {t} CASCADE", "append-only", None)

    def test_value_constraints(self):
        self.ok(AUTH_SEED)
        for sql in ("INSERT INTO auth_user_events(subject_id,action,at,by_actor) VALUES ('s1','set_password','t','x')",
                    "INSERT INTO auth_user_events(subject_id,action,at,by_actor) VALUES ('s1','set_roles','t','x')",
                    "INSERT INTO auth_user_events(subject_id,action,roles_json,at,by_actor) VALUES ('s1','promote','[]','t','x')",
                    "INSERT INTO auth_users(subject_id,username,username_norm,created_at,created_by) VALUES ('s2','AL','al','t','x')",
                    "INSERT INTO auth_users(subject_id,username,username_norm,created_at,created_by) VALUES ('s3','ALICE','alice','t','x')",
                    "INSERT INTO auth_sessions(token_hash,subject_id,issued_at,expires_at,event_watermark) VALUES ('short','s1','t','t',0)",
                    "INSERT INTO auth_sessions(token_hash,subject_id,issued_at,expires_at,event_watermark) VALUES (repeat('b',64),'nobody','t','t',0)"):
            self.rejected(sql, "violates")

    def test_app_role_may_only_select_and_insert_auth_tables(self):
        self.pg.apply_roles_and_grants(self.db)
        role = self.pg.login_role(self.db, "argus_api")
        self.addCleanup(self.pg.drop_login_role, self.db, role)
        self.ok(AUTH_SEED, role=role)
        for t in AUTH_TABLES:
            self.ok(f"SELECT count(*) FROM {t}", role=role)
            self.rejected(f"UPDATE {t} SET {AUTH_UPD[t]}={AUTH_UPD[t]}", "permission denied", role)
            self.rejected(f"DELETE FROM {t}", "permission denied", role)
            self.rejected(f"TRUNCATE {t}", "permission denied", role)


if __name__ == "__main__":
    unittest.main()
