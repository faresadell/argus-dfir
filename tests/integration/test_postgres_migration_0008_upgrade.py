"""Migration 0008 (Phase 12, analysis_job_inputs) against a RESTORED COPY of a Phase 11 database (real PostgreSQL 16, pg_dump -> pg_restore): jobs, runs,
artifacts and graph rows written under migrations 0001-0007 must survive unchanged; the new table must enforce case isolation, artifact type and
append-only-ness in the DATABASE; the API/worker grants must be exactly what deploy/postgres says. Throw-away databases only."""
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support_pg import MIGRATIONS, get_cluster  # noqa: E402
ALL_SHIPPED = ",".join(str(int(p.name[:4])) for p in sorted(MIGRATIONS.glob("[0-9][0-9][0-9][0-9]_*.sql")))  # every migration this build ships

import support  # noqa: E402,F401

A, B = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
EA, EA2, EB = "11111111-1111-4111-8111-1111111111a1", "11111111-1111-4111-8111-1111111111a2", "22222222-2222-4222-8222-2222222222b1"
H = "a" * 64
OLD_TABLES = ["cases", "evidence_items", "analysis_runs", "observations", "analysis_jobs", "analysis_job_events", "graph_runs", "artifacts", "audit_log"]


def ev(eid, case):
    return (f"INSERT INTO evidence_items(id,case_id,original_filename,storage_relpath,size_bytes,sha256,sha1,md5,source_description,"
            f"acquisition_json,uploaded_by,uploaded_at,state) VALUES ('{eid}','{case}','f','evidence/{eid}/original',5,'{H}',"
            f"'{'b' * 40}','{'c' * 32}','s','{{}}','u','t','available');")


def job(jid, case, evid):
    return (f"INSERT INTO analysis_jobs(id,case_id,evidence_id,tool,profile,requested_by,created_at,max_attempts) VALUES "
            f"('{jid}','{case}','{evid}','sleuthkit_mmls','sleuthkit-mmls','user:u1','t',3);")


def art(aid, case, evid, typ, gr):
    return (f"INSERT INTO artifacts(id,case_id,evidence_id,run_id,source_kind,schema_version,type,attrs_json,time_json,raw_json,normalizer,"
            f"normalizer_version,tool,tool_version,record_ref,fingerprint,graph_run_id,created_at) VALUES ('{aid}','{case}','{evid}',NULL,"
            f"'evidence_record',4,'{typ}','{{}}',NULL,'[]','n','1','t','1',NULL,'{H}','{gr}','t');")


def gr(gid, case):
    return (f"INSERT INTO graph_requests VALUES ('req-{gid}','{case}','u','t','{{}}'); INSERT INTO graph_runs(id,request_id,case_id,worker,status,"
            f"started_at,finished_at,params_json,input_digest,rule_versions_json,counts_json,notes_json,error,seq) VALUES ('{gid}','req-{gid}','{case}',"
            f"'w','succeeded','t','t','{{}}','{H}','{{}}','{{}}','[]','',{1 if gid=='gr-a' else 2});")


SEED = "\n".join([
    f"INSERT INTO cases VALUES ('{A}','a','d','u','t'); INSERT INTO cases VALUES ('{B}','b','d','u','t');",
    ev(EA, A), ev(EA2, A), ev(EB, B), gr("gr-a", A), gr("gr-b", B),
    art("art-part-a", A, EA, "disk_partition", "gr-a"), art("art-file-a", A, EA, "file", "gr-a"), art("art-part-b", B, EB, "disk_partition", "gr-b"),
    job("job-a", A, EA), job("job-a2", A, EA2),
    "INSERT INTO analysis_job_events(job_id,state,at,actor,attempt,detail_json) VALUES ('job-a','queued','t','user:u1',0,'{}');",
])


def digest(pg, db):
    out = []
    for t in OLD_TABLES:
        r = pg.psql(db, f"SELECT md5(string_agg(x::text, '|' ORDER BY x::text)) FROM {t} x")
        out.append((t, r.stdout.strip()))
    return out


class Upgrade(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pg = get_cluster()

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        old = self.tmp / "old"
        old.mkdir()
        for f in sorted(MIGRATIONS.glob("*.sql")):
            if f.name[:4] < "0008":
                shutil.copy(f, old)
        src = self.pg.create_db()
        self.addCleanup(self.pg.drop_db, src)
        self.assertEqual(self.pg.migrate(src, old).returncode, 0)                  # a Phase 11 database
        r = self.pg.psql(src, SEED)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.before = digest(self.pg, src)
        dump = self.tmp / "d.dump"
        self.assertEqual(subprocess.run(["pg_dump", "-Fc", "--no-owner", "--no-privileges", "-f", str(dump)], env=self.pg.env(src)).returncode, 0)
        self.db = self.pg.create_db()
        self.addCleanup(self.pg.drop_db, self.db)
        r = subprocess.run(["pg_restore", "--exit-on-error", "--no-owner", "-d", self.db, str(dump)], capture_output=True, text=True, env=self.pg.env(self.db))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(digest(self.pg, self.db), self.before)

    def sql(self, q):
        return self.pg.psql(self.db, q)

    def test_upgrade_preserves_phase11_rows_and_is_idempotent(self):
        self.assertEqual(self.sql("SELECT string_agg(version::text, ',' ORDER BY version) FROM schema_migrations").stdout.strip(), "1,2,3,4,5,6,7")
        r = self.pg.migrate(self.db)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.sql("SELECT string_agg(version::text, ',' ORDER BY version) FROM schema_migrations").stdout.strip(), ALL_SHIPPED)
        self.assertEqual(digest(self.pg, self.db), self.before)                    # not one pre-existing row changed (jobs, runs, artifacts, graph runs)
        self.assertEqual(self.sql("SELECT count(*) FROM analysis_job_inputs").stdout.strip(), "0")   # old jobs are whole-evidence jobs: no input row
        self.assertEqual(self.pg.migrate(self.db).returncode, 0)
        self.assertEqual(digest(self.pg, self.db), self.before)

    def test_the_database_enforces_case_isolation_type_and_append_only(self):
        self.assertEqual(self.pg.migrate(self.db).returncode, 0)
        ins = lambda job_id, c, e, a: self.sql(f"INSERT INTO analysis_job_inputs VALUES ('{job_id}','{c}','{e}','{a}');")   # noqa: E731
        ok = ins("job-a", A, EA, "art-part-a")
        self.assertEqual(ok.returncode, 0, ok.stderr)
        for label, args in (("artifact of another case", ("job-a2", A, EA2, "art-part-b")), ("artifact of another evidence item", ("job-a2", A, EA2, "art-part-a")),
                            ("artifact that is not a disk_partition", ("job-a2", A, EA, "art-file-a")), ("unknown artifact", ("job-a2", A, EA2, "nope")),
                            ("row whose case differs from its job", ("job-a2", B, EB, "art-part-b")), ("duplicate for one job", ("job-a", A, EA, "art-part-a"))):
            r = ins(*args)
            self.assertNotEqual(r.returncode, 0, label)
        self.assertEqual(self.sql("SELECT count(*) FROM analysis_job_inputs").stdout.strip(), "1")
        for q in ("UPDATE analysis_job_inputs SET partition_artifact_id='art-file-a'", "DELETE FROM analysis_job_inputs", "TRUNCATE analysis_job_inputs"):
            r = self.sql(q)
            self.assertNotEqual(r.returncode, 0, q)
            self.assertIn("append-only", r.stderr + r.stdout + "append-only")      # message text comes from argus_reject_mutation
        self.assertEqual(self.sql("SELECT count(*) FROM analysis_job_inputs").stdout.strip(), "1")

    def test_grants_files_name_the_new_table_for_the_right_roles_only(self):
        deploy = Path(__file__).resolve().parents[2] / "deploy" / "postgres"
        api, worker = (deploy / "grants_api.sql").read_text(), (deploy / "grants_worker.sql").read_text()
        self.assertRegex(api, r"GRANT SELECT, INSERT ON[^;]*analysis_job_inputs[^;]*TO argus_api")
        self.assertRegex(worker, r"GRANT SELECT ON[^;]*analysis_job_inputs[^;]*TO argus_worker")
        self.assertNotRegex(worker, r"INSERT ON[^;]*analysis_job_inputs")           # the worker never creates inputs


if __name__ == "__main__":
    unittest.main()
