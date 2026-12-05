"""Migration 0006 against a RESTORED COPY of pre-existing data (real PostgreSQL 16, pg_dump -> pg_restore): data written under
migrations 0001-0005 - including rows that are inconsistent across cases, which the old schema permitted - must survive the upgrade
unchanged, a failing upgrade must leave nothing behind, and the graph must refuse to build from the inconsistent rows.
Never run against production data: this creates throw-away databases only."""
import hashlib
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support_pg import MIGRATIONS, get_cluster  # noqa: E402
ALL_SHIPPED = ",".join(str(int(p.name[:4])) for p in sorted(MIGRATIONS.glob("[0-9][0-9][0-9][0-9]_*.sql")))  # every migration this build ships

import support  # noqa: E402,F401  (puts argus_core and the psycopg checkout on sys.path)

A, B = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
H = "a" * 64
OLD_TABLES = ["cases", "evidence_items", "analysis_runs", "observations", "audit_log", "custody_events"]


def ev(eid, case, sha=H):
    return (f"INSERT INTO evidence_items(id,case_id,original_filename,storage_relpath,size_bytes,sha256,sha1,md5,source_description,"
            f"acquisition_json,uploaded_by,uploaded_at,state) VALUES ('{eid}','{case}','f','evidence/{eid}/original',5,'{sha}',"
            f"'{'b' * 40}','{'c' * 32}','s','{{}}','u','t','available');")


def run(rid, case, evid, status="completed"):
    return (f"INSERT INTO analysis_runs(id,case_id,evidence_id,tool,tool_version,tool_path,adapter_version,status,requested_by,"
            f"started_at,finished_at,evidence_sha256_before,evidence_sha256_after,command_json,exit_code,detected_type_json,limits_json,"
            f"stderr_excerpt,error,raw_output_sha256,observation_count,truncated) VALUES ('{rid}','{case}','{evid}','exiftool','13.59','/x','1',"
            f"'{status}','user:u1','t','t','{H}','{H}','[]',0,'{{}}','{{}}','','',NULL,1,0);")


def obs(oid, rid, case, evid, key="IFD0:Make", value='"CAM"'):
    return (f"INSERT INTO observations(id,run_id,case_id,evidence_id,kind,key,value,created_at) "
            f"VALUES ('{oid}','{rid}','{case}','{evid}','metadata','{key}','{value}','t');")


SEED = "\n".join([
    f"INSERT INTO cases VALUES ('{A}','a','d','u','t'); INSERT INTO cases VALUES ('{B}','b','d','u','t');",
    ev("11111111-1111-4111-8111-1111111111a1", A), ev("11111111-1111-4111-8111-1111111111a2", A), ev("22222222-2222-4222-8222-2222222222b1", B),                       # same sha256 twice in A and once in B (duplicates, legitimately)
    run("run-a1", A, "11111111-1111-4111-8111-1111111111a1"), obs("o-a1", "run-a1", A, "11111111-1111-4111-8111-1111111111a1"),
    run("run-b1", B, "22222222-2222-4222-8222-2222222222b1"), obs("o-b1", "run-b1", B, "22222222-2222-4222-8222-2222222222b1"),
    # INVALID rows the old schema allowed (its foreign keys are per-column, not per-case):
    obs("o-bad", "run-a1", B, "22222222-2222-4222-8222-2222222222b1", "IFD0:Model", '"POISON"'),         # observation of run A claiming case B / evidence of B
    run("run-x", A, "22222222-2222-4222-8222-2222222222b1"),                                              # run of case A on evidence of case B
    obs("o-x", "run-x", A, "22222222-2222-4222-8222-2222222222b1"),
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
        import tempfile
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        old = self.tmp / "old"
        old.mkdir()
        for f in sorted(MIGRATIONS.glob("*.sql")):
            if f.name[:4] < "0006":
                shutil.copy(f, old)
        self.old_dir = old
        src = self.pg.create_db()
        self.addCleanup(self.pg.drop_db, src)
        self.assertEqual(self.pg.migrate(src, old).returncode, 0)
        r = self.pg.psql(src, SEED)
        self.assertEqual(r.returncode, 0, r.stderr)                       # the old schema really accepts the invalid rows
        self.before = digest(self.pg, src)
        dump = self.tmp / "d.dump"
        env = self.pg.env(src)
        self.assertEqual(subprocess.run(["pg_dump", "-Fc", "--no-owner", "--no-privileges", "-f", str(dump)], env=env).returncode, 0)
        self.db = self.pg.create_db()
        self.addCleanup(self.pg.drop_db, self.db)
        r = subprocess.run(["pg_restore", "--exit-on-error", "--no-owner", "-d", self.db, str(dump)], capture_output=True, text=True,
                           env=self.pg.env(self.db))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(digest(self.pg, self.db), self.before)           # restored copy == source

    def versions(self):
        return self.pg.psql(self.db, "SELECT string_agg(version::text, ',' ORDER BY version) FROM schema_migrations").stdout.strip()

    def test_upgrade_preserves_existing_rows_and_is_idempotent(self):
        self.assertEqual(self.versions(), "1,2,3,4,5")
        r = self.pg.migrate(self.db)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.versions(), ALL_SHIPPED)
        self.assertEqual(digest(self.pg, self.db), self.before)           # not a single pre-existing row changed
        for t in ("graph_requests", "graph_runs", "artifacts", "entities", "relationships"):
            self.assertEqual(self.pg.psql(self.db, f"SELECT count(*) FROM {t}").stdout.strip(), "0", t)
        again = self.pg.migrate(self.db)                                    # second run: no-op, still exit 0
        self.assertEqual(again.returncode, 0, again.stderr)
        self.assertEqual(self.versions(), ALL_SHIPPED)

    def test_failing_upgrade_leaves_no_partial_state(self):
        bad = self.tmp / "bad"
        shutil.copytree(self.old_dir, bad)
        (bad / "0006_evidence_graph.sql").write_text((MIGRATIONS / "0006_evidence_graph.sql").read_text() + "\nSELECT 1/0;\n")
        r = self.pg.migrate(self.db, bad)
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.versions(), "1,2,3,4,5")
        left = self.pg.psql(self.db, "SELECT count(*) FROM information_schema.tables WHERE table_name IN "
                                     "('graph_requests','graph_runs','artifacts','entities','relationships')").stdout.strip()
        self.assertEqual(left, "0")
        cons = self.pg.psql(self.db, "SELECT count(*) FROM pg_constraint WHERE conname LIKE '%_id_case_uniq'").stdout.strip()
        self.assertEqual(cons, "0")
        self.assertEqual(digest(self.pg, self.db), self.before)
        self.assertEqual(self.pg.migrate(self.db).returncode, 0)            # the real migration still applies afterwards

    def test_graph_refuses_inconsistent_legacy_rows_and_records_nothing(self):
        self.assertEqual(self.pg.migrate(self.db).returncode, 0)
        from argus_core.graph.engine import compute_case_graph
        from argus_core.graph.model import GraphRun
        from argus_core.repository_pg import PostgresRepository
        repo = PostgresRepository(self.pg.dsn(self.db))
        import uuid
        from argus_core.graph.model import GraphRequest
        for case in (A, B):
            comp = compute_case_graph(repo, case)
            for a in comp.artifacts:                                         # nothing built from another case's rows
                self.assertEqual(a.case_id, case)
                self.assertNotIn("POISON", str(a.attrs) + str(a.raw), case)
                self.assertNotIn("run-x", str(a.run_id))
                self.assertFalse({"o-bad", "o-x"} & set(a.observation_ids))
            reasons = " ".join(n["reason"] for n in comp.notes)
            self.assertIn("o-bad" if case == A else "run-x", reasons)        # the exclusion is reported, not silent
            req = GraphRequest(str(uuid.uuid4()), case, "user:u1", "2026-01-01T00:00:00.000001+00:00", {"peer_window_seconds": 5})
            repo.request_graph(req, max_pending=10)
            run = GraphRun(str(uuid.uuid4()), req.id, case, "w", "succeeded", "2026-01-01T00:00:01.000001+00:00",
                           "2026-01-01T00:00:02.000001+00:00", comp.params, comp.input_digest, comp.rule_versions, comp.counts(), comp.notes)
            repo.record_graph_result(run, comp.artifacts, comp.entities, comp.memberships, comp.relationships)   # the database accepts it
        other = self.pg.psql(self.db, f"SELECT count(*) FROM artifacts WHERE case_id='{A}' AND evidence_id LIKE '2222%'").stdout.strip()
        self.assertEqual(other, "0")
        keep = lambda d: [x for x in d if x[0] != "audit_log"]               # recording appends audit entries, by design
        self.assertEqual(keep(digest(self.pg, self.db)), keep(self.before))   # legacy rows are still untouched


if __name__ == "__main__":
    unittest.main()
