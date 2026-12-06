"""Migration 0009 (Phase 13, run_raw_outputs.stream also allows `stdout_crosscheck`) against a RESTORED COPY of a Phase 12 database (real PostgreSQL 16,
pg_dump -> pg_restore): every row written under migrations 0001-0008 (runs, raw-output rows, observations, graph rows) must survive unchanged; only the
allowed set of stream names grows; the table stays append-only. Also the SQLite mirror: a database created by a Phase 12 build is upgraded in place.
Throw-away databases only."""
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support_pg import MIGRATIONS, get_cluster  # noqa: E402
ALL_SHIPPED = ",".join(str(int(p.name[:4])) for p in sorted(MIGRATIONS.glob("[0-9][0-9][0-9][0-9]_*.sql")))  # every migration this build ships

import support  # noqa: E402,F401
import test_postgres_migration_0008_upgrade as m8  # noqa: E402

H = "a" * 64
RUN = ("INSERT INTO analysis_runs(id,case_id,evidence_id,tool,tool_version,tool_path,adapter_version,status,requested_by,started_at,finished_at,"
       f"evidence_sha256_before,evidence_sha256_after,command_json,exit_code,detected_type_json,limits_json,stderr_excerpt,error,raw_output_sha256,"
       f"observation_count,truncated) VALUES ('run-p12','{m8.A}','{m8.EA}','sleuthkit','4.14.0','/x','2','completed','user:u1','t','t','{H}','{H}','[]',0,"
       f"'{{}}','{{}}','','',NULL,0,0);")
RAW = ("INSERT INTO run_raw_outputs VALUES ('run-p12','stdout','run-p12/stdout.bin',10,'" + H + "',0);"
       "INSERT INTO run_raw_outputs VALUES ('run-p12','stderr','run-p12/stderr.bin',0,'" + H + "',0);")
TABLES = m8.OLD_TABLES + ["run_raw_outputs"]


def digest(pg, db):
    return [(t, pg.psql(db, f"SELECT md5(string_agg(x::text, '|' ORDER BY x::text)) FROM {t} x").stdout.strip()) for t in TABLES]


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
            if f.name[:4] < "0009":
                shutil.copy(f, old)
        src = self.pg.create_db()
        self.addCleanup(self.pg.drop_db, src)
        self.assertEqual(self.pg.migrate(src, old).returncode, 0)                      # a Phase 12 database
        r = self.pg.psql(src, m8.SEED + RUN + RAW)
        self.assertEqual(r.returncode, 0, r.stderr)
        r = self.pg.psql(src, "INSERT INTO run_raw_outputs VALUES ('run-p12','stdout_crosscheck','x/y.bin',1,'" + H + "',0);")
        self.assertNotEqual(r.returncode, 0)                                            # the Phase 12 schema really refuses the new stream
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

    def versions(self):
        return self.sql("SELECT string_agg(version::text, ',' ORDER BY version) FROM schema_migrations").stdout.strip()

    def test_upgrade_preserves_rows_widens_only_the_stream_set_and_is_idempotent(self):
        self.assertEqual(self.versions(), "1,2,3,4,5,6,7,8")
        r = self.pg.migrate(self.db)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.versions(), ALL_SHIPPED)
        self.assertEqual(digest(self.pg, self.db), self.before)                         # not one pre-existing row changed
        self.assertEqual(self.sql("INSERT INTO run_raw_outputs VALUES ('run-p12','stdout_crosscheck','run-p12/stdout_crosscheck.bin',3,'" + H + "',0);").returncode, 0)
        for bad in ("stdout2", "STDOUT", "stdout_crosscheck ", "", "stdin"):
            r = self.sql(f"INSERT INTO run_raw_outputs VALUES ('run-p12','{bad}','run-p12/z.bin',3,'{H}',0);")
            self.assertNotEqual(r.returncode, 0, repr(bad))
        self.assertNotEqual(self.sql("INSERT INTO run_raw_outputs VALUES ('run-p12','stdout_crosscheck','../x',3,'" + H + "',0);").returncode, 0)   # other CHECKs intact
        self.assertEqual(self.pg.migrate(self.db).returncode, 0)
        self.assertEqual(self.versions(), ALL_SHIPPED)
        self.assertEqual(self.sql("SELECT count(*) FROM run_raw_outputs").stdout.strip(), "3")

    def test_the_table_stays_append_only(self):
        self.assertEqual(self.pg.migrate(self.db).returncode, 0)
        for q in ("UPDATE run_raw_outputs SET size_bytes=1", "DELETE FROM run_raw_outputs", "TRUNCATE run_raw_outputs"):
            self.assertNotEqual(self.sql(q).returncode, 0, q)
        self.assertEqual(self.sql("SELECT count(*) FROM run_raw_outputs").stdout.strip(), "2")

    def test_a_failing_upgrade_leaves_the_old_constraint_in_place(self):
        bad = self.tmp / "bad"
        bad.mkdir()
        for f in sorted(MIGRATIONS.glob("*.sql")):
            shutil.copy(f, bad)
        (bad / "0009_raw_output_crosscheck_stream.sql").write_text((MIGRATIONS / "0009_raw_output_crosscheck_stream.sql").read_text() + "\nSELECT 1/0;\n")
        self.assertNotEqual(self.pg.migrate(self.db, bad).returncode, 0)
        self.assertEqual(self.versions(), "1,2,3,4,5,6,7,8")
        self.assertNotEqual(self.sql("INSERT INTO run_raw_outputs VALUES ('run-p12','stdout_crosscheck','a/b.bin',1,'" + H + "',0);").returncode, 0)
        self.assertEqual(digest(self.pg, self.db), self.before)
        self.assertEqual(self.pg.migrate(self.db).returncode, 0)                        # the real migration still applies afterwards


class SqliteUpgrade(unittest.TestCase):
    """The SQLite mirror: a database file created by a Phase 12 build has the old CHECK; opening it with the Phase 13 code rebuilds the table in place."""
    OLD_DDL = ("CREATE TABLE run_raw_outputs(\n  run_id TEXT NOT NULL REFERENCES analysis_runs(id), stream TEXT NOT NULL CHECK(stream IN ('stdout','stderr')),\n"
               "  relpath TEXT NOT NULL CHECK(relpath NOT LIKE '/%' AND relpath NOT LIKE '%..%'),\n  size_bytes INTEGER NOT NULL CHECK(size_bytes>=0), "
               "sha256 TEXT NOT NULL CHECK(length(sha256)=64),\n  truncated INTEGER NOT NULL CHECK(truncated IN (0,1)), PRIMARY KEY(run_id, stream))")

    def phase12_db(self):
        from argus_core.repository import SqliteRepository
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, True)
        path = d / "p12.db"
        SqliteRepository(path)                                                          # current schema, then downgrade the one table to the Phase 12 shape
        c = sqlite3.connect(path)
        c.execute("PRAGMA foreign_keys=OFF")
        for t in ("run_raw_outputs_no_update", "run_raw_outputs_no_delete"):
            c.execute(f"DROP TRIGGER {t}")
        c.execute("DROP TABLE run_raw_outputs")
        c.execute(self.OLD_DDL)
        c.execute("CREATE TRIGGER run_raw_outputs_no_update BEFORE UPDATE ON run_raw_outputs BEGIN SELECT RAISE(ABORT,'run_raw_outputs is append-only'); END")
        c.execute("CREATE TRIGGER run_raw_outputs_no_delete BEFORE DELETE ON run_raw_outputs BEGIN SELECT RAISE(ABORT,'run_raw_outputs is append-only'); END")
        c.commit()
        c.close()
        return path

    def rows(self, path):
        c = sqlite3.connect(path)
        try:
            return c.execute("SELECT run_id,stream,relpath,size_bytes,sha256,truncated FROM run_raw_outputs ORDER BY stream").fetchall()
        finally:
            c.close()

    def test_old_database_is_upgraded_in_place_without_changing_rows(self):
        from argus_core.repository import SqliteRepository
        path = self.phase12_db()
        c = sqlite3.connect(path)
        c.execute("PRAGMA foreign_keys=OFF")
        c.execute("INSERT INTO run_raw_outputs VALUES ('r1','stdout','r1/stdout.bin',5,?,0)", (H,))
        c.execute("INSERT INTO run_raw_outputs VALUES ('r1','stderr','r1/stderr.bin',0,?,1)", (H,))
        c.commit()
        with self.assertRaises(sqlite3.IntegrityError):
            c.execute("INSERT INTO run_raw_outputs VALUES ('r1','stdout_crosscheck','r1/x.bin',1,?,0)", (H,))
        c.close()
        before = self.rows(path)
        SqliteRepository(path)                                                          # opening = upgrade
        self.assertEqual(self.rows(path), before)
        c = sqlite3.connect(path)
        c.execute("PRAGMA foreign_keys=OFF")
        c.execute("INSERT INTO run_raw_outputs VALUES ('r1','stdout_crosscheck','r1/stdout_crosscheck.bin',1,?,0)", (H,))
        with self.assertRaises(sqlite3.IntegrityError):
            c.execute("INSERT INTO run_raw_outputs VALUES ('r1','nope','r1/y.bin',1,?,0)", (H,))
        for q in ("UPDATE run_raw_outputs SET size_bytes=9", "DELETE FROM run_raw_outputs"):
            with self.assertRaises(sqlite3.DatabaseError, msg=q):
                c.execute(q)
        c.commit()
        self.assertEqual(c.execute("SELECT count(*) FROM sqlite_master WHERE name LIKE 'run_raw_outputs%'").fetchone()[0], 3)   # table + 2 triggers, no leftovers
        c.close()
        SqliteRepository(path)                                                          # a second open is a no-op
        self.assertEqual(len(self.rows(path)), 3)


if __name__ == "__main__":
    unittest.main()
