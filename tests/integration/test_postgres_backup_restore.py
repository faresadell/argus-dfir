"""Backup and restore on REAL PostgreSQL 16 (pg_dump -> pg_restore into a new database), then the restored database is opened through
the real PostgresRepository: the hash chains verify, the data is identical, and the integrity triggers are still active.
Scope: this proves the logical dump/restore procedure in docs/DEPLOYMENT.md for the database only. Evidence files, anchors and raw
outputs live on the filesystem and must be backed up separately (the test copies nothing of them); roles are cluster-wide and are not
part of a database dump."""
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "worker"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import test_worker_postgres as pgw  # noqa: E402
from support_worker import WorkerCase  # noqa: E402

from argus_core.hashchain import verify_chain  # noqa: E402


class BackupRestore(pgw.PgMixin, WorkerCase):
    def dump_restore(self) -> str:
        dump = self.tmp / "argus.dump"
        env = self.pg.env(self.db)
        r = subprocess.run(["pg_dump", "-Fc", "--no-owner", "--no-privileges", "-f", str(dump)], capture_output=True, text=True, env=env)
        self.assertEqual(r.returncode, 0, r.stderr)
        new = self.pg.create_db()
        self.addCleanup(self.pg.drop_db, new)
        r = subprocess.run(["pg_restore", "--exit-on-error", "--no-owner", "-d", new, str(dump)], capture_output=True, text=True,
                           env=self.pg.env(new))
        self.assertEqual(r.returncode, 0, r.stderr)
        return new

    def reopen(self, db):
        from argus_core.repository_pg import PostgresRepository
        return PostgresRepository(self.pg.dsn(db))

    def test_restored_database_has_identical_data_and_verifying_chains(self):
        v = self.submit()
        self.worker().run_once()
        self.svc.cancel_job(self.alice, self.submit(rec=self.new_evidence("c.jpg", make="C")).job.id)
        new = self.dump_restore()
        a, b = self.svc.repo, self.reopen(new)
        self.assertEqual([e.entry_hash for e in a.audit_chain()], [e.entry_hash for e in b.audit_chain()])
        self.assertTrue(verify_chain(b.audit_chain()).ok)
        self.assertEqual(a.get_job(v.job.id).state, b.get_job(v.job.id).state)
        self.assertEqual(a.get_evidence(self.rec.id), b.get_evidence(self.rec.id))
        run_id = a.get_job(v.job.id).run_id
        self.assertEqual([(o.key, o.value) for o in a.observations_for_run(run_id)],
                         [(o.key, o.value) for o in b.observations_for_run(run_id)])
        self.assertEqual(a.raw_outputs_for_run(run_id), b.raw_outputs_for_run(run_id))
        self.assertEqual(self.pg.psql(self.db, "SELECT version,sha256 FROM schema_migrations ORDER BY version").stdout,
                         self.pg.psql(new, "SELECT version,sha256 FROM schema_migrations ORDER BY version").stdout)

    def test_integrity_triggers_survive_the_restore(self):
        self.submit()
        new = self.dump_restore()
        for sql in ("UPDATE audit_log SET actor='x'", "DELETE FROM audit_log", "UPDATE analysis_job_events SET state='queued'",
                    "TRUNCATE analysis_job_events", "UPDATE evidence_items SET sha256=repeat('0',64)"):
            r = self.pg.psql(new, sql)
            self.assertNotEqual(r.returncode, 0, f"restored database accepted: {sql}")
            self.assertNotRegex(r.stderr, "does not exist|syntax error", sql)   # refused by a guard, not by a typo in the statement
        r = self.pg.psql(new, "INSERT INTO analysis_job_events(job_id,state,at,actor,attempt,detail_json) "
                              "SELECT id,'succeeded','t','x',1,'{}' FROM analysis_jobs LIMIT 1")
        self.assertNotEqual(r.returncode, 0, "job-event guard (migration 0005) missing after restore")

    def test_a_dump_edited_before_restore_is_detected_by_the_chain_check(self):
        """A dump is not a trust anchor: someone who edits it (here: the restored copy, with triggers disabled as a superuser/owner
        could) is caught by the hash chain, not by the database."""
        self.submit()
        new = self.dump_restore()
        self.assertTrue(verify_chain(self.reopen(new).audit_chain()).ok)
        r = self.pg.psql(new, "ALTER TABLE audit_log DISABLE TRIGGER USER; UPDATE audit_log SET actor='forged' WHERE seq=2; "
                              "ALTER TABLE audit_log ENABLE TRIGGER USER;")
        self.assertEqual(r.returncode, 0, r.stderr)
        res = verify_chain(self.reopen(new).audit_chain())
        self.assertFalse(res.ok)
        self.assertEqual(res.broken_at_seq, 2)


if __name__ == "__main__":
    unittest.main()
