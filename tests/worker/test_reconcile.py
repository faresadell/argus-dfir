"""Phase 17: the node-local Reconciler over a REAL database (SQLite here; PostgreSQL 16 and split roles through test_worker_postgres*.py) and the real
file system, with the scripted FakeBackend (no containers: container handling is tested with real runc in tests/isolation/test_node_recovery.py and
with a scripted runc in tests/unit/test_sandbox_owner.py). What is checked: which resources are reclaimed or left alone, quarantine instead of
deletion, the journal, the audit chain, idempotence, deferral without a database, and that nothing of an evidence store or another case is touched."""
import json
import os
import socket
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support_worker import WorkerCase  # noqa: E402

from argus_core.hashchain import verify_chain  # noqa: E402
from argus_core.sandbox import owner  # noqa: E402
from argus_worker import reconcile as R  # noqa: E402


def dead_record(**extra) -> dict:
    p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    rec = {"host": socket.gethostname(), "boot": owner.boot_id(), "pidns": owner.pid_namespace(), "pid": p.pid, "start": owner._starttime(p.pid), **extra}
    p.kill()
    p.wait()
    return rec


class Reconcile(WorkerCase):
    def setUp(self):
        super().setUp()
        self.w = self.worker()
        self.rc = R.Reconciler(self.w.cfg, self.backend, repo=self.w.repo, svc=self.wsvc, raw=self.w.raw)

    def raw_dir(self, name, rec, files=(("stdout.bin", b"tool output"),)):
        d = self.w.raw.root / name
        d.mkdir(mode=0o700)
        for f, data in files:
            (d / f).write_bytes(data)
        if rec is not None:
            (d / owner.OWNER_FILE).write_text(json.dumps(rec))
        return d

    def workspace(self, name, rec):
        d = self.w.cfg.work_dir / name
        d.mkdir(mode=0o700)
        (d / "input").mkdir()
        (d / "input" / "copy.bin").write_bytes(b"private copy of evidence")
        if rec is not None:
            (d / owner.OWNER_FILE).write_text(json.dumps(rec))
        return d

    def store_snapshot(self):
        return {str(p.relative_to(self.svc.store.root)): p.read_bytes() for p in sorted(self.svc.store.root.rglob("*")) if p.is_file()}

    def actions(self, s):
        return sorted((i["resource"], i["name"], i["action"]) for i in s["items"])

    # ---- workspaces --------------------------------------------------------------------------------------------------------------------------
    def test_dead_workspaces_go_live_and_ambiguous_ones_stay(self):
        me = owner.current()
        dead = self.workspace("job-dead", dead_record())
        live = self.workspace("job-live", me)
        other = self.workspace("job-otherhost", {**me, "host": "elsewhere"})
        noprec = self.workspace("job-norecord", None)
        ns = self.workspace("job-otherns", {**me, "pidns": "pid:[1]"})
        before = self.store_snapshot()
        s = self.rc.sweep()
        self.assertEqual(self.actions(s), [("workspace", "job-dead", "reclaimed"), ("workspace", "job-norecord", "left_alone_ambiguous"),
                                           ("workspace", "job-otherhost", "left_alone_ambiguous"), ("workspace", "job-otherns", "left_alone_ambiguous")])
        self.assertFalse(dead.exists())
        self.assertTrue(live.exists() and other.exists() and noprec.exists() and ns.exists())
        self.assertEqual(self.store_snapshot(), before, "the evidence store is never touched")
        again = self.rc.sweep()
        self.assertEqual(again["reclaimed"], 0, "idempotent")

    def test_a_workspace_of_a_previous_boot_is_reclaimed_even_though_its_pid_is_alive_now(self):
        """SIMULATED reboot: the record carries another boot id (a real reboot cannot be performed in the test environment)"""
        d = self.workspace("job-rebooted", {**owner.current(), "boot": "22222222-2222-2222-2222-222222222222"})
        self.assertEqual(self.rc.sweep()["reclaimed"], 1)
        self.assertFalse(d.exists())

    # ---- raw output ----------------------------------------------------------------------------------------------------------------------------
    def committed_run(self):
        v = self.submit()
        self.assertTrue(self.w.run_once())
        run_id = self.state(v.job.id).run_id
        self.assertTrue(self.svc.repo.raw_outputs_for_run(run_id))
        return run_id

    def test_unreferenced_output_of_a_dead_attempt_is_quarantined_not_deleted_and_referenced_output_is_kept(self):
        run_id = self.committed_run()
        for p in (self.w.raw.root / run_id).iterdir():                      # make the committed run look like a dead attempt's directory
            pass
        (self.w.raw.root / run_id / owner.OWNER_FILE).write_text(json.dumps(dead_record()))
        orphan = "00000000-0000-4000-8000-0000000000aa"
        self.raw_dir(orphan, dead_record(job_id="j", attempt=1))
        s = self.rc.sweep()
        self.assertEqual(self.actions(s), [("raw_output", orphan, "quarantined")])
        self.assertTrue((self.w.raw.root / run_id / "stdout.bin").exists(), "a committed run is never touched, whoever owned it")
        q = list((self.w.raw.root / ".quarantine").iterdir())
        self.assertEqual(len(q), 1)
        self.assertEqual((q[0] / "stdout.bin").read_bytes(), b"tool output", "kept, byte for byte")
        man = json.loads((q[0] / "QUARANTINE.json").read_text())
        self.assertEqual((man["run_id"], man["reason"]), (orphan, "dead_owner_no_database_row"))
        self.assertFalse((self.w.raw.root / orphan).exists())
        self.assertEqual(self.w.sweep()["raw"]["removed"], [], "the age-gated sweep never touches the quarantine")

    def test_output_of_a_live_attempt_or_without_a_record_is_not_touched(self):
        a = self.raw_dir("00000000-0000-4000-8000-0000000000b1", owner.current())
        b = self.raw_dir("00000000-0000-4000-8000-0000000000b2", None)
        c = self.raw_dir("00000000-0000-4000-8000-0000000000b3", {**owner.current(), "host": "elsewhere"})
        s = self.rc.sweep()
        self.assertEqual(s["reclaimed"], 0)
        self.assertTrue(a.exists() and b.exists() and c.exists())

    def test_the_quarantine_is_kept_for_the_retention_and_then_purged(self):
        d = self.raw_dir("00000000-0000-4000-8000-0000000000c1", dead_record())
        self.rc.sweep()
        qd = self.w.raw.root / ".quarantine"
        self.assertEqual(len(list(qd.iterdir())), 1)
        keep = self.w.raw.purge_quarantine(retention_s=14 * 86400)
        self.assertEqual(keep, [], "not yet expired")
        later = __import__("time").time() + 14 * 86400 + 10
        self.assertEqual(len(self.w.raw.purge_quarantine(retention_s=14 * 86400, now=later)), 1)
        self.assertEqual(list(qd.iterdir()), [])

    def test_quarantine_refuses_names_that_could_escape_the_store(self):
        from argus_core.errors import ValidationError
        for bad in ("../x", "a/b", ".quarantine", "", ".."):
            with self.assertRaises(ValidationError):
                self.w.raw.quarantine(bad, {})

    # ---- journal and audit ------------------------------------------------------------------------------------------------------------------------
    def test_every_action_is_journaled_then_audited_and_the_chains_stay_intact(self):
        self.workspace("job-dead", dead_record(job_id="jj"))
        self.raw_dir("00000000-0000-4000-8000-0000000000d1", dead_record(job_id="jj"))
        s = self.rc.sweep()
        entries = self.rc.journal_entries()
        self.assertEqual(sorted((e["resource"], e["action"]) for e in entries), [("raw_output", "quarantined"), ("workspace", "reclaimed")])
        for e in entries:
            self.assertTrue(e["id"] and e["reconciler"]["pid"] == os.getpid() and e["owner"]["pid"] and e["verdict"] == "dead")
        self.assertEqual(s["audit"], {"synced": 2, "pending": 0})
        acts = [e.payload["action"] for e in self.svc.repo.audit_chain()]
        self.assertEqual(sorted(a for a in acts if a.startswith("node_")), ["node_quarantined", "node_reclaimed"])
        self.assertTrue(verify_chain(self.svc.repo.audit_chain()).ok)
        self.assertTrue(self.svc.verify_audit_chain(self.admin).ok)
        self.assertEqual(self.rc.sweep()["audit"]["synced"], 0, "already synced: not audited twice")

    def test_a_torn_journal_line_after_a_crash_is_skipped(self):
        self.workspace("job-dead", dead_record())
        self.rc.sweep()
        with open(self.w.cfg.state_dir / R.JOURNAL, "ab") as f:
            f.write(b'{"id": "torn", "at"')
        self.assertEqual(len(self.rc.journal_entries()), 1)
        self.workspace("job-dead2", dead_record())
        s = self.rc.sweep()
        self.assertEqual(s["reclaimed"], 1)                    # still works; the torn fragment never breaks a sweep

    # ---- no database -----------------------------------------------------------------------------------------------------------------------------------
    def test_without_the_database_local_resources_are_still_reclaimed_and_raw_decisions_wait(self):
        ws = self.workspace("job-dead", dead_record())
        raw = self.raw_dir("00000000-0000-4000-8000-0000000000e1", dead_record())
        down = R.Reconciler(self.w.cfg, self.backend, repo=self.w.repo, svc=self.wsvc, raw=self.w.raw)

        class Down:
            def __getattr__(self, name):
                def f(*a, **k):
                    raise ConnectionError("database unavailable")
                return f
        down.repo = Down()
        s = down.sweep()
        self.assertFalse(s["database_ok"])
        self.assertFalse(ws.exists(), "a workspace needs no database to be judged")
        self.assertTrue(raw.exists(), "a raw directory is only moved when the database confirms no row references it")
        self.assertEqual(len(down.journal_entries()), 1)
        self.rc.journal_entries()
        s2 = self.rc.sweep()                                   # the database is back (a different Reconciler instance, same node files)
        self.assertTrue(s2["database_ok"])
        self.assertFalse(raw.exists())
        self.assertEqual(s2["audit"]["pending"], 0, "the entry journaled during the outage is audited now")
        self.assertEqual(sorted(e.payload["action"] for e in self.svc.repo.audit_chain() if e.payload["action"].startswith("node_")), ["node_quarantined", "node_reclaimed"])

    # ---- coordination -----------------------------------------------------------------------------------------------------------------------------------
    def test_a_second_supervisor_is_refused_and_the_lock_is_free_after_the_holder_dies(self):
        import threading
        stop = threading.Event()
        t = threading.Thread(target=lambda: self.rc.run(stop), daemon=True)
        t.start()
        for _ in range(200):
            if (self.w.cfg.state_dir / R.STATUS).exists():
                break
            __import__("time").sleep(0.05)
        second = R.Reconciler(self.w.cfg, self.backend, repo=self.w.repo, svc=self.wsvc, raw=self.w.raw)
        self.assertEqual(second.run(threading.Event()), R.EXIT_ALREADY_RUNNING)
        stop.set()
        t.join(30)
        self.assertEqual(second.run(threading.Event(), once=True), 0, "--once never needs the supervisor lock")
        stop2 = threading.Event()
        stop2.set()
        self.assertEqual(second.run(stop2), 0, "the lock was released when the first supervisor stopped")

    def test_health_reports_a_running_supervisor_and_a_stale_or_missing_one(self):
        self.assertEqual(R.health(self.w.cfg.state_dir)[0], 2)
        self.rc.last = {"reclaimed": 0}
        self.rc.write_status()
        code, doc = R.health(self.w.cfg.state_dir)
        self.assertEqual((code, doc["healthy"]), (0, True), doc)
        st = json.loads((self.w.cfg.state_dir / R.STATUS).read_text())
        (self.w.cfg.state_dir / R.STATUS).write_text(json.dumps({**st, "pid": dead_record()["pid"]}))
        self.assertEqual(R.health(self.w.cfg.state_dir)[0], 1, "the process that wrote the status is gone")
        (self.w.cfg.state_dir / R.STATUS).write_text(json.dumps({**st, "written_at": "2020-01-01T00:00:00+00:00"}))
        self.assertEqual(R.health(self.w.cfg.state_dir)[0], 1, "stale")
        (self.w.cfg.state_dir / R.STATUS).write_text(json.dumps({**st, "last_error": "boom"}))
        self.assertEqual(R.health(self.w.cfg.state_dir)[0], 1)


if __name__ == "__main__":
    unittest.main()
