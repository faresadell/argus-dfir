"""Engine persistence (SQLite): CAS transitions, DB triggers, hash chain, audit mirror, lease, recovery; and the PG migration/Python table drift guard."""
import json
import re
import sqlite3
import sys
import tempfile
import unittest
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import support  # noqa: E402,F401

from argus_core.engine.contracts import TASK_TRANSITIONS, TaskState as S  # noqa: E402
from argus_core.errors import LeaseLostError, NotFoundError, QueueFullError, ValidationError  # noqa: E402
from argus_core.hashchain import verify_chain  # noqa: E402
from argus_core.models import Case  # noqa: E402
from argus_core.repository import SqliteRepository  # noqa: E402

MIG = Path(__file__).resolve().parents[2] / "packages" / "core" / "migrations" / "postgres" / "0010_engine.sql"
T0 = "2026-01-01T00:00:00Z"


def mk(n=2, max_attempts=2):
    d = tempfile.mkdtemp()
    repo = SqliteRepository(Path(d) / "a.db")
    case = str(uuid.uuid4())
    repo.create_case(Case(case, "c", "", "u1", T0))
    rid = str(uuid.uuid4())
    tasks = [{"id": str(uuid.uuid4()), "node": f"n{i}", "capability": "x.y", "spec": {"inputs": {}}, "max_attempts": max_attempts, "timeout_s": 5.0}
             for i in range(n)]
    repo.create_engine_request(request_id=rid, case_id=case, requested_by="u1", at=T0, params={"p": 1}, tasks=tasks)
    return repo, d, case, rid, tasks


class EngineRepoTests(unittest.TestCase):
    def test_create_and_read(self):
        repo, _, case, rid, tasks = mk()
        r = repo.get_engine_request(rid)
        self.assertEqual((r["status"], r["case_id"], r["params"]), ("queued", case, {"p": 1}))
        ts = repo.list_engine_tasks(rid)
        self.assertEqual({t["node"] for t in ts}, {"n0", "n1"})
        self.assertTrue(all(t["state"] == "queued" for t in ts))
        ev = repo.engine_task_events(tasks[0]["id"])
        self.assertEqual([e["event"] for e in ev], ["task.created"])
        self.assertEqual(len(repo.list_engine_requests(case)), 1)
        with self.assertRaises(NotFoundError):
            repo.get_engine_task("nope")

    def test_unknown_case_and_queue_limit(self):
        repo, _, case, rid, _ = mk()
        with self.assertRaises(NotFoundError):
            repo.create_engine_request(request_id="x", case_id=str(uuid.uuid4()), requested_by="u", at=T0, params={}, tasks=[])
        with self.assertRaises(QueueFullError):
            repo.create_engine_request(request_id="y", case_id=case, requested_by="u", at=T0, params={}, tasks=[], max_pending=1)

    def test_transition_cas_and_history(self):
        repo, _, _, _, tasks = mk()
        t = tasks[0]["id"]
        self.assertTrue(repo.engine_transition(t, S.VALIDATED, expect=S.QUEUED, at=T0, actor="engine", event="task.validated"))
        self.assertFalse(repo.engine_transition(t, S.VALIDATED, expect=S.QUEUED, at=T0, actor="engine", event="task.validated"))   # lost CAS
        self.assertTrue(repo.engine_transition(t, S.ASSIGNED, expect=S.VALIDATED, at=T0, actor="engine", event="task.assigned", agent_id="a.b"))
        self.assertTrue(repo.engine_transition(t, S.RUNNING, expect=S.ASSIGNED, at=T0, actor="engine", event="task.started", attempt=1, started_at=T0))
        self.assertTrue(repo.engine_transition(t, S.COMPLETED, expect=S.RUNNING, at=T0, actor="engine", event="task.completed",
                                               result_json=json.dumps({"ok": 1}), finished_at=T0))
        row = repo.get_engine_task(t)
        self.assertEqual((row["state"], row["agent_id"], row["attempt"], row["result"]), ("completed", "a.b", 1, {"ok": 1}))
        ev = repo.engine_task_events(t)
        self.assertEqual([e["event"] for e in ev], ["task.created", "task.validated", "task.assigned", "task.started", "task.completed"])
        self.assertTrue(repo.verify_engine_task_chain(t))

    def test_illegal_transition_refused_in_python_and_by_database(self):
        repo, d, _, _, tasks = mk()
        t = tasks[0]["id"]
        with self.assertRaises(ValidationError):
            repo.engine_transition(t, S.RUNNING, expect=S.QUEUED, at=T0, actor="e", event="x")
        with self.assertRaises(ValidationError):
            repo.engine_transition(t, S.VALIDATED, expect=S.QUEUED, at=T0, actor="e", event="x", state="completed")   # not a settable column
        c = sqlite3.connect(str(Path(d) / "a.db"))
        for sql in ("UPDATE engine_tasks SET state='running' WHERE id=?", "UPDATE engine_tasks SET node='z' WHERE id=?",
                    "DELETE FROM engine_tasks WHERE id=?"):
            with self.assertRaises(sqlite3.DatabaseError, msg=sql):
                c.execute(sql, (t,))
        c.execute("UPDATE engine_tasks SET state='cancelled' WHERE id=?", (t,))
        c.commit()
        for sql in ("UPDATE engine_tasks SET state='queued' WHERE id=?", "UPDATE engine_tasks SET attempt=5 WHERE id=?"):
            with self.assertRaises(sqlite3.DatabaseError, msg=sql):
                c.execute(sql, (t,))

    def test_events_are_append_only_and_tamper_detected(self):
        repo, d, _, _, tasks = mk()
        t = tasks[0]["id"]
        c = sqlite3.connect(str(Path(d) / "a.db"))
        for sql in ("UPDATE engine_task_events SET event='x'", "DELETE FROM engine_task_events"):
            with self.assertRaises(sqlite3.DatabaseError):
                c.execute(sql)
        c.execute("DROP TRIGGER engine_task_events_no_update")          # an attacker with DDL rights can rewrite, but the chain shows it
        c.execute("UPDATE engine_task_events SET details_json='{}' WHERE task_id=?", (t,))
        c.commit()
        self.assertFalse(repo.verify_engine_task_chain(t))

    def test_events_mirrored_into_global_audit_chain(self):
        repo, _, _, _, tasks = mk()
        t = tasks[0]["id"]
        repo.engine_transition(t, S.VALIDATED, expect=S.QUEUED, at=T0, actor="engine", event="task.validated")
        chain = repo.audit_chain()
        self.assertTrue(verify_chain(chain).ok)
        acts = [(e.payload["action"] if hasattr(e, "payload") else None) for e in chain]
        self.assertIn("engine_request_created", [a for a in acts if a])
        self.assertIn("engine.task.validated", [a for a in acts if a])

    def test_lease_claim_renew_and_loss(self):
        repo, _, _, rid, tasks = mk()
        self.assertEqual(repo.claim_engine_request("w1", now="2026-01-01T00:00:10Z", expires_at="2026-01-01T00:00:40Z"), rid)
        self.assertIsNone(repo.claim_engine_request("w2", now="2026-01-01T00:00:20Z", expires_at="2026-01-01T00:00:50Z"))   # held
        self.assertTrue(repo.renew_engine_lease(rid, "w1", expires_at="2026-01-01T00:01:00Z"))
        self.assertFalse(repo.renew_engine_lease(rid, "w2", expires_at="2026-01-01T00:01:00Z"))
        self.assertEqual(repo.claim_engine_request("w2", now="2026-01-01T00:02:00Z", expires_at="2026-01-01T00:02:30Z"), rid)   # expired: taken over
        with self.assertRaises(LeaseLostError):                                    # the old owner can no longer write
            repo.engine_transition(tasks[0]["id"], S.VALIDATED, expect=S.QUEUED, at=T0, actor="w1", event="task.validated", owner="w1")
        self.assertTrue(repo.engine_transition(tasks[0]["id"], S.VALIDATED, expect=S.QUEUED, at=T0, actor="w2", event="task.validated", owner="w2"))

    def test_finish_requires_terminal_tasks_and_is_final(self):
        repo, d, _, rid, tasks = mk(n=1)
        repo.claim_engine_request("w1", now=T0, expires_at="2099-01-01T00:00:00Z")
        with self.assertRaises(ValidationError):
            repo.finish_engine_request(rid, "w1", status="completed", result={}, at=T0)
        repo.engine_transition(tasks[0]["id"], S.CANCELLED, expect=S.QUEUED, at=T0, actor="w1", event="task.cancelled", owner="w1", finished_at=T0)
        repo.finish_engine_request(rid, "w1", status="cancelled", result={"done": True}, at=T0)
        r = repo.get_engine_request(rid)
        self.assertEqual((r["status"], r["result"], r["lease_owner"]), ("cancelled", {"done": True}, None))
        with self.assertRaises(sqlite3.DatabaseError):
            sqlite3.connect(str(Path(d) / "a.db")).execute("UPDATE engine_requests SET status='running' WHERE id=?", (rid,))

    def test_cancel_flag(self):
        repo, _, _, rid, _ = mk()
        self.assertEqual(repo.request_engine_cancel(rid, at=T0, actor="u1"), "queued")
        self.assertTrue(repo.get_engine_request(rid)["cancel_requested"])
        with self.assertRaises(NotFoundError):
            repo.request_engine_cancel("missing", at=T0, actor="u1")

    def test_recovery_requeues_or_fails(self):
        repo, _, _, rid, tasks = mk(n=2, max_attempts=1)
        repo.claim_engine_request("w1", now=T0, expires_at="2099-01-01T00:00:00Z")
        a, b = tasks[0]["id"], tasks[1]["id"]
        for t in (a, b):
            repo.engine_transition(t, S.VALIDATED, expect=S.QUEUED, at=T0, actor="w1", event="task.validated", owner="w1")
            repo.engine_transition(t, S.ASSIGNED, expect=S.VALIDATED, at=T0, actor="w1", event="task.assigned", owner="w1", agent_id="a.b")
        repo.engine_transition(b, S.RUNNING, expect=S.ASSIGNED, at=T0, actor="w1", event="task.started", owner="w1", attempt=1, started_at=T0)
        self.assertEqual(repo.recover_engine_tasks(rid, "w1", at=T0), 2)
        self.assertEqual(repo.get_engine_task(a)["state"], "queued")          # never started: free to run again
        tb = repo.get_engine_task(b)                                          # started its only attempt: fails, never silently re-run
        self.assertEqual((tb["state"], tb["error_code"]), ("failed", "runner_lost"))


class DriftGuard(unittest.TestCase):
    def test_pg_migration_matches_python_transition_table(self):
        sql = MIG.read_text()
        found = {}
        for m in re.finditer(r"\(OLD\.state = '(\w+)' AND NEW\.state IN \(([^)]*)\)\)", sql):
            found[m.group(1)] = set(re.findall(r"'(\w+)'", m.group(2)))
        expected = {o.value: {n.value for n in v} for o, v in TASK_TRANSITIONS.items() if v}
        self.assertEqual(found, expected)
        terminal = {o.value for o, v in TASK_TRANSITIONS.items() if not v}
        m = re.search(r"IF OLD\.state IN \(([^)]*)\) THEN", sql)
        self.assertEqual(set(re.findall(r"'(\w+)'", m.group(1))), terminal)
        m = re.search(r"state\s+text NOT NULL CHECK \(state IN \(([^)]*)\)\)", sql)
        self.assertEqual(set(re.findall(r"'(\w+)'", m.group(1))), {s.value for s in S})


if __name__ == "__main__":
    unittest.main()
