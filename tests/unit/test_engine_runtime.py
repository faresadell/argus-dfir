"""Engine runtime with REAL agent threads, a real tool registry and a real SQLite repository (no mocks of the engine itself)."""
import sys
import tempfile
import threading
import time
import unittest
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import support  # noqa: E402,F401

from argus_core.engine import agents as ag  # noqa: E402
from argus_core.engine import contracts as c  # noqa: E402
from argus_core.engine import orchestrator as orch  # noqa: E402
from argus_core.engine import results as rs  # noqa: E402
from argus_core.engine import runtime as rt  # noqa: E402
from argus_core.engine import tools as tl  # noqa: E402
from argus_core.errors import AuthorizationError, ValidationError  # noqa: E402
from argus_core.hashchain import verify_chain  # noqa: E402
from argus_core.models import Case  # noqa: E402
from argus_core.repository import SqliteRepository  # noqa: E402

NUMS = {"type": "object", "properties": {"numbers": {"type": "array", "items": {"type": "integer"}, "maxItems": 20}}, "required": ["numbers"],
        "additionalProperties": False}
TOTAL = {"type": "object", "properties": {"total": {"type": "integer"}}, "required": ["total"], "additionalProperties": False}
SECS = {"type": "object", "properties": {"seconds": {"type": "number"}}, "required": ["seconds"], "additionalProperties": False}
EMPTY = {"type": "object", "properties": {}, "additionalProperties": False}
VAL = {"type": "object", "properties": {"value": {"type": ["string", "integer", "boolean"]}}, "required": ["value"], "additionalProperties": False}
SQ_IN = {"type": "object", "properties": {"n": {"type": "integer"}}, "required": ["n"], "additionalProperties": False}
SQ_OUT = {"type": "object", "properties": {"sq": {"type": "integer"}}, "required": ["sq"], "additionalProperties": False}
OPEN = {"type": "object", "additionalProperties": True}
CAP = ag.CapabilitySpec


class CalcAgent(ag.Agent):
    spec = ag.AgentSpec("calc.agent", "Calc", "1.0.0", "squares and sums via the square tool", (CAP("calc.square_sum", "sum of squares", NUMS, TOTAL),),
                        frozenset({"tool.invoke:math.square"}))

    def run(self, ctx):
        total = 0
        for n in ctx.inputs["numbers"]:
            ctx.cancel.raise_if_cancelled()
            total += ctx.tools.invoke("math.square", {"n": n}).output["sq"]
        r = rs.Result("ok", output={"total": total})
        r.observation("computed", data={"count": len(ctx.inputs["numbers"])})
        return r


class SleepAgent(ag.Agent):
    spec = ag.AgentSpec("sleep.agent", "Sleep", "1.0.0", "waits", (CAP("test.sleep", "sleeps", SECS, EMPTY, timeout_s=30),), max_concurrency=2)
    running = 0
    peak = 0
    lock = threading.Lock()

    def run(self, ctx):
        with SleepAgent.lock:
            SleepAgent.running += 1
            SleepAgent.peak = max(SleepAgent.peak, SleepAgent.running)
        try:
            end = time.monotonic() + ctx.inputs["seconds"]
            while time.monotonic() < end:
                ctx.cancel.raise_if_cancelled()
                time.sleep(0.01)
            return rs.Result("ok", output={})
        finally:
            with SleepAgent.lock:
                SleepAgent.running -= 1


class FlakyAgent(ag.Agent):
    spec = ag.AgentSpec("flaky.agent", "Flaky", "1.0.0", "fails transiently n times", (CAP("test.flaky", "flaky", VAL, EMPTY, max_attempts=3),))

    def __init__(self, fail_times):
        self.fail_times, self.calls = fail_times, 0

    def run(self, ctx):
        self.calls += 1
        if self.calls <= self.fail_times:
            raise c.TransientError("try again")
        return rs.Result("ok", output={})


class BoomAgent(ag.Agent):
    spec = ag.AgentSpec("boom.agent", "Boom", "1.0.0", "raises", (CAP("test.boom", "boom", EMPTY, EMPTY),))

    def run(self, ctx):
        raise RuntimeError("password=hunter2 /etc/shadow")


class BadResultAgent(ag.Agent):
    spec = ag.AgentSpec("bad.agent", "Bad", "1.0.0", "invents a finding", (CAP("test.badresult", "bad", EMPTY, EMPTY),))

    def run(self, ctx):
        r = rs.Result("ok", output={})
        r.finding("unbacked claim", basis=[])
        return r


class EchoAgent(ag.Agent):
    spec = ag.AgentSpec("echo.agent", "Echo", "1.0.0", "echoes a value", (CAP("test.echo", "echo", VAL, OPEN),))

    def run(self, ctx):
        return rs.Result("ok", output={"value": ctx.inputs["value"]})


class GreedyAgent(ag.Agent):                      # tries to use a tool it was never granted
    spec = ag.AgentSpec("greedy.agent", "Greedy", "1.0.0", "calls an ungranted tool", (CAP("test.greedy", "greedy", EMPTY, EMPTY),),
                        frozenset({"tool.invoke:*"}))

    def run(self, ctx):
        ctx.tools.invoke("math.square", {"n": 2})
        return rs.Result("ok", output={})


class AllowAll(rt.EngineServices):
    def verify_requester(self, requested_by, case_id, evidence_ids):
        return None


class DenyAll(rt.EngineServices):
    def verify_requester(self, requested_by, case_id, evidence_ids):
        raise AuthorizationError("access revoked")


def build(flaky=0, services=None):
    d = tempfile.mkdtemp()
    repo = SqliteRepository(Path(d) / "e.db")
    case = str(uuid.uuid4())
    repo.create_case(Case(case, "c", "", "u1", "2026-01-01T00:00:00Z"))
    agents = ag.AgentRegistry()
    flaky_agent = FlakyAgent(flaky)
    for a in (CalcAgent(), SleepAgent(), flaky_agent, BoomAgent(), BadResultAgent(), EchoAgent(), GreedyAgent()):
        agents.register(a)
    tools = tl.ToolRegistry()
    tools.register(tl.ToolSpec("math.square", "Square", "1.0.0", "squares an integer", SQ_IN, SQ_OUT, frozenset({"math.square"}),
                               lambda call, p: {"sq": p["n"] ** 2}))
    runner = rt.EngineRunner(repo, agents, tools, services or AllowAll(), owner="runner-1", max_parallel=3, retry_backoff_s=0.01)
    return repo, case, agents, tools, runner, flaky_agent


def submit(repo, case, agents, tools, request, perms=frozenset()):
    params, tasks = orch.plan(request, case_id=case, requester_permissions=perms, agents=agents, tools=tools)
    rid = str(uuid.uuid4())
    repo.create_engine_request(request_id=rid, case_id=case, requested_by="u1", at="2026-01-01T00:00:00Z", params=params, tasks=tasks)
    return rid


def states(repo, rid):
    return {t["node"]: t["state"] for t in repo.list_engine_tasks(rid)}


def codes(repo, rid):
    return {t["node"]: t["error_code"] for t in repo.list_engine_tasks(rid)}


class PlannerTests(unittest.TestCase):
    def setUp(self):
        self.repo, self.case, self.agents, self.tools, self.runner, _ = build()

    def plan(self, req, perms=frozenset()):
        return orch.plan(req, case_id=self.case, requester_permissions=perms, agents=self.agents, tools=self.tools)

    def test_selects_by_capability_and_defaults_deny(self):
        _, tasks = self.plan({"tasks": [{"node": "a", "capability": "calc.square_sum", "inputs": {"numbers": [1]}}]})
        self.assertEqual(tasks[0]["spec"]["grant"]["tools"], [])         # nothing granted unless the request lists it
        self.assertEqual((tasks[0]["max_attempts"], tasks[0]["timeout_s"]), (1, 60.0))

    def test_rejections(self):
        T = {"node": "a", "capability": "calc.square_sum", "inputs": {"numbers": [1]}}
        bad = [{"tasks": []}, {"tasks": [dict(T, capability="nobody.has")]}, {"tasks": [dict(T, inputs={"numbers": ["x"]})]},
               {"tasks": [T, dict(T)]}, {"tasks": [dict(T, depends_on=["zz"])]}, {"tasks": [dict(T, depends_on=["a"])]},
               {"tasks": [dict(T, node="b", depends_on=["c"]), dict(T, node="c", depends_on=["b"])]},
               {"tasks": [dict(T, tools=["math.nope"])]}, {"tasks": [dict(T, permissions=["evidence.read"])]},
               {"tasks": [dict(T, timeout_s=99999)]}, {"tasks": [dict(T, max_attempts=9)]}, {"tasks": [dict(T, extra=1)]}, {"bogus": 1},
               {"tasks": [dict(T, node="b", input_refs={"numbers": {"node": "a"}})]},
               {"tasks": [T, dict(T, node="b", depends_on=["a"], inputs={"numbers": [1]}, input_refs={"numbers": {"node": "a"}})]}]
        for req in bad:
            with self.assertRaises(ValidationError, msg=str(req)[:120]):
                self.plan(req)

    def test_limits_cannot_be_raised(self):
        _, tasks = self.plan({"tasks": [{"node": "a", "capability": "test.flaky", "inputs": {"value": 1}, "max_attempts": 3, "timeout_s": 5}]})
        self.assertEqual((tasks[0]["max_attempts"], tasks[0]["timeout_s"]), (3, 5.0))
        _, tasks = self.plan({"tasks": [{"node": "a", "capability": "calc.square_sum", "inputs": {"numbers": [1]}, "max_attempts": 3}]})
        self.assertEqual(tasks[0]["max_attempts"], 1)                     # the agent's capability allows one attempt

    def test_requester_cannot_delegate_what_it_lacks(self):
        with self.assertRaises(ValidationError):
            self.plan({"tasks": [{"node": "a", "capability": "calc.square_sum", "inputs": {"numbers": [1]}, "permissions": ["evidence.read"]}]})
        self.plan({"tasks": [{"node": "a", "capability": "calc.square_sum", "inputs": {"numbers": [1]}, "permissions": ["evidence.read"]}]},
                  perms=frozenset({"evidence.read"}))


class RuntimeTests(unittest.TestCase):
    def test_real_tool_execution_end_to_end_with_consolidation_and_audit(self):
        repo, case, agents, tools, runner, _ = build()
        rid = submit(repo, case, agents, tools, {"tasks": [{"node": "sq", "capability": "calc.square_sum", "inputs": {"numbers": [1, 2, 3]},
                                                            "tools": ["math.square"]}]})
        r = runner.run_request(rid)
        self.assertEqual(r["status"], "completed")
        t = repo.list_engine_tasks(rid)[0]
        self.assertEqual(t["state"], "completed")
        res = t["result"]["result"]
        self.assertEqual(res["output"], {"total": 14})
        self.assertEqual(len(res["provenance"]), 3)
        self.assertEqual(res["provenance"][0]["tool"], "math.square")
        ev = [e["event"] for e in repo.engine_task_events(t["id"])]
        self.assertEqual(ev[:5], ["task.created", "task.validated", "task.assigned", "task.started", "tool.authorization"])
        self.assertEqual(ev.count("tool.completed"), 3)
        self.assertEqual(ev[-1], "task.completed")
        self.assertTrue(repo.verify_engine_task_chain(t["id"]))
        self.assertTrue(verify_chain(repo.audit_chain()).ok)
        self.assertEqual(r["result"]["observations"][0]["source"]["agent"], "calc.agent")
        self.assertEqual(r["result"]["counts"], {"completed": 1})

    def test_tool_not_granted_is_denied_and_task_fails_with_code(self):
        repo, case, agents, tools, runner, _ = build()
        rid = submit(repo, case, agents, tools, {"tasks": [{"node": "g", "capability": "test.greedy"}]})
        self.assertEqual(runner.run_request(rid)["status"], "failed")
        self.assertEqual(codes(repo, rid), {"g": "task_not_granted"})
        t = repo.list_engine_tasks(rid)[0]
        auth = [e for e in repo.engine_task_events(t["id"]) if e["event"] == "tool.authorization"]
        self.assertFalse(auth[0]["details"]["allowed"])

    def test_dependencies_refs_and_order(self):
        repo, case, agents, tools, runner, _ = build()
        rid = submit(repo, case, agents, tools, {"tasks": [
            {"node": "a", "capability": "test.echo", "inputs": {"value": "hello"}},
            {"node": "b", "capability": "test.echo", "depends_on": ["a"], "input_refs": {"value": {"node": "a", "path": "/output/value"}}}]})
        self.assertEqual(runner.run_request(rid)["status"], "completed")
        by = {t["node"]: t for t in repo.list_engine_tasks(rid)}
        self.assertEqual(by["b"]["result"]["result"]["output"], {"value": "hello"})
        self.assertGreaterEqual(by["b"]["started_at"], by["a"]["finished_at"])

    def test_stale_snapshot_after_the_last_running_task_finishes_does_not_fail_dependents(self):
        """Regression for a scheduler race: the loop's task snapshot can predate the completion of the only running task. The dependent must be
        started on the next fresh snapshot, never settled as 'unschedulable'. The stale view is injected deterministically (once)."""
        repo, case, agents, tools, runner, _ = build()
        rid = submit(repo, case, agents, tools, {"tasks": [
            {"node": "a", "capability": "test.echo", "inputs": {"value": "x"}},
            {"node": "b", "capability": "test.echo", "depends_on": ["a"], "input_refs": {"value": {"node": "a", "path": "/output/value"}}}]})
        real = repo.list_engine_tasks
        served = {"stale": 0}

        def stale_once(r):
            rows = real(r)
            if r == rid and not served["stale"] and any(t["node"] == "a" and t["state"] == "completed" for t in rows):
                served["stale"] += 1
                return [dict(t, state="running") if t["node"] == "a" else t for t in rows]
            return rows
        repo.list_engine_tasks = stale_once
        self.assertEqual(runner.run_request(rid)["status"], "completed")
        self.assertEqual(served["stale"], 1)
        self.assertEqual(states(repo, rid), {"a": "completed", "b": "completed"})

    def test_bad_reference_fails_the_task_not_the_engine(self):
        repo, case, agents, tools, runner, _ = build()
        rid = submit(repo, case, agents, tools, {"tasks": [
            {"node": "a", "capability": "test.echo", "inputs": {"value": 1}},
            {"node": "b", "capability": "test.echo", "depends_on": ["a"], "input_refs": {"value": {"node": "a", "path": "/output/nothing"}}}]})
        self.assertEqual(runner.run_request(rid)["status"], "failed")
        self.assertEqual(states(repo, rid), {"a": "completed", "b": "failed"})
        self.assertEqual(codes(repo, rid)["b"], "validation_failed")

    def test_failure_propagates_to_dependents_but_not_siblings(self):
        repo, case, agents, tools, runner, _ = build()
        rid = submit(repo, case, agents, tools, {"tasks": [
            {"node": "boom", "capability": "test.boom"},
            {"node": "after", "capability": "test.echo", "depends_on": ["boom"], "inputs": {"value": 1}},
            {"node": "sibling", "capability": "test.echo", "inputs": {"value": 2}}]})
        self.assertEqual(runner.run_request(rid)["status"], "failed")
        self.assertEqual(states(repo, rid), {"boom": "failed", "after": "failed", "sibling": "completed"})
        self.assertEqual(codes(repo, rid), {"boom": "agent_exception", "after": "dependency_failed", "sibling": None})

    def test_exception_text_never_stored(self):
        repo, case, agents, tools, runner, _ = build()
        rid = submit(repo, case, agents, tools, {"tasks": [{"node": "boom", "capability": "test.boom"}]})
        runner.run_request(rid)
        t = repo.list_engine_tasks(rid)[0]
        blob = repr(t) + repr(repo.engine_task_events(t["id"])) + repr(repo.audit_chain())
        self.assertNotIn("hunter2", blob)
        self.assertNotIn("shadow", blob)
        self.assertEqual(t["error_message"], "RuntimeError")

    def test_unbacked_finding_is_rejected_as_output_invalid(self):
        repo, case, agents, tools, runner, _ = build()
        rid = submit(repo, case, agents, tools, {"tasks": [{"node": "x", "capability": "test.badresult"}]})
        runner.run_request(rid)
        self.assertEqual(codes(repo, rid), {"x": "output_invalid"})

    def test_condition_skips_task_and_dependents_without_failing_request(self):
        repo, case, agents, tools, runner, _ = build()
        rid = submit(repo, case, agents, tools, {"tasks": [
            {"node": "a", "capability": "test.echo", "inputs": {"value": "no"}},
            {"node": "b", "capability": "test.echo", "depends_on": ["a"], "inputs": {"value": 1},
             "condition": {"node": "a", "path": "/output/value", "equals": "yes"}},
            {"node": "c", "capability": "test.echo", "depends_on": ["b"], "inputs": {"value": 1}}]})
        r = runner.run_request(rid)
        self.assertEqual(r["status"], "completed")
        self.assertEqual(states(repo, rid), {"a": "completed", "b": "cancelled", "c": "cancelled"})
        self.assertEqual(codes(repo, rid), {"a": None, "b": "condition_not_met", "c": "dependency_skipped"})

    def test_retry_only_for_retryable_and_bounded(self):
        repo, case, agents, tools, runner, flaky = build(flaky=2)
        rid = submit(repo, case, agents, tools, {"tasks": [{"node": "f", "capability": "test.flaky", "inputs": {"value": 1}, "max_attempts": 3}]})
        self.assertEqual(runner.run_request(rid)["status"], "completed")
        t = repo.list_engine_tasks(rid)[0]
        self.assertEqual((t["attempt"], flaky.calls), (3, 3))
        ev = [e["event"] for e in repo.engine_task_events(t["id"])]
        self.assertEqual(ev.count("task.retry"), 2)
        self.assertEqual(ev.count("task.validated"), 3)                    # every attempt re-passes validation and assignment
        repo2, case2, agents2, tools2, runner2, flaky2 = build(flaky=5)
        rid2 = submit(repo2, case2, agents2, tools2, {"tasks": [{"node": "f", "capability": "test.flaky", "inputs": {"value": 1}, "max_attempts": 3}]})
        self.assertEqual(runner2.run_request(rid2)["status"], "failed")
        self.assertEqual((flaky2.calls, codes(repo2, rid2)), (3, {"f": "transient_error"}))
        rid3 = submit(repo2, case2, agents2, tools2, {"tasks": [{"node": "b", "capability": "test.boom", "max_attempts": 3}]})
        runner2.run_request(rid3)
        self.assertEqual(repo2.list_engine_tasks(rid3)[0]["attempt"], 1)      # a plain exception is never retried

    def test_timeout(self):
        repo, case, agents, tools, runner, _ = build()
        rid = submit(repo, case, agents, tools, {"tasks": [{"node": "s", "capability": "test.sleep", "inputs": {"seconds": 30}, "timeout_s": 0.3},
                                                           {"node": "after", "capability": "test.echo", "depends_on": ["s"], "inputs": {"value": 1}}]})
        t0 = time.monotonic()
        r = runner.run_request(rid)
        self.assertLess(time.monotonic() - t0, 5)
        self.assertEqual(r["status"], "failed")
        self.assertEqual(states(repo, rid), {"s": "timed_out", "after": "failed"})
        time.sleep(0.2)
        self.assertEqual(SleepAgent.running, 0)                            # the cancelled agent actually stopped

    def test_cancellation_of_running_request(self):
        repo, case, agents, tools, runner, _ = build()
        rid = submit(repo, case, agents, tools, {"tasks": [
            {"node": "s", "capability": "test.sleep", "inputs": {"seconds": 30}},
            {"node": "after", "capability": "test.echo", "depends_on": ["s"], "inputs": {"value": 1}}]})
        threading.Timer(0.4, lambda: repo.request_engine_cancel(rid, at="2026-01-01T00:00:01Z", actor="u1")).start()
        t0 = time.monotonic()
        r = runner.run_request(rid)
        self.assertLess(time.monotonic() - t0, 5)
        self.assertEqual(r["status"], "cancelled")
        self.assertEqual(states(repo, rid), {"s": "cancelled", "after": "cancelled"})
        self.assertEqual(r["result"]["status"], "cancelled")

    def test_concurrency_limits(self):
        SleepAgent.peak = 0
        repo, case, agents, tools, runner, _ = build()
        rid = submit(repo, case, agents, tools, {"tasks": [{"node": f"s{i}", "capability": "test.sleep", "inputs": {"seconds": 0.3}} for i in range(6)]})
        self.assertEqual(runner.run_request(rid)["status"], "completed")
        self.assertLessEqual(SleepAgent.peak, 2)                           # agent max_concurrency=2 (runner max_parallel=3)
        self.assertGreaterEqual(SleepAgent.peak, 2)                        # and it really did run in parallel

    def test_revoked_requester_gets_no_work_done(self):
        repo, case, agents, tools, runner, _ = build(services=DenyAll())
        rid = submit(repo, case, agents, tools, {"tasks": [{"node": "a", "capability": "test.echo", "inputs": {"value": 1}}]})
        self.assertEqual(runner.run_request(rid)["status"], "failed")
        self.assertEqual(codes(repo, rid), {"a": "access_denied"})

    def test_second_runner_cannot_take_a_leased_request(self):
        repo, case, agents, tools, runner, _ = build()
        rid = submit(repo, case, agents, tools, {"tasks": [{"node": "a", "capability": "test.echo", "inputs": {"value": 1}}]})
        now = "2026-01-01T00:00:00+00:00"
        repo.claim_engine_request("other", now=now, expires_at="2999-01-01T00:00:00+00:00")
        self.assertIsNone(runner.run_request(rid))
        self.assertEqual(repo.list_engine_tasks(rid)[0]["state"], "queued")

    def test_crash_recovery_resumes_without_rerunning_completed_tasks(self):
        repo, case, agents, tools, runner, _ = build()
        rid = submit(repo, case, agents, tools, {"tasks": [
            {"node": "a", "capability": "test.echo", "inputs": {"value": 1}},
            {"node": "b", "capability": "test.echo", "depends_on": ["a"], "inputs": {"value": 2}}]})
        a = [t for t in repo.list_engine_tasks(rid) if t["node"] == "a"][0]
        # simulate a dead runner that completed `a` and held `b` in assigned
        repo.claim_engine_request("dead", now="2000-01-01T00:00:00+00:00", expires_at="2000-01-01T00:00:01+00:00")
        S = c.TaskState
        for st, ex, ev in ((S.VALIDATED, S.QUEUED, "task.validated"), (S.ASSIGNED, S.VALIDATED, "task.assigned"), (S.RUNNING, S.ASSIGNED, "task.started")):
            repo.engine_transition(a["id"], st, expect=ex, at="2000-01-01T00:00:00+00:00", actor="dead", event=ev, owner="dead", attempt=1 if st is S.RUNNING else 0)
        import json
        repo.engine_transition(a["id"], S.COMPLETED, expect=S.RUNNING, at="2000-01-01T00:00:00+00:00", actor="dead", event="task.completed", owner="dead",
                               result_json=json.dumps({"result": {"output": {"value": 1}, "items": []}}), finished_at="2000-01-01T00:00:00+00:00")
        b = [t for t in repo.list_engine_tasks(rid) if t["node"] == "b"][0]
        repo.engine_transition(b["id"], S.VALIDATED, expect=S.QUEUED, at="2000-01-01T00:00:00+00:00", actor="dead", event="task.validated", owner="dead")
        self.assertEqual(runner.run_request(rid)["status"], "completed")
        ev = [e["event"] for e in repo.engine_task_events(b["id"])]
        self.assertIn("task.recovered", ev)
        self.assertEqual([e["event"] for e in repo.engine_task_events(a["id"])].count("task.started"), 1)   # `a` was not run again


if __name__ == "__main__":
    unittest.main()
