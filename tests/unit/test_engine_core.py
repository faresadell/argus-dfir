"""Engine core: schemas, lifecycle table, results rules, policy (deny by default), tool registry (real execution), agent registry."""
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import support  # noqa: E402,F401

from argus_core.engine import agents as ag  # noqa: E402
from argus_core.engine import contracts as c  # noqa: E402
from argus_core.engine import policy as pol  # noqa: E402
from argus_core.engine import results as rs  # noqa: E402
from argus_core.engine import schema as sc  # noqa: E402
from argus_core.engine import tools as tl  # noqa: E402
from argus_core.errors import ValidationError  # noqa: E402

S = c.TaskState
OBJ = {"type": "object", "properties": {"n": {"type": "integer"}}, "required": ["n"], "additionalProperties": False}
OUT = {"type": "object", "properties": {"sq": {"type": "integer"}}, "required": ["sq"], "additionalProperties": False}
SCOPE = c.Scope("case1", frozenset({"ev1"}), frozenset({"10.0.0.0/24", "app.example.test"}))


def sq_tool(**kw):
    d = dict(id="math.square", name="Square", version="1.0.0", description="squares n", input_schema=OBJ, output_schema=OUT,
             capabilities=frozenset({"math.square"}), executor=lambda call, p: {"sq": p["n"] ** 2})
    d.update(kw)
    return tl.ToolSpec(**d)


def invoke(reg, tool_id, params, *, perms=frozenset({"tool.invoke:*"}), grant=None, scope=SCOPE, cancel=None, timeout=5.0, events=None):
    ev = events if events is not None else []
    return reg.invoke(tool_id, params, agent_permissions=perms, grant=grant or c.Grant(frozenset({tool_id})), scope=scope, requested_by="u",
                      cancel=cancel or c.CancelToken(), deadline=time.monotonic() + timeout, services=None,
                      emit=lambda e, d: ev.append((e, d)))


class SchemaTests(unittest.TestCase):
    def test_rejects_refs_and_open_objects(self):
        with self.assertRaises(ValidationError):
            sc.check_schema({"type": "object", "properties": {"a": {"$ref": "#/x"}}, "additionalProperties": False})
        with self.assertRaises(ValidationError):
            sc.check_schema({"type": "object", "properties": {"a": {"type": "string"}}})
        with self.assertRaises(ValidationError):
            sc.check_schema({"type": "array"})

    def test_instance_errors_do_not_leak_values(self):
        errs = sc.validate_instance(OBJ, {"n": "SECRET-VALUE"})
        self.assertTrue(errs)
        self.assertNotIn("SECRET-VALUE", " ".join(errs))


class LifecycleTests(unittest.TestCase):
    def test_terminal_states_are_final(self):
        for t in c.TERMINAL:
            for n in S:
                with self.assertRaises(ValidationError):
                    c.check_transition(t, n)

    def test_cannot_skip_validation(self):
        with self.assertRaises(ValidationError):
            c.check_transition(S.QUEUED, S.RUNNING)
        with self.assertRaises(ValidationError):
            c.check_transition(S.VALIDATED, S.RUNNING)
        for a, b in ((S.QUEUED, S.VALIDATED), (S.VALIDATED, S.ASSIGNED), (S.ASSIGNED, S.RUNNING), (S.RUNNING, S.COMPLETED),
                     (S.RUNNING, S.TIMED_OUT), (S.RUNNING, S.QUEUED)):
            c.check_transition(a, b)


class ResultTests(unittest.TestCase):
    def test_finding_needs_evidence_and_scope(self):
        r = rs.Result("ok")
        r.finding("x", basis=[])
        with self.assertRaises(ValidationError):
            rs.validate_result(r, allowed_evidence=frozenset({"ev1"}))
        r = rs.Result("ok")
        r.finding("x", basis=[rs.EvidenceRef("other")])
        with self.assertRaisesRegex(ValidationError, "outside the task scope"):
            rs.validate_result(r, allowed_evidence=frozenset({"ev1"}))
        r = rs.Result("ok")
        r.finding("x", basis=[rs.EvidenceRef("ev1")], severity="low", confidence=0.9)
        self.assertEqual(rs.validate_result(r, allowed_evidence=frozenset({"ev1"}))["items"][0]["kind"], "finding")

    def test_ai_assisted_cannot_emit_findings(self):
        r = rs.Result("ok")
        r.finding("x", basis=[rs.EvidenceRef("ev1")])
        with self.assertRaisesRegex(ValidationError, "only emit hypotheses"):
            rs.validate_result(r, allowed_evidence=frozenset({"ev1"}), ai_assisted=True)
        h = rs.Result("ok")
        h.hypothesis("maybe", confidence=0.3, derived_from=[rs.ResultRef("a", "/items/0")])
        self.assertEqual(rs.validate_result(h, allowed_evidence=frozenset(), ai_assisted=True)["items"][0]["kind"], "hypothesis")

    def test_bad_confidence_severity_and_error_status(self):
        for kw in ({"confidence": 1.5}, {"confidence": True}, {"severity": "urgent"}):
            r = rs.Result("ok")
            r.finding("x", basis=[rs.EvidenceRef("ev1")], **kw)
            with self.assertRaises(ValidationError):
                rs.validate_result(r, allowed_evidence=frozenset({"ev1"}))
        with self.assertRaises(ValidationError):
            rs.validate_result(rs.Result("error"), allowed_evidence=None)

    def test_resolve_ref_fails_closed(self):
        res = {"a": {"items": [{"title": "t"}]}}
        self.assertEqual(rs.resolve_ref(res, "a", "/items/0/title"), "t")
        for bad in (("b", ""), ("a", "/items/5"), ("a", "items")):
            with self.assertRaises(ValidationError):
                rs.resolve_ref(res, *bad)


class PolicyTests(unittest.TestCase):
    def test_deny_by_default(self):
        reg = tl.ToolRegistry()
        reg.register(sq_tool())
        with self.assertRaises(c.PolicyDenied) as cm:                      # agent without permission
            invoke(reg, "math.square", {"n": 2}, perms=frozenset())
        self.assertEqual(cm.exception.code, "agent_not_permitted")
        with self.assertRaises(c.PolicyDenied) as cm:                      # task without grant
            invoke(reg, "math.square", {"n": 2}, grant=c.Grant())
        self.assertEqual(cm.exception.code, "task_not_granted")
        with self.assertRaises(c.PolicyDenied) as cm:                      # unknown tool
            invoke(reg, "nope.tool", {})
        self.assertEqual(cm.exception.code, "unknown_tool")

    def test_denials_are_audited(self):
        reg = tl.ToolRegistry()
        reg.register(sq_tool())
        ev: list = []
        with self.assertRaises(c.PolicyDenied):
            invoke(reg, "math.square", {"n": 2}, perms=frozenset(), events=ev)
        self.assertEqual(ev[0][0], "tool.authorization")
        self.assertFalse(ev[0][1]["allowed"])

    def test_required_permissions(self):
        reg = tl.ToolRegistry()
        reg.register(sq_tool(permissions=frozenset({"evidence.read"})))
        with self.assertRaises(c.PolicyDenied) as cm:
            invoke(reg, "math.square", {"n": 2})
        self.assertEqual(cm.exception.code, "permission_missing")
        g = c.Grant(frozenset({"math.square"}), frozenset({"evidence.read"}))
        with self.assertRaises(c.PolicyDenied) as cm:                      # task holds it, agent does not
            invoke(reg, "math.square", {"n": 2}, grant=g)
        self.assertEqual(cm.exception.code, "agent_permission_missing")
        both = frozenset({"tool.invoke:*", "evidence.read"})
        self.assertEqual(invoke(reg, "math.square", {"n": 2}, grant=g, perms=both).output, {"sq": 4})

    def test_evidence_param_scope(self):
        schema = {"type": "object", "properties": {"evidence_id": {"type": "string"}}, "required": ["evidence_id"], "additionalProperties": False}
        reg = tl.ToolRegistry()
        reg.register(sq_tool(id="ev.touch", capabilities=frozenset({"ev.touch"}), input_schema=schema, output_schema=OUT,
                             evidence_params=("evidence_id",), executor=lambda call, p: {"sq": 1}))
        with self.assertRaises(c.PolicyDenied) as cm:
            invoke(reg, "ev.touch", {"evidence_id": "foreign"})
        self.assertEqual(cm.exception.code, "out_of_scope_evidence")
        self.assertEqual(invoke(reg, "ev.touch", {"evidence_id": "ev1"}).output, {"sq": 1})

    def _intrusive_reg(self):
        schema = {"type": "object", "properties": {"target": {"type": "string"}}, "required": ["target"], "additionalProperties": False}
        reg = tl.ToolRegistry()
        reg.register(sq_tool(id="net.probe", capabilities=frozenset({"net.probe"}), input_schema=schema, intrusive=True,
                             target_params=("target",), executor=lambda call, p: {"sq": 7}))
        return reg

    def test_intrusive_needs_authorisation_and_target_scope(self):
        reg = self._intrusive_reg()
        plain = c.Grant(frozenset({"net.probe"}))
        with self.assertRaises(c.PolicyDenied) as cm:
            invoke(reg, "net.probe", {"target": "10.0.0.5"}, grant=plain)
        self.assertEqual(cm.exception.code, "intrusive_not_authorized")
        auth = c.Grant(frozenset({"net.probe"}), frozenset(), True, "authorised pentest ticket 42")
        self.assertEqual(invoke(reg, "net.probe", {"target": "10.0.0.5"}, grant=auth).output, {"sq": 7})
        self.assertEqual(invoke(reg, "net.probe", {"target": "APP.example.test"}, grant=auth).output, {"sq": 7})
        for bad in ("10.0.1.5", "evil.example.test", "sub.app.example.test", ""):
            with self.assertRaises(c.PolicyDenied) as cm:
                invoke(reg, "net.probe", {"target": bad}, grant=auth)
            self.assertIn(cm.exception.code, ("target_out_of_scope",))
        with self.assertRaises(c.PolicyDenied) as cm:
            invoke(reg, "net.probe", {"target": "10.0.0.5"}, grant=auth, scope=c.Scope("case1"))
        self.assertEqual(cm.exception.code, "no_target_scope")
        blank = c.Grant(frozenset({"net.probe"}), frozenset(), True, "  ")
        with self.assertRaises(c.PolicyDenied):
            invoke(reg, "net.probe", {"target": "10.0.0.5"}, grant=blank)

    def test_grant_cannot_exceed_requester(self):
        reg = tl.ToolRegistry()
        reg.register(sq_tool())
        d = pol.decide_grant(requested_tools=frozenset({"math.square"}), requested_permissions=frozenset({"evidence.read"}),
                             requester_permissions=frozenset(), intrusive_requested=False, authorization_reason="", scope=SCOPE,
                             tools_lookup=reg.lookup())
        self.assertFalse(d.allowed)
        self.assertEqual(d.code, "requester_lacks_permission")


class ToolRegistryTests(unittest.TestCase):
    def test_register_validation(self):
        reg = tl.ToolRegistry()
        reg.register(sq_tool())
        with self.assertRaises(ValidationError):
            reg.register(sq_tool())                                    # duplicate
        for kw in ({"id": "Bad Id"}, {"version": "1.0"}, {"capabilities": frozenset()}, {"timeout_s": 0},
                   {"input_schema": {"type": "object"}}, {"intrusive": True}):
            with self.assertRaises(ValidationError, msg=str(kw)):
                reg.register(sq_tool(id=kw.get("id", "other.tool"), **{k: v for k, v in kw.items() if k != "id"}))

    def test_discovery_and_availability(self):
        reg = tl.ToolRegistry()
        reg.register(sq_tool())
        reg.register(sq_tool(id="gone.tool", capabilities=frozenset({"math.square", "gone.cap"}),
                             availability=lambda: (tl.UNAVAILABLE, "binary missing")))
        self.assertEqual([s.id for s in reg.discover("math.square")], ["gone.tool", "math.square"])
        self.assertEqual([s.id for s in reg.discover("math.square", available_only=True)], ["math.square"])
        self.assertEqual(reg.describe(reg.get("gone.tool"))["availability"], "unavailable")
        with self.assertRaises(c.PolicyDenied) as cm:
            invoke(reg, "gone.tool", {"n": 1})
        self.assertEqual(cm.exception.code, "tool_unavailable")

    def test_broken_probe_is_unavailable(self):
        def boom():
            raise RuntimeError("x")
        reg = tl.ToolRegistry()
        reg.register(sq_tool(availability=boom))
        self.assertEqual(reg.status("math.square")["status"], "unavailable")

    def test_input_and_output_validation(self):
        reg = tl.ToolRegistry()
        reg.register(sq_tool())
        with self.assertRaises(ValidationError):
            invoke(reg, "math.square", {"n": "x"})
        reg.register(sq_tool(id="bad.out", capabilities=frozenset({"bad.out"}), executor=lambda call, p: {"sq": "nope"}))
        with self.assertRaises(c.OutputInvalid):
            invoke(reg, "bad.out", {"n": 1})

    def test_executor_exception_is_structured_not_leaked(self):
        def boom(call, p):
            raise RuntimeError("secret-path /etc/shadow")
        reg = tl.ToolRegistry()
        reg.register(sq_tool(executor=boom))
        ev: list = []
        with self.assertRaises(c.ToolFailed) as cm:
            invoke(reg, "math.square", {"n": 1}, events=ev)
        self.assertNotIn("shadow", str(cm.exception))
        self.assertNotIn("shadow", repr(ev))

    def test_timeout_and_cancel_are_enforced(self):
        def slow(call, p):
            call.cancel.wait(30)
            return {"sq": 0}
        reg = tl.ToolRegistry()
        reg.register(sq_tool(executor=slow, timeout_s=0.3))
        t0 = time.monotonic()
        with self.assertRaises(c.TaskTimedOut):
            invoke(reg, "math.square", {"n": 1})
        self.assertLess(time.monotonic() - t0, 3)
        reg2 = tl.ToolRegistry()
        reg2.register(sq_tool(executor=slow))
        tok = c.CancelToken()
        import threading
        threading.Timer(0.2, tok.cancel).start()
        with self.assertRaises(c.TaskCancelled):
            invoke(reg2, "math.square", {"n": 1}, cancel=tok, timeout=10)

    def test_events_sequence(self):
        reg = tl.ToolRegistry()
        reg.register(sq_tool())
        ev: list = []
        invoke(reg, "math.square", {"n": 3}, events=ev)
        self.assertEqual([e for e, _ in ev], ["tool.authorization", "tool.started", "tool.completed"])


class EchoAgent(ag.Agent):
    spec = ag.AgentSpec("echo.agent", "Echo", "1.0.0", "echoes", (ag.CapabilitySpec("text.echo", "echo", OBJ, OUT),))

    def run(self, ctx):
        return rs.Result("ok", output={"sq": ctx.inputs["n"]})


class AgentRegistryTests(unittest.TestCase):
    def test_register_discover_select(self):
        reg = ag.AgentRegistry()
        reg.register(EchoAgent())
        with self.assertRaises(ValidationError):
            reg.register(EchoAgent())
        newer = EchoAgent()
        newer.spec = ag.AgentSpec("echo.agent2", "Echo2", "2.0.0", "echoes v2", (ag.CapabilitySpec("text.echo", "echo", OBJ, OUT),))
        reg.register(newer)
        self.assertEqual(reg.select("text.echo").spec.id, "echo.agent2")
        self.assertIsNone(reg.select("nothing.here"))
        self.assertEqual(reg.select("text.echo", exclude=frozenset({"echo.agent2"})).spec.id, "echo.agent")
        self.assertEqual(len(reg.discover("text.echo")), 2)

    def test_invalid_specs(self):
        reg = ag.AgentRegistry()
        base = EchoAgent.spec
        for bad in (ag.AgentSpec("Bad Id", "n", "1.0.0", "d", base.capabilities), ag.AgentSpec("a.b", "n", "1", "d", base.capabilities),
                    ag.AgentSpec("a.b", "n", "1.0.0", "d", ()), ag.AgentSpec("a.b", "n", "1.0.0", "d", base.capabilities, max_concurrency=99),
                    ag.AgentSpec("a.b", "n", "1.0.0", "d", (ag.CapabilitySpec("nodots", "d", OBJ, OUT),)),
                    ag.AgentSpec("a.b", "n", "1.0.0", "d", (ag.CapabilitySpec("x.y", "d", OBJ, OUT, max_attempts=9),))):
            a = EchoAgent()
            a.spec = bad
            with self.assertRaises(ValidationError):
                reg.register(a)

    def test_unavailable_agent_not_selected(self):
        class Down(EchoAgent):
            def status(self):
                return ("unavailable", "down")
        reg = ag.AgentRegistry()
        reg.register(Down())
        self.assertIsNone(reg.select("text.echo"))

    def test_input_validation_per_capability(self):
        reg = ag.AgentRegistry()
        a = EchoAgent()
        reg.register(a)
        self.assertEqual(reg.validate_task_input(a, "text.echo", {"n": 1}), [])
        self.assertTrue(reg.validate_task_input(a, "text.echo", {"n": "x"}))
        self.assertTrue(reg.validate_task_input(a, "other.cap", {}))


if __name__ == "__main__":
    unittest.main()
