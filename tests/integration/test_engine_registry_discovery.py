"""Registry-driven discovery: whatever is registered must be discoverable (service + API), correctly versioned, schema-valid, permissioned and
selectable by capability. A registered-but-omitted agent fails here. FIXTURE-free: the real default registry of a real service / real API server."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from support import ServiceTestCase  # noqa: E402
from support_api import ApiTestCase  # noqa: E402

from argus_core.engine.schema import check_schema  # noqa: E402


class Registry(ServiceTestCase):
    def setUp(self):
        super().setUp()
        self.agents, self.tools = self.svc.engine_registries()

    def test_every_registered_agent_is_discoverable_with_its_exact_contract(self):
        examiner = self.examiner
        listed = {a["id"]: a for a in self.svc.engine_list_agents(examiner)}
        for ag in self.agents.all():
            d = listed[ag.spec.id]                                            # KeyError == registered but omitted from discovery
            self.assertEqual((d["version"], d["description"]), (ag.spec.version, ag.spec.description))
            self.assertEqual(d["permissions"], sorted(ag.spec.permissions))
            self.assertEqual([c["name"] for c in d["capabilities"]], [c.name for c in ag.spec.capabilities])
            self.assertIn(d["status"], ("available", "degraded", "unavailable"))
        self.assertEqual(set(listed), {a.spec.id for a in self.agents.all()})

    def test_every_capability_is_selectable_filterable_and_schema_valid(self):
        examiner = self.examiner
        for ag in self.agents.all():
            for cap in ag.spec.capabilities:
                self.assertIn(ag.spec.id, {a["id"] for a in self.svc.engine_list_agents(examiner, cap.name)})
                self.assertIsNotNone(self.agents.select(cap.name), f"{cap.name} cannot be selected for orchestration")
                check_schema(cap.input_schema)
                check_schema(cap.output_schema)
                self.assertGreater(cap.timeout_s, 0)
                self.assertLessEqual(cap.timeout_s, 900)

    def test_agent_permissions_name_registered_tools_and_capability_names_are_unique(self):
        seen = {}
        for ag in self.agents.all():
            for p in ag.spec.permissions:
                if p.startswith("tool.invoke:"):
                    self.assertIsNotNone(self.tools.get(p.split(":", 1)[1]), f"{ag.spec.id} may invoke an unregistered tool: {p}")
            for cap in ag.spec.capabilities:
                self.assertNotIn(cap.name, seen, f"capability {cap.name} is offered by both {seen.get(cap.name)} and {ag.spec.id}")
                seen[cap.name] = ag.spec.id

    def test_ai_assisted_agents_are_flagged_in_discovery(self):
        for a in self.svc.engine_list_agents(self.examiner):
            self.assertIsInstance(a["ai_assisted"], bool)


class RegistryApi(ApiTestCase):
    with_worker = False

    def test_api_discovery_equals_the_registry_and_per_capability_filter_works(self):
        agents, _ = self.svc.engine_registries()
        r = self.call("GET", "/v1/engine/agents", "alice").json()
        self.assertEqual({a["id"]: a["version"] for a in r}, {a.spec.id: a.spec.version for a in agents.all()})
        for ag in agents.all():
            for cap in ag.spec.capabilities:
                got = {a["id"] for a in self.call("GET", "/v1/engine/agents", "alice", params={"capability": cap.name}).json()}
                self.assertIn(ag.spec.id, got)
        self.assertEqual(self.call("GET", "/v1/engine/agents", "alice", params={"capability": "no.such.capability"}).json(), [])


if __name__ == "__main__":
    unittest.main()
