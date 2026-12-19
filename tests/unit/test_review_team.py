"""Inapplicable branches are optional for review only. Real failures remain blocking."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages/core"))
from argus_core.engine.team import JOIN_CAPS, ready_to_review, review_tasks


class ReviewTeam(unittest.TestCase):
    def test_join_never_substitutes_for_required_or_failed_dependencies(self):
        complete = {"state": "completed"}
        skip = {"state": "cancelled", "error_code": "condition_not_met"}
        for capability in JOIN_CAPS:
            t = {"capability": capability, "spec": {"input_refs": {}}}
            self.assertTrue(ready_to_review(t, [complete, skip]))
            self.assertFalse(ready_to_review(t, [skip]))
            for state in ("queued", "assigned", "running", "timed_out", "failed", "cancelled"):
                self.assertFalse(ready_to_review(t, [complete, skip, {"state": state, "error_code": "cancelled_by_request"}]))
            t["spec"]["input_refs"]["value"] = {"node": "skipped"}
            self.assertFalse(ready_to_review(t, [complete, skip]))
        self.assertFalse(ready_to_review({"capability": "evidence.verify_integrity"}, [complete, skip]))

    def test_review_grants_are_catalogue_only(self):
        tasks = review_tasks([{"node": "verify"}, {"node": "conditional"}])
        self.assertEqual(len(tasks), 6)
        self.assertEqual({t["capability"] for t in tasks}, JOIN_CAPS)
        for t in tasks:
            self.assertFalse(t.get("permissions"))
            self.assertTrue(all(s.startswith("catalog.") for s in t.get("tools", [])))
        self.assertEqual(set(tasks[-1]["depends_on"]), {t["node"] for t in tasks[:-1]})
