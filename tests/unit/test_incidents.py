"""Incident domain rules (incidents.py): playbook validation and the two-person rule, without storage."""
import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import support  # noqa: E402,F401

from argus_core import incidents as I  # noqa: E402
from argus_core.errors import ValidationError  # noqa: E402


def task(**kw):
    row = {"id": "t", "incident_id": "i", "playbook_id": "p", "step_id": "s", "title": "Isolate", "phase": "contain", "kind": "contain",
           "action": "endpoint.isolate", "requires_approval": 1, "guidance": "", "success": "", "created_at": "t0"}
    row.update(kw)
    return row


def ev(kind, actor, **payload):
    return {"kind": kind, "actor": actor, "payload": payload, "at": "t"}


class Playbooks(unittest.TestCase):
    def setUp(self):
        self.pbs = I.load_playbooks()
        self.base = copy.deepcopy(self.pbs["ransomware"]["playbook"])

    def test_shipped_playbooks_cover_the_launch_scope(self):
        self.assertTrue({"ransomware", "account_compromise", "malware", "threat_hunt", "endpoint_investigation", "network_intrusion",
                         "containment_recovery"} <= set(self.pbs))

    def test_system_changing_action_without_approval_is_refused(self):
        pb = copy.deepcopy(self.base)
        step = next(s for s in pb["steps"] if s["id"] == "isolate-hosts")
        del step["requires_approval"]
        with self.assertRaisesRegex(ValidationError, "must require approval"):
            I.validate_playbook(pb)

    def test_unknown_action_missing_review_and_extra_fields_are_refused(self):
        pb = copy.deepcopy(self.base)
        pb["steps"][0]["action"] = "shell.exec"
        self.assertRaisesRegex(ValidationError, "vocabulary", I.validate_playbook, pb)
        pb = copy.deepcopy(self.base)
        pb["steps"] = [s for s in pb["steps"] if s["kind"] != "review"]
        self.assertRaisesRegex(ValidationError, "review", I.validate_playbook, pb)
        pb = copy.deepcopy(self.base)
        pb["steps"][0]["command"] = "rm -rf /"
        self.assertRaises(ValidationError, I.validate_playbook, pb)
        pb = copy.deepcopy(self.base)
        pb["steps"][1]["id"] = pb["steps"][0]["id"]
        self.assertRaisesRegex(ValidationError, "duplicate", I.validate_playbook, pb)

    def test_approval_only_for_system_changing_actions(self):
        pb = copy.deepcopy(self.base)
        pb["steps"][0]["requires_approval"] = True              # a collect step with no action
        self.assertRaises(ValidationError, I.validate_playbook, pb)


class TwoPersonRule(unittest.TestCase):
    def state(self, *events, **kw):
        return I.task_state(task(**kw), list(events))

    def test_full_sequence(self):
        t = self.state()
        self.assertRaises(ValidationError, I.check_task_event, t, "executed", "a", {})
        I.check_task_event(t, "approval_requested", "a", {})
        t = self.state(ev("approval_requested", "a"))
        self.assertRaisesRegex(ValidationError, "two-person", I.check_task_event, t, "approved", "a", {})
        I.check_task_event(t, "approved", "b", {})
        t = self.state(ev("approval_requested", "a"), ev("approved", "b"))
        self.assertRaises(ValidationError, I.check_task_event, t, "verified", "b", {})      # not executed yet
        self.assertRaises(ValidationError, I.check_task_event, t, "status", "a", {"status": "done"})
        I.check_task_event(t, "executed", "a", {})
        t = self.state(ev("approval_requested", "a"), ev("approved", "b"), ev("executed", "a"))
        self.assertRaisesRegex(ValidationError, "executor", I.check_task_event, t, "verified", "a", {})
        I.check_task_event(t, "verified", "c", {})
        t = self.state(ev("approval_requested", "a"), ev("approved", "b"), ev("executed", "a"), ev("verified", "c"))
        I.check_task_event(t, "status", "a", {"status": "done"})

    def test_rejected_action_cannot_execute(self):
        t = self.state(ev("approval_requested", "a"), ev("rejected", "b", note="no"))
        self.assertEqual((t["approval"], t["status"]), ("rejected", "blocked"))
        self.assertRaises(ValidationError, I.check_task_event, t, "executed", "a", {})

    def test_ungated_task_needs_no_approval_and_cannot_request_one(self):
        t = self.state(requires_approval=0, action="recommend.eradicate", kind="eradicate")
        I.check_task_event(t, "status", "a", {"status": "done"})
        self.assertRaises(ValidationError, I.check_task_event, t, "approval_requested", "a", {})

    def test_finished_task_accepts_only_notes_links_verification(self):
        t = self.state(ev("status", "a", status="skipped"), requires_approval=0, action=None, kind="collect")
        self.assertRaises(ValidationError, I.check_task_event, t, "status", "a", {"status": "open"})
        I.check_task_event(t, "note", "a", {"note": "x"})


class Closing(unittest.TestCase):
    def test_close_needs_finished_tasks_and_a_lesson(self):
        inc = {"lessons": []}
        self.assertRaisesRegex(ValidationError, "not done", I.check_close, inc, [{"title": "x", "status": "open"}])
        self.assertRaisesRegex(ValidationError, "lesson", I.check_close, inc, [{"title": "x", "status": "done"}])
        self.assertRaisesRegex(ValidationError, "lesson", I.check_close, {"lessons": [{"kind": "followup"}]}, [])
        I.check_close({"lessons": [{"kind": "lesson"}]}, [{"title": "x", "status": "skipped"}])


if __name__ == "__main__":
    unittest.main()
