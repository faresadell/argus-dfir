"""Rule-based Director (engine/director.py).
  UNIT    - goal selection by keyword rules, budgets, task removal with dependents, progress summary (no I/O).
  SERVICE - a real service, a real case and real evidence: one goal becomes one recorded, budgeted request that the real runner completes; the audit chain
            records the goal; a plan that does not fit its budget is refused and records nothing."""
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "packages" / "core"), str(ROOT / "tests")]
from support import DEV_USERS, force_remove  # noqa: E402

from argus_core.devauth import DevIdentityAuthenticator  # noqa: E402
from argus_core.engine import director as D  # noqa: E402
from argus_core.errors import AuthorizationError, ValidationError  # noqa: E402
from argus_core.service import EvidenceService  # noqa: E402

AUTH_LOG = ("2025-11-28T10:00:01+00:00 web1 sshd[11]: Failed password for root from 203.0.113.7 port 4000 ssh2\n"
            "2025-11-28T10:00:05+00:00 web1 sshd[11]: Accepted password for deploy from 203.0.113.7 port 4001 ssh2\n"
            "2025-11-28T10:01:00+00:00 web1 sudo: deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/bash\n")


class Rules(unittest.TestCase):
    def test_every_goal_has_text_and_known_capabilities(self):
        for g in D.goals():
            self.assertTrue(g["title"] and g["description"], g["id"])
        self.assertIn(D.DEFAULT_GOAL, {g["id"] for g in D.goals()})

    def test_keyword_rules_are_deterministic_and_say_when_nothing_matched(self):
        self.assertEqual(D.suggest_goal("who logged in to the file server last night? check the windows event log")["goal"], "windows_triage")
        self.assertEqual(D.suggest_goal("look at this pcap for beacon traffic")["goal"], "network_review")
        self.assertEqual(D.suggest_goal("Phishing email with an attachment")["goal"], "email_phishing")
        none = D.suggest_goal("please help")
        self.assertEqual((none["goal"], none["matched"]), ("full_triage", []))
        self.assertIn("no keyword matched", none["rule"])
        self.assertEqual(D.suggest_goal("ransomware on a windows laptop"), D.suggest_goal("ransomware on a windows laptop"))
        self.assertEqual(D.suggest_goal("exe")["goal"], "malware_triage")                    # whole words only: "exe" does not match inside "executed"
        self.assertEqual(D.suggest_goal("executed")["goal"], "full_triage")

    def test_arabic_objectives(self):
        self.assertEqual(set(D.ARABIC_KEYWORDS), set(D.GOALS) - {D.DEFAULT_GOAL})
        for goal, keywords in D.ARABIC_KEYWORDS.items():
            for keyword in keywords:
                self.assertEqual(D.suggest_goal("راجع " + keyword + "؟")["goal"], goal)
        self.assertEqual(D.suggest_goal("افحص شبكة")["goal"], "network_review")
        self.assertEqual(D.suggest_goal("شبكات")["goal"], D.DEFAULT_GOAL)

    def test_budget_validation(self):
        for bad in ({"max_tasks": 0}, {"max_tasks": 79}, {"max_tasks": True}, {"max_task_timeout_s": -1}, {"max_attempts": 4}, {"nope": 1},
                    {"max_tasks": 1.5}):
            with self.assertRaises(ValidationError, msg=str(bad)):
                D._budget(bad)
        self.assertEqual(D._budget(None)["max_tasks"], D.DEFAULT_MAX_TASKS)

    def test_progress_counts_skipped_branches_as_finished_not_failed(self):
        view = {"id": "r1", "status": "running", "tasks": [
            {"node": "a", "state": "completed", "error_code": None},
            {"node": "b", "state": "cancelled", "error_code": "condition_not_met"},
            {"node": "c", "state": "cancelled", "error_code": "dependency_skipped"},
            {"node": "d", "state": "failed", "error_code": "tool_error"},
            {"node": "e", "state": "running", "error_code": None},
            {"node": "f", "state": "pending", "error_code": None}]}
        p = D.progress(view)
        self.assertEqual((p["total"], p["completed"], p["percent"]), (6, 1, 66))
        self.assertEqual(p["skipped"], ["b", "c"])
        self.assertEqual([f["node"] for f in p["failed"]], ["d"])
        self.assertEqual(D.progress({"id": "x", "status": "completed", "tasks": []})["percent"], 100)


class Service(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="argus-director-"))
        cls.auth = DevIdentityAuthenticator([dict(u) for u in DEV_USERS])
        cls.svc = EvidenceService.open(cls.tmp / "data", cls.auth)
        a = cls.auth.authenticate
        cls.ex, cls.viewer, cls.ad = a({"username": "examiner1"}), a({"username": "norole"}), a({"username": "admin1"})
        cls.case = cls.svc.create_case(cls.ex, "Director case")
        src = cls.tmp / "auth.log"
        src.write_text(AUTH_LOG)
        cls.ev = cls.svc.ingest(cls.ex, cls.case.id, src)

    @classmethod
    def tearDownClass(cls):
        force_remove(cls.tmp)

    def audit(self, action):
        return self.svc.list_audit_events(self.ad, limit=200, action=action)

    def test_01_goals_are_listed(self):
        self.assertIn("linux_triage", {g["id"] for g in self.svc.director_goals(self.ex)})

    def test_02_a_goal_runs_end_to_end_and_only_the_needed_analyses_are_planned(self):
        r = self.svc.submit_director(self.ex, self.case.id, [self.ev.id], goal="linux_triage", budget={"max_tasks": 20, "max_task_timeout_s": 30})
        caps = {t["capability"] for t in r["tasks"]}
        self.assertIn("linux.artifacts.analyze", caps)
        self.assertTrue({"evidence.verify_integrity", "evidence.classify"} <= caps)
        self.assertFalse(caps & {"windows.artifacts.analyze", "network.pcap.summarize", "disk.partitions.list", "cloud.audit.analyze"}, caps)
        d = r["plan"]["director"]
        self.assertEqual((d["goal"], d["rule_based"], d["ai_assisted"]), ("linux_triage", True, False))
        self.assertTrue(d["left_out"])
        self.assertEqual({x["node"] for x in r["plan"]["tasks"]}, {t["node"] for t in r["tasks"]})
        self.assertTrue(all(t["timeout_s"] <= 30 for t in r["tasks"]))
        done = self.svc.engine_run_pending(self.ex, 1)[0]
        self.assertEqual(done["status"], "completed")
        p = self.svc.director_progress(self.ex, r["id"])
        self.assertEqual((p["percent"], p["failed"]), (100, []))
        self.assertGreaterEqual(p["completed"], 3)
        rows = self.audit("engine_director_planned")
        self.assertEqual(len(rows), 1)
        meta = rows[0]["details"]
        self.assertEqual((meta["goal"], meta["selected_by"], meta["tasks"]), ("linux_triage", "examiner", len(r["tasks"])))
        self.assertNotIn("objective", meta)

    def test_03_a_sentence_is_mapped_by_rules_and_only_its_length_is_audited(self):
        text = "Who logged in over ssh and used sudo?"
        r = self.svc.submit_director(self.ex, self.case.id, [self.ev.id], objective=text)
        self.assertEqual(r["plan"]["director"]["goal"], "linux_triage")
        self.assertEqual(r["plan"]["director"]["selection"]["matched"], ["ssh", "sudo"])
        rows = self.audit("engine_director_planned")
        blob = repr([x["details"] for x in rows])
        self.assertNotIn("sudo?", blob)
        self.assertIn(str(len(text)), blob)

    def test_04_a_plan_over_budget_is_refused_and_records_nothing(self):
        before = len(self.svc.list_engine_requests(self.ex, self.case.id)) if hasattr(self.svc, "list_engine_requests") else None
        with self.assertRaises(ValidationError) as cm:
            self.svc.submit_director(self.ex, self.case.id, [self.ev.id], goal="full_triage", budget={"max_tasks": 3})
        self.assertIn("budget allows 3", str(cm.exception))
        with self.assertRaises(ValidationError) as cm:
            self.svc.submit_director(self.ex, self.case.id, [self.ev.id], goal="linux_triage", budget={"max_total_runtime_s": 1})
        self.assertIn("worst-case", str(cm.exception))
        if before is not None:
            self.assertEqual(len(self.svc.list_engine_requests(self.ex, self.case.id)), before)

    def test_05_unknown_goal_and_foreign_evidence_are_refused(self):
        with self.assertRaises(ValidationError):
            self.svc.submit_director(self.ex, self.case.id, [self.ev.id], goal="delete_everything")
        with self.assertRaises(ValidationError):
            self.svc.submit_director(self.ex, self.case.id, ["no-such-evidence"], goal="linux_triage")

    def test_06_a_user_without_the_submit_permission_cannot_submit(self):
        with self.assertRaises(AuthorizationError):
            self.svc.submit_director(self.viewer, self.case.id, [self.ev.id], goal="linux_triage")


if __name__ == "__main__":
    unittest.main()
