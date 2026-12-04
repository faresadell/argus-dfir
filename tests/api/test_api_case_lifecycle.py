"""Case lifecycle (append-only status/detail changes), case activity, admin audit browsing and the dashboard, over REAL HTTP (uvicorn, real
password sessions, real SQLite repository with its append-only triggers). Investigations are executed by a real EngineRunner."""
import sqlite3
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support_api import ApiTestCase  # noqa: E402

from argus_core.engine.runtime import EngineRunner  # noqa: E402

H = {"Content-Type": "application/octet-stream"}
LOG = ("".join(f"2025-11-28T10:00:{s:02d}+00:00 srv sshd[10]: Failed password for root from 203.0.113.5 port 50000 ssh2\n" for s in range(1, 7))
       + "2025-11-28T10:00:08+00:00 srv sshd[10]: Accepted password for root from 203.0.113.5 port 50000 ssh2\n").encode()


class CaseLifecycle(ApiTestCase):
    def setUp(self):
        r = self.call("POST", "/v1/cases", "alice", json={"name": "Lifecycle", "description": "first"})
        self.assertEqual(r.status_code, 201, r.text)
        self.case = r.json()["id"]

    def update(self, who="alice", **body):
        return self.call("POST", f"/v1/cases/{self.case}/update", who, json=body)

    def test_new_case_is_open_and_listed_with_its_status(self):
        lst = self.call("GET", "/v1/cases", "alice").json()
        me = next(c for c in lst if c["id"] == self.case)
        self.assertEqual((me["status"], me["name"], me["description"]), ("open", "Lifecycle", "first"))
        d = self.call("GET", f"/v1/cases/{self.case}", "alice").json()
        self.assertEqual(d["history"], [])

    def test_changes_are_appended_and_the_current_view_reflects_the_latest(self):
        r = self.update(status="in_progress", note="triage started")
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["status"], "in_progress")
        r = self.update(name="Lifecycle (renamed)", description="second")
        self.assertEqual(r.status_code, 200, r.text)
        d = r.json()
        self.assertEqual((d["status"], d["name"], d["description"]), ("in_progress", "Lifecycle (renamed)", "second"))
        self.assertEqual([h["status"] for h in d["history"]], ["in_progress", None])
        self.assertEqual(d["history"][0]["note"], "triage started")
        self.assertTrue(all(h["actor"].startswith("user:") for h in d["history"]))
        # the original record is untouched
        c = sqlite3.connect(self.svc.repo.db_path, isolation_level=None)
        self.addCleanup(c.close)
        row = c.execute("SELECT name, description FROM cases WHERE id=?", (self.case,)).fetchone()
        self.assertEqual(row, ("Lifecycle", "first"))

    def test_no_op_and_invalid_changes_are_refused(self):
        self.assertEqual(self.update(status="open").status_code, 422)                    # equal to the current value
        self.assertEqual(self.update().status_code, 422)                                   # nothing submitted
        self.assertEqual(self.update(status="archived").status_code, 422)                # unknown status
        self.assertEqual(self.update(name="").status_code, 422)
        self.assertEqual(self.update(status="closed", extra=1).status_code, 422)        # unknown field
        self.assertEqual(self.call("GET", f"/v1/cases/{self.case}", "alice").json()["history"], [])

    def test_history_rows_cannot_be_edited_or_deleted(self):
        self.assertEqual(self.update(status="closed").status_code, 200)
        c = sqlite3.connect(self.svc.repo.db_path, isolation_level=None)     # autocommit: a refused statement leaves no open write lock
        self.addCleanup(c.close)
        for sql in ("UPDATE case_events SET status='open'", "DELETE FROM case_events"):
            with self.assertRaises(sqlite3.DatabaseError):
                c.execute(sql)

    def test_authorization(self):
        self.assertEqual(self.update("bob", status="closed").status_code, 403)            # not a member
        self.assertEqual(self.update("root.admin", status="closed").status_code, 403)     # admins have no case.update
        self.assertEqual(self.call("POST", f"/v1/cases/{self.case}/update", json={"status": "closed"}).status_code, 401)
        self.assertEqual(self.call("GET", f"/v1/cases/{self.case}/activity", "bob").status_code, 403)
        self.assertEqual(self.call("GET", "/v1/audit/events", "alice").status_code, 403)   # audit browsing is admin-only
        self.assertEqual(self.call("GET", "/v1/audit/events").status_code, 401)

    def test_change_is_in_the_audit_chain_and_the_case_activity(self):
        self.assertEqual(self.update(status="on_hold", note="waiting for legal").status_code, 200)
        act = self.call("GET", f"/v1/cases/{self.case}/activity", "alice")
        self.assertEqual(act.status_code, 200, act.text)
        actions = [e["action"] for e in act.json()]
        self.assertEqual(actions[0], "case_updated")
        self.assertIn("case_created", actions)
        self.assertEqual(act.json()[0]["details"]["status"], "on_hold")
        seqs = [e["seq"] for e in act.json()]
        self.assertEqual(seqs, sorted(seqs, reverse=True))
        older = self.call("GET", f"/v1/cases/{self.case}/activity", "alice", params={"before_seq": str(seqs[0])}).json()
        self.assertTrue(all(e["seq"] < seqs[0] for e in older))
        self.assertEqual(self.call("GET", f"/v1/cases/{self.case}/activity", "alice", params={"before_seq": "x"}).status_code, 422)
        self.assertEqual(self.call("GET", "/v1/audit/verification", "root.admin").json()["ok"], True)

    def test_hiding_engine_steps_is_done_in_the_query_so_a_page_is_never_falsely_empty(self):
        """Regression: the console fetched the newest 100 entries and hid engine.task.* / engine.tool.* on the client; after one more
        investigation the first page held only engine steps and the case's own history looked empty."""
        self.assertEqual(self.update(status="on_hold", note="before the flood").status_code, 200)
        for i in range(150):                                                    # more per-task entries than one page holds
            self.svc.repo.append_audit(self.svc.clock(), "engine-runner", "engine.task.completed" if i % 2 else "engine.tool.invoked", "case", self.case, {"i": i})
        raw = self.call("GET", f"/v1/cases/{self.case}/activity", "alice", params={"limit": "100"}).json()
        self.assertTrue(all(e["action"].startswith("engine.") for e in raw))  # the unfiltered page is all engine steps (the failure condition)
        hidden = self.call("GET", f"/v1/cases/{self.case}/activity", "alice", params={"limit": "100", "engine_steps": "hide"}).json()
        actions = [e["action"] for e in hidden]
        self.assertEqual(actions[0], "case_updated")                            # the human history is on the first page
        self.assertIn("case_created", actions)
        self.assertFalse([a for a in actions if a.startswith(("engine.task.", "engine.tool."))])
        first = self.call("GET", f"/v1/cases/{self.case}/activity", "alice", params={"limit": "1", "engine_steps": "hide"}).json()
        nxt = self.call("GET", f"/v1/cases/{self.case}/activity", "alice", params={"limit": "1", "engine_steps": "hide", "before_seq": str(first[0]["seq"])}).json()
        self.assertEqual([first[0]["action"], nxt[0]["action"]], actions[:2])   # keyset paging works on the filtered stream
        self.assertEqual(self.call("GET", f"/v1/cases/{self.case}/activity", "alice", params={"engine_steps": "maybe"}).status_code, 422)

    def test_activity_of_one_case_never_contains_another_cases_entries(self):
        other = self.call("POST", "/v1/cases", "alice", json={"name": "Other", "description": ""}).json()["id"]
        up = self.call("POST", f"/v1/cases/{other}/evidence", "alice", data=b"other case bytes", headers=H, params={"filename": "o.bin"})
        self.assertEqual(up.status_code, 201)
        mine = self.call("GET", f"/v1/cases/{self.case}/activity", "alice", params={"limit": "500"}).json()
        ids = {e["object_id"] for e in mine} | {e["details"].get("case_id") for e in mine}
        self.assertNotIn(other, ids)
        self.assertNotIn(up.json()["id"], ids)

    def test_admin_audit_browsing_filters_and_pages(self):
        self.update(status="in_progress")
        r = self.call("GET", "/v1/audit/events", "root.admin", params={"limit": "5"})
        self.assertEqual(r.status_code, 200, r.text)
        page = r.json()
        self.assertEqual(len(page), 5)
        nxt = self.call("GET", "/v1/audit/events", "root.admin", params={"limit": "5", "before_seq": str(page[-1]["seq"])}).json()
        self.assertTrue(all(e["seq"] < page[-1]["seq"] for e in nxt))
        only = self.call("GET", "/v1/audit/events", "root.admin", params={"action": "case_updated", "limit": "500"}).json()
        self.assertTrue(only and all(e["action"] == "case_updated" for e in only))
        self.assertEqual(self.call("GET", "/v1/audit/events", "root.admin", params={"limit": "0"}).status_code, 422)
        self.assertEqual(self.call("GET", "/v1/audit/events", "root.admin", params={"limit": "501"}).status_code, 422)
        for e in page:                                                                   # nothing secret leaves the API
            self.assertNotIn("password", str(e).lower())


class Dashboard(ApiTestCase):
    def test_dashboard_counts_only_recorded_data_of_the_callers_cases(self):
        empty = self.call("GET", "/v1/dashboard", "bob").json()
        self.assertEqual(empty["cases"]["total"], 0)
        self.assertEqual(empty["findings"]["total"], 0)
        case = self.call("POST", "/v1/cases", "alice", json={"name": "Dash", "description": ""}).json()["id"]
        ev = self.call("POST", f"/v1/cases/{case}/evidence", "alice", data=LOG, headers=H, params={"filename": "auth.log"}).json()
        out = self.call("POST", f"/v1/cases/{case}/engine/investigations", "alice", json={"evidence_ids": [ev["id"]]})
        self.assertIn(out.status_code, (200, 201, 202), out.text)
        EngineRunner(self.svc.repo, *self.svc.engine_registries(), self.svc.engine_services(), owner="dash-runner", clock=self.svc.clock,
                     retry_backoff_s=0.01).run_next()
        done = self.call("GET", f"/v1/engine/requests/{out.json()['id']}", "alice").json()
        self.assertEqual(done["status"], "completed")
        d = self.call("GET", "/v1/dashboard", "alice")
        self.assertEqual(d.status_code, 200, d.text)
        d = d.json()
        self.assertGreaterEqual(d["cases"]["total"], 1)
        self.assertGreaterEqual(d["evidence"]["total"], 1)
        n = len(done["result"]["findings"])
        self.assertGreater(n, 0)
        self.assertGreaterEqual(d["findings"]["total"], n)
        self.assertEqual(d["findings"]["unreviewed"], d["findings"]["total"])
        item = done["result"]["findings"][0]["item_id"]
        rv = self.call("POST", f"/v1/engine/requests/{done['id']}/findings/{item}/review", "alice", json={"decision": "confirmed"})
        self.assertEqual(rv.status_code, 200, rv.text)
        self.assertEqual(self.call("GET", "/v1/dashboard", "alice").json()["findings"]["unreviewed"], d["findings"]["unreviewed"] - 1)
        self.assertIn(done["id"], [r["id"] for r in d["investigations"]["recent"]])
        self.assertEqual(self.call("GET", "/v1/dashboard", "bob").json()["cases"]["total"], 0)      # other users' cases never counted
        self.assertEqual(self.call("GET", "/v1/dashboard").status_code, 401)


if __name__ == "__main__":
    unittest.main()
