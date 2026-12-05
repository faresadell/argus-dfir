"""Graph freshness over REAL HTTP: a consumer can always tell current from stale from superseded results, and quarantined evidence or a
rule-version change is visible in the API and in the report consistently. Real ExifTool output (via the worker) feeds the graph: the
duplicate-content correlation (`file_hash_match`) between two uploaded files is a real result, not a fixture.
The split-role PostgreSQL variant is in test_api_postgres_split_roles.py."""
import dataclasses
import os
import sys
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support_api import ApiTestCase  # noqa: E402
import support_files  # noqa: E402

H = {"Content-Type": "application/octet-stream"}


class GraphFreshnessApi(ApiTestCase):
    with_worker = True

    def upload(self, who, case, name, data):
        r = self.call("POST", f"/v1/cases/{case}/evidence", who, data=data, headers=H, params={"filename": name})
        self.assertEqual(r.status_code, 201, r.text)
        return r.json()

    def run_graph(self, case, who="alice", params=None):
        r = self.call("POST", f"/v1/cases/{case}/graph/requests", who, json=params or {})
        self.assertEqual(r.status_code, 202, r.text)
        for _ in range(200):
            st = self.call("GET", f"/v1/graph/requests/{r.json()['id']}", who).json()
            if st["state"] != "pending":
                self.assertEqual(st["state"], "succeeded", st)
                return st
            time.sleep(0.1)
        self.fail("graph request did not finish")

    def status(self, case, who="alice"):
        r = self.call("GET", f"/v1/cases/{case}/graph/status", who)
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    def test_freshness_across_data_changes_versions_quarantine_and_reports(self):
        support_files.require_exiftool()
        os.environ["ARGUS_EXIFTOOL_PATH"] = support_files.exiftool_path()
        data = support_files.make_jpeg(self.tmp / "fr.jpg", make="FRESH").read_bytes()
        case = self.call("POST", "/v1/cases", "alice", json={"name": "F", "description": ""}).json()["id"]
        e1, e2 = self.upload("alice", case, "a.jpg", data), self.upload("alice", case, "b.jpg", data)
        job = self.call("POST", f"/v1/evidence/{e1['id']}/analyses", "alice", json={"tool": "exiftool"}).json()
        for _ in range(100):
            job = self.call("GET", f"/v1/jobs/{job['id']}", "alice").json()
            if job["status"] in ("succeeded", "failed"):
                break
            time.sleep(0.1)
        self.assertEqual(job["status"], "succeeded")

        # nothing computed yet
        s0 = self.status(case)
        self.assertEqual((s0["state"], s0["latest_run"], s0["freshness"]), ("not_computed", None, None))

        # 1. current
        st1 = self.run_graph(case)
        s1 = self.status(case)
        self.assertEqual((s1["state"], s1["latest_run"]["id"], s1["freshness"]["reasons"]), ("current", st1["run_id"], []))
        self.assertEqual(s1["latest_run"]["freshness"]["status"], "current")
        self.assertEqual(set(s1["freshness"]["rule_versions"]), {"schema", "rules", "timeline", "normalizers"})   # versions are reported
        self.assertEqual(s1["freshness"]["rule_versions"]["rules"], s1["freshness"]["current_versions"]["rules"])
        self.assertEqual(sum(s1["row_counts"]["artifacts"].values()), s1["row_counts"]["artifacts"]["current"])
        for a in self.call("GET", f"/v1/cases/{case}/artifacts", "alice").json()["items"]:
            self.assertEqual(a["freshness"]["status"], "current")
        ents = self.call("GET", f"/v1/cases/{case}/entities", "alice", params={"type": "file_content"}).json()
        self.assertEqual([x["freshness"]["status"] for x in ents], ["current"])
        self.assertEqual(self.call("GET", f"/v1/entities/{ents[0]['id']}", "alice").json()["entity"]["freshness"]["status"], "current")

        # 2. new evidence: the SAME results are now labelled stale (still shown, never as current), with the reason
        e3 = self.upload("alice", case, "c.jpg", support_files.make_jpeg(self.tmp / "fr3.jpg", make="OTHER").read_bytes())
        s2 = self.status(case)
        self.assertEqual(s2["state"], "stale")
        self.assertEqual([r["code"] for r in s2["freshness"]["reasons"]], ["input_data_changed"])
        for a in self.call("GET", f"/v1/cases/{case}/artifacts", "alice").json()["items"]:
            self.assertEqual(a["freshness"]["status"], "stale")
            self.assertEqual(a["freshness"]["latest_run_id"], st1["run_id"])

        # 3. recomputation: the first run is superseded (kept), the new one current
        st3 = self.run_graph(case)
        runs = {r["id"]: r for r in self.call("GET", f"/v1/cases/{case}/graph/runs", "alice").json()}
        self.assertEqual(runs[st1["run_id"]]["freshness"]["status"], "superseded")
        self.assertEqual(runs[st1["run_id"]]["freshness"]["superseded_by"], st3["run_id"])
        self.assertEqual(runs[st3["run_id"]]["freshness"]["status"], "current")
        self.assertTrue(runs[st3["run_id"]]["seq"] > runs[st1["run_id"]]["seq"])
        self.assertEqual(self.status(case)["state"], "current")

        # 4. a rule-version change (the server now runs rule file_hash_match v2): stale with the exact version change, in the API and the report
        from argus_core.graph import rules
        bumped = dict(rules.RULES)
        bumped["file_hash_match"] = dataclasses.replace(rules.RULES["file_hash_match"], version="2")
        with mock.patch.dict(rules.RULES, bumped, clear=True):
            s4 = self.status(case)
            self.assertEqual(s4["state"], "stale")
            self.assertEqual([(r["code"], r["detail"]) for r in s4["freshness"]["reasons"]], [("version_changed", "rule file_hash_match 1 -> 2")])
            rp = self.call("POST", f"/v1/cases/{case}/reports", "alice").json()
            c = self.call("GET", f"/v1/reports/{rp['id']}", "alice").json()["content"]["correlations"]
            self.assertTrue(c["graph_run"]["stale"])
            self.assertEqual(c["graph_run"]["freshness"]["reasons"], s4["freshness"]["reasons"])      # API and report say the same thing
            self.run_graph(case)                                                                      # recompute under v2
            ents_all = self.call("GET", f"/v1/cases/{case}/entities", "alice", params={"include_history": "true"}).json()
            self.assertTrue(ents_all)
            self.assertEqual(self.status(case)["state"], "current")
        # outside the patch the server runs v1 again: the v2 run is stale in the other direction
        self.assertEqual(self.status(case)["freshness"]["reasons"][0]["detail"], "rule file_hash_match 2 -> 1")

        # 5. quarantine: tamper with one stored evidence file, verify through the API -> its rows are source_unavailable, hidden by default
        self.run_graph(case)
        rel = self.svc.repo.get_evidence(e2["id"]).storage_relpath
        from support import tamper_byte
        tamper_byte(self.svc.store.path_for(rel), 10)
        v = self.call("POST", f"/v1/evidence/{e2['id']}/verify", "alice").json()
        self.assertEqual(v["result"], "mismatch")
        s5 = self.status(case)
        self.assertEqual(s5["state"], "stale")
        self.assertIn(e2["id"], s5["freshness"]["reasons"][0]["detail"])
        self.assertTrue(s5["row_counts"]["artifacts"]["source_unavailable"] > 0)
        shown = self.call("GET", f"/v1/cases/{case}/artifacts", "alice").json()
        self.assertNotIn(e2["id"], {a["evidence_id"] for a in shown["items"]})                   # hidden by default ...
        hist = self.call("GET", f"/v1/cases/{case}/artifacts", "alice", params={"include_history": "true"}).json()
        gone = [a for a in hist["items"] if a["evidence_id"] == e2["id"]]
        self.assertTrue(gone and all(a["freshness"]["status"] == "source_unavailable" for a in gone))   # ... but preserved and labelled
        one = self.call("GET", f"/v1/artifacts/{gone[0]['id']}", "alice").json()                      # by id it is always reachable, with its label
        self.assertEqual(one["freshness"]["status"], "source_unavailable")
        self.assertEqual(self.call("GET", f"/v1/artifacts/{gone[0]['id']}/provenance", "alice").json()["freshness"]["status"], "source_unavailable")
        rels_default = self.call("GET", f"/v1/cases/{case}/relationships", "alice").json()
        rels_hist = self.call("GET", f"/v1/cases/{case}/relationships", "alice", params={"include_history": "true"}).json()
        self.assertTrue(all(r["freshness"]["status"] in ("current", "stale") for r in rels_default))
        for r in rels_hist:
            if r["id"] not in {x["id"] for x in rels_default}:
                self.assertEqual(r["freshness"]["status"], "source_unavailable")
        tl = self.call("GET", f"/v1/cases/{case}/timeline", "alice").json()
        self.assertTrue(tl["history_omitted"] > 0)
        self.assertNotIn(e2["id"], {e["evidence_id"] for e in tl["entries"] + tl["unanchored"]})
        # the report agrees with the API: no row of the quarantined evidence, and it says why
        rp = self.call("POST", f"/v1/cases/{case}/reports", "alice").json()
        body = self.call("GET", f"/v1/reports/{rp['id']}", "alice").json()["content"]
        text = str(body["correlations"]["entities"]) + str(body["correlations"]["relationships"]) + str(body["correlations"]["timeline"])
        self.assertNotIn(e2["id"], text)
        self.assertTrue(any("STALE" in x and "input_data_changed" in x for x in body["limitations"]))
        self.assertTrue(any("not shown" in x for x in body["limitations"]))

        # 6. bad parameter and access control
        self.assertEqual(self.call("GET", f"/v1/cases/{case}/artifacts", "alice", params={"include_history": "yes"}).status_code, 422)
        for who in ("bob", "root.admin"):
            self.assertEqual(self.call("GET", f"/v1/cases/{case}/graph/status", who).status_code, 403, who)
        self.assertEqual(self.call("GET", f"/v1/cases/{case}/graph/status").status_code, 401)


if __name__ == "__main__":
    unittest.main()
