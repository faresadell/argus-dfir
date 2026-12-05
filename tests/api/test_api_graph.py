"""Evidence graph over REAL HTTP (uvicorn), real sessions, real worker thread, real ExifTool when available: request -> worker ->
artifacts/entities/relationships/timeline/provenance -> report. Plus authorization and response-allowlist checks."""
import os
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support_api import ApiTestCase  # noqa: E402
import support_files  # noqa: E402

H = {"Content-Type": "application/octet-stream"}


class GraphApi(ApiTestCase):
    with_worker = True

    def upload(self, who, case, name, data):
        r = self.call("POST", f"/v1/cases/{case}/evidence", who, data=data, headers=H, params={"filename": name})
        self.assertEqual(r.status_code, 201, r.text)
        return r.json()

    def wait_state(self, rid, who="alice"):
        for _ in range(150):
            st = self.call("GET", f"/v1/graph/requests/{rid}", who).json()
            if st["state"] != "pending":
                return st
            time.sleep(0.1)
        self.fail("graph request did not finish")

    def test_graph_flow_and_authorization(self):
        support_files.require_exiftool()
        os.environ["ARGUS_EXIFTOOL_PATH"] = support_files.exiftool_path()
        data = support_files.make_jpeg(self.tmp / "g.jpg", make="GRAPH-API").read_bytes()
        case = self.call("POST", "/v1/cases", "alice", json={"name": "G", "description": ""}).json()["id"]
        e1, e2 = self.upload("alice", case, "a.jpg", data), self.upload("alice", case, "b.jpg", data)
        bob_case = self.call("POST", "/v1/cases", "bob", json={"name": "B", "description": ""}).json()["id"]
        self.upload("bob", bob_case, "bob.jpg", data)
        job = self.call("POST", f"/v1/evidence/{e1['id']}/analyses", "alice", json={"tool": "exiftool"}).json()
        for _ in range(100):
            job = self.call("GET", f"/v1/jobs/{job['id']}", "alice").json()
            if job["status"] in ("succeeded", "failed"):
                break
            time.sleep(0.1)
        self.assertEqual(job["status"], "succeeded")

        # request: authorized, bounded, strict body
        self.assertEqual(self.call("POST", f"/v1/cases/{case}/graph/requests", "bob", json={}).status_code, 403)
        self.assertEqual(self.call("POST", f"/v1/cases/{case}/graph/requests", "root.admin", json={}).status_code, 403)
        self.assertEqual(self.call("POST", f"/v1/cases/{case}/graph/requests").status_code, 401)
        for bad in ({"peer_window_seconds": -1}, {"peer_window_seconds": 100000}, {"x": 1}, {"peer_window_seconds": "5"}):
            self.assertEqual(self.call("POST", f"/v1/cases/{case}/graph/requests", "alice", json=bad).status_code, 422, bad)
        r = self.call("POST", f"/v1/cases/{case}/graph/requests", "alice", json={})
        self.assertEqual(r.status_code, 202, r.text)
        self.assertEqual(r.json()["case_id"], case)
        st = self.wait_state(r.json()["id"])
        self.assertEqual(st["state"], "succeeded", st)
        self.assertEqual(self.call("GET", f"/v1/graph/requests/{st['id']}", "bob").status_code, 403)

        # reads
        arts = self.call("GET", f"/v1/cases/{case}/artifacts", "alice").json()
        self.assertEqual(arts["total"], len(arts["items"]))
        types = {a["type"] for a in arts["items"]}
        self.assertIn("file", types)
        self.assertIn("device", types)                                    # IFD0:Make from the real ExifTool run
        dev = [a for a in arts["items"] if a["type"] == "device"][0]
        self.assertEqual(dev["attrs"]["make"], "GRAPH-API")
        self.assertEqual(dev["raw"][0]["value"], "GRAPH-API")             # verbatim source observation
        self.assertEqual(self.call("GET", f"/v1/cases/{case}/artifacts", "alice", params={"type": "file"}).json()["total"], 2)
        self.assertEqual(self.call("GET", f"/v1/cases/{case}/artifacts", "alice", params={"limit": 1}).json()["items"].__len__(), 1)
        prov = self.call("GET", f"/v1/artifacts/{dev['id']}/provenance", "alice").json()
        self.assertEqual((prov["evidence"]["id"], prov["run"]["id"], prov["run"]["tool"]), (e1["id"], job["run_id"], "exiftool"))
        self.assertEqual(prov["observations"][0]["id"], dev["observation_ids"][0])
        self.assertNotIn("worker", prov["run"].get("provenance", {}))     # infrastructure details stay internal
        self.assertNotIn("rootfs_sha256", prov["run"].get("provenance", {}))
        self.assertNotIn("storage_relpath", self.call("GET", f"/v1/artifacts/{dev['id']}/provenance", "alice").text)
        ents = self.call("GET", f"/v1/cases/{case}/entities", "alice", params={"type": "file_content"}).json()
        self.assertEqual(len(ents), 1)
        self.assertTrue(ents[0]["key"].startswith("sha256:"))
        d = self.call("GET", f"/v1/entities/{ents[0]['id']}", "alice").json()
        self.assertEqual(len(d["memberships"]), 2)
        self.assertEqual({m["epistemic"] for m in d["memberships"]}, {"verified"})        # identical SHA-256: an exact identity, labelled verified
        self.assertEqual(self.call("GET", f"/v1/cases/{case}/relationships", "alice").json(), [])     # honest: nothing else to correlate
        tl = self.call("GET", f"/v1/cases/{case}/timeline", "alice").json()
        self.assertEqual(set(tl), {"rule", "entries", "unanchored", "freshness", "history_omitted", "sorting", "limitations", "totals", "paging"})   # Phase 14 added sorting/limitations/totals/paging
        self.assertEqual(self.call("GET", f"/v1/cases/{case}/timeline", "alice", params={"start": "yesterday"}).status_code, 422)
        runs = self.call("GET", f"/v1/cases/{case}/graph/runs", "alice").json()
        self.assertEqual([r["id"] for r in runs], [st["run_id"]])
        self.assertEqual(len(runs[0]["input_digest"]), 64)

        # authorization: another case's member sees nothing, ids of other cases are not an oracle
        for path in (f"/v1/cases/{case}/artifacts", f"/v1/cases/{case}/entities", f"/v1/cases/{case}/relationships",
                     f"/v1/cases/{case}/timeline", f"/v1/cases/{case}/graph/runs", f"/v1/artifacts/{dev['id']}",
                     f"/v1/artifacts/{dev['id']}/provenance", f"/v1/entities/{ents[0]['id']}"):
            self.assertEqual(self.call("GET", path, "bob").status_code, 403, path)
            self.assertEqual(self.call("GET", path, "root.admin").status_code, 403, path)
            self.assertEqual(self.call("GET", path).status_code, 401, path)
        bob_view = self.call("GET", f"/v1/cases/{bob_case}/artifacts", "bob").json()
        self.assertEqual(bob_view["total"], 0)                            # bob's own case was never correlated
        self.assertNotIn(case, self.call("GET", f"/v1/cases/{bob_case}/artifacts", "bob").text)

        # report carries the correlation section, consistent with the API
        rp = self.call("POST", f"/v1/cases/{case}/reports", "alice").json()
        content = self.call("GET", f"/v1/reports/{rp['id']}", "alice").json()["content"]
        self.assertEqual(content["correlations"]["status"], "computed")
        self.assertEqual(content["correlations"]["graph_run"]["id"], st["run_id"])
        self.assertEqual({e["id"] for e in content["correlations"]["entities"]}, {e["id"] for e in ents})
        spec = self.http.get(self.base + "/v1/openapi.json").json()
        self.assertIn("/v1/cases/{case_id}/graph/requests", spec["paths"])


if __name__ == "__main__":
    unittest.main()
