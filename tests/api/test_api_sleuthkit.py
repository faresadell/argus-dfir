"""Sleuth Kit over REAL HTTP, end to end: two REAL ext4 images are uploaded, `sleuthkit` jobs run through the worker (real runc when available),
observations/raw output/provenance are persisted, the graph is computed by the worker, and artifacts, entities, timeline, freshness and the report
are read back through the API. Skips loudly without fls / e2fsprogs. Split-role PostgreSQL variant: test_api_postgres_split_roles.py."""
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support_api import ApiTestCase  # noqa: E402
import support_files  # noqa: E402

H = {"Content-Type": "application/octet-stream"}
A = {"docs/a.txt": (b"hello\n", 1714557600), "chg.txt": (b"v1", 1714557800)}
B = {"docs/a.txt": (b"hello\n", 1714557600), "chg.txt": (b"v2-longer", 1714557900)}


class SleuthKitApi(ApiTestCase):
    with_worker = True

    def upload(self, who, case, name, data):
        r = self.call("POST", f"/v1/cases/{case}/evidence", who, data=data, headers=H, params={"filename": name})
        self.assertEqual(r.status_code, 201, r.text)
        return r.json()

    def wait_job(self, job, who="alice"):
        for _ in range(300):
            job = self.call("GET", f"/v1/jobs/{job['id']}", who).json()
            if job["status"] in ("succeeded", "failed", "cancelled"):
                return job
            time.sleep(0.1)
        self.fail("job did not finish")

    def analyse(self, ev, tool="sleuthkit", who="alice"):
        r = self.call("POST", f"/v1/evidence/{ev['id']}/analyses", who, json={"tool": tool})
        self.assertEqual(r.status_code, 202, r.text)
        return self.wait_job(r.json(), who)

    def graph(self, case, who="alice"):
        r = self.call("POST", f"/v1/cases/{case}/graph/requests", who, json={})
        self.assertEqual(r.status_code, 202, r.text)
        for _ in range(300):
            st = self.call("GET", f"/v1/graph/requests/{r.json()['id']}", who).json()
            if st["state"] != "pending":
                self.assertEqual(st["state"], "succeeded", st)
                return st
            time.sleep(0.1)
        self.fail("graph request did not finish")

    def test_real_images_through_worker_graph_api_and_report(self):
        support_files.require_fls()
        support_files.require_ext_tools()
        import os
        os.environ["ARGUS_FLS_PATH"] = support_files.fls_path()
        ia = support_files.make_ext_image(self.tmp / "a.img", A, delete=("chg.txt",)).read_bytes()
        ib = support_files.make_ext_image(self.tmp / "b.img", B).read_bytes()
        case = self.call("POST", "/v1/cases", "alice", json={"name": "FS", "description": ""}).json()["id"]
        ea, eb = self.upload("alice", case, "a.img", ia), self.upload("alice", case, "b.img", ib)

        tools = {t["tool"]: t for t in self.call("GET", "/v1/tools", "alice").json()}
        self.assertTrue(tools["sleuthkit"]["integrated"])
        self.assertNotIn("sleuthkit", {t["tool"] for t in self.call("GET", "/v1/tools", "alice").json() if not t.get("integrated")})

        ja, jb = self.analyse(ea), self.analyse(eb)
        self.assertEqual((ja["status"], jb["status"]), ("succeeded", "succeeded"), (ja, jb))
        runs = self.call("GET", f"/v1/evidence/{ea['id']}/analyses", "alice").json()
        runs = runs["items"] if isinstance(runs, dict) else runs
        self.assertEqual([(r["tool"], r["status"]) for r in runs], [("sleuthkit", "completed")])
        self.assertRegex(runs[0]["tool_version"], r"^\d+\.\d+\.\d+$")
        obs = self.call("GET", f"/v1/analyses/{runs[0]['id']}/observations", "alice", params={"limit": 500}).json()
        obs = obs["items"] if isinstance(obs, dict) else obs
        self.assertTrue([o for o in obs if o["key"].startswith("fls:entry:")])
        self.assertIn("fls:summary", {o["key"] for o in obs})
        qobs = [o for o in obs if o["key"] == "fls:quality"]
        self.assertEqual(len(qobs), 1)
        import json as _json
        qv = qobs[0]["value"] if isinstance(qobs[0]["value"], dict) else _json.loads(qobs[0]["value"])
        self.assertIs(qv["completeness_verified"], False)                                            # never claimed over HTTP either

        st = self.graph(case)
        arts = self.call("GET", f"/v1/cases/{case}/artifacts", "alice", params={"type": "filesystem_timestamp", "limit": 500}).json()["items"]
        self.assertTrue(arts)
        self.assertEqual({a["freshness"]["status"] for a in arts}, {"current"})
        m = [a for a in arts if a["attrs"]["path"] == "/docs/a.txt" and a["time"]["field"] == "mtime"]
        self.assertEqual(len(m), 2)                                                                  # one per image
        self.assertEqual({(a["time"]["utc"], a["time"]["basis"], a["schema_version"]) for a in m},
                         {("2024-05-01T10:00:00.000000Z", "epoch_utc", 5)})
        prov = self.call("GET", f"/v1/artifacts/{m[0]['id']}/provenance", "alice").json()
        self.assertEqual(prov["tool"], {"name": "sleuthkit", "version": runs[0]["tool_version"]})
        self.assertNotIn("rootfs", str(prov).lower())                                                # provenance stays an allowlist

        ents = self.call("GET", f"/v1/cases/{case}/entities", "alice", params={"type": "fs_entry_state"}).json()
        self.assertEqual(len(ents), 1)                                                               # docs/a.txt only (chg.txt differs / is deleted in a)
        self.assertIn("/docs/a.txt", ents[0]["key"])
        tl = self.call("GET", f"/v1/cases/{case}/timeline", "alice").json()
        self.assertTrue([e for e in tl["entries"] if e["type"] == "filesystem_timestamp"])

        status = self.call("GET", f"/v1/cases/{case}/graph/status", "alice").json()
        self.assertEqual(status["state"], "current")
        rp = self.call("POST", f"/v1/cases/{case}/reports", "alice").json()
        c = self.call("GET", f"/v1/reports/{rp['id']}", "alice").json()["content"]["correlations"]
        self.assertEqual((c["status"], c["graph_run"]["freshness"]["status"]), ("computed", "current"))
        self.assertIn("fs_entry_state", str(c["entities"]))
        lim = " ".join(self.call("GET", f"/v1/reports/{rp['id']}", "alice").json()["content"]["limitations"])
        self.assertIn("filesystem listing quality", lim)
        self.assertIn("NOT verified", lim)
        self.assertEqual({a["attrs"]["listing"]["listing_quality"] if isinstance(a["attrs"]["listing"], dict) else a["attrs"]["listing"] for a in arts} - {"no_issue_detected", "uncertain", "known_incomplete"}, set())

        # access control and cross-case
        for who in ("bob", "root.admin"):
            self.assertEqual(self.call("GET", f"/v1/artifacts/{m[0]['id']}", who).status_code, 403, who)
        self.assertEqual(self.call("GET", f"/v1/artifacts/{m[0]['id']}").status_code, 401)
        r = self.call("POST", f"/v1/evidence/{ea['id']}/analyses", "bob", json={"tool": "sleuthkit"})
        self.assertIn(r.status_code, (403, 404))

        # an unsupported kind is refused by the worker, not guessed
        jpg = self.upload("alice", case, "p.jpg", support_files.make_jpeg(self.tmp / "p.jpg", make="X").read_bytes())
        jj = self.analyse(jpg)
        self.assertEqual(jj["status"], "failed")

        # quarantine: the image's rows disappear from default reads and are labelled
        from support import tamper_byte
        tamper_byte(self.svc.store.path_for(self.svc.repo.get_evidence(eb["id"]).storage_relpath), 5000)
        self.assertEqual(self.call("POST", f"/v1/evidence/{eb['id']}/verify", "alice").json()["result"], "mismatch")
        shown = self.call("GET", f"/v1/cases/{case}/artifacts", "alice", params={"type": "filesystem_timestamp", "limit": 500}).json()["items"]
        self.assertNotIn(eb["id"], {a["evidence_id"] for a in shown})
        self.assertEqual(self.call("GET", f"/v1/cases/{case}/graph/status", "alice").json()["state"], "stale")


if __name__ == "__main__":
    unittest.main()


class FsStatesApi(SleuthKitApi):
    """Phase 13 over REAL HTTP: the states, the cross-check record and `filesystem_entry` artifacts are readable with the existing endpoints and the
    existing authorization; no request field can choose arguments, offsets or the cross-check."""
    FILES = {"a/keep.txt": (b"AAAA\n", 1700000000), "a/gone.txt": (b"x" * 3000, 1700000001), "b/other.txt": (b"BBB\n", 1700000002), "d/spoof (deleted)": (b"S\n", 1700000004)}

    def test_states_crosscheck_entries_report_and_authorization(self):
        support_files.require_fls()
        support_files.require_ext_tools()
        import json as _json
        import os
        os.environ["ARGUS_FLS_PATH"] = support_files.fls_path()
        img = support_files.make_ext_image(self.tmp / "s.img", self.FILES, delete=("a/gone.txt",), reuse={"b/new.txt": b"NEW\n"}).read_bytes()
        case = self.call("POST", "/v1/cases", "alice", json={"name": "States", "description": ""}).json()["id"]
        ev = self.upload("alice", case, "s.img", img)
        # no client-chosen arguments: unknown fields are refused, unauthenticated and foreign callers are refused
        for body in ({"tool": "sleuthkit", "args": ["-d"]}, {"tool": "sleuthkit", "offset": 5}, {"tool": "sleuthkit", "crosscheck": False}):
            self.assertEqual(self.call("POST", f"/v1/evidence/{ev['id']}/analyses", "alice", json=body).status_code, 422, body)
        self.assertEqual(self.call("POST", f"/v1/evidence/{ev['id']}/analyses", None, json={"tool": "sleuthkit"}).status_code, 401)
        self.assertEqual(self.call("POST", f"/v1/evidence/{ev['id']}/analyses", "bob", json={"tool": "sleuthkit"}).status_code, 403)
        job = self.analyse(ev)
        self.assertEqual(job["status"], "succeeded", job)
        runs = self.call("GET", f"/v1/evidence/{ev['id']}/analyses", "alice").json()
        runs = runs["items"] if isinstance(runs, dict) else runs
        obs = self.call("GET", f"/v1/analyses/{runs[0]['id']}/observations", "alice", params={"limit": 500}).json()
        obs = obs["items"] if isinstance(obs, dict) else obs
        val = lambda o: o["value"] if isinstance(o["value"], dict) else _json.loads(o["value"])  # noqa: E731
        by = {o["key"]: val(o) for o in obs}
        self.assertEqual(by["fls:crosscheck"]["status"], "disagreement")                          # the real file named "spoof (deleted)"
        self.assertEqual(by["fls:states"]["content_recovered"], 0)
        ents = {val(o)["path"]: val(o) for o in obs if o["key"].startswith("fls:entry:")}
        self.assertEqual(ents["/a/gone.txt"]["allocation"], "unallocated_name_inode_reallocated")
        self.assertEqual(ents["/d/spoof (deleted)"]["allocation"], "ambiguous")
        self.graph(case)
        arts = self.call("GET", f"/v1/cases/{case}/artifacts", "alice", params={"type": "filesystem_entry", "limit": 500}).json()["items"]
        got = {(a["attrs"]["path"], a["attrs"]["allocation"]) for a in arts}
        self.assertIn(("/a/gone.txt", "unallocated_name_inode_reallocated"), got)
        self.assertIn(("/d/spoof (deleted)", "ambiguous"), got)
        self.assertEqual({a["attrs"]["content"] for a in arts}, {"not_examined"})
        self.assertEqual({a["freshness"]["status"] for a in arts}, {"current"})
        prov = self.call("GET", f"/v1/artifacts/{arts[0]['id']}/provenance", "alice").json()
        self.assertEqual(prov["tool"]["name"], "sleuthkit")
        for who in ("bob", "root.admin"):
            self.assertEqual(self.call("GET", f"/v1/artifacts/{arts[0]['id']}", who).status_code, 403, who)
            self.assertEqual(self.call("GET", f"/v1/cases/{case}/artifacts", who, params={"type": "filesystem_entry"}).status_code, 403, who)
        rp = self.call("POST", f"/v1/cases/{case}/reports", "alice").json()
        lim = " ".join(self.call("GET", f"/v1/reports/{rp['id']}", "alice").json()["content"]["limitations"])
        self.assertIn("Recovered file content: 0", lim)
        self.assertIn("reallocated", lim)
