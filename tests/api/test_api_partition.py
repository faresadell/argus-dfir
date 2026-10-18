"""Partition-aware filesystem analysis over REAL HTTP end to end: a REAL MBR disk (genuine ext2/3/4 inside) is uploaded, `sleuthkit_mmls` runs through the
worker, the graph yields `disk_partition` artifacts, `sleuthkit_fls_partition` jobs are submitted per partition (by artifact id), and runs, observations,
artifacts, report and freshness are read back. Authorization, cross-case and malformed-request cases included. Split-role PostgreSQL variant:
test_api_postgres_split_roles.py. Skips loudly without fls / mmls / e2fsprogs."""
import json
import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import support_files  # noqa: E402
import support_partition_fixtures as pf  # noqa: E402
from test_api_sleuthkit import SleuthKitApi  # noqa: E402

TOOL = "sleuthkit_fls_partition"


class PartitionApi(SleuthKitApi):
    test_real_images_through_worker_graph_api_and_report = None          # inherited helpers only

    def submit(self, who, ev, body):
        return self.call("POST", f"/v1/evidence/{ev}/analyses", who, json=body)

    def test_partition_jobs_over_http(self):
        support_files.require_fls()
        support_files.require_mmls()
        support_files.require_ext_tools()
        os.environ["ARGUS_FLS_PATH"] = support_files.fls_path()
        os.environ["ARGUS_MMLS_PATH"] = support_files.mmls_path()
        imgs = pf.build(self.tmp)
        case = self.call("POST", "/v1/cases", "alice", json={"name": "Parts", "description": ""}).json()["id"]
        other_case = self.call("POST", "/v1/cases", "bob", json={"name": "Bob", "description": ""}).json()["id"]
        multi = self.upload("alice", case, "multi.img", imgs["multi"].read_bytes())
        bad = self.upload("alice", case, "overlap.img", imgs["overlap"].read_bytes())
        bob_ev = self.upload("bob", other_case, "multi.img", imgs["multi"].read_bytes())

        tools = {t["tool"]: t for t in self.call("GET", "/v1/tools", "alice").json()}
        self.assertEqual((tools[TOOL]["integrated"], tools[TOOL]["kinds"]), (True, ["mbr_disk"]))

        # 1. partition discovery (real mmls) and the graph
        for ev in (multi, bad):
            self.assertEqual(self.analyse(ev, tool="sleuthkit_mmls")["status"], "succeeded")
        self.assertEqual(self.analyse(bob_ev, tool="sleuthkit_mmls", who="bob")["status"], "succeeded")
        self.graph(case)
        self.graph(other_case, "bob")
        parts = self.call("GET", f"/v1/cases/{case}/artifacts", "alice", params={"type": "disk_partition", "limit": 500}).json()["items"]
        mine = sorted([a for a in parts if a["evidence_id"] == multi["id"]], key=lambda a: a["attrs"]["entry"])
        self.assertEqual([a["attrs"]["start_sector"] for a in mine], [pf.P1, pf.P2])
        bobs = self.call("GET", f"/v1/cases/{other_case}/artifacts", "bob", params={"type": "disk_partition"}).json()["items"]

        # 2. request validation and authorization
        self.assertEqual(self.submit("alice", multi["id"], {"tool": TOOL}).status_code, 422)                         # partition required
        self.assertEqual(self.submit("alice", multi["id"], {"tool": TOOL, "partition_artifact_id": "nope"}).status_code, 422)
        self.assertEqual(self.submit("alice", multi["id"], {"tool": TOOL, "partition_artifact_id": "../x"}).status_code, 422)
        self.assertEqual(self.submit("alice", multi["id"], {"tool": "sleuthkit_mmls", "partition_artifact_id": mine[0]["id"]}).status_code, 422)
        self.assertEqual(self.submit("alice", multi["id"], {"tool": TOOL, "partition_artifact_id": bobs[0]["id"]}).status_code, 422)   # another case
        self.assertEqual(self.submit("alice", bad["id"], {"tool": TOOL, "partition_artifact_id": mine[0]["id"]}).status_code, 422)     # another evidence item
        self.assertEqual(self.submit("bob", multi["id"], {"tool": TOOL, "partition_artifact_id": mine[0]["id"]}).status_code, 403)
        self.assertEqual(self.submit("root.admin", multi["id"], {"tool": TOOL, "partition_artifact_id": mine[0]["id"]}).status_code, 403)
        self.assertEqual(self.call("POST", f"/v1/evidence/{multi['id']}/analyses", json={"tool": TOOL, "partition_artifact_id": mine[0]["id"]}).status_code, 401)
        self.assertEqual(self.submit("alice", multi["id"], {"tool": TOOL, "partition_artifact_id": mine[0]["id"], "offset": 5}).status_code, 422)   # no free-form offset exists

        # 3. both partitions, repeated and concurrent-looking requests
        r0 = self.submit("alice", multi["id"], {"tool": TOOL, "partition_artifact_id": mine[0]["id"]})
        r0b = self.submit("alice", multi["id"], {"tool": TOOL, "partition_artifact_id": mine[0]["id"]})
        r1 = self.submit("alice", multi["id"], {"tool": TOOL, "partition_artifact_id": mine[1]["id"]})
        self.assertEqual([x.status_code for x in (r0, r0b, r1)], [202, 202, 202])
        self.assertEqual(r0.json()["id"], r0b.json()["id"])
        self.assertEqual(r0.json()["partition_artifact_id"], mine[0]["id"])
        j0, j1 = self.wait_job(r0.json()), self.wait_job(r1.json())
        self.assertEqual((j0["status"], j1["status"]), ("succeeded", "succeeded"))

        runs = self.call("GET", f"/v1/evidence/{multi['id']}/analyses", "alice").json()
        runs = runs["items"] if isinstance(runs, dict) else runs
        prun = [r for r in runs if r["tool"] == TOOL]
        self.assertEqual(sorted(r["status"] for r in prun), ["completed", "completed"])
        paths = {}
        for r in prun:
            obs = self.call("GET", f"/v1/analyses/{r['id']}/observations", "alice", params={"limit": 500}).json()
            obs = obs["items"] if isinstance(obs, dict) else obs
            val = lambda o: o["value"] if isinstance(o["value"], dict) else json.loads(o["value"])      # noqa: E731
            fp = [val(o) for o in obs if o["key"] == "fs:partition"][0]
            q = [val(o) for o in obs if o["key"] == "fls:quality"][0]
            self.assertIs(q["completeness_verified"], False)
            paths[fp["start_sector"]] = {val(o)["path"] for o in obs if o["key"].startswith("fls:entry:")}
            self.assertEqual(fp["evidence_sha256"], multi["sha256"])
        self.assertIn("/docs/a.txt", paths[pf.P1])
        self.assertIn("/other/c.txt", paths[pf.P2])

        # 4. graph, freshness, report
        self.graph(case)
        fs = self.call("GET", f"/v1/cases/{case}/artifacts", "alice", params={"type": "filesystem_timestamp", "limit": 500}).json()["items"]
        self.assertTrue(fs)
        self.assertEqual({a["freshness"]["status"] for a in fs}, {"current"})
        self.assertEqual({a["schema_version"] for a in fs}, {5})
        self.assertEqual({a["attrs"]["partition_artifact_id"] for a in fs}, {mine[0]["id"], mine[1]["id"]})
        self.assertEqual({a["attrs"]["partition_start_sector"] for a in fs}, {pf.P1, pf.P2})
        prov = self.call("GET", f"/v1/artifacts/{fs[0]['id']}/provenance", "alice").json()
        self.assertEqual(prov["tool"]["name"], TOOL)
        self.assertNotIn("rootfs", str(prov).lower())
        rp = self.call("POST", f"/v1/cases/{case}/reports", "alice").json()
        lim = " ".join(self.call("GET", f"/v1/reports/{rp['id']}", "alice").json()["content"]["limitations"])
        self.assertIn("is of partition 000:000 only", lim)
        self.assertIn("NOT verified", lim)
        self.assertEqual(self.call("GET", f"/v1/cases/{case}/graph/status", "alice").json()["state"], "current")
        for who in ("bob", "root.admin"):
            self.assertEqual(self.call("GET", f"/v1/artifacts/{fs[0]['id']}", who).status_code, 403, who)

        # 5. an unusable layout: mmls lists it, the worker/request path refuses, nothing misleading is published
        bad_parts = [a for a in self.call("GET", f"/v1/cases/{case}/artifacts", "alice", params={"type": "disk_partition", "limit": 500}).json()["items"]
                     if a["evidence_id"] == bad["id"]]
        rj = self.submit("alice", bad["id"], {"tool": TOOL, "partition_artifact_id": sorted(bad_parts, key=lambda a: a["attrs"]["entry"])[0]["id"]})
        self.assertEqual(rj.status_code, 202)
        jb = self.wait_job(rj.json())
        self.assertEqual((jb["status"], jb["error"]["reason"]), ("failed", "overlapping_partitions"))
        self.assertIsNone(jb["run_id"])
        self.assertFalse([a for a in self.call("GET", f"/v1/cases/{case}/artifacts", "alice", params={"type": "filesystem_timestamp", "limit": 500}).json()["items"]
                          if a["evidence_id"] == bad["id"]])

        # 6. quarantine hides the disk's rows and marks the graph stale
        from support import tamper_byte
        tamper_byte(self.svc.store.path_for(self.svc.repo.get_evidence(multi["id"]).storage_relpath), 100000)
        self.assertEqual(self.call("POST", f"/v1/evidence/{multi['id']}/verify", "alice").json()["result"], "mismatch")
        shown = self.call("GET", f"/v1/cases/{case}/artifacts", "alice", params={"type": "filesystem_timestamp", "limit": 500}).json()["items"]
        self.assertNotIn(multi["id"], {a["evidence_id"] for a in shown})
        self.assertEqual(self.submit("alice", multi["id"], {"tool": TOOL, "partition_artifact_id": mine[0]["id"]}).status_code, 409)


del SleuthKitApi
if __name__ == "__main__":
    unittest.main()
