"""Sleuth Kit `mmls` over REAL HTTP end to end: REAL disk images (hand-assembled MBR + genuine ext4) uploaded, `sleuthkit_mmls` jobs run through the
worker (real runc when available), observations/quality/graph/report read back through the API. Split-role PostgreSQL variant:
test_api_postgres_split_roles.py. Skips loudly without mmls / e2fsprogs."""
import json
import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import support_files  # noqa: E402
import support_mmls_fixtures as fx  # noqa: E402
from test_api_sleuthkit import SleuthKitApi  # noqa: E402


class MmlsApi(SleuthKitApi):
    test_real_images_through_worker_graph_api_and_report = None            # inherited helpers only; the fls test lives in test_api_sleuthkit.py

    def test_mbr_disk_through_worker_graph_api_and_report(self):
        support_files.require_mmls()
        support_files.require_ext_tools()
        os.environ["ARGUS_MMLS_PATH"] = support_files.mmls_path()
        imgs = fx.build(self.tmp)
        case = self.call("POST", "/v1/cases", "alice", json={"name": "Disk", "description": ""}).json()["id"]
        ev = {n: self.upload("alice", case, f"{n}.img", imgs[n].read_bytes()) for n in ("two_ext4", "overlap", "badsig", "trunc_fatal")}
        ev["ext"] = self.upload("alice", case, "p.img", support_files.make_ext_image(self.tmp / "p.img").read_bytes())

        tools = {t["tool"]: t for t in self.call("GET", "/v1/tools", "alice").json()}
        self.assertTrue(tools["sleuthkit_mmls"]["integrated"])
        self.assertEqual(tools["sleuthkit_mmls"]["kinds"], ["mbr_disk"])
        self.assertEqual(tools["sleuthkit"]["kinds"], ["ext_fs"])                                    # fls is not offered partitioned disks

        j = {n: self.analyse(ev[n], tool="sleuthkit_mmls") for n in ("two_ext4", "overlap")}
        self.assertEqual({n: x["status"] for n, x in j.items()}, {"two_ext4": "succeeded", "overlap": "succeeded"})
        runs = self.call("GET", f"/v1/evidence/{ev['two_ext4']['id']}/analyses", "alice").json()
        runs = runs["items"] if isinstance(runs, dict) else runs
        self.assertEqual([(r["tool"], r["status"]) for r in runs], [("sleuthkit_mmls", "completed")])
        obs = self.call("GET", f"/v1/analyses/{runs[0]['id']}/observations", "alice", params={"limit": 500}).json()
        obs = obs["items"] if isinstance(obs, dict) else obs
        q = [o for o in obs if o["key"] == "mmls:quality"]
        self.assertEqual(len(q), 1)
        qv = q[0]["value"] if isinstance(q[0]["value"], dict) else json.loads(q[0]["value"])
        self.assertEqual((qv["table_quality"], qv["completeness_verified"]), ("no_issue_detected", False))

        # refusals: unsupported layout, wrong tool for the kind, fatal tool error
        self.assertEqual(self.analyse(ev["badsig"], tool="sleuthkit_mmls")["status"], "failed")
        self.assertEqual(self.analyse(ev["ext"], tool="sleuthkit_mmls")["status"], "failed")
        self.assertEqual(self.analyse(ev["two_ext4"], tool="sleuthkit")["status"], "failed")
        self.assertEqual(self.analyse(ev["trunc_fatal"], tool="sleuthkit_mmls")["status"], "failed")

        self.graph(case)
        arts = self.call("GET", f"/v1/cases/{case}/artifacts", "alice", params={"type": "disk_partition", "limit": 500}).json()["items"]
        self.assertEqual(len(arts), 4)                                                               # 2 + 2 partitions
        self.assertEqual({a["freshness"]["status"] for a in arts}, {"current"})
        self.assertEqual({a["schema_version"] for a in arts}, {4})
        self.assertEqual({a["attrs"]["table_quality"] for a in arts}, {"no_issue_detected", "uncertain"})
        self.assertEqual(sorted({a["attrs"]["start_sector"] for a in arts}), [2048, 4000, 8192])
        prov = self.call("GET", f"/v1/artifacts/{arts[0]['id']}/provenance", "alice").json()
        self.assertEqual(prov["tool"]["name"], "sleuthkit_mmls")
        self.assertNotIn("rootfs", str(prov).lower())
        rp = self.call("POST", f"/v1/cases/{case}/reports", "alice").json()
        lim = " ".join(self.call("GET", f"/v1/reports/{rp['id']}", "alice").json()["content"]["limitations"])
        self.assertIn("partition table quality 'uncertain'", lim)
        self.assertIn("partition table quality 'no_issue_detected'", lim)
        self.assertIn("NOT verified complete", lim)
        for who in ("bob", "root.admin"):
            self.assertEqual(self.call("GET", f"/v1/artifacts/{arts[0]['id']}", who).status_code, 403, who)
        r = self.call("POST", f"/v1/evidence/{ev['two_ext4']['id']}/analyses", "bob", json={"tool": "sleuthkit_mmls"})
        self.assertIn(r.status_code, (403, 404))


del SleuthKitApi
if __name__ == "__main__":
    unittest.main()
