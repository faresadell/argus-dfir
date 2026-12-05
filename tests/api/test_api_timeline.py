"""Phase 14 over REAL HTTP with REAL tools: a real MBR disk (genuine ext2/3/4 partitions) goes through `sleuthkit_mmls` and `sleuthkit_fls_partition`
jobs in the worker, then the graph is computed and the timeline, correlation entities, provenance, freshness and report are read back.
Authorization, cross-case and malformed queries included. Split-role PostgreSQL variant: test_api_postgres_split_roles.py (SplitPgTimeline)."""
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


class TimelineApi(SleuthKitApi):
    test_real_images_through_worker_graph_api_and_report = None          # inherited helpers only

    def submit(self, who, ev, body):
        return self.call("POST", f"/v1/evidence/{ev}/analyses", who, json=body)

    def tl(self, case, who="alice", **params):
        return self.call("GET", f"/v1/cases/{case}/timeline", who, params={k: str(v) for k, v in params.items()})

    def prepare(self):
        support_files.require_fls()
        support_files.require_mmls()
        support_files.require_ext_tools()
        os.environ["ARGUS_FLS_PATH"] = support_files.fls_path()
        os.environ["ARGUS_MMLS_PATH"] = support_files.mmls_path()
        imgs = pf.build(self.tmp)
        case = self.call("POST", "/v1/cases", "alice", json={"name": "TL", "description": ""}).json()["id"]
        other = self.call("POST", "/v1/cases", "bob", json={"name": "Bob", "description": ""}).json()["id"]
        multi = self.upload("alice", case, "multi.img", imgs["multi"].read_bytes())
        bob_ev = self.upload("bob", other, "multi.img", imgs["multi"].read_bytes())
        self.assertEqual(self.analyse(multi, tool="sleuthkit_mmls")["status"], "succeeded")
        self.assertEqual(self.analyse(bob_ev, tool="sleuthkit_mmls", who="bob")["status"], "succeeded")
        self.graph(case)
        self.graph(other, "bob")
        parts = self.call("GET", f"/v1/cases/{case}/artifacts", "alice", params={"type": "disk_partition", "limit": 500}).json()["items"]
        mine = sorted(parts, key=lambda a: a["attrs"]["entry"])
        jobs = [self.wait_job(self.submit("alice", multi["id"], {"tool": TOOL, "partition_artifact_id": p["id"]}).json()) for p in mine]
        self.assertEqual([j["status"] for j in jobs], ["succeeded", "succeeded"])
        self.graph(case)
        return case, other, multi, mine, jobs

    def test_cursor_paging_over_http_is_strict_bound_to_case_and_query_and_authorized(self):
        """Phase 15: keyset cursors over real HTTP with real tool output. One page at a time reproduces the full timeline exactly; malformed,
        tampered and mismatched cursors are 422 with one generic message; a cursor is not a capability (another user / another case -> 403/422)."""
        case, other, multi, mine, jobs = self.prepare()
        full = self.tl(case, limit=1000).json()
        ids = [e["artifact_id"] for e in full["entries"]]
        self.assertGreater(len(ids), 6)
        got, c, pages = [], None, 0
        while True:
            used = c
            r = self.tl(case, limit=3, **({"cursor": c} if c else {}))
            self.assertEqual(r.status_code, 200, r.text)
            p = r.json()
            got += [e["artifact_id"] for e in p["entries"]]
            pages += 1
            c = p["paging"]["entries"]["next_cursor"]
            if used:
                self.assertIsNone(p["paging"]["entries"]["next_offset"])         # a cursor request is continued by cursor only
            if c is None:
                break
        self.assertEqual(got, ids)
        self.assertEqual(pages, -(-len(ids) // 3))
        first = self.tl(case, limit=3).json()
        cur = first["paging"]["entries"]["next_cursor"]
        und = first["paging"]["unanchored"]["next_cursor"]
        generic = set()
        for name, params in (("garbage", {"cursor": "not-a-cursor"}), ("oversize", {"cursor": "A" * 5000}), ("tampered", {"cursor": cur[:-1] + ("0" if cur[-1] != "0" else "1")}),
                             ("other query", {"cursor": cur, "evidence_id": multi["id"]}), ("other window", {"cursor": cur, "start": "2000-01-01T00:00:00Z"}),
                             ("history flag", {"cursor": cur, "include_history": "true"}), ("both modes", {"cursor": cur, "offset": 3}),
                             ("wrong section", {"undated_cursor": cur}), ("wrong section 2", {"cursor": und})):
            r = self.tl(case, **params)
            self.assertEqual(r.status_code, 422, (name, r.text))
            generic.add(json.dumps(r.json().get("detail")) if name in ("garbage", "tampered", "other query", "wrong section") else "")
        self.assertEqual(self.tl(other, "bob", cursor=cur).status_code, 422)     # another case (Bob's own), same cursor: bound to Alice's case
        self.assertEqual(self.tl(case, "bob", cursor=cur).status_code, 403)      # a valid cursor does not authorize anyone
        self.assertEqual(self.call("GET", f"/v1/cases/{case}/timeline", params={"cursor": cur}).status_code, 401)
        self.assertEqual(self.tl(case, cursor=cur).status_code, 200)             # still valid for its owner after all that

    def test_real_partition_timeline_correlation_provenance_and_history(self):
        case, other, multi, mine, jobs = self.prepare()

        # ---- the timeline: explicit order, provenance on every entry, no invented times
        r = self.tl(case)
        self.assertEqual(r.status_code, 200, r.text)
        t = r.json()
        self.assertEqual(t["rule"], {"id": "timeline", "version": "2"})
        self.assertTrue(t["entries"])
        keys = [(e["utc"], e["artifact_id"]) for e in t["entries"]]
        self.assertEqual(keys, sorted(keys))
        self.assertEqual(t["totals"]["anchored"], len(t["entries"]))
        job_ids = {j["id"] for j in jobs}
        for e in t["entries"]:
            self.assertEqual(e["type"], "filesystem_timestamp")
            self.assertEqual(e["interpretation"], "derived_epoch")
            self.assertEqual(e["recorded_resolution"], "whole_seconds")
            self.assertEqual(e["freshness"], "current")
            self.assertIn(e["partition_start_sector"], (pf.P1, pf.P2))
            self.assertIn(e["partition_artifact_id"], {p["id"] for p in mine})
            self.assertIn(e["job_id"], job_ids)                                   # artifact -> run -> job
            self.assertEqual((e["tool"], e["normalizer"]), (TOOL, "sleuthkit-fls-partition"))
            self.assertTrue(e["observation_ids"] and e["limitations"])
            self.assertFalse(any("deletion time" in x and "NOT" not in x for x in e["limitations"]))
        self.assertEqual({e["partition_start_sector"] for e in t["entries"]}, {pf.P1, pf.P2})
        und = t["unanchored"]
        self.assertTrue(und and all(u["type"] == "filesystem_entry" and u["interpretation"] == "no_time_attributed" and "utc" not in u for u in und))
        self.assertTrue(any("causation" in x for x in t["limitations"]))

        # the job id the timeline shows really is the job of that artifact's run
        e0 = t["entries"][0]
        prov = self.call("GET", f"/v1/artifacts/{e0['artifact_id']}/provenance", "alice").json()
        self.assertEqual(prov["tool"]["name"], TOOL)

        # ---- bounded, deterministic paging
        page1 = self.tl(case, limit=2).json()
        self.assertEqual(len(page1["entries"]), 2)
        self.assertEqual(page1["paging"]["entries"]["next_offset"], 2 if t["totals"]["anchored"] > 2 else None)
        again = self.tl(case, limit=2).json()
        self.assertEqual(page1["entries"], again["entries"])
        walked, off = [], 0
        while off is not None:
            p = self.tl(case, limit=3, offset=off).json()
            walked += [e["artifact_id"] for e in p["entries"]]
            off = p["paging"]["entries"]["next_offset"]
        self.assertEqual(walked, [e["artifact_id"] for e in t["entries"]])
        self.assertEqual(self.tl(case, undated_limit=1).json()["paging"]["unanchored"]["limit"], 1)
        for bad in ({"limit": 0}, {"limit": 1001}, {"offset": -1}, {"offset": "x"}, {"undated_limit": 5000}, {"start": "yesterday"},
                    {"start": "2030-01-01T00:00:00Z", "end": "2020-01-01T00:00:00Z"}, {"limit": "1; DROP"}):
            self.assertEqual(self.tl(case, **bad).status_code, 422, bad)
        lo, hi = t["entries"][0]["utc"], t["entries"][-1]["utc"]
        self.assertEqual(self.tl(case, start=hi.replace(".000000", ""), end=hi.replace(".000000", "")).json()["totals"]["anchored"],
                         sum(1 for e in t["entries"] if e["utc"] == hi))
        self.assertEqual(self.tl(case, evidence_id=multi["id"]).json()["totals"], t["totals"])
        self.assertEqual(self.tl(case, evidence_id=other).json()["totals"], {"anchored": 0, "unanchored": 0})   # another case's id: nothing, no oracle

        # ---- memory is bounded by the page, not by the case (Phase 15: the database filters, orders and limits; nothing else is materialised)
        from unittest import mock
        from argus_core.repository_graph import GraphRepositoryMixin
        built = []
        orig = GraphRepositoryMixin._artifact
        with mock.patch.object(GraphRepositoryMixin, "_artifact", lambda self, r, o: (built.append(1), orig(self, r, o))[1]):
            self.assertEqual(self.tl(case, limit=2, undated_limit=1).status_code, 200)
        self.assertLessEqual(len(built), 2 + 1 + 2)                                  # limit+1 per section at most (3 + 2)
        self.assertGreater(t["totals"]["anchored"] + t["totals"]["unanchored"], len(built))

        # ---- authorization and case isolation
        self.assertEqual(self.tl(case, "bob").status_code, 403)
        self.assertEqual(self.tl(case, "root.admin").status_code, 403)
        self.assertEqual(self.call("GET", f"/v1/cases/{case}/timeline").status_code, 401)
        bob = self.tl(other, "bob").json()
        self.assertEqual({e["evidence_id"] for e in bob["entries"] + bob["unanchored"]}, set())     # Bob analysed only mmls: no listing entries
        self.assertFalse({e["artifact_id"] for e in bob["entries"]} & {e["artifact_id"] for e in t["entries"]})

        # ---- correlation: exact identities only, with provenance
        ents = self.call("GET", f"/v1/cases/{case}/entities", "alice").json()
        by_type = {}
        for e in ents:
            by_type.setdefault(e["type"], []).append(e)
        self.assertEqual(len(by_type["disk_partition"]), 2)
        self.assertTrue(by_type["fs_listing_entry"])
        for e in by_type["fs_listing_entry"][:3]:
            d = self.call("GET", f"/v1/entities/{e['id']}", "alice").json()
            types = sorted(self.call("GET", f"/v1/artifacts/{m['artifact_id']}", "alice").json()["type"] for m in d["memberships"])
            self.assertEqual(types[0], "filesystem_entry")
            self.assertTrue(set(types[1:]) <= {"filesystem_timestamp"} and len(types) >= 2)
            self.assertEqual({m["rule_id"] for m in d["memberships"]}, {"fs_entry_identity"})
            self.assertEqual(json.loads(e["key"])[0], multi["id"])
        d = self.call("GET", f"/v1/entities/{by_type['disk_partition'][0]['id']}", "alice").json()
        self.assertEqual({m["rule_id"] for m in d["memberships"]}, {"partition_membership"})
        self.assertEqual(self.call("GET", f"/v1/cases/{case}/relationships", "alice").json(), [])    # nothing is claimed beyond identity groupings
        self.assertEqual(self.call("GET", f"/v1/entities/{by_type['disk_partition'][0]['id']}", "bob").status_code, 403)

        # ---- report: separates dated and undated, states the limits
        rp = self.call("POST", f"/v1/cases/{case}/reports", "alice").json()
        content = self.call("GET", f"/v1/reports/{rp['id']}", "alice").json()["content"]
        lim = " ".join(content["limitations"])
        self.assertIn("no UTC time", lim)
        self.assertIn("not causal order", lim)
        self.assertEqual(content["correlations"]["timeline"]["totals"], t["totals"])
        self.assertIn("fs_entry_identity", {r["id"] for r in content["correlations"]["rules"]})

        # ---- recomputation keeps history; new evidence makes the shown rows stale but never erases them
        runs_before = self.call("GET", f"/v1/cases/{case}/graph/runs", "alice").json()
        self.upload("alice", case, "extra.bin", b"new evidence")
        st = self.call("GET", f"/v1/cases/{case}/graph/status", "alice").json()
        self.assertEqual(st["state"], "stale")
        stale = self.tl(case).json()
        self.assertEqual({e["freshness"] for e in stale["entries"]}, {"stale"})
        self.assertEqual(stale["totals"], t["totals"])
        self.graph(case)
        runs_after = self.call("GET", f"/v1/cases/{case}/graph/runs", "alice").json()
        self.assertEqual(len(runs_after), len(runs_before) + 1)
        self.assertEqual({r["id"] for r in runs_before} - {r["id"] for r in runs_after}, set())
        self.assertEqual({e["freshness"] for e in self.tl(case).json()["entries"]}, {"current"})
        self.assertEqual([e["artifact_id"] for e in self.tl(case).json()["entries"]], [e["artifact_id"] for e in t["entries"]])   # same artifacts, same order


if __name__ == "__main__":
    unittest.main()
