"""Phase 13 graph behaviour on REAL `fls` output of REAL ext4 images (deleted, reallocated, name-ending-in-"(deleted)" cases built with mke2fs/debugfs):
`filesystem_entry` artifacts, which entries get timestamp artifacts, provenance, Phase 12 -> 13 staleness with history kept, and case scoping."""
import json
import sys
import unittest
import uuid
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import support_files  # noqa: E402
from support_graph import GraphCase  # noqa: E402

from argus_core.analysis import run_isolated  # noqa: E402
from argus_core.analysis.sleuthkit import SleuthKitFlsAdapter  # noqa: E402
from argus_core.graph.freshness import Freshness  # noqa: E402
from argus_core.graph.normalize import SleuthKitFlsNormalizer  # noqa: E402
from argus_core.models import AnalysisRun, Observation  # noqa: E402

FILES = {"a/keep.txt": (b"AAAA\n", 1700000000), "a/gone.txt": (b"x" * 3000, 1700000001), "b/other.txt": (b"BBB\n", 1700000002),
         "c/dgone.txt": (b"CC\n", 1700000003), "d/spoof (deleted)": (b"S\n", 1700000004)}
KW = dict(delete=("a/gone.txt", "c/dgone.txt"), rmdir=("c",), reuse={"b/reused.txt": b"NEW\n"})
LEGACY_KEYS = ("name_type", "meta_type", "allocation", "name_origin", "metadata", "metadata_attribution", "ambiguity", "crosscheck",
               "crosscheck_detail", "derived_parent_path", "derived_parent_inode", "parent_resolution")


class FsStates(GraphCase):
    def setUp(self):
        super().setUp()
        support_files.require_fls()
        support_files.require_ext_tools()
        self.ad = SleuthKitFlsAdapter()
        self.info = self.ad.probe()
        self.nz = list(self.nz) + [SleuthKitFlsNormalizer()]

    def image(self, name="s.img"):
        p = support_files.make_ext_image(self.tmp / name, FILES, **KW)
        return self.svc.ingest(self.alice, self.case.id, p), p

    def record(self, rec, path, *, legacy=False, cross=True):
        r = run_isolated(self.ad.build_argv(self.info, str(path)), cwd=str(self.tmp), limits=self.ad.limits)
        x = run_isolated(self.ad.crosscheck_build_argv(self.info, str(path)), cwd=str(self.tmp), limits=self.ad.limits) if cross else None
        parsed = self.ad.parse_with_input(r, str(path), crosscheck=x) if cross else self.ad.parse_with_input(r, str(path))
        self.assertFalse(parsed.failed, parsed.error)
        run_id, now = str(uuid.uuid4()), self.clock()
        vals = []
        for o in parsed.observations:
            if legacy:                                           # what a Phase 12 worker recorded: no Phase 13 fields, no states/crosscheck records
                if o.key in ("fls:states", "fls:crosscheck"):
                    continue
                if o.key.startswith("fls:entry:"):
                    e = json.loads(o.value_json)
                    for k in LEGACY_KEYS:
                        e.pop(k, None)
                    e["uid"], e["gid"], e["size"] = e.get("uid", 0), e.get("gid", 0), e.get("size", 0)
                    o = type(o)(o.kind, o.key, json.dumps(e, sort_keys=True))
            vals.append(o)
        obs = [Observation(str(uuid.uuid4()), run_id, rec.case_id, rec.id, o.kind, o.key, o.value_json, now) for o in vals]
        run = AnalysisRun(run_id, rec.case_id, rec.id, self.ad.name, self.info.version, self.info.path, "2" if legacy else self.ad.adapter_version,
                          "completed", "user:alice", now, now, rec.sha256, rec.sha256, list(r.argv), r.exit_code, {}, {}, "", "", None, len(obs), False)
        self.wsvc._anchor(self.wsvc.repo.record_analysis(run, obs))
        return run, obs

    def entries(self, version=None):
        return {(a.attrs["path"], a.attrs["allocation"]): a for a in self.svc.repo.artifacts_for_case(self.case.id, type="filesystem_entry")
                if version is None or a.normalizer_version == version}

    def stamps(self):
        return self.svc.repo.artifacts_for_case(self.case.id, type="filesystem_timestamp")

    def test_every_listed_entry_gets_one_entry_artifact_with_its_exact_state(self):
        rec, p = self.image()
        run, obs = self.record(rec, p)
        self.assertEqual(self.compute()["state"], "succeeded")
        e = self.entries()
        keep = e[("/a/keep.txt", "allocated_name")]
        self.assertEqual((keep.attrs["metadata_attribution"], keep.attrs["crosscheck"], keep.attrs["size_bytes"], keep.attrs["content"]),
                         ("inode_of_entry", "confirmed", 5, "not_examined"))
        self.assertEqual((keep.attrs["parent_resolution"], keep.attrs["derived_parent_path"]), ("unique_path_match", "/a"))
        gone = e[("/a/gone.txt", "unallocated_name_inode_reallocated")]
        self.assertEqual(gone.attrs["metadata_attribution"], "reallocated_inode")
        self.assertNotIn("size_bytes", gone.attrs)                          # the size printed under this name belongs to the file that reuses the inode
        self.assertEqual(gone.attrs["inode"], e[("/b/reused.txt", "allocated_name")].attrs["inode"])
        dg = e[("/c/dgone.txt", "unallocated_name")]
        self.assertEqual((dg.attrs["metadata_attribution"], dg.attrs["size_bytes"]), ("unallocated_inode", 3))
        spoof = e[("/d/spoof (deleted)", "ambiguous")]
        self.assertEqual((spoof.attrs["crosscheck"], spoof.attrs["ambiguity"], spoof.attrs["metadata_attribution"]), ("disagrees", "flags_disagree", "unverified"))
        self.assertNotIn("/$OrphanFiles", {k[0] for k in e})                 # virtual: not a file
        for a in e.values():                                                 # nothing here says deleted-and-recoverable, and no field states a deletion time
            self.assertEqual(a.attrs["content"], "not_examined")
            self.assertEqual(a.attrs["listing"], "uncertain")
            self.assertTrue(set(a.attrs) <= set(__import__("argus_core.graph.schema", fromlist=["TYPES"]).TYPES["filesystem_entry"]["attrs"]))
        # provenance: artifact -> entry observation + quality + crosscheck observation -> run
        keys = {o.id: o.key for o in obs}
        self.assertEqual(sorted(keys[i].split(":")[1] for i in keep.observation_ids), ["crosscheck", "entry", "quality"])
        self.assertEqual({keep.run_id}, {run.id})

    def test_timestamps_are_not_attributed_to_reallocated_or_ambiguous_names(self):
        rec, p = self.image()
        self.record(rec, p)
        self.compute()
        paths = {}
        for a in self.stamps():
            paths.setdefault(a.attrs["path"], []).append(a)
        self.assertNotIn("/a/gone.txt", paths)                              # its mtime is the NEW file's: it must not appear twice under two names
        self.assertNotIn("/d/spoof (deleted)", paths)                       # ambiguous
        self.assertEqual(len(paths["/b/reused.txt"]), 4)
        self.assertEqual({x.attrs["state"] for x in paths["/c/dgone.txt"]}, {"deleted_marker"})
        self.assertEqual({x.attrs["allocation"] for x in paths["/c/dgone.txt"]}, {"unallocated_name"})
        self.assertEqual({x.attrs["state"] for x in paths["/a/keep.txt"]}, {"listed"})

    def test_phase12_runs_become_stale_get_derived_states_and_history_is_kept(self):
        rec, p = self.image()
        with mock.patch.object(SleuthKitFlsNormalizer, "version", "3"):          # the Phase 12 normalizer VERSION (its artifacts are simulated by the new code)
            self.record(rec, p, legacy=True)
            old_run = self.compute()
        old = {x.id for x in self.stamps()}
        self.assertTrue(old)
        fr = Freshness(self.svc.repo, self.case.id)
        self.assertEqual((fr.latest_status["status"], fr.latest_status["reasons"][0]["code"]), ("stale", "version_changed"))
        new_run = self.compute()
        self.assertTrue(old <= {x.id for x in self.stamps()})                    # nothing deleted
        fr = Freshness(self.svc.repo, self.case.id)
        self.assertEqual({fr.artifact(x)["status"] for x in self.stamps() if x.id in old}, {"superseded"})
        self.assertEqual(fr.run(old_run["run"])["status"], "superseded")
        e = self.entries("4")
        # the legacy record only carried the name suffix: the reallocated state is derived from it, no cross-check exists, no parent is invented
        self.assertIn(("/a/gone.txt", "unallocated_name_inode_reallocated"), e)
        self.assertTrue(all("crosscheck" not in a.attrs for a in e.values()))
        self.assertIn(("/d/spoof (deleted)", "unallocated_name"), e)           # exactly the Phase 12 misreading, now visibly UNCONFIRMED (no crosscheck attr)
        self.assertEqual(self.compute()["state"], "succeeded")
        self.assertEqual(len({x.id for x in self.stamps()}), len(self.stamps()))

    def test_recompute_is_deterministic_and_idempotent(self):
        rec, p = self.image()
        self.record(rec, p)
        self.compute()
        first = sorted(a.id for a in self.svc.repo.artifacts_for_case(self.case.id))
        self.compute()
        self.assertEqual(first, sorted({a.id for a in self.svc.repo.artifacts_for_case(self.case.id)}))


if __name__ == "__main__":
    unittest.main()
