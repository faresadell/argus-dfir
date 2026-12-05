"""WORKER + REAL runc + REAL Sleuth Kit `fls` on a bounded view of a partition of a REAL MBR disk (genuine ext2/3/4 inside). The disk_partition artifacts
come from the real `mmls` and the real graph worker (support_partition_jobs). Queue -> re-validation against the evidence copy -> bounded view -> sandboxed
fls -> persisted run (observations incl. fs:partition and fls:quality, raw output, provenance) -> graph. Run in both seccomp modes. Skips LOUDLY without
runc / fls / mmls / e2fsprogs. SYNTHETIC elements are labelled."""
import hashlib
import json
import subprocess
import sys
import tempfile
import shutil
import unittest
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support_sandbox import require_runc  # noqa: E402
from support_worker import WorkerCase  # noqa: E402
from support_partition_jobs import PartitionJobs  # noqa: E402
import support_files  # noqa: E402
import support_partition_fixtures as pf  # noqa: E402

from argus_core.errors import ValidationError  # noqa: E402

TOOL = "sleuthkit_fls_partition"


class PartitionInRunc(PartitionJobs, WorkerCase):
    seccomp_mode = "denylist"

    def setUp(self):
        self.backend = None
        super().setUp()
        support_files.require_fls()
        support_files.require_mmls()
        support_files.require_ext_tools()
        self.backend = require_runc(seccomp_mode=self.seccomp_mode)
        d = Path(tempfile.mkdtemp(prefix="argus-p12r-"))
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        self.imgs = pf.build(d)

    def job(self, rec, art_id, who=None):
        return self.svc.submit_analysis(who or self.alice, rec.id, TOOL, art_id)

    def run_one(self, view):
        w = self.worker()
        self.assertTrue(w.run_once())
        return w, self.state(view.job.id)

    def obs(self, run_id):
        return {o.key: json.loads(o.value) for o in self.svc.repo.observations_for_run(run_id)}

    # ---- positive -------------------------------------------------------------------------------------------------------------------------
    def test_ext4_ext3_ext2_partitions_end_to_end(self):
        for t in ("ext4", "ext3", "ext2"):
            with self.subTest(fs=t):
                path = self.imgs[f"one_{t}"]
                rec, arts = self.disk_with_partitions(path)
                self.assertEqual(len(arts), 1)
                before = (rec.sha256, path.read_bytes())
                v = self.job(rec, arts[0].id)
                self.assertEqual(v.job.partition_artifact_id, arts[0].id)
                w, j = self.run_one(v)
                self.assertEqual(j.state, "succeeded", j.detail)
                run = self.svc.repo.get_run(j.run_id)
                host = subprocess.run([support_files.fls_path(), "-V"], capture_output=True, text=True).stdout.split()[-1]
                self.assertEqual((run.tool, run.status, run.tool_version), (TOOL, "completed", host))
                self.assertEqual((run.evidence_sha256_before, run.evidence_sha256_after), (rec.sha256, rec.sha256))
                self.assertEqual(run.tool_path, "runc:/opt/fls/fls")
                self.assertEqual(run.command[-1], "/input/partition.img")                                 # no -o: the tool sees a bounded view only
                self.assertNotIn("-o", run.command)
                o = self.obs(run.id)
                ents = {v["path"]: v for k, v in o.items() if k.startswith("fls:entry:")}
                self.assertEqual((ents["/docs/a.txt"]["mtime"], ents["/docs/a.txt"]["size"]), (1714557600, 6))
                p = o["fs:partition"]
                self.assertEqual((p["artifact_id"], p["start_sector"], p["length_sectors"], p["sector_size_bytes"], p["slot"], p["evidence_sha256"]),
                                 (arts[0].id, pf.P1, len(self.imgs[f"fs_{t}"].read_bytes()) // 512, 512, "000:000", rec.sha256))
                self.assertEqual(p["mmls_run_id"], arts[0].run_id)
                raw = path.read_bytes()[p["start_byte"]:p["start_byte"] + p["length_bytes"]]
                self.assertEqual(p["view_sha256"], hashlib.sha256(raw).hexdigest())
                self.assertIs(o["fls:quality"]["completeness_verified"], False)
                # real tool on the whole disk with -o gives the same listing as the sandboxed run on the view
                host_out = subprocess.run([support_files.fls_path(), "-f", "ext", "-r", "-p", "-m", "/", "-o", str(pf.P1), str(path)], capture_output=True).stdout
                self.assertEqual(w.raw.read({r.stream: r for r in self.svc.repo.raw_outputs_for_run(run.id)}["stdout"]), host_out)
                prov = self.svc.repo.get_provenance(run.id)
                self.assertEqual((prov.backend, prov.isolation["user"]["uid"], prov.isolation["no_new_privileges"], prov.isolation["rootfs_readonly"]),
                                 ("runc", 65534, True, True))
                self.assertEqual(prov.isolation["capabilities"]["effective"], [])
                self.assertEqual(list(w.cfg.work_dir.iterdir()), [])                                   # view and copy are gone
                self.assertEqual((self.svc.repo.get_evidence(rec.id).sha256, path.read_bytes()), before)

    def test_two_partitions_are_two_jobs_and_a_duplicate_is_not_queued_twice(self):
        rec, arts = self.disk_with_partitions(self.imgs["multi"])
        self.assertEqual(len(arts), 2)
        v0, v1 = self.job(rec, arts[0].id), self.job(rec, arts[1].id)
        self.assertNotEqual(v0.job.id, v1.job.id)
        self.assertEqual(self.job(rec, arts[0].id).job.id, v0.job.id)                                  # same partition, still active: no second job
        paths = {}
        w = self.worker()
        self.assertTrue(w.run_once())
        self.assertTrue(w.run_once())
        for v in (v0, v1):
            j = self.state(v.job.id)
            self.assertEqual(j.state, "succeeded", j.detail)
            paths[v.job.id] = {x["path"] for k, x in self.obs(j.run_id).items() if k.startswith("fls:entry:")}
        self.assertIn("/docs/a.txt", paths[v0.job.id])
        self.assertIn("/other/c.txt", paths[v1.job.id])
        self.assertNotIn("/other/c.txt", paths[v0.job.id])
        self.assertNotEqual(self.job(rec, arts[0].id).job.id, v0.job.id)                               # finished: a new request is a new job

    def test_graph_artifacts_name_their_partition_and_survive_a_recompute(self):
        rec, arts = self.disk_with_partitions(self.imgs["multi"])
        for a in arts:
            self.run_one(self.job(rec, a.id))
        self.assertEqual(self.compute_graph()["state"], "succeeded")
        fs = self.svc.repo.artifacts_for_case(self.case.id, type="filesystem_timestamp")
        self.assertTrue(fs)
        by_part = {}
        for a in fs:
            self.assertEqual((a.tool, a.normalizer, a.schema_version, a.evidence_id), (TOOL, "sleuthkit-fls-partition", 5, rec.id))
            self.assertIn(a.attrs["partition_artifact_id"], {x.id for x in arts})
            by_part.setdefault(a.attrs["partition_start_sector"], set()).add(a.attrs["path"])
            self.assertIn(a.attrs["listing"], ("no_issue_detected", "uncertain", "known_incomplete"))
        self.assertEqual(sorted(by_part), [pf.P1, pf.P2])
        self.assertIn("/docs/a.txt", by_part[pf.P1])
        self.assertIn("/other/c.txt", by_part[pf.P2])
        ids = sorted(a.id for a in fs)
        self.compute_graph(wid="w2")
        self.assertEqual(sorted(a.id for a in self.svc.repo.artifacts_for_case(self.case.id, type="filesystem_timestamp")), ids)

    # ---- fail closed: nothing misleading is published -------------------------------------------------------------------------------------
    def fail_case(self, name, entry, reason):
        path = self.imgs[name]
        rec, arts = self.disk_with_partitions(path)
        art = [a for a in arts if (a.attrs["table"], a.attrs["entry"]) == entry][0]
        if entry[0] != 0:                    # logical partitions never enter the queue
            with self.assertRaises(ValidationError):
                self.job(rec, art.id)
            self.assertEqual([x for x in self.svc.repo.jobs_for_evidence(rec.id) if x.job.tool == TOOL], [])
            self.assertIn(reason, [e.payload["details"].get("reason", "")[len("partition_"):] for e in self.svc.repo.audit_chain()
                                   if e.payload["action"] == "analysis_rejected" and e.payload["details"].get("reason", "").startswith("partition_")])
            return rec
        w, j = self.run_one(self.job(rec, art.id))
        self.assertEqual(j.state, "failed")
        self.assertEqual(j.detail.get("reason"), reason, j.detail)
        self.assertIsNone(j.run_id)
        self.assertEqual([r for r in self.svc.repo.runs_for_evidence(rec.id) if r.tool == TOOL], [])
        self.assertEqual(list(w.cfg.work_dir.iterdir()), [])
        self.assertEqual(self.svc.repo.get_evidence(rec.id).state, "available")
        self.assertIn(reason, [e.payload["details"].get("reason") for e in self.svc.repo.audit_chain() if e.payload.get("action") == "analysis_rejected"])
        return rec

    def test_real_layouts_are_refused_with_a_structured_reason_and_no_artifacts(self):
        for name, entry, reason in (("beyond_end", (0, 1), "partition_end_beyond_evidence"), ("overlap", (0, 0), "overlapping_partitions"),
                                    ("zeros_typed_linux", (0, 0), "not_ext_filesystem"), ("ext_typed_ntfs", (0, 0), "unsupported_partition_type"),
                                    ("extended", (1, 0), "logical_partition_unsupported")):
            with self.subTest(layout=name):
                self.setUp_fresh_case()
                rec = self.fail_case(name, entry, reason)
                self.compute_graph()
                self.assertEqual([a for a in self.svc.repo.artifacts_for_case(self.case.id, type="filesystem_timestamp", evidence_id=rec.id)], [])

    def setUp_fresh_case(self):
        self.case = self.svc.create_case(self.alice, f"case-{uuid.uuid4().hex[:6]}")

    def test_synthetic_artifact_that_disagrees_with_the_evidence_is_refused_by_the_worker(self):
        """SYNTHETIC: a disk_partition artifact whose numbers do not match the MBR of the evidence (e.g. written by a buggy or hostile normalizer)."""
        rec, arts = self.disk_with_partitions(self.imgs["multi"])
        from dataclasses import replace
        bad = replace(arts[0], attrs={**arts[0].attrs, "start_sector": arts[0].attrs["start_sector"] + 1, "length_sectors": arts[0].attrs["length_sectors"] - 1})
        orig = type(self.wsvc.repo).get_artifact
        w = self.worker()
        v = self.job(rec, arts[0].id)
        calls = {}

        def fake(self_, aid):
            a = orig(self_, aid)
            return bad if aid == arts[0].id else a
        type(self.wsvc.repo).get_artifact = fake
        try:
            self.assertTrue(w.run_once())
        finally:
            type(self.wsvc.repo).get_artifact = orig
        j = self.state(v.job.id)
        self.assertEqual((j.state, j.detail.get("reason")), ("failed", "mbr_mismatch"))

    def test_tampered_evidence_is_quarantined_and_never_listed(self):
        from support import tamper_byte
        rec, arts = self.disk_with_partitions(self.imgs["one_ext4"])
        tamper_byte(self.svc.store.path_for(self.svc.repo.get_evidence(rec.id).storage_relpath), pf.P1 * 512 + 5000)
        w, j = self.run_one(self.job(rec, arts[0].id))
        self.assertEqual(j.state, "failed")
        self.assertIsNone(j.run_id)
        self.assertEqual(self.svc.repo.get_evidence(rec.id).state, "quarantined")

    # ---- requests that must never reach the queue ---------------------------------------------------------------------------------------
    def test_bad_requests_are_refused_at_submission(self):
        rec, arts = self.disk_with_partitions(self.imgs["multi"])
        other = self.svc.ingest(self.alice, self.case.id, self.imgs["one_ext4"])
        bob_rec = self.svc.ingest(self.bob, self.bob_case.id, self.imgs["multi"]) if hasattr(self, "bob_case") else None
        for who, ev, art, why in ((self.alice, rec, None, "no partition"), (self.alice, rec, "", "empty id"), (self.alice, rec, "x" * 200, "long id"),
                                  (self.alice, rec, str(uuid.uuid4()), "unknown id"), (self.alice, other, arts[0].id, "artifact of another evidence item")):
            with self.subTest(case=why):
                with self.assertRaises(ValidationError):
                    self.svc.submit_analysis(who, ev.id, TOOL, art)
        with self.assertRaises(ValidationError):
            self.svc.submit_analysis(self.alice, rec.id, "sleuthkit_mmls", arts[0].id)                  # a partition id for a tool that takes none
        with self.assertRaises(ValidationError):
            self.svc.submit_analysis(self.alice, rec.id, "sleuthkit", arts[0].id)
        self.assertEqual([j for j in self.svc.repo.jobs_for_evidence(rec.id) if j.job.tool == TOOL], [])

    def test_tool_status_lists_the_partition_tool(self):
        self.worker()
        row = [r for r in self.svc.tool_status() if r["tool"] == TOOL][0]
        self.assertEqual((row["state"], row["sandboxed"], row["kinds"]), ("available", True, ["mbr_disk"]))


class PartitionInRuncAllowlist(PartitionInRunc):
    seccomp_mode = "allowlist"


if __name__ == "__main__":
    unittest.main()
