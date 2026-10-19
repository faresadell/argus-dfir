"""Phase 13 WORKER + REAL runc + REAL Sleuth Kit `fls`: the job runs the tool TWICE inside the sandbox (body format, then long format as an independent
cross-check), persists both raw outputs, the state observations and the graph artifacts, and never touches the evidence. Both seccomp modes. Whole-image
and partition-aware jobs. Skips LOUDLY without runc / fls / mmls / e2fsprogs."""
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support_sandbox import require_runc  # noqa: E402
from support_worker import WorkerCase  # noqa: E402
from support_partition_jobs import PartitionJobs  # noqa: E402
import support_files  # noqa: E402
import support_partition_fixtures as pf  # noqa: E402

FILES = {"a/keep.txt": (b"AAAA\n", 1700000000), "a/gone.txt": (b"x" * 3000, 1700000001), "b/other.txt": (b"BBB\n", 1700000002),
         "c/dgone.txt": (b"CC\n", 1700000003), "d/spoof (deleted)": (b"S\n", 1700000004)}


class StatesInRunc(PartitionJobs, WorkerCase):
    seccomp_mode = "denylist"

    def setUp(self):
        self.backend = None
        super().setUp()
        support_files.require_fls()
        support_files.require_mmls()
        support_files.require_ext_tools()
        self.backend = require_runc(seccomp_mode=self.seccomp_mode)
        self.img = support_files.make_ext_image(self.tmp / "st.img", FILES, delete=("a/gone.txt", "c/dgone.txt"), rmdir=("c",),
                                                reuse={"b/reused.txt": b"NEW\n"})
        self.rec_img = self.svc.ingest(self.alice, self.case.id, self.img)

    def run_job(self, rec, tool="sleuthkit", art=None):
        v = self.svc.submit_analysis(self.alice, rec.id, tool, art) if art else self.submit(rec=rec, tool=tool)
        w = self.worker()
        self.assertTrue(w.run_once())
        return w, self.state(v.job.id)

    def obs(self, run_id):
        return {o.key: json.loads(o.value) for o in self.svc.repo.observations_for_run(run_id)}

    def test_whole_image_job_runs_the_tool_twice_and_keeps_both_raw_outputs(self):
        before = hashlib.sha256(self.img.read_bytes()).hexdigest()
        w, j = self.run_job(self.rec_img)
        self.assertEqual(j.state, "succeeded", j.detail)
        run = self.svc.repo.get_run(j.run_id)
        self.assertEqual(run.command[:1], ["/opt/fls/fls"])
        self.assertEqual(run.command[1:6], ["-f", "ext", "-r", "-p", "-m"])
        o = self.obs(run.id)
        xc = o["fls:crosscheck"]
        self.assertEqual((xc["status"], xc["exit_code"], xc["mismatch_count"]), ("disagreement", 0, 1))      # the real spoofed-name entry
        self.assertEqual(xc["argv"], ["/opt/fls/fls", "-f", "ext", "-r", "-p", "-l", "/input/" + run.command[-1].rsplit("/", 1)[-1]])
        raws = {r.stream: r for r in self.svc.repo.raw_outputs_for_run(run.id)}
        self.assertEqual(sorted(raws), ["stderr", "stdout", "stdout_crosscheck"])
        xraw = w.raw.read(raws["stdout_crosscheck"])
        self.assertEqual(hashlib.sha256(xraw).hexdigest(), xc["stdout_sha256"])
        host = subprocess.run([support_files.fls_path(), "-f", "ext", "-r", "-p", "-l", str(self.img)], capture_output=True).stdout
        self.assertEqual(xraw, host)                                                                       # sandbox output == host output
        ents = {v["path"]: v for k, v in o.items() if k.startswith("fls:entry:")}
        self.assertEqual(ents["/a/gone.txt"]["allocation"], "unallocated_name_inode_reallocated")
        self.assertEqual(ents["/a/keep.txt"]["allocation"], "allocated_name")
        self.assertEqual(ents["/d/spoof (deleted)"]["allocation"], "ambiguous")
        self.assertEqual(o["fls:states"]["content_recovered"], 0)
        self.assertEqual(o["fls:quality"]["listing_quality"], "uncertain")
        self.assertFalse(o["fls:quality"]["completeness_verified"])
        self.assertEqual(self.svc.repo.get_provenance(run.id).backend, "runc")
        self.assertEqual((run.evidence_sha256_before, run.evidence_sha256_after), (self.rec_img.sha256,) * 2)
        self.assertEqual(hashlib.sha256(self.img.read_bytes()).hexdigest(), before)
        self.assertEqual(list(w.cfg.work_dir.iterdir()), [])

    def test_graph_of_the_real_job_has_entries_with_provenance_to_both_observations(self):
        w, j = self.run_job(self.rec_img)
        self.assertEqual(self.compute_graph()["state"], "succeeded")
        arts = self.svc.repo.artifacts_for_case(self.case.id, type="filesystem_entry")
        by = {(a.attrs["path"], a.attrs["allocation"]): a for a in arts}
        self.assertIn(("/a/gone.txt", "unallocated_name_inode_reallocated"), by)
        keys = {o.id: o.key for o in self.svc.repo.observations_for_run(j.run_id)}
        self.assertEqual(sorted(keys[i].split(":")[1] for i in by[("/a/keep.txt", "allocated_name")].observation_ids), ["crosscheck", "entry", "quality"])
        self.assertTrue(all(a.run_id == j.run_id and a.case_id == self.case.id and a.evidence_id == self.rec_img.id for a in arts))
        rep = self.svc.generate_report(self.alice, self.case.id)
        text = rep.content_json
        self.assertIn("Recovered file content: 0", text)
        self.assertIn("reallocated", text)
        self.assertIn("ambiguous", text)

    def test_partition_job_also_cross_checks_through_the_view(self):
        d = Path(tempfile.mkdtemp(prefix="argus-p13r-"))
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        imgs = pf.build(d)
        rec, arts = self.disk_with_partitions(imgs["one_ext4"])
        w, j = self.run_job(rec, "sleuthkit_fls_partition", arts[0].id)
        self.assertEqual(j.state, "succeeded", j.detail)
        run = self.svc.repo.get_run(j.run_id)
        o = self.obs(run.id)
        self.assertEqual(o["fls:crosscheck"]["status"], "confirmed")
        self.assertEqual(o["fls:crosscheck"]["argv"][-2:], ["-l", "/input/partition.img"])               # no offset option in either execution
        self.assertNotIn("-o", o["fls:crosscheck"]["argv"] + run.command)
        self.assertEqual(sorted(r.stream for r in self.svc.repo.raw_outputs_for_run(run.id)), ["stderr", "stdout", "stdout_crosscheck"])
        self.compute_graph()
        ents = self.svc.repo.artifacts_for_case(self.case.id, type="filesystem_entry")
        self.assertTrue(ents and all(a.attrs["partition_artifact_id"] == arts[0].id for a in ents))
        self.assertTrue(all(a.attrs["crosscheck"] == "confirmed" for a in ents))
        self.assertEqual(list(w.cfg.work_dir.iterdir()), [])


class StatesInRuncAllowlist(StatesInRunc):
    seccomp_mode = "allowlist"


if __name__ == "__main__":
    unittest.main()
