"""Helpers for tests that need `disk_partition` artifacts of a REAL disk image: the real `mmls` is run on the evidence (in-process, through the real
adapter), recorded as an analysis run, and the real graph worker computes the artifacts. Mix into a WorkerCase."""
import uuid

import support_files
from argus_core.analysis import run_isolated
from argus_core.analysis.mmls import SleuthKitMmlsAdapter
from argus_core.models import AnalysisRun, Observation


class PartitionJobs:
    def mmls_record(self, rec, path):
        """Run the real mmls on `path` (the same bytes as `rec`) and record the run; returns the run."""
        ad = SleuthKitMmlsAdapter()
        info = ad.probe()
        r = run_isolated(ad.build_argv(info, str(path)), cwd=str(self.tmp), limits=ad.limits)
        parsed = ad.parse_with_input(r, str(path))
        assert not parsed.failed, parsed.error
        run_id, now = str(uuid.uuid4()), self.clock()
        obs = [Observation(str(uuid.uuid4()), run_id, rec.case_id, rec.id, o.kind, o.key, o.value_json, now) for o in parsed.observations]
        run = AnalysisRun(run_id, rec.case_id, rec.id, ad.name, info.version, info.path, ad.adapter_version, "completed", "user:alice", now, now,
                          rec.sha256, rec.sha256, list(r.argv), r.exit_code, {}, {}, "", "", None, len(obs), False)
        self.wsvc._anchor(self.wsvc.repo.record_analysis(run, obs))
        return run

    def compute_graph(self, case=None, who=None, wid="w1"):
        st = self.svc.request_graph(who or self.alice, (case or self.case).id, None)
        w = self.worker(wid=wid)
        assert w.run_graph_once()
        return self.svc.repo.graph_request_state(st["request"].id)

    def partitions(self, rec, case=None):
        arts = self.svc.repo.artifacts_for_case((case or self.case).id, type="disk_partition", evidence_id=rec.id)
        return sorted(arts, key=lambda a: (a.attrs["table"], a.attrs["entry"]))

    def ingest_disk(self, path, who=None, case=None):
        return self.svc.ingest(who or self.alice, (case or self.case).id, path)

    def disk_with_partitions(self, path, **kw):
        """ingest + mmls run + graph; returns (evidence record, [disk_partition artifacts])"""
        rec = self.ingest_disk(path, **kw)
        self.mmls_record(rec, path)
        self.compute_graph()
        return rec, self.partitions(rec)
