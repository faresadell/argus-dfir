"""Graph over REAL Sleuth Kit `mmls` output on REAL MBR disk images (hand-assembled MBR + genuine ext4 partitions). Real tool, real adapter, run recorded,
then the real worker computes the graph. Reused on real PostgreSQL (test_graph_postgres.py). Skips loudly without mmls / e2fsprogs."""
import sys
import unittest
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import support_files  # noqa: E402
import support_mmls_fixtures as fx  # noqa: E402
from support_graph import GraphCase  # noqa: E402

from argus_core.analysis import run_isolated  # noqa: E402
from argus_core.analysis.mmls import SleuthKitMmlsAdapter  # noqa: E402
from argus_core.graph.freshness import Freshness  # noqa: E402
from argus_core.graph.normalize import SleuthKitMmlsNormalizer  # noqa: E402
from argus_core.models import AnalysisRun, Observation  # noqa: E402


class RealMmlsGraph(GraphCase):
    def setUp(self):
        super().setUp()
        support_files.require_mmls()
        support_files.require_ext_tools()
        self.ad = SleuthKitMmlsAdapter()
        self.info = self.ad.probe()
        self.nz = list(self.nz) + [SleuthKitMmlsNormalizer()]
        self.imgs = fx.build(self.tmp)

    def record(self, name):
        path = self.imgs[name]
        rec = self.svc.ingest(self.alice, self.case.id, path)
        r = run_isolated(self.ad.build_argv(self.info, str(path)), cwd=str(self.tmp), limits=self.ad.limits)
        parsed = self.ad.parse_with_input(r, str(path))
        self.assertFalse(parsed.failed, parsed.error)
        run_id, now = str(uuid.uuid4()), self.clock()
        obs = [Observation(str(uuid.uuid4()), run_id, rec.case_id, rec.id, o.kind, o.key, o.value_json, now) for o in parsed.observations]
        run = AnalysisRun(run_id, rec.case_id, rec.id, self.ad.name, self.info.version, self.info.path, self.ad.adapter_version, "completed",
                          "user:alice", now, now, rec.sha256, rec.sha256, list(r.argv), r.exit_code, {}, {}, "", "", None, len(obs), False)
        self.wsvc._anchor(self.wsvc.repo.record_analysis(run, obs))
        return rec, run

    def parts(self):
        return sorted(self.svc.repo.artifacts_for_case(self.case.id, type="disk_partition"), key=lambda a: (a.evidence_id, a.attrs["start_sector"]))

    def test_partition_rows_become_disk_partition_artifacts_with_the_tool_values_and_quality(self):
        rec, run = self.record("two_ext4")
        self.assertEqual(self.compute()["state"], "succeeded")
        arts = self.parts()
        self.assertEqual([(a.attrs["start_sector"], a.attrs["end_sector"], a.attrs["length_sectors"], a.attrs["type_code"]) for a in arts],
                         [(2048, 6143, 4096, 0x83), (8192, 12287, 4096, 0x83)])
        self.assertEqual({a.attrs["table_quality"] for a in arts}, {"no_issue_detected"})
        self.assertEqual({(a.schema_version, a.tool, a.normalizer, a.normalizer_version, a.run_id) for a in arts},
                         {(4, "sleuthkit_mmls", "sleuthkit-mmls", "1", run.id)})
        self.assertTrue(all(a.time is None for a in arts))
        self.assertEqual(Freshness(self.svc.repo, self.case.id).latest_status["status"], "current")

    def test_damaged_tables_carry_their_quality_into_the_artifacts(self):
        for n, q in (("overlap", "uncertain"), ("zero_len", "uncertain"), ("extended", "uncertain")):
            self.record(n)
        self.assertEqual(self.compute()["state"], "succeeded")
        by_ev = {}
        for a in self.parts():
            by_ev.setdefault(a.evidence_id, set()).add(a.attrs["table_quality"])
        self.assertEqual(list(by_ev.values()), [{"uncertain"}] * 3)

    def test_recompute_is_idempotent(self):
        self.record("two_ext4")
        self.compute()
        first = [a.id for a in self.parts()]
        self.compute()
        self.assertEqual([a.id for a in self.parts()], first)

    def test_report_states_the_table_quality_and_what_is_not_covered(self):
        rec, _run = self.record("overlap")
        self.compute()
        import json
        text = " ".join(json.loads(self.svc.generate_report(self.alice, self.case.id).content_json)["limitations"])
        self.assertIn("partition table quality 'uncertain'", text)
        self.assertIn("NOT verified complete", text)


if __name__ == "__main__":
    unittest.main()
