"""Graph correlation over REAL qpdf (and real ExifTool) output. Each PDF is hand-built (support_files.make_info_pdf), run through the real
tool with the real adapter, recorded as an analysis run, then the real worker computes the graph. Nothing here is synthetic tool output,
except the one test explicitly labelled SYNTHETIC. Skips loudly if qpdf is missing."""
import sys
import unittest
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import support_files  # noqa: E402
from support_graph import GraphCase  # noqa: E402

from argus_core.analysis import run_isolated  # noqa: E402
from argus_core.analysis.exiftool import ExifToolAdapter  # noqa: E402
from argus_core.analysis.qpdf import QpdfAdapter  # noqa: E402
from argus_core.graph.normalize import QpdfNormalizer  # noqa: E402
from argus_core.models import AnalysisRun, Observation  # noqa: E402

CLAIM_PLUS2 = {"CreationDate": "D:20240501100000+02'00'"}      # = 2024-05-01T08:00:00Z
CLAIM_UTC = {"CreationDate": "D:20240501080000Z"}               # same instant, other spelling
CLAIM_OTHER = {"CreationDate": "D:20240502080000Z"}
CLAIM_NOZONE = {"CreationDate": "D:20240501080000"}


class RealQpdfGraph(GraphCase):
    def setUp(self):
        super().setUp()
        support_files.require_qpdf()
        self.qad = QpdfAdapter()
        self.qinfo = self.qad.probe()

    def pdf(self, name, info):
        p = support_files.make_info_pdf(self.tmp / name, info)
        return self.svc.ingest(self.alice, self.case.id, p), p

    def record_real(self, rec, path, adapter, info):
        r = run_isolated(adapter.build_argv(info, str(path)), cwd=str(self.tmp), limits=adapter.limits)
        parsed = adapter.parse(r)
        self.assertFalse(parsed.failed, parsed.error)
        run_id, now = str(uuid.uuid4()), self.clock()
        obs = [Observation(str(uuid.uuid4()), run_id, rec.case_id, rec.id, o.kind, o.key, o.value_json, now) for o in parsed.observations]
        run = AnalysisRun(run_id, rec.case_id, rec.id, adapter.name, info.version, info.path, adapter.adapter_version, "completed", "user:alice",
                          now, now, rec.sha256, rec.sha256, list(r.argv), r.exit_code, {}, {}, "", "", None, len(obs), False)
        self.wsvc._anchor(self.wsvc.repo.record_analysis(run, obs))
        return run, obs

    def qpdf(self, rec, path):
        return self.record_real(rec, path, self.qad, self.qinfo)

    def claims(self):
        return self.svc.repo.entities_for_case(self.case.id, type="claimed_time")

    def setup_nz(self):
        self.nz = [n for n in self.nz] + [QpdfNormalizer()]

    def test_two_pdfs_claiming_the_same_instant_in_different_spellings_share_one_claimed_time(self):
        self.setup_nz()
        (a, pa), (b, pb) = self.pdf("a.pdf", CLAIM_PLUS2), self.pdf("b.pdf", CLAIM_UTC)
        self.qpdf(a, pa)
        self.qpdf(b, pb)
        st = self.compute()
        self.assertEqual(st["state"], "succeeded", st)
        (ent,) = self.claims()
        self.assertEqual(ent.key, "embedded creation time claim (PDF CreateDate)|2024-05-01T08:00:00.000000Z")
        mem = self.svc.repo.memberships_for_case(self.case.id, entity_id=ent.id)
        self.assertEqual(len(mem), 2)
        self.assertTrue(all(m.rule_id == "claimed_time_match" and m.rule_version == "1" for m in mem))
        self.assertEqual({self.svc.repo.get_artifact(m.artifact_id).evidence_id for m in mem}, {a.id, b.id})
        self.assertEqual([r for r in self.rels() if r.rule_id == "claimed_time_match"], [])
        for m in mem:                                                                      # provenance chain artifact -> observation -> run -> raw text
            art = self.svc.repo.get_artifact(m.artifact_id)
            self.assertEqual(art.tool, "qpdf")
            self.assertEqual(art.tool_version, self.qinfo.version)
            self.assertTrue(art.observation_ids)
            self.assertTrue(art.raw[0]["value"].startswith("u:D:2024"))

    def test_negatives_other_instant_other_meaning_no_zone_and_a_single_source_make_no_claim(self):
        self.setup_nz()
        (a, pa), (b, pb), (c, pc) = self.pdf("a.pdf", CLAIM_PLUS2), self.pdf("b.pdf", CLAIM_OTHER), self.pdf("c.pdf", CLAIM_NOZONE)
        (d, pd) = self.pdf("d.pdf", {"ModDate": "D:20240501080000Z"})                     # same instant, but a MODIFICATION claim
        for rec, p in ((a, pa), (b, pb), (c, pc), (d, pd)):
            self.qpdf(rec, p)
        st = self.compute()
        self.assertEqual(self.claims(), [])
        # the no-zone claim is not silently treated as UTC: it is recorded as unanchored
        c_art = [x for x in self.arts(type="content_timestamp") if x.evidence_id == c.id]
        self.assertEqual((c_art[0].time["basis"], c_art[0].time["utc"]), ("no_timezone", None))
        self.assertEqual(st["state"], "succeeded")

    def test_the_same_pdf_seen_by_both_tools_is_one_evidence_item_so_it_is_not_a_corroboration(self):
        support_files.require_exiftool()
        self.setup_nz()
        a, pa = self.pdf("a.pdf", CLAIM_UTC)
        self.qpdf(a, pa)
        ead = ExifToolAdapter()
        self.record_real(a, pa, ead, ead.probe())
        self.compute()
        self.assertEqual(self.claims(), [])                                                # two tools, ONE evidence item: no independent support

    def test_cross_tool_match_between_qpdf_and_real_exiftool_on_different_evidence(self):
        support_files.require_exiftool()
        self.setup_nz()
        a, pa = self.pdf("a.pdf", CLAIM_PLUS2)
        b, pb = self.pdf("b.pdf", CLAIM_UTC)
        self.qpdf(a, pa)
        ead = ExifToolAdapter()
        self.record_real(b, pb, ead, ead.probe())
        self.compute()
        ents = self.claims()
        # Whether ExifTool anchors this date depends on how it renders the zone; the rule must agree with what the normalizers say.
        ex = [x for x in self.arts(type="content_timestamp") if x.evidence_id == b.id and x.time["utc"]]
        if ex and ex[0].attrs["meaning"] == "embedded creation time claim (PDF CreateDate)":
            self.assertEqual(len(ents), 1)
            self.assertEqual({x.tool for x in self.arts(type="content_timestamp")}, {"qpdf", "exiftool"})
        else:
            self.assertEqual(ents, [])

    def test_recomputation_is_deterministic_and_idempotent(self):
        self.setup_nz()
        (a, pa), (b, pb) = self.pdf("a.pdf", CLAIM_PLUS2), self.pdf("b.pdf", CLAIM_UTC)
        self.qpdf(a, pa)
        self.qpdf(b, pb)
        s1 = self.compute()
        ids1 = sorted(e.id for e in self.svc.repo.entities_for_case(self.case.id))
        s2 = self.compute()
        ids2 = sorted(e.id for e in self.svc.repo.entities_for_case(self.case.id))
        self.assertEqual(ids1, ids2)
        self.assertEqual(s1["run"].input_digest, s2["run"].input_digest)

    def test_quarantined_pdf_drops_out_of_the_claim_by_freshness(self):
        from argus_core.graph.freshness import Freshness
        self.setup_nz()
        (a, pa), (b, pb) = self.pdf("a.pdf", CLAIM_PLUS2), self.pdf("b.pdf", CLAIM_UTC)
        self.qpdf(a, pa)
        self.qpdf(b, pb)
        self.compute()
        (ent,) = self.claims()
        fr = Freshness(self.svc.repo, self.case.id)
        mems = self.svc.repo.memberships_for_case(self.case.id, entity_id=ent.id)
        self.assertEqual({fr.membership(m)["status"] for m in mems}, {"current"})
        from support import tamper_byte
        tamper_byte(self.svc.store.path_for(b.storage_relpath), 10)
        self.assertEqual(self.svc.verify(self.alice, b.id).result, "mismatch")
        self.assertEqual(self.svc.repo.get_evidence(b.id).state, "quarantined")
        fr = Freshness(self.svc.repo, self.case.id)
        self.assertIn("source_unavailable", {fr.membership(m)["status"] for m in mems})


class ClaimedTimeRuleSynthetic(GraphCase):
    """SYNTHETIC: observations are hand-written ExifTool-shaped values (not tool output); they exercise the rule's branches only."""
    T = "ExifIFD:DateTimeOriginal"
    O = "ExifIFD:OffsetTimeOriginal"

    def claims(self):
        return self.svc.repo.entities_for_case(self.case.id, type="claimed_time")

    def test_same_instant_two_evidence_items_group_but_one_item_or_a_different_instant_or_no_offset_do_not(self):
        e2, e3, e4 = self.new_ev("b.jpg", make="B"), self.new_ev("c.jpg", make="C"), self.new_ev("d.jpg", make="D")
        self.exif_run(self.rec, **{self.T: "2024:05:01 10:00:00", self.O: "+02:00"})
        self.exif_run(e2, **{self.T: "2024:05:01 08:00:00", self.O: "+00:00"})              # same instant
        self.exif_run(e3, **{self.T: "2024:05:02 08:00:00", self.O: "+00:00"})              # different instant
        self.exif_run(e4, **{self.T: "2024:05:01 08:00:00"})                                # no offset: unanchored, never assumed UTC
        self.compute()
        (ent,) = self.claims()
        self.assertTrue(ent.key.endswith("|2024-05-01T08:00:00.000000Z"))
        mem = self.svc.repo.memberships_for_case(self.case.id, entity_id=ent.id)
        self.assertEqual({self.svc.repo.get_artifact(m.artifact_id).evidence_id for m in mem}, {self.rec.id, e2.id})

    def test_duplicate_groups_do_not_merge_same_field_with_different_dates(self):
        from argus_core.graph.engine import duplicate_groups
        e2 = self.new_ev("b.jpg", make="B")
        self.exif_run(self.rec, **{self.T: "2024:05:01 10:00:00", self.O: "+00:00"})
        self.exif_run(e2, **{self.T: "2024:06:01 10:00:00", self.O: "+00:00"})
        self.compute()
        ts = [a for a in self.arts(type="content_timestamp")]
        self.assertEqual(len(ts), 2)
        self.assertEqual(duplicate_groups(ts), [])


if __name__ == "__main__":
    unittest.main()
