"""qpdf adapter + normalizer, WITHOUT executing qpdf. Two kinds of input, kept apart:
  REAL      recorded output of qpdf 11.9.0 (tests/fixtures/qpdf, see its README; the integration test re-generates them live)
  SYNTHETIC written inline below (clearly marked) to reach parser branches real qpdf output cannot be coaxed into producing safely."""
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import support  # noqa: E402,F401

from argus_core.analysis import default_registry  # noqa: E402
from argus_core.analysis.qpdf import MAX_VALUE_CHARS, QpdfAdapter, parse_version  # noqa: E402
from argus_core.analysis.registry import PLANNED  # noqa: E402
from argus_core.analysis.runner import RunResult  # noqa: E402
from argus_core.graph.normalize import QpdfNormalizer, RunInput, parse_pdf_date  # noqa: E402
from argus_core.models import AnalysisRun, EvidenceRecord, Observation  # noqa: E402

FIX = Path(__file__).resolve().parents[1] / "fixtures" / "qpdf"


def real(name):
    """(RunResult) built from the recorded REAL output."""
    return RunResult(["qpdf"], int((FIX / f"{name}.exit").read_text()), None, (FIX / f"{name}.json").read_bytes(),
                     (FIX / f"{name}.stderr").read_bytes() if (FIX / f"{name}.stderr").exists() else b"", False, False, 0.0, True)


def synthetic(stdout: bytes, exit_code=0, stderr=b""):
    return RunResult(["qpdf"], exit_code, None, stdout, stderr, False, False, 0.0, True)


def keys(parsed):
    return {o.key: json.loads(o.value_json) for o in parsed.observations}


class Adapter(unittest.TestCase):
    ad = QpdfAdapter()

    def test_version_parsing(self):
        self.assertEqual(parse_version(b"qpdf version 11.9.0\nRun qpdf --copyright to see copyright and license information.\n"), "11.9.0")   # REAL text
        for junk in (b"", b"\n", b"qpdf 11.9.0", b"qpdf version eleven\n", b"hello\nqpdf version 1.2.3\n"):                                   # SYNTHETIC
            self.assertEqual(parse_version(junk), "", junk)

    def test_real_output_with_dates_becomes_verbatim_observations(self):
        p = self.ad.parse(real("tz"))
        self.assertFalse(p.failed)
        k = keys(p)
        self.assertEqual(k["Info:CreationDate"], "u:D:20240501100000+02'00'")        # raw PDF date text, zone and apostrophes intact
        self.assertEqual(k["Info:ModDate"], "u:D:20240501120000Z")
        self.assertEqual((k["Info:Title"], k["Info:Author"], k["Info:Creator"], k["Info:Producer"]), ("u:T", "u:A", "u:C", "u:P"))
        self.assertEqual((k["qpdf:pdfversion"], k["qpdf:maxobjectid"]), ("1.4", 4))
        self.assertEqual((k["Trailer:Info"], k["Trailer:Root"], k["Trailer:Size"]), ("4 0 R", "1 0 R", 5))
        self.assertTrue(all(o.kind == "metadata" for o in p.observations))

    def test_only_fields_the_file_has_are_reported_nothing_is_invented(self):
        k = keys(self.ad.parse(real("none")))
        self.assertEqual({x for x in k if x.startswith("Info:")}, {"Info:Title"})      # no CreationDate/ModDate placeholders
        self.assertNotIn("Info:CreationDate", k)

    def test_a_file_without_a_zone_is_reported_exactly_as_written(self):
        self.assertEqual(keys(self.ad.parse(real("notz")))["Info:CreationDate"], "u:D:20240501100000")

    def test_real_exit_3_warnings_keep_the_output_and_are_recorded_as_a_tool_message(self):
        p = self.ad.parse(real("recovered"))
        self.assertFalse(p.failed)
        self.assertIn("Info:CreationDate", keys(p))
        msg = [o for o in p.observations if o.kind == "tool_message"]
        self.assertEqual([m.key for m in msg], ["qpdf:warnings"])
        self.assertIn("Attempting to reconstruct cross-reference table", json.loads(msg[0].value_json))

    def test_real_errors_fail_honestly_without_observations(self):
        for name, text in (("encrypted", "invalid password"), ("damaged", "unable to find trailer dictionary")):
            p = self.ad.parse(real(name))
            self.assertTrue(p.failed, name)
            self.assertEqual(p.observations, [], name)
            self.assertIn("exit code 2", p.error)
            self.assertIn(text, p.error)

    def test_synthetic_malformed_output_fails_instead_of_guessing(self):
        for out in (b"", b"not json", b"[]", b'{"qpdf": []}', b'{"qpdf": [1, 2]}', b'{"qpdf": [{}, []]}', b'{"version": 2}'):
            p = self.ad.parse(synthetic(out))
            self.assertTrue(p.failed, out)
            self.assertEqual(p.observations, [])

    def test_synthetic_info_reference_that_does_not_resolve_yields_no_info_observations(self):
        doc = {"qpdf": [{"pdfversion": "1.7", "maxobjectid": 1}, {"trailer": {"value": {"/Info": "9 0 R", "/Root": "1 0 R"}}}]}
        k = keys(self.ad.parse(synthetic(json.dumps(doc).encode())))
        self.assertEqual({x for x in k if x.startswith("Info:")}, set())
        self.assertEqual(k["Trailer:Info"], "9 0 R")                                     # the trailer is still reported verbatim

    def test_synthetic_oversized_values_are_truncated_and_flagged(self):
        doc = {"qpdf": [{"pdfversion": "1.7"}, {"obj:4 0 R": {"value": {"/Title": "u:" + "x" * (MAX_VALUE_CHARS + 50)}},
                                                 "trailer": {"value": {"/Info": "4 0 R"}}}]}
        p = self.ad.parse(synthetic(json.dumps(doc).encode()))
        self.assertTrue(p.truncated)
        v = keys(p)["Info:Title"]
        self.assertIn("truncated", v)
        self.assertLessEqual(len(v), MAX_VALUE_CHARS + 60)

    def test_argv_is_fixed_and_contains_no_client_input(self):
        self.assertEqual(self.ad.container_argv("/input/input.pdf"), ["/opt/qpdf/qpdf", "--json", "--json-key=qpdf", "/input/input.pdf"])
        self.assertEqual(self.ad.container_version_argv(), ["/opt/qpdf/qpdf", "--version"])
        from argus_core.analysis.adapter import ToolInfo
        argv = self.ad.build_argv(ToolInfo("/x/qpdf", "11.9.0", ("/x/qpdf",)), "/work/input.pdf")
        self.assertEqual(argv, ["/x/qpdf", "--json", "--json-key=qpdf", "/work/input.pdf"])

    def test_registry_lists_qpdf_as_integrated_and_never_as_planned(self):
        reg = default_registry()
        self.assertIn("qpdf", reg.names())
        row = [r for r in reg.catalog() if r["tool"] == "qpdf"][0]
        self.assertTrue(row["integrated"])
        self.assertEqual((row["kinds"], row["profile"]), (["pdf"], "qpdf-structure"))
        self.assertNotIn("qpdf", PLANNED)


def _run_input(name):
    """RunInput over observations built from the recorded REAL output of `name` (ids are test-local)."""
    p = QpdfAdapter().parse(real(name))
    obs = tuple(Observation(f"o-{i}", "run-1", "case-1", "ev-1", o.kind, o.key, o.value_json, "t") for i, o in enumerate(p.observations))
    run = AnalysisRun("run-1", "case-1", "ev-1", "qpdf", "11.9.0", "/x", "1", "completed", "u", "t", "t", "0" * 64, "0" * 64, [], 0, {}, {},
                      "", "", None, len(obs), False)
    rec = EvidenceRecord("ev-1", "case-1", "f.pdf", "rel", 1, "a" * 64, "b" * 40, "c" * 32, "", {}, "u", "t", "available")
    return RunInput(run, rec, obs)


class PdfDates(unittest.TestCase):
    """The documented rules (docs/spec/GRAPH.md 'qpdf normalization'): anchored only when the file states the zone; no field is completed."""
    def t(self, raw):
        tv = parse_pdf_date(raw)
        return tv.basis, tv.utc, tv.original

    def test_stated_zone_is_anchored_and_converted(self):
        self.assertEqual(self.t("D:20240501100000+02'00'"), ("explicit_offset", "2024-05-01T08:00:00.000000Z", "D:20240501100000+02'00'"))
        self.assertEqual(self.t("D:20240501120000Z")[:2], ("explicit_offset", "2024-05-01T12:00:00.000000Z"))
        self.assertEqual(self.t("D:20240501100000-08'00'")[:2], ("explicit_offset", "2024-05-01T18:00:00.000000Z"))
        self.assertEqual(self.t("D:20240501100000+05'30'")[:2], ("explicit_offset", "2024-05-01T04:30:00.000000Z"))

    def test_offset_spellings_seen_in_the_wild(self):
        for z, want in (("+02'", "08:00:00"), ("+02", "08:00:00"), ("+0200", "08:00:00"), ("+02'00", "08:00:00")):
            self.assertEqual(self.t(f"D:20240501100000{z}")[:2], ("explicit_offset", f"2024-05-01T{want}.000000Z"), z)

    def test_no_zone_is_never_assumed_to_be_utc(self):
        self.assertEqual(self.t("D:20240501100000"), ("no_timezone", None, "D:20240501100000"))

    def test_incomplete_or_invalid_dates_are_unparseable_not_completed(self):
        for raw in ("D:2024", "D:202405", "D:20240501", "D:2024050110", "D:garbage", "", "20240501100000Z", "D:20241301100000Z",
                    "D:20240230100000Z", "D:20240501250000Z", "D:20240501100000+99'00'", "D:20240501100000+15'00'",
                    "D:20240501100000+02'75'", "D:20240501100000 +02'00'x"):
            basis, utc, original = self.t(raw)
            self.assertEqual((basis, utc, original), ("unparseable", None, raw), raw)

    def test_normalizer_on_real_output_tz(self):
        arts, notes = QpdfNormalizer().normalize(_run_input("tz"))
        self.assertEqual(notes, [])
        by = {a.attrs["field"]: a for a in arts}
        self.assertEqual(set(by), {"Info:CreationDate", "Info:ModDate"})
        c, m = by["Info:CreationDate"], by["Info:ModDate"]
        self.assertEqual((c.type, c.time["basis"], c.time["utc"], c.time["original"]),
                         ("content_timestamp", "explicit_offset", "2024-05-01T08:00:00.000000Z", "D:20240501100000+02'00'"))
        self.assertEqual((m.time["basis"], m.time["utc"]), ("explicit_offset", "2024-05-01T12:00:00.000000Z"))
        self.assertEqual(c.attrs["meaning"], "embedded creation time claim (PDF CreateDate)")
        self.assertEqual(c.raw, ({"key": "Info:CreationDate", "value": "u:D:20240501100000+02'00'"},))   # verbatim, prefix included
        self.assertEqual((c.tool, c.tool_version, c.normalizer, c.record_ref), ("qpdf", "11.9.0", "qpdf-structure", "qpdf:Info:CreationDate"))
        self.assertEqual(len(c.observation_ids), 1)

    def test_normalizer_real_no_zone_incomplete_garbage_and_missing(self):
        n = QpdfNormalizer()
        a, _ = n.normalize(_run_input("notz"))
        self.assertEqual((a[0].time["basis"], a[0].time["utc"]), ("no_timezone", None))
        a, _ = n.normalize(_run_input("incomplete"))
        self.assertEqual((a[0].time["basis"], a[0].time["utc"], a[0].time["original"]), ("unparseable", None, "D:202405"))
        a, _ = n.normalize(_run_input("garbage"))
        self.assertEqual((a[0].time["basis"], a[0].time["utc"]), ("unparseable", None))
        a, notes = n.normalize(_run_input("none"))
        self.assertEqual((a, notes), ([], []))                                           # nothing stated -> nothing emitted

    def test_synthetic_binary_string_is_skipped_with_a_note(self):
        item = _run_input("tz")
        obs = tuple(Observation(o.id, o.run_id, o.case_id, o.evidence_id, o.kind, o.key, '"b:0102"' if o.key == "Info:CreationDate" else o.value,
                                o.created_at) for o in item.observations)
        arts, notes = QpdfNormalizer().normalize(RunInput(item.run, item.evidence, obs))
        self.assertEqual([a.attrs["field"] for a in arts], ["Info:ModDate"])
        self.assertEqual(len(notes), 1)
        self.assertIn("not a text string", notes[0].reason)


if __name__ == "__main__":
    unittest.main()
