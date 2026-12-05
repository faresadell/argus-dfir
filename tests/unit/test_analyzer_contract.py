"""Analyzer contract v1: conformance of the 5 integrated adapters, and proof that adding the contract changed NO behaviour.
Golden equivalence compares parser + normalizer output over RECORDED real tool output with a baseline captured from the unmodified Phase 18 code
(tests/fixtures/golden/baseline_phase18.json). No tool is executed."""
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import support  # noqa: E402,F401

from argus_core.analysis import default_registry  # noqa: E402
from argus_core.analysis import contract, golden  # noqa: E402
from argus_core.analysis.descriptors import DECLARATIONS, declaration  # noqa: E402
from argus_core.analysis.exiftool import ExifToolAdapter  # noqa: E402

BASE = json.loads((Path(__file__).resolve().parents[1] / "fixtures" / "golden" / "baseline_phase18.json").read_text())["golden"]
NAMES = sorted(golden.SPECS)


class Conformance(unittest.TestCase):
    def test_every_integrated_adapter_has_a_declaration_and_conforms(self):
        reg = default_registry()
        for n in NAMES:
            self.assertEqual(contract.check_conformance(reg.get(n), declaration(n)), [], n)
        self.assertEqual(sorted(DECLARATIONS), NAMES)

    def test_conformance_catches_violations(self):
        ad = default_registry().get("qpdf")
        d = declaration("qpdf")
        self.assertTrue(contract.check_conformance(ad, None))
        bad = contract.AnalyzerDecl(("bad id",), d.observations, ("nope",), d.artifact_types, "stream")
        probs = " ".join(contract.check_conformance(ad, bad))
        self.assertIn("capability id", probs)
        self.assertIn("does not exist", probs)
        self.assertIn("output_mode", probs)
        undeclared = contract.AnalyzerDecl(d.capabilities, d.observations, (), d.artifact_types)
        self.assertIn("not declared", " ".join(contract.check_conformance(ad, undeclared)))

    def test_descriptor_is_pure_deterministic_and_changes_with_declaration(self):
        ad = default_registry().get("exiftool")
        d = declaration("exiftool")
        a, b = contract.describe(ad, d), contract.describe(ad, d)
        self.assertEqual(contract.descriptor_sha256(a), contract.descriptor_sha256(b))
        d2 = contract.AnalyzerDecl(d.capabilities, d.observations, d.normalizers, d.artifact_types + ("x",))
        self.assertNotEqual(contract.descriptor_sha256(a), contract.descriptor_sha256(contract.describe(ad, d2)))
        self.assertEqual(a["adapter_version"], ad.adapter_version)
        self.assertEqual(a["contract_version"], "1")

    def test_golden_outputs_are_covered_by_the_declarations(self):
        for n, g in golden.compute_golden().items():
            self.assertEqual(contract.check_golden_against_declaration(g, declaration(n)), [], n)

    def test_contract_declares_no_new_run_status(self):
        self.assertEqual(set(contract.RUN_STATUSES), {"completed", "failed", "timeout", "output_limit", "killed", "invalid_integrity"})


class GoldenEquivalence(unittest.TestCase):
    """Parser + normalizers behave exactly as before Phase 19."""

    @classmethod
    def setUpClass(cls):
        cls.now = golden.compute_golden()

    def test_digest_per_adapter_equals_the_phase18_baseline(self):
        for n in NAMES:
            self.assertEqual(self.now[n]["digest"], BASE[n]["digest"], f"{n}: parser/normalizer behaviour differs from Phase 18")
            self.assertEqual(self.now[n]["adapter_version"], BASE[n]["adapter_version"], n)

    def test_cases_and_artifact_counts_equal_the_baseline(self):
        for n in NAMES:
            self.assertEqual(sorted(self.now[n]["cases"]), sorted(BASE[n]["case_digests"]), n)
            for c, v in self.now[n]["cases"].items():
                self.assertEqual(golden.sha256_text(golden.canonical(v)), BASE[n]["case_digests"][c], f"{n}/{c}")
            count = sum(len(x.get("artifacts", [])) for v in self.now[n]["cases"].values() for x in v["normalized"].values())
            self.assertEqual(count, BASE[n]["artifact_count"], n)

    def test_golden_is_deterministic(self):
        again = golden.compute_golden()
        self.assertEqual({k: v["digest"] for k, v in again.items()}, {k: v["digest"] for k, v in self.now.items()})

    def test_exiftool_container_argv_is_unchanged(self):
        ad = ExifToolAdapter()
        self.assertEqual(ad.container_argv("/input/x"), ["/usr/bin/perl", "/opt/exiftool/exiftool", "-j", "-G1", "-a", "-struct", "/input/x"])
        self.assertEqual(ad.container_version_argv(), ["/usr/bin/perl", "/opt/exiftool/exiftool", "-ver"])


class GoldenPerAdapter(unittest.TestCase):
    """One regression test per adapter, each computing ONLY its own adapter's golden, so that a behaviour change flips only the capability of that adapter
    in the registry (and the executed-code trace of a capability never includes another adapter)."""

    def _same(self, n):
        g = golden.compute_golden([n])[n]
        self.assertEqual(g["digest"], BASE[n]["digest"], f"{n}: parser/normalizer behaviour differs from Phase 18")

    def test_golden_exiftool(self):
        self._same("exiftool")

    def test_golden_qpdf(self):
        self._same("qpdf")

    def test_golden_sleuthkit(self):
        self._same("sleuthkit")

    def test_golden_sleuthkit_fls_partition(self):
        self._same("sleuthkit_fls_partition")

    def test_golden_sleuthkit_mmls(self):
        self._same("sleuthkit_mmls")


class Coverage(unittest.TestCase):
    def test_coverage_is_derived_and_never_claims_completeness(self):
        c = contract.compute_coverage("completed", False, [("metadata", "fls:quality", json.dumps({"listing_quality": "x", "completeness_verified": False, "reasons": [{"code": "a"}]}))])
        self.assertFalse(c["completeness_verified"])
        self.assertEqual(c["quality"]["fls"]["reason_codes"], ["a"])
        self.assertEqual(contract.compute_coverage("failed", False, [])["observations_recorded"], 0)


if __name__ == "__main__":
    unittest.main()
