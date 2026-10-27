"""Capability Registry: derivation rules, determinism, blast radius of a change, consistency checks, fail-closed loader. No tool is executed except
through `scripts/capability_registry.py check`, which only computes digests."""
import copy
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests"))
import support  # noqa: E402,F401

from argus_core.analysis import capabilities, capgen  # noqa: E402

CAP = ROOT / "capabilities"
EVMAP = json.loads((CAP / "evidence_map.json").read_text())
FIX = json.loads((CAP / "fixtures.json").read_text())
EV = json.loads((CAP / "evidence.json").read_text())
MAN = json.loads((CAP / "dependencies.json").read_text())
CAPS = sorted(EVMAP["capabilities"])
SCRIPT = ROOT / "scripts" / "capability_registry.py"


COMPS = {k: "x" for k in capgen.COMPONENTS}
LIM = ["a stated limitation"]


def T(n, klass, origin="builder", basis=None, golden=False, fx=(), claim=None):
    t = {"id": f"tests/x.py::C::t{n}", "class": klass, "origin": origin, "fixtures": list(fx)}
    if golden:
        t["golden"] = True
    if klass == "ground_truth":
        t["basis"] = basis or "builder_inputs"
        t["claim"] = claim or "a narrow claim"
    return t


GOLD = T(0, "regression", "recorded", golden=True, fx=["qpdf_recorded"])
GT = T(1, "ground_truth")                                  # builder inputs
GTS = T(2, "ground_truth", "synthetic", "independent_computation")
HO = T(3, "hostile")
PAR = T(4, "parity", "independent")
FIXI = copy.deepcopy(FIX)
FIXI["fixtures"]["ind"] = {"paths": [], "origin": "independent", "independent": True, "tool_version": None}
GTI = T(5, "ground_truth", "independent", "independent_source", fx=["ind"])


def derive(tests, results=None, ceiling="supported", limitations=LIM, ev_comps=None, fixtures=FIX, **extra):
    results = results or {}
    cap = {"adapter": "qpdf", "declared_ceiling": ceiling, "tests": tests, "limitations": limitations, **extra}
    ev = {"results": {t["id"]: {"outcome": results.get(t["id"], "passed")} for t in tests if results.get(t["id"], "passed") != "missing"},
          "components": {"c": COMPS if ev_comps is None else ev_comps}}
    return capgen.derive_capability("c", cap, fixtures, ev, COMPS)


def codes(r):
    return [x["code"] for x in r["reasons"]]


class Derivation(unittest.TestCase):
    """The ONE status contract (docs/spec/CAPABILITY_REGISTRY.md): tested < partial < supported, `partial` needs parity (restored from the pre-Phase-19
    contract), ground truth must come from known inputs or an independent source, and tool output / integrity / self-consistency never counts."""

    def test_golden_alone_is_tested(self):
        r = derive([GOLD])
        self.assertEqual((r["status"], r["derived_status"]), ("tested", "tested"))

    def test_no_passing_golden_is_unverified(self):
        self.assertEqual(derive([GT, HO])["status"], "unverified")
        self.assertEqual(derive([GOLD], {GOLD["id"]: "skipped"})["status"], "unverified")
        self.assertEqual(derive([GOLD], {GOLD["id"]: "missing"})["status"], "unverified")

    def test_partial_needs_parity_and_without_it_the_derived_status_is_tested(self):
        r = derive([GOLD, GT, HO])                                        # everything except parity
        self.assertEqual((r["derived_status"], r["status"]), ("tested", "tested"))
        self.assertIn("no_parity_test", codes(r))
        self.assertNotIn("ceiling_applied", codes(r))                      # nothing claims that the evidence would allow partial

    def test_partial_with_parity_ground_truth_hostile_limitations_and_nothing_unrun(self):
        r = derive([GOLD, GT, HO, PAR])
        self.assertEqual((r["derived_status"], r["status"]), ("partial", "partial"))
        r = derive([GOLD, GT, HO, PAR], ceiling="tested")
        self.assertEqual((r["derived_status"], r["status"]), ("partial", "tested"))
        self.assertIn("ceiling_applied", codes(r))

    def test_each_partial_requirement_is_necessary(self):
        full = [GOLD, GT, HO, PAR]
        self.assertEqual(derive([t for t in full if t is not PAR])["derived_status"], "tested")
        self.assertEqual(derive([t for t in full if t is not GT])["derived_status"], "tested")
        self.assertEqual(derive([t for t in full if t is not HO])["derived_status"], "tested")
        self.assertEqual(derive(full, limitations=[])["derived_status"], "tested")
        self.assertEqual(derive(full, {HO["id"]: "skipped"})["derived_status"], "tested")
        self.assertIn("tests_not_run", codes(derive(full, {HO["id"]: "skipped"})))

    def test_evidence_that_must_not_count_as_ground_truth_does_not(self):
        for klass, origin in (("integrity", "builder"), ("tool_consistency", "builder"), ("regression", "recorded"), ("internal_consistency", "synthetic")):
            r = derive([GOLD, T(1, klass, origin), HO, PAR])
            self.assertEqual(r["derived_status"], "tested", klass)
            self.assertIn("no_builder_ground_truth", codes(r), klass)
        r = derive([GOLD, GTS, HO, PAR])                                   # hand-computed synthetic strings are not a fixture-based ground truth
        self.assertEqual(r["derived_status"], "tested")

    def test_supported_needs_independent_ground_truth_attestation_parity_and_no_open_limitation(self):
        base = [GOLD, GT, HO, PAR, GTI]
        self.assertEqual(derive(base, fixtures=FIXI)["derived_status"], "partial")                      # no attestation
        self.assertIn("no_attestation", codes(derive(base, fixtures=FIXI)))
        self.assertEqual(derive([GOLD, GT, HO, PAR], fixtures=FIXI, attestation={"by": "x"})["derived_status"], "partial")   # no independent GT
        r = derive(base, fixtures=FIXI, attestation={"by": "x"})
        self.assertEqual((r["derived_status"], r["status"]), ("supported", "supported"))
        self.assertEqual(derive(base, ceiling="tested", fixtures=FIXI, attestation={"by": "x"})["status"], "tested")
        lim = T(9, "limitation")
        self.assertEqual(derive(base + [lim], fixtures=FIXI, attestation={"by": "x"})["derived_status"], "partial")
        self.assertIn("open_limitation", codes(derive(base + [lim], fixtures=FIXI, attestation={"by": "x"})))

    def test_ceiling_only_lowers(self):
        self.assertEqual(derive([GOLD], ceiling="unverified")["status"], "unverified")
        self.assertEqual(derive([GOLD], ceiling="tested")["status"], "tested")

    def test_failed_test_is_failed_but_stale_evidence_is_unverified(self):
        self.assertEqual(derive([GOLD, GT], {GT["id"]: "failed"})["status"], "failed")
        self.assertEqual(derive([GOLD, GT], {GT["id"]: "error"})["status"], "failed")
        r = derive([GOLD, GT], {GT["id"]: "failed"}, ev_comps={**COMPS, "golden": "old"})
        self.assertEqual((r["status"], r["stale_components"]), ("unverified", ["golden"]))

    def test_stale_or_absent_evidence_never_raises(self):
        for k in capgen.COMPONENTS:
            r = derive([GOLD, GT, HO, PAR], ev_comps={**COMPS, k: "other"})
            self.assertEqual((r["status"], r["stale_components"]), ("unverified", [k]), k)
        self.assertEqual(derive([GOLD], ev_comps={})["status"], "unverified")

    def test_dependency_entries_are_named_when_stale(self):
        cur = {**COMPS, "dependencies": {"file:a.py": "1", "symbols:b.py[X]": "2"}}
        ev = {**COMPS, "dependencies": {"file:a.py": "1", "symbols:b.py[X]": "CHANGED"}}
        cap = {"adapter": "qpdf", "declared_ceiling": "tested", "tests": [GOLD], "limitations": LIM}
        r = capgen.derive_capability("c", cap, FIX, {"results": {GOLD["id"]: {"outcome": "passed"}}, "components": {"c": ev}}, cur)
        self.assertEqual((r["status"], r["stale_components"]), ("unverified", ["dependencies:symbols:b.py[X]"]))

    def test_unsupported_is_a_separate_state(self):
        self.assertEqual(derive([GOLD], unsupported="refuses GPT")["status"], "unsupported")

    def test_evidence_basis_counts_each_passing_test_once_by_type(self):
        r = derive([GOLD, GT, GTS, GTI, HO, PAR, T(6, "integrity"), T(7, "tool_consistency"), T(8, "regression", "recorded")], fixtures=FIXI)
        b = r["evidence_basis"]
        self.assertEqual((b["builder_ground_truth"], b["computed_ground_truth"], b["independent_ground_truth"]), (1, 1, 1))
        self.assertEqual((b["golden_regression"], b["recorded_regression"], b["integrity"], b["tool_consistency"], b["hostile"], b["parity"]), (1, 1, 1, 1, 1, 1))
        self.assertEqual(sum(b.values()), 9)
        self.assertEqual(derive([GOLD, GT, HO], {GT["id"]: "skipped"})["evidence_basis"]["builder_ground_truth"], 0)    # only PASSING tests count


class InputValidation(unittest.TestCase):
    """The map itself is rejected when a test is misclassified."""

    def check(self, mutate, needle):
        em = copy.deepcopy(EVMAP)
        mutate(em["capabilities"]["structure.qpdf.json"])
        probs = capgen.validate_inputs(em, FIX)
        self.assertTrue([p for p in probs if needle in p], (needle, probs))

    def first(self, cap, klass):
        return [t for t in cap["tests"] if t["class"] == klass][0]

    def test_shipped_map_is_valid(self):
        self.assertEqual(capgen.validate_inputs(EVMAP, FIX), [])

    def test_tool_output_cannot_be_ground_truth(self):
        self.check(lambda c: self.first(c, "ground_truth").update(origin="recorded"), "cannot be ground truth")

    def test_ground_truth_needs_a_basis_and_a_narrow_claim(self):
        self.check(lambda c: self.first(c, "ground_truth").pop("basis"), "needs a basis")
        self.check(lambda c: self.first(c, "ground_truth").update(claim="  "), "needs a narrow `claim`")

    def test_independent_source_needs_an_independent_fixture(self):
        self.check(lambda c: self.first(c, "ground_truth").update(basis="independent_source"), "needs a fixture marked independent")

    def test_builder_inputs_basis_needs_builder_origin(self):
        def m(c):
            t = [t for t in c["tests"] if t["class"] == "ground_truth" and t["origin"] == "synthetic"][0]
            t.update(basis="builder_inputs")
        self.check(m, "needs origin builder")

    def test_only_ground_truth_carries_basis_or_claim(self):
        self.check(lambda c: self.first(c, "hostile").update(claim="x"), "only ground_truth tests carry")

    def test_golden_marker_rules(self):
        self.check(lambda c: self.first(c, "regression").update(golden=False) if self.first(c, "regression").get("golden") else None, "exactly one test must be marked golden")
        self.check(lambda c: self.first(c, "hostile").update(golden=True), "a golden test must be class regression")

    def test_limitations_are_required_and_unknown_classes_rejected(self):
        self.check(lambda c: c.update(limitations=[]), "limitations must not be empty")
        self.check(lambda c: self.first(c, "hostile").update(**{"class": "magic"}), "unknown class")
        self.check(lambda c: self.first(c, "hostile").update(origin="telepathy"), "unknown origin")

    def test_missing_or_extra_capabilities_are_rejected(self):
        em = copy.deepcopy(EVMAP)
        del em["capabilities"]["structure.qpdf.json"]
        self.assertTrue(capgen.validate_inputs(em, FIX))


class ShippedRegistry(unittest.TestCase):
    def reg(self):
        return json.loads((CAP / "registry.json").read_text())

    def test_every_ceiling_and_status_is_at_most_tested_and_nothing_is_promoted(self):
        for cid, c in EVMAP["capabilities"].items():
            self.assertEqual(c["declared_ceiling"], "tested", cid)
        for cid, c in self.reg()["capabilities"].items():
            self.assertEqual((c["status"], c["derived_status"]), ("tested", "tested"), cid)    # evidence itself does not allow more: no parity test exists
            self.assertNotIn("ceiling_applied", [r["code"] for r in c["reasons"]], cid)
            self.assertIn("no_parity_test", [r["code"] for r in c["reasons"]], cid)
        self.assertTrue(all(not f["independent"] for f in FIX["fixtures"].values()))

    def test_no_shipped_test_is_classed_as_independent_evidence(self):
        for cid, c in EVMAP["capabilities"].items():
            for t in c["tests"]:
                self.assertNotEqual(t.get("basis"), "independent_source", t["id"])
                self.assertNotEqual(t["class"], "parity", t["id"])

    def test_the_reclassification_of_the_audit_findings(self):
        by = {t["id"].split("::")[-1]: t for c in EVMAP["capabilities"].values() for t in c["tests"]}
        self.assertEqual(by["test_the_tool_never_modifies_the_image"]["class"], "integrity")                  # not evidence of listing correctness
        self.assertEqual(by["test_the_view_is_exactly_the_partition_bytes_read_only_and_the_evidence_is_untouched"]["class"], "integrity")
        self.assertEqual(by["test_fls_offset_is_counted_in_512_byte_sectors_and_equals_the_bounded_view"]["class"], "tool_consistency")
        self.assertEqual(by["test_states_on_ext2_ext3_ext4_match_the_tool_output"]["class"], "internal_consistency")
        for n in ("test_golden_qpdf", "test_golden_sleuthkit"):
            self.assertTrue(by[n].get("golden"))
            self.assertEqual((by[n]["class"], by[n]["origin"]), ("regression", "recorded"))

    def test_evidence_basis_per_capability(self):
        want = {"metadata.exiftool.extract": (2, 0), "structure.qpdf.json": (1, 2), "disk.sleuthkit_mmls.mbr_table": (1, 0),
                "disk.sleuthkit.fls_listing": (1, 0), "disk.sleuthkit_fls_partition.listing": (2, 0)}
        for cid, c in self.reg()["capabilities"].items():
            b = c["evidence_basis"]
            self.assertEqual((b["builder_ground_truth"], b["computed_ground_truth"]), want[cid], cid)
            self.assertEqual((b["independent_ground_truth"], b["parity"], b["golden_regression"]), (0, 0, 1), cid)

    def test_registry_covers_exactly_the_declared_capabilities(self):
        from argus_core.analysis.descriptors import DECLARATIONS
        declared = sorted(c for d in DECLARATIONS.values() for c in d.capabilities)
        self.assertEqual(declared, CAPS)
        self.assertEqual(sorted(self.reg()["capabilities"]), CAPS)

    def test_every_mapped_test_has_a_recorded_result_and_all_passed(self):
        ids = {t["id"] for c in EVMAP["capabilities"].values() for t in c["tests"]}
        self.assertEqual(ids, set(EV["results"]))
        self.assertEqual({r["outcome"] for r in EV["results"].values()}, {"passed"})

    def test_mapped_tests_exist(self):
        import ast
        for c in EVMAP["capabilities"].values():
            for t in c["tests"]:
                path, cls, meth = t["id"].split("::")
                tree = ast.parse((ROOT / path).read_text())
                klass = [n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == cls]
                self.assertTrue(klass, t["id"])
                self.assertIn(meth, [n.name for n in klass[0].body if isinstance(n, ast.FunctionDef)], t["id"])

    def test_check_passes_on_the_shipped_files(self):
        r = subprocess.run([sys.executable, "-I", str(SCRIPT), "check"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("consistency only", r.stdout)                         # the output never implies the unsigned files prove the tests ran


class Provenance(unittest.TestCase):
    def test_observed_versions_are_recorded_by_detection_and_kept_apart_from_the_expected_ones(self):
        obs = EV["environment"]["observed_tool_versions"]
        self.assertEqual(sorted(obs), ["debugfs", "exiftool", "fls", "mke2fs", "mmls", "qpdf"])
        for t, v in obs.items():
            self.assertTrue(v.get("version") or v.get("reason"), t)           # a version or an explicit reason, never blank
        reg = json.loads((CAP / "registry.json").read_text())["capabilities"]
        q = reg["structure.qpdf.json"]
        self.assertEqual(q["observed_tool_versions"], [f"qpdf={obs['qpdf']['version']}"])
        self.assertEqual(q["fixture_tool_versions"], ["11.9.0"])               # the fixture manifest's DECLARED version: a separate field
        self.assertNotEqual(FIX["fixtures"]["qpdf_recorded"].get("observed"), True)
        self.assertEqual(reg["disk.sleuthkit_fls_partition.listing"]["observed_tool_versions"],
                         sorted(f"{t}={obs[t]['version']}" for t in ("debugfs", "fls", "mke2fs", "mmls")))

    def test_provenance_names_the_source_commit_and_whether_the_tree_was_clean(self):
        prov = json.loads((CAP / "provenance.json").read_text())
        self.assertRegex(prov["source_commit"], r"^[0-9a-f]{40}$")
        self.assertIs(prov["tree_clean_at_start"], True)
        self.assertEqual(prov["dirty_paths"], [])
        self.assertIs(prov["require_clean"], True)

    def test_a_missing_or_undetected_tool_is_recorded_explicitly_never_invented(self):
        sys.path.insert(0, str(ROOT / "scripts"))
        import importlib.util
        spec = importlib.util.spec_from_file_location("rct_obs", ROOT / "scripts" / "run_capability_tests.py")
        rct = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(rct)
        import support_files as sf
        old = (sf.qpdf_path, sf.exiftool_path)
        sf.qpdf_path, sf.exiftool_path = (lambda: None), (lambda: "/nonexistent/exiftool")
        try:
            obs = rct.observe_tools()
        finally:
            sf.qpdf_path, sf.exiftool_path = old
        self.assertEqual(obs["qpdf"], {"version": None, "reason": "tool not found"})
        self.assertIsNone(obs["exiftool"]["version"])
        self.assertIn("reason", obs["exiftool"])

    def test_strict_check_fails_on_a_dirty_run_or_undetected_tool_but_plain_check_only_warns(self):
        sys.path.insert(0, str(ROOT / "scripts"))
        import importlib.util
        spec = importlib.util.spec_from_file_location("capreg", SCRIPT)
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        tmp = Path(tempfile.mkdtemp(prefix="argus-prov-"))
        try:
            ev = {"environment": {"observed_tool_versions": {"qpdf": {"version": None, "reason": "tool not found"}}}}
            (tmp / "provenance.json").write_text(json.dumps({"source_commit": "a" * 40, "tree_clean_at_start": False}))
            w = m.provenance_warnings(tmp, ev)
            self.assertTrue([x for x in w if "clean working tree" in x])
            self.assertTrue([x for x in w if "qpdf" in x and "not detected" in x])
            (tmp / "provenance.json").unlink()
            self.assertTrue([x for x in m.provenance_warnings(tmp, ev) if "missing" in x])
            (tmp / "provenance.json").write_text(json.dumps({"source_commit": "a" * 40, "tree_clean_at_start": True}))
            self.assertEqual(m.provenance_warnings(tmp, {"environment": {"observed_tool_versions": {"qpdf": {"version": "11.9.0"}}}}), [])
            self.assertTrue([x for x in m.provenance_warnings(tmp, {}) if "no observed tool versions" in x])
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class Determinism(unittest.TestCase):
    def comps(self):
        return capgen.all_components(EVMAP, FIX, ROOT, MAN)

    def test_two_generations_are_byte_identical(self):
        c = self.comps()
        et = capgen.evidence_text(EV)
        a = capgen.registry_text(capgen.build_registry(EVMAP, FIX, et, EV, c))
        b = capgen.registry_text(capgen.build_registry(EVMAP, FIX, et, json.loads(et), self.comps()))
        self.assertEqual(a, b)

    def test_shipped_registry_equals_a_fresh_generation(self):
        et = (CAP / "evidence.json").read_text()
        pt = (CAP / "tool_probe.json").read_text()
        fresh = capgen.registry_text(capgen.build_registry(EVMAP, FIX, et, json.loads(et), self.comps(), json.loads(pt), pt))
        self.assertEqual((CAP / "registry.json").read_text(), fresh)
        self.assertEqual((CAP / "registry.sha256").read_text(), f"{capgen.sha256_text(fresh)}  registry.json\n")

    def test_evidence_projection_holds_nothing_volatile(self):
        text = (CAP / "evidence.json").read_text()
        for needle in ("run_at", "seconds", "git_head", "source_commit", "dirty", "Traceback", "T0", "UTC"):
            self.assertNotIn(needle, text)
        self.assertEqual(set(EV), {"schema", "results", "components", "environment"})
        self.assertEqual({r["outcome"] for r in EV["results"].values()} - {"passed", "failed", "error", "skipped"}, set())

    def test_provenance_only_changes_do_not_change_the_registry(self):
        prov = json.loads((CAP / "provenance.json").read_text())
        self.assertIn("run_at", prov)
        et = capgen.evidence_text(EV)
        a = capgen.registry_text(capgen.build_registry(EVMAP, FIX, et, EV, self.comps()))
        prov["run_at"], prov["git_head"] = "1999-01-01T00:00:00Z", "0" * 40          # volatile facts are not inputs of the registry
        b = capgen.registry_text(capgen.build_registry(EVMAP, FIX, et, EV, self.comps()))
        self.assertEqual(a, b)


class LoaderFailClosed(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="argus-capld-"))
        self.d = self.tmp / "cap"
        shutil.copytree(CAP, self.d)
        self.old = os.environ.get("ARGUS_CAPABILITY_DIR")

    def tearDown(self):
        if self.old is None:
            os.environ.pop("ARGUS_CAPABILITY_DIR", None)
        else:
            os.environ["ARGUS_CAPABILITY_DIR"] = self.old
        shutil.rmtree(self.tmp, ignore_errors=True)

    def rewrite_registry(self, fn):
        reg = json.loads((self.d / "registry.json").read_text())
        fn(reg)
        text = capgen.registry_text(reg)
        (self.d / "registry.json").write_text(text)
        (self.d / "registry.sha256").write_text(f"{capgen.sha256_text(text)}  registry.json\n")

    def test_shipped_files_load_available(self):
        v = capabilities.load(self.d)
        self.assertEqual((v.state, v.problems, len(v.capabilities)), ("available", [], 5))
        self.assertEqual({c["status"] for c in v.capabilities}, {"tested"})
        self.assertTrue(all(c["runtime_mismatch"] == [] for c in v.capabilities))

    def assert_unavailable(self, needle=None):
        v = capabilities.load(self.d)
        self.assertEqual((v.state, v.capabilities), ("unavailable", []))
        self.assertTrue(v.problems)
        if needle:
            self.assertIn(needle, " ".join(v.problems))

    def test_each_missing_file(self):
        for f in capabilities.FILES:
            shutil.rmtree(self.d)
            shutil.copytree(CAP, self.d)
            (self.d / f).unlink()
            self.assert_unavailable(f)

    def test_missing_directory(self):
        shutil.rmtree(self.d)
        self.assert_unavailable()

    def test_sha_file_mismatch_garbage_and_empty(self):
        (self.d / "registry.sha256").write_text("0" * 64 + "  registry.json\n")
        self.assert_unavailable("registry.sha256 does not match")
        (self.d / "registry.sha256").write_bytes(b"\xff\xfe")
        self.assert_unavailable()
        (self.d / "registry.sha256").write_text("")
        self.assert_unavailable()

    def test_registry_edited_without_updating_the_sha(self):
        t = (self.d / "registry.json").read_text().replace('"tested"', '"supported"', 1)
        (self.d / "registry.json").write_text(t)
        self.assert_unavailable("registry.sha256 does not match")

    def test_evidence_edited_after_the_registry_was_generated(self):
        (self.d / "evidence.json").write_text((self.d / "evidence.json").read_text().replace("passed", "failed", 1))
        self.assert_unavailable("evidence_sha256")

    def test_invalid_json_and_wrong_schema(self):
        (self.d / "evidence.json").write_text("{not json")
        self.assert_unavailable()
        shutil.rmtree(self.d)
        shutil.copytree(CAP, self.d)
        self.rewrite_registry(lambda r: r.update(schema=99))
        self.assert_unavailable("structure or schema")

    def test_no_silent_fallback_to_the_default_or_a_cached_copy(self):
        self.assertEqual(capabilities.load().state, "available")             # default location works
        os.environ["ARGUS_CAPABILITY_DIR"] = str(self.tmp / "nowhere")
        v = capabilities.load()
        self.assertEqual((v.state, v.capabilities), ("unavailable", []))      # an explicit bad directory is NOT replaced by the default
        os.environ["ARGUS_CAPABILITY_DIR"] = str(self.d)
        self.assertEqual(capabilities.load().state, "available")
        (self.d / "registry.json").write_text("{}")
        self.assertEqual(capabilities.load().state, "unavailable")           # nothing cached from the previous successful load

    def test_default_directory_does_not_depend_on_the_working_directory(self):
        os.environ.pop("ARGUS_CAPABILITY_DIR", None)
        cwd = os.getcwd()
        try:
            os.chdir(self.tmp)
            self.assertEqual(capabilities.default_dir().resolve(), CAP.resolve())
            self.assertEqual(capabilities.load().state, "available")
        finally:
            os.chdir(cwd)

    def test_descriptor_mismatch_lowers_only_the_affected_capability(self):
        def f(r):
            r["capabilities"]["structure.qpdf.json"]["components"]["descriptor"] = "0" * 64
        self.rewrite_registry(f)
        v = capabilities.load(self.d)
        self.assertEqual(v.state, "available")
        by = {c["capability"]: c for c in v.capabilities}
        self.assertEqual((by["structure.qpdf.json"]["status"], by["structure.qpdf.json"]["recorded_status"]), ("unverified", "tested"))
        self.assertEqual(by["structure.qpdf.json"]["runtime_mismatch"], ["descriptor"])
        self.assertIn("runtime_mismatch", [x["code"] for x in by["structure.qpdf.json"]["reasons"]])
        self.assertEqual({c["status"] for k, c in by.items() if k != "structure.qpdf.json"}, {"tested"})

    def test_a_loader_that_cannot_evaluate_never_raises(self):
        self.rewrite_registry(lambda r: r["capabilities"].update(x={"adapter": "nonexistent"}))
        v = capabilities.load(self.d)
        self.assertIn(v.state, ("available", "unavailable"))                 # no exception either way
        self.assertTrue(all(c["status"] == "unverified" for c in v.capabilities if c["adapter"] is None or c["adapter"] == "nonexistent"))

    def test_label_run(self):
        v = capabilities.load(self.d)
        ok = capabilities.label_run(v, "qpdf", v.capabilities[[c["adapter"] for c in v.capabilities].index("qpdf")]["adapter_version"], "11.9.0")
        self.assertEqual((ok["status"], ok["reasons"]), ("tested", []))
        self.assertEqual(capabilities.label_run(v, "qpdf", "99", "11.9.0")["status"], "unverified")
        r = capabilities.label_run(v, "qpdf", ok and v.capabilities[[c["adapter"] for c in v.capabilities].index("qpdf")]["adapter_version"], "12.0.0")
        self.assertEqual(r["status"], "unverified")
        self.assertIn("tool version 12.0.0", r["reasons"][0])
        self.assertEqual(capabilities.label_run(v, "unknown_tool", "1", "1")["status"], "unverified")
        (self.d / "registry.json").write_text("{}")
        self.assertEqual(capabilities.label_run(capabilities.load(self.d), "qpdf", "1", "1")["status"], "unavailable")


class Isolation(unittest.TestCase):
    def test_worker_and_sandbox_never_import_the_registry(self):
        code = ("import sys;sys.path[:0]=[%r,%r,%r]\n"
                "import argus_worker.worker, argus_core.sandbox\n"
                "bad=[m for m in sys.modules if m.startswith('argus_core.analysis.cap')]\n"
                "print(bad);sys.exit(1 if bad else 0)") % (str(ROOT / "packages" / "core"), str(ROOT / "services" / "worker"), str(ROOT / "tests"))
        r = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_the_golden_module_is_build_time_only(self):
        for d in ("services", "packages/core/argus_core/sandbox"):
            for f in (ROOT / d).rglob("*.py"):
                src = f.read_text()
                self.assertNotIn("analysis.golden", src, f)
                self.assertNotIn("analysis.capgen", src, f)


if __name__ == "__main__":
    unittest.main()
