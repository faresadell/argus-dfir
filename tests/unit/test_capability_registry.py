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
CAPS = sorted(EVMAP["capabilities"])
SCRIPT = ROOT / "scripts" / "capability_registry.py"


def tid(n, klass, origin, fx=(), name=None):
    return {"id": f"tests/x.py::C::{name or 't%d' % n}", "class": klass, "origin": origin, "fixtures": list(fx)}


def derive(tests, results, ceiling="supported", comps=None, ev_comps=None, **extra):
    cap = {"adapter": "qpdf", "declared_ceiling": ceiling, "tests": tests, **extra}
    comps = comps or {k: "x" for k in capgen.COMPONENTS}
    evidence = {"results": {t["id"]: {"outcome": results.get(t["id"], "passed")} for t in tests if results.get(t["id"], "passed") != "missing"},
                "components": {"c": ev_comps if ev_comps is not None else comps}}
    return capgen.derive_capability("c", cap, FIX, evidence, comps)


GOLD = {"id": "tests/x.py::G::test_golden_qpdf", "class": "regression", "origin": "recorded", "fixtures": ["qpdf_recorded"]}
GT = tid(1, "ground_truth", "builder")
HO = tid(2, "hostile", "synthetic")


class Derivation(unittest.TestCase):
    def test_golden_alone_is_tested(self):
        self.assertEqual(derive([GOLD], {}, "supported")["status"], "tested")

    def test_no_passing_golden_regression_is_unverified(self):
        self.assertEqual(derive([GT, HO], {}, "supported")["status"], "unverified")
        self.assertEqual(derive([GOLD], {GOLD["id"]: "skipped"})["status"], "unverified")
        self.assertEqual(derive([GOLD], {GOLD["id"]: "missing"})["status"], "unverified")

    def test_a_regression_test_cannot_exceed_tested(self):
        r = derive([GOLD, tid(3, "regression", "recorded")], {}, "supported")
        self.assertEqual((r["derived_status"], r["status"]), ("tested", "tested"))

    def test_partial_needs_builder_ground_truth_hostile_and_nothing_unrun(self):
        self.assertEqual(derive([GOLD, GT, HO], {})["derived_status"], "partial")
        self.assertEqual(derive([GOLD, tid(1, "ground_truth", "synthetic"), HO], {})["derived_status"], "tested")
        self.assertEqual(derive([GOLD, GT, HO], {HO["id"]: "skipped"})["derived_status"], "tested")
        self.assertEqual(derive([GOLD, GT], {})["derived_status"], "tested")

    def test_ceiling_only_lowers(self):
        r = derive([GOLD, GT, HO], {}, "tested")
        self.assertEqual((r["derived_status"], r["status"]), ("partial", "tested"))
        self.assertIn("ceiling_applied", [x["code"] for x in r["reasons"]])
        self.assertEqual(derive([GOLD], {}, "unverified")["status"], "unverified")

    def test_supported_is_never_automatic(self):
        par = tid(9, "parity", "independent")
        r = derive([GOLD, GT, HO, par], {}, "supported")
        self.assertEqual(r["status"], "partial")                       # no independent fixture, no attestation
        FIXI = copy.deepcopy(FIX)
        FIXI["fixtures"]["ind"] = {"paths": [], "origin": "independent", "independent": True, "tool_version": None}
        gt = tid(1, "ground_truth", "independent", ["ind"])
        cap = {"adapter": "qpdf", "declared_ceiling": "supported", "tests": [GOLD, gt, HO, par]}
        comps = {k: "x" for k in capgen.COMPONENTS}
        ev = {"results": {t["id"]: {"outcome": "passed"} for t in cap["tests"]}, "components": {"c": comps}}
        self.assertEqual(capgen.derive_capability("c", cap, FIXI, ev, comps)["status"], "partial")      # still no attestation
        cap["attestation"] = {"by": "x"}
        self.assertEqual(capgen.derive_capability("c", cap, FIXI, ev, comps)["status"], "supported")
        cap["declared_ceiling"] = "tested"
        self.assertEqual(capgen.derive_capability("c", cap, FIXI, ev, comps)["status"], "tested")

    def test_an_open_limitation_test_blocks_supported(self):
        FIXI = copy.deepcopy(FIX)
        FIXI["fixtures"]["ind"] = {"paths": [], "origin": "independent", "independent": True, "tool_version": None}
        tests = [GOLD, tid(1, "ground_truth", "independent", ["ind"]), HO, tid(9, "parity", "independent"), tid(8, "limitation", "builder")]
        cap = {"adapter": "qpdf", "declared_ceiling": "supported", "tests": tests, "attestation": {"by": "x"}}
        comps = {k: "x" for k in capgen.COMPONENTS}
        ev = {"results": {t["id"]: {"outcome": "passed"} for t in tests}, "components": {"c": comps}}
        self.assertEqual(capgen.derive_capability("c", cap, FIXI, ev, comps)["status"], "partial")

    def test_failed_test_is_failed_but_stale_evidence_is_unverified(self):
        self.assertEqual(derive([GOLD, GT], {GT["id"]: "failed"})["status"], "failed")
        self.assertEqual(derive([GOLD, GT], {GT["id"]: "error"})["status"], "failed")
        comps = {k: "x" for k in capgen.COMPONENTS}
        r = derive([GOLD, GT], {GT["id"]: "failed"}, comps=comps, ev_comps={**comps, "golden": "old"})
        self.assertEqual((r["status"], r["stale_components"]), ("unverified", ["golden"]))

    def test_stale_or_absent_evidence_never_raises(self):
        comps = {k: "x" for k in capgen.COMPONENTS}
        for k in capgen.COMPONENTS:
            r = derive([GOLD, GT, HO], {}, comps=comps, ev_comps={**comps, k: "other"})
            self.assertEqual((r["status"], r["stale_components"]), ("unverified", [k]))
        self.assertEqual(derive([GOLD], {}, comps=comps, ev_comps={})["status"], "unverified")
        r = capgen.derive_capability("c", {"adapter": "qpdf", "declared_ceiling": "tested", "tests": [GOLD]}, FIX, {}, comps)
        self.assertEqual(r["status"], "unverified")

    def test_tool_output_cannot_be_ground_truth(self):
        em = copy.deepcopy(EVMAP)
        em["capabilities"]["structure.qpdf.json"]["tests"].append(tid(5, "ground_truth", "recorded"))
        self.assertTrue([p for p in capgen.validate_inputs(em, FIX) if "cannot be ground truth" in p])

    def test_unsupported_is_a_separate_state(self):
        self.assertEqual(derive([GOLD], {}, unsupported="refuses GPT")["status"], "unsupported")

    def test_validate_inputs_clean_for_the_shipped_map(self):
        self.assertEqual(capgen.validate_inputs(EVMAP, FIX), [])
        em = copy.deepcopy(EVMAP)
        del em["capabilities"]["structure.qpdf.json"]
        self.assertTrue(capgen.validate_inputs(em, FIX))


class ShippedRegistry(unittest.TestCase):
    def test_every_ceiling_and_status_is_at_most_tested_and_nothing_is_supported(self):
        reg = json.loads((CAP / "registry.json").read_text())
        for cid, c in EVMAP["capabilities"].items():
            self.assertEqual(c["declared_ceiling"], "tested", cid)
        for cid, c in reg["capabilities"].items():
            self.assertIn(c["status"], ("unverified", "tested", "failed"), cid)
            self.assertNotIn(c["status"], ("partial", "supported"))
        self.assertTrue(all(not f["independent"] for f in FIX["fixtures"].values()))

    def test_registry_covers_exactly_the_declared_capabilities(self):
        from argus_core.analysis.descriptors import DECLARATIONS
        declared = sorted(c for d in DECLARATIONS.values() for c in d.capabilities)
        self.assertEqual(declared, CAPS)
        self.assertEqual(sorted(json.loads((CAP / "registry.json").read_text())["capabilities"]), CAPS)

    def test_every_mapped_test_has_a_recorded_result_and_all_passed(self):
        ids = {t["id"] for c in EVMAP["capabilities"].values() for t in c["tests"]}
        self.assertEqual(ids, set(EV["results"]))
        self.assertEqual({r["outcome"] for r in EV["results"].values()}, {"passed"})

    def test_mapped_tests_exist(self):
        for c in EVMAP["capabilities"].values():
            for t in c["tests"]:
                path, cls, meth = t["id"].split("::")
                src = (ROOT / path).read_text()
                self.assertIn(f"class {cls}", src, t["id"])
                self.assertIn(f"def {meth}(", src, t["id"])

    def test_check_passes_on_the_shipped_files(self):
        r = subprocess.run([sys.executable, "-I", str(SCRIPT), "check"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)


class Determinism(unittest.TestCase):
    def comps(self):
        return capgen.all_components(EVMAP, FIX, ROOT)

    def test_two_generations_are_byte_identical(self):
        c = self.comps()
        et = capgen.evidence_text(EV)
        a = capgen.registry_text(capgen.build_registry(EVMAP, FIX, et, EV, c))
        b = capgen.registry_text(capgen.build_registry(EVMAP, FIX, et, json.loads(et), self.comps()))
        self.assertEqual(a, b)

    def test_shipped_registry_equals_a_fresh_generation(self):
        et = (CAP / "evidence.json").read_text()
        fresh = capgen.registry_text(capgen.build_registry(EVMAP, FIX, et, json.loads(et), self.comps()))
        self.assertEqual((CAP / "registry.json").read_text(), fresh)
        self.assertEqual((CAP / "registry.sha256").read_text(), f"{capgen.sha256_text(fresh)}  registry.json\n")

    def test_evidence_projection_holds_nothing_volatile(self):
        text = (CAP / "evidence.json").read_text()
        for needle in ("run_at", "seconds", "git", "platform", "Traceback", "T0", "UTC"):
            self.assertNotIn(needle, text)
        self.assertEqual(set(EV), {"schema", "results", "components"})
        self.assertEqual({r["outcome"] for r in EV["results"].values()} - {"passed", "failed", "error", "skipped"}, set())

    def test_provenance_only_changes_do_not_change_the_registry(self):
        prov = json.loads((CAP / "provenance.json").read_text())
        self.assertIn("run_at", prov)
        et = capgen.evidence_text(EV)
        a = capgen.registry_text(capgen.build_registry(EVMAP, FIX, et, EV, self.comps()))
        prov["run_at"], prov["git_head"] = "1999-01-01T00:00:00Z", "0" * 40          # volatile facts are not inputs of the registry
        b = capgen.registry_text(capgen.build_registry(EVMAP, FIX, et, EV, self.comps()))
        self.assertEqual(a, b)


def copy_tree(dst: Path):
    ign = shutil.ignore_patterns("__pycache__", "*.pyc", ".git")
    for d in ("packages", "scripts", "capabilities", "tests"):
        shutil.copytree(ROOT / d, dst / d, ignore=ign)


def run_check(root: Path):
    r = subprocess.run([sys.executable, "-I", str(root / "scripts" / "capability_registry.py"), "check", "--root", str(root)],
                       capture_output=True, text=True, cwd=str(root))
    differs = sorted(l.split()[1] for l in r.stderr.splitlines() if l.strip().startswith("differs:"))
    return r.returncode, differs, r.stderr


class BlastRadius(unittest.TestCase):
    """A change of ONE component marks stale exactly the capabilities that depend on it. Verified on a copy WITHOUT .git (a clean checkout)."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="argus-cap-"))
        cls.base = cls.tmp / "base"
        cls.base.mkdir()
        copy_tree(cls.base)
        cls.qpdf, cls.mmls, cls.exif = "structure.qpdf.json", "disk.sleuthkit_mmls.mbr_table", "metadata.exiftool.extract"
        cls.fls, cls.part = "disk.sleuthkit.fls_listing", "disk.sleuthkit_fls_partition.listing"

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def mutate(self, rel, fn):
        root = self.tmp / "m"
        if root.exists():
            shutil.rmtree(root)
        shutil.copytree(self.base, root)
        p = root / rel
        p.write_bytes(fn(p.read_bytes()))
        return root

    def test_pristine_clean_copy_without_git_checks_ok(self):
        self.assertFalse((self.base / ".git").exists())
        rc, _, err = run_check(self.base)
        self.assertEqual(rc, 0, err)

    def expect(self, rel, fn, caps):
        rc, differs, err = run_check(self.mutate(rel, fn))
        self.assertEqual(rc, 1, f"{rel}: a changed component must fail --check")
        self.assertEqual(differs, sorted(caps), f"{rel}\n{err}")

    def test_adapter_code(self):
        self.expect("packages/core/argus_core/analysis/qpdf.py", lambda b: b + b"\n# changed\n", [self.qpdf])
        self.expect("packages/core/argus_core/analysis/mmls.py", lambda b: b + b"\n# changed\n", [self.mmls])
        self.expect("packages/core/argus_core/analysis/exiftool.py", lambda b: b + b"\n# changed\n", [self.exif])

    def test_fixture_bytes(self):
        self.expect("tests/fixtures/qpdf/tz.json", lambda b: b + b" ", [self.qpdf])
        self.expect("tests/fixtures/mmls/two_ext4.out", lambda b: b + b" ", [self.mmls])

    def test_mapped_test_code(self):
        self.expect("tests/unit/test_qpdf_adapter.py", lambda b: b + b"\n# changed\n", [self.qpdf])
        self.expect("tests/integration/test_exiftool_adapter.py", lambda b: b + b"\n# changed\n", [self.exif])

    def test_descriptor_declaration(self):
        self.expect("packages/core/argus_core/analysis/descriptors.py", lambda b: b.replace(b'O("tool_message", r"qpdf:warnings")', b'O("tool_message", r"qpdf:warnings2")'), [self.qpdf])

    def test_normalizer_code(self):
        def f(b):
            i = b.index(b"class QpdfNormalizer")
            j = b.index(b"\n", b.index(b"def normalize", i))
            return b[:j] + b"\n        _ = 0  # changed" + b[j:]
        self.expect("packages/core/argus_core/graph/normalize.py", f, [self.qpdf])

    def test_golden_baseline_file_is_not_a_silent_input_but_behaviour_is(self):
        # behaviour change without a version bump: the parser's output digest changes, so evidence of that adapter is stale
        def f(b):
            return b.replace(b'"Info:" + ', b'"Info;" + ') if b'"Info:" + ' in b else b + b"\n"
        rc, differs, _ = run_check(self.mutate("tests/fixtures/qpdf/tz.json", lambda b: b.replace(b"/Title", b"/Titl2", 1)))
        self.assertEqual((rc, differs), (1, [self.qpdf]))

    def test_changing_a_shared_base_marks_every_dependent(self):
        self.expect("packages/core/argus_core/analysis/sleuthkit.py", lambda b: b + b"\n# changed\n", [self.fls, self.part])

    def test_tampering_with_the_registry_or_evidence_is_detected(self):
        rc, _, err = run_check(self.mutate("capabilities/registry.json", lambda b: b.replace(b'"tested"', b'"supported"', 1)))
        self.assertEqual(rc, 1)
        self.assertIn("registry.sha256 does not match", err)
        rc, _, err = run_check(self.mutate("capabilities/evidence.json", lambda b: b.replace(b"passed", b"failed", 1)))
        self.assertEqual(rc, 1)
        self.assertIn("evidence_sha256", err)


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
        self.rewrite_registry(lambda r: r.update(schema=2))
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
