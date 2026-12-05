"""Blast radius of a change, asserted as the EXACT set of capabilities the registry check reports as stale (not "nonzero").

Method: copy the working tree (without .git) to a scratch directory, write a self-consistent synthetic evidence file there (every mapped test "passed",
components computed from the scratch tree), generate the registry, and prove `check` is clean. Then apply ONE mutation at a time, run `check`, and
compare the set of `differs:` capabilities with the expected set. Nothing here runs a tool or the mapped tests; it exercises only the digests.

Scope of what is proven: the dependency manifest (capabilities/dependencies.json) covers the entries it lists. The trace test
(tests/integration/test_capability_dependency_trace.py) shows that every function executed by the mapped tests is covered; code that no mapped test
executes, stdlib/third-party code, the worker, the sandbox and OS binaries are NOT tracked (docs/spec/CAPABILITY_REGISTRY.md)."""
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

CORE = "packages/core/argus_core/"
NORM = CORE + "graph/normalize.py"
X, Q, M, F, P = ("metadata.exiftool.extract", "structure.qpdf.json", "disk.sleuthkit_mmls.mbr_table", "disk.sleuthkit.fls_listing",
                 "disk.sleuthkit_fls_partition.listing")
ALL = {X, Q, M, F, P}
NONE = set()

SYNTH = r'''
import json, sys
from pathlib import Path
root = Path(sys.argv[1]); sys.path[:0] = [str(root / "packages" / "core")]
from argus_core.analysis import capgen
d = root / "capabilities"
evmap, fx, man = (json.loads((d / n).read_text()) for n in ("evidence_map.json", "fixtures.json", "dependencies.json"))
comps = capgen.all_components(evmap, fx, root, man)
ev = {"schema": 2, "results": {t["id"]: {"outcome": "passed"} for c in evmap["capabilities"].values() for t in c["tests"]},
      "components": comps, "environment": {"observed_tool_versions": {}, "python": "x"}}
(d / "evidence.json").write_text(capgen.evidence_text(ev))
(d / "tool_probe.json").write_text(capgen.probe_text({"schema": 1, "evidence_sha256": capgen.sha256_text(capgen.evidence_text(ev)), "affected": {}}))
'''


# `-I` ignores PYTHONDONTWRITEBYTECODE, so `-B` is passed explicitly. Same-size edits (a version "1" -> "2") made and reverted within one second would otherwise be served from a stale .pyc (mtime and size unchanged), which looks like a flaky digest. No bytecode is written in the scratch tree.
ENV = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}


class Scratch:
    """One scratch copy shared by all mutations; each mutation is applied and reverted on the same files."""
    root: Path

    @classmethod
    def build(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="argus-blast-"))
        cls.root = cls.tmp / "tree"
        shutil.copytree(ROOT, cls.root, ignore=shutil.ignore_patterns(".git", "__pycache__", "*.pyc", "node_modules"))
        r = subprocess.run([sys.executable, "-I", "-B", "-c", SYNTH, str(cls.root)], capture_output=True, text=True, env=ENV)
        assert r.returncode == 0, r.stderr
        g = cls.run("generate")
        assert g.returncode == 0, g.stderr
        c = cls.run("check")
        assert c.returncode == 0, c.stdout + c.stderr

    @classmethod
    def run(cls, cmd):
        return subprocess.run([sys.executable, "-I", "-B", str(cls.root / "scripts" / "capability_registry.py"), cmd, "--root", str(cls.root)],
                              capture_output=True, text=True, env=ENV)

    @classmethod
    def affected(cls):
        r = cls.run("check")
        got = {ln.split("differs:")[1].split(" (")[0].strip() for ln in r.stderr.splitlines() if "differs:" in ln}
        return r, got


def setUpModule():
    Scratch.build()


def tearDownModule():
    shutil.rmtree(Scratch.tmp, ignore_errors=True)


class Mutating(unittest.TestCase):
    def mutate(self, rel, edit, expect, note=""):
        p = Scratch.root / rel
        before = p.read_bytes()
        try:
            p.write_bytes(edit(before.decode()).encode() if not isinstance(edit, bytes) else edit)
            self.assertNotEqual(p.read_bytes(), before, "the mutation changed nothing")
            r, got = Scratch.affected()
            self.assertEqual(got, expect, f"{rel} {note}: affected set (stderr: {r.stderr[-400:]})")
            self.assertEqual(r.returncode, 0 if not expect else 1, f"{rel} {note}")
        finally:
            p.write_bytes(before)
        r, got = Scratch.affected()
        self.assertEqual((r.returncode, got), (0, set()), "reverting the mutation must restore a clean check")

    @staticmethod
    def sub(old, new):
        def f(s):
            assert s.count(old) == 1, f"anchor not unique: {old!r} x{s.count(old)}"
            return s.replace(old, new)
        return f

    @staticmethod
    def append(text):
        return lambda s: s + text


class SharedHelpers(Mutating):
    def test_parse_pdf_date_change_invalidates_exactly_qpdf(self):                  # the audit's F1 case: this used to pass `check`
        self.mutate(NORM, self.sub("digits[2:4] or '00'", "digits[2:4] or '30'"), {Q})

    def test_pdf_date_regex_constant_invalidates_exactly_qpdf(self):
        self.mutate(NORM, self.sub(r"(Z|[+-]\d{2}(?:'?\d{2}'?|'?)?)?$", r"(Z|[+-]\d{2}(?:'?\d{2}'?|'?)?)$"), {Q})

    def test_epoch_time_change_invalidates_exactly_fls_and_the_partition_capability(self):
        self.mutate(NORM, self.sub('"epoch_utc", field)', '"epoch_utc ", field)'), {F, P})

    def test_run_input_change_invalidates_every_capability(self):
        self.mutate(NORM, self.sub("    observations: tuple\n", "    observations: tuple = ()\n"), ALL)

    def test_a_normalizer_class_change_invalidates_only_its_capability(self):
        self.mutate(NORM, self.sub('name, version, tool = "sleuthkit-mmls", "1"', 'name, version, tool = "sleuthkit-mmls", "2"'), {M})
        self.mutate(NORM, self.sub('name, version, tool = "exiftool-metadata", "1"', 'name, version, tool = "exiftool-metadata", "2"'), {X})
        self.mutate(NORM, self.sub('name, version, tool = "qpdf-structure", "1"', 'name, version, tool = "qpdf-structure", "2"'), {Q})

    def test_the_partition_normalizer_class_changes_only_the_partition_capability(self):
        self.mutate(NORM, self.sub("class SleuthKitFlsPartitionNormalizer(SleuthKitFlsNormalizer):\n",
                                   "class SleuthKitFlsPartitionNormalizer(SleuthKitFlsNormalizer):\n    pass_marker = 1\n"), {P})

    def test_a_normalizer_with_no_dependent_capability_changes_nothing(self):
        self.mutate(NORM, self.sub('name, version, tool = "evidence-record", "1"', 'name, version, tool = "evidence-record", "2"'), NONE)

    def test_a_comment_inside_a_tracked_symbol_closure_is_ignored_by_the_ast_digest(self):
        self.mutate(NORM, self.sub("# Only a COMPLETE date-time is accepted", "# (a reworded comment) Only a COMPLETE date-time is accepted"), NONE)


class WholeFileEntries(Mutating):
    def test_runner_and_models_and_adapter_base_are_shared_by_all(self):
        for rel in (CORE + "analysis/runner.py", CORE + "models.py", CORE + "analysis/adapter.py", CORE + "analysis/filetype.py",
                    CORE + "graph/schema.py", CORE + "graph/timeutil.py"):
            self.mutate(rel, self.append("\n\ndef _unused_probe():\n    return 1\n"), ALL, "appended unused definition")

    def test_partition_py_invalidates_exactly_the_partition_capability(self):
        self.mutate(CORE + "analysis/partition.py", self.sub("MAX_VIEW_BYTES = 8 * 1024**3", "MAX_VIEW_BYTES = 7 * 1024**3"), {P})

    def test_each_adapter_module_invalidates_only_what_depends_on_it(self):
        self.mutate(CORE + "analysis/qpdf.py", self.append("\n# touched\n"), {Q}, "byte-sensitive whole-file entry")
        self.mutate(CORE + "analysis/exiftool.py", self.append("\n# touched\n"), {X})
        self.mutate(CORE + "analysis/mmls.py", self.append("\n# touched\n"), {M, P})        # the partition capability executes mmls.py

    def test_sleuthkit_py_whole_file_invalidates_fls_and_partition_only(self):
        self.mutate(CORE + "analysis/sleuthkit.py", self.append("\n\ndef _unused_probe():\n    return 1\n"), {F, P})

    def test_a_tracked_sleuthkit_symbol_that_mmls_borrows_also_invalidates_mmls(self):
        self.mutate(CORE + "analysis/sleuthkit.py", self.sub('    return m.group(1) if m else ""', '    return m.group(1) if m else "?"'), {F, P, M})


class Descriptor(Mutating):
    def test_a_descriptor_change_invalidates_only_that_capability(self):
        self.mutate(CORE + "analysis/descriptors.py", self.sub('O("tool_message", r"qpdf:warnings")', 'O("tool_message", r"qpdf:warnings2")'), {Q})


class Untracked(Mutating):
    def test_irrelevant_files_invalidate_nothing(self):
        for rel in ("services/api/argus_api/app.py", "services/api/argus_api/endpoints.py", "docs/STATUS.md", "tests/support_graph.py",
                    "tests/graph/test_graph_correlation.py", "capabilities/provenance.json", "capabilities/tools.json"):
            p = Scratch.root / rel
            if not p.exists():
                self.fail(f"{rel} is expected to exist")
            self.mutate(rel, self.append("\n"), NONE, "irrelevant file")

    def test_a_new_untracked_file_invalidates_nothing(self):
        p = Scratch.root / "packages/core/argus_core/analysis/_new_untracked.py"
        p.write_text("X = 1\n")
        try:
            r, got = Scratch.affected()
            self.assertEqual((r.returncode, got), (0, set()))
        finally:
            p.unlink()


class TestAndFixtureInputs(Mutating):
    def test_test_files_and_support_modules(self):
        t = "\n# touched\n"
        self.mutate("tests/unit/test_sleuthkit_adapter.py", self.append(t), {F})
        self.mutate("tests/unit/test_qpdf_adapter.py", self.append(t), {Q})
        self.mutate("tests/unit/test_analyzer_contract.py", self.append(t), ALL)
        self.mutate("tests/support_mmls_fixtures.py", self.append(t), {M, P})
        self.mutate("tests/support_fls_fixtures.py", self.append(t), {F})
        self.mutate("tests/support_files.py", self.append(t), ALL)

    def test_fixtures_and_the_golden_baseline(self):
        self.mutate("tests/fixtures/qpdf/damaged.json", lambda s: s + " ", {Q})
        self.mutate("tests/fixtures/mmls/four_primary.out", lambda s: s + "\n", {M})
        self.mutate("tests/fixtures/sleuthkit/basic.body", lambda s: s + "\n", {F, P})
        self.mutate("tests/fixtures/exiftool/png_basic.json", lambda s: s + " ", {X})


class ManifestValidation(unittest.TestCase):
    def setUp(self):
        self.d = Scratch.root / "capabilities"
        self.orig = (self.d / "dependencies.json").read_text()
        self.man = json.loads(self.orig)

    def tearDown(self):
        (self.d / "dependencies.json").write_text(self.orig)

    def check(self, man=None, remove=False):
        p = self.d / "dependencies.json"
        if remove:
            p.unlink()
        else:
            p.write_text(json.dumps(man, indent=1))
        return Scratch.run("check")

    def test_missing_manifest_fails_closed(self):
        r = self.check(remove=True)
        self.assertEqual(r.returncode, 1)
        self.assertIn("cannot read inputs", r.stderr)

    def test_capability_without_an_entry_a_missing_file_an_undefined_root_and_an_unknown_capability(self):
        m = json.loads(self.orig)
        del m["capabilities"][Q]
        r = self.check(m)
        self.assertEqual(r.returncode, 1)
        self.assertIn(Q, r.stderr)
        m = json.loads(self.orig)
        m["capabilities"][Q]["files"].append("packages/core/argus_core/analysis/nope.py")
        self.assertIn("nope.py", self.check(m).stderr)
        m = json.loads(self.orig)
        m["capabilities"][Q]["symbols"][0]["roots"].append("NoSuchSymbol")
        self.assertIn("NoSuchSymbol", self.check(m).stderr)
        m = json.loads(self.orig)
        m["capabilities"]["bogus.capability"] = {"files": [], "symbols": []}
        r = self.check(m)
        self.assertEqual(r.returncode, 1)
        self.assertIn("bogus.capability", r.stderr)


class StrictCheck(unittest.TestCase):
    """`check` only warns about provenance; `--strict` fails on it. The scratch evidence is synthetic (no observed versions), so strict must refuse it."""

    def test_plain_check_warns_and_strict_check_fails_on_unproven_provenance(self):
        plain = Scratch.run("check")
        self.assertEqual(plain.returncode, 0, plain.stderr)
        self.assertIn("WARN:", plain.stderr)
        self.assertIn("consistency only", plain.stdout)
        strict = subprocess.run([sys.executable, "-I", "-B", str(Scratch.root / "scripts" / "capability_registry.py"), "check", "--strict",
                                 "--root", str(Scratch.root)], capture_output=True, text=True, env=ENV)
        self.assertEqual(strict.returncode, 1)
        self.assertIn("(strict)", strict.stderr)
        self.assertIn("no observed tool versions", strict.stderr)


if __name__ == "__main__":
    unittest.main()
