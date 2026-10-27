"""Does the dependency manifest (capabilities/dependencies.json) cover the code the mapped tests ACTUALLY execute? Every mapped test of a capability is run
under a call profiler; every function of `argus_core` that executes must belong to a manifest entry of that capability (a whole file, or a symbol closure
that contains the function's top-level definition) or to an explicit, justified allow-list. This demonstrates coverage for the paths the tests reach; it does
not prove coverage of paths they do not reach (documented in docs/spec/CAPABILITY_REGISTRY.md)."""
import ast
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests"))
import support  # noqa: E402,F401

from argus_core.analysis import capgen, depmanifest  # noqa: E402

PKG = (ROOT / "packages" / "core" / "argus_core").resolve()
EVMAP = json.loads((ROOT / "capabilities" / "evidence_map.json").read_text())["capabilities"]
MANIFEST = json.loads((ROOT / "capabilities" / "dependencies.json").read_text())

# executed but deliberately NOT tracked, with the reason (everything else executed must be in the manifest)
ALLOWED = {
    "packages/core/argus_core/errors.py": "exception classes carry no behaviour",
    "packages/core/argus_core/__init__.py": "package marker",
    "packages/core/argus_core/analysis/__init__.py": "re-exports",
    "packages/core/argus_core/graph/__init__.py": "re-exports",
    "packages/core/argus_core/analysis/registry.py": "adapter lookup by name (the descriptor digest covers which adapters/normalizers exist)",
    "packages/core/argus_core/analysis/golden.py": "golden harness (its OUTPUT, the golden digest, is a component)",
    "packages/core/argus_core/analysis/contract.py": "describes adapters (the descriptor digest is a component)",
    "packages/core/argus_core/analysis/descriptors.py": "declarations (the descriptor digest is a component)",
}


# executed symbols of a tracked file that are deliberately NOT part of any capability's closure
ALLOWED_SYMBOLS = {
    ("packages/core/argus_core/graph/normalize.py", "default_normalizers"): "builds the list of normalizers (which exist = descriptor digest)",
}


def load_runner():
    spec = importlib.util.spec_from_file_location("run_capability_tests", ROOT / "scripts" / "run_capability_tests.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def top_level_ranges(path: Path):
    tree = ast.parse(path.read_text())
    out = []
    for n in tree.body:
        names = []
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names = [n.name]
        elif isinstance(n, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            tg = n.targets if isinstance(n, ast.Assign) else [n.target]
            names = [x.id for t in tg for x in ast.walk(t) if isinstance(x, ast.Name)]
        if names:
            lo = min([n.lineno] + [d.lineno for d in getattr(n, "decorator_list", [])])        # a decorated definition starts at its first decorator
            out.append((lo, getattr(n, "end_lineno", n.lineno), names))
    return out


class Trace(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rct = load_runner()

    def executed(self, cid):
        seen = set()

        def prof(frame, event, arg):
            if event == "call":
                f = frame.f_code.co_filename
                if f.startswith(str(PKG)):
                    seen.add((f, frame.f_code.co_firstlineno, frame.f_code.co_name))

        for t in EVMAP[cid]["tests"]:
            sys.setprofile(prof)
            try:
                r = self.rct.run_one(t["id"], ROOT)
            finally:
                sys.setprofile(None)
            self.assertEqual(r["outcome"], "passed", f"{t['id']}: {r['detail']}")
        return seen

    def covered(self, cid, executed):
        spec = depmanifest.expand(MANIFEST, cid)
        files = {(ROOT / f).resolve().as_posix() for f in spec["files"]}
        closures = {}
        for s in spec["symbols"]:
            p = (ROOT / s["file"]).resolve()
            closures.setdefault(p.as_posix(), set()).update(depmanifest.symbol_names((ROOT / s["file"]).read_text(), s["roots"]))
        missing = {}
        for f, line, cname in sorted(executed):
            rel = Path(f).resolve().relative_to(ROOT).as_posix()
            if Path(f).resolve().as_posix() in files or rel in ALLOWED or cname == "<module>":   # module top level = import-time definitions
                continue
            if Path(f).resolve().as_posix() in closures:
                hit = [names for lo, hi, names in top_level_ranges(Path(f)) if lo <= line <= hi]
                if hit and cname == hit[0][0] and line == next(lo for lo, hi, names in top_level_ranges(Path(f)) if lo <= line <= hi) and \
                        any(isinstance(n, ast.ClassDef) and n.name == cname and n.lineno == line for n in ast.parse(Path(f).read_text()).body):
                    continue                                   # a class BODY executing at import time defines methods; it is not behaviour
                if hit and set(hit[0]) & closures[Path(f).resolve().as_posix()]:
                    continue
                if hit and (rel, hit[0][0]) in ALLOWED_SYMBOLS:
                    continue
                missing.setdefault(rel, set()).add(hit[0][0] if hit else f"line {line}")
            else:
                missing.setdefault(rel, set()).add("(file)")
        return missing

    def check(self, cid):
        ex = self.executed(cid)
        self.assertTrue(ex, "nothing executed?")
        self.assertEqual(self.covered(cid, ex), {}, f"{cid}: code executed by its mapped tests is not covered by the dependency manifest")

    def test_exiftool(self):
        self.check("metadata.exiftool.extract")

    def test_qpdf(self):
        self.check("structure.qpdf.json")

    def test_mmls(self):
        self.check("disk.sleuthkit_mmls.mbr_table")

    def test_fls(self):
        self.check("disk.sleuthkit.fls_listing")

    def test_fls_partition(self):
        self.check("disk.sleuthkit_fls_partition.listing")

    def test_the_trace_detects_an_untracked_dependency(self):
        """Negative control: drop the runner and partition entries from a capability's manifest and the same check must report them."""
        cid = "disk.sleuthkit_fls_partition.listing"
        ex = self.executed(cid)
        saved = MANIFEST["capabilities"][cid]["files"], MANIFEST["shared"]["files"]
        try:
            MANIFEST["capabilities"][cid]["files"] = [f for f in saved[0] if not f.endswith("partition.py")]
            MANIFEST["shared"]["files"] = [f for f in saved[1] if not f.endswith("runner.py")]
            missing = self.covered(cid, ex)
        finally:
            MANIFEST["capabilities"][cid]["files"], MANIFEST["shared"]["files"] = saved
        self.assertIn("packages/core/argus_core/analysis/partition.py", missing)
        self.assertIn("packages/core/argus_core/analysis/runner.py", missing)


if __name__ == "__main__":
    unittest.main()
