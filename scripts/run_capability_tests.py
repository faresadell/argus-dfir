#!/usr/bin/env python3
"""Runs the tests mapped in capabilities/evidence_map.json and writes the evidence of the Capability Registry.

  capabilities/evidence.json    canonical projection: per test outcome (passed|failed|error|skipped), the component digests the run was made against
                                and the OBSERVED versions of the tools in the environment the tests ran in (detected by running the tools; a tool that
                                is missing or whose version cannot be parsed is recorded as such, never filled in). No timestamps, durations, git state or
                                platform: regenerating from unchanged inputs and environment is byte-identical.
  capabilities/provenance.json  everything volatile (when, how long, source commit, whether the tree was clean when the run STARTED, dirty paths,
                                platform, failure text, skip reasons). NOT part of any digest. `--require-clean` refuses to run on a dirty tree or
                                without git, so release evidence always names the exact commit it was produced from.

A test that does not run (skipped, not found, import error) is never recorded as passed. Run from a clean tree; this script executes the
mapped tests (which may execute the real tools), so it is a build/release step, never part of the API or worker.
"""
from __future__ import annotations

import importlib.util
import json
import platform
import subprocess
import sys
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "packages" / "core")]

from argus_core.analysis import capgen  # noqa: E402


class Collect(unittest.TestResult):
    def __init__(self):
        super().__init__()
        self.out = {}
        self.t0 = {}

    def _k(self, t):
        return t.id()

    def startTest(self, t):
        super().startTest(t)
        self.t0[self._k(t)] = time.monotonic()

    def _done(self, t, outcome, detail=""):
        self.out[self._k(t)] = {"outcome": outcome, "detail": detail, "seconds": round(time.monotonic() - self.t0.get(self._k(t), time.monotonic()), 3)}

    def addSuccess(self, t):
        self._done(t, "passed")

    def addFailure(self, t, err):
        super().addFailure(t, err)
        self._done(t, "failed", self._exc_info_to_string(err, t)[-1500:])

    def addError(self, t, err):
        super().addError(t, err)
        self._done(t, "error", self._exc_info_to_string(err, t)[-1500:])

    def addSkip(self, t, reason):
        super().addSkip(t, reason)
        self._done(t, "skipped", reason)


def run_one(test_id: str, root: Path):
    path, cls, meth = test_id.split("::")
    f = root / path
    spec = importlib.util.spec_from_file_location("capmap_" + f.stem, f)
    mod = importlib.util.module_from_spec(spec)
    sys.path.insert(0, str(f.parent))
    spec.loader.exec_module(mod)
    suite = unittest.TestLoader().loadTestsFromName(f"{cls}.{meth}", mod)
    res = Collect()
    suite.run(res)
    if not res.out:   # setUpClass failure etc. is reported against the class, not the method
        errs = res.errors + res.failures
        return {"outcome": "error", "detail": (errs[0][1][-1500:] if errs else "test produced no result"), "seconds": 0}
    return next(iter(res.out.values()))


def _git(*args):
    return subprocess.run(["git", "-C", str(ROOT), *args], capture_output=True, text=True, timeout=30)


def source_state() -> dict:
    """{"source_commit", "tree_clean_at_start", "dirty_paths"}; None values (never guesses) when git is unavailable."""
    try:
        head = _git("rev-parse", "HEAD")
        st = _git("status", "--porcelain", "--untracked-files=all")
        if head.returncode or st.returncode:
            raise OSError("git failed")
        dirty = [l[3:] for l in st.stdout.splitlines()]
        return {"source_commit": head.stdout.strip(), "tree_clean_at_start": not dirty, "dirty_paths": dirty[:50]}
    except (OSError, subprocess.SubprocessError):
        return {"source_commit": None, "tree_clean_at_start": None, "dirty_paths": []}


# e2fsprogs executables the mapped tests run to build/edit the disk-image fixtures (tools.json: role fixture_builder). The tests start them by bare name
# (PATH); the probe also accepts the sbin directories (as tests/support_files.require_ext_tools does).
E2FS_TOOLS = ("mke2fs", "debugfs")
E2FS_FALLBACK_DIRS = ("/sbin", "/usr/sbin")


def _probe_e2fs(name: str) -> dict:
    """{"version": "1.47.0"} or {"version": None, "reason": "tool not found" | "version not detected" | "probe failed"}; never a guess."""
    import os
    import re
    import shutil
    exe = shutil.which(name) or next((f"{d}/{name}" for d in E2FS_FALLBACK_DIRS if os.path.exists(f"{d}/{name}")), None)
    if not exe:
        return {"version": None, "reason": "tool not found"}
    try:
        r = subprocess.run([exe, "-V"], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return {"version": None, "reason": "probe failed"}
    m = re.search(rf"{name} (\d+(?:\.\d+)+)", r.stdout + r.stderr)
    return {"version": m.group(1)} if m else {"version": None, "reason": "version not detected"}


def observe_tools() -> dict:
    """Versions of the tools the mapped tests execute, DETECTED here (not copied from fixtures.json)."""
    import os
    sys.path.insert(0, str(ROOT / "tests"))
    import support_files as sf
    out = {}

    def probe(name, finder, env, adapter_cls):
        path = finder()
        if not path:
            out[name] = {"version": None, "reason": "tool not found"}
            return
        os.environ[env] = path
        try:
            v = adapter_cls().probe().version
            out[name] = {"version": v} if v else {"version": None, "reason": "version not detected"}
        except Exception as e:  # noqa: BLE001
            out[name] = {"version": None, "reason": f"probe failed ({type(e).__name__})"}

    from argus_core.analysis.exiftool import ExifToolAdapter
    from argus_core.analysis.mmls import SleuthKitMmlsAdapter
    from argus_core.analysis.qpdf import QpdfAdapter
    from argus_core.analysis.sleuthkit import SleuthKitFlsAdapter
    probe("exiftool", sf.exiftool_path, "ARGUS_EXIFTOOL_PATH", ExifToolAdapter)
    probe("qpdf", sf.qpdf_path, "ARGUS_QPDF_PATH", QpdfAdapter)
    probe("fls", sf.fls_path, "ARGUS_FLS_PATH", SleuthKitFlsAdapter)
    probe("mmls", sf.mmls_path, "ARGUS_MMLS_PATH", SleuthKitMmlsAdapter)
    for name in E2FS_TOOLS:
        out[name] = _probe_e2fs(name)
    return dict(sorted(out.items()))


def main(argv) -> int:
    require_clean = "--require-clean" in argv
    only = [a for a in argv[1:] if a != "--require-clean"]
    src = source_state()
    if require_clean and not src["tree_clean_at_start"]:
        print("REFUSED: --require-clean needs git and a clean working tree (dirty: %s)" % (src["dirty_paths"][:10] or "git unavailable"), file=sys.stderr)
        return 3
    evmap = json.loads((ROOT / "capabilities" / "evidence_map.json").read_text())
    fixtures = json.loads((ROOT / "capabilities" / "fixtures.json").read_text())
    manifest = json.loads((ROOT / "capabilities" / "dependencies.json").read_text())
    tools = json.loads((ROOT / "capabilities" / "tools.json").read_text())
    problems = capgen.validate_inputs(evmap, fixtures, manifest, ROOT, tools)
    if problems:
        print("\n".join(problems), file=sys.stderr)
        return 2
    ids = sorted({t["id"] for c in evmap["capabilities"].values() for t in c["tests"]})
    results, prov = {}, {}
    for tid in ids:
        if only and not any(o in tid for o in only):
            continue
        r = run_one(tid, ROOT)
        results[tid] = {"outcome": r["outcome"]}
        prov[tid] = {"detail": r["detail"], "seconds": r["seconds"]}
        print(f"{r['outcome']:8} {tid}", flush=True)
    if only:
        return 0
    comps = capgen.all_components(evmap, fixtures, ROOT, manifest)
    bad = [t for t, r in results.items() if r["outcome"] != "passed"]
    if bad:     # Rule 3: the recorded baseline is replaced only by a fully successful run; a failing rerun never overwrites it
        print(f"{len(results)} test(s): {len(results) - len(bad)} passed, {len(bad)} not passed; capabilities/evidence.json and provenance.json were NOT written "
              f"(the previous baseline is kept): " + ", ".join(sorted(bad)), file=sys.stderr)
        return 1
    evidence = {"schema": 2, "results": results, "components": comps,
                "environment": {"observed_tool_versions": observe_tools(), "python": ".".join(platform.python_version_tuple()[:2])}}
    (ROOT / "capabilities" / "evidence.json").write_text(capgen.evidence_text(evidence))
    (ROOT / "capabilities" / "provenance.json").write_text(json.dumps({
        "schema": 1, "note": "volatile facts about the evidence run; not covered by evidence_sha256",
        "run_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), **src, "require_clean": require_clean,
        "python": platform.python_version(), "platform": platform.platform(), "tests": prov}, sort_keys=True, indent=1) + "\n")
    print(f"{len(results)} test(s): {len(results)} passed, 0 not passed")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
