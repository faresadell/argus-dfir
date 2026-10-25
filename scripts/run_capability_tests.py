#!/usr/bin/env python3
"""Runs the tests mapped in capabilities/evidence_map.json and writes the evidence of the Capability Registry.

  capabilities/evidence.json    canonical projection: per test outcome (passed|failed|error|skipped) + the component digests the run was made
                                against. No timestamps, durations, git state or platform: regenerating from unchanged inputs is byte-identical.
  capabilities/provenance.json  everything volatile (when, how long, git head, platform, failure text, skip reasons). NOT part of any digest.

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


def main(argv) -> int:
    only = argv[1:]
    evmap = json.loads((ROOT / "capabilities" / "evidence_map.json").read_text())
    fixtures = json.loads((ROOT / "capabilities" / "fixtures.json").read_text())
    problems = capgen.validate_inputs(evmap, fixtures)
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
    comps = capgen.all_components(evmap, fixtures, ROOT)
    evidence = {"schema": 1, "results": results, "components": comps}
    (ROOT / "capabilities" / "evidence.json").write_text(capgen.evidence_text(evidence))
    try:
        git = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True, text=True, timeout=10).stdout.strip()
        dirty = bool(subprocess.run(["git", "-C", str(ROOT), "status", "--porcelain"], capture_output=True, text=True, timeout=10).stdout.strip())
    except Exception:  # noqa: BLE001
        git, dirty = "", None
    (ROOT / "capabilities" / "provenance.json").write_text(json.dumps({
        "schema": 1, "note": "volatile facts about the evidence run; not covered by evidence_sha256",
        "run_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "git_head": git, "git_dirty_at_run": dirty,
        "python": platform.python_version(), "platform": platform.platform(), "tests": prov}, sort_keys=True, indent=1) + "\n")
    bad = [t for t, r in results.items() if r["outcome"] != "passed"]
    print(f"{len(results)} test(s): {len(results) - len(bad)} passed, {len(bad)} not passed")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
