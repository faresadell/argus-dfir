#!/usr/bin/env python3
"""Capability Registry generator and checker.

  capability_registry.py generate   derive registry.json + registry.sha256 from evidence_map.json, fixtures.json, evidence.json and digests of the
                                    CURRENT tree. Deterministic; changes nothing else. Does not run tests (see scripts/run_capability_tests.py).
  capability_registry.py check      verify the shipped files: consistency of registry.json / registry.sha256 / evidence.json, evidence_sha256, and that
                                    registry.json is exactly what `generate` would produce now (a changed adapter, descriptor, normalizer, fixture, golden or
                                    test since the evidence was recorded shows up as stale, naming the exact dependency entry). Works on a clean checkout
                                    without .git. Exit 1 on any problem. It verifies CONSISTENCY between files and the current tree; the files are unsigned,
                                    so a passing check does NOT prove that the recorded tests genuinely ran - it proves nothing was edited out of step.
                                    Provenance (provenance.json) problems are WARNINGS (a release should use --strict).
Options: --root DIR (repository root, default: this checkout), --dir DIR (capability directory, default <root>/capabilities), --strict.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=("generate", "check"))
    ap.add_argument("--root", default=str(Path(__file__).resolve().parents[1]))
    ap.add_argument("--dir", default=None)
    ap.add_argument("--strict", action="store_true", help="check: provenance warnings (dirty tree, unknown commit, undetected tools) fail the check")
    a = ap.parse_args(argv)
    root = Path(a.root).resolve()
    sys.path[:0] = [str(root / "packages" / "core")]
    from argus_core.analysis import capabilities, capgen
    d = Path(a.dir) if a.dir else root / "capabilities"
    try:
        evmap = json.loads((d / "evidence_map.json").read_text())
        fixtures = json.loads((d / "fixtures.json").read_text())
        ev_text = (d / "evidence.json").read_text()
        evidence = json.loads(ev_text)
        manifest = json.loads((d / "dependencies.json").read_text())
    except (OSError, ValueError) as e:
        print(f"FAIL: cannot read inputs: {e}", file=sys.stderr)
        return 1
    problems = capgen.validate_inputs(evmap, fixtures, manifest, root)
    if problems:
        print("FAIL:\n  " + "\n  ".join(problems), file=sys.stderr)
        return 1
    reg = capgen.build_registry(evmap, fixtures, ev_text, evidence, capgen.all_components(evmap, fixtures, root, manifest))
    text = capgen.registry_text(reg)
    sha = capgen.sha256_text(text)
    if a.command == "generate":
        (d / "registry.json").write_text(text)
        (d / "registry.sha256").write_text(f"{sha}  registry.json\n")
        print(f"registry.json {sha}")
        for cid, c in reg["capabilities"].items():
            print(f"  {c['status']:10} {cid}  (derived {c['derived_status']}, ceiling {c['declared_ceiling']}, stale {c['stale_components'] or '-'})")
        return 0
    bad = []
    _reg, probs, _rs, _es = capabilities.read_verified(d)
    bad += probs
    try:
        shipped = (d / "registry.json").read_text()
    except OSError:
        shipped = None
    if shipped is not None and shipped != text:
        bad.append("registry.json is not what the generator derives from the current tree and evidence (stale evidence or a changed input)")
        old = json.loads(shipped).get("capabilities", {}) if _reg is not None or shipped else {}
        for cid, c in reg["capabilities"].items():
            if old.get(cid) != c:
                bad.append(f"  differs: {cid} (now {c['status']}, stale {c['stale_components'] or '-'})")
    warn = provenance_warnings(d, evidence)
    if bad or (warn and a.strict):
        print("FAIL:\n  " + "\n  ".join(bad + (["(strict) " + w for w in warn] if a.strict else [])), file=sys.stderr)
        return 1
    for w in warn:
        print("WARN: " + w, file=sys.stderr)
    print(f"OK registry.json {sha} (consistency only: unsigned files do not prove the recorded tests ran)")
    return 0


def provenance_warnings(d: Path, evidence: dict) -> list:
    w = []
    try:
        prov = json.loads((d / "provenance.json").read_text())
    except (OSError, ValueError):
        return ["provenance.json is missing or unreadable: the commit and environment the evidence came from are unknown"]
    if not prov.get("source_commit"):
        w.append("provenance.json names no source commit")
    if prov.get("tree_clean_at_start") is not True:
        w.append("the evidence run did not start from a clean working tree (or git was unavailable)")
    for t, v in sorted(((evidence.get("environment") or {}).get("observed_tool_versions") or {}).items()):
        if not v.get("version"):
            w.append(f"tool {t}: version was not detected when the tests ran ({v.get('reason', 'unknown')})")
    if not (evidence.get("environment") or {}).get("observed_tool_versions"):
        w.append("evidence.json records no observed tool versions")
    return w


if __name__ == "__main__":
    sys.exit(main())
