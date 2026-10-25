"""Capability Registry generator: a PURE derivation, run at build/release time (never in the API, worker or sandbox).

    registry.json = derive(evidence_map.json, fixtures.json, evidence.json, digests computed NOW from the code and files in the tree)

Rules (docs/spec/CAPABILITY_REGISTRY.md):
  * lattice  unverified < tested < partial < supported ; separate states `failed` and `unsupported`;
  * evidence can only LOWER or HOLD a status; a declared ceiling can only LOWER it; stale, missing, skipped or unmapped evidence never raises it;
  * `tested` needs a passing regression/ground_truth test of the adapter's golden output, with every mapped test either passed or listed as not run;
  * `partial` needs, in addition, a passing non-synthetic ground_truth test, a passing hostile test and no test left unrun;
  * `supported` needs a passing non-synthetic INDEPENDENT ground_truth fixture, a passing parity test, no `limitation` open defect and an attestation
    recorded in the evidence map. Nothing in the repository satisfies this today, and the generator never assigns it otherwise;
  * evidence is bound to the code it ran against by component digests; if ANY component of a capability changed since the evidence was recorded, that
    capability (only) is `unverified` with the stale components named.
The evidence projection (evidence.json) holds no timestamps, durations, git state or platform, so two generations from the same inputs are byte-identical.
"""
from __future__ import annotations

import hashlib
import inspect
import json
from pathlib import Path

from .adapter import ToolAdapter
from .contract import CONTRACT_VERSION, canonical, describe, descriptor_sha256, sha256_text
from .descriptors import DECLARATIONS

LATTICE = ("unverified", "tested", "partial", "supported")
COMPONENTS = ("adapter_code", "descriptor", "fixtures", "golden", "normalizer_code", "test_code")
TEST_CLASSES = ("ground_truth", "regression", "hostile", "internal_consistency", "execution", "parity", "limitation")
ORIGINS = ("builder", "independent", "recorded", "synthetic")
GROUND_TRUTH_ORIGINS = ("builder", "independent", "synthetic")   # `recorded` = tool output: never ground truth
OUTCOMES = ("passed", "failed", "error", "skipped")


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _file_sha(root: Path, rel: str) -> str:
    p = root / rel
    return sha256_bytes(p.read_bytes()) if p.is_file() else "missing"


def _tree_sha(root: Path, rels: list) -> str:
    items = []
    for rel in rels:
        p = root / rel
        files = sorted(x for x in p.rglob("*") if x.is_file()) if p.is_dir() else ([p] if p.is_file() else [])
        for f in files:
            if "__pycache__" in f.parts:
                continue
            items.append([f.relative_to(root).as_posix(), sha256_bytes(f.read_bytes())])
    return sha256_text(canonical(sorted(items)))


def _adapter_source_files(adapter: ToolAdapter, root: Path) -> list:
    out = set()
    for c in type(adapter).__mro__:
        if c in (ToolAdapter, object):
            continue
        f = inspect.getsourcefile(c)
        if f and Path(f).resolve().is_relative_to(root.resolve()):      # standard-library bases (ABC, Generic...) are not our code
            out.add(Path(f).resolve().relative_to(root.resolve()).as_posix())
    return sorted(out)


def _normalizer_source_digest(decl) -> str:
    from ..graph.normalize import default_normalizers
    by = {n.name: n for n in default_normalizers()}
    return sha256_text(canonical([[n, inspect.getsource(type(by[n]))] for n in sorted(decl.normalizers) if n in by]))


def test_files(cap_entry: dict) -> list:
    return sorted({t["id"].split("::")[0] for t in cap_entry["tests"]})


def current_components(cap_id: str, cap_entry: dict, fixtures: dict, root: Path, golden_digests: dict) -> dict:
    """Digests of everything the evidence of one capability depends on, computed from the tree at `root`."""
    from .registry import default_registry
    name = cap_entry["adapter"]
    adapter, decl = default_registry().get(name), DECLARATIONS[name]
    fx_ids = sorted({f for t in cap_entry["tests"] for f in t.get("fixtures", [])})
    fx_paths = sorted({"tests/fixtures/" + p for f in fx_ids for p in fixtures["fixtures"][f]["paths"]})
    support = sorted(p.relative_to(root).as_posix() for p in (root / "tests").glob("support*.py"))
    return {
        "adapter_code": sha256_text(canonical([[f, _file_sha(root, f)] for f in _adapter_source_files(adapter, root)])),
        "descriptor": descriptor_sha256(describe(adapter, decl)),
        "fixtures": _tree_sha(root, fx_paths),
        "golden": golden_digests[name],
        "normalizer_code": _normalizer_source_digest(decl),
        "test_code": sha256_text(canonical([[f, _file_sha(root, f)] for f in test_files(cap_entry) + support])),
    }


def all_components(evmap: dict, fixtures: dict, root: Path) -> dict:
    from .golden import compute_golden
    names = sorted({c["adapter"] for c in evmap["capabilities"].values()})
    gd = {n: g["digest"] for n, g in compute_golden(names, root / "tests" / "fixtures").items()}
    return {cid: current_components(cid, c, fixtures, root, gd) for cid, c in sorted(evmap["capabilities"].items())}


def validate_inputs(evmap: dict, fixtures: dict) -> list:
    p = []
    from .registry import default_registry
    names = set(default_registry().names())
    for cid, c in evmap["capabilities"].items():
        if c.get("adapter") not in DECLARATIONS or c["adapter"] not in names:
            p.append(f"{cid}: unknown adapter {c.get('adapter')!r}")
            continue
        if cid not in DECLARATIONS[c["adapter"]].capabilities:
            p.append(f"{cid}: not declared by adapter {c['adapter']}")
        if c.get("declared_ceiling") not in LATTICE:
            p.append(f"{cid}: invalid declared_ceiling")
        ids = [t["id"] for t in c["tests"]]
        if len(ids) != len(set(ids)):
            p.append(f"{cid}: duplicate test ids")
        for t in c["tests"]:
            if t["class"] not in TEST_CLASSES:
                p.append(f"{cid}: {t['id']}: unknown class {t['class']!r}")
            if t.get("origin") not in ORIGINS:
                p.append(f"{cid}: {t['id']}: unknown origin {t.get('origin')!r}")
            if t["class"] == "ground_truth" and t.get("origin") not in GROUND_TRUTH_ORIGINS:
                p.append(f"{cid}: {t['id']}: tool output (origin {t.get('origin')!r}) cannot be ground truth")
            for f in t.get("fixtures", []):
                if f not in fixtures["fixtures"]:
                    p.append(f"{cid}: {t['id']}: unknown fixture {f!r}")
    declared = {c for d in DECLARATIONS.values() for c in d.capabilities}
    for c in sorted(declared - set(evmap["capabilities"])):
        p.append(f"{c}: declared by an adapter but absent from evidence_map.json")
    return p


def derive_capability(cid: str, cap: dict, fixtures: dict, evidence: dict, current: dict) -> dict:
    results = evidence.get("results", {})
    ev_comp = evidence.get("components", {}).get(cid) or {}
    stale = sorted(k for k in COMPONENTS if ev_comp.get(k) != current.get(k))
    tests = cap["tests"]
    outcome = {t["id"]: (results.get(t["id"]) or {}).get("outcome", "missing") for t in tests}
    passed = [t for t in tests if outcome[t["id"]] == "passed"]
    failed = sorted(t["id"] for t in tests if outcome[t["id"]] in ("failed", "error"))
    not_run = sorted(t["id"] for t in tests if outcome[t["id"]] in ("skipped", "missing"))
    by_class = {}
    for t in passed:
        by_class[t["class"]] = by_class.get(t["class"], 0) + 1
    reasons = []
    ceiling = cap["declared_ceiling"]

    def has(klass, nonsynthetic=False):
        return any(t["class"] == klass and (not nonsynthetic or t["origin"] in ("builder", "independent")) for t in passed)

    golden_ok = any(t["class"] == "regression" and "golden" in t["id"] for t in passed)
    if cap.get("unsupported"):
        derived, status = "unverified", "unsupported"
        reasons.append({"code": "declared_unsupported", "detail": str(cap["unsupported"])})
    elif stale:
        derived = status = "unverified"
        reasons.append({"code": "stale_evidence", "detail": "recorded evidence was produced against different code or data: " + ", ".join(stale)})
    elif failed:
        derived, status = "unverified", "failed"
        reasons.append({"code": "test_failed", "detail": f"{len(failed)} mapped test(s) failed in the recorded evidence"})
    else:
        derived = "unverified"
        if golden_ok and (has("regression") or has("ground_truth")):
            derived = "tested"
        else:
            reasons.append({"code": "no_golden_regression_passed", "detail": "the adapter's golden regression test has no passing result"})
        if derived == "tested" and has("ground_truth", True) and has("hostile") and not not_run:
            derived = "partial"
        independent = any(fixtures["fixtures"][f].get("independent") for t in passed if t["class"] == "ground_truth" for f in t.get("fixtures", []))
        if (derived == "partial" and independent and has("parity") and not has("limitation") and cap.get("attestation")):
            derived = "supported"
        status = min(derived, ceiling, key=LATTICE.index)
        if status != derived:
            reasons.append({"code": "ceiling_applied", "detail": f"evidence would allow '{derived}'; the declared ceiling is '{ceiling}'"})
        if not_run:
            reasons.append({"code": "tests_not_run", "detail": f"{len(not_run)} mapped test(s) did not run (skipped or no recorded result)"})
        if derived == "tested" and not has("ground_truth", True):
            reasons.append({"code": "no_nonsynthetic_ground_truth", "detail": "no passing ground_truth test over a non-synthetic fixture"})
        if not has("parity"):
            reasons.append({"code": "no_parity_test", "detail": "no test compares the capability with an independent implementation"})
        if not any(f.get("independent") for f in fixtures["fixtures"].values()):
            reasons.append({"code": "no_independent_fixture", "detail": "no fixture is independent evidence (all are recorded tool output, builder-made or synthetic)"})
    return {"adapter": cap["adapter"], "status": status, "derived_status": derived, "declared_ceiling": ceiling, "reasons": reasons,
            "stale_components": stale, "components": current,
            "tests": {"mapped": len(tests), "passed": len(passed), "failed": len(failed), "not_run": len(not_run), "passed_by_class": dict(sorted(by_class.items()))},
            "failed_tests": failed, "not_run_tests": not_run, "limitations": list(cap.get("limitations", [])),
            "fixture_tool_versions": sorted({fixtures["fixtures"][f]["tool_version"] for t in tests for f in t.get("fixtures", []) if fixtures["fixtures"][f].get("tool_version")}),
            "origins_passed": sorted({t["origin"] for t in passed})}


def build_registry(evmap: dict, fixtures: dict, evidence_text: str, evidence: dict, components: dict) -> dict:
    from .registry import default_registry
    reg = default_registry()
    caps = {}
    for cid, c in sorted(evmap["capabilities"].items()):
        d = derive_capability(cid, c, fixtures, evidence, components[cid])
        d["adapter_version"] = reg.get(c["adapter"]).adapter_version
        d["capability"] = cid
        caps[cid] = d
    return {"schema": 1, "contract_version": CONTRACT_VERSION, "evidence_sha256": sha256_text(evidence_text), "capabilities": caps,
            "notice": "Statuses are derived from recorded test evidence; they are not certifications. See docs/spec/CAPABILITY_REGISTRY.md."}


def registry_text(reg: dict) -> str:
    return json.dumps(reg, sort_keys=True, indent=1, ensure_ascii=False) + "\n"


def evidence_text(evidence: dict) -> str:
    return json.dumps(evidence, sort_keys=True, indent=1, ensure_ascii=False) + "\n"
