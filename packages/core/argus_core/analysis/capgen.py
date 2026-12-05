"""Capability Registry generator: a PURE derivation, run at build/release time (never in the API, worker or sandbox).

    registry.json = derive(evidence_map.json, fixtures.json, dependencies.json, evidence.json, digests computed NOW from the code and files in the tree)

STATUS CONTRACT (one definition; docs/spec/CAPABILITY_REGISTRY.md is the same text):
  lattice  unverified < tested < partial < supported, plus the separate states `failed` and `unsupported`.
  * `tested`    the adapter's golden regression test passed and no mapped test failed; evidence is current. It says the recorded regression evidence
                holds. It does NOT say the output is analytically correct.
  * `partial`   `tested` + a passing PARITY test (comparison with an independent implementation) + a passing ground-truth test whose expected values
                come from known construction inputs or an independent source + a passing hostile-input test + a non-empty limitations list + no mapped
                test left unrun.   (The pre-Phase-19 contract required parity for every status above `unverified`; Phase 19 had dropped it for
                `partial`; Phase 19.1 restores the stricter rule.)
  * `supported` `partial` + a passing ground-truth test over an INDEPENDENT source (basis `independent_source`, fixture marked independent) + an
                `attestation` + no open `limitation` test.
  Evidence can only lower or hold a status; the declared ceiling can only lower it; stale, missing, skipped or unmapped evidence never raises it.
EVIDENCE TYPES (a test counts as exactly one):
  ground_truth (basis: builder_inputs | independent_computation | independent_source)  expected value known from construction inputs / computed
      independently / taken from an independent source. Never tool output, never the code under test, never an integrity check. A builder-made
      fixture supports ONLY the narrow claim stated in the test's `claim`; it does not establish format coverage or real-world correctness.
  regression   output compared with recorded tool output or the golden baseline (`golden: true` = the adapter's golden digest test). Tool-recorded.
  integrity    safety/integrity property (evidence not modified, view read-only, bytes copied exactly). Says nothing about parser output.
  tool_consistency   output compared with the same tool run another way, or with a view built by the same implementation. NOT independent.
  internal_consistency   synthetic logic of the platform's own checks.
  hostile      robustness against hostile or damaged input (fails honestly, no crash, no invented data).
  parity       comparison with an independent implementation.     limitation   documents a limit that is NOT detected.
Evidence is bound to the code it ran against by component digests (dependencies manifest, descriptor, fixtures, golden, test code); if any differs
from the current tree only that capability becomes `unverified`, naming the stale entries.
The evidence projection (evidence.json) holds no timestamps, durations or platform, so two generations from the same inputs are byte-identical; it
does record the OBSERVED tool versions of the environment the tests ran in (a different environment is different evidence). Volatile facts live in
provenance.json.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from . import depmanifest
from .contract import CONTRACT_VERSION, canonical, describe, descriptor_sha256, sha256_text
from .descriptors import DECLARATIONS

LATTICE = ("unverified", "tested", "partial", "supported")
COMPONENTS = ("dependencies", "descriptor", "fixtures", "golden", "test_code")
TEST_CLASSES = ("ground_truth", "regression", "hostile", "integrity", "tool_consistency", "internal_consistency", "execution", "parity", "limitation")
ORIGINS = ("builder", "independent", "recorded", "synthetic")
GROUND_TRUTH_ORIGINS = ("builder", "independent", "synthetic")   # `recorded` = tool output: never ground truth
GROUND_TRUTH_BASES = ("builder_inputs", "independent_computation", "independent_source")
OUTCOMES = ("passed", "failed", "error", "skipped")
EVIDENCE_BASIS_KEYS = ("builder_ground_truth", "computed_ground_truth", "independent_ground_truth", "golden_regression", "recorded_regression",
                       "integrity", "tool_consistency", "internal_consistency", "hostile", "parity", "limitation")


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


def test_files(cap_entry: dict) -> list:
    return sorted({t["id"].split("::")[0] for t in cap_entry["tests"]})


def support_files(root: Path, tfiles: list) -> list:
    """The `tests/support*.py` modules the mapped test files import, transitively (static `import`/`from ... import` statements). A support module no
    mapped test reaches (e.g. support_graph.py) is NOT an input of the evidence."""
    import ast
    seen, todo = set(), list(tfiles)
    while todo:
        f = todo.pop()
        try:
            tree = ast.parse((root / f).read_text())
        except (OSError, SyntaxError):
            continue
        for n in ast.walk(tree):
            names = [a.name.split(".")[0] for a in n.names] if isinstance(n, ast.Import) else ([n.module.split(".")[0]] if isinstance(n, ast.ImportFrom) and n.module and not n.level else [])
            for m in names:
                rel = f"tests/{m}.py"
                if m.startswith("support") and (root / rel).is_file() and rel not in seen:
                    seen.add(rel)
                    todo.append(rel)
    return sorted(seen)


def current_components(cid: str, cap_entry: dict, fixtures: dict, root: Path, golden_digests: dict, manifest: dict) -> dict:
    """Digests of everything the evidence of one capability depends on, computed from the tree at `root`."""
    from .registry import default_registry
    name = cap_entry["adapter"]
    adapter, decl = default_registry().get(name), DECLARATIONS[name]
    fx_ids = sorted({f for t in cap_entry["tests"] for f in t.get("fixtures", [])})
    fx_paths = sorted({"tests/fixtures/" + p for f in fx_ids for p in fixtures["fixtures"][f]["paths"]})
    support = support_files(root, test_files(cap_entry))
    return {
        "dependencies": depmanifest.dependencies(root, manifest, cid),
        "descriptor": descriptor_sha256(describe(adapter, decl)),
        "fixtures": _tree_sha(root, fx_paths),
        "golden": golden_digests[name],
        "test_code": sha256_text(canonical([[f, _file_sha(root, f)] for f in test_files(cap_entry) + support])),
    }


def all_components(evmap: dict, fixtures: dict, root: Path, manifest: dict) -> dict:
    from .golden import compute_golden
    names = sorted({c["adapter"] for c in evmap["capabilities"].values()})
    gd = {n: g["digest"] for n, g in compute_golden(names, root / "tests" / "fixtures").items()}
    return {cid: current_components(cid, c, fixtures, root, gd, manifest) for cid, c in sorted(evmap["capabilities"].items())}


def stale_components(recorded: dict, current: dict) -> list:
    """Names of the components that differ; `dependencies` is expanded to the exact manifest entries (`dependencies:file:...`)."""
    out = []
    for k in COMPONENTS:
        a, b = recorded.get(k), current.get(k)
        if k == "dependencies" and isinstance(a, dict) and isinstance(b, dict):
            for e in sorted(set(a) | set(b)):
                if a.get(e) != b.get(e):
                    out.append(f"dependencies:{e}")
        elif a != b:
            out.append(k)
    return out


TOOL_ROLES = ("analyzer", "fixture_builder")


def validate_tools(evmap: dict, tools: dict) -> list:
    """`tools.json` against the evidence map: a known role and a reason for every tool; every tool a capability lists is described; every described tool is used."""
    p, desc = [], (tools or {}).get("tools")
    if not isinstance(desc, dict) or not desc:
        return ["tools.json has no `tools`"]
    for name, d in sorted(desc.items()):
        if d.get("role") not in TOOL_ROLES:
            p.append(f"tool {name}: role must be one of {TOOL_ROLES}")
        if not str(d.get("why", "")).strip():
            p.append(f"tool {name}: `why` (the repository use that requires it) is required")
    used = set()
    for cid, c in evmap["capabilities"].items():
        listed = c.get("observed_tools")
        if not listed:
            p.append(f"{cid}: observed_tools must list the executables its mapped tests run")
            continue
        if len(listed) != len(set(listed)):
            p.append(f"{cid}: duplicate observed_tools")
        for t in listed:
            used.add(t)
            if t not in desc:
                p.append(f"{cid}: observed tool {t!r} is not described in tools.json")
    for name in sorted(set(desc) - used):
        p.append(f"tool {name}: described in tools.json but used by no capability")
    return p


def validate_inputs(evmap: dict, fixtures: dict, manifest: dict = None, root: Path = None, tools: dict = None) -> list:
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
        if not c.get("limitations"):
            p.append(f"{cid}: limitations must not be empty")
        ids = [t["id"] for t in c["tests"]]
        if len(ids) != len(set(ids)):
            p.append(f"{cid}: duplicate test ids")
        if sum(1 for t in c["tests"] if t.get("golden")) != 1:
            p.append(f"{cid}: exactly one test must be marked golden")
        for t in c["tests"]:
            if t["class"] not in TEST_CLASSES:
                p.append(f"{cid}: {t['id']}: unknown class {t['class']!r}")
            if t.get("origin") not in ORIGINS:
                p.append(f"{cid}: {t['id']}: unknown origin {t.get('origin')!r}")
            if t.get("golden") and t["class"] != "regression":
                p.append(f"{cid}: {t['id']}: a golden test must be class regression")
            if t["class"] == "ground_truth":
                if t.get("origin") not in GROUND_TRUTH_ORIGINS:
                    p.append(f"{cid}: {t['id']}: tool output (origin {t.get('origin')!r}) cannot be ground truth")
                if t.get("basis") not in GROUND_TRUTH_BASES:
                    p.append(f"{cid}: {t['id']}: ground_truth needs a basis in {GROUND_TRUTH_BASES}")
                if not str(t.get("claim", "")).strip():
                    p.append(f"{cid}: {t['id']}: ground_truth needs a narrow `claim` stating what it establishes")
                if t.get("basis") == "independent_source" and not any(fixtures["fixtures"].get(f, {}).get("independent") for f in t.get("fixtures", [])):
                    p.append(f"{cid}: {t['id']}: independent_source needs a fixture marked independent")
                if t.get("basis") == "builder_inputs" and t.get("origin") != "builder":
                    p.append(f"{cid}: {t['id']}: basis builder_inputs needs origin builder")
            elif t.get("basis") or t.get("claim"):
                p.append(f"{cid}: {t['id']}: only ground_truth tests carry basis/claim")
            for f in t.get("fixtures", []):
                if f not in fixtures["fixtures"]:
                    p.append(f"{cid}: {t['id']}: unknown fixture {f!r}")
    declared = {c for d in DECLARATIONS.values() for c in d.capabilities}
    for c in sorted(declared - set(evmap["capabilities"])):
        p.append(f"{c}: declared by an adapter but absent from evidence_map.json")
    if manifest is not None:
        p += depmanifest.validate(manifest, root if root is not None else Path("."), sorted(evmap["capabilities"]))
    if tools is not None:
        p += validate_tools(evmap, tools)
    return p


def _basis_counts(passed: list) -> dict:
    c = dict.fromkeys(EVIDENCE_BASIS_KEYS, 0)
    for t in passed:
        k = t["class"]
        if k == "ground_truth":
            c[{"builder_inputs": "builder_ground_truth", "independent_computation": "computed_ground_truth",
               "independent_source": "independent_ground_truth"}[t["basis"]]] += 1
        elif k == "regression":
            c["golden_regression" if t.get("golden") else "recorded_regression"] += 1
        elif k in c:
            c[k] += 1
    return c


REASON_TEXT = {
    "no_parity_test": "no test compares the capability with an independent implementation; `partial` requires one",
    "no_independent_ground_truth": "no ground-truth test over an independent source; `supported` requires one",
    "no_attestation": "no attestation recorded; `supported` requires one",
    "no_builder_ground_truth": "no passing ground-truth test whose expected values come from known inputs or an independent source; `partial` requires one",
    "no_hostile_test": "no passing hostile-input test; `partial` requires one",
    "tests_not_run": "mapped test(s) did not run (skipped or no recorded result)",
    "open_limitation": "a documented, undetected limitation is open; `supported` is not possible",
    "tool_drift": "an installed tool's version differs from, or could not be compared with, the version the evidence was recorded with (Rule 3)",
}

PROBE_STATES = ("version_mismatch", "missing_executable", "probe_failed", "unparseable_version", "baseline_missing", "baseline_undetected")


def validate_probe_record(rec: dict, evidence_sha: str, evmap: dict) -> list:
    """Problems with `capabilities/tool_probe.json` (the recorded outcome of `capability_registry.py record-probe`). A record is valid only for the
    exact evidence.json it was made against: new evidence needs a new probe, so drift can never be silently carried over or dropped."""
    if not isinstance(rec, dict) or rec.get("schema") != 1 or not isinstance(rec.get("affected"), dict):
        return ["tool_probe.json has an unexpected structure or schema"]
    p = []
    if rec.get("evidence_sha256") != evidence_sha:
        p.append("tool_probe.json was recorded against a different evidence.json: run `capability_registry.py record-probe` (after the tests, if the evidence is new)")
    for cid, tools in sorted(rec["affected"].items()):
        cap = evmap["capabilities"].get(cid)
        if cap is None or not isinstance(tools, dict) or not tools:
            p.append(f"tool_probe.json: {cid} is not a capability with recorded drift")
            continue
        for t, r in sorted(tools.items()):
            if t not in cap.get("observed_tools", []) or not isinstance(r, dict) or r.get("state") not in PROBE_STATES:
                p.append(f"tool_probe.json: {cid}/{t} is not a tool of that capability with a known drift state")
    return p


def probe_text(rec: dict) -> str:
    return json.dumps(rec, sort_keys=True, indent=1, ensure_ascii=False) + "\n"


def derive_capability(cid: str, cap: dict, fixtures: dict, evidence: dict, current: dict) -> dict:
    results = evidence.get("results", {})
    ev_comp = evidence.get("components", {}).get(cid) or {}
    stale = stale_components(ev_comp, current)
    tests = cap["tests"]
    outcome = {t["id"]: (results.get(t["id"]) or {}).get("outcome", "missing") for t in tests}
    passed = [t for t in tests if outcome[t["id"]] == "passed"]
    failed = sorted(t["id"] for t in tests if outcome[t["id"]] in ("failed", "error"))
    not_run = sorted(t["id"] for t in tests if outcome[t["id"]] in ("skipped", "missing"))
    reasons = []
    ceiling = cap["declared_ceiling"]
    basis = _basis_counts(passed)

    def why(code, detail=None):
        reasons.append({"code": code, "detail": detail or REASON_TEXT[code]})

    if cap.get("unsupported"):
        derived, status = "unverified", "unsupported"
        why("declared_unsupported", str(cap["unsupported"]))
    elif stale:
        derived = status = "unverified"
        why("stale_evidence", "recorded evidence was produced against different code or data: " + ", ".join(stale))
    elif failed:
        derived, status = "unverified", "failed"
        why("test_failed", f"{len(failed)} mapped test(s) failed in the recorded evidence")
    else:
        derived = "unverified"
        if basis["golden_regression"]:
            derived = "tested"
        else:
            why("no_golden_regression_passed", "the adapter's golden regression test has no passing result")
        known_gt = basis["builder_ground_truth"] + basis["computed_ground_truth"] + basis["independent_ground_truth"]
        nonsynthetic_gt = basis["builder_ground_truth"] + basis["independent_ground_truth"]
        if derived == "tested":
            blockers = []
            if not basis["parity"]:
                blockers.append("no_parity_test")
            if not nonsynthetic_gt:
                blockers.append("no_builder_ground_truth")
            if not basis["hostile"]:
                blockers.append("no_hostile_test")
            if not cap.get("limitations"):
                blockers.append("no_limitations")
            if not_run:
                blockers.append("tests_not_run")
            for b in blockers:
                why(b, REASON_TEXT.get(b, "limitations list is empty; `partial` requires it"))
            if not blockers:
                derived = "partial"
                sup = []
                if not basis["independent_ground_truth"]:
                    sup.append("no_independent_ground_truth")
                if not cap.get("attestation"):
                    sup.append("no_attestation")
                if basis["limitation"]:
                    sup.append("open_limitation")
                for b in sup:
                    why(b)
                if not sup:
                    derived = "supported"
        status = min(derived, ceiling, key=LATTICE.index)
        if status != derived:
            why("ceiling_applied", f"evidence would allow '{derived}'; the declared ceiling is '{ceiling}'")
        if not_run and "tests_not_run" not in [r["code"] for r in reasons]:
            why("tests_not_run")
    return {"adapter": cap["adapter"], "status": status, "derived_status": derived, "declared_ceiling": ceiling, "reasons": reasons,
            "stale_components": stale, "components": current, "evidence_basis": basis,
            "tests": {"mapped": len(tests), "passed": len(passed), "failed": len(failed), "not_run": len(not_run),
                      "passed_by_class": dict(sorted(_class_counts(passed).items()))},
            "failed_tests": failed, "not_run_tests": not_run, "limitations": list(cap.get("limitations", [])),
            "fixture_tool_versions": sorted({fixtures["fixtures"][f]["tool_version"] for t in tests for f in t.get("fixtures", []) if fixtures["fixtures"][f].get("tool_version")}),
            "observed_tool_versions": [], "origins_passed": sorted({t["origin"] for t in passed})}


def _class_counts(passed: list) -> dict:
    by = {}
    for t in passed:
        by[t["class"]] = by.get(t["class"], 0) + 1
    return by


def build_registry(evmap: dict, fixtures: dict, evidence_text: str, evidence: dict, components: dict, probe: dict = None, probe_text_: str = None) -> dict:
    from .registry import default_registry
    reg = default_registry()
    observed = (evidence.get("environment") or {}).get("observed_tool_versions", {})
    caps = {}
    for cid, c in sorted(evmap["capabilities"].items()):
        d = derive_capability(cid, c, fixtures, evidence, components[cid])
        d["adapter_version"] = reg.get(c["adapter"]).adapter_version
        d["capability"] = cid
        d["observed_tool_versions"] = sorted({f"{t}={observed[t]['version']}" for t in c.get("observed_tools", []) if observed.get(t, {}).get("version")})
        d["observed_tools_undetected"] = sorted(t for t in c.get("observed_tools", []) if not observed.get(t, {}).get("version"))
        drift = ((probe or {}).get("affected") or {}).get(cid) or {}
        d["tool_drift"] = {t: dict(r) for t, r in sorted(drift.items())}
        if drift and d["status"] in LATTICE[1:]:          # Rule 3: lowered, never raised; `failed` / `unsupported` / `unverified` are already not verified
            d["status"] = "unverified"
            d["reasons"] = list(d["reasons"]) + [{"code": "tool_drift", "detail": REASON_TEXT["tool_drift"] + ": " + "; ".join(
                f"{t} {r['state']} ({r.get('detail') or '-'})" for t, r in sorted(drift.items())) + ". Rerun scripts/run_capability_tests.py --require-clean, then record-probe and generate."}]
        caps[cid] = d
    reg_ = {"schema": 2, "contract_version": CONTRACT_VERSION, "evidence_sha256": sha256_text(evidence_text), "capabilities": caps,
            "notice": "Statuses are derived from recorded test evidence; they are not certifications. See docs/spec/CAPABILITY_REGISTRY.md."}
    if probe_text_ is not None:
        reg_["tool_probe_sha256"] = sha256_text(probe_text_)
    return reg_


def registry_text(reg: dict) -> str:
    return json.dumps(reg, sort_keys=True, indent=1, ensure_ascii=False) + "\n"


def evidence_text(evidence: dict) -> str:
    return json.dumps(evidence, sort_keys=True, indent=1, ensure_ascii=False) + "\n"
