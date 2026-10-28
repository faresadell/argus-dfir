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
  capability_registry.py check --probe-tools
                                    ALSO probe the tools installed HERE and compare them with BOTH evidence.json and tool_probe.json (Rule 3). Names the
                                    affected capabilities and why (version mismatch, missing executable, probe failure, unparseable version, no baseline).
                                    Exit 1 if the observation disagrees with the recorded probe in either direction (unrecorded drift, or recorded drift that
                                    is gone); exit 0 with an UNVERIFIED line if drift is recorded and the registry already says `unverified`.
                                    Read-only. Probing is NOT part of `generate` or of loading.
  capability_registry.py release-check
                                    THE authoritative release gate, no optional flags needed: `check --strict` (which always probes the installed tools)
                                    plus the release policy: an `unverified` capability (tool drift, stale evidence) BLOCKS the release unless `--allow-unverified`
                                    acknowledges it; a `failed` capability ALWAYS blocks it (the flag cannot waive it); `unsupported` is reported as declared. On success it prints a receipt binding the evidence, tool-probe and
                                    registry sha256 and the observed tool versions (`--receipt FILE` also writes it). `generate` and the loader never gate.
  capability_registry.py record-probe
                                    The only writer of tool_probe.json: observe the installed tools, compare with evidence.json (never touched) and record the
                                    affected capabilities, bound to evidence.json's sha256. `generate` then lowers exactly those to `unverified`; it refuses
                                    a record made for different evidence, so only: rerun tests (new evidence) -> record-probe -> generate clears drift.
Options: --root DIR (repository root, default: this checkout), --dir DIR (capability directory, default <root>/capabilities), --strict, --probe-tools.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


def main(argv=None, observe=None) -> int:
    """`observe`: tests inject a function returning {tool: {"version"|"reason"}}; by default scripts/run_capability_tests.observe_tools of the checkout."""
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=("generate", "check", "record-probe", "release-check"))
    ap.add_argument("--root", default=str(Path(__file__).resolve().parents[1]))
    ap.add_argument("--dir", default=None)
    ap.add_argument("--strict", action="store_true", help="check: provenance warnings (dirty tree, unknown commit, undetected tools) fail the check")
    ap.add_argument("--probe-tools", action="store_true", help="check: compare the installed tool versions with the recorded evidence (see the module doc)")
    ap.add_argument("--allow-unverified", action="store_true", help="release-check: accept `unverified` capabilities (listed in the receipt); never accepts `failed`")
    ap.add_argument("--receipt", default=None, help="release-check: also write the receipt (JSON) to this path (outside capabilities/)")
    a = ap.parse_args(argv)
    if (a.allow_unverified or a.receipt) and a.command != "release-check":
        print("FAIL: --allow-unverified and --receipt belong to release-check", file=sys.stderr)
        return 2
    release = a.command == "release-check"
    if release:
        a.command = "check"
        a.strict = True
    if a.strict:        # a strict (release) check ALWAYS observes the installed tools: there is no strict mode without the probe
        a.probe_tools = True
    if a.probe_tools and a.command != "check":
        print("FAIL: --probe-tools is a check option; generation never probes host tools (use `record-probe` to record an observation)", file=sys.stderr)
        return 2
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
        tools = json.loads((d / "tools.json").read_text())
    except (OSError, ValueError) as e:
        print(f"FAIL: cannot read inputs: {e}", file=sys.stderr)
        return 1
    problems = capgen.validate_inputs(evmap, fixtures, manifest, root, tools)
    if problems:
        print("FAIL:\n  " + "\n  ".join(problems), file=sys.stderr)
        return 1
    if a.command == "record-probe":
        # The ONLY writer of tool_probe.json. It observes the installed tools, compares them with the baseline evidence.json (which it never touches) and
        # records the outcome bound to that evidence's sha256. It writes nothing when the probe cannot run.
        try:
            current = observe() if observe is not None else load_observe(root)()
        except Exception as e:  # noqa: BLE001
            print(f"FAIL: tool probe could not run ({type(e).__name__}: {e}); nothing was recorded", file=sys.stderr)
            return 1
        res = probe_tools(evmap, tools, evidence, current)
        rec = probe_record(res, capgen.sha256_text(ev_text))
        (d / "tool_probe.json").write_text(capgen.probe_text(rec))
        for ln in render_probe(res):
            print(ln)
        print(f"tool_probe.json recorded: {len(rec['affected'])} capability(ies) with tool drift" + (" -> `generate` lowers them to unverified" if rec["affected"] else ""))
        return 0
    try:
        probe_txt = (d / "tool_probe.json").read_text()
        probe_rec = json.loads(probe_txt)
    except (OSError, ValueError) as e:
        print(f"FAIL: cannot read tool_probe.json ({type(e).__name__}); run `capability_registry.py record-probe`", file=sys.stderr)
        return 1
    probs = capgen.validate_probe_record(probe_rec, capgen.sha256_text(ev_text), evmap)
    if probs and a.command == "generate":
        print("FAIL:\n  " + "\n  ".join(probs), file=sys.stderr)
        return 1
    reg = capgen.build_registry(evmap, fixtures, ev_text, evidence, capgen.all_components(evmap, fixtures, root, manifest),
                                probe_rec if not probs else None, probe_txt)
    text = capgen.registry_text(reg)
    sha = capgen.sha256_text(text)
    if a.command == "generate":
        (d / "registry.json").write_text(text)
        (d / "registry.sha256").write_text(f"{sha}  registry.json\n")
        print(f"registry.json {sha}")
        for cid, c in reg["capabilities"].items():
            print(f"  {c['status']:10} {cid}  (derived {c['derived_status']}, ceiling {c['declared_ceiling']}, stale {c['stale_components'] or '-'})")
        return 0
    bad = list(probs)
    _reg, rprobs, _rs, _es = capabilities.read_verified(d)
    bad += rprobs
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
    probe_lines = []
    if a.probe_tools:
        try:
            current = observe() if observe is not None else load_observe(root)()
        except Exception as e:  # noqa: BLE001 - a probe that cannot even run must fail the check, never pass it
            current = None
            bad.append(f"tool probe could not run ({type(e).__name__}: {e})")
        if current is not None:
            res = probe_tools(evmap, tools, evidence, current)
            probe_lines = render_probe(res)
            seen = probe_record(res, capgen.sha256_text(ev_text))["affected"]
            recorded = probe_rec.get("affected") or {}
            if seen != recorded:
                new_, gone = sorted(set(seen) - set(recorded)), sorted(set(recorded) - set(seen))
                changed = sorted(c for c in set(seen) & set(recorded) if seen[c] != recorded[c])
                bad.append("installed tool versions disagree with tool_probe.json, so the registry's statuses do not describe this environment (Rule 3)")
                if new_ or changed:
                    bad.append("  drift not recorded for: " + ", ".join(new_ + changed))
                    bad += ["  " + ln for ln in probe_lines if ln.startswith(("AFFECTED", "   "))]
                if gone:
                    bad.append("  recorded drift no longer observed for: " + ", ".join(gone))
                bad.append("  Rerun scripts/run_capability_tests.py --require-clean on a clean tree (new evidence with the newly observed versions), then "
                           "`record-probe` and `generate`; `generate` alone cannot clear drift, and `record-probe` alone only records it (lowering the capability to unverified).")
            elif recorded:
                probe_lines.append("UNVERIFIED by recorded tool drift (Rule 3): " + ", ".join(sorted(recorded)))
    blocked = {}
    if release and not bad:
        # POLICY (docs/spec/CAPABILITY_REGISTRY.md, "Release gate"): `tested`+ is eligible; `unverified` is rejected unless --allow-unverified; `failed` is NEVER
        # waivable; `unsupported` is a declared state of the capability contract: it is reported as such, never promoted, and never treated as failed.
        caps_ = reg["capabilities"]
        failed = {cid: c for cid, c in caps_.items() if c["status"] == "failed"}
        blocked = {cid: c for cid, c in caps_.items() if c["status"] == "unverified"}
        for cid, c in sorted(failed.items()):
            bad.append(f"RELEASE BLOCKED (never waivable, not even with --allow-unverified): {cid} is failed ({', '.join(r['code'] for r in c['reasons']) or 'no reason recorded'}); "
                       "fix the failing test(s) and rerun the evidence (tests -> record-probe -> generate)")
        if blocked and not a.allow_unverified:
            for cid, c in sorted(blocked.items()):
                bad.append(f"RELEASE BLOCKED: {cid} is unverified ({', '.join(r['code'] for r in c['reasons']) or 'no reason recorded'}); "
                           "revalidate (tests -> record-probe -> generate) or accept it explicitly with --allow-unverified")
    if bad or (warn and a.strict):
        print("FAIL:\n  " + "\n  ".join(bad + (["(strict) " + w for w in warn] if a.strict else [])), file=sys.stderr)
        return 1
    for w in warn:
        print("WARN: " + w, file=sys.stderr)
    print(f"OK registry.json {sha} (consistency only: unsigned files do not prove the recorded tests ran)")
    for ln in probe_lines:
        print(ln)
    if release:
        receipt = {"schema": 1, "command": "release-check", "result": "pass",
                   "evidence_sha256": capgen.sha256_text(ev_text), "tool_probe_sha256": capgen.sha256_text(probe_txt), "registry_sha256": sha,
                   "tools_observed": {t: (v or {}).get("version") for t, v in sorted(current.items())},
                   "statuses": {cid: c["status"] for cid, c in sorted(reg["capabilities"].items())},
                   "unverified_accepted": sorted(blocked), "unsupported_declared": sorted(c for c, v in reg["capabilities"].items() if v["status"] == "unsupported"), "note": "an unsigned statement of what this run checked; it proves nothing about who ran it"}
        out = json.dumps(receipt, sort_keys=True, indent=1) + "\n"
        print("RELEASE-CHECK PASSED" + (f" with {len(blocked)} accepted unverified capability(ies): " + ", ".join(sorted(blocked)) if blocked else ""))
        print(out, end="")
        if a.receipt:
            Path(a.receipt).write_text(out)
    return 0


# --- Rule 3: installed tool versions (build/release boundary only) -------------------------------------------------------------------------------
OK, VERSION_MISMATCH, MISSING_EXECUTABLE, PROBE_FAILED, UNPARSEABLE_VERSION, BASELINE_MISSING, BASELINE_UNDETECTED = (
    "ok", "version_mismatch", "missing_executable", "probe_failed", "unparseable_version", "baseline_missing", "baseline_undetected")


def load_observe(root: Path):
    """`observe_tools` of the checkout's own scripts/run_capability_tests.py (the implementation that recorded the baseline), loaded by path."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("argus_run_capability_tests", Path(root) / "scripts" / "run_capability_tests.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.observe_tools


def classify_tool(recorded, current) -> dict:
    """One tool of one capability. `recorded`/`current`: {"version": str|None, "reason"?: str} or None (nothing known). Unknown is never 'unchanged'."""
    cur_v = (current or {}).get("version")
    if not cur_v:
        reason = str((current or {}).get("reason") or "")
        if current is None:
            state, why = PROBE_FAILED, "the probe reported nothing for this tool"
        elif reason.startswith("tool not found"):
            state, why = MISSING_EXECUTABLE, "executable not found"
        elif reason.startswith("version not detected"):
            state, why = UNPARSEABLE_VERSION, "the tool answered but no version could be parsed"
        else:
            state, why = PROBE_FAILED, reason or "probe failed"
        return {"state": state, "recorded": (recorded or {}).get("version"), "current": None, "detail": why}
    rec_v = (recorded or {}).get("version")
    if recorded is None:
        return {"state": BASELINE_MISSING, "recorded": None, "current": cur_v, "detail": "the evidence recorded no entry for this tool (it predates the mapping)"}
    if not rec_v:
        return {"state": BASELINE_UNDETECTED, "recorded": None, "current": cur_v,
                "detail": "the evidence run could not detect this tool's version (" + str(recorded.get("reason") or "unknown") + "): nothing to compare with"}
    if rec_v != cur_v:
        return {"state": VERSION_MISMATCH, "recorded": rec_v, "current": cur_v, "detail": f"recorded {rec_v}, installed {cur_v}"}
    return {"state": OK, "recorded": rec_v, "current": cur_v, "detail": ""}


def probe_tools(evmap: dict, tools: dict, evidence: dict, current: dict) -> dict:
    """Per capability, compare the versions in `current` (observed now) with `evidence.environment.observed_tool_versions` for exactly the tools that
    capability lists in `observed_tools`. Pure: no I/O. Tools a capability does not list are `not_applicable` to it and never affect it."""
    recorded = (evidence.get("environment") or {}).get("observed_tool_versions") or {}
    desc = (tools or {}).get("tools", {})
    caps, affected = {}, []
    for cid, c in sorted(evmap["capabilities"].items()):
        rows = {t: classify_tool(recorded.get(t), (current or {}).get(t)) for t in sorted(c.get("observed_tools", []))}
        bad = sorted(t for t, r in rows.items() if r["state"] != OK)
        for t, r in rows.items():
            r["role"] = desc.get(t, {}).get("role")
        caps[cid] = {"affected": bool(bad), "problems": bad, "tools": rows,
                     "not_applicable": sorted(t for t in set(recorded) | set(current or {}) if t not in rows)}
        if bad:
            affected.append(cid)
    return {"affected": affected, "capabilities": caps}


def probe_record(res: dict, evidence_sha: str) -> dict:
    """The deterministic, persisted form of a probe: only the capabilities that are NOT ok, per tool, bound to the evidence it was compared with."""
    affected = {cid: {t: {"state": c["tools"][t]["state"], "recorded": c["tools"][t]["recorded"], "observed": c["tools"][t]["current"],
                          "detail": c["tools"][t]["detail"]} for t in c["problems"]} for cid, c in res["capabilities"].items() if c["affected"]}
    return {"schema": 1, "note": "outcome of `capability_registry.py record-probe`: tool versions observed when it ran versus evidence.json; "
                                 "generated, never hand-edited; valid only for the evidence_sha256 below",
            "evidence_sha256": evidence_sha, "affected": affected}


def render_probe(res: dict) -> list:
    out = []
    for cid, c in res["capabilities"].items():
        if c["affected"]:
            out.append(f"AFFECTED {cid}")
            for t in c["problems"]:
                r = c["tools"][t]
                out.append(f"   {t} ({r['role']}): {r['state']} - {r['detail']}")
        else:
            out.append(f"probe ok {cid}: " + ", ".join(f"{t}={r['current']}" for t, r in c["tools"].items()))
    return out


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
