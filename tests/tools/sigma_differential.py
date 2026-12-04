"""Differential test of the ARGUS Sigma evaluator against a reference (pySigma + SQLite backend, tests/tools/sigma_oracle.py, separate process).

For each rule, events are GENERATED from the rule's own detection values: one positive candidate per selection (values instantiated so they
should satisfy that selection) and one negative per field (that field changed). Both evaluators see the same events; the detection logic is
compared (the logsource scope is ARGUS-only and is not part of the comparison). Every disagreement is reported with the rule, the event and
both answers; nothing is averaged away.

    python3 tests/tools/sigma_differential.py RULES_DIR ORACLE_PYTHON [--limit N] [--json OUT]"""
from __future__ import annotations

import ipaddress
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "core"))
from argus_core.engine import sigma as S  # noqa: E402

ORACLE = Path(__file__).resolve().parent / "sigma_oracle.py"


def _instantiate(mods: list, v):
    """A concrete string that satisfies (field|mods: v), or None when not generable (regex, numeric bounds are handled)."""
    if v is None:
        return None
    if "re" in mods:
        return None
    if "cidr" in mods:
        try:
            n = ipaddress.ip_network(str(v), strict=False)
            return str(n.network_address + 1) if n.num_addresses > 1 else str(n.network_address)
        except ValueError:
            return None
    for op, d in (("gt", 1), ("gte", 0), ("lt", -1), ("lte", 0)):
        if op in mods:
            return str(int(float(v)) + d) if isinstance(v, (int, float)) or str(v).lstrip("-").isdigit() else None
    if isinstance(v, bool):
        v = str(v).lower()
    s, out, i = str(v), [], 0
    while i < len(s):                                   # wildcards -> concrete text, escapes -> literal
        c = s[i]
        if c == "\\" and i + 1 < len(s) and s[i + 1] in "*?\\":
            out.append(s[i + 1])
            i += 2
            continue
        out.append("Xy" if c == "*" else "q" if c == "?" else c)
        i += 1
    s = "".join(out)
    if "contains" in mods:
        return f"pre {s} post"
    if "startswith" in mods:
        return f"{s} post"
    if "endswith" in mods:
        return f"pre {s}"
    return s if not isinstance(v, int) else v


def _events_for_selection(sel) -> list:
    """-> [(positive_event, [negatives...])] for a map or list of maps."""
    maps = sel if isinstance(sel, list) and all(isinstance(x, dict) for x in sel) else [sel] if isinstance(sel, dict) else []
    out = []
    for m in maps:
        ev, ok = {}, True
        for key, vals in m.items():
            parts = str(key).split("|")
            f, mods = parts[0], parts[1:]
            vs = vals if isinstance(vals, list) else [vals]
            if "all" in mods:
                inst = [_instantiate([x for x in mods if x != "all"], v) for v in vs]
                if any(x is None for x in inst):
                    ok = False
                    break
                ev[f] = " ".join(str(x) for x in inst)
            else:
                x = _instantiate(mods, vs[0]) if vs else None
                if x is None and vs and vs[0] is not None:
                    ok = False
                    break
                if x is not None:
                    ev[f] = x
        if not ok:
            continue
        negs = [{**ev, k: "zzz-argus-negative"} for k in ev]
        out.append((ev, negs))
    return out


def build_case(doc: dict) -> list:
    det = {k: v for k, v in (doc.get("detection") or {}).items() if k not in ("condition", "timeframe")}
    evs = []
    for sel in det.values():
        for pos, negs in _events_for_selection(sel):
            evs.append(pos)
            evs.extend(negs)
    return evs[:60]


def _norm(e: dict) -> dict:
    """The shape the ARGUS parser produces: system fields at the top, EventData in `data`."""
    sysf = {"EventID": "event_id", "Channel": "channel", "Provider_Name": "provider", "Computer": "computer"}
    out = {"event_id": None, "channel": None, "provider": None, "record_id": 0, "time_created": None, "computer": None, "data": {}, "data_unnamed": []}
    for k, v in e.items():
        if k in sysf:
            out[sysf[k]] = int(v) if k == "EventID" and str(v).isdigit() else v
        else:
            out["data"][k] = None if v is None else str(v)
    return out


def run(rules_dir: Path, oracle_python: str, limit: int = 0) -> dict:
    import yaml
    files = sorted(p for p in rules_dir.rglob("*.yml"))
    if limit:
        files = files[:limit]
    rules, events, pools, compiled, refused = {}, [], {}, {}, {}
    for p in files:
        key = p.relative_to(rules_dir).as_posix()
        try:
            doc = yaml.safe_load(p.read_text(encoding="utf-8"))
            c = S.compile_rule(doc)
        except LookupError:
            continue
        except (S.Unsupported, ValueError, yaml.YAMLError) as e:
            refused[key] = str(e)[:120]
            continue
        evs = build_case(doc)
        if not evs:
            continue
        idx = list(range(len(events), len(events) + len(evs)))
        events.extend(evs)
        rules[key], pools[key], compiled[key] = p.read_text(encoding="utf-8"), idx, c
    proc = subprocess.run([oracle_python, "-I", str(ORACLE)], input=json.dumps({"rules": rules, "events": events, "pools": pools}),
                          capture_output=True, text=True, timeout=1800)
    if proc.returncode != 0:
        raise RuntimeError(f"oracle failed: {proc.stderr[-400:]}")
    ref = json.loads(proc.stdout)
    agree, disagree, oracle_errors, positives = 0, [], {}, 0
    for key, idx in pools.items():
        r = ref.get(key, {"error": "missing"})
        if "error" in r:
            oracle_errors[key] = r["error"]
            continue
        theirs = set(r["matches"])
        ours = {i for i in idx if compiled[key]["match"](_norm(events[i]))}
        positives += len(theirs)
        if ours == theirs:
            agree += 1
        else:
            disagree.append({"rule": key, "only_argus": [events[i] for i in sorted(ours - theirs)][:3], "only_reference": [events[i] for i in sorted(theirs - ours)][:3]})
    return {"rules_compared": agree + len(disagree), "rules_agree": agree, "disagreements": disagree, "reference_matches": positives,
            "refused_by_argus": refused, "reference_errors": oracle_errors, "events": len(events)}


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("rules_dir")
    ap.add_argument("oracle_python")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--json")
    a = ap.parse_args()
    res = run(Path(a.rules_dir), a.oracle_python, a.limit)
    print(json.dumps({k: (len(v) if isinstance(v, (list, dict)) else v) for k, v in res.items()}, indent=1))
    if a.json:
        Path(a.json).write_text(json.dumps(res, indent=1, default=str))
