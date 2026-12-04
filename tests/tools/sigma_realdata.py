"""Sigma over REAL Windows event logs: ARGUS (its own EVTX parser + its own evaluator) vs the pySigma SQLite oracle (tests/tools/sigma_oracle.py) on
the SAME decoded events. Each rule sees the events its logsource selects in ARGUS (channel + EventIDs); the oracle judges the detection logic on
exactly that pool, so a disagreement is a detection-logic difference, never a scoping one. Every disagreement is reported with the rule and record.

Field values reach the oracle as ARGUS decoded them; a purely decimal value without a leading zero is passed as an integer (as a numeric
comparison in SQL needs). Security 4688 events also carry the Sysmon-style aliases ARGUS maps (Image <- NewProcessName ...).

    python3 tests/tools/sigma_realdata.py DATASET_DIR RULES_DIR ORACLE_PYTHON [--json OUT]"""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "core"))
from argus_core.engine import sigma as S  # noqa: E402
from argus_core.engine.parsers import evtx as EV  # noqa: E402

ORACLE = Path(__file__).resolve().parent / "sigma_oracle.py"


def _num(v):
    return int(v) if isinstance(v, str) and v.isdigit() and (v == "0" or not v.startswith("0")) and len(v) < 16 else v


def flat(e: dict, empty_is_null: bool = False) -> dict:
    out = {k: e.get(v) for k, v in S._SYSTEM.items()}
    for k, v in (e.get("data") or {}).items():
        out.setdefault(k, None if (empty_is_null and v == "") else _num(v))
    if e.get("event_id") == 4688:
        for alias, src in S._4688_FIELDS.items():
            if alias not in out and src in out:
                out[alias] = out[src]
    return out


def load_events(dataset: Path) -> tuple:
    events, files = [], []
    for p in sorted(dataset.rglob("*.evtx")):
        b = p.read_bytes()
        r = EV.parse(b, max_records=10**6)
        files.append({"file": p.relative_to(dataset).as_posix(), "sha256": hashlib.sha256(b).hexdigest(), "records": r["records_decoded"], "failed": r["records_failed"]})
        for e in r["events"]:
            e["_file"] = files[-1]["file"]
            events.append(e)
    return events, files


def run(dataset: Path, rules_dir: Path, oracle_python: str, events_files: tuple | None = None, empty_is_null: bool = False) -> dict:
    """empty_is_null: give the oracle an empty <Data> element as NULL. That is ARGUS's documented `null` convention (Sysmon writes "no value"
    as an empty element, e.g. StartModule of a thread that starts outside any module); the default (False) gives the oracle the raw empty string."""
    events, files = events_files or load_events(dataset)
    loaded = S.load_rules([("reference", rules_dir)])
    by_channel: dict = {}
    for i, e in enumerate(events):
        by_channel.setdefault(str(e.get("channel") or "").lower(), []).append(i)
    texts, pools, rules = {}, {}, {}
    for r in loaded["rules"]:
        idx = list(range(len(events))) if not r["scope"] else sorted({i for ch, ids in r["scope"] for i in by_channel.get(ch.lower(), [])
                                                                     if ids is None or events[i].get("event_id") in ids})
        if not idx:
            continue
        key = r["source"].split(":", 1)[1]
        rules[key], pools[key], texts[key] = r, idx, (rules_dir / key).read_text(encoding="utf-8")
    used = sorted({i for v in pools.values() for i in v})
    remap = {i: n for n, i in enumerate(used)}
    req = {"rules": texts, "events": [flat(events[i], empty_is_null) for i in used], "pools": {k: [remap[i] for i in v] for k, v in pools.items() if k in texts}}
    proc = subprocess.run([oracle_python, "-I", str(ORACLE)], input=json.dumps(req, default=str), capture_output=True, text=True, timeout=3600)
    if proc.returncode != 0:
        raise RuntimeError(f"oracle failed: {proc.stderr[-400:]}")
    ref = json.loads(proc.stdout)
    agree, disagree, errors, hits = 0, [], {}, []
    for key, idx in pools.items():
        if key not in texts:
            continue
        rr = ref.get(key, {"error": "missing"})
        if "error" in rr:
            errors[key] = rr["error"]
            continue
        theirs = {used[n] for n in rr["matches"]}
        ours = {i for i in idx if rules[key]["match"](events[i])}
        if ours == theirs:
            agree += 1
            if ours:
                hits.append({"rule": key, "title": rules[key]["title"], "level": rules[key]["level"], "events": len(ours),
                             "files": sorted({events[i]["_file"] for i in ours})[:10]})
        else:
            ex = lambda s: [{"file": events[i]["_file"], "record": events[i].get("record_number"), "event_id": events[i].get("event_id")} for i in sorted(s)[:3]]  # noqa: E731
            disagree.append({"rule": key, "only_argus": ex(ours - theirs), "only_reference": ex(theirs - ours)})
    return {"files": len(files), "events": len(events), "rules_loaded": len(loaded["rules"]), "rules_refused": len(loaded["refused"]),
            "rules_with_events_in_scope": len(pools), "rules_compared": agree + len(disagree), "rules_agree": agree, "rules_matching": len(hits),
            "matching_events": sum(h["events"] for h in hits), "disagreements": disagree, "reference_errors": errors, "hits": hits, "dataset": files}


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("dataset")
    ap.add_argument("rules_dir")
    ap.add_argument("oracle_python")
    ap.add_argument("--json")
    ap.add_argument("--empty-is-null", action="store_true")
    a = ap.parse_args()
    out = run(Path(a.dataset), Path(a.rules_dir), a.oracle_python, empty_is_null=a.empty_is_null)
    print(json.dumps({k: (len(v) if isinstance(v, (list, dict)) else v) for k, v in out.items()}, indent=1))
    if a.json:
        Path(a.json).write_text(json.dumps(out, indent=1, default=str))
