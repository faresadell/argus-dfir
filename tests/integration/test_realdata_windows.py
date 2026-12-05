"""REAL-DATA validation of the Windows event-log path on EVTX-ATTACK-SAMPLES (real logs recorded during attack simulations; GPL-3.0, NOT committed:
tests/fixtures/realdata/evtx_attack_samples.json pins the commit and every file's SHA-256).

  * the dataset on disk is exactly the pinned one (hashes);
  * the ARGUS EVTX parser decodes every record and agrees with python-evtx (test-only reference, own virtualenv) on every record's system
    fields and EventData/UserData, up to documented rendering differences (tests/tools/evtx_compare.py);
  * the shipped ARGUS baseline Sigma rules produce EXACTLY the reviewed expected findings (any extra match = unreviewed potential false
    positive; any missing one = false negative) and none of the reviewed expected non-findings;
  * every SigmaHQ Windows rule ARGUS evaluates agrees with pySigma on the real decoded events (tests/tools/sigma_realdata.py).

Skipped (NOT passed) unless configured:
    ARGUS_EVTX_DATASET=<EVTX-ATTACK-SAMPLES checkout at the pinned commit>
    ARGUS_REFERENCE_PYTHON=<venv with python-evtx==0.8.1, pysigma==2.3.0, pysigma-backend-sqlite==2.3.0>/bin/python   (oracle tests)
    ARGUS_SIGMA_REFERENCE_RULES=<SigmaHQ checkout>/rules/windows                                                         (SigmaHQ test)"""
import hashlib
import json
import os
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "core"))
sys.path.insert(0, str(ROOT / "tests" / "tools"))
import evtx_compare as C  # noqa: E402
import sigma_realdata as R  # noqa: E402
from argus_core.engine import sigma as S  # noqa: E402

MANIFEST = json.loads((ROOT / "tests" / "fixtures" / "realdata" / "evtx_attack_samples.json").read_text())
DATA = os.environ.get("ARGUS_EVTX_DATASET")
PY = os.environ.get("ARGUS_REFERENCE_PYTHON")
RULES = os.environ.get("ARGUS_SIGMA_REFERENCE_RULES")
_EVENTS: dict = {}


def events():
    if "v" not in _EVENTS:
        _EVENTS["v"] = R.load_events(Path(DATA))
    return _EVENTS["v"]


@unittest.skipUnless(DATA, "ARGUS_EVTX_DATASET not set: real-data tests NOT run")
class RealEvtx(unittest.TestCase):
    def test_dataset_is_the_pinned_one(self):
        want = {f["path"]: f["sha256"] for f in MANIFEST["files"]}
        have = {p.relative_to(DATA).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(Path(DATA).rglob("*.evtx"))}
        self.assertEqual(have, want)

    def test_parser_decodes_every_record(self):
        evs, files = events()
        self.assertEqual(len(files), MANIFEST["totals"]["files"])
        self.assertEqual(sum(f["failed"] for f in files), 0, [f for f in files if f["failed"]][:3])
        self.assertEqual(len(evs), MANIFEST["totals"]["records"])
        self.assertEqual({f["file"]: f["records"] for f in files}, {f["path"]: f["records"] for f in MANIFEST["files"]})

    def test_baseline_rules_give_exactly_the_reviewed_findings(self):
        evs, _ = events()
        loaded = S.load_rules([("argus", S.BASELINE_DIR)])
        self.assertEqual(loaded["refused"], [])
        got: dict = {}
        for r in loaded["rules"]:
            hit = []
            for e in evs:
                if r["scope"] and not any((e["channel"] or "").lower() == c.lower() and (ids is None or e["event_id"] in ids) for c, ids in r["scope"]):
                    continue
                if r["match"](e):
                    hit.append([e["_file"], e["record_number"]])
            got[r["source"].split(":", 1)[1]] = sorted(hit)
        want = {k: sorted(v) for k, v in MANIFEST["baseline_expected_findings"].items() if not k.startswith("_")}
        fp = {k: [x for x in got.get(k, []) if x not in want.get(k, [])] for k in got}
        fn = {k: [x for x in want[k] if x not in got.get(k, [])] for k in want}
        self.assertEqual({k: v for k, v in fp.items() if v}, {}, "unreviewed matches (potential false positives)")
        self.assertEqual({k: v for k, v in fn.items() if v}, {}, "expected findings not produced (false negatives)")
        for nf in MANIFEST["baseline_expected_non_findings"]:
            self.assertNotIn([nf["file"], nf["record"]], got.get(nf["rule"], []), nf["why"])
        # the engine path (evaluate) reports the same rules and counts
        out = {m["source"].split(":", 1)[1]: m["count"] for m in S.evaluate(evs, loaded)}
        self.assertEqual(out, {k: len(v) for k, v in want.items() if v})
        print(f"\n[real data] baseline: {sum(out.values())} expected findings over {len(evs)} real records, 0 FP, 0 FN", file=sys.stderr)


@unittest.skipUnless(DATA and PY, "ARGUS_EVTX_DATASET / ARGUS_REFERENCE_PYTHON not set: reference comparison NOT run")
class RealEvtxReference(unittest.TestCase):
    def test_parser_agrees_with_python_evtx_on_every_record(self):
        r = C.run(Path(DATA), PY)
        self.assertEqual(r["oracle_errors"], [])
        self.assertEqual(r["reference_records"], MANIFEST["totals"]["records"])
        for k in ("argus_failed", "missing_in_argus", "field_mismatches", "data_mismatches"):
            self.assertEqual(r[k], 0, (k, [f for f in r["per_file"] if f.get(k)][:2]))
        print(f"\n[real data] EVTX: {r['argus_records']} records identical to python-evtx", file=sys.stderr)

    @unittest.skipUnless(RULES, "ARGUS_SIGMA_REFERENCE_RULES not set: NOT run")
    def test_sigmahq_rules_agree_with_pysigma_on_real_events(self):
        # `null`: ARGUS matches an absent field OR an empty <Data/> element (Sysmon writes "no value" as an empty element). pySigma's SQLite
        # backend has only IS NULL, so the comparison runs under both conventions; every rule must agree under at least one of them.
        ev = events()
        raw = R.run(Path(DATA), Path(RULES), PY, events_files=ev)
        nul = R.run(Path(DATA), Path(RULES), PY, events_files=ev, empty_is_null=True)
        self.assertGreater(raw["rules_compared"], 2000)
        self.assertGreater(raw["rules_matching"], 100)                       # real detections happen: the comparison is not vacuous
        both = {d["rule"] for d in raw["disagreements"]} & {d["rule"] for d in nul["disagreements"]}
        self.assertEqual(both, set(), [d for d in raw["disagreements"] if d["rule"] in both][:2])
        unexplained = {k: v for k, v in raw["reference_errors"].items() if "Keyword search requires fulltext_field" not in v}
        self.assertEqual(unexplained, {})
        print(f"\n[real data] SigmaHQ: {raw['rules_compared']} rules compared on {raw['events']} real events; {raw['rules_matching']} rules match "
              f"{raw['matching_events']} events; null-convention-dependent rules: {sorted({d['rule'] for d in raw['disagreements'] + nul['disagreements']})}",
              file=sys.stderr)


if __name__ == "__main__":
    unittest.main()
