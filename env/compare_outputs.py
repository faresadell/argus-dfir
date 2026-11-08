#!/usr/bin/env python3
"""Compares the capabilities/ outputs of a regenerated run with the committed ones (Phase 21). stdlib only.

  compare_outputs.py COMMITTED_DIR REGENERATED_DIR

Deterministic by design (must be byte-identical): evidence.json, tool_probe.json, registry.json, registry.sha256.
Volatile by design (never required identical, always listed): provenance.json - only its test ids and outcomes are compared; times, commit, platform,
details and run_at are expected to differ and are printed as differing, not hidden. Exit 0 only if every deterministic file is byte-identical and the
provenance test ids are equal; otherwise 1. A pass says the OUTPUTS match; it is not an attestation and does not make the tools or tests trustworthy.
"""
import hashlib
import json
import sys
from pathlib import Path

DETERMINISTIC = ["evidence.json", "tool_probe.json", "registry.json", "registry.sha256"]


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def main(argv) -> int:
    if len(argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    a, b = Path(argv[1]), Path(argv[2])
    ok = True
    rows = []
    for n in DETERMINISTIC:
        pa, pb = a / n, b / n
        if not pa.is_file() or not pb.is_file():
            rows.append({"file": n, "result": "MISSING", "committed": pa.is_file(), "regenerated": pb.is_file()})
            ok = False
        elif pa.read_bytes() == pb.read_bytes():
            rows.append({"file": n, "result": "IDENTICAL", "sha256": sha(pa)})
        else:
            rows.append({"file": n, "result": "DIFFERENT", "committed_sha256": sha(pa), "regenerated_sha256": sha(pb)})
            ok = False
    pa, pb = a / "provenance.json", b / "provenance.json"
    if pa.is_file() and pb.is_file():
        da, db = json.loads(pa.read_text()), json.loads(pb.read_text())
        ta, tb = da.get("tests", {}), db.get("tests", {})
        keys_equal = sorted(ta) == sorted(tb)
        differing_top = sorted(k for k in set(da) | set(db) if k != "tests" and da.get(k) != db.get(k))
        timing_or_detail = sum(1 for k in ta if k in tb and ta[k] != tb[k])
        rows.append({"file": "provenance.json", "result": "VOLATILE", "test_ids_equal": keys_equal, "top_level_keys_that_differ": differing_top,
                     "tests_whose_detail_or_seconds_differ": timing_or_detail, "of": len(ta)})
        ok = ok and keys_equal
    else:
        rows.append({"file": "provenance.json", "result": "MISSING"})
        ok = False
    print(json.dumps({"files": rows, "deterministic_outputs_reproduced": ok}, indent=1, sort_keys=True))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
