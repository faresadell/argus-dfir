"""Compare the ARGUS EVTX parser with a reference decoder (python-evtx via tests/tools/evtx_oracle.py, separate process) on REAL logs.

For every file: records each side decoded, and per record (keyed by EventRecordID) whether EventID, channel, provider, computer, TimeCreated and
the named EventData fields agree. Every mismatch is kept (first few per file) — nothing is averaged away. Times are compared to the second
(python-evtx renders microseconds, ARGUS renders the FILETIME at 100 ns precision; the instant is the same).

    python3 tests/tools/evtx_compare.py DATASET_DIR ORACLE_PYTHON [--json OUT]"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "core"))
from argus_core.engine.parsers import evtx as EV  # noqa: E402

ORACLE = Path(__file__).resolve().parent / "evtx_oracle.py"
FIELDS = ("event_id", "channel", "provider", "computer")


def _nl(x: str) -> str:
    return x.replace("\r\n", "\n").replace("\r", "\n")      # XML end-of-line normalisation (CRLF and lone CR -> LF)


def _same(a, b) -> bool:
    return _same1(a, b) or _same1(b, a)


_CTRL = dict.fromkeys(i for i in range(32) if i not in (9, 10, 13))


def _same1(a, b) -> bool:
    """Rendering-only differences are not decode errors: GUID letter case, hex zero-padding (python-evtx pads to the type width, Windows and
    ARGUS do not: 0x1fffff vs 0x001fffff) and CR/CRLF (an XML parser normalises line ends; ARGUS keeps the raw text)."""
    a, b = (a or ""), (b or "")
    if a == b or a.lower() == b.lower() or _nl(a) == _nl(b):
        return True
    if a.translate(_CTRL) == b.translate(_CTRL):                       # XML 1.0 cannot carry C0 controls; python-evtx's XML drops them, ARGUS keeps them
        return True
    if len(a) >= 19 and len(b) >= 19 and a[4] == "-" and b[4] == "-" and _sec(a) == _sec(b):   # same instant, different timestamp rendering
        return True
    if {a, b} == {"1601-01-01T00:00:00Z", "0001-01-01 00:00:00"}:   # FILETIME 0: python-evtx renders year 1, Windows/ARGUS the 1601 epoch
        return True
    try:                                                                  # binary: ARGUS hex, python-evtx base64
        if b and len(a) % 2 == 0 and all(ch in "0123456789abcdef" for ch in a) and base64.b64decode(b, validate=True).hex() == a:
            return True
    except (ValueError, binascii.Error):
        pass
    if a[:2] == b[:2] == "0x":
        try:
            return int(a, 16) == int(b, 16)
        except ValueError:
            return False
    return False


def _sec(t):
    return (t or "").replace("T", " ").rstrip("Z")[:19]


def compare_file(path: Path, oracle_python: str) -> dict:
    data = path.read_bytes()
    proc = subprocess.run([oracle_python, "-I", str(ORACLE), str(path)], capture_output=True, text=True, timeout=600)
    if proc.returncode != 0:
        return {"file": path.name, "sha256": hashlib.sha256(data).hexdigest(), "oracle_error": proc.stderr[-300:]}
    ref = [r for r in json.loads(proc.stdout) if "error" not in r]
    ours = EV.parse(data, max_records=10**6)
    mine = {e["record_number"]: e for e in ours["events"]}   # python-evtx record_num() is the record-header number
    res = {"file": path.name, "sha256": hashlib.sha256(data).hexdigest(), "reference_records": len(ref), "argus_records": ours["records_decoded"],
           "argus_failed": ours["records_failed"], "missing_in_argus": 0, "field_mismatches": 0, "data_mismatches": 0, "examples": []}
    for r in ref:
        m = mine.get(r["record_id"])
        if m is None:
            res["missing_in_argus"] += 1
            if len(res["examples"]) < 3:
                res["examples"].append({"record": r["record_id"], "missing": True})
            continue
        bad = [f for f in FIELDS if (m.get(f) if m.get(f) not in ("",) else None) != (r.get(f) if r.get(f) not in ("",) else None)]
        if _sec(m.get("time_created")) != _sec(r.get("time_created")):
            bad.append("time_created")
        if bad:
            res["field_mismatches"] += 1
            if len(res["examples"]) < 3:
                res["examples"].append({"record": r["record_id"], "fields": {f: [m.get(f), r.get(f)] for f in bad}})
        dd = {k for k in set(r["data"]) | set(m["data"]) if not _same(r["data"].get(k), m["data"].get(k))}
        if dd:
            res["data_mismatches"] += 1
            if len(res["examples"]) < 3:
                res["examples"].append({"record": r["record_id"], "data": {k: [m["data"].get(k), r["data"].get(k)] for k in sorted(dd)[:4]}})
    return res


def run(dataset: Path, oracle_python: str) -> dict:
    files = [compare_file(p, oracle_python) for p in sorted(dataset.rglob("*.evtx"))]
    tot = lambda k: sum(f.get(k, 0) for f in files)  # noqa: E731
    return {"files": len(files), "reference_records": tot("reference_records"), "argus_records": tot("argus_records"), "argus_failed": tot("argus_failed"),
            "missing_in_argus": tot("missing_in_argus"), "field_mismatches": tot("field_mismatches"), "data_mismatches": tot("data_mismatches"),
            "oracle_errors": [f["file"] for f in files if "oracle_error" in f], "per_file": files}


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("dataset")
    ap.add_argument("oracle_python")
    ap.add_argument("--json")
    a = ap.parse_args()
    out = run(Path(a.dataset), a.oracle_python)
    print(json.dumps({k: v for k, v in out.items() if k != "per_file"}, indent=1))
    if a.json:
        Path(a.json).write_text(json.dumps(out, indent=1, default=str))
