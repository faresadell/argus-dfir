"""TEST-ONLY reference evaluator for Sigma: converts each rule with pySigma's SQLite backend (LGPL; installed in its own virtualenv, never part of
ARGUS) and runs the SQL over the given events in an in-memory SQLite table. Run as a separate process:
    <venv>/bin/python -I sigma_oracle.py < request.json > response.json
request: {"rules": {"<key>": "<yaml text>"}, "events": [{"field": value, ...}], "pools": {"<key>": [event indices]}}
response: {"<key>": {"matches": [indices]} | {"error": "<reason>"}}"""
import json
import re
import sqlite3
import sys

from sigma.backends.sqlite import sqliteBackend
from sigma.collection import SigmaCollection


def regexp(pattern, value):
    return value is not None and re.search(pattern, str(value)) is not None


def main():
    req = json.load(sys.stdin)
    events = req["events"]
    # SQLite column names are case-insensitive (as Sigma field names are): fields differing only in case share one column (first value wins)
    cols = sorted({k.lower(): k for e in events for k in sorted(e, reverse=True)}.values())
    db = sqlite3.connect(":memory:")
    db.create_function("REGEXP", 2, regexp)
    # COLLATE NOCASE: the SQLite backend renders a plain string as `field='value'`, which SQLite compares case-SENSITIVELY; the Sigma specification
    # makes string matching case-insensitive, so the reference table makes `=` case-insensitive too (LIKE already is, for ASCII).
    db.execute("CREATE TABLE logs (__idx INTEGER, " + ", ".join(f'"{c}" COLLATE NOCASE' for c in cols) + ")")
    for i, e in enumerate(events):
        low: dict = {}
        for k, v in e.items():
            if low.get(k.lower()) is None:
                low[k.lower()] = v
        db.execute("INSERT INTO logs VALUES (?, " + ", ".join("?" for _ in cols) + ")", [i] + [low.get(c.lower()) for c in cols])
    be = sqliteBackend()
    out = {}
    for key, text in req["rules"].items():
        try:
            qs = be.convert(SigmaCollection.from_yaml(text))
        except Exception as ex:                                    # noqa: BLE001 - every conversion error is reported, not hidden
            out[key] = {"error": f"{type(ex).__name__}: {str(ex)[:160]}"}
            continue
        pool = set(req["pools"][key])
        hit, err = set(), None
        for q in qs:
            for _attempt in range(64):
                try:
                    for (i,) in db.execute(q.replace("SELECT *", "SELECT __idx", 1)):
                        if i in pool:
                            hit.add(i)
                    break
                except sqlite3.OperationalError as ex:
                    m = re.match(r"no such column: (.+)$", str(ex))
                    if not m:                                      # anything else is reported, never retried blindly
                        err = f"sqlite: {str(ex)[:160]}"
                        break
                    # a field no event carries: add it as NULL in every row (= "field absent", the true state of these events) and retry
                    db.execute(f'ALTER TABLE logs ADD COLUMN "{m.group(1).strip(chr(34))}" COLLATE NOCASE')
            if err:
                break
        out[key] = {"error": err} if err else {"matches": sorted(hit)}
    json.dump(out, sys.stdout)


if __name__ == "__main__":
    main()
