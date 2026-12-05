"""MEASUREMENT harness (not part of the regression groups): timeline query cost on a reproducible SYNTHETIC dataset
(tests/support_timeline_data.py, deterministic from seed 15). Run, for example:

    ARGUS_MEASURE_ROWS=300000 ARGUS_MEASURE_OUT=/path/out.jsonl python3 -I -m unittest discover -s tests/perf -p "measure_timeline.py"

Writes one JSON line per (backend, query) with dataset size, strategy, elapsed seconds (median/max of REPEATS runs, wall clock of the service call
including the SQL, the count queries and result shaping) and peak Python allocation (tracemalloc, MiB) plus the process peak RSS. tracemalloc sees
Python allocations only: the SQLite engine's and libpq's own memory is not included. The numbers describe THIS machine and THIS fixture; they are not
a benchmark of real tool output and are not a performance guarantee. Works on the Phase 14 code too (cursor queries are skipped there)."""
import json
import os
import resource
import statistics
import sys
import time
import tracemalloc
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "worker"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "graph"))
from support_graph import GraphCase  # noqa: E402
import support_timeline_data as sd  # noqa: E402
import test_worker_postgres as pgw  # noqa: E402
import test_worker_postgres_split_roles as split  # noqa: E402

ROWS = int(os.environ.get("ARGUS_MEASURE_ROWS", "20000"))
OUT = os.environ.get("ARGUS_MEASURE_OUT", "")
REPEATS = 5
DISTINCT = int(os.environ.get("ARGUS_MEASURE_DISTINCT", "0"))      # 0: ~all instants distinct; >0: that many distinct instants (many ties)


class Measure(GraphCase):
    def setUp(self):
        super().setUp()
        evs = [self.rec.id] + [self.new_ev(f"m{i}.jpg", make=f"M{i}").id for i in range(3)]
        self.compute()
        run_id = self.svc.repo.graph_runs_for_case(self.case.id)[-1].id
        t0 = time.monotonic()
        step = 50_000
        for off in range(0, ROWS, step):
            sd.insert(self.wsvc.repo, sd.rows(self.case.id, evs, run_id, min(step, ROWS - off), distinct_instants=DISTINCT, offset=off,
                                              stale_every=20))
        self.load_s = time.monotonic() - t0
        self.evs = evs

    def one(self, label, strategy, **kw):
        runs, peaks = [], []
        for _ in range(REPEATS):
            tracemalloc.start()
            t0 = time.perf_counter()
            r = self.svc.graph_timeline(self.alice, self.case.id, **kw)
            runs.append(time.perf_counter() - t0)
            peaks.append(tracemalloc.get_traced_memory()[1] / 2**20)
            tracemalloc.stop()
        rec = {"backend": self.BACKEND, "rows": ROWS, "distinct_instants": DISTINCT or "~all", "query": label, "strategy": strategy,
               "returned": len(r["entries"]) + len(r["unanchored"]), "totals": r["totals"], "elapsed_s_median": round(statistics.median(runs), 4),
               "elapsed_s_max": round(max(runs), 4), "peak_py_alloc_mib_max": round(max(peaks), 2),
               "process_peak_rss_mib": round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 1), "insert_s": round(self.load_s, 1)}
        print(json.dumps(rec), flush=True)
        if OUT:
            with open(OUT, "a") as f:
                f.write(json.dumps(rec) + "\n")
        return r

    def test_measure(self):
        have_cursor = hasattr(self.svc.repo, "timeline_page")
        self.one("first_page_200", "limit 200", limit=200)
        self.one("first_page_200_one_evidence", "limit 200 + evidence filter", limit=200, evidence_id=self.evs[1])
        self.one("first_page_200_include_history", "limit 200, history included", limit=200, include_history=True)
        self.one("one_day_window", "limit 200, 1-day window", limit=200, start="2024-02-01T00:00:00Z", end="2024-02-01T23:59:59Z")
        self.one("undated_first_page_200", "undated section only matters", limit=1, undated_limit=200)
        self.one("deep_offset_100000", "offset 100000 (maximum offset)", limit=200, offset=min(100000, max(0, ROWS // 2)))
        if have_cursor:
            from argus_core.graph import cursor as cur
            mid = self.svc.graph_timeline(self.alice, self.case.id, limit=1, offset=min(100000, ROWS // 2))["entries"]
            if mid:
                digest = cur.query_digest("entries", None, None, None, False)
                c = cur.encode(self.case.id, "entries", digest, (mid[0]["utc"], mid[0]["artifact_id"]))
                self.one("deep_cursor_same_position", "keyset cursor at the same position as the offset query", limit=200, cursor=c)


def _classes():
    g = globals()
    g["MeasureSqlite"] = type("MeasureSqlite", (Measure,), {"BACKEND": "sqlite", "__module__": __name__})
    g["MeasurePg"] = type("MeasurePg", (pgw.PgMixin, Measure), {"BACKEND": "postgresql16", "__module__": __name__})
    g["MeasurePgSplit"] = type("MeasurePgSplit", (split.SplitMixin, Measure), {"BACKEND": "postgresql16-split-roles", "__module__": __name__})


_classes()
del Measure
if __name__ == "__main__":
    unittest.main()
