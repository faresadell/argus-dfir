"""SYNTHETIC timeline fixtures (Phase 15). Artifact rows are written straight into the `artifacts` table of a real repository (SQLite or
PostgreSQL) with the exact column shapes real fls/ExifTool normalizers produce, but WITHOUT running any tool: they exist to exercise query
behaviour (ordering, ties, paging, freshness filtering, bounded memory) on data far larger than a real tool run gives. Nothing here is
forensic evidence and no timing from these fixtures says anything about tool performance. Deterministic: same (seed, n) -> same rows."""
from __future__ import annotations

import hashlib
import json
import random
import uuid
from datetime import datetime, timedelta, timezone

from argus_core.graph.schema import type_version

NS = uuid.UUID("5a3b1c60-8f2e-4f7a-9d0e-15a15a15a15a")
BASE = datetime(2024, 1, 1, tzinfo=timezone.utc)
COLS = ("id,case_id,evidence_id,run_id,source_kind,schema_version,type,attrs_json,time_json,raw_json,normalizer,normalizer_version,"
        "tool,tool_version,record_ref,fingerprint,graph_run_id,created_at")


def _j(o) -> str:
    return json.dumps(o, sort_keys=True, separators=(",", ":"))


def rows(case_id: str, evidence_ids: list, graph_run_id: str, n: int, *, seed: int = 15, distinct_instants: int = 0,
         stale_every: int = 0, span_seconds: int = 90 * 86400, offset: int = 0) -> list:
    """n rows. Shape per index (mod 10): 0-6 dated filesystem_timestamp (epoch_utc basis), 7 content_timestamp without timezone,
    8 content_timestamp unparseable, 9 filesystem_entry (no time). `distinct_instants` > 0 forces many equal instants (ties); `stale_every` > 0
    gives every k-th row an OLD normalizer version (freshness: superseded). `offset` numbers rows from there (to add more rows later)."""
    rnd = random.Random(seed)
    out = []
    for k in range(n):
        i = offset + k
        sec = rnd.randrange(span_seconds)
        if distinct_instants:
            sec = (sec % distinct_instants) * (span_seconds // distinct_instants)
        kind = i % 10
        ev = evidence_ids[i % len(evidence_ids)]
        stale = stale_every and i % stale_every == 0
        if kind <= 6:
            t = BASE + timedelta(seconds=sec)
            type_, attrs = "filesystem_timestamp", {"path": f"/d{i % 97}/f{i}.bin", "inode": 12 + i, "entry_type": "file",
                                                     "meaning": "filesystem modification time (mtime)", "fs_type": "ext", "state": "listed",
                                                     "size_bytes": i % 4096}
            time = {"original": str(int(t.timestamp())), "utc": t.strftime("%Y-%m-%dT%H:%M:%S.%fZ"), "basis": "epoch_utc", "field": "mtime"}
        elif kind == 7:
            type_, attrs = "content_timestamp", {"field": f"F{i}", "meaning": "created"}
            time = {"original": "2024:05:01 10:00:00", "utc": None, "basis": "no_timezone", "field": f"F{i}"}
        elif kind == 8:
            type_, attrs = "content_timestamp", {"field": f"F{i}", "meaning": "created"}
            time = {"original": "0000:00:00 00:00:00", "utc": None, "basis": "unparseable", "field": f"F{i}"}
        else:
            type_, attrs, time = "filesystem_entry", {"path": f"/d{i % 97}/f{i}.bin", "inode": 12 + i, "allocation": "allocated_name"}, None
        aid = str(uuid.uuid5(NS, f"{seed}:{i}"))
        nz, nv = ("sleuthkit-fls", "3" if stale else "4") if type_.startswith("filesystem") else ("exiftool", "2")
        out.append((aid, case_id, ev, None, "evidence_record", type_version(type_), type_, _j(attrs), None if time is None else _j(time), "[]",
                    nz, nv, "synthetic-fixture", "0", None, hashlib.sha256(aid.encode()).hexdigest(), graph_run_id, "2024-01-01T00:00:00.000000Z"))
    return out


def insert(repo, data: list) -> None:
    """Bulk insert through a real transaction of the repository (the worker-side service's repo, which holds the graph write role)."""
    q = f"INSERT INTO artifacts({COLS}) VALUES ({','.join('?' for _ in COLS.split(','))})"
    with repo._tx() as tx:
        sql = repo._q(q)
        try:
            cur = tx.conn.cursor()               # psycopg
            cur.executemany(sql, data)
        except AttributeError:
            tx.conn.executemany(sql, data)       # sqlite3 connection
