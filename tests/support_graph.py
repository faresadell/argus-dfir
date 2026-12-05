"""Fixtures for evidence-graph tests. `SysRecordNormalizer` is a TEST DOUBLE: ARGUS ships no normalizer for process / network /
host-event data yet (only evidence records and ExifTool), so the correlation rules for those types are driven through the real
repository, real worker and real database with a clearly named test tool ("test-sys"). Nothing here claims a real forensic tool
produced these records."""
from __future__ import annotations

import json
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for p in (ROOT / "packages" / "core", ROOT / "services" / "worker", ROOT / "tests"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from support_worker import WorkerCase  # noqa: E402

from argus_core.errors import ValidationError  # noqa: E402
from argus_core.graph.normalize import (EvidenceRecordNormalizer, ExifToolNormalizer, NormalizationNote, RunInput,  # noqa: E402
                                        _value)
from argus_core.graph.schema import build_artifact  # noqa: E402
from argus_core.graph.timeutil import parse_timestamp  # noqa: E402
from argus_core.models import AnalysisRun, Observation  # noqa: E402

TEST_TOOL = "test-sys"


class SysRecordNormalizer:
    """TEST DOUBLE. Observation key `rec:<n>` holds {"type": ..., "attrs": {...}, "time": {"text": ..., "field": ...}|absent}."""
    name, version, tool = "test-sysrecords", "1", TEST_TOOL

    def normalize(self, item: RunInput):
        run, arts, notes = item.run, [], []
        for o in sorted(item.observations, key=lambda o: o.key):
            if not o.key.startswith("rec:"):
                continue
            rec = _value(o)
            try:
                t = rec.get("time")
                tv = parse_timestamp(t["text"], field=t.get("field", ""), companion_offset=t.get("offset")).as_dict() if t else None
                arts.append(build_artifact(
                    case_id=run.case_id, evidence_id=run.evidence_id, run_id=run.id, source_kind="observation",
                    observation_ids=(o.id,), type_=rec["type"], attrs=rec["attrs"], time=tv,
                    raw=({"key": o.key, "value": rec},), normalizer=self.name, normalizer_version=self.version, tool=run.tool,
                    tool_version=run.tool_version, record_ref=o.key, index=0))
            except (ValidationError, KeyError, TypeError, AttributeError) as e:
                notes.append(NormalizationNote(run.id, (o.id,), f"{o.key}: {e}"))
        return arts, notes


def proc(host, pid, start, name="p.exe", **kw):
    return {"type": "process", "attrs": {"host": host, "pid": pid, "name": name, **kw}, "time": {"text": start, "field": "start_time"}}


def conn(host, lip, lport, rip, rport, at, pid=None, proto="tcp"):
    a = {"host": host, "protocol": proto, "local_ip": lip, "local_port": lport, "remote_ip": rip, "remote_port": rport}
    if pid is not None:
        a["pid"] = pid
    return {"type": "network_connection", "attrs": a, "time": {"text": at, "field": "observed"}}


def hev(host, record_id, at, provider="Security", event_id=4624):
    return {"type": "host_event", "attrs": {"host": host, "provider": provider, "event_id": event_id, "record_id": record_id},
            "time": {"text": at, "field": "TimeCreated"}}


class GraphCase(WorkerCase):
    """alice owns the case and one JPEG evidence item (self.rec). bob is an examiner without access to alice's case."""

    def setUp(self):
        super().setUp()
        self.nz = [EvidenceRecordNormalizer(), ExifToolNormalizer(), SysRecordNormalizer()]
        self.bob_case = self.svc.create_case(self.bob, "Bob's case")
        self.bob_rec = self.svc.ingest(self.bob, self.bob_case.id, self.photo)

    # ---- seeding recorded analysis runs (the same repository call the in-process analysis path uses) -----------
    def seed_run(self, rec, records, *, tool=TEST_TOOL, version="1.0", status="completed", extra_keys=None):
        """records: list of dicts (stored as observations rec:000, rec:001, ...). extra_keys: {key: json-able} metadata observations."""
        run_id, now = str(uuid.uuid4()), self.clock()
        items = [(f"rec:{i:03d}", r) for i, r in enumerate(records)] + sorted((extra_keys or {}).items())
        obs = [Observation(str(uuid.uuid4()), run_id, rec.case_id, rec.id, "metadata", k, json.dumps(v, sort_keys=True), now) for k, v in items]
        run = AnalysisRun(run_id, rec.case_id, rec.id, tool, version, "/test/tool", "1", status, "user:alice", now, now, rec.sha256,
                          rec.sha256, ["test"], 0, {"kind": "test"}, {"network_isolated": True}, "", "" if status == "completed" else "x",
                          None, len(obs), False)
        self.wsvc._anchor(self.wsvc.repo.record_analysis(run, obs))   # recorded by the WORKER side (split-role variants: the API role cannot)
        return run, obs

    def exif_run(self, rec, **keys):
        return self.seed_run(rec, [], tool="exiftool", version="13.59", extra_keys=keys)

    def new_ev(self, name, case=None, who=None, **kw):
        from support_files import make_jpeg
        p = make_jpeg(self.tmp / name, **kw)
        return self.svc.ingest(who or self.alice, (case or self.case).id, p)

    # ---- request + worker -------------------------------------------------------------------------------------------
    def graph_worker(self, wid="w1"):
        w = self.worker(wid=wid)
        w.graph_normalizers = self.nz
        return w

    def compute(self, case=None, who=None, params=None, wid="w1"):
        st = self.svc.request_graph(who or self.alice, (case or self.case).id, params)
        self.assertTrue(self.graph_worker(wid).run_graph_once())
        return self.svc.repo.graph_request_state(st["request"].id)

    def rels(self, rel_type=None, case=None):
        return self.svc.repo.relationships_for_case((case or self.case).id, rel_type=rel_type)

    def arts(self, **kw):
        return self.svc.repo.artifacts_for_case(self.case.id, **kw)
