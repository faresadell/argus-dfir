"""Correlation rules, version 1. Each rule is a pure function of artifacts + parameters. For every rule this file states:
required inputs, matching conditions, limitations, and what provenance the output carries (memberships/relationships always list the
artifact ids that support them; the artifacts in turn cite their source observations, runs and evidence).

A correlation is NOT proof of causation. Rules never merge or delete artifacts; duplicates stay separate records tied to one entity.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Optional

from .model import Entity, GraphResult, Membership, Relationship, entity_id, relationship_id
from .schema import Artifact, canonical

DEFAULT_PARAMS = {"peer_window_seconds": 5}


@dataclass(frozen=True)
class RuleInfo:
    id: str
    version: str
    title: str
    requires: str
    matching: str
    limitations: str
    assurance: tuple


RULES = {
    "file_hash_match": RuleInfo(
        "file_hash_match", "1", "Identical file content",
        "`file` artifacts with a sha256 attribute (from evidence records or tool output).",
        "SHA-256 values are exactly equal (lowercase hex, 64 chars). Artifacts from different evidence items in the SAME case with the same "
        "hash become members of one `file_content` entity.",
        "Says only that the bytes hashed are identical. Says nothing about file names, paths, ownership, timing or how the copies came to "
        "exist. Artifacts without sha256 are not evaluated. Never crosses cases.",
        ("exact_identity",)),
    "claimed_time_match": RuleInfo(
        "claimed_time_match", "1", "Same claimed time in different files",
        "`content_timestamp` artifacts with an anchored UTC value (the file itself states the offset), from any tool.",
        "Same `meaning` text and the same UTC instant (microsecond text) in artifacts of at least TWO different evidence items of the case; "
        "they become members of one `claimed_time` entity. Artifacts from one evidence item alone (e.g. two tools reading the same file) "
        "never form an entity.",
        "Each timestamp is a CLAIM written into a file by whatever produced it: unauthenticated, editable, and not evidence of when anything "
        "happened. Identical claims arise innocently (batch-generated or templated documents, reproducible-build tools that write a fixed "
        "date) and by design when someone copies metadata, so a match is circumstantial. Timestamps without a stated offset are not "
        "evaluated (never assumed UTC). Claims with different meanings (creation vs modification) never match each other.",
        ("bounded_inference",)),
    "fs_entry_match": RuleInfo(
        "fs_entry_match", "1", "Same file path, size and modification time in different disk images",
        "`filesystem_timestamp` artifacts with meaning mtime, entry type file, state `listed` (no deletion marker), an anchored UTC value and a "
        "size, from any tool.",
        "Identical path text, identical size and identical mtime instant in artifacts of at least TWO different evidence items of the case; they "
        "become members of one `fs_entry_state` entity. One evidence item alone never forms an entity.",
        "Says only that the two filesystems list an entry with the same path, size and mtime: typical of an unchanged file seen in two images, "
        "but equally of any two systems installed from the same media, and the content is NOT compared (no hash). Names containing `^` may have "
        "had control characters replaced by TSK. Entries with a deletion marker, other entry types and entries without a recorded mtime are not "
        "evaluated.",
        ("bounded_inference",)),
    "fs_entry_identity": RuleInfo(
        "fs_entry_identity", "1", "One filesystem listing entry and its timestamps",
        "A `filesystem_entry` artifact and `filesystem_timestamp` artifacts (Phase 13/14 normalizers) of the SAME analysis run.",
        "Same evidence item, same analysis run, same partition start sector (or none for both), same inode number and identical path text. They "
        "become members of one `fs_listing_entry` entity; the entry artifact carries the allocation state, the timestamp artifacts the times.",
        "Identity is the listing's own key inside ONE run; it never matches across runs, evidence items or cases, and names, sizes or nearby times "
        "are never used. It says the records were produced from the same listing line, not that the entry is the same file as one in another "
        "image. Entries whose times cannot be attributed (reallocated, ambiguous) have no timestamp artifacts and form no entity. Timestamps "
        "without a matching entry artifact (data from before Phase 13) are not evaluated.",
        ("exact_identity",)),
    "partition_membership": RuleInfo(
        "partition_membership", "1", "Filesystem entries listed from a partition",
        "`disk_partition` artifacts and `filesystem_entry` artifacts that carry a partition start sector, from the same evidence item.",
        "Exactly one `disk_partition` artifact of that evidence has start_sector equal to the entry's partition_start_sector and, when the entry "
        "records the partition artifact id it was listed from, that id equals the artifact's id. Entries and the partition become members of one "
        "`disk_partition` entity.",
        "Several partition artifacts with the same start sector (for example from repeated table reads), or a recorded partition artifact id that "
        "differs, make the association ambiguous: nothing is created and it is noted. It says where a listing was read from, nothing about "
        "the content or about other partitions.",
        ("exact_identity",)),
    "process_identity": RuleInfo(
        "process_identity", "1", "Same process instance",
        "`process` artifacts with host, pid and a start time whose UTC value is anchored (the source stated the offset).",
        "host, pid and start time (UTC, microsecond text) are exactly equal. The start time is part of the identity because pids are reused.",
        "Artifacts missing host, pid or an anchored start time are NOT evaluated (never matched on pid alone). Two sources that record the "
        "same process with different start times are not merged. Clock skew between hosts is not modelled.",
        ("exact_identity",)),
    "record_identity": RuleInfo(
        "record_identity", "1", "Same host event record; conflicting timestamps",
        "`host_event` artifacts with host, record_id and provider or channel.",
        "host, provider-or-channel and record_id are exactly equal. If members carry anchored times that differ, a `conflicting_timestamps` "
        "relationship records the disagreement (assurance `conflict`) listing every differing artifact.",
        "Does not decide which timestamp is right. Members without an anchored time cannot conflict and are listed as not compared. "
        "Record ids are only unique per host and log; artifacts missing any of the three fields are not evaluated.",
        ("exact_identity", "conflict")),
    "connection_peer": RuleInfo(
        "connection_peer", "1", "Two ends of one network connection",
        "`network_connection` artifacts with host, protocol (tcp/udp), local and remote ip+port, and an anchored time.",
        "Hosts differ; protocols equal; A.local == B.remote and A.remote == B.local (ip and port); anchored times differ by at most "
        "`peer_window_seconds` (default 5).",
        "Endpoint reversal inside a window is circumstantial: NAT, proxies, port reuse and short-lived connections can produce false "
        "pairs, and a true pair can be missed when clocks differ by more than the window. Not evaluated without a host or an anchored time. "
        "If one connection matches several candidates, every pair is recorded (none is preferred).",
        ("bounded_inference",)),
    "process_connection": RuleInfo(
        "process_connection", "1", "Connection attributed to a process",
        "`network_connection` artifacts with host, pid and an anchored time, and process entities (from process_identity) on the same host.",
        "Exactly one process entity on that host has that pid and a start time at or before the connection time.",
        "A process end time is not known, so a later process with a reused pid cannot be excluded by time alone: when more than one "
        "entity qualifies, NO relationship is created (recorded as not evaluated). Also not created when none qualifies.",
        ("bounded_inference",)),
}


def _utc(a: Artifact) -> Optional[str]:
    return a.time["utc"] if a.time else None


def _parse(utc: str):
    from datetime import datetime, timezone
    return datetime.strptime(utc, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)


class _Acc:
    def __init__(self, case_id: str) -> None:
        self.case_id = case_id
        self.entities: dict[str, Entity] = {}
        self.members: dict[tuple, Membership] = {}
        self.rels: dict[str, Relationship] = {}
        self.notes: list = []

    def entity(self, type_: str, key: str, components) -> str:
        eid = entity_id(self.case_id, type_, key)
        self.entities.setdefault(eid, Entity(eid, self.case_id, type_, key, canonical(components)))
        return eid

    def member(self, eid: str, a: Artifact, rule: RuleInfo, basis: str) -> None:
        self.members.setdefault((eid, a.id, rule.id), Membership(eid, a.id, rule.id, rule.version, basis))

    def rel(self, rule: RuleInfo, rel_type: str, src: str, dst: str, assurance: str, explanation: dict, supports) -> None:
        sup = tuple(sorted(set(supports)))
        rid = relationship_id(self.case_id, rule.id, rule.version, rel_type, src, dst, sup)
        self.rels.setdefault(rid, Relationship(rid, self.case_id, rule.id, rule.version, rel_type, src, dst, assurance, explanation, sup))

    def note(self, rule: RuleInfo, reason: str, ids) -> None:
        self.notes.append({"rule": rule.id, "reason": reason, "artifact_ids": sorted(ids)})


def rule_file_hash_match(arts: list, acc: _Acc) -> None:
    rule = RULES["file_hash_match"]
    skipped = []
    for a in arts:
        if a.type != "file":
            continue
        h = a.attrs.get("sha256")
        if not h:
            skipped.append(a.id)
            continue
        eid = acc.entity("file_content", f"sha256:{h}", {"sha256": h})
        acc.member(eid, a, rule, "sha256 equal")
    if skipped:
        acc.note(rule, "file artifacts without sha256 not evaluated", skipped)


def rule_claimed_time_match(arts: list, acc: _Acc) -> None:
    rule = RULES["claimed_time_match"]
    groups: dict = {}
    not_anchored = []
    for a in arts:
        if a.type != "content_timestamp":
            continue
        utc = _utc(a)
        if utc is None:
            not_anchored.append(a.id)
            continue
        groups.setdefault((a.attrs["meaning"], utc), []).append(a)
    for (meaning, utc), g in sorted(groups.items()):
        if len({a.evidence_id for a in g}) < 2:
            continue
        eid = acc.entity("claimed_time", f"{meaning}|{utc}", {"meaning": meaning, "utc": utc})
        for a in g:
            acc.member(eid, a, rule, "same meaning and same stated UTC instant")
    if not_anchored:
        acc.note(rule, "content timestamps without a stated offset not evaluated", not_anchored)


def rule_fs_entry_match(arts: list, acc: _Acc) -> None:
    rule = RULES["fs_entry_match"]
    groups: dict = {}
    for a in arts:
        if a.type != "filesystem_timestamp" or a.attrs.get("meaning") != "filesystem modification time (mtime)":
            continue
        if a.attrs.get("entry_type") != "file" or a.attrs.get("state") != "listed" or "size_bytes" not in a.attrs:
            continue
        utc = _utc(a)
        if utc is None:
            continue
        groups.setdefault((a.attrs["path"], a.attrs["size_bytes"], utc), []).append(a)
    for (path, size, utc), g in sorted(groups.items()):
        if len({a.evidence_id for a in g}) < 2:
            continue
        eid = acc.entity("fs_entry_state", canonical([path, size, utc]), {"path": path, "size_bytes": size, "mtime_utc": utc})
        for a in g:
            acc.member(eid, a, rule, "same path, size and mtime")


_NOTE_IDS = 50      # notes name at most this many artifacts (the reason text carries the full count)


def _capped_note(acc, rule, reason: str, ids) -> None:
    ids = sorted(ids)
    acc.note(rule, f"{reason} ({len(ids)} artifact(s))", ids[:_NOTE_IDS])


def rule_fs_entry_identity(arts: list, acc: _Acc) -> None:
    rule = RULES["fs_entry_identity"]
    entries, stamps, lone = {}, defaultdict(list), []
    for a in arts:
        if a.type not in ("filesystem_entry", "filesystem_timestamp") or a.run_id is None:
            continue
        key = (a.evidence_id, a.run_id, a.attrs.get("partition_start_sector"), a.attrs.get("inode"), a.attrs.get("path"))
        if a.type == "filesystem_entry":
            entries.setdefault(key, []).append(a)
        else:
            stamps[key].append(a)
    for key, ts in sorted(stamps.items(), key=lambda kv: canonical(kv[0])):
        es = entries.get(key, [])
        if len(es) != 1:
            lone += [a.id for a in ts]
            continue
        ev, run, part, inode, path = key
        eid = acc.entity("fs_listing_entry", canonical(list(key)),
                         {"evidence_id": ev, "run_id": run, "partition_start_sector": part, "inode": inode, "path": path})
        for a in es + ts:
            acc.member(eid, a, rule, "same evidence, analysis run, partition, inode and path")
    if lone:
        _capped_note(acc, rule, "filesystem_timestamp without exactly one filesystem_entry of the same listing: not evaluated", lone)


def rule_partition_membership(arts: list, acc: _Acc) -> None:
    rule = RULES["partition_membership"]
    parts = defaultdict(list)
    for a in arts:
        if a.type == "disk_partition":
            parts[(a.evidence_id, a.attrs["start_sector"])].append(a)
    groups, bad = defaultdict(list), []
    for a in arts:
        if a.type != "filesystem_entry" or "partition_start_sector" not in a.attrs:
            continue
        cand = parts.get((a.evidence_id, a.attrs["partition_start_sector"]), [])
        rec = a.attrs.get("partition_artifact_id")
        if len(cand) != 1 or (rec is not None and rec != cand[0].id):
            bad.append(a.id)
            continue
        groups[cand[0].id].append(a)
    by_id = {a.id: a for g in parts.values() for a in g}
    for pid, members in sorted(groups.items()):
        p = by_id[pid]
        eid = acc.entity("disk_partition", canonical([p.evidence_id, p.attrs["start_sector"], p.attrs["length_sectors"]]),
                         {"evidence_id": p.evidence_id, "start_sector": p.attrs["start_sector"], "length_sectors": p.attrs["length_sectors"]})
        acc.member(eid, p, rule, "partition table entry")
        for a in members:
            acc.member(eid, a, rule, "listed from this partition (same evidence and start sector)")
    if bad:
        _capped_note(acc, rule, "filesystem_entry whose partition is absent, ambiguous or differs from the recorded partition artifact: not associated", bad)


def rule_process_identity(arts: list, acc: _Acc) -> None:
    rule = RULES["process_identity"]
    skipped = []
    for a in arts:
        if a.type != "process":
            continue
        host, pid, start = a.attrs.get("host"), a.attrs.get("pid"), _utc(a)
        if host is None or pid is None or start is None:
            skipped.append(a.id)
            continue
        eid = acc.entity("process", f"{host}|{pid}|{start}", {"host": host, "pid": pid, "start_utc": start})
        acc.member(eid, a, rule, "host, pid and anchored start time equal")
    if skipped:
        acc.note(rule, "process artifacts without host, pid or an anchored start time not evaluated", skipped)


def rule_record_identity(arts: list, acc: _Acc) -> None:
    rule = RULES["record_identity"]
    skipped, groups = [], defaultdict(list)
    for a in arts:
        if a.type != "host_event":
            continue
        host, rid, src = a.attrs.get("host"), a.attrs.get("record_id"), a.attrs.get("provider") or a.attrs.get("channel")
        if host is None or rid is None or src is None:
            skipped.append(a.id)
            continue
        groups[(host, src, rid)].append(a)
    for (host, src, rid), members in sorted(groups.items(), key=lambda kv: canonical(kv[0])):
        eid = acc.entity("host_event", f"{host}|{src}|{rid}", {"host": host, "log": src, "record_id": rid})
        for a in members:
            acc.member(eid, a, rule, "host, log and record id equal")
        anchored = [a for a in members if _utc(a)]
        if len(set(_utc(a) for a in anchored)) > 1:
            acc.rel(rule, "conflicting_timestamps", eid, eid, "conflict",
                    {"times": sorted({_utc(a) for a in anchored}), "not_compared": sorted(a.id for a in members if not _utc(a)),
                     "note": "sources disagree; no value is preferred"}, [a.id for a in anchored])
    if skipped:
        acc.note(rule, "host_event artifacts without host, record_id or provider/channel not evaluated", skipped)


def _conn_ok(a: Artifact) -> bool:
    x = a.attrs
    return (a.type == "network_connection" and all(k in x for k in ("host", "protocol", "local_ip", "local_port", "remote_ip", "remote_port"))
            and x["protocol"] in ("tcp", "udp") and _utc(a) is not None)


def _conn_entity(acc: _Acc, a: Artifact) -> str:
    x = a.attrs
    comp = {"host": x["host"], "protocol": x["protocol"], "local": f"{x['local_ip']}:{x['local_port']}",
            "remote": f"{x['remote_ip']}:{x['remote_port']}", "time_utc": _utc(a)}
    return acc.entity("network_connection", canonical(comp), comp)


def rule_connection_peer(arts: list, acc: _Acc, params: dict) -> None:
    rule = RULES["connection_peer"]
    window = params["peer_window_seconds"]
    conns, skipped = [], []
    for a in arts:
        if a.type == "network_connection":
            (conns if _conn_ok(a) else skipped).append(a)
    for a in conns:
        acc.member(_conn_entity(acc, a), a, rule, "same host, protocol, endpoints and time")
    conns.sort(key=lambda a: a.id)
    for i, a in enumerate(conns):
        for b in conns[i + 1:]:
            x, y = a.attrs, b.attrs
            if x["host"] == y["host"] or x["protocol"] != y["protocol"]:
                continue
            if (x["local_ip"], x["local_port"]) != (y["remote_ip"], y["remote_port"]) or \
               (x["remote_ip"], x["remote_port"]) != (y["local_ip"], y["local_port"]):
                continue
            delta = abs((_parse(_utc(a)) - _parse(_utc(b))).total_seconds())
            if delta > window:
                continue
            acc.rel(rule, "connection_peer", _conn_entity(acc, a), _conn_entity(acc, b), "bounded_inference",
                    {"endpoints": {"a": f"{x['host']} {x['local_ip']}:{x['local_port']}", "b": f"{y['host']} {y['local_ip']}:{y['local_port']}"},
                     "protocol": x["protocol"], "time_delta_seconds": delta, "window_seconds": window,
                     "note": "reversed endpoints within the window; circumstantial"}, [a.id, b.id])
    bad = [a.id for a in skipped]
    if bad:
        acc.note(rule, "network_connection artifacts lacking host, protocol (tcp/udp), endpoints or an anchored time not evaluated", bad)


def rule_process_connection(arts: list, acc: _Acc) -> None:
    rule = RULES["process_connection"]
    procs = defaultdict(list)                       # (host, pid) -> [(start_utc, entity_id, artifact ids)]
    for m in acc.members.values():
        if m.rule_id == "process_identity":
            e = acc.entities[m.entity_id]
            comp = __import__("json").loads(e.key_json)
            procs[(comp["host"], comp["pid"])].append((comp["start_utc"], e.id, m.artifact_id))
    for a in sorted((a for a in arts if _conn_ok(a) and "pid" in a.attrs), key=lambda a: a.id):
        cands = {}
        for start, eid, aid in procs.get((a.attrs["host"], a.attrs["pid"]), []):
            if start <= _utc(a):
                cands.setdefault(eid, set()).add(aid)
        if len(cands) == 1:
            (peid, paids), = cands.items()
            acc.rel(rule, "process_connection", peid, _conn_entity(acc, a), "bounded_inference",
                    {"host": a.attrs["host"], "pid": a.attrs["pid"], "connection_time": _utc(a),
                     "note": "pid matches one process whose start precedes the connection; process end time unknown"},
                    [a.id, *paids])
        elif len(cands) > 1:
            acc.note(rule, "several process instances with this pid started before the connection; not attributed", [a.id])


def run_rules(case_id: str, arts: list, params: Optional[dict] = None) -> GraphResult:
    p = {**DEFAULT_PARAMS, **(params or {})}
    if not isinstance(p["peer_window_seconds"], (int, float)) or isinstance(p["peer_window_seconds"], bool) or not 0 <= p["peer_window_seconds"] <= 3600:
        raise ValueError("peer_window_seconds must be 0..3600")
    arts = sorted((a for a in arts if a.case_id == case_id), key=lambda a: a.id)    # never read another case's artifacts
    acc = _Acc(case_id)
    rule_file_hash_match(arts, acc)
    rule_claimed_time_match(arts, acc)
    rule_fs_entry_match(arts, acc)
    rule_fs_entry_identity(arts, acc)
    rule_partition_membership(arts, acc)
    rule_process_identity(arts, acc)
    rule_record_identity(arts, acc)
    rule_connection_peer(arts, acc, p)
    rule_process_connection(arts, acc)
    return GraphResult(sorted(acc.entities.values(), key=lambda e: e.id),
                       sorted(acc.members.values(), key=lambda m: (m.entity_id, m.artifact_id, m.rule_id)),
                       sorted(acc.rels.values(), key=lambda r: r.id), acc.notes)
