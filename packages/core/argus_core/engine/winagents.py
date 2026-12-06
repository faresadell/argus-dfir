"""Windows artifact specialists: EVTX, registry hives (Run keys + Amcache), LNK shortcuts, Prefetch. Bounded in-process parsers over bytes read through the analysis gate;
deterministic, hedged rules. Nothing is executed or loaded. Fixture-validated only (see docs/spec/ENGINE.md): the parsers follow the public layouts but have not been checked against files
produced by a real Windows installation."""
from __future__ import annotations

import re
from typing import Any, Mapping

from ..errors import ValidationError
from .agents import Agent, AgentSpec, CapabilitySpec
from .builtin import _ID, _SHA, _actor, _guard, _in_case, _obj
from .contracts import ExecutionContext, Task, TaskRejected, ToolFailed
from .forensics import _ANY, _IN, SUM_OUT
from .parsers import evtx as EV
from .parsers import lnk as LK
from .parsers import mft as MF
from .parsers import cfb as CF
from .parsers import customdest as CD
from .parsers import pshistory as PS
from .parsers import esekind as EK
from .parsers import srum as SR
from .parsers import useract as UA
from .parsers import webcache as WC
from .parsers import jumplist as JL
from .parsers import ovba as OV
from .parsers import recyclebin as RB
from .parsers import schtask as ST
from .parsers.linuxart import ips_in, redact
from .parsers import usnjrnl as UJ
from .parsers import prefetch as PF
from .parsers import regf as RG
from .results import EvidenceRef, Result
from .timeline import TimestampError
from .tools import AVAILABLE, DEGRADED, ToolRegistry, ToolSpec

MAX_EVTX = 64 * 1024 * 1024
MAX_HIVE = 64 * 1024 * 1024
MAX_SMALL = 4 * 1024 * 1024
MAX_MFT = 64 * 1024 * 1024
_BASE = {"evidence_id": _ID, "evidence_sha256": _SHA, "input_truncated": {"type": "boolean"}}


def _out(key: str) -> dict:
    return _obj({**_BASE, key: _ANY}, ["evidence_id", "evidence_sha256", "input_truncated", key])


USER_WRITABLE = re.compile(r"(\\users\\[^\\]+\\(downloads|appdata|desktop|documents)\\|\\temp\\|\\windows\\temp\\|\\programdata\\|\\users\\public\\|\\\$recycle\.bin\\)", re.I)
BRUTE_MIN = 5
LOCAL_IPS = ("", "-", "::1", "127.0.0.1", "::ffff:127.0.0.1")


def register_windows_tools(tools: ToolRegistry, svc: Any) -> None:
    def make(name: str, purpose: str, key: str, limit: int, fn, whole: bool):
        def tool(call, p: Mapping[str, Any]) -> Mapping[str, Any]:
            _in_case(svc, call, p["evidence_id"])
            r = svc._read_for_parse_as(_actor(call), p["evidence_id"], purpose, limit)
            if r["truncated"] and whole:
                raise ToolFailed(f"file larger than the {limit >> 20} MiB analysis limit: not analysed", code="input_too_large")
            try:
                parsed = fn(r["data"])
            except ValueError as e:
                raise ToolFailed(str(e)[:200], code="unsupported_input")
            return {"evidence_id": r["evidence_id"], "evidence_sha256": r["evidence_sha256"], "input_truncated": r["truncated"], key: parsed}
        return tool

    def evtx_fn(data: bytes) -> dict:
        d = EV.parse(data)
        counts: dict = {}
        for e in d["events"]:
            k = f"{e['provider']}:{e['event_id']}"
            counts[k] = counts.get(k, 0) + 1
        d["event_counts"] = dict(sorted(counts.items(), key=lambda kv: -kv[1])[:100])
        d["events_total_decoded"] = len(d["events"])
        d["events"] = d["events"][:5000]
        for e in d["events"]:                        # keep the stored tool output bounded; Sigma parses the evidence itself and sees full values
            cut = [k for k, v in e["data"].items() if isinstance(v, str) and len(v) > MAX_OUTPUT_VALUE]
            for k in cut:
                e["data"][k] = e["data"][k][:MAX_OUTPUT_VALUE]
            if cut:
                e["data_truncated"] = cut
        return d

    def compound_fn(d):
        c = CF.CFB(d)
        names = [(p, e["type"], e["size"]) for p, e in c.walk()]
        out = {"kind": compound_kind(c, names), "streams": [{"path": p, "type": t, "size": s} for p, t, s in names[:500]], "streams_total": len(names)}
        if out["kind"] == "jump_list":
            out["jumplist"] = JL.parse(d)
        out["vba"] = []
        for vp in OV.find_vba(c)[:5]:
            try:
                proj = OV.read_project(c, vp)
            except ValueError as e:
                out["vba"].append({"path": vp, "modules": [], "declared_modules": 0, "errors": [f"VBA project not read: {e}"[:200]]})
                continue
            for m in proj["modules"]:                    # stored output: redacted preview only; the indicators were computed on the full source
                m["ips"] = ips_in(m["preview"])[:20]
                m["preview"] = redact(m["preview"], 1500)
            out["vba"].append(proj)
        return out

    def customdest_fn(d):
        p = CD.parse(d)
        for c in p["categories"]:                    # stored output carries redacted argument text only; the rules read the same redacted text
            for e in c["entries"]:
                e["ips"] = ips_in(e["arguments"] + " " + (e["target"] or ""))
                e["arguments"] = redact(e["arguments"], 1024)
        return p

    def task_fn(d):
        t = ST.parse(d)
        for a in t["actions"]:                       # stored output carries redacted argument text only; the rules read the same redacted text
            if a["kind"] == "Exec":
                a["ips"] = ips_in(a["arguments"] + " " + a["command"])
                a["arguments"] = redact(a["arguments"], 1024)
        return t

    reg = {"reads_content": True, "network": "none", "shell": False, "execution": "none"}
    for name, desc, key, limit, fn, cap, whole in (
            ("windows.evtx", "Parses a Windows .evtx log (chunk CRCs checked, binary XML decoded) into normalised events.", "evtx", MAX_EVTX, evtx_fn, "windows.evtx.analyze", False),
            ("windows.registry", "Reads a registry hive (regf): Run/RunOnce autoruns and Amcache InventoryApplicationFile. Read-only; transaction logs are not applied.", "hive", MAX_HIVE, RG.parse,
             "windows.registry.analyze", True),
            ("windows.lnk", "Parses a .lnk shortcut: target times/size, volume, local path, arguments, tracker machine id.", "lnk", MAX_SMALL, LK.parse, "windows.lnk.analyze", True),
            ("windows.prefetch", "Parses an uncompressed (v17/23/26) Prefetch file: executable, run count, last run times, referenced files, volumes.", "prefetch", MAX_SMALL, PF.parse,
             "windows.prefetch.analyze", True),
            ("windows.mft", "Parses an extracted NTFS $MFT: in-use/deleted file records, $STANDARD_INFORMATION vs $FILE_NAME times, alternate data streams, "
             "Zone.Identifier. Read-only; the first 64 MiB (65,536 records of 1 KiB) at most.", "mft", MAX_MFT, lambda d: MF.summarize(MF.parse(d)), "windows.mft.analyze", False),
            ("windows.usnjrnl", "Parses an extracted NTFS change journal ($UsnJrnl:$J, V2/V3 records): creations, deletions, renames with times and reasons. "
             "Read-only; the first 64 MiB at most.", "usn", MAX_MFT, lambda d: UJ.summarize(UJ.parse(d)), "windows.usnjrnl.analyze", False),
            ("windows.recyclebin", "Parses a Recycle Bin $I file (Vista and later, versions 1 and 2): original path, original size, deletion time.",
             "recycle", MAX_SMALL, RB.parse, "windows.recyclebin.analyze", True),
            ("windows.schtask", "Parses a Task Scheduler task definition (XML): triggers, principal, hidden flag, actions. Document type declarations are "
             "refused; nothing is executed or resolved.", "task", ST.MAX_BYTES, task_fn, "windows.schtask.analyze", True),
            ("windows.compound", "Opens a Compound File Binary (OLE2) file read-only: lists its storages and streams and decides its kind; Jump Lists "
             "(*.automaticDestinations-ms) are parsed (DestList and LNK streams). Nothing is executed.", "compound", MAX_MFT, compound_fn, "windows.compound.analyze", True),
            ("windows.customdest", "Parses a custom destinations Jump List (*.customDestinations-ms): categories, user tasks and their Shell Link entries "
             "(target, arguments redacted, target times). Nothing is executed.", "customdest", MAX_SMALL, customdest_fn, "windows.customdest.analyze", True),
            ("windows.pshistory", "Reads a PowerShell PSReadLine history file (ConsoleHost_history.txt): commands, continuation lines joined, pattern classes; "
             "command text redacted. Nothing is executed or decoded.", "pshistory", MAX_SMALL, PS.parse, "windows.pshistory.analyze", True),
            ("windows.ese", "Opens an Extensible Storage Engine database read-only (pages, catalog, records; transaction logs not applied) and decides its "
             "kind from its tables; SRUM (SRUDB.dat) is summarised: network bytes and resource usage per application and user; WebCache (WebCacheV01.dat): "
             "browsing history, downloads and cookie domains, URL query strings removed.", "ese", MAX_MFT, EK.parse,
             "windows.ese.analyze", True)):
        tools.register(ToolSpec(name, name.replace(".", " "), "1.0.0", desc, _IN, _out(key), frozenset({cap}), _guard(make(name, name, key, limit, fn, whole)),
                                permissions=frozenset({"evidence.open_for_analysis"}), evidence_params=("evidence_id",), timeout_s=120, restrictions={**reg, "max_bytes": limit}))


def _iso_ok(ts):
    return bool(ts) and ts.endswith("Z")


MAX_OUTPUT_VALUE = 8192


def run_evtx(self, ctx: ExecutionContext) -> Result:
    ev = ctx.inputs["evidence_id"]
    out = ctx.tools.invoke("windows.evtx", {"evidence_id": ev}).output
    x, sha = out["evtx"], out["evidence_sha256"]
    whole = EvidenceRef(ev, sha)
    events = x["events"]
    partial = out["input_truncated"] or x["truncated"] or x["records_failed"] or x["chunks_bad"] or x["events_total_decoded"] > len(events)
    r = Result("partial" if partial else "ok", f"EVTX: {x['records_decoded']}/{x['records_total']} record(s) decoded in {x['chunks']} chunk(s)",
               output={"counts": {"records_total": x["records_total"], "records_decoded": x["records_decoded"], "records_failed": x["records_failed"], "chunks": x["chunks"],
                                  "chunks_bad": x["chunks_bad"]}}, evidence_refs=[whole])
    r.observation(f"EVTX {x['version']}: {x['records_decoded']} of {x['records_total']} record(s) decoded, {x['chunks_bad']} damaged chunk(s)", basis=[whole],
                  data={"event_counts": x["event_counts"], "header_crc_ok": x["header_crc_ok"], "dirty": x["dirty"], "errors": x["errors"][:10]})

    def loc(*recs):
        return f"record {recs[0]}" if len(recs) == 1 else f"records {min(recs)}-{max(recs)}"

    fails: dict = {}
    for e in events:
        d = e["data"]
        if e["event_id"] == 4625 and d.get("IpAddress", "") not in LOCAL_IPS:
            fails.setdefault(d["IpAddress"], []).append(e)
    for ip, lst in sorted(fails.items()):
        if len(lst) >= BRUTE_MIN:
            users = sorted({x_["data"].get("TargetUserName", "?") for x_ in lst})
            r.finding(f"{len(lst)} failed Windows logons (4625) from {ip} (accounts: {', '.join(users[:5])})", basis=[EvidenceRef(ev, sha, loc(*[x_["record_id"] for x_ in lst]))],
                      severity="medium", confidence=0.9, detail=f"Counted from {len(lst)} Security 4625 events in this log (threshold {BRUTE_MIN}); states what the log records, not intent.",
                      data={"rule": "win_failed_logon_burst", "ip": ip, "count": len(lst), "accounts": users[:20], "first_ts": lst[0]["time_created"], "last_ts": lst[-1]["time_created"]})
    for e in events:
        if e["event_id"] == 4624 and e["data"].get("IpAddress", "") in fails:
            ip = e["data"]["IpAddress"]
            prior = [f for f in fails[ip] if f["record_id"] < e["record_id"]]
            if len(prior) >= BRUTE_MIN:
                r.finding(f"Successful Windows logon (4624) for '{e['data'].get('TargetUserName')}' from {ip} after {len(prior)} failed attempts from the same address",
                          basis=[EvidenceRef(ev, sha, loc(prior[0]["record_id"], e["record_id"]))], severity="high", confidence=0.85,
                          detail="Order is by record id; the log does not show that the same person made the attempts.",
                          data={"rule": "win_logon_after_failures", "ip": ip, "user": e["data"].get("TargetUserName"), "failures_before": len(prior), "login_ts": e["time_created"],
                                "logon_type": e["data"].get("LogonType")})
    for e in events:
        eid, d = e["event_id"], e["data"]
        if eid in (1102, 104) and e["provider"] in ("Microsoft-Windows-Eventlog", "Microsoft-Windows-Eventlog-ForwardPlugin", "Eventlog"):
            r.finding(f"The {e['channel'] or 'event'} log was cleared (event {eid})", basis=[EvidenceRef(ev, sha, loc(e["record_id"]))], severity="high", confidence=0.95,
                      detail="Clearing a log removes earlier events and is a common anti-forensic step; administrators also clear logs routinely. The log shows who is recorded as acting, not why.",
                      data={"rule": "win_log_cleared", "event_id": eid, "user": d.get("SubjectUserName"), "ts": e["time_created"]})
        elif eid in (7045, 4697):
            path = d.get("ImagePath") or d.get("ServiceFileName") or ""
            risky = bool(USER_WRITABLE.search(path))
            r.finding(f"New service '{d.get('ServiceName', '?')}' installed" + (" from a user-writable location" if risky else ""), basis=[EvidenceRef(ev, sha, loc(e["record_id"]))],
                      severity="medium" if risky else "low", confidence=0.65 if risky else 0.5,
                      detail="A service install is a common persistence mechanism but also normal for software installs; the image path is quoted from the event." + (
                          " The path is under a location ordinary users can write to." if risky else ""),
                      data={"rule": "win_service_installed", "service": d.get("ServiceName"), "image_path": path[:300], "user_writable_path": risky, "ts": e["time_created"]})
        elif eid == 4720:
            r.finding(f"Local account '{d.get('TargetUserName', '?')}' was created (4720)", basis=[EvidenceRef(ev, sha, loc(e["record_id"]))], severity="low", confidence=0.9,
                      detail="Whether the creation was authorised is not determinable from the event.", data={"rule": "win_account_created", "user": d.get("TargetUserName"), "by": d.get("SubjectUserName"),
                                                                                                                "ts": e["time_created"]})
    n = 0
    for e in events:
        kind = {4624: "win.logon_success", 7045: "win.service_installed", 4697: "win.service_installed", 1102: "win.log_cleared", 4720: "win.account_created"}.get(e["event_id"])
        if not kind or n >= 300 or not _iso_ok(e["time_created"]):
            continue
        if kind == "win.log_cleared" and e["provider"] not in ("Microsoft-Windows-Eventlog", "Eventlog"):
            continue
        d = e["data"]
        try:
            r.timeline_event(kind, f"{kind.split('.')[1].replace('_', ' ')} (event {e['event_id']})" + (f" user {d.get('TargetUserName') or d.get('SubjectUserName')}" if (d.get("TargetUserName") or d.get("SubjectUserName")) else ""),
                             e["time_created"], ts_kind="iso", basis=[EvidenceRef(ev, sha, loc(e["record_id"]))], source_field=f"evtx:record:{e['record_id']}",
                             data={"ip": d.get("IpAddress"), "user": d.get("TargetUserName") or d.get("SubjectUserName"), "service": d.get("ServiceName"), "computer": e["computer"]})
            n += 1
        except ValidationError:
            pass
    _sigma(ctx, r, ev, sha, loc)
    if x["errors"]:
        r.warnings.append(f"{len(x['errors'])} structural problem(s), e.g. {x['errors'][0]}")
    r.warnings.append("Event message text is NOT rendered (no provider message DLLs); only raw fields are reported. Events from logs whose chunks failed CRC may be unreliable.")
    r.warnings.append("NOT examined: events this parser could not decode, logs not collected, and events outside this file; absence of an event here is not proof it never happened")
    return r


def _sigma(ctx: ExecutionContext, r: Result, ev: str, sha: str, loc) -> None:
    """Sigma rules over the same log (windows.sigma), when the planner granted the tool. Each matching rule becomes one finding citing the matched
    records (informational rules become observations); the rule's own level, status, ATT&CK tags and false-positive notes are carried over."""
    from .sigma import LEVELS, STATUS_CONFIDENCE
    if "windows.sigma" not in ctx.task.grant.tools:
        r.warnings.append("Sigma rules not evaluated: windows.sigma was not granted to this task (unavailable when the investigation was planned)")
        return
    try:
        s = ctx.tools.invoke("windows.sigma", {"evidence_id": ev}).output
    except ToolFailed as e:
        if e.code in ("evidence_integrity", "evidence_not_found"):
            raise
        r.warnings.append(f"Sigma evaluation failed ({e.code}): {str(e)[:160]}")
        r.status = "partial"
        return
    r.output["counts"]["sigma_matches"] = s["matches_total"]
    srcs = ", ".join(f"{x['source']} ({x['files']} file(s), tree {x['tree_sha256'][:12]}…)" for x in s["sources"])
    r.observation(f"Sigma: {s['rules_evaluated']} rule(s) evaluated over {s['events_evaluated']} event(s), {s['matches_total']} matched; {s['rules_refused']} refused as unsupported",
                  basis=[EvidenceRef(ev, sha)], data={"rule": "sigma_summary", "sources": s["sources"], "rules_evaluated": s["rules_evaluated"], "rules_refused": s["rules_refused"],
                                                      "refused_sample": s.get("refused_sample", []), "rules_not_applicable": s.get("rules_not_applicable", 0)})
    if s["rules_refused"]:
        r.warnings.append(f"{s['rules_refused']} Sigma rule(s) use features the ARGUS evaluator does not support and were NOT evaluated (sources: {srcs})")
    if s["matches_total"] > len(s["matches"]):
        r.warnings.append(f"{s['matches_total']} Sigma rules matched; the first {len(s['matches'])} are reported")
    for m in s["matches"]:
        recs = [x for x in m["records"] if isinstance(x, int)]
        basis = [EvidenceRef(ev, sha, loc(*recs) if recs else None)]
        data = {"rule": "sigma", "sigma_id": m["id"], "sigma_title": m["title"], "sigma_level": m["level"], "sigma_status": m["status"], "source": m["source"], "tags": m["tags"],
                "attack": m["attack"], "count": m["count"], "records": m["records"], "first_ts": m["first_ts"], "last_ts": m["last_ts"]}
        fp = "; ".join(m["falsepositives"]) or "not stated by the rule"
        if m["level"] == "informational":
            r.observation(f"Sigma (informational): {m['title']} - {m['count']} event(s)", basis=basis, data=data)
            continue
        r.finding(f"Sigma: {m['title']} ({m['count']} event(s))", basis=basis, severity=LEVELS.get(m["level"], "medium"), confidence=STATUS_CONFIDENCE.get(m["status"], 0.5),
                  detail=f"{m['description'] or 'Rule matched.'} Known false positives: {fp}. A rule match is an indicator over logged fields, not a verdict. Rule source: {m['source']}.",
                  data=data)
        if m["first_ts"] and _iso_ok(m["first_ts"]):
            try:
                r.timeline_event("sigma.match", f"Sigma: {m['title']}", m["first_ts"], ts_kind="iso", basis=basis, source_field=f"evtx:record:{recs[0] if recs else '?'}",
                                 data={"sigma_id": m["id"], "count": m["count"]})
            except ValidationError:
                pass


def run_registry(self, ctx: ExecutionContext) -> Result:
    ev = ctx.inputs["evidence_id"]
    out = ctx.tools.invoke("windows.registry", {"evidence_id": ev}).output
    h, sha = out["hive"], out["evidence_sha256"]
    whole = EvidenceRef(ev, sha)
    entries = (h["amcache"] or {}).get("entries", [])
    r = Result("partial" if h["errors"] or h["dirty"] or not h["checksum_ok"] else "ok", f"hive '{h['hive_name']}': {len(h['autoruns'])} autorun value(s), {len(entries)} Amcache entry(ies)",
               output={"counts": {"autoruns": len(h["autoruns"]), "amcache_entries": len(entries)}}, evidence_refs=[whole])
    r.observation(f"Registry hive '{h['hive_name']}' (format {h['version']}), root '{h['root_key']}', last written {h['last_written']}", basis=[whole],
                  data={"last_written": h["last_written"], "checksum_ok": h["checksum_ok"], "dirty": h["dirty"], "root_subkeys": h["root_subkeys"][:50]})
    for a in h["autoruns"][:200]:
        data = a["data"] or ""
        risky = bool(USER_WRITABLE.search(data.replace("/", "\\")))
        r.observation(f"Autorun value '{a['name']}' in {a['key']}: {data[:200]}", basis=[whole], data={"artifact": "run_key", "name": a["name"], "command": data[:300], "key_last_written": a["key_last_written"]})
        if risky:
            r.finding(f"Autorun entry '{a['name']}' launches from a user-writable location", basis=[EvidenceRef(ev, sha, f"{a['key']}\\{a['name']}")], severity="medium", confidence=0.6,
                      detail="Run/RunOnce values start programs at logon, a common persistence location; software installed per-user also uses it. The command is quoted from the value.",
                      data={"rule": "autorun_user_writable", "key": a["key"], "name": a["name"], "command": data[:300], "key_last_written": a["key_last_written"]})
    for e in entries[:300]:
        r.observation(f"Amcache records {e['path'] or e['name'] or e['key']}" + (f" (sha1 {e['sha1']})" if e["sha1"] else ""), basis=[whole],
                      data={"artifact": "amcache", "path": e["path"], "name": e["name"], "sha1": e["sha1"], "size": e["size"], "publisher": e["publisher"], "key_last_written": e["key_last_written"]})
        if e["path"] and USER_WRITABLE.search(e["path"]):
            r.finding(f"Amcache records a file in a user-writable location: {e['path']}", basis=[EvidenceRef(ev, sha, f"InventoryApplicationFile\\{e['key']}")], severity="low", confidence=0.5,
                      detail="Amcache lists files the compatibility infrastructure saw; an entry shows the file existed and was inventoried, NOT that it was executed.",
                      data={"rule": "amcache_user_writable", "path": e["path"], "sha1": e["sha1"], "key_last_written": e["key_last_written"]})
    _shimcache(r, h.get("shimcache"), ev, sha, whole)
    _shellbags(r, h.get("shellbags"), ev, sha, whole)
    _useract(r, h.get("user_activity"), ev, sha, whole)
    if h["dirty"]:
        r.warnings.append("hive sequence numbers differ: it was not cleanly flushed and its .LOG transaction logs are not applied here, so the newest changes may be missing")
    if not h["checksum_ok"]:
        r.warnings.append("hive header checksum does not match")
    if h["errors"]:
        r.warnings.append(f"structural problem: {h['errors'][0]}")
    r.warnings.append("NOT examined: deleted/unallocated keys and values, big-data values, other hive contents (SAM/SECURITY secrets are never extracted)")
    return r


DUAL_USE = re.compile(r"(^|[\\/%])(psexec(64)?|paexec|psexesvc|mimikatz|procdump(64)?|rclone|adfind|sharphound|rubeus|lazagne|nirsoft|"
                      r"netscan|advanced_ip_scanner|anydesk|atera\w*|screenconnect\.\w+|splashtop\w*|ngrok|plink|7za|winrar|megasync)\.exe$", re.I)
SERVICE_SCRIPT = re.compile(r"(^|\\|\")(cmd|powershell|pwsh|mshta|wscript|cscript|rundll32|regsvr32)(\.exe)?(\"|\s|$)", re.I)
USERACT_MAX = 30


def _uw(path: str) -> bool:
    return path.startswith(UA.USER_FOLDERS) or bool(USER_WRITABLE.search(path.replace("/", "\\")))


def _useract(r: Result, ua, ev: str, sha: str, whole) -> None:
    """UserAssist, RunMRU, TypedPaths (NTUSER.DAT); BAM/DAM and services (SYSTEM). See parsers/useract.py for what each records."""
    if not ua:
        return
    t = ua["totals"]
    r.observation(f"User activity in the hive: {t['userassist']} UserAssist, {t['run_mru']} RunMRU, {t['typed_paths']} TypedPaths, {t['bam']} BAM/DAM, "
                  f"{t['services']} service entr(y/ies)", basis=[whole],
                  data={"artifact": "user_activity", "totals": t, "control_set": ua["control_set"],
                        "run_mru": [redact(m["command"], 300) for m in ua["run_mru"][:26]], "typed_paths": [p["path"] for p in ua["typed_paths"][:25]]})
    n = [0]
    dropped = [0]

    def find(title, loc, severity, conf, detail, data):
        if n[0] >= USERACT_MAX:
            dropped[0] += 1
            return
        n[0] += 1
        r.finding(title[:300], basis=[EvidenceRef(ev, sha, loc[:400])], severity=severity, confidence=conf, detail=detail, data=data)

    for u in ua["userassist"]:
        loc = f"UserAssist\\{u['guid']}\\Count\\{u['name'][:200]}"
        when = f"run {u['run_count']} time(s), last {u['last_run'] or 'not recorded'}"
        if DUAL_USE.search(u["name"]):
            find(f"UserAssist: dual-use tool started from the shell: {u['name']}", loc, "medium", 0.5,
                 f"{when}. Remote-access, credential and transfer tools like this are used by intruders and by administrators.",
                 {"rule": "useract_dual_use_tool", "artifact": "userassist", "path": u["name"], "last_run": u["last_run"]})
        elif u["kind"].startswith("executable") and _uw(u["name"]) and MF.is_executable(u["name"]):
            find(f"UserAssist: program started from a user-writable folder: {u['name']}", loc, "low", 0.4,
                 f"{when}. Malware is often run from these folders; so are installers and portable tools.",
                 {"rule": "useract_user_writable_program", "artifact": "userassist", "path": u["name"], "last_run": u["last_run"]})
    for b in ua["bam"]:
        loc = f"{ua['control_set']}\\Services\\{b['source']}\\UserSettings\\{b['sid']}\\{b['path'][:200]}"
        when = f"last run {b['last_run'] or 'not recorded'} by {b['sid']}"
        if DUAL_USE.search(b["path"]):
            find(f"BAM: dual-use tool executed: {b['path']}", loc, "medium", 0.5,
                 f"{when}. Remote-access, credential and transfer tools like this are used by intruders and by administrators.",
                 {"rule": "useract_dual_use_tool", "artifact": "bam", "path": b["path"], "sid": b["sid"], "last_run": b["last_run"]})
        elif _uw(b["path"]) and MF.is_executable(b["path"]):
            find(f"BAM: program executed from a user-writable folder: {b['path']}", loc, "low", 0.4,
                 f"{when}. Malware is often run from these folders; so are installers and portable tools.",
                 {"rule": "useract_user_writable_program", "artifact": "bam", "path": b["path"], "sid": b["sid"], "last_run": b["last_run"]})
    for m in ua["run_mru"]:
        cmd = m["command"]
        if TASK_SUSPICIOUS_ARGS.search(cmd) or (re.match(r"^\s*(powershell|pwsh|mshta|cmd|rundll32|regsvr32|certutil|bitsadmin)\b", cmd, re.I) and len(cmd.split()) > 1):
            find(f"Run dialog command with a script host or suspicious arguments: {redact(cmd, 160)}", f"RunMRU\\{m['value']}", "medium", 0.55,
                 f"Typed in Win+R (MRU position {m['position']}). Commands typed into the Run dialog are a common hands-on-keyboard and "
                 "social-engineering ('paste this into Run') step; administrators type such commands too. Command redacted.",
                 {"rule": "useract_runmru_suspicious", "command": redact(cmd, 600), "ips": ips_in(cmd), "position": m["position"]})
    for s in ua["services"]:
        img = s["image_path"]
        loc = f"{ua['control_set']}\\Services\\{s['name']}\\ImagePath"
        if SERVICE_SCRIPT.search(img) or TASK_SUSPICIOUS_ARGS.search(img):
            find(f"Service runs a script host or command interpreter: {s['name']}", loc, "high", 0.65,
                 f"ImagePath (redacted): {redact(img, 300)}; start {s['start']}; key last written {s['key_last_written']}. Services that start "
                 "cmd/PowerShell/mshta are a frequent persistence and lateral-movement trace (e.g. remote service creation).",
                 {"rule": "useract_service_script_host", "service": s["name"], "image_path": redact(img, 600), "ips": ips_in(img)})
        elif _uw(img):
            find(f"Service binary in a user-writable folder: {s['name']}", loc, "medium", 0.55,
                 f"ImagePath (redacted): {redact(img, 300)}; start {s['start']}; key last written {s['key_last_written']}. Legitimate services "
                 "rarely run from these folders; some updaters do.", {"rule": "useract_service_user_writable", "service": s["name"], "image_path": redact(img, 600)})
    if dropped[0]:
        r.warnings.append(f"{dropped[0]} further user-activity finding(s) were not kept (limit {USERACT_MAX})")
    events = 0
    for kind, items, field, label, src in (("win.userassist_run", ua["userassist"], "name", "UserAssist last run", "UserAssist last run FILETIME"),
                                           ("win.bam_run", ua["bam"], "path", "BAM last execution", "BAM value FILETIME")):
        for it in sorted((i for i in items if i["last_run"]), key=lambda i: i["last_run"], reverse=True):
            if events >= 500:
                break
            try:
                r.timeline_event(kind, f"{label}: {it[field]}"[:400], it["last_run"], ts_kind="iso", basis=[whole], source_field=src,
                                 data={"path": it[field][:400], **({"sid": it["sid"]} if "sid" in it else {"run_count": it.get("run_count")})})
                events += 1
            except (ValidationError, TimestampError):
                pass
    for k, v in ua["totals"].items():
        kept = len(ua[k]) if k != "run_mru" else v
        if v > kept:
            r.warnings.append(f"{k}: {v} entries, {kept} kept in the stored output")
    r.warnings.append("UserAssist counts programs started from the Explorer shell only; BAM keeps about a week of executions and is written at "
                      "shutdown; RunMRU and TypedPaths times are the key's last write (the newest entry), so only UserAssist and BAM times are placed on the timeline")


def _shellbags(r: Result, sb, ev: str, sha: str, whole) -> None:
    """ShellBags: folders shown in Explorer for the hive's user. Presence of a folder, never a claim about files in it (see parsers/shellbags.py)."""
    if not sb:
        return
    es = sb["entries"]
    hosts = sorted({m.group(1) for e in es for m in [UNC_HOST.match(e["path"])] if m})
    ips = [h for h in hosts if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", h)]
    r.observation(f"ShellBags under {sb['root']}: {sb['entries_total']} folder entr(y/ies); network host(s): {', '.join(hosts[:20]) or 'none'}", basis=[whole],
                  data={"artifact": "shellbags", "root": sb["root"], "entries": sb["entries_total"], "hosts": hosts[:50], "ips": ips[:50],
                        "items": [e["path"] for e in es[:100]]})
    seen = set()
    for e in es:
        m = ADMIN_SHARE.match(e["path"])
        if not m:
            continue
        share = f"\\\\{m.group(1)}\\{m.group(2)}".lower()
        if share in seen:
            continue
        seen.add(share)
        r.finding(f"ShellBags show a folder on an administrative share: {e['path'][:200]}", basis=[EvidenceRef(ev, sha, f"{sb['root']}\\{e['key_path']}")],
                  severity="medium", confidence=0.55,
                  detail=f"The user's Explorer showed {m.group(2).upper()} of {m.group(1)}. Browsing another host's C$/ADMIN$ share is typical of lateral "
                         "movement and of administrators. The BagMRU key last changed at " + str(e["key_last_written"] or e["parent_last_written"]) + ".",
                  data={"rule": "shellbag_admin_share", "path": e["path"][:300], "host": m.group(1), "ip": m.group(1) if m.group(1) in ips else None})
    if sb["errors"]:
        r.warnings.extend(f"ShellBags: {x}" for x in sb["errors"][:10])
    if sb["entries_total"] > len(es):
        r.warnings.append(f"ShellBags: {sb['entries_total']} entries, {len(es)} kept in the stored output (network locations first)")
    r.warnings.append("ShellBags show that a folder was displayed for this user, not which files were opened; their FAT times describe the folder, "
                      "and which child a BagMRU key's last-write time refers to is not recorded, so no ShellBag time is placed on the timeline")


def _shimcache(r: Result, sc, ev: str, sha: str, whole) -> None:
    """AppCompatCache entries: presence and the file's cached last-modified time. Never an execution claim (see parsers/shimcache.py)."""
    if not sc:
        return
    for s in sc["sets"]:
        es = s["entries"]
        r.observation(f"ShimCache (ControlSet{s['control_set']:03d}{', current' if s['current'] else ''}): {len(es)} entr{'y' if len(es) == 1 else 'ies'}, "
                      f"format {s['format'] or 'unsupported'}", basis=[whole],
                      data={"artifact": "shimcache", "control_set": s["control_set"], "current": s["current"], "format": s["format"], "entries": len(es),
                            "key_last_written": s["key_last_written"], "error": s["error"]})
        if s["error"]:
            r.warnings.append(f"ShimCache ControlSet{s['control_set']:03d}: {s['error']}; entries before that point are kept")
    cur = next((s for s in sc["sets"] if s["current"]), sc["sets"][0])
    seen = set()
    n = 0
    for e in cur["entries"]:
        loc = f"ControlSet{cur['control_set']:03d}\\Control\\Session Manager\\AppCompatCache, entry {e['position']}"
        if e["path"] and USER_WRITABLE.search(e["path"]) and e["path"].lower() not in seen and len(seen) < 100:
            seen.add(e["path"].lower())
            r.finding(f"ShimCache lists a file in a user-writable location: {e['path']}", basis=[EvidenceRef(ev, sha, loc)], severity="low", confidence=0.5,
                      detail="The compatibility cache records files the system saw. It shows the file existed there, NOT that it ran (Windows 10/11 keep no "
                             "execution flag). The time is the file's last-modified time when cached.",
                      data={"rule": "shimcache_user_writable", "path": e["path"], "position": e["position"], "last_modified": e["last_modified"],
                            "control_set": cur["control_set"], "file": e["path"].replace("/", "\\").rsplit("\\", 1)[-1]})
        if e["last_modified"] and n < 500:
            try:
                r.timeline_event("win.shimcache_entry", f"file last modified (per ShimCache entry {e['position']}): {e['path']}"[:400], e["last_modified"], ts_kind="iso",
                                 basis=[EvidenceRef(ev, sha, loc)], source_field="AppCompatCache FILETIME (file $SI modification time, not a run time)",
                                 data={"path": e["path"], "position": e["position"], "insert_flags": e["insert_flags"], "file": e["path"].rsplit("\\", 1)[-1]})
                n += 1
            except (ValidationError, TimestampError):
                pass


def run_lnk(self, ctx: ExecutionContext) -> Result:
    ev = ctx.inputs["evidence_id"]
    out = ctx.tools.invoke("windows.lnk", {"evidence_id": ev}).output
    k, sha = out["lnk"], out["evidence_sha256"]
    whole = EvidenceRef(ev, sha)
    target = k["local_path"] or k["network_share"] or k["relative_path"] or "?"
    r = Result("partial" if k["errors"] else "ok", f"shortcut to {target}", output={"counts": {"errors": len(k["errors"])}}, evidence_refs=[whole])
    r.observation(f"Shortcut target {target}" + (f" with arguments: {k['arguments'][:200]}" if k["arguments"] else ""), basis=[whole],
                  data={"target": target, "arguments": (k["arguments"] or "")[:300], "working_dir": k["working_dir"], "target_size": k["target_size"], "target_created": k["created"],
                        "target_accessed": k["accessed"], "target_written": k["written"], "volume": k["volume"], "tracker": k["tracker"]})
    for kind, ts, what in (("lnk.target_created", k["created"], "target file created"), ("lnk.target_written", k["written"], "target file last written")):
        if ts:
            r.timeline_event(kind, f"{what}: {target}", ts, ts_kind="iso", basis=[whole], source_field=f"lnk:{kind.split('.')[1]}", data={"target": target})
    args = (k["arguments"] or "").lower()
    if re.search(r"powershell|\bcmd(\.exe)?\b.*\s/c\b|mshta|wscript|cscript|rundll32|regsvr32|-enc", f"{(k['local_path'] or '').lower()} {args}") and args:
        r.finding("Shortcut launches a script/command interpreter with arguments", basis=[whole], severity="medium", confidence=0.55,
                  detail="Shortcuts that run interpreters with arguments are used to start payloads, but also by ordinary software and administrators. The arguments are quoted, not evaluated.",
                  data={"rule": "lnk_interpreter_arguments", "target": target, "arguments": args[:300]})
    if k["volume"] and k["volume"]["drive_type"] in ("removable", "network"):
        r.finding(f"Shortcut target was on a {k['volume']['drive_type']} volume (serial {k['volume']['serial']})", basis=[whole], severity="low", confidence=0.7,
                  detail="The link was created for a file that lived on a non-fixed drive; the volume serial and tracker machine id can tie it to a device or host.",
                  data={"rule": "lnk_non_fixed_volume", "drive_type": k["volume"]["drive_type"], "serial": k["volume"]["serial"], "machine_id": (k["tracker"] or {}).get("machine_id")})
    if k["errors"]:
        r.warnings.append(f"structure problem: {k['errors'][0]}")
    r.warnings.append("Times are those of the TARGET when the link was written, not of the link file; the shell item ID list is not decoded")
    return r


def run_prefetch(self, ctx: ExecutionContext) -> Result:
    ev = ctx.inputs["evidence_id"]
    out = ctx.tools.invoke("windows.prefetch", {"evidence_id": ev}).output
    p, sha = out["prefetch"], out["evidence_sha256"]
    whole = EvidenceRef(ev, sha)
    r = Result("partial" if p["errors"] else "ok", f"prefetch of {p['executable']}: {p['run_count']} run(s)", output={"counts": {"run_count": p["run_count"], "files_referenced": len(p["files_referenced"])}},
               evidence_refs=[whole])
    r.observation(f"{p['executable']} (prefetch v{p['version']}, path hash {p['path_hash']}) was prepared {p['run_count']} time(s); last run {p['last_runs'][0] if p['last_runs'] else 'unknown'}",
                  basis=[whole], data={"executable": p["executable"], "run_count": p["run_count"], "last_runs": p["last_runs"], "path_hash": p["path_hash"], "volumes": p["volumes"]})
    for i, t in enumerate(p["last_runs"][:8]):
        r.timeline_event("prefetch.run", f"{p['executable']} executed", t, ts_kind="iso", basis=[whole], source_field=f"prefetch:last_run:{i}", data={"executable": p["executable"], "run_count": p["run_count"]})
    exe = p["executable"].lower()
    path = next((f for f in p["files_referenced"] if f.lower().endswith("\\" + exe)), None)
    if path and USER_WRITABLE.search(path):
        r.finding(f"{p['executable']} ran from a user-writable location", basis=[EvidenceRef(ev, sha, "file-name strings")], severity="medium", confidence=0.6,
                  detail="The loader recorded this executable at a path ordinary users can write to; installers, portable tools and malware all run from such places. The path is quoted from the prefetch file.",
                  data={"rule": "prefetch_user_writable", "executable": p["executable"], "path": path, "run_count": p["run_count"], "last_run": p["last_runs"][0] if p["last_runs"] else None})
    if p["run_count"] <= 1 and path is None:
        pass
    if p["errors"]:
        r.warnings.append(f"structure problem: {p['errors'][0]}")
    r.warnings.append("A prefetch file is evidence the loader prepared an execution trace; run times are the last runs the file keeps (up to 8 on Windows 8+), not a complete history")
    return r


def _mft_loc(f: dict) -> str:
    return f"$MFT record {f['record']} (sequence {f['seq']})"


def run_mft(self, ctx: ExecutionContext) -> Result:
    ev = ctx.inputs["evidence_id"]
    out = ctx.tools.invoke("windows.mft", {"evidence_id": ev}).output
    m, sha = out["mft"], out["evidence_sha256"]
    whole = EvidenceRef(ev, sha)
    sel, cnt = m["selected"], m["counts"]
    partial = bool(out["input_truncated"] or m["truncated"] or m["torn"] or m["malformed"])
    r = Result("partial" if partial else "ok", f"$MFT: {m['files']} file record(s), {m['deleted_files']} deleted, {cnt['timestomp']} $SI-before-$FN, "
               f"{cnt['zone']} with Zone.Identifier", output={"counts": {"records": m["records"], "files": m["files"], "directories": m["directories"],
                                                                         "deleted_files": m["deleted_files"], **cnt}}, evidence_refs=[whole])
    r.observation(f"$MFT with {m['records']} record slot(s) of {m['record_size']} bytes: {m['parsed']} parsed, {m['unused']} unused, {m['torn']} torn "
                  f"(update sequence mismatch), {m['malformed']} malformed; {m['files']} files and {m['directories']} directories named",
                  basis=[whole], data={"artifact": "mft", **{k: m[k] for k in ("record_size", "records", "records_total", "parsed", "unused", "torn", "malformed",
                                                                                 "files", "directories", "deleted_files")}})
    n_tl = 0

    def tl(kind, desc, ts, f, field):
        nonlocal n_tl
        if ts and n_tl < 500:
            try:
                r.timeline_event(kind, desc[:400], ts, ts_kind="iso", basis=[EvidenceRef(ev, sha, _mft_loc(f))], source_field=field,
                                 data={"path": f["path"], "record": f["record"], "file": f["name"]})
                n_tl += 1
            except (ValidationError, TimestampError):
                pass

    for f in sel["timestomp"]:
        r.finding(f"$STANDARD_INFORMATION creation time is earlier than $FILE_NAME creation time: {f['path']}", basis=[EvidenceRef(ev, sha, _mft_loc(f))],
                  severity="medium", confidence=0.5,
                  detail=f"$SI created {f['si_created']}, $FN created {f['fn_created']}. User-mode tools can rewrite $SI times but not $FN times, so a $SI "
                         "time older than $FN is a common sign of timestomping. It also occurs legitimately when an installer, archive tool or copy "
                         "utility restores original times on a newly created file.",
                  data={"rule": "mft_timestomp_si_before_fn", "path": f["path"], "record": f["record"], "si_created": f["si_created"], "fn_created": f["fn_created"],
                        "file": f["name"]})
        tl("win.mft_fn_created", f"file name created (per $FILE_NAME): {f['path']}", f["fn_created"], f, "$FILE_NAME creation time")
    for f in sel["subsecond"]:
        r.finding(f"All $STANDARD_INFORMATION times have zero sub-second parts while $FILE_NAME times do not: {f['path']}",
                  basis=[EvidenceRef(ev, sha, _mft_loc(f))], severity="low", confidence=0.4,
                  detail="NTFS keeps 100 ns precision; times set by tools with one-second resolution end in .0000000. Files copied from FAT/exFAT or "
                         "extracted from some archives look the same.",
                  data={"rule": "mft_si_zero_subsecond", "path": f["path"], "record": f["record"], "si_created": f["si_created"], "file": f["name"]})
    for f in sel["deleted"]:
        if MF.is_executable(f["name"]) and USER_WRITABLE.search(f["path"] + "\\"):
            r.finding(f"Deleted executable or script in a user-writable location: {f['path']}", basis=[EvidenceRef(ev, sha, _mft_loc(f))], severity="low",
                      confidence=0.5,
                      detail="The $MFT record is no longer in use but still holds the name and times. Deleting tools after use is common for intruders; "
                             "so is ordinary cleanup of installers and temporary files. Its content is not in an extracted $MFT unless it was resident.",
                      data={"rule": "mft_deleted_user_writable_executable", "path": f["path"], "record": f["record"], "size": f["size"],
                            "si_modified": f["si_modified"], "file": f["name"]})
            tl("win.mft_deleted_file", f"deleted file last modified (per $SI): {f['path']}", f["si_modified"], f, "$STANDARD_INFORMATION modification time")
    for f in sel["zone"]:
        z = f["zone"]
        if (z.get("zone_id") or 0) >= 3 and MF.is_executable(f["name"]):
            src = z.get("host_url") or z.get("referrer_url") or "no URL recorded"
            r.finding(f"Executable or script marked as downloaded from the internet: {f['path']}", basis=[EvidenceRef(ev, sha, _mft_loc(f) + ", stream Zone.Identifier")],
                      severity="low", confidence=0.6,
                      detail=f"Its Zone.Identifier stream says ZoneId={z['zone_id']} (3 = Internet, 4 = Restricted); source: {src}. Browsers and mail clients "
                             "write this mark; users download legitimate software the same way. Query strings are removed from URLs.",
                      data={"rule": "mft_internet_zone_executable", "path": f["path"], "record": f["record"], "zone_id": z["zone_id"], "host_url": z.get("host_url"),
                            "referrer_url": z.get("referrer_url"), "file": f["name"], "in_use": f["in_use"]})
        tl("win.mft_downloaded_file", f"file created (per $FILE_NAME), carries Zone.Identifier: {f['path']}", f["fn_created"], f, "$FILE_NAME creation time")
    for f in sel["streams"]:
        names = ", ".join(f"{s['name']} ({s['size']} bytes)" for s in f["streams"])
        r.observation(f"Alternate data stream(s) on {f['path']}: {names}"[:400], basis=[EvidenceRef(ev, sha, _mft_loc(f))],
                      data={"artifact": "mft_ads", "path": f["path"], "record": f["record"], "streams": f["streams"]})
    if out["input_truncated"] or m["truncated"]:
        r.warnings.append(f"only the first {m['records']} of {m['records_total']} record(s) were read; later records are not analysed")
    if m["torn"]:
        r.warnings.append(f"{m['torn']} record(s) fail the update-sequence check (torn or corrupt) and are skipped, not interpreted")
    if m["capped"]:
        r.warnings.append(f"lists capped, only the first records reported for: {', '.join(m['capped'])} (full counts are in the output)")
    r.warnings.append("NOT examined: attribute lists in extension records, non-resident content, $UsnJrnl/$LogFile, $I30 slack. A deleted record keeps its last "
                      "names and times, not the deletion time")
    return r


def run_usn(self, ctx: ExecutionContext) -> Result:
    ev = ctx.inputs["evidence_id"]
    out = ctx.tools.invoke("windows.usnjrnl", {"evidence_id": ev}).output
    u, sha = out["usn"], out["evidence_sha256"]
    whole = EvidenceRef(ev, sha)
    sel, cnt = u["selected"], u["counts"]
    partial = bool(out["input_truncated"] or u["truncated"] or u["unparsed_8byte_units"])
    r = Result("partial" if partial else "ok", f"$UsnJrnl: {u['records']} record(s) from {u['first_time']} to {u['last_time']}, {len(u['bursts'])} burst(s)",
               output={"counts": {"records": u["records"], **cnt, "bursts": len(u["bursts"])}}, evidence_refs=[whole])
    r.observation(f"Change journal with {u['records']} record(s), USN {u['first_usn']} to {u['last_usn']}, {u['first_time']} to {u['last_time']}",
                  basis=[whole], data={"artifact": "usnjrnl", "records": u["records"], "first_time": u["first_time"], "last_time": u["last_time"],
                                       "by_reason": u["by_reason"], "v4_records": u["v4_records"]})
    loc = lambda x: [EvidenceRef(ev, sha, f"USN {x['usn']}")]                                                  # noqa: E731
    n_tl = 0

    def tl(kind, desc, x):
        nonlocal n_tl
        if n_tl < 500:
            try:
                r.timeline_event(kind, desc[:400], x["time"], ts_kind="iso", basis=loc(x), source_field="USN_RECORD TimeStamp",
                                 data={"file": x["name"], "usn": x["usn"], "record": x["record"], "parent": x["parent"], "reasons": x["reasons"]})
                n_tl += 1
            except (ValidationError, TimestampError):
                pass

    for x in sel["executable_deleted"][:100]:
        r.finding(f"Executable or script deleted: {x['name']} (file record {x['record']}, directory record {x['parent']})", basis=loc(x), severity="low",
                  confidence=0.5, detail=f"The change journal records its deletion at {x['time']}. Removing tools after use is common for intruders, "
                                         "and so is ordinary cleanup by installers and updaters. The directory is identified by its $MFT record "
                                         "number; the full path needs the $MFT of the same volume.",
                  data={"rule": "usn_executable_deleted", "file": x["name"], "usn": x["usn"], "record": x["record"], "parent": x["parent"], "when": x["time"]})
        tl("win.usn_delete", f"deleted (per $UsnJrnl): {x['name']}", x)
    for x in sel["executable_created"][:200]:
        tl("win.usn_create", f"created (per $UsnJrnl): {x['name']}", x)
    for x in sel["renamed_to_executable"][:200]:
        tl("win.usn_rename", f"renamed to (per $UsnJrnl): {x['name']}", x)
    for b in u["bursts"]:
        if b["kind"] == "rename":
            r.finding(f"{b['count']} files renamed to the extension '.{b['extension']}' within {UJ.BURST_WINDOW_S // 60} minutes ({b['first']} to {b['last']})",
                      basis=[EvidenceRef(ev, sha, f"from USN {b['first_usn']}")], severity="high", confidence=0.55,
                      detail="Mass renaming to one new, uncommon extension is how most ransomware marks encrypted files. Bulk renames by sync, "
                             "backup or media tools look the same. Examples: " + ", ".join(b["examples"]),
                      data={"rule": "usn_mass_rename_extension", "extension": b["extension"], "count": b["count"], "first": b["first"], "last": b["last"]})
        else:
            r.finding(f"{b['count']} files deleted within {UJ.BURST_WINDOW_S // 60} minutes ({b['first']} to {b['last']})",
                      basis=[EvidenceRef(ev, sha, f"from USN {b['first_usn']}")], severity="medium", confidence=0.4,
                      detail="Mass deletion can be anti-forensic wiping or ransomware removing originals; Windows updates, cache cleaners and builds "
                             "also delete thousands of files. Examples: " + ", ".join(b["examples"]),
                      data={"rule": "usn_mass_deletion", "count": b["count"], "first": b["first"], "last": b["last"]})
    if out["input_truncated"] or u["truncated"]:
        r.warnings.append("only the first part of the journal was read (64 MiB analysis limit); later records are not analysed")
    if u["unparsed_8byte_units"]:
        r.warnings.append(f"{u['unparsed_8byte_units']} 8-byte unit(s) were not valid records and were skipped, not interpreted")
    r.warnings.append("The journal is circular (older changes are purged) and gives names and directory record numbers, not full paths; "
                      "V4 range records are counted, not interpreted")
    return r


def run_recycle(self, ctx: ExecutionContext) -> Result:
    ev = ctx.inputs["evidence_id"]
    out = ctx.tools.invoke("windows.recyclebin", {"evidence_id": ev}).output
    x, sha = out["recycle"], out["evidence_sha256"]
    whole = EvidenceRef(ev, sha)
    r = Result("ok", f"Recycle Bin: {x['original_path']} deleted {x['deleted']}", output={"counts": {"records": 1}}, evidence_refs=[whole])
    r.observation(f"{x['original_path']} ({x['original_size']} bytes) was moved to the Recycle Bin at {x['deleted']}", basis=[whole],
                  data={"artifact": "recycle_bin", "file": x["original_path"], "size": x["original_size"], "deleted": x["deleted"], "version": x["version"]})
    try:
        r.timeline_event("win.recycled", f"moved to the Recycle Bin: {x['original_path']}"[:400], x["deleted"], ts_kind="iso", basis=[whole],
                         source_field="$I deletion FILETIME", data={"file": x["original_path"], "size": x["original_size"]})
    except (ValidationError, TimestampError):
        r.warnings.append("the deletion time could not be placed on the timeline")
    if MF.is_executable(x["name"]):
        uw = bool(USER_WRITABLE.search(x["original_path"]))
        r.finding(f"Executable or script deleted to the Recycle Bin: {x['original_path']}", basis=[whole], severity="medium" if uw else "low",
                  confidence=0.5, detail=f"Deleted at {x['deleted']}, {x['original_size']} bytes" + (", from a user-writable location" if uw else "") +
                  ". Intruders delete their tools after use; users also delete installers and scripts. The content is in the matching $R file, if it "
                  "was not emptied.", data={"rule": "recycle_executable_deleted", "file": x["original_path"], "size": x["original_size"], "when": x["deleted"],
                                            "user_writable": uw})
    r.warnings.append("A $I file does not say which account deleted the file: that is the SID of its $Recycle.Bin folder, which must be recorded at collection")
    return r


TASK_ENV_WRITABLE = re.compile(r"%(temp|tmp|appdata|localappdata|public|userprofile|programdata)%", re.I)
TASK_LOLBIN = re.compile(r"(^|\\)(powershell|pwsh|cmd|mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin|msiexec)(\.exe)?$", re.I)
TASK_SUSPICIOUS_ARGS = re.compile(r"(-e(nc(odedcommand)?)?\s+[A-Za-z0-9+/=]{8,}|-w(indowstyle)?\s+hidden|downloadstring|downloadfile|invoke-webrequest|iwr\s|"
                                  r"https?://|frombase64string|javascript:|scrobj\.dll|/i:http|-urlcache|/transfer)", re.I)


def run_task(self, ctx: ExecutionContext) -> Result:
    ev = ctx.inputs["evidence_id"]
    out = ctx.tools.invoke("windows.schtask", {"evidence_id": ev}).output
    t, sha = out["task"], out["evidence_sha256"]
    whole = EvidenceRef(ev, sha)
    name = t["uri"] or "(no URI)"
    who = t["principal"]["user_name"] or t["principal"]["user"] or t["principal"]["group"] or "?"
    execs = [a for a in t["actions"] if a["kind"] == "Exec"]
    trig = ", ".join(sorted({x["kind"] for x in t["triggers"]})) or "none"
    r = Result("ok", f"scheduled task {name}: {len(t['actions'])} action(s), triggers {trig}", output={"counts": {"actions": len(t["actions"]), "triggers": len(t["triggers"])}},
               evidence_refs=[whole])
    r.observation(f"Scheduled task {name} runs as {who} on {trig}: " + "; ".join(f"{a['command']} {a['arguments']}".strip()[:200] for a in execs)[:600],
                  basis=[whole], data={"artifact": "scheduled_task", "task": name, "author": t["author"], "principal": t["principal"], "hidden": t["hidden"],
                                       "enabled": t["enabled"], "triggers": t["triggers"][:10], "ips": sorted({i for a in execs for i in a["ips"]})[:20]})
    for i, a in enumerate(execs):
        loc = [EvidenceRef(ev, sha, f"{name} action {i + 1}")]
        cmd, args = a["command"], a["arguments"]
        if USER_WRITABLE.search(cmd.replace("/", "\\")) or TASK_ENV_WRITABLE.search(cmd):
            r.finding(f"Scheduled task {name} runs a program from a user-writable location: {cmd[:200]}", basis=loc, severity="medium", confidence=0.6,
                      detail=f"Runs as {who} on {trig}. Persistence through a task that starts a binary from Temp, AppData, ProgramData or Public is a "
                             "common intrusion pattern; per-user updaters (browsers, chat clients) do the same.",
                      data={"rule": "task_user_writable_command", "task": name, "command": cmd[:300], "principal": who})
        if TASK_LOLBIN.search(cmd.strip('"')) and TASK_SUSPICIOUS_ARGS.search(args):
            r.finding(f"Scheduled task {name} starts {cmd.rsplit(chr(92), 1)[-1][:60]} with download, encoded or hidden-window arguments", basis=loc,
                      severity="high", confidence=0.65, detail=f"Runs as {who} on {trig}. Arguments (redacted): {args[:300]}. Script hosts started by a task "
                                                              "with encoded commands, hidden windows or URLs are a common persistence and download technique; "
                                                              "some management agents use them too.",
                      data={"rule": "task_script_host_suspicious_args", "task": name, "command": cmd[:300], "arguments": args[:300], "principal": who,
                            "ips": a["ips"][:20]})
    if t["hidden"]:
        r.finding(f"Scheduled task {name} is marked hidden", basis=[whole], severity="low", confidence=0.4,
                  detail="Hidden tasks do not show in the Task Scheduler interface by default. Several Windows tasks are hidden; intruders also hide theirs.",
                  data={"rule": "task_hidden", "task": name})
    if t["registered"] and t["registered_zone"] == "utc_or_offset":
        try:
            r.timeline_event("win.task_registered", f"scheduled task registered: {name}"[:400], t["registered"], ts_kind="iso", basis=[whole],
                             source_field="Task RegistrationInfo/Date", data={"task": name})
        except (ValidationError, TimestampError):
            pass
    elif t["registered"]:
        r.warnings.append(f"Registration date {t['registered']} has no zone (host local time) and is not placed on the UTC timeline")
    r.warnings.append("The task file says what is configured, not that it ran: run history is in the TaskScheduler event log")
    return r


def compound_kind(c, names) -> str:
    top = {p.lower() for p, _t, _s in names if "/" not in p}
    if JL.detect_streams(c):
        return "jump_list"
    if "worddocument" in top:
        return "legacy_word"
    if "workbook" in top or "book" in top:
        return "legacy_excel"
    if "powerpoint document" in top:
        return "legacy_powerpoint"
    if any(p.startswith("\u4840") for p, _t, _s in names):        # heuristic label only: MSI table streams carry a U+4840 prefix
        return "msi_package"
    if "__substg1.0_0037001f" in top or "__properties_version1.0" in top:
        return "outlook_message"
    return "unknown"


UNC_HOST = re.compile(r"^\\\\([^\\]+)\\")
ADMIN_SHARE = re.compile(r"^\\\\([^\\]+)\\([a-z]\$|admin\$|ipc\$)", re.I)


def run_compound(self, ctx: ExecutionContext) -> Result:
    ev = ctx.inputs["evidence_id"]
    out = ctx.tools.invoke("windows.compound", {"evidence_id": ev}).output
    c, sha = out["compound"], out["evidence_sha256"]
    whole = EvidenceRef(ev, sha)
    if c.get("vba"):
        return _run_vba(ev, sha, whole, c)
    if c["kind"] != "jump_list":
        r = Result("ok", f"compound file ({c['kind']}): {c['streams_total']} storage(s)/stream(s)", output={"counts": {"streams": c["streams_total"]}},
                   evidence_refs=[whole])
        r.observation(f"Compound file of kind '{c['kind']}' with {c['streams_total']} storage(s)/stream(s): "
                      + ", ".join(s["path"] for s in c["streams"][:20])[:500], basis=[whole],
                      data={"artifact": "compound_file", "kind": c["kind"], "streams": c["streams"][:100]})
        r.warnings.append(f"Compound files of kind '{c['kind']}' are listed, not analysed: no rule was evaluated on their content")
        return r
    j = c["jumplist"]
    dl = j["destlist"]
    partial = bool(j["errors"] or dl["errors"])
    r = Result("partial" if partial else "ok", f"Jump List: {len(dl['entries'])} DestList entr(y/ies), {j['links_total']} link(s)",
               output={"counts": {"destlist_entries": len(dl["entries"]), "links": j["links_total"]}}, evidence_refs=[whole])
    targets = [x["target"] for x in j["links"] if x["target"]]
    hosts = sorted({e["hostname"] for e in dl["entries"] if e["hostname"]})
    unc_hosts = {m.group(1) for t in targets + [e["path"] for e in dl["entries"]] for m in [UNC_HOST.match(t)] if m}
    ips = sorted(h for h in unc_hosts if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", h))
    r.observation(f"Jump List (DestList version {dl['version']}) with {len(dl['entries'])} entr(y/ies), {sum(e['pinned'] for e in dl['entries'])} pinned; "
                  f"recorded host name(s): {', '.join(hosts) or 'none'}", basis=[whole],
                  data={"artifact": "jump_list", "destlist_version": dl["version"], "hosts": hosts, "ips": ips[:50], "items": targets[:100]})
    seen = set()
    for i, e in enumerate(dl["entries"]):
        loc = [EvidenceRef(ev, sha, f"DestList entry {i + 1} (number {e['entry_number']})")]
        if e["modified"] and i < 500:
            try:
                r.timeline_event("win.jumplist_entry", f"Jump List entry: {e['path']}"[:400], e["modified"], ts_kind="iso", basis=loc,
                                 source_field="DestList last modification time", data={"path": e["path"], "pinned": e["pinned"], "host": e["hostname"]})
            except (ValidationError, TimestampError):
                pass
        p = e["path"]
        m = ADMIN_SHARE.match(p)
        if m and p.lower() not in seen:
            seen.add(p.lower())
            r.finding(f"Jump List records access to an administrative share: {p[:200]}", basis=loc, severity="medium", confidence=0.55,
                      detail=f"Item on {m.group(2).upper()} of {m.group(1)} (last modified {e['modified']}). Opening files on another host's C$/ADMIN$ "
                             "share is typical of lateral movement and of administrators.", data={"rule": "jumplist_admin_share", "path": p[:300], "host": m.group(1),
                                                                                                    "ip": m.group(1) if m.group(1) in ips else None})
        if MF.is_executable(p.rsplit("\\", 1)[-1]) and USER_WRITABLE.search(p) and p.lower() not in seen:
            seen.add(p.lower())
            r.finding(f"Jump List records an executable or script in a user-writable location: {p[:200]}", basis=loc, severity="low", confidence=0.45,
                      detail=f"Last modified {e['modified']}. Programs run from Downloads, Temp or AppData are common for intruders and for portable tools.",
                      data={"rule": "jumplist_user_writable_executable", "path": p[:300]})
    for w in (j["errors"] + dl["errors"])[:20]:
        r.warnings.append(w)
    r.warnings.append("A Jump List's application is named by its file name (AppID), which a content upload does not carry; DestList fields marked "
                      "unknown by the format documentation (including a possible access count) are not reported")
    return r


def run_customdest(self, ctx: ExecutionContext) -> Result:
    ev = ctx.inputs["evidence_id"]
    out = ctx.tools.invoke("windows.customdest", {"evidence_id": ev}).output
    p, sha = out["customdest"], out["evidence_sha256"]
    whole = EvidenceRef(ev, sha)
    ents = [(c, e) for c in p["categories"] for e in c["entries"]]
    r = Result("partial" if p["errors"] else "ok", f"custom destinations Jump List: {len(p['categories'])} categor(y/ies), {p['entries_total']} link(s)",
               output={"counts": {"categories": len(p["categories"]), "links": p["entries_total"]}}, evidence_refs=[whole])
    label = lambda c: c["name"] or (f"known category ({c['known']})" if c["type"] == "known" else "user tasks")  # noqa: E731
    targets = [e["target"] for _c, e in ents if e["target"]]
    unc = {m.group(1) for t in targets for m in [UNC_HOST.match(t)] if m}
    ips = sorted({h for h in unc if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", h)} | {i for _c, e in ents for i in e["ips"]})
    r.observation("Custom destinations Jump List with categories: " + ", ".join(f"{label(c)} ({len(c['entries'])} link(s))" for c in p["categories"])[:500],
                  basis=[whole], data={"artifact": "custom_destinations", "categories": [{k: c[k] for k in ("index", "type", "name", "known", "declared")} for c in p["categories"]][:100],
                                       "ips": ips[:50], "items": targets[:100]})
    seen = set()
    for c, e in ents:
        loc = [EvidenceRef(ev, sha, f"category {c['index']} ({label(c)[:60]}) entry {e['entry']}")]
        t, args = e["target"] or "", e["arguments"]
        m = ADMIN_SHARE.match(t)
        if m and ("a", t.lower()) not in seen:
            seen.add(("a", t.lower()))
            r.finding(f"Jump List records access to an administrative share: {t[:200]}", basis=loc, severity="medium", confidence=0.55,
                      detail=f"Link in the custom destinations list '{label(c)[:80]}' points to {m.group(2).upper()} of {m.group(1)}. Opening files on another host's "
                             "C$/ADMIN$ share is typical of lateral movement and of administrators.",
                      data={"rule": "jumplist_admin_share", "path": t[:300], "host": m.group(1), "ip": m.group(1) if m.group(1) in ips else None})
        if MF.is_executable(t.rsplit("\\", 1)[-1]) and USER_WRITABLE.search(t) and ("w", t.lower()) not in seen:
            seen.add(("w", t.lower()))
            r.finding(f"Jump List records an executable or script in a user-writable location: {t[:200]}", basis=loc, severity="low", confidence=0.45,
                      detail=f"Link in the custom destinations list '{label(c)[:80]}'. Programs run from Downloads, Temp or AppData are common for intruders "
                             "and for portable tools.", data={"rule": "jumplist_user_writable_executable", "path": t[:300]})
        if TASK_LOLBIN.search(t.strip('"')) and TASK_SUSPICIOUS_ARGS.search(args):
            r.finding(f"Jump List link starts {t.rsplit(chr(92), 1)[-1][:60]} with download, encoded or hidden-window arguments", basis=loc, severity="medium",
                      confidence=0.55, detail=f"Link in the custom destinations list '{label(c)[:80]}'. Arguments (redacted): {args[:300]}. An application "
                                              "writes this list itself; a link that starts a script host with encoded commands, hidden windows or URLs runs "
                                              "when the user clicks it in the taskbar menu.",
                      data={"rule": "jumplist_link_script_host_args", "target": t[:300], "arguments": args[:300], "ips": e["ips"][:20]})
    for w in p["errors"][:20]:
        r.warnings.append(w)
    r.warnings.append("A custom destinations file carries no time of its own and its link times describe the targets, so nothing is placed on the timeline; "
                      "the application is named by the file name (AppID), which a content upload does not carry")
    return r


PSHIST_TEXT = {"credential_access": "credential theft (LSASS dumps, SAM/SECURITY hive export, Mimikatz-style commands, Kerberos ticket tools)",
               "anti_forensics": "removal of evidence (event log clearing, history deletion or disabling, shadow copy or journal deletion)",
               "defense_evasion": "weakening of defences (Defender settings or exclusions, AMSI tampering, firewall off, execution policy bypass)",
               "in_memory_execution": "in-memory execution (Invoke-Expression / IEX, reflective assembly load)",
               "download": "downloads (WebClient, Invoke-WebRequest, BITS, certutil)",
               "encoded_command": "encoded commands (-EncodedCommand, FromBase64String)",
               "lateral_movement": "remote execution on other hosts (PowerShell remoting, PsExec, WMI process creation, WinRS)",
               "persistence": "persistence (scheduled tasks, services, Run keys)",
               "account_change": "account or group changes (local user creation, group membership)",
               "discovery": "domain and privilege discovery (net group /domain, nltest, AD cmdlets, BloodHound collectors)"}
PSHIST_CONF = {"high": 0.7, "medium": 0.55, "low": 0.4}


def run_pshistory(self, ctx: ExecutionContext) -> Result:
    ev = ctx.inputs["evidence_id"]
    out = ctx.tools.invoke("windows.pshistory", {"evidence_id": ev}).output
    h, sha = out["pshistory"], out["evidence_sha256"]
    whole = EvidenceRef(ev, sha)
    r = Result("ok", f"PowerShell history: {h['commands']} command(s), {h['flagged_total']} matching a pattern class",
               output={"counts": {"commands": h["commands"], "flagged": h["flagged_total"]}}, evidence_refs=[whole])
    ips = sorted({i for f in h["flagged"] for i in f["ips"]})
    r.observation(f"PowerShell PSReadLine history with {h['commands']} command(s); pattern classes: "
                  + (", ".join(f"{k} ({n})" for k, n in sorted(h["class_counts"].items())) or "none"), basis=[whole],
                  data={"artifact": "powershell_history", "class_counts": h["class_counts"], "ips": ips[:50]})
    first: dict = {}
    for f in h["flagged"]:
        for k in f["classes"]:
            first.setdefault(k, f)
    both = next((f for f in h["flagged"] if "download" in f["classes"] and "in_memory_execution" in f["classes"]), None)
    for k, f in first.items():
        sev = PS.SEVERITY[k]
        if k in ("download", "in_memory_execution") and both is not None:
            sev, f = "high", both
        n = h["class_counts"][k]
        r.finding(f"PowerShell history shows {PSHIST_TEXT[k].split(' (')[0]}: {n} command(s), first at line {f['line']}", basis=[EvidenceRef(ev, sha, f"line {f['line']}")],
                  severity=sev, confidence=PSHIST_CONF[sev],
                  detail=f"Command (redacted): {f['command'][:300]}. Class: {PSHIST_TEXT[k]}. The history records what was typed, not whether it succeeded; "
                         "administrators run some of these commands too.",
                  data={"rule": f"pshist_{k}", "line": f["line"], "commands": n, "command": f["command"][:300], "ips": f["ips"][:20]})
    if h["truncated"]:
        r.warnings.append(f"History longer than {PS.MAX_LINES} lines: only the first {PS.MAX_LINES} were read")
    if h["flagged_total"] > len(h["flagged"]):
        r.warnings.append(f"{h['flagged_total']} commands matched a class; the first {len(h['flagged'])} are kept in the stored output")
    r.warnings.append("PSReadLine history has no time, user or host of its own, so nothing is placed on the timeline; commands typed with a leading space "
                      "or judged sensitive by PSReadLine may be missing, and the file can be cleared by its user")
    return r


SRUM_TRANSFER = re.compile(r"(^|\\)(rclone|megasync|megacmdserver|megacmd|winscp|filezilla|pscp|psftp|restic|ngrok|plink)\.exe$", re.I)
SRUM_SUSPECT_DIR = re.compile(r"\\(temp|downloads|users\\public|\$recycle\.bin|perflogs)\\", re.I)
SRUM_UPLOAD_MIN = 1 << 30
SRUM_MAX_FINDINGS = 20


def _mib(n: int) -> str:
    return f"{n / (1 << 20):,.1f} MiB"


def run_ese(self, ctx: ExecutionContext) -> Result:
    ev = ctx.inputs["evidence_id"]
    out = ctx.tools.invoke("windows.ese", {"evidence_id": ev}).output
    x, sha = out["ese"], out["evidence_sha256"]
    whole = EvidenceRef(ev, sha)
    if x["kind"] == "webcache":
        return _run_webcache(ev, sha, whole, x)
    names = [t["name"] for t in x["tables"]]
    if x["kind"] != "srum":
        r = Result("ok", f"ESE database with {len(names)} table(s), not recognised as SRUM", output={"counts": {"tables": len(names)}}, evidence_refs=[whole])
        r.observation(f"ESE database ({x['database']['state']}): tables {', '.join(names[:40])}"[:600], basis=[whole],
                      data={"artifact": "ese_database", "database": x["database"], "tables": names[:200]})
        r.warnings.append("This ESE database is not a kind ARGUS interprets (only SRUM is): its tables are listed, their contents were not analysed")
        return r
    net, use = x.get("network_usage") or {"records": 0, "apps": [], "apps_total": 0}, x.get("app_usage") or {"records": 0, "apps": [], "apps_total": 0}
    r = Result("partial" if x["errors"] else "ok", f"SRUM: {net['records']} network and {use['records']} resource-usage record(s), "
               f"{len({a['app'] for a in net['apps'] + use['apps']})} application(s)", output={"counts": {"network_records": net["records"],
               "resource_records": use["records"], "users": len(x["id_map"]["users"])}}, evidence_refs=[whole])
    top = sorted(net["apps"], key=lambda a: -a["bytes_sent"])[:10]
    r.observation(f"SRUM covers {net.get('first') or use.get('first')} to {net.get('last') or use.get('last')} for {len(x['id_map']['users'])} user SID(s); "
                  "most bytes sent: " + "; ".join(f"{a['app'].rsplit(chr(92), 1)[-1]} {_mib(a['bytes_sent'])}" for a in top[:5]), basis=[whole],
                  data={"artifact": "srum", "database": x["database"], "users": x["id_map"]["users"][:50],
                        "top_senders": [{k: a[k] for k in ("app", "user", "bytes_sent", "bytes_received", "first", "last")} for a in top]})
    flagged = []

    dropped = [0]

    def flag(a, table, rule, title, severity, conf, detail, extra=None):
        if len(flagged) >= SRUM_MAX_FINDINGS:
            dropped[0] += 1
            return
        flagged.append((a, table))
        r.finding(title[:300], basis=[EvidenceRef(ev, sha, f"table {table}, application {a['app'][:200]}, user {a['user']}")], severity=severity,
                  confidence=conf, detail=detail, data={"rule": rule, "app": a["app"][:400], "user": a["user"], "first": a["first"], "last": a["last"], **(extra or {})})

    for a in net["apps"]:
        moved = f"{_mib(a['bytes_sent'])} sent and {_mib(a['bytes_received'])} received in {a['records']} hourly record(s) from {a['first']} to {a['last']}"
        b = {"bytes_sent": a["bytes_sent"], "bytes_received": a["bytes_received"]}
        if SRUM_TRANSFER.search(a["app"]) and a["bytes_sent"] > 0:
            flag(a, SR.NETWORK, "srum_transfer_tool", f"SRUM: file transfer or tunnelling tool used the network: {a['app']}", "medium", 0.55,
                 f"{moved}. Tools like this are used to move data out of a network; administrators and users also use them legitimately. SRUM "
                 "does not record the destination.", b)
        if SRUM_SUSPECT_DIR.search(a["app"]) and (a["bytes_sent"] or a["bytes_received"]):
            flag(a, SR.NETWORK, "srum_suspect_dir_network", f"SRUM: a program in a temporary or download folder used the network: {a['app']}", "medium", 0.5,
                 f"{moved}. Malware is often run from these folders; installers and updaters are too.", b)
        if a["bytes_sent"] >= SRUM_UPLOAD_MIN and a["bytes_sent"] > a["bytes_received"] and not a["app"].startswith("("):
            flag(a, SR.NETWORK, "srum_large_upload", f"SRUM: {a['app'].rsplit(chr(92), 1)[-1]} sent more than it received ({_mib(a['bytes_sent'])})", "low", 0.35,
                 f"{moved}. Large uploads fit data theft and also backups, cloud sync, video calls and software publishing.", b)
    for a in use["apps"]:
        if SRUM_SUSPECT_DIR.search(a["app"]):
            flag(a, SR.APP_RESOURCE, "srum_suspect_dir_execution", f"SRUM: a program ran from a temporary or download folder: {a['app']}", "low", 0.4,
                 f"Resource use recorded in {a['records']} hourly record(s) from {a['first']} to {a['last']}. Malware is often run from these "
                 "folders; installers are too.")
    if dropped[0]:
        r.warnings.append(f"{dropped[0]} further SRUM finding(s) were not kept (limit {SRUM_MAX_FINDINGS}); the tool output lists the applications")
    placed = set()
    for a, table in flagged:
        if (a["app"], a["user"], table) in placed:
            continue
        placed.add((a["app"], a["user"], table))
        for when, which in ((a["first"], "first"), (a["last"], "last")):
            try:
                r.timeline_event("win.srum", f"SRUM {which} record for {a['app']} ({SR.TABLES[table]})"[:400], when, ts_kind="iso", basis=[whole],
                                 source_field="SRUM TimeStamp (when the hourly record was written)", data={"app": a["app"][:400], "user": a["user"]})
            except (ValidationError, TimestampError):
                r.warnings.append(f"a SRUM time for {a['app'][:80]} could not be placed on the timeline")
            if a["first"] == a["last"]:
                break
    if x["database"]["state"] != "clean_shutdown":
        r.warnings.append(f"The database state is {x['database']['state']}: changes still in its transaction logs (not applied) are missing")
    if x["truncated"]:
        r.warnings.append(f"More than {SR.MAX_ROWS} records: the remainder were not read")
    for k, s in (("network", net), ("resource-usage", use)):
        if s["apps_total"] > len(s["apps"]):
            r.warnings.append(f"SRUM {k}: {s['apps_total']} application/user pairs, the top {len(s['apps'])} kept in the stored output")
    r.warnings.extend(f"SRUM: {e}" for e in x["errors"][:10])
    r.warnings.append("SRUM records hourly totals per application and user: it shows that a program ran or moved bytes in that hour, not which "
                      "host it contacted or which files it touched; only flagged applications are placed on the timeline, at their first and last record")
    return r


WEB_SHARING = re.compile(r"(^|\.)(pastebin\.com|paste\.ee|ghostbin\.\w+|transfer\.sh|temp\.sh|file\.io|gofile\.io|mega\.nz|mega\.io|anonfiles\.com|"
                         r"sendspace\.com|wetransfer\.com|we\.tl|mediafire\.com|ngrok\.io|ngrok-free\.app|trycloudflare\.com|catbox\.moe|0x0\.st)$", re.I)
WEB_MAX_EVENTS = 500


def _public_ip(h) -> bool:
    import ipaddress
    try:
        return ipaddress.ip_address(h or "").is_global
    except ValueError:
        return False


def _run_webcache(ev, sha, whole, x) -> Result:
    hist, dls = x["history"], x["downloads"]
    r = Result("partial" if x["errors"] else "ok", f"WebCache: {x['history_total']} history entr(y/ies), {len(dls)} download(s), "
               f"{len(x['cookie_domains'])} cookie domain(s)", output={"counts": {"history": x["history_total"], "downloads": len(dls),
               "cookie_domains": len(x["cookie_domains"])}}, evidence_refs=[whole])
    hosts: dict = {}
    for h in hist:
        if h["host"]:
            hosts[h["host"]] = hosts.get(h["host"], 0) + 1
    top = sorted(hosts.items(), key=lambda kv: (-kv[1], kv[0]))[:20]
    r.observation(f"WebCache for profile(s) {', '.join(x['profiles']) or 'unknown'}: most visited hosts " + ", ".join(f"{k} ({n})" for k, n in top[:8]),
                  basis=[whole], data={"artifact": "webcache", "database": x["database"], "profiles": x["profiles"], "top_hosts": top,
                                       "containers": [{k: c.get(k) for k in ("id", "name", "kind", "entries")} for c in x["containers"]][:100],
                                       "cookie_domains": x["cookie_domains"][:100]})
    for d in dls:
        loc = [EvidenceRef(ev, sha, f"Container_{d['container']} entry {d['entry']}")]
        r.observation(f"Download recorded: {d['source_url'] or '(no URL found)'} -> {d['saved_to'] or '(no path found)'}"[:400], basis=loc,
                      data={"artifact": "webcache_download", "source_url": d["source_url"], "referrer": d["referrer"], "saved_to": d["saved_to"],
                            "mime": d["mime"], "accessed": d["accessed"], "ip": _web_host(d["source_url"]) if _public_ip(_web_host(d["source_url"])) else None})
        src_host = _web_host(d["source_url"])
        if d["saved_to"] and MF.is_executable(d["saved_to"]):
            uw = bool(USER_WRITABLE.search(d["saved_to"]))
            r.finding(f"Browser download of an executable or script: {d['saved_to'][:200]}", basis=loc, severity="medium", confidence=0.55,
                      detail=f"Downloaded from {d['source_url']} (record time {d['accessed']})" + (", saved in a user-writable folder" if uw else "")
                      + ". Initial access often starts with a downloaded program or script; so do ordinary software installs. Roles of the record's "
                      "strings are inferred from their shape (the layout is not publicly documented).",
                      data={"rule": "webcache_download_executable", "saved_to": d["saved_to"], "source_url": d["source_url"], "host": src_host})
        if _public_ip(src_host):
            r.finding(f"Browser download from a bare IP address: {src_host}", basis=loc, severity="medium", confidence=0.5,
                      detail=f"{d['source_url']} -> {d['saved_to']}. Payloads are often served from an IP address without a domain name; "
                             "some appliances and test servers are too.", data={"rule": "webcache_download_from_ip", "ip": src_host, "source_url": d["source_url"]})
    seen_ip, seen_share = set(), set()
    for h in hist:
        loc = [EvidenceRef(ev, sha, f"Container_{h['container']} url {h['url'][:200]}")]
        if _public_ip(h["host"]) and h["host"] not in seen_ip:
            seen_ip.add(h["host"])
            r.finding(f"Browser history: page on a bare public IP address {h['host']}", basis=loc, severity="low", confidence=0.35,
                      detail=f"{h['url']} visited by {h['user']} (last {h['accessed']}, count {h['access_count']}). Phishing and payload pages are often "
                             "served without a domain name; so are some device consoles.", data={"rule": "webcache_ip_url_visit", "ip": h["host"], "url": h["url"]})
    for h in hist + [{"host": _web_host(d["source_url"]), "url": d["source_url"], "container": d["container"], "user": None, "accessed": d["accessed"]} for d in dls]:
        if h["host"] and WEB_SHARING.search(h["host"]) and h["host"] not in seen_share:
            seen_share.add(h["host"])
            r.finding(f"Browser use of a file-sharing or paste service: {h['host']}", basis=[EvidenceRef(ev, sha, f"Container_{h['container']} url {(h['url'] or '')[:200]}")],
                      severity="low", confidence=0.4, detail=f"{h['url']} (record time {h['accessed']}). These services are used to stage tools and to "
                      "move data out; they are also used legitimately.", data={"rule": "webcache_file_sharing_site", "host": h["host"], "url": h["url"]})
    n, done = 0, set()
    for d in dls:
        try:
            r.timeline_event("win.web_download", f"download {d['source_url']} -> {d['saved_to']}"[:400], d["accessed"], ts_kind="iso",
                             basis=[EvidenceRef(ev, sha, f"Container_{d['container']} entry {d['entry']}")], source_field="iedownload AccessedTime (FILETIME)",
                             data={"source_url": d["source_url"], "saved_to": d["saved_to"]})
            n += 1
        except (ValidationError, TimestampError):
            pass
    for h in hist:
        if h["period"] or n >= WEB_MAX_EVENTS or (h["url"], h["accessed"]) in done:
            continue
        done.add((h["url"], h["accessed"]))
        try:
            r.timeline_event("win.web_visit", f"visited {h['url']}"[:400], h["accessed"], ts_kind="iso", basis=[EvidenceRef(ev, sha, f"Container_{h['container']} url {h['url'][:200]}")],
                             source_field="History AccessedTime (FILETIME, last visit)", data={"url": h["url"], "user": h["user"], "count": h["access_count"]})
            n += 1
        except (ValidationError, TimestampError):
            pass
    if n >= WEB_MAX_EVENTS:
        r.warnings.append(f"Timeline limited to {WEB_MAX_EVENTS} WebCache events (downloads first, then the most recent visits)")
    if x["history_total"] > len(hist):
        r.warnings.append(f"WebCache: {x['history_total']} history entries, the most recent {len(hist)} kept")
    if x["database"]["state"] != "clean_shutdown":
        r.warnings.append(f"The database state is {x['database']['state']}: changes still in its transaction logs (not applied) are missing")
    if x["truncated"]:
        r.warnings.append(f"More than {WC.MAX_ROWS} WebCache records: the remainder were not read")
    r.warnings.extend(f"WebCache: {e}" for e in x["errors"][:10])
    r.warnings.append("WebCache history keeps the last visit time and a count per URL, not every visit; URL query strings were removed; download roles "
                      "(source, referrer, saved path) are inferred from string shape; MSHist (daily/weekly) times can be local time and are not placed on the timeline")
    return r


def _web_host(u):
    return WC.host(u) if u else None


VBA_RISKY = ("shell", "process_creation", "download", "powershell", "api_declare", "obfuscation")


def _run_vba(ev, sha, whole, c) -> Result:
    projs = c["vba"]
    mods = [(p, m) for p in projs for m in p["modules"]]
    errors = [e for p in projs for e in p["errors"]]
    code = [(p, m) for p, m in mods if m["code_lines"] > 0]
    r = Result("partial" if errors else "ok", f"compound file ({c['kind']}) with {len(mods)} VBA module(s), {len(code)} with code",
               output={"counts": {"vba_modules": len(mods), "vba_modules_with_code": len(code)}}, evidence_refs=[whole])
    ips = sorted({i for _p, m in mods for i in m["ips"]})
    r.observation(f"VBA project(s) at {', '.join(p['path'] for p in projs)}: modules " + ", ".join(f"{m['name']} ({m['code_lines']} code line(s))" for _p, m in mods)[:500],
                  basis=[whole], data={"artifact": "vba_project", "kind": c["kind"], "ips": ips[:50],
                                       "modules": [{k: m[k] for k in ("name", "stream", "code_lines", "autoexec", "indicators")} for _p, m in mods][:100]})
    if code:
        r.finding(f"Legacy Office file ({c['kind']}) contains VBA macro code in {len(code)} module(s)", basis=[whole], severity="medium", confidence=0.9,
                  detail="Macro source was decompressed and read, never run. Legacy (.doc/.xls/.ppt) files with macros are a long-standing malware "
                         "delivery format; many business templates also carry macros.", data={"rule": "ole_vba_macros", "kind": c["kind"], "modules": len(code)})
    for p, m in code:
        loc = [EvidenceRef(ev, sha, f"{p['path']}/{m['stream']}")]
        risky = sorted(k for k in m["indicators"] if k in VBA_RISKY)
        if m["autoexec"]:
            r.finding(f"VBA module {m['name']} runs automatically ({', '.join(m['autoexec'])})", basis=loc, severity="high" if risky else "medium",
                      confidence=0.75 if risky else 0.6, detail="Auto-run procedures execute when the document is opened or closed if macros are allowed. "
                      + (f"The same module also uses: {', '.join(risky)}." if risky else "No risky call was matched in the same module."),
                      data={"rule": "ole_vba_autoexec", "module": m["name"], "procedures": m["autoexec"], "indicators": risky})
        if risky:
            r.finding(f"VBA module {m['name']} uses {', '.join(risky)}", basis=loc, severity="high" if {"shell", "process_creation", "download", "powershell"} & set(risky) else "medium",
                      confidence=0.6, detail="Matched in the decompressed source: " + "; ".join(f"{k}: {', '.join(m['indicators'][k])}" for k in risky)[:600]
                      + ". Source preview (redacted): " + m["preview"][:300], data={"rule": "ole_vba_suspicious_calls", "module": m["name"], "indicators": risky,
                                                                                   "ips": m["ips"]})
    for e in errors[:20]:
        r.warnings.append(e)
    r.warnings.append("VBA source was read; compiled p-code was not. A 'stomped' project (p-code that differs from its source) is not detected, "
                      "and the document's own text and embedded objects were not analysed")
    return r


WIN_IN = _obj({"evidence_id": _ID, "evidence_type": {"type": "string", "enum": ["evtx", "registry_hive", "windows_lnk", "windows_prefetch", "ntfs_mft", "ntfs_usnjrnl", "windows_recycle_bin", "windows_scheduled_task", "ole_compound_file", "windows_custom_destinations", "windows_powershell_history", "ese_database"]}}, ["evidence_id", "evidence_type"])
_RUN = {"evtx": run_evtx, "registry_hive": run_registry, "windows_lnk": run_lnk, "windows_prefetch": run_prefetch, "ntfs_mft": run_mft, "ntfs_usnjrnl": run_usn, "windows_recycle_bin": run_recycle, "windows_scheduled_task": run_task, "ole_compound_file": run_compound, "windows_custom_destinations": run_customdest, "windows_powershell_history": run_pshistory, "ese_database": run_ese}
_TOOL = {"evtx": "windows.evtx", "registry_hive": "windows.registry", "windows_lnk": "windows.lnk", "windows_prefetch": "windows.prefetch", "ntfs_mft": "windows.mft", "ntfs_usnjrnl": "windows.usnjrnl", "windows_recycle_bin": "windows.recyclebin", "windows_scheduled_task": "windows.schtask", "ole_compound_file": "windows.compound", "windows_custom_destinations": "windows.customdest", "windows_powershell_history": "windows.pshistory", "ese_database": "windows.ese"}


class WindowsArtifactsAgent(Agent):
    spec = AgentSpec("windows.artifacts.agent", "Windows Artifacts Agent", "1.0.0",
                     "Analyses Windows EVTX logs, registry hives (autoruns, Amcache, ShimCache), LNK shortcuts, Prefetch files and extracted $MFT and $UsnJrnl files with deterministic, hedged rules; read-only, nothing is executed.",
                     (CapabilitySpec("windows.artifacts.analyze", "Normalised observations, timeline and rule-based findings from one Windows artifact", WIN_IN, SUM_OUT, timeout_s=600),),
                     frozenset({f"tool.invoke:{t}" for t in _TOOL.values()} | {"tool.invoke:windows.sigma", "evidence.open_for_analysis"}))

    def __init__(self, tools: ToolRegistry) -> None:
        self._tools = tools

    def accepts(self, task: Task) -> None:
        t = _TOOL.get(task.inputs.get("evidence_type", ""))
        if t is None:
            raise TaskRejected("evidence_type is not a Windows artifact type", code="unsupported_input")
        st = self._tools.status(t)
        if st["status"] not in (AVAILABLE, DEGRADED):
            raise TaskRejected(f"{t} is {st['status']}: {st['detail']}", code="tool_unavailable")

    def run(self, ctx: ExecutionContext) -> Result:
        return _RUN[ctx.inputs["evidence_type"]](self, ctx)
