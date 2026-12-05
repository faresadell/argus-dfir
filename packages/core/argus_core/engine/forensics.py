"""Specialists over bounded in-process parsers (no external binary): PCAP/PCAPNG summary and Linux auth-log analysis.
Tools read the stored evidence only through the service's analysis gate (requester re-check + fresh integrity verification + audit), bounded, read-only.
Agents turn parser output into observations, timeline events and (auth log only, deterministic rules over matched lines) evidence-linked findings."""
from __future__ import annotations

import re
from typing import Any, Mapping

from ..errors import ValidationError
from .agents import Agent, AgentSpec, CapabilitySpec
from .builtin import _ID, _SHA, _actor, _guard, _in_case, _obj
from .contracts import ExecutionContext, Task, TaskRejected, ToolFailed
from .parsers import authlog as AL
from .parsers import browser as BR
from .parsers import extfs as XF
from .parsers import pcap as PC
from .results import EvidenceRef, Result
from .tools import AVAILABLE, DEGRADED, ToolRegistry, ToolSpec

MAX_PCAP_BYTES = 32 * 1024 * 1024
MAX_LOG_BYTES = 8 * 1024 * 1024
MAX_DB_BYTES = 64 * 1024 * 1024
_IN = _obj({"evidence_id": _ID}, ["evidence_id"])
_ANY = {"type": "object", "additionalProperties": True}
PCAP_OUT = _obj({"evidence_id": _ID, "evidence_sha256": _SHA, "input_truncated": {"type": "boolean"}, "capture": _ANY}, ["evidence_id", "evidence_sha256", "input_truncated", "capture"])
AUTH_OUT = _obj({"evidence_id": _ID, "evidence_sha256": _SHA, "input_truncated": {"type": "boolean"}, "log": _ANY}, ["evidence_id", "evidence_sha256", "input_truncated", "log"])
BROWSER_OUT = _obj({"evidence_id": _ID, "evidence_sha256": _SHA, "input_truncated": {"type": "boolean"}, "history": _ANY}, ["evidence_id", "evidence_sha256", "input_truncated", "history"])
EXT_OUT = _obj({"evidence_id": _ID, "evidence_sha256": _SHA, "input_truncated": {"type": "boolean"}, "superblock": _ANY, "size_bytes": {"type": "integer"}},
               ["evidence_id", "evidence_sha256", "input_truncated", "superblock", "size_bytes"])
SUM_OUT = _obj({"counts": _ANY}, ["counts"])


def register_forensic_tools(tools: ToolRegistry, svc: Any) -> None:
    def pcap_tool(call, p: Mapping[str, Any]) -> Mapping[str, Any]:
        _in_case(svc, call, p["evidence_id"])
        r = svc._read_for_parse_as(_actor(call), p["evidence_id"], "pcap.summary", MAX_PCAP_BYTES)
        try:
            cap = PC.parse(r["data"])
        except ValueError as e:
            raise ToolFailed(str(e)[:200], code="unsupported_input")
        cap["flows"], cap["dns"] = cap["flows"][:200], cap["dns"][:500]
        return {"evidence_id": r["evidence_id"], "evidence_sha256": r["evidence_sha256"], "input_truncated": r["truncated"], "capture": cap}

    def auth_tool(call, p: Mapping[str, Any]) -> Mapping[str, Any]:
        _in_case(svc, call, p["evidence_id"])
        r = svc._read_for_parse_as(_actor(call), p["evidence_id"], "linux.auth.parse", MAX_LOG_BYTES)
        try:
            text = r["data"].decode("utf-8", "replace")
        except Exception:                                                   # pragma: no cover - decode with replace cannot fail
            raise ToolFailed("log is not decodable", code="unsupported_input")
        log = AL.parse(text)
        log["events"] = log["events"][:5000]
        return {"evidence_id": r["evidence_id"], "evidence_sha256": r["evidence_sha256"], "input_truncated": r["truncated"], "log": log}

    def browser_tool(call, p: Mapping[str, Any]) -> Mapping[str, Any]:
        _in_case(svc, call, p["evidence_id"])
        r = svc._read_for_parse_as(_actor(call), p["evidence_id"], "browser.history", MAX_DB_BYTES)
        if r["truncated"]:
            raise ToolFailed("database larger than the 64 MiB analysis limit: not analysed", code="input_too_large")
        try:
            h = BR.parse(r["data"])
        except ValueError as e:
            raise ToolFailed(str(e)[:200], code="unsupported_input")
        return {"evidence_id": r["evidence_id"], "evidence_sha256": r["evidence_sha256"], "input_truncated": False, "history": h}

    def ext_tool(call, p: Mapping[str, Any]) -> Mapping[str, Any]:
        _in_case(svc, call, p["evidence_id"])
        r = svc._read_for_parse_as(_actor(call), p["evidence_id"], "filesystem.ext_superblock", 4096)
        try:
            sbk = XF.parse(r["data"])
        except ValueError as e:
            raise ToolFailed(str(e)[:200], code="unsupported_input")
        return {"evidence_id": r["evidence_id"], "evidence_sha256": r["evidence_sha256"], "input_truncated": False, "superblock": sbk, "size_bytes": r["size_bytes"]}

    r = {"reads_content": True, "network": "none", "shell": False}
    tools.register(ToolSpec("pcap.summary", "PCAP/PCAPNG summary", "1.0.0",
                            "Offline libpcap/pcapng reader (<=32 MiB): capture metadata, TCP/UDP flows, DNS queries. No live capture, no payload reassembly.",
                            _IN, PCAP_OUT, frozenset({"network.pcap.summarize"}), _guard(pcap_tool), permissions=frozenset({"evidence.open_for_analysis"}),
                            evidence_params=("evidence_id",), timeout_s=120, restrictions={**r, "max_bytes": MAX_PCAP_BYTES}))
    tools.register(ToolSpec("linux.auth_log", "Linux auth log parser", "1.0.0",
                            "Parses sshd/sudo/useradd lines of a text auth log (<=8 MiB). Lines it cannot match are counted, not interpreted.",
                            _IN, AUTH_OUT, frozenset({"linux.auth.analyze"}), _guard(auth_tool), permissions=frozenset({"evidence.open_for_analysis"}),
                            evidence_params=("evidence_id",), timeout_s=120, restrictions={**r, "max_bytes": MAX_LOG_BYTES}))


    tools.register(ToolSpec("browser.history", "Browser history reader", "1.0.0",
                            "Reads Chromium/Firefox history and download tables of a SQLite database held in memory (<=64 MiB). Cookie, login and autofill tables are never read; "
                            "URL query strings and fragments are dropped.", _IN, BROWSER_OUT, frozenset({"browser.history.analyze"}), _guard(browser_tool),
                            permissions=frozenset({"evidence.open_for_analysis"}), evidence_params=("evidence_id",), timeout_s=120, restrictions={**r, "max_bytes": MAX_DB_BYTES}))


    tools.register(ToolSpec("filesystem.ext_superblock", "ext2/3/4 superblock reader", "1.0.0",
                            "Reads the first 4 KiB of an ext2/3/4 filesystem image and decodes its superblock (geometry, UUID, label, features, state, mkfs/mount/write times). "
                            "No file, directory or deleted-data access.", _IN, EXT_OUT, frozenset({"filesystem.ext.inspect"}), _guard(ext_tool),
                            permissions=frozenset({"evidence.open_for_analysis"}), evidence_params=("evidence_id",), timeout_s=30, restrictions={**r, "max_bytes": 4096}))


class _ToolAgent(Agent):
    tool = ""

    def __init__(self, tools: ToolRegistry) -> None:
        self._tools = tools

    def accepts(self, task: Task) -> None:
        st = self._tools.status(self.tool)
        if st["status"] not in (AVAILABLE, DEGRADED):
            raise TaskRejected(f"{self.tool} is {st['status']}: {st['detail']}", code="tool_unavailable")


class PcapAgent(_ToolAgent):
    tool = "pcap.summary"
    spec = AgentSpec("network.pcap.agent", "PCAP Agent", "1.0.0",
                     "Summarises a PCAP/PCAPNG capture offline: metadata, protocol counts, flows, DNS queries, capture time span. Does not decode TLS/HTTP payloads.",
                     (CapabilitySpec("network.pcap.summarize", "Capture metadata, flows and DNS queries from a PCAP", _IN, SUM_OUT, timeout_s=180),),
                     frozenset({"tool.invoke:pcap.summary", "evidence.open_for_analysis"}))

    def run(self, ctx: ExecutionContext) -> Result:
        ev = ctx.inputs["evidence_id"]
        out = ctx.tools.invoke("pcap.summary", {"evidence_id": ev}).output
        c = out["capture"]
        ref = EvidenceRef(ev, out["evidence_sha256"])
        partial = out["input_truncated"] or c["truncated"] or bool(c["errors"])
        counts = {"packets": c["packets"], "flows": len(c["flows"]), "dns_queries": len(c["dns"]), "undecoded": c["undecoded"]}
        r = Result("partial" if partial else "ok", f"{c['format']} capture: {c['packets']} packet(s), {len(c['flows'])} flow(s), {len(c['dns'])} DNS query(ies)",
                   output={"counts": counts}, evidence_refs=[ref])
        r.observation(f"{c['format']} capture, linktype {c['linktype']}, {c['packets']} packet(s)", basis=[ref],
                      data={"protocols": c["protocols"], "ts_resolution": c["ts_resolution"], "undecoded": c["undecoded"], "first_ts": c["first_ts"], "last_ts": c["last_ts"]})
        seen: set = set()
        for q in c["dns"]:
            if q["qname"] in seen or len(seen) >= 100:
                continue
            seen.add(q["qname"])
            r.observation(f"DNS query for {q['qname']} (type {q['qtype']}) from {q['src']}", basis=[ref], data={"qname": q["qname"], "src": q["src"], "server": q["server"], "ts": q["ts"]})
        from .parsers import netheur
        for b in netheur.beacons(c["flows"])[:10]:
            r.finding(f"Periodic connections: {b['src']} -> {b['dst']}:{b['dport']}, {b['connections']} connections about every {b['period_s']} s", basis=[ref], severity="medium", confidence=0.55,
                      detail=f"Start times are regularly spaced (coefficient of variation {b['cv']}). Regular polling is normal for many legitimate clients (updates, monitoring); this alone does not show command-and-control.",
                      data={"rule": "pcap_beaconing", **b})
        for dc in netheur.dns_carriers([q["qname"] for q in c["dns"]])[:5]:
            r.finding("DNS names that look like data carriers" + (f" under {dc['parent']}" if dc["parent"] else ""), basis=[ref], severity="medium", confidence=0.5,
                      detail=f"{dc['distinct_queries']} distinct query name(s) with unusually long labels (e.g. {dc['sample'][0]}). CDNs and security products also generate such names; the content was not decoded.",
                      data={"rule": "dns_long_labels", "kind": dc["kind"], "parent": dc["parent"], "distinct_queries": dc["distinct_queries"], "sample": dc["sample"]})
        for f in sorted(c["flows"], key=lambda x: -x["bytes"])[:25]:
            r.observation(f"{f['proto']} flow {f['src']}:{f['sport']} -> {f['dst']}:{f['dport']}, {f['packets']} packet(s), {f['bytes']} byte(s)", basis=[ref],
                          data={k: f[k] for k in ("proto", "src", "sport", "dst", "dport", "packets", "bytes", "first_ts", "last_ts")})
        seen_h: set = set()
        for h in c.get("http", [])[:200]:
            k = (h["host"], h["method"], h["path"])
            if k in seen_h:
                continue
            seen_h.add(k)
            r.observation(f"HTTP {h['method']} http://{h['host'] or h['dst']}{h['path']} from {h['src']}" + (" (query string omitted)" if h.get("had_query") else ""), basis=[ref],
                          data={"artifact": "http_request", "src": h["src"], "dst": h["dst"], "dport": h["dport"], "host": h["host"], "path": h["path"], "user_agent": h["user_agent"], "ts": h["ts"]})
            if re.search(r"\.(exe|dll|scr|msi|ps1|bat|vbs|hta|jar)$", h["path"], re.I):
                r.finding(f"Cleartext HTTP request for an executable-type file: {h['host'] or h['dst']}{h['path']}", basis=[EvidenceRef(ev, out["evidence_sha256"], "tcp payload")], severity="low",
                          confidence=0.4, detail="A request line for a file with an executable/script extension was seen in one packet. The response was not examined (no reassembly), so whether anything was delivered is unknown.",
                          data={"rule": "http_executable_request", "host": h["host"], "path": h["path"], "src": h["src"], "ts": h["ts"]})
        seen_s: set = set()
        for t in c.get("tls", [])[:200]:
            if t["sni"] and t["sni"] not in seen_s:
                seen_s.add(t["sni"])
                r.observation(f"TLS ClientHello with SNI {t['sni']} ({t['version']}) from {t['src']} to {t['dst']}:{t['dport']}", basis=[ref],
                              data={"artifact": "tls_sni", "sni": t["sni"], "version": t["version"], "src": t["src"], "dst": t["dst"], "ts": t["ts"]})
        for sc in c.get("syn_scan", [])[:10]:
            if sc["distinct_ports"] >= 20:
                r.finding(f"{sc['src']} sent connection attempts (SYN) to {sc['distinct_ports']} different ports on {sc['dst']}", basis=[ref], severity="medium", confidence=0.7,
                          detail="Many distinct destination ports probed with SYN-only packets in this capture is the pattern of a port scan (threshold 20 ports). Services that legitimately use many ports, and capture "
                                 "artefacts, can look similar; the packets were counted from headers only.",
                          data={"rule": "syn_port_scan", "src": sc["src"], "dst": sc["dst"], "distinct_ports": sc["distinct_ports"], "sample_ports": sc["sample_ports"]})
        for key, kind, what in (("first_ts", "pcap.first_packet", "first"), ("last_ts", "pcap.last_packet", "last")):
            if c[key] is not None:
                try:
                    r.timeline_event(kind, f"{what} packet timestamp in the capture", c[key], ts_kind="epoch_seconds", basis=[ref], source_field=f"capture:{what}_packet")
                except ValidationError:
                    r.observation(f"the {what} packet timestamp is outside the supported range; no timeline event was created", basis=[ref])
        for e in c["errors"]:
            r.warnings.append(f"capture parse: {e}")
        if out["input_truncated"] or c["truncated"]:
            r.warnings.append("the capture was larger than the analysis limit: results cover only the part read")
        if c["flows_truncated"]:
            r.warnings.append("flow table limit reached: flows listed are not complete")
        r.warnings.append("NOT examined: encrypted content, TCP reassembly (HTTP requests and TLS hellos are read only when they sit in a single packet), HTTP responses, non-IP traffic and tunnelled traffic")
        return r


class AuthLogAgent(_ToolAgent):
    tool = "linux.auth_log"
    spec = AgentSpec("linux.authlog.agent", "Linux Auth Log Agent", "1.0.0",
                     "Analyses a Linux auth/syslog text log: SSH failures and logins, sudo use, account creation; deterministic rules over matched lines only.",
                     (CapabilitySpec("linux.auth.analyze", "SSH/sudo/account activity and rule-based findings from an auth log", _IN, SUM_OUT, timeout_s=180),),
                     frozenset({"tool.invoke:linux.auth_log", "evidence.open_for_analysis"}))
    BRUTE_MIN = 5

    def run(self, ctx: ExecutionContext) -> Result:
        ev = ctx.inputs["evidence_id"]
        out = ctx.tools.invoke("linux.auth_log", {"evidence_id": ev}).output
        lg = out["log"]
        ref = EvidenceRef(ev, out["evidence_sha256"])
        evs = lg["events"]
        by_kind: dict = {}
        for e in evs:
            by_kind[e["kind"]] = by_kind.get(e["kind"], 0) + 1
        partial = out["input_truncated"] or lg["truncated"]
        r = Result("partial" if partial else "ok", f"{lg['lines']} line(s), {len(evs)} recognised auth event(s)", output={"counts": {"lines": lg["lines"], "events": len(evs), **by_kind}},
                   evidence_refs=[ref])
        r.observation(f"auth log: {lg['lines']} line(s), {len(evs)} recognised event(s)", basis=[ref], data={"by_kind": by_kind, "unmatched_lines": lg["unmatched_lines"],
                                                                                                           "rfc3339_lines": lg["rfc3339_lines"], "legacy_lines": lg["legacy_lines"]})
        # deterministic rules over the matched lines only
        fails: dict = {}
        for e in evs:
            if e["kind"] == "ssh_failed":
                fails.setdefault(e["ip"], []).append(e)
        for ip, lst in sorted(fails.items()):
            if len(lst) >= self.BRUTE_MIN:
                users = sorted({x["user"] for x in lst})
                r.finding(f"{len(lst)} failed SSH logins from {ip} (accounts: {', '.join(users[:5])}{'...' if len(users) > 5 else ''})",
                          basis=[EvidenceRef(ev, out["evidence_sha256"], f"lines {lst[0]['line']}-{lst[-1]['line']}")], severity="medium", confidence=0.9,
                          detail=f"Counted from {len(lst)} 'Failed ...' sshd lines of this log; the rule threshold is {self.BRUTE_MIN}. This states what the log shows, not intent.",
                          data={"rule": "ssh_failed_burst", "ip": ip, "count": len(lst), "accounts": users[:20], "first_line": lst[0]["line"], "last_line": lst[-1]["line"],
                                "first_ts": lst[0]["ts"], "last_ts": lst[-1]["ts"]})
        for e in evs:
            if e["kind"] == "ssh_accepted":
                prior = [x for x in fails.get(e["ip"], []) if x["line"] < e["line"]]
                if len(prior) >= self.BRUTE_MIN:
                    r.finding(f"Successful SSH login for '{e['user']}' from {e['ip']} after {len(prior)} failed attempts from the same address",
                              basis=[EvidenceRef(ev, out["evidence_sha256"], f"lines {prior[0]['line']}-{e['line']}")], severity="high", confidence=0.85,
                              detail="Order and addresses are taken from the log lines; the log does not show whether the same person made the attempts.",
                              data={"rule": "ssh_success_after_failures", "ip": e["ip"], "user": e["user"], "failures_before": len(prior), "login_line": e["line"], "login_ts": e["ts"],
                                    "method": e["method"]})
        for e in evs:
            if e["kind"] == "user_created":
                r.finding(f"Local account '{e['user']}' was created (useradd)", basis=[EvidenceRef(ev, out["evidence_sha256"], f"line {e['line']}")], severity="low",
                          confidence=0.95, detail="Whether the creation was authorised is not determinable from the log.", data={"rule": "user_created", "user": e["user"], "line": e["line"], "ts": e["ts"]})
        # timeline: only events whose timestamp carries a zone; the rest are counted, never guessed
        no_year = 0
        n = 0
        for e in evs:
            if e["kind"] not in ("ssh_accepted", "sudo", "user_created"):
                continue
            if e["ts_kind"] != "rfc3339":
                no_year += 1
                continue
            if n >= 200:
                break
            what = {"ssh_accepted": f"SSH login accepted for {e['user']} from {e.get('ip')}", "sudo": f"sudo by {e['user']} as {e.get('target_user')}",
                    "user_created": f"account {e['user']} created"}[e["kind"]]
            try:
                r.timeline_event(f"auth.{e['kind']}", what, e["ts"], ts_kind="iso", basis=[EvidenceRef(ev, out["evidence_sha256"], f"line {e['line']}")], source_field=f"log:line:{e['line']}",
                                 data={"ip": e.get("ip"), "user": e["user"], "line": e["line"]})
                n += 1
            except ValidationError:
                no_year += 1
        if no_year:
            r.observation(f"{no_year} auth event(s) have a timestamp without year or timezone; no timeline event was created for them", basis=[ref], data={"count": no_year})
        if any(e["kind"] == "sudo" for e in evs):
            r.warnings.append("sudo command lines may contain sensitive data; they are not copied into findings")
        if partial:
            r.warnings.append("the log was larger than the analysis limit: results cover only the part read")
        r.warnings.append(f"NOT examined: lines that did not match known sshd/sudo/useradd patterns ({lg['unmatched_lines']} unparsed line(s)); other auth mechanisms")
        return r


RISKY_EXT = (".exe", ".dll", ".scr", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jar", ".lnk", ".iso", ".hta")


class BrowserAgent(_ToolAgent):
    tool = "browser.history"
    spec = AgentSpec("browser.history.agent", "Browser History Agent", "1.0.0",
                     "Analyses Chromium/Firefox history databases: visits, top hosts, downloads. Credentials, cookies and URL query strings are never reported.",
                     (CapabilitySpec("browser.history.analyze", "Visit and download history of a browser profile database", _IN, SUM_OUT, timeout_s=180),),
                     frozenset({"tool.invoke:browser.history", "evidence.open_for_analysis"}))

    def run(self, ctx: ExecutionContext) -> Result:
        ev = ctx.inputs["evidence_id"]
        out = ctx.tools.invoke("browser.history", {"evidence_id": ev}).output
        h = out["history"]
        ref = EvidenceRef(ev, out["evidence_sha256"])
        if h["flavor"] == "unknown":
            r = Result("partial", "SQLite database is not a recognised browser history store", output={"counts": {"visits": 0, "downloads": 0}}, evidence_refs=[ref])
            r.observation("SQLite database without Chromium (urls/visits) or Firefox (moz_places/moz_historyvisits) history tables", basis=[ref], data={"tables": h["tables"]})
            r.warnings.append("NOT analysed: this SQLite database is not a recognised browser history store")
            return r
        r = Result("partial" if h["visits_truncated"] else "ok", f"{h['flavor']} history: {h['counts'].get('visits', 0)} visit(s), {len(h['downloads'])} download(s) read",
                   output={"counts": {"visits": len(h["visits"]), "downloads": len(h["downloads"]), **{f"total_{k}": v for k, v in h["counts"].items()}}}, evidence_refs=[ref])
        hosts: dict = {}
        for v in h["visits"]:
            hosts[v["host"]] = hosts.get(v["host"], 0) + 1
        r.observation(f"{h['flavor']} history database: {h['counts'].get('urls', 0)} URL(s), {h['counts'].get('visits', 0)} visit(s)", basis=[ref],
                      data={"flavor": h["flavor"], "counts": h["counts"], "invalid_timestamps": h["invalid_timestamps"]})
        for host, n in sorted(hosts.items(), key=lambda x: (-x[1], x[0]))[:20]:
            if host:
                r.observation(f"{n} recent visit(s) to {host}", basis=[ref], data={"host": host, "visits": n})
        times = sorted(v["when_utc"] for v in h["visits"] if v["when_utc"])
        for label, when in (("first", times[0] if times else None), ("last", times[-1] if times else None)):
            if when:
                r.timeline_event(f"browser.{label}_visit_read", f"{label} of the {len(times)} visit(s) read from the {h['flavor']} history", when, ts_kind="iso", basis=[ref],
                                 source_field=f"{h['flavor']}:visit_time")
        for d in h["downloads"]:
            name = d["target_path"].replace("\\", "/").rsplit("/", 1)[-1]
            if d["when_utc"]:
                r.timeline_event("browser.download", f"download recorded: {name}", d["when_utc"], ts_kind="iso", basis=[ref], source_field="chromium:downloads.start_time",
                                 data={"file": name, "source_host": d["source"]["host"]})
            if name.lower().endswith(RISKY_EXT):
                r.finding(f"Download of an executable or script-type file recorded: {name}", basis=[ref], severity="low", confidence=0.9,
                          detail="Based on the file extension in the browser's download record only; the file itself was not examined.",
                          data={"rule": "risky_download_extension", "file": name, "source_host": d["source"]["host"], "when_utc": d["when_utc"]})
            if isinstance(d.get("danger_type"), int) and d["danger_type"] not in (0,):
                r.finding(f"The browser flagged a download as dangerous (danger_type {d['danger_type']}): {name}", basis=[ref], severity="medium", confidence=0.8,
                          detail="danger_type is the browser's own classification at download time; its meaning follows Chromium's enumeration.",
                          data={"rule": "browser_flagged_download", "file": name, "danger_type": d["danger_type"], "source_host": d["source"]["host"]})
        if h["invalid_timestamps"]:
            r.warnings.append(f"{h['invalid_timestamps']} timestamp(s) were outside 1990-2100 or not integers and were not converted")
        if h["visits_truncated"]:
            r.warnings.append(f"only the {len(h['visits'])} most recent visits were read; older history is not covered")
        r.warnings.append("NOT examined: cookies, saved logins, autofill, sessions, cache and extensions; URL query strings are dropped by design")
        return r


class ExtFsAgent(_ToolAgent):
    tool = "filesystem.ext_superblock"
    spec = AgentSpec("filesystem.ext.agent", "ext Filesystem Agent", "1.0.0",
                     "Identifies and describes an ext2/3/4 filesystem image from its superblock: geometry, UUID, label, features, state and recorded mkfs/mount/write times.",
                     (CapabilitySpec("filesystem.ext.inspect", "Superblock metadata of an ext2/3/4 filesystem image", _IN, SUM_OUT, timeout_s=60),),
                     frozenset({"tool.invoke:filesystem.ext_superblock", "tool.invoke:disk.recover_deleted", "tool.invoke:disk.preserve_deleted", "evidence.open_for_analysis", "evidence.ingest"}))

    def run(self, ctx: ExecutionContext) -> Result:
        ev = ctx.inputs["evidence_id"]
        out = ctx.tools.invoke("filesystem.ext_superblock", {"evidence_id": ev}).output
        sb = out["superblock"]
        ref = EvidenceRef(ev, out["evidence_sha256"], "superblock @1024")
        r = Result("ok", f"{sb['fs_type_guess']} filesystem, {sb['block_count_bytes']} bytes, label '{sb['label']}'", output={"counts": {"features": len(sb["features"]), "inodes": sb["inodes"]}},
                   evidence_refs=[EvidenceRef(ev, out["evidence_sha256"])])
        r.observation(f"{sb['fs_type_guess']} superblock: block size {sb['block_size']}, {sb['blocks']} block(s), {sb['inodes']} inode(s), UUID {sb['uuid']}, label '{sb['label']}'",
                      basis=[ref], data={k: sb[k] for k in ("fs_type_guess", "block_size", "blocks", "inodes", "uuid", "label", "features", "state", "mount_count")})
        if out["size_bytes"] < sb["block_count_bytes"]:
            r.warnings.append(f"the evidence is {out['size_bytes']} bytes but the superblock describes {sb['block_count_bytes']}: the image appears truncated")
            r.status = "partial"
        if not sb["state"]["clean"] or sb["needs_recovery"] or sb["state"]["errors_detected"]:
            r.finding("The filesystem was not cleanly unmounted or recorded errors", basis=[ref], severity="info", confidence=0.95,
                      detail="State flags in the superblock: clean=%s, errors_detected=%s, needs_recovery=%s. This says nothing about why." % (sb["state"]["clean"], sb["state"]["errors_detected"], sb["needs_recovery"]),
                      data={"rule": "ext_unclean_state", **sb["state"], "needs_recovery": sb["needs_recovery"]})
        for key, kind in (("mkfs", "fs.created"), ("last_mount", "fs.last_mount"), ("last_write", "fs.last_write")):
            if sb["times"][key]:
                r.timeline_event(kind, f"ext superblock {key.replace('_', ' ')} time", sb["times"][key], ts_kind="iso", basis=[ref], source_field=f"ext_superblock:{key}")
        rs = self._tools.status("disk.recover_deleted") if self._tools.get("disk.recover_deleted") is not None else {"status": "unavailable", "detail": "not registered"}
        if rs["status"] == AVAILABLE:
            try:
                from .recovery import add_recovery_findings
                add_recovery_findings(r, ctx.tools.invoke("disk.preserve_deleted" if "disk.preserve_deleted" in ctx.task.grant.tools else "disk.recover_deleted", {"evidence_id": ev}).output, ev)
            except ToolFailed as e:                                         # a partitioned image etc.: reported, never hidden
                r.warnings.append(f"deleted-file content triage not performed: {e}")
        else:
            r.warnings.append(f"deleted-file content triage not performed: {rs['detail']}")
        r.warnings.append("NOT examined: live files, directories, journal contents; superblock times are filesystem-recorded and may be altered or unset")
        return r
