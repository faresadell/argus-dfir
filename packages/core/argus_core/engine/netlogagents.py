"""Network-log specialist: offline analysis of exported DNS, proxy, firewall and VPN logs (Zeek, BIND, Squid, netfilter, Cisco ASA, FortiGate,
OpenVPN). One in-process tool over the bounded analysis gate; deterministic rules only. Every finding cites the line numbers it rests on. Nothing is
resolved, looked up or contacted; addresses and names are compared as text."""
from __future__ import annotations

from typing import Any, Mapping

from ..errors import ValidationError
from .agents import Agent, AgentSpec, CapabilitySpec
from .builtin import _ID, _SHA, _actor, _guard, _in_case, _obj
from .contracts import ExecutionContext, Task, TaskRejected, ToolFailed
from .forensics import _ANY, _IN, SUM_OUT
from .parsers import netheur
from .parsers import netlogs as NL
from .results import EvidenceRef, Result
from .tools import AVAILABLE, DEGRADED, ToolRegistry, ToolSpec

MAX_LOG = 64 * 1024 * 1024
MAX_EVENTS_OUT = 100_000
MAX_TIMELINE = 500
OUT = _obj({"evidence_id": _ID, "evidence_sha256": _SHA, "input_truncated": {"type": "boolean"}, "log": _ANY},
           ["evidence_id", "evidence_sha256", "input_truncated", "log"])

VPN_SPRAY_USERS = 5        # distinct accounts failing from one address
VPN_BRUTE_FAILS = 10       # failures for one account from one address
VPN_SUCCESS_AFTER = 5      # failures from an address, then a success from it
VPN_SOURCES = 3            # distinct public addresses with successful logins for one account ...
VPN_SOURCES_WINDOW_S = 3600  # ... within this window
SCAN_PORTS = 20            # distinct destination ports on one host from one source (denied or failed)
SCAN_HOSTS = 20            # distinct destination hosts on one port from one source (denied or failed)
NXDOMAIN_COUNT = 50        # NXDOMAIN answers for one client ...
NXDOMAIN_NAMES = 30        # ... over at least this many distinct names
LARGE_OUT_BYTES = 100 * 1024 * 1024
ADMIN_PORTS = {22: "SSH", 23: "Telnet", 445: "SMB", 3389: "RDP", 5900: "VNC", 5985: "WinRM", 5986: "WinRM", 1433: "MSSQL", 3306: "MySQL", 5432: "PostgreSQL"}


def register_netlog_tools(tools: ToolRegistry, svc: Any) -> None:
    def netlog_tool(call, p: Mapping[str, Any]) -> Mapping[str, Any]:
        _in_case(svc, call, p["evidence_id"])
        r = svc._read_for_parse_as(_actor(call), p["evidence_id"], "network.logs", MAX_LOG)
        data = r["data"]
        if NL.detect(data[:4096]) is None:
            raise ToolFailed("content is not a recognised DNS, proxy, firewall or VPN log", code="unsupported_input")
        log = NL.parse(data)
        if not log["events"]:
            raise ToolFailed(f"no recognised log events ({log['lines']} line(s), {log['unrecognised_lines']} unrecognised)", code="unsupported_input")
        log["events_total"] = len(log["events"])
        log["events"] = log["events"][:MAX_EVENTS_OUT]
        return {"evidence_id": r["evidence_id"], "evidence_sha256": r["evidence_sha256"], "input_truncated": r["truncated"], "log": log}

    tools.register(ToolSpec("network.logs", "Network log parser", "1.0.0",
                            "Parses exported Zeek (dns/http/conn), BIND query, Squid access, netfilter, Cisco ASA, FortiGate and OpenVPN logs (<=64 MiB) by "
                            "CONTENT into one event shape. Offline only: nothing is resolved or contacted.", _IN, OUT, frozenset({"network.logs.analyze"}),
                            _guard(netlog_tool), permissions=frozenset({"evidence.open_for_analysis"}), evidence_params=("evidence_id",), timeout_s=240,
                            restrictions={"reads_content": True, "network": "none", "shell": False, "max_bytes": MAX_LOG}))


def _lines(lst, n=20):
    return sorted({e["record"] for e in lst})[:n]


def _span(lst):
    ts = sorted(e["time"] for e in lst if e["time"])
    return {"first_time": ts[0], "last_time": ts[-1]} if ts else {}


class NetworkLogAgent(Agent):
    spec = AgentSpec("network.logs.agent", "Network Log Agent", "1.0.0",
                     "Analyses exported DNS, proxy, firewall and VPN logs with deterministic, line-referenced rules: VPN password spray, brute force, "
                     "success after failures and logins from several addresses; port scans and sweeps; allowed inbound administration services; large "
                     "outbound transfers; periodic connections; DNS names that look like data carriers and NXDOMAIN bursts; web requests to bare IP "
                     "addresses.",
                     (CapabilitySpec("network.logs.analyze", "DNS, proxy, firewall and VPN log indicators", _IN, SUM_OUT, timeout_s=300),),
                     frozenset({"tool.invoke:network.logs", "evidence.open_for_analysis"}))

    def __init__(self, tools: ToolRegistry) -> None:
        self._tools = tools

    def accepts(self, task: Task) -> None:
        st = self._tools.status("network.logs")
        if st["status"] not in (AVAILABLE, DEGRADED):
            raise TaskRejected(f"network.logs is {st['status']}: {st['detail']}", code="tool_unavailable")

    def _at(self, lst):
        ls = _lines(lst)
        return [EvidenceRef(self._ev, self._sha, f"line {ls[0]}" if len(ls) == 1 else f"lines {', '.join(map(str, ls[:10]))}{' …' if len(ls) > 10 else ''}")]

    def run(self, ctx: ExecutionContext) -> Result:
        ev = ctx.inputs["evidence_id"]
        out = ctx.tools.invoke("network.logs", {"evidence_id": ev}).output
        log, sha = out["log"], out["evidence_sha256"]
        es = log["events"]
        self._ev, self._sha = ev, sha
        partial = out["input_truncated"] or log["truncated"] or log["events_total"] > len(es)
        cats: dict = {}
        for e in es:
            cats[e["category"]] = cats.get(e["category"], 0) + 1
        r = Result("partial" if partial else "ok", f"network log: {len(es)} event(s) from {', '.join(sorted(log['by_source']))}",
                   output={"counts": {"lines": log["lines"], "events": log["events_total"], "by_source": log["by_source"], "by_category": cats,
                                      "unrecognised_lines": log["unrecognised_lines"], "ignored_lines": log["ignored_lines"]}},
                   evidence_refs=[EvidenceRef(ev, sha)])
        r.observation(f"Network log: {log['events_total']} event(s) ({', '.join(f'{k} {v}' for k, v in sorted(cats.items()))})", basis=[EvidenceRef(ev, sha)],
                      data={"by_source": log["by_source"], "by_category": cats, **_span(es), "source_ips": len({e['src_ip'] for e in es if e['src_ip']}),
                            "destination_ips": len({e['dst_ip'] for e in es if e['dst_ip']})})
        vpn = [e for e in es if e["category"] == "vpn"]
        self._vpn(r, vpn)
        self._firewall(r, es)
        self._dns(r, [e for e in es if e["category"] == "dns"])
        self._proxy(r, [e for e in es if e["category"] == "proxy"])
        self._timeline(r, es)
        if log["unrecognised_lines"]:
            r.warnings.append(f"{log['unrecognised_lines']} line(s) matched no supported layout and were not interpreted")
        if log["ignored_lines"]:
            r.warnings.append(f"{log['ignored_lines']} line(s) were in a supported layout but carry a message type the rules do not use")
        nz = sum(1 for e in es if e["time_zone"] == "none")
        if nz:
            r.warnings.append(f"{nz} event time(s) carry no time zone (or, for BSD syslog, no year); they are not placed on the timeline")
        if partial:
            r.warnings.append("the log was larger than the analysis limit: results cover only the part read")
        r.warnings.append("Offline analysis of an export: traffic that was not logged (sampling, rule scope, other devices) cannot be seen")
        return r

    # ---- VPN ----------------------------------------------------------------------------------------------------------------------------
    def _vpn(self, r: Result, vs: list) -> None:
        fails = [e for e in vs if e["outcome"] == "failure"]
        by_ip: dict = {}
        for e in fails:
            if e["src_ip"]:
                by_ip.setdefault(e["src_ip"], []).append(e)
        for ip, lst in sorted(by_ip.items()):
            users = sorted({e["user"] for e in lst if e["user"]})
            if len(users) >= VPN_SPRAY_USERS:
                r.finding(f"VPN password spray pattern: {len(users)} accounts failed from {ip}", basis=self._at(lst), severity="high", confidence=0.8,
                          detail=f"{len(lst)} failed VPN logins against {len(users)} distinct accounts from one address. Shared egress (NAT, a corporate "
                                 "proxy) can produce the same pattern.",
                          data={"rule": "netlog_vpn_password_spray", "ip": ip, "accounts": users[:25], "failures": len(lst), "lines": _lines(lst), **_span(lst)})
            per: dict = {}
            for e in lst:
                per.setdefault(e["user"], []).append(e)
            for user, ul in sorted(per.items()):
                if user and len(ul) >= VPN_BRUTE_FAILS:
                    r.finding(f"Repeated failed VPN logins for {user} from {ip} ({len(ul)})", basis=self._at(ul), severity="medium", confidence=0.75,
                              detail="Many failures against one account from one address.",
                              data={"rule": "netlog_vpn_brute_force", "ip": ip, "account": user, "user": user, "failures": len(ul), "lines": _lines(ul), **_span(ul)})
        for ip, lst in sorted(by_ip.items()):
            if len(lst) < VPN_SUCCESS_AFTER:
                continue
            last = max((e["t"] for e in lst if e["t"] is not None), default=None)
            ok = [e for e in vs if e["src_ip"] == ip and e["outcome"] == "success" and last is not None and e["t"] is not None and e["t"] >= last]
            if ok:
                accts = sorted({e["user"] for e in ok if e["user"]})
                r.finding(f"Successful VPN login from {ip} after {len(lst)} failures from the same address", basis=self._at(lst[-5:] + ok[:5]),
                          severity="high", confidence=0.8,
                          detail=f"Account(s) that then logged in: {', '.join(accts[:10]) or '(not recorded)'}"
                                 + (f"; address(es) assigned: {', '.join(sorted({e['assigned_ip'] for e in ok if e['assigned_ip']})[:10])}" if any(e["assigned_ip"] for e in ok) else "")
                                 + ". Order is taken from the log's own times; "
                                 f"the threshold is {VPN_SUCCESS_AFTER} failures.",
                          data={"rule": "netlog_vpn_success_after_failures", "ip": ip, "failures": len(lst), "accounts": accts[:25],
                                "assigned_ips": sorted({e["assigned_ip"] for e in ok if e["assigned_ip"]})[:10], "lines": _lines(lst[-10:] + ok)})
        succ: dict = {}
        for e in vs:
            if e["outcome"] == "success" and e["user"] and e["t"] is not None and NL.is_public(e["src_ip"]):
                succ.setdefault(e["user"], []).append(e)
        for user, lst in sorted(succ.items()):
            lst.sort(key=lambda e: e["t"])
            hit = None
            for i, e in enumerate(lst):
                win = [x for x in lst[i:] if x["t"] - e["t"] <= VPN_SOURCES_WINDOW_S]
                if len({x["src_ip"] for x in win}) >= VPN_SOURCES:
                    hit = win
                    break
            if hit:
                ips = sorted({x["src_ip"] for x in hit})
                r.finding(f"VPN logins for {user} from {len(ips)} public addresses within an hour", basis=self._at(hit), severity="medium", confidence=0.5,
                          detail="Successful logins for one account from several public addresses in a short window can indicate shared or stolen "
                                 "credentials. Mobile networks and roaming users change address too; no location lookup was made.",
                          data={"rule": "netlog_vpn_multiple_sources", "account": user, "user": user, "ips": ips[:20], "lines": _lines(hit), **_span(hit)})

    # ---- firewall / connections ------------------------------------------------------------------------------------------------------------
    def _firewall(self, r: Result, es: list) -> None:
        conn = [e for e in es if e["category"] == "firewall" and e["src_ip"] and e["dst_ip"]]
        bad = [e for e in conn if e["action"] in ("deny", "failed") and e["dst_port"] is not None]
        vert: dict = {}
        horiz: dict = {}
        for e in bad:
            vert.setdefault((e["src_ip"], e["dst_ip"]), []).append(e)
            horiz.setdefault((e["src_ip"], e["dst_port"]), []).append(e)
        for (src, dst), lst in sorted(vert.items()):
            ports = sorted({e["dst_port"] for e in lst})
            if len(ports) >= SCAN_PORTS:
                r.finding(f"Port scan pattern: {src} probed {len(ports)} ports on {dst}", basis=self._at(lst), severity="medium", confidence=0.75,
                          detail="Denied or unanswered connection attempts to many ports of one host. Vulnerability scanners and monitoring produce "
                                 "the same pattern.", data={"rule": "netlog_port_scan", "src": src, "dst": dst, "ports": ports[:50], "attempts": len(lst),
                                                            "lines": _lines(lst), **_span(lst)})
        for (src, port), lst in sorted(horiz.items()):
            hosts = sorted({e["dst_ip"] for e in lst})
            if len(hosts) >= SCAN_HOSTS:
                r.finding(f"Host sweep pattern: {src} probed port {port} on {len(hosts)} hosts", basis=self._at(lst), severity="medium", confidence=0.75,
                          detail="Denied or unanswered connection attempts to one port across many hosts.",
                          data={"rule": "netlog_host_sweep", "src": src, "dport": port, "hosts": hosts[:50], "attempts": len(lst), "lines": _lines(lst), **_span(lst)})
        adm: dict = {}
        for e in conn:
            if e["action"] == "allow" and e["dst_port"] in ADMIN_PORTS and NL.is_public(e["src_ip"]) and not NL.is_public(e["dst_ip"]):
                adm.setdefault((e["dst_ip"], e["dst_port"]), []).append(e)
        for (dst, port), lst in sorted(adm.items())[:50]:
            srcs = sorted({e["src_ip"] for e in lst})
            r.finding(f"Inbound {ADMIN_PORTS[port]} from the internet allowed to {dst} ({len(srcs)} source address(es))", basis=self._at(lst), severity="medium",
                      confidence=0.8, detail=f"Allowed connections from public addresses to {ADMIN_PORTS[port]} (port {port}) on an internal address. "
                                             "Exposed administration services are a common initial access route; some deployments expose them deliberately.",
                      data={"rule": "netlog_inbound_admin_allowed", "dst": dst, "dport": port, "service": ADMIN_PORTS[port], "ips": srcs[:25],
                            "connections": len(lst), "lines": _lines(lst), **_span(lst)})
        vol: dict = {}
        for e in es:
            if e["bytes_out"] and e["src_ip"] and not NL.is_public(e["src_ip"]) and (NL.is_public(e["dst_ip"]) or (e["host"] and not e["dst_ip"])):
                vol.setdefault((e["src_ip"], e["dst_ip"] or e["host"]), []).append(e)
        for (src, dst), lst in sorted(vol.items()):
            total = sum(e["bytes_out"] for e in lst)
            if total >= LARGE_OUT_BYTES:
                r.finding(f"Large outbound transfer: {src} sent {total // (1024 * 1024)} MiB to {dst}", basis=self._at(lst), severity="medium", confidence=0.6,
                          detail="The bytes sent by an internal address to one external destination exceed "
                                 f"{LARGE_OUT_BYTES // (1024 * 1024)} MiB in this log. Backups, cloud sync and uploads produce the same volume.",
                          data={"rule": "netlog_large_outbound", "src": src, "dst": dst, "bytes_out": total, "connections": len(lst), "lines": _lines(lst),
                                **_span(lst)})
        flows = [{"proto": "tcp", "first_ts": e["t"], "src": e["src_ip"], "dst": e["dst_ip"] or e["host"], "dport": e["dst_port"] or (443 if e["category"] == "proxy" else 0),
                  "_e": e} for e in es if e["category"] in ("firewall", "proxy") and e["action"] == "allow" and e["t"] is not None and e["src_ip"]
                 and (e["dst_ip"] or e["host"]) and (e["proto"] in ("tcp", "") or e["category"] == "proxy")]
        idx: dict = {}
        for f in flows:
            idx.setdefault((f["src"], f["dst"], f["dport"]), []).append(f["_e"])
        for b in netheur.beacons(flows)[:20]:
            lst = idx.get((b["src"], b["dst"], b["dport"]), [])
            r.finding(f"Periodic connections from {b['src']} to {b['dst']}:{b['dport']} every ~{b['period_s']} s ({b['connections']})", basis=self._at(lst),
                      severity="medium", confidence=0.6,
                      detail="Regularly spaced connections can indicate command-and-control beaconing. Update checks, telemetry and monitoring poll on "
                             f"a schedule too (coefficient of variation {b['cv']}).",
                      data={"rule": "netlog_beaconing", "src": b["src"], "dst": b["dst"], "dport": b["dport"], "period_s": b["period_s"], "cv": b["cv"],
                            "connections": b["connections"], "lines": _lines(lst), **_span(lst)})

    # ---- DNS ----------------------------------------------------------------------------------------------------------------------------------
    def _dns(self, r: Result, ds: list) -> None:
        for c in netheur.dns_carriers([e["query"] for e in ds if e["query"]]):
            if c["parent"]:
                lst = [e for e in ds if e["query"].endswith("." + c["parent"]) and len(e["query"].split(".")[0]) >= 20]
            else:
                lst = [e for e in ds if e["query"] in c["sample"] or len(e["query"]) >= 100 or any(len(x) >= 50 for x in e["query"].split("."))]
            clients = sorted({e["src_ip"] for e in lst if e["src_ip"]})
            r.finding(f"DNS names that look like data carriers{' under ' + c['parent'] if c['parent'] else ''} ({c['distinct_queries']} distinct)",
                      basis=self._at(lst), severity="medium", confidence=0.6,
                      detail="Many long, distinct subdomains of one domain (or very long names) can carry data over DNS (tunnelling, exfiltration). CDNs "
                             "and security products also use long generated names. Samples: " + ", ".join(c["sample"]),
                      data={"rule": "netlog_dns_tunnel_pattern", "parent": c["parent"], "kind": c["kind"], "distinct_queries": c["distinct_queries"],
                            "ips": clients[:20], "sample": c["sample"], "lines": _lines(lst), **_span(lst)})
        nx: dict = {}
        for e in ds:
            if e["rcode"].upper() == "NXDOMAIN" and e["src_ip"]:
                nx.setdefault(e["src_ip"], []).append(e)
        for ip, lst in sorted(nx.items()):
            names = {e["query"] for e in lst}
            if len(lst) >= NXDOMAIN_COUNT and len(names) >= NXDOMAIN_NAMES:
                r.finding(f"NXDOMAIN burst from {ip}: {len(lst)} failed lookups for {len(names)} names", basis=self._at(lst), severity="medium", confidence=0.6,
                          detail="Many lookups of names that do not exist can indicate malware cycling through generated domains (DGA). Typos, broken "
                                 "search suffixes and misconfigured software do the same.",
                          data={"rule": "netlog_dns_nxdomain_burst", "ip": ip, "nxdomain": len(lst), "distinct_names": len(names), "sample": sorted(names)[:5],
                                "lines": _lines(lst), **_span(lst)})

    # ---- proxy ----------------------------------------------------------------------------------------------------------------------------------
    def _proxy(self, r: Result, ps: list) -> None:
        raw = [e for e in ps if e["host"] and NL._ip(e["host"]) and NL.is_public(e["host"]) and e["action"] != "deny"]
        if raw:
            hosts = sorted({e["host"] for e in raw})
            r.finding(f"Web requests to bare IP addresses ({len(raw)} request(s), {len(hosts)} address(es))", basis=self._at(raw), severity="low", confidence=0.6,
                      detail="Requests that name a public IP address instead of a host name bypass name-based filtering; malware downloads and command "
                             "channels use them. Some appliances and APIs are addressed this way legitimately. Addresses: " + ", ".join(hosts[:10]),
                      data={"rule": "netlog_proxy_ip_host", "ips": hosts[:25], "clients": sorted({e["src_ip"] for e in raw if e["src_ip"]})[:25],
                            "urls": sorted({e["url"] for e in raw if e["url"]})[:20], "lines": _lines(raw), **_span(raw)})

    def _timeline(self, r: Result, es: list) -> None:
        n = 0
        for e in es:
            if n >= MAX_TIMELINE:
                break
            if e["time"] is None or e["time_zone"] == "none":
                continue
            if e["category"] == "vpn":
                kind = "net.vpn_auth"
                desc = f"VPN login {e['outcome']} for {e['user'] or '?'} from {e['src_ip'] or '?'} ({e['source']})"
            elif e["category"] == "firewall" and e["action"] == "allow" and e["dst_port"] in ADMIN_PORTS and NL.is_public(e["src_ip"]) \
                    and not NL.is_public(e["dst_ip"]):
                kind = "net.inbound_admin"
                desc = f"inbound {ADMIN_PORTS[e['dst_port']]} {e['src_ip']} -> {e['dst_ip']}:{e['dst_port']} allowed ({e['source']})"
            else:
                continue
            try:
                r.timeline_event(kind, desc[:400], e["time"], ts_kind="iso", basis=self._at([e]), source_field=f"{e['source']}:line:{e['record']}",
                                 data={"source": e["source"], "outcome": e["outcome"], "action": e["action"], "user": e["user"], "ip": e["src_ip"],
                                       "src_ip": e["src_ip"], "dst_ip": e["dst_ip"], "dport": e["dst_port"], "assigned_ip": e["assigned_ip"], "detail": e["detail"]})
                n += 1
            except ValidationError:
                pass
