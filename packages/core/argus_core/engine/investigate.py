"""Single-request investigation planner: evidence items in, ONE validated engine request (a task DAG) out.

Pure (no I/O). The type of each item is not known until it has been classified, so the plan contains every applicable branch behind CONDITIONS on the
classification task's real output; a branch that does not apply is SKIPPED by the engine (`condition_not_met`, never run, never counted as success) and
its dependents with it. What is planned is capability-driven: a capability no registered agent declares, or whose agent/tool is unavailable right now, is
left out and reported in `unplanned` with the reason (the plan never pretends a step will run). Nothing here names an agent class or hard-codes a result.

Per evidence item E:  verify -> classify -> { pdf.triage -> graph -> timeline }                (type pdf)
                                          -> { mmls -> graph -> discover -> fls x SLOTS }    (type disk_image)
    describe (independent). `classify` runs only if the integrity check matched; fls slot k runs only if the discovery output really holds partition k."""
from __future__ import annotations

from typing import Any, Mapping, Optional

from ..errors import ValidationError
from .agents import AgentRegistry
from .tools import ToolRegistry
from .tools import AVAILABLE, DEGRADED

MAX_EVIDENCE = 3                       # up to 25 tasks per item (tshark/memory only while usable); plan_investigation refuses explicitly when the total would exceed MAX_TASKS_PER_REQUEST (78)
FLS_SLOTS = 4                          # partitions listed per disk image; more partitions are reported, not silently dropped (see `output.count`)
# type -> (capability, tool, node suffix): single-task specialists on in-process parsers; planned only when agent and tool are usable now
SIMPLE_BRANCHES = (("pcap", "network.pcap.summarize", "pcap.summary", "pcap"), ("sqlite_db", "browser.history.analyze", "browser.history", "browser"),
                   ("filesystem_image", "filesystem.ext.inspect", "filesystem.ext_superblock", "extfs"),
                   ("executable", "malware.static.analyze", "executable.static", "malware"),
                   ("pcap", "network.pcap.dissect", "tshark.dissect", "tshark"),
                   ("memory_image", "memory.analyze", "volatility.banners", "memory"))
EXTRA_TOOLS = {"executable.static": ["yara.scan", "capa.analyze", "floss.strings"], "filesystem.ext_superblock": ["disk.recover_deleted"]}      # optional companions of a specialist's main tool; the agent reports when one is not available
OPEN = ["analysis.run", "evidence.open_for_analysis"]


def _task(node, cap, ev, tools, perms, **kw):
    t = {"node": node, "capability": cap, "inputs": {"evidence_id": ev}, "tools": list(tools), "permissions": list(perms)}
    t.update(kw)
    return t


def _usable(agents: AgentRegistry, tools: ToolRegistry, cap: str, tool: str) -> Optional[str]:
    """None when the capability can be planned now; otherwise the reason it cannot."""
    if not agents.discover(cap):
        return f"no registered agent declares {cap}"
    if agents.select(cap) is None:
        return f"no available agent for {cap}"
    if tools.get(tool) is None:
        return f"tool {tool} is not registered"
    st = tools.status(tool)
    if st["status"] not in (AVAILABLE, DEGRADED):
        return f"tool {tool} is {st['status']}: {st['detail']}"
    return None


def plan_investigation(evidence_ids: list, *, agents: AgentRegistry, tools: ToolRegistry, preserve_recovered: bool = False) -> tuple:
    """(engine request dict, plan description). Raises ValidationError for a bad evidence list or when not even integrity/classification can be planned."""
    if not isinstance(evidence_ids, list) or not 1 <= len(evidence_ids) <= MAX_EVIDENCE or len(set(evidence_ids)) != len(evidence_ids):
        raise ValidationError(f"evidence_ids must be 1..{MAX_EVIDENCE} distinct evidence ids")
    for e in evidence_ids:
        if not isinstance(e, str) or not 1 <= len(e) <= 128:
            raise ValidationError("evidence ids must be non-empty strings")
    base = {c: _usable(agents, tools, c, t) for c, t in (("evidence.verify_integrity", "evidence.verify"), ("evidence.describe", "evidence.describe"),
                                                         ("evidence.classify", "evidence.classify"))}
    for need in ("evidence.verify_integrity", "evidence.classify"):
        if base[need]:
            raise ValidationError(f"an investigation cannot be planned: {base[need]}")
    branch = {"pdf.triage": _usable(agents, tools, "pdf.triage", "analysis.qpdf")}
    tl_why = next((f"{c}: {w}" for c, t in (("graph.compute", "graph.compute"), ("timeline.build", "graph.timestamps")) for w in [_usable(agents, tools, c, t)] if w), None)
    chain = (("disk.partitions.list", "analysis.sleuthkit_mmls"), ("graph.compute", "graph.compute"), ("disk.partitions.discover", "graph.partitions"),
             ("disk.partition.entries.list", "analysis.sleuthkit_fls_partition"))
    disk_why = next((f"{c}: {w}" for c, t in chain for w in [_usable(agents, tools, c, t)] if w), None)
    tasks: list = []
    unplanned: list = []
    items: list = []
    for i, ev in enumerate(evidence_ids):
        p = f"e{i}"
        planned = ["evidence.verify_integrity", "evidence.classify"]
        tasks.append(_task(f"{p}.verify", "evidence.verify_integrity", ev, ["evidence.verify"], ["evidence.verify"]))
        if base["evidence.describe"] is None:
            tasks.append(_task(f"{p}.describe", "evidence.describe", ev, ["evidence.describe"], ["case.read"]))
            planned.append("evidence.describe")
        tasks.append(_task(f"{p}.classify", "evidence.classify", ev, ["evidence.classify"], ["evidence.open_for_analysis"], depends_on=[f"{p}.verify"],
                           condition={"node": f"{p}.verify", "path": "/output/result", "equals": "match"}))
        is_type = lambda t: {"node": f"{p}.classify", "path": "/output/evidence_type", "equals": t}   # noqa: E731
        if branch["pdf.triage"] is None:
            tasks.append(_task(f"{p}.pdf", "pdf.triage", ev, ["analysis.qpdf"], OPEN, depends_on=[f"{p}.classify"], condition=is_type("pdf")))
            planned.append("pdf.triage")
            if tl_why is None:
                tasks.append(_task(f"{p}.pdfgraph", "graph.compute", ev, ["graph.compute"], ["graph.request"], depends_on=[f"{p}.pdf"]))
                tasks.append(_task(f"{p}.timeline", "timeline.build", ev, ["graph.timestamps"], ["graph.read"], depends_on=[f"{p}.pdfgraph"]))
                planned += ["graph.compute", "timeline.build"]
            elif i == 0:
                unplanned.append({"capability": "timeline.build", "reason": tl_why})
        elif i == 0:
            unplanned.append({"capability": "pdf.triage", "reason": branch["pdf.triage"]})
        for etype, cap, tool, suffix in SIMPLE_BRANCHES:
            why = _usable(agents, tools, cap, tool)
            if why is None:
                granted = [tool] + EXTRA_TOOLS.get(tool, [])
                granted = [t for t in granted if t == tool or tools.status(t)["status"] in ("available", "degraded")]      # an optional tool is granted only while it is usable now
                tasks.append(_task(f"{p}.{suffix}", cap, ev, granted, OPEN, depends_on=[f"{p}.classify"], condition=is_type(etype)))
                planned.append(cap)
            elif i == 0:
                unplanned.append({"capability": cap, "reason": why})
        win_why = _usable(agents, tools, "windows.artifacts.analyze", "windows.evtx")           # ONE task per item for EVTX/registry/LNK/prefetch: keeps the request within its task limit
        if win_why is None:
            win_tools = ["windows.evtx", "windows.registry", "windows.lnk", "windows.prefetch", "windows.mft", "windows.usnjrnl", "windows.recyclebin", "windows.schtask", "windows.compound", "windows.customdest", "windows.pshistory", "windows.ese"] + [t for t in ("windows.sigma",) if tools.get(t) is not None and tools.status(t)["status"] in ("available", "degraded")]
            tasks.append(_task(f"{p}.windows", "windows.artifacts.analyze", ev, win_tools, OPEN, depends_on=[f"{p}.classify"],
                               input_refs={"evidence_type": {"node": f"{p}.classify", "path": "/output/evidence_type"}},
                               condition={"node": f"{p}.classify", "path": "/output/family", "equals": "windows_artifact"}))
            planned.append("windows.artifacts.analyze")
        elif i == 0:
            unplanned.append({"capability": "windows.artifacts.analyze", "reason": win_why})
        lx_why = _usable(agents, tools, "linux.artifacts.analyze", "linux.artifacts")           # ONE task per item for auth log / passwd / crontab / shell history (family == linux_artifact)
        if lx_why is None:
            lx_tools = ["linux.artifacts"] + [t for t in ("linux.auth_log",) if tools.get(t) is not None and tools.status(t)["status"] in ("available", "degraded")]
            tasks.append(_task(f"{p}.authlog", "linux.artifacts.analyze", ev, lx_tools, OPEN, depends_on=[f"{p}.classify"],
                               condition={"node": f"{p}.classify", "path": "/output/family", "equals": "linux_artifact"}))
            planned.append("linux.artifacts.analyze")
        elif i == 0:
            unplanned.append({"capability": "linux.artifacts.analyze", "reason": lx_why})
        cl_why = _usable(agents, tools, "cloud.audit.analyze", "cloud.audit_log")             # ONE task per item for exported cloud/SaaS/identity audit logs (family == cloud_log)
        if cl_why is None:
            tasks.append(_task(f"{p}.cloud", "cloud.audit.analyze", ev, ["cloud.audit_log"], OPEN, depends_on=[f"{p}.classify"],
                               condition={"node": f"{p}.classify", "path": "/output/family", "equals": "cloud_log"}))
            planned.append("cloud.audit.analyze")
        elif i == 0:
            unplanned.append({"capability": "cloud.audit.analyze", "reason": cl_why})
        for cap, tool, suffix, fam in (("email.analyze", "email.messages", "email", "email"),                # ONE task per item for .eml/mbox (family == email)
                                       ("network.logs.analyze", "network.logs", "netlog", "network_log")):  # and for DNS/proxy/firewall/VPN logs (family == network_log)
            why = _usable(agents, tools, cap, tool)
            if why is None:
                tasks.append(_task(f"{p}.{suffix}", cap, ev, [tool], OPEN, depends_on=[f"{p}.classify"],
                                   condition={"node": f"{p}.classify", "path": "/output/family", "equals": fam}))
                planned.append(cap)
            elif i == 0:
                unplanned.append({"capability": cap, "reason": why})
        doc_why = _usable(agents, tools, "document.metadata.analyze", "document.metadata")      # ONE task per item for PDF/OOXML/JPEG metadata (family == document)
        if doc_why is None:
            tasks.append(_task(f"{p}.docmeta", "document.metadata.analyze", ev, ["document.metadata"], OPEN, depends_on=[f"{p}.classify"],
                               condition={"node": f"{p}.classify", "path": "/output/family", "equals": "document"}))
            planned.append("document.metadata.analyze")
        elif i == 0:
            unplanned.append({"capability": "document.metadata.analyze", "reason": doc_why})
        if disk_why is None:
            tasks.append(_task(f"{p}.mmls", "disk.partitions.list", ev, ["analysis.sleuthkit_mmls"], OPEN, depends_on=[f"{p}.classify"],
                               condition=is_type("disk_image")))
            tasks.append(_task(f"{p}.graph", "graph.compute", ev, ["graph.compute"], ["graph.request"], depends_on=[f"{p}.mmls"]))
            tasks.append(_task(f"{p}.partitions", "disk.partitions.discover", ev, ["graph.partitions"], ["graph.read"], depends_on=[f"{p}.graph"],
                               input_refs={"graph_run_id": {"node": f"{p}.graph", "path": "/output/run_id"}}))
            for k in range(FLS_SLOTS):
                ref = {"node": f"{p}.partitions", "path": f"/output/partitions/{k}/artifact_id"}
                rec = ["disk.recover_deleted"] if tools.get("disk.recover_deleted") is not None and tools.status("disk.recover_deleted")["status"] in ("available", "degraded") else []
                tasks.append(_task(f"{p}.fls{k}", "disk.partition.entries.list", ev, ["analysis.sleuthkit_fls_partition", *rec], OPEN,
                                   depends_on=[f"{p}.partitions"], input_refs={"partition_artifact_id": ref, "partition_start_sector": {"node": f"{p}.partitions", "path": f"/output/partitions/{k}/start_sector"}},
                                   condition={"node": f"{p}.partitions", "path": f"/output/partitions/{k}/artifact_id", "exists": True}))
            planned += [c for c, _ in chain]
        elif i == 0:
            unplanned.append({"capability": "disk.partition pipeline", "reason": disk_why})
        items.append({"evidence_id": ev, "node_prefix": p, "planned_capabilities": planned})
    if base["evidence.describe"]:
        unplanned.append({"capability": "evidence.describe", "reason": base["evidence.describe"]})
    if preserve_recovered:                                   # explicit opt-in: recovered deleted-file content becomes NEW derived evidence (needs evidence.ingest, re-checked at run time)
        swapped = 0
        for t in tasks:
            if "disk.recover_deleted" in t["tools"] and tools.get("disk.preserve_deleted") is not None and tools.status("disk.preserve_deleted")["status"] in ("available", "degraded"):
                t["tools"] = [x if x != "disk.recover_deleted" else "disk.preserve_deleted" for x in t["tools"]]
                t["permissions"] = list(t["permissions"]) + ["evidence.ingest"]
                swapped += 1
        if not swapped:
            unplanned.append({"capability": "deleted-file preservation", "reason": "no task can recover deleted-file content here (The Sleuth Kit fls/icat unavailable or no filesystem/partition evidence): nothing will be preserved"})
    from .contracts import MAX_TASKS_PER_REQUEST
    if len(tasks) > MAX_TASKS_PER_REQUEST:                   # explicit, never a silent truncation: with every optional tool enabled one item needs more tasks than 3 items allow
        per = len(tasks) // len(evidence_ids)
        raise ValidationError(f"this plan needs {len(tasks)} tasks ({per} per evidence item with the tools enabled here) but a request may hold {MAX_TASKS_PER_REQUEST}: "
                              f"investigate at most {MAX_TASKS_PER_REQUEST // per} evidence item(s) per request")
    request = {"tasks": tasks, "evidence_ids": list(evidence_ids)}
    return request, {"evidence": items, "unplanned": unplanned, "task_count": len(tasks), "fls_slots": FLS_SLOTS,
                     "note": "branches are conditional on the evidence type found by evidence.classify; inapplicable branches are skipped by the engine, not run"}
