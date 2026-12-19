"""The Director: rule-based goal planning on top of the investigation planner. No model is consulted.

An examiner states a goal (a named template, or a short sentence that deterministic keyword rules map to one template). The Director then

  1. takes the full evidence-aware plan from `investigate.plan_investigation` (so every task is still capability-driven, conditional on the real
     classification output, and refused or marked unplanned when no agent or tool is usable),
  2. keeps only the capabilities the goal needs (integrity, description and classification always stay) and removes every task that depended on a
     removed one,
  3. applies the budgets: a task limit, a per-task time cap, an attempt cap and an optional limit on the worst-case serial run time. A plan that does not
     fit is REFUSED with the numbers; nothing is silently truncated,
  4. returns the request for the normal submission path (same validation, scope, grants and audit as any request) and a plan description that says
     which goal and which rule matched, what was left out and why, and the budget.

The Director never runs a tool, never approves anything and never turns a hypothesis into a finding: it only chooses which already-defined, already-audited
tasks to submit. `progress` summarises a recorded request for the examiner and reads nothing else."""
from __future__ import annotations

import re
from typing import Any, Mapping, Optional

from ..errors import ValidationError
from .agents import AgentRegistry
from .contracts import MAX_ATTEMPTS_HARD_CAP, MAX_TASK_TIMEOUT_HARD_CAP_S, MAX_TASKS_PER_REQUEST
from .investigate import plan_investigation
from .tools import ToolRegistry

BASE = ("evidence.verify_integrity", "evidence.describe", "evidence.classify")
DEFAULT_MAX_TASKS = 40
MAX_OBJECTIVE = 300

_DISK = ("disk.partitions.list", "graph.compute", "disk.partitions.discover", "disk.partition.entries.list", "filesystem.ext.inspect")
_PDF = ("pdf.triage", "graph.compute", "timeline.build", "document.metadata.analyze")

# goal id -> (title, what it is for, capabilities beyond BASE, keywords). `None` capabilities means every capability the planner offers.
GOALS: dict = {
    "full_triage": ("Full triage", "Every analysis that applies to the evidence, chosen by what each item turns out to be.", None,
                    ("triage", "everything", "full", "all of it", "overview")),
    "windows_triage": ("Windows triage", "Event logs with Sigma, registry, execution and persistence artefacts, plus static analysis of executables.",
                       ("windows.artifacts.analyze", "malware.static.analyze"),
                       ("windows", "evtx", "event log", "registry", "prefetch", "logon", "logged in", "login", "powershell", "ransomware", "persistence")),
    "linux_triage": ("Linux and macOS triage", "Authentication, shell history, cron and system artefacts.", ("linux.artifacts.analyze",),
                     ("linux", "macos", "ssh", "auth log", "cron", "bash", "shell history", "sudo")),
    "malware_triage": ("Malware triage (static only)", "Static analysis of executables: capa, FLOSS strings and YARA. Nothing is executed.",
                       ("malware.static.analyze",), ("malware", "executable", "binary", "exe", "dll", "yara", "capa", "suspicious file")),
    "network_review": ("Network review", "Packet captures and DNS, proxy, firewall and VPN logs.",
                       ("network.pcap.summarize", "network.pcap.dissect", "network.logs.analyze"),
                       ("network", "pcap", "traffic", "dns", "proxy", "firewall", "vpn", "beacon", "exfiltration", "c2")),
    "disk_overview": ("Disk overview", "Partition table and file listings of disk images, deleted-entry recovery where the tool allows.", _DISK,
                      ("disk", "image", "partition", "file system", "filesystem", "deleted", "mft")),
    "cloud_identity": ("Cloud and identity logs", "CloudTrail, Entra, Okta, Microsoft 365, GCP and Workspace audit exports.", ("cloud.audit.analyze",),
                       ("cloud", "aws", "azure", "entra", "okta", "m365", "office 365", "workspace", "gcp", "identity", "mfa", "sign-in")),
    "email_phishing": ("Email and phishing", "Message headers, authentication results, link and reply-to checks, plus attachment metadata.",
                       ("email.analyze", "document.metadata.analyze"), ("email", "phishing", "phish", "eml", "mailbox", "spoof", "attachment")),
    "document_review": ("Document review", "PDF structure and Office/image metadata, with a timeline of embedded timestamps.", _PDF,
                        ("document", "pdf", "office", "docx", "macro", "metadata")),
    "memory_review": ("Memory review", "Memory image banners and plugins through an operator-installed Volatility 3.", ("memory.analyze",),
                      ("memory", "ram", "volatility", "dump")),
    "browser_history": ("Browser history", "Visited pages, downloads and searches from browser databases.", ("browser.history.analyze",),
                        ("browser", "history", "chrome", "firefox", "downloads", "visited")),
}
DEFAULT_GOAL = "full_triage"
ARABIC_KEYWORDS = {
    "windows_triage": ("ويندوز", "الويندوز", "سجل الأحداث", "الريجستري", "تسجيل الدخول"),
    "linux_triage": ("لينكس", "لينوكس", "ماك", "سجل الأوامر"),
    "malware_triage": ("ملف مشبوه", "برمجيات خبيثة", "البرمجيات الخبيثة", "ملف تنفيذي"),
    "network_review": ("الشبكة", "شبكة", "الترافيك", "الحزم", "جدار الحماية"),
    "disk_overview": ("القرص", "الهارد", "الديسك", "الملفات المحذوفة", "نظام الملفات"),
    "cloud_identity": ("السحابة", "السحابية", "الهوية", "المصادقة المتعددة"),
    "email_phishing": ("البريد", "الإيميل", "الايميل", "التصيد", "تصيد", "المرفقات"),
    "document_review": ("مستند", "المستندات", "المستند", "البيانات الوصفية"),
    "memory_review": ("الرام", "الذاكرة", "صورة ذاكرة"),
    "browser_history": ("المتصفح", "التصفح", "التنزيلات", "كروم", "فايرفوكس"),
}


def goals() -> list:
    return [{"id": k, "title": v[0], "description": v[1], "capabilities": None if v[2] is None else sorted(set(v[2]))} for k, v in GOALS.items()]


def suggest_goal(objective: str) -> dict:
    """Deterministic keyword rules, no model. The goal with the most keyword hits wins; ties go to the first goal in the table above; nothing matched means
    the default (full triage), and the answer says so."""
    text = " " + re.sub(r"\s+", " ", (objective or "").lower()) + " "
    best, best_hits = None, []
    for gid, (_, _, _, kws) in GOALS.items():
        if gid == DEFAULT_GOAL:
            continue
        hits = [k for k in kws if re.search(r"(?<![a-z0-9])" + re.escape(k) + r"(?![a-z0-9])", text)]
        hits.extend(k for k in ARABIC_KEYWORDS.get(gid, ()) if re.search(r"(?<!\w)" + re.escape(k) + r"(?!\w)", text))
        if len(hits) > len(best_hits):
            best, best_hits = gid, hits
    if best is None:
        return {"goal": DEFAULT_GOAL, "matched": [], "rule": "no keyword matched; the default goal covers everything that applies"}
    return {"goal": best, "matched": best_hits, "rule": f"keywords matched: {', '.join(best_hits)}"}


def _budget(budget: Optional[Mapping[str, Any]]) -> dict:
    b = dict(budget or {})
    extra = set(b) - {"max_tasks", "max_task_timeout_s", "max_attempts", "max_total_runtime_s"}
    if extra:
        raise ValidationError("unknown budget fields: " + ", ".join(sorted(extra)))

    def num(name, lo, hi, default, integer=False):
        v = b.get(name, default)
        if v is None:
            return None
        if isinstance(v, bool) or not isinstance(v, (int, float)) or (integer and not isinstance(v, int)) or not lo <= v <= hi:
            raise ValidationError(f"budget {name} must be a number in [{lo}, {hi}]")
        return v
    return {"max_tasks": num("max_tasks", 1, MAX_TASKS_PER_REQUEST, DEFAULT_MAX_TASKS, True),
            "max_task_timeout_s": num("max_task_timeout_s", 1, MAX_TASK_TIMEOUT_HARD_CAP_S, None),
            "max_attempts": num("max_attempts", 1, MAX_ATTEMPTS_HARD_CAP, None, True),
            "max_total_runtime_s": num("max_total_runtime_s", 1, 7 * 24 * 3600, None)}


def direct(evidence_ids: list, *, agents: AgentRegistry, tools: ToolRegistry, goal: Optional[str] = None, objective: Optional[str] = None,
           budget: Optional[Mapping[str, Any]] = None, preserve_recovered: bool = False, team_review: bool = False) -> tuple:
    """(engine request dict, plan description). Raises ValidationError for an unknown goal, a bad budget or a plan that does not fit the budget."""
    if goal is not None and goal not in GOALS:
        raise ValidationError("unknown goal; known goals: " + ", ".join(GOALS))
    if objective is not None and (not isinstance(objective, str) or len(objective) > MAX_OBJECTIVE):
        raise ValidationError(f"objective must be a string of at most {MAX_OBJECTIVE} characters")
    if goal is None:
        pick = suggest_goal(objective or "")
    else:
        pick = {"goal": goal, "matched": [], "rule": "goal chosen by the examiner"}
    gid = pick["goal"]
    title, _, caps, _ = GOALS[gid]
    b = _budget(budget)
    request, full = plan_investigation(evidence_ids, agents=agents, tools=tools, preserve_recovered=preserve_recovered)
    tasks = request["tasks"]
    keep_caps = None if caps is None else set(caps) | set(BASE)
    removed: set = set()
    left_out: dict = {}
    if keep_caps is not None:
        for t in tasks:
            if t["capability"] not in keep_caps:
                removed.add(t["node"])
                left_out[t["capability"]] = left_out.get(t["capability"], 0) + 1
        changed = True
        while changed:                                        # a task whose dependency was removed cannot run, so it goes too
            changed = False
            for t in tasks:
                if t["node"] not in removed and any(d in removed for d in t.get("depends_on", [])):
                    removed.add(t["node"])
                    left_out[t["capability"]] = left_out.get(t["capability"], 0) + 1
                    changed = True
    kept = [t for t in tasks if t["node"] not in removed]
    if team_review:
        from .team import review_tasks
        kept.extend(review_tasks(kept))
    if len(kept) > b["max_tasks"]:
        raise ValidationError(f"the plan for goal '{gid}' needs {len(kept)} tasks but the budget allows {b['max_tasks']}: "
                              f"investigate fewer evidence items or raise max_tasks (at most {MAX_TASKS_PER_REQUEST})")
    worst = 0.0
    described: list = []
    for t in kept:
        specs = [a.spec.capability(t["capability"]) for a in agents.discover(t["capability"])]
        cap_t = min(MAX_TASK_TIMEOUT_HARD_CAP_S, max((c.timeout_s for c in specs if c), default=60.0))
        attempts = min(MAX_ATTEMPTS_HARD_CAP, max((c.max_attempts for c in specs if c), default=1))
        limit = min(cap_t, b["max_task_timeout_s"]) if b["max_task_timeout_s"] else cap_t
        if b["max_task_timeout_s"]:
            t["timeout_s"] = float(limit)
        if b["max_attempts"]:
            t["max_attempts"] = int(b["max_attempts"])
        worst += limit * min(attempts, b["max_attempts"] or attempts)
        described.append({"node": t["node"], "capability": t["capability"],
                          "why": "always runs: integrity and classification come first" if t["capability"] in BASE else f"needed by the goal '{title}'"})
    if b["max_total_runtime_s"] and worst > b["max_total_runtime_s"]:
        raise ValidationError(f"the worst-case serial run time of this plan is {int(worst)} s but the budget allows {int(b['max_total_runtime_s'])} s: "
                              "raise max_total_runtime_s, lower max_task_timeout_s or investigate less evidence")
    keep_nodes = {t["node"] for t in kept}
    items = [{**i, "planned_capabilities": [c for c in i["planned_capabilities"] if keep_caps is None or c in keep_caps]} for i in full["evidence"]]
    out_req = {"tasks": kept, "evidence_ids": list(evidence_ids)}
    plan = {"director": {"team_review": team_review, "rule_based": True, "ai_assisted": False, "goal": gid, "goal_title": title, "selection": pick,
                         "left_out": [{"capability": c, "tasks": n, "reason": f"not needed by the goal '{title}'"} for c, n in sorted(left_out.items())],
                         "budget": {**b, "worst_case_serial_seconds": int(worst), "tasks": len(kept)}},
            "tasks": described, "evidence": items, "unplanned": full["unplanned"], "task_count": len(kept), "fls_slots": full["fls_slots"],
            "note": full["note"] + "; the Director only selects among them and applies the budget"}
    assert {t["node"] for t in out_req["tasks"]} == keep_nodes
    return out_req, plan


def progress(request_view: Mapping[str, Any]) -> dict:
    """Summary of a recorded request (`Service.get_engine_request` output): counts per state, how far along it is, and what failed or was skipped.
    Not-applicable branches (condition not met) are skipped, not failures, and do not hold the request open."""
    tasks = list(request_view.get("tasks", []))
    counts: dict = {}
    for t in tasks:
        counts[t["state"]] = counts.get(t["state"], 0) + 1
    skipped = [t for t in tasks if t["state"] == "cancelled" and (t.get("error_code") or "") in ("condition_not_met", "dependency_skipped")]
    failed = [t for t in tasks if t["state"] in ("failed", "timed_out") or (t["state"] == "cancelled" and t not in skipped)]
    finished = counts.get("completed", 0) + len(skipped) + len(failed)
    total = len(tasks)
    return {"request_id": request_view.get("id"), "status": request_view.get("status"), "total": total, "counts": counts,
            "completed": counts.get("completed", 0), "skipped": [t["node"] for t in skipped],
            "failed": [{"node": t["node"], "state": t["state"], "code": t.get("error_code")} for t in failed],
            "percent": 100 if total == 0 else int(100 * finished / total)}
