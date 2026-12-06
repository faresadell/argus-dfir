"""Incident response: incidents, playbooks, response tasks, two-person approval, timeline and report. Pure domain logic; storage is in
repository_incident.py and authorization in service_incident.py.

Rules this module enforces
  * An incident belongs to exactly one case: it inherits the case's membership, evidence and audit trail. Nothing here reads evidence.
  * Everything is append-only. The current state of an incident or a task is derived from its event history, and the history stays visible.
  * Status follows the response lifecycle. The order is not forced, but `closed` needs a post-incident review (at least one lesson) and
    every task finished or skipped.
  * A task whose playbook step `requires_approval` (an action that changes customer systems) cannot be completed until a DIFFERENT case
    member has approved it. The requester never approves their own action, and a rejection blocks the task. ARGUS does not execute these
    actions in this module: it records the decision, who approved it, and who executed and verified it. Execution through an enrolled
    endpoint agent is a separate, equally gated path (endpoints).
  * Playbook text is recommendation and guidance, labelled as such. It is never a finding.
"""
from __future__ import annotations

import hashlib
import html
import json
import re
from pathlib import Path
from typing import Any, Iterable, Mapping, Optional

from .errors import ValidationError

CATEGORIES = ("ransomware", "account_compromise", "malware", "phishing", "data_exfiltration", "network_intrusion", "insider", "dos", "hunt",
              "other")
STATUSES = ("new", "triage", "investigating", "containing", "eradicating", "recovering", "post_incident", "closed")
SEVERITIES = ("low", "medium", "high", "critical")
PRIORITIES = ("p1", "p2", "p3", "p4")
PHASES = ("triage", "investigate", "contain", "eradicate", "recover", "post_incident")
STEP_KINDS = ("collect", "investigate", "hunt", "contain", "eradicate", "recover", "review")
TASK_STATUSES = ("open", "in_progress", "done", "skipped", "blocked")
TASK_EVENTS = ("status", "note", "link", "approval_requested", "approved", "rejected", "executed", "verified")
LESSON_KINDS = ("lesson", "followup")
LINK_KINDS = ("evidence", "engine_request", "finding", "hunt")
ACTION_RE = re.compile(r"^(recommend|endpoint|account|network|recovery|containment)\.[a-z_]{2,40}$")
ID_RE = re.compile(r"^[a-z][a-z0-9_-]{1,63}$")
VERSION_RE = re.compile(r"^\d+\.\d+\.\d+$")

PLAYBOOK_DIR = Path(__file__).resolve().parents[3] / "deploy" / "playbooks"
MAX_TEXT = 4000


def text(v: Any, what: str, *, max_len: int = MAX_TEXT, required: bool = True) -> str:
    if v is None and not required:
        return ""
    if not isinstance(v, str) or (required and not v.strip()):
        raise ValidationError(f"{what} is required")
    if len(v) > max_len:
        raise ValidationError(f"{what} is longer than {max_len} characters")
    return v.strip()


def choice(v: Any, allowed: Iterable[str], what: str) -> str:
    allowed = tuple(allowed)
    if v not in allowed:
        raise ValidationError(f"{what} must be one of {', '.join(allowed)}")
    return v


# ---- playbooks ---------------------------------------------------------------------------------------------------------------------
def validate_playbook(pb: Any, source: str = "<playbook>") -> dict:
    if not isinstance(pb, dict):
        raise ValidationError(f"{source}: a playbook is a mapping")
    required = {"id", "version", "title", "categories", "summary", "prerequisites", "evidence_sources", "success_criteria",
                "failure_handling", "report_sections", "steps"}
    missing = required - set(pb)
    if missing or set(pb) - required:
        raise ValidationError(f"{source}: missing {sorted(missing)} / unexpected {sorted(set(pb) - required)}")
    if not ID_RE.match(str(pb["id"])) or not VERSION_RE.match(str(pb["version"])):
        raise ValidationError(f"{source}: bad id or version")
    for c in pb["categories"]:
        choice(c, CATEGORIES, f"{source}: category")
    for k in ("prerequisites", "evidence_sources", "success_criteria", "failure_handling", "report_sections"):
        if not isinstance(pb[k], list) or not pb[k] or not all(isinstance(x, str) and x.strip() for x in pb[k]):
            raise ValidationError(f"{source}: {k} must be a non-empty list of text")
    steps, seen = pb["steps"], set()
    if not isinstance(steps, list) or not steps:
        raise ValidationError(f"{source}: steps required")
    allowed_step = {"id", "phase", "kind", "title", "guidance", "success", "action", "requires_approval"}
    for st in steps:
        if not isinstance(st, dict) or set(st) - allowed_step or not {"id", "phase", "kind", "title", "guidance", "success"} <= set(st):
            raise ValidationError(f"{source}: malformed step {st!r:.80}")
        if not ID_RE.match(st["id"]) or st["id"] in seen:
            raise ValidationError(f"{source}: bad or duplicate step id {st['id']!r}")
        seen.add(st["id"])
        choice(st["phase"], PHASES, f"{source}: step phase")
        choice(st["kind"], STEP_KINDS, f"{source}: step kind")
        if "action" in st and not ACTION_RE.match(st["action"]):
            raise ValidationError(f"{source}: step {st['id']}: action {st['action']!r} is not in the action vocabulary")
        if st.get("requires_approval") and not str(st.get("action", "")).split(".")[0] in ("endpoint", "account", "network", "recovery",
                                                                                          "containment"):
            raise ValidationError(f"{source}: step {st['id']}: approval applies to actions that change customer systems")
        if st.get("kind") in ("contain", "recover") and str(st.get("action", "recommend.")).split(".")[0] != "recommend" \
                and not st.get("requires_approval"):
            raise ValidationError(f"{source}: step {st['id']}: an action that changes customer systems must require approval")
    if "review" not in [s["kind"] for s in steps]:
        raise ValidationError(f"{source}: every playbook ends in a review step")
    return pb


def load_playbooks(directory: Optional[Path] = None) -> dict:
    """{id: {"playbook": ..., "sha256": ..., "file": name}}. Raises on any invalid file: a broken playbook never loads half-way."""
    import yaml
    d = Path(directory or PLAYBOOK_DIR)
    out: dict = {}
    for f in sorted(d.glob("*.yml")):
        raw = f.read_bytes()
        pb = validate_playbook(yaml.safe_load(raw), f.name)
        if pb["id"] in out:
            raise ValidationError(f"duplicate playbook id {pb['id']}")
        out[pb["id"]] = {"playbook": pb, "sha256": hashlib.sha256(raw).hexdigest(), "file": f.name}
    return out


def playbook_summary(entry: Mapping[str, Any]) -> dict:
    pb = entry["playbook"]
    return {"id": pb["id"], "version": pb["version"], "title": pb["title"], "categories": list(pb["categories"]), "summary": pb["summary"].strip(),
            "prerequisites": pb["prerequisites"], "evidence_sources": pb["evidence_sources"], "success_criteria": pb["success_criteria"],
            "failure_handling": pb["failure_handling"], "report_sections": pb["report_sections"], "sha256": entry["sha256"],
            "steps": [{"id": s["id"], "phase": s["phase"], "kind": s["kind"], "title": s["title"], "guidance": s["guidance"],
                       "success": s["success"], "action": s.get("action"), "requires_approval": bool(s.get("requires_approval"))}
                      for s in pb["steps"]]}


# ---- state derivation ---------------------------------------------------------------------------------------------------------------
def incident_state(row: Mapping[str, Any], events: list) -> dict:
    st = {"id": row["id"], "case_id": row["case_id"], "title": row["title"], "category": row["category"], "summary": row["summary"],
          "created_by": row["created_by"], "created_at": row["created_at"], "status": "new", "severity": row["severity"],
          "priority": row["priority"], "assignee": None, "updated_at": row["created_at"], "updated_by": row["created_by"],
          "playbooks": [], "lessons": [], "detected_at": row.get("detected_at")}
    for e in events:
        p = e["payload"]
        if e["kind"] == "update":
            for k in ("status", "severity", "priority", "assignee"):
                if k in p:
                    st[k] = p[k]
        elif e["kind"] == "playbook":
            st["playbooks"].append({"id": p["playbook_id"], "version": p["version"], "sha256": p["sha256"], "at": e["at"], "by": e["actor"]})
        elif e["kind"] in LESSON_KINDS:
            st["lessons"].append({"kind": e["kind"], "text": p["text"], "at": e["at"], "by": e["actor"]})
        st["updated_at"], st["updated_by"] = e["at"], e["actor"]
    return st


def task_state(row: Mapping[str, Any], events: list) -> dict:
    st = {"id": row["id"], "incident_id": row["incident_id"], "playbook_id": row["playbook_id"], "step_id": row["step_id"], "title": row["title"],
          "phase": row["phase"], "kind": row["kind"], "action": row["action"], "requires_approval": bool(row["requires_approval"]),
          "guidance": row["guidance"], "success": row["success"], "created_at": row["created_at"], "status": "open",
          "approval": "not_required" if not row["requires_approval"] else "not_requested", "approval_requested_by": None,
          "approved_by": None, "executed_by": None, "verified_by": None, "links": [], "notes": [], "updated_at": row["created_at"]}
    for e in events:
        p, k = e["payload"], e["kind"]
        if k == "status":
            st["status"] = p["status"]
        elif k == "approval_requested":
            st["approval"], st["approval_requested_by"] = "pending", e["actor"]
        elif k == "approved":
            st["approval"], st["approved_by"] = "approved", e["actor"]
        elif k == "rejected":
            st["approval"], st["approved_by"], st["status"] = "rejected", e["actor"], "blocked"
        elif k == "executed":
            st["executed_by"] = e["actor"]
        elif k == "verified":
            st["verified_by"] = e["actor"]
        elif k == "link":
            st["links"].append({"kind": p["kind"], "id": p["id"]})
        if p.get("note"):
            st["notes"].append({"text": p["note"], "at": e["at"], "by": e["actor"], "event": k})
        st["updated_at"] = e["at"]
    return st


def check_task_event(task: Mapping[str, Any], kind: str, actor: str, payload: Mapping[str, Any]) -> None:
    """The two-person rule and the task lifecycle. Raises ValidationError with the reason."""
    choice(kind, TASK_EVENTS, "task event")
    gated = task["requires_approval"]
    if task["status"] in ("done", "skipped") and kind not in ("note", "link", "verified"):
        raise ValidationError(f"task is {task['status']}")
    if kind == "approval_requested":
        if not gated:
            raise ValidationError("this task does not require approval")
        if task["approval"] in ("pending", "approved"):
            raise ValidationError(f"approval is already {task['approval']}")
    elif kind in ("approved", "rejected"):
        if task["approval"] != "pending":
            raise ValidationError("approval has not been requested")
        if actor == task["approval_requested_by"]:
            raise ValidationError("two-person rule: the requester cannot decide their own approval request")
    elif kind == "executed":
        if gated and task["approval"] != "approved":
            raise ValidationError("this action needs a second responder's approval before it is executed")
        if task["executed_by"]:
            raise ValidationError("already recorded as executed")
    elif kind == "verified":
        if gated and not task["executed_by"]:
            raise ValidationError("record the execution before verifying it")
        if gated and actor == task["executed_by"]:
            raise ValidationError("two-person rule: the executor cannot verify their own action")
    elif kind == "status":
        new = choice(payload.get("status"), TASK_STATUSES, "task status")
        if new == "done" and gated and not task["verified_by"]:
            raise ValidationError("an approved action is done only after it was executed and verified")
        if new == "done" and gated and task["approval"] != "approved":
            raise ValidationError("this action was not approved")


def check_close(incident: Mapping[str, Any], tasks: list) -> None:
    open_tasks = [t["title"] for t in tasks if t["status"] not in ("done", "skipped")]
    if open_tasks:
        raise ValidationError(f"cannot close: {len(open_tasks)} task(s) are not done or skipped (e.g. {open_tasks[0]!r})")
    if not any(lsn["kind"] == "lesson" for lsn in incident["lessons"]):
        raise ValidationError("cannot close: record the post-incident review (at least one lesson learned) first")


# ---- timeline and report -----------------------------------------------------------------------------------------------------------
def timeline(incident: Mapping[str, Any], inc_events: list, tasks: list, task_events: Mapping[str, list]) -> list:
    """Every recorded response action in recording order (by timestamp, then source order). Order is not causation; these are the
    times things were RECORDED in ARGUS, which the report says."""
    items = [{"at": incident["created_at"], "actor": incident["created_by"], "kind": "incident.created",
              "text": f"Incident created ({incident['category']}, {incident['severity']})", "ref": incident["id"]}]
    for e in inc_events:
        p = e["payload"]
        if e["kind"] == "update":
            what = ", ".join(f"{k} → {p[k]}" for k in ("status", "severity", "priority", "assignee") if k in p)
            items.append({"at": e["at"], "actor": e["actor"], "kind": "incident.updated", "text": what + (f" — {p['note']}" if p.get("note") else ""),
                          "ref": incident["id"]})
        elif e["kind"] == "playbook":
            items.append({"at": e["at"], "actor": e["actor"], "kind": "playbook.applied", "text": f"Playbook {p['playbook_id']} {p['version']} applied",
                          "ref": incident["id"]})
        else:
            items.append({"at": e["at"], "actor": e["actor"], "kind": f"review.{e['kind']}", "text": p["text"], "ref": incident["id"]})
    titles = {t["id"]: t["title"] for t in tasks}
    for tid, evs in task_events.items():
        for e in evs:
            p = e["payload"]
            detail = p.get("status") or p.get("note") or (f"{p.get('kind')} {p.get('id')}" if e["kind"] == "link" else "")
            items.append({"at": e["at"], "actor": e["actor"], "kind": f"task.{e['kind']}", "text": f"{titles.get(tid, tid)}: {detail}".rstrip(": "),
                          "ref": tid})
    items.sort(key=lambda i: i["at"])
    return items


def build_report(incident: Mapping[str, Any], tasks: list, tl: list, linked: Mapping[str, Any]) -> dict:
    """Deterministic report from recorded data only. `linked` carries the case's evidence list and engine findings summaries that tasks
    link to (provided by the service, already authorized)."""
    pending = [t for t in tasks if t["requires_approval"] and t["approval"] in ("not_requested", "pending")]
    return {
        "format": "argus-incident-report/1",
        "incident": {k: incident[k] for k in ("id", "case_id", "title", "category", "summary", "status", "severity", "priority", "assignee",
                                              "created_by", "created_at", "updated_at")},
        "playbooks": incident["playbooks"],
        "response": [{k: t[k] for k in ("title", "phase", "kind", "action", "status", "requires_approval", "approval", "approval_requested_by",
                                        "approved_by", "executed_by", "verified_by", "links")} for t in tasks],
        "open_approvals": len(pending),
        "evidence": linked.get("evidence", []),
        "findings": linked.get("findings", []),
        "timeline": tl,
        "lessons_learned": [lsn for lsn in incident["lessons"] if lsn["kind"] == "lesson"],
        "follow_ups": [lsn for lsn in incident["lessons"] if lsn["kind"] == "followup"],
        "statements": [
            "Timeline times are when actions were RECORDED in ARGUS, not necessarily when they happened on customer systems.",
            "Playbook guidance is a recommendation. Findings come only from recorded analysis of evidence.",
            "Actions marked as requiring approval were approved, executed and verified by the named people; ARGUS records but does not "
            "perform them unless an enrolled endpoint agent executed them (shown in the task links).",
        ],
    }


def report_html(rep: Mapping[str, Any]) -> str:
    e = html.escape
    inc = rep["incident"]
    rows = "".join(f"<tr><td>{e(t['phase'])}</td><td>{e(t['title'])}</td><td>{e(t['status'])}</td><td>{e(t['approval'])}</td>"
                   f"<td>{e(t['approved_by'] or '')}</td><td>{e(t['executed_by'] or '')}</td><td>{e(t['verified_by'] or '')}</td></tr>"
                   for t in rep["response"])
    tl = "".join(f"<tr><td>{e(i['at'])}</td><td>{e(i['actor'])}</td><td>{e(i['kind'])}</td><td>{e(i['text'])}</td></tr>" for i in rep["timeline"])
    lessons = "".join(f"<li>{e(x['text'])}</li>" for x in rep["lessons_learned"]) or "<li>None recorded</li>"
    follow = "".join(f"<li>{e(x['text'])}</li>" for x in rep["follow_ups"]) or "<li>None recorded</li>"
    stm = "".join(f"<li>{e(s)}</li>" for s in rep["statements"])
    findings = "".join(f"<li>{e(f.get('title', ''))} — {e(f.get('severity', ''))} (request {e(f.get('request_id', ''))})</li>" for f in rep["findings"]) \
        or "<li>No findings linked</li>"
    return (f"<!doctype html><html><head><meta charset='utf-8'><title>Incident report {e(inc['title'])}</title>"
            "<style>body{font:14px system-ui;margin:32px;color:#111}table{border-collapse:collapse;width:100%}td,th{border:1px solid #ccc;padding:4px 6px;"
            "text-align:left;vertical-align:top}h2{margin-top:28px}</style></head><body>"
            f"<h1>Incident report: {e(inc['title'])}</h1><p>Category {e(inc['category'])} · severity {e(inc['severity'])} · priority {e(inc['priority'])}"
            f" · status {e(inc['status'])}</p><p>{e(inc['summary'])}</p>"
            f"<h2>Response actions</h2><table><tr><th>Phase</th><th>Task</th><th>Status</th><th>Approval</th><th>Approved by</th><th>Executed by</th>"
            f"<th>Verified by</th></tr>{rows}</table><h2>Linked findings</h2><ul>{findings}</ul>"
            f"<h2>Timeline (recording order)</h2><table><tr><th>Recorded</th><th>By</th><th>Event</th><th>Detail</th></tr>{tl}</table>"
            f"<h2>Lessons learned</h2><ul>{lessons}</ul><h2>Follow-ups</h2><ul>{follow}</ul><h2>Statements</h2><ul>{stm}</ul></body></html>")


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
