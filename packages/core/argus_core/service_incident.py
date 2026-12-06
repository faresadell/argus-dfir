"""Incident response service operations (mixed into EvidenceService). Authorization: every method is gated by `@requires` (role, then case
membership through the incident's case, then the licence). Domain rules live in incidents.py; storage in repository_incident.py."""
from __future__ import annotations

import uuid
from typing import Any, Optional

from . import incidents as I
from .auth import Permission, Principal
from .authz_gate import requires
from .errors import NotFoundError, ValidationError


class IncidentServiceMixin:
    # provided by EvidenceService
    repo: Any
    clock: Any
    _anchor: Any
    _authorize: Any

    _playbooks_cache: Optional[dict] = None

    def playbooks(self) -> dict:
        if self._playbooks_cache is None:
            self._playbooks_cache = I.load_playbooks(getattr(self, "playbook_dir", None))
        return self._playbooks_cache

    # ---- reads ---------------------------------------------------------------------------------------------------------------------
    @requires(Permission.INCIDENT_READ)
    def list_playbooks(self, principal: Principal) -> list:
        return [I.playbook_summary(e) for e in self.playbooks().values()]

    def _incident_view(self, incident_id: str) -> dict:
        row = self.repo.get_incident_row(incident_id)
        st = I.incident_state(row, self.repo.incident_events(incident_id))
        st["tasks"] = [I.task_state(t, self.repo.incident_task_events(t["id"])) for t in self.repo.incident_task_rows(incident_id)]
        st["open_approvals"] = sum(1 for t in st["tasks"] if t["approval"] == "pending")
        return st

    @requires(Permission.INCIDENT_READ, "incident", "incident_id")
    def get_incident(self, principal: Principal, incident_id: str) -> dict:
        st = self._incident_view(incident_id)
        st["history"] = self.repo.incident_events(incident_id)
        return st

    @requires(Permission.INCIDENT_READ, "case", "case_id")
    def list_case_incidents(self, principal: Principal, case_id: str) -> list:
        return [self._incident_brief(r) for r in self.repo.incidents_of_cases([case_id])]

    @requires(Permission.INCIDENT_READ)
    def list_my_incidents(self, principal: Principal) -> list:
        """Incidents of every case the caller is a member of (the response queue)."""
        cases = [c.id for c in self.repo.cases_for(principal.actor_id)]
        return [self._incident_brief(r) for r in self.repo.incidents_of_cases(cases)]

    def _incident_brief(self, row: dict) -> dict:
        st = I.incident_state(row, self.repo.incident_events(row["id"]))
        tasks = [I.task_state(t, self.repo.incident_task_events(t["id"])) for t in self.repo.incident_task_rows(row["id"])]
        st["task_counts"] = {s: sum(1 for t in tasks if t["status"] == s) for s in I.TASK_STATUSES}
        st["open_approvals"] = sum(1 for t in tasks if t["approval"] == "pending")
        return st

    # ---- writes --------------------------------------------------------------------------------------------------------------------
    @requires(Permission.INCIDENT_WRITE, "case", "case_id")
    def create_incident(self, principal: Principal, case_id: str, title: str, category: str, severity: str, priority: str,
                        summary: str = "", detected_at: Optional[str] = None) -> dict:
        row = {"id": str(uuid.uuid4()), "case_id": case_id, "title": I.text(title, "title", max_len=200),
               "category": I.choice(category, I.CATEGORIES, "category"), "summary": I.text(summary, "summary", required=False),
               "severity": I.choice(severity, I.SEVERITIES, "severity"), "priority": I.choice(priority, I.PRIORITIES, "priority"),
               "detected_at": I.text(detected_at, "detected_at", max_len=64, required=False) or None,
               "created_by": principal.actor_id, "created_at": self.clock()}
        self._anchor(self.repo.create_incident(row, {"category": row["category"], "severity": row["severity"], "priority": row["priority"]}))
        return self._incident_view(row["id"])

    @requires(Permission.INCIDENT_WRITE, "incident", "incident_id")
    def update_incident(self, principal: Principal, incident_id: str, *, status: Optional[str] = None, severity: Optional[str] = None,
                        priority: Optional[str] = None, assignee: Optional[str] = None, note: str = "") -> dict:
        cur = self._incident_view(incident_id)
        payload: dict = {}
        if status is not None and status != cur["status"]:
            payload["status"] = I.choice(status, I.STATUSES, "status")
            if status == "closed":
                I.check_close(cur, cur["tasks"])
        if severity is not None and severity != cur["severity"]:
            payload["severity"] = I.choice(severity, I.SEVERITIES, "severity")
        if priority is not None and priority != cur["priority"]:
            payload["priority"] = I.choice(priority, I.PRIORITIES, "priority")
        if assignee is not None and assignee != cur["assignee"]:
            if not self.repo.has_case_access(cur["case_id"], assignee):
                raise ValidationError("the assignee must be a member of the incident's case")
            payload["assignee"] = assignee
        if not payload:
            raise ValidationError("nothing to change")
        if note:
            payload["note"] = I.text(note, "note")
        self._anchor(self.repo.append_incident_event(incident_id, "update", payload, principal.actor_id, self.clock(), cur["case_id"]))
        return self._incident_view(incident_id)

    @requires(Permission.INCIDENT_WRITE, "incident", "incident_id")
    def apply_playbook(self, principal: Principal, incident_id: str, playbook_id: str) -> dict:
        cur = self._incident_view(incident_id)
        entry = self.playbooks().get(playbook_id)
        if entry is None:
            raise ValidationError("unknown playbook")
        if any(p["id"] == playbook_id for p in cur["playbooks"]):
            raise ValidationError("this playbook is already applied to the incident")
        pb, at = entry["playbook"], self.clock()
        rows = [{"id": str(uuid.uuid4()), "incident_id": incident_id, "playbook_id": pb["id"], "step_id": s["id"], "title": s["title"],
                 "phase": s["phase"], "kind": s["kind"], "action": s.get("action"), "requires_approval": 1 if s.get("requires_approval") else 0,
                 "guidance": s["guidance"], "success": s["success"], "created_by": principal.actor_id, "created_at": at} for s in pb["steps"]]
        self._anchor(self.repo.create_incident_tasks(rows, {"incident_id": incident_id, "payload": {"playbook_id": pb["id"], "version": pb["version"],
                                                                                                    "sha256": entry["sha256"]}},
                                                     principal.actor_id, at, cur["case_id"]))
        return self._incident_view(incident_id)

    @requires(Permission.INCIDENT_WRITE, "incident", "incident_id")
    def add_incident_task(self, principal: Principal, incident_id: str, title: str, phase: str, kind: str, guidance: str = "") -> dict:
        """A hand-made task. It can never carry an action that changes customer systems: those come only from reviewed playbooks."""
        cur = self._incident_view(incident_id)
        at = self.clock()
        row = {"id": str(uuid.uuid4()), "incident_id": incident_id, "playbook_id": None, "step_id": None, "title": I.text(title, "title", max_len=200),
               "phase": I.choice(phase, I.PHASES, "phase"), "kind": I.choice(kind, I.STEP_KINDS, "kind"), "action": None, "requires_approval": 0,
               "guidance": I.text(guidance, "guidance", required=False), "success": "", "created_by": principal.actor_id, "created_at": at}
        self._anchor(self.repo.create_incident_tasks([row], None, principal.actor_id, at, cur["case_id"]))
        return self._incident_view(incident_id)

    @requires(Permission.INCIDENT_WRITE, "incident", "incident_id")
    def add_lesson(self, principal: Principal, incident_id: str, kind: str, text: str) -> dict:
        cur = self._incident_view(incident_id)
        self._anchor(self.repo.append_incident_event(incident_id, I.choice(kind, I.LESSON_KINDS, "kind"), {"text": I.text(text, "text")},
                                                     principal.actor_id, self.clock(), cur["case_id"]))
        return self._incident_view(incident_id)

    def _task_event(self, principal: Principal, task_id: str, kind: str, payload: dict) -> dict:
        row = self.repo.get_incident_task_row(task_id)
        inc = self.repo.get_incident_row(row["incident_id"])
        task = I.task_state(row, self.repo.incident_task_events(task_id))
        I.check_task_event(task, kind, principal.actor_id, payload)
        self._anchor(self.repo.append_task_event(task_id, kind, payload, principal.actor_id, self.clock(), inc["case_id"], inc["id"]))
        return I.task_state(row, self.repo.incident_task_events(task_id))

    @requires(Permission.INCIDENT_WRITE, "incident_task", "task_id")
    def update_incident_task(self, principal: Principal, task_id: str, kind: str, *, status: Optional[str] = None, note: str = "",
                             link_kind: Optional[str] = None, link_id: Optional[str] = None) -> dict:
        """kind: status | note | link | approval_requested | executed | verified. Approvals go through decide_incident_task (its own
        permission)."""
        if kind in ("approved", "rejected"):
            raise ValidationError("use the approval endpoint")
        payload: dict = {}
        if note:
            payload["note"] = I.text(note, "note")
        if kind == "status":
            payload["status"] = status
        elif kind == "note" and not note:
            raise ValidationError("note is required")
        elif kind == "link":
            lk = I.choice(link_kind, I.LINK_KINDS, "link kind")
            self._check_link(task_id, lk, link_id)
            payload.update({"kind": lk, "id": link_id})
        return self._task_event(principal, task_id, kind, payload)

    @requires(Permission.INCIDENT_APPROVE, "incident_task", "task_id")
    def decide_incident_task(self, principal: Principal, task_id: str, decision: str, note: str = "") -> dict:
        kind = {"approve": "approved", "reject": "rejected"}.get(decision)
        if kind is None:
            raise ValidationError("decision must be approve or reject")
        if kind == "rejected" and not note:
            raise ValidationError("a rejection needs a reason")
        return self._task_event(principal, task_id, kind, {"note": I.text(note, "note")} if note else {})

    def _check_link(self, task_id: str, kind: str, ref: Any) -> None:
        """A link must point at a record of the SAME case: no cross-case references, and a foreign id looks like a missing one."""
        if not isinstance(ref, str) or not 1 <= len(ref) <= 128:
            raise ValidationError("link id required")
        inc = self.repo.get_incident_row(self.repo.get_incident_task_row(task_id)["incident_id"])
        try:
            if kind == "evidence":
                case = self.repo.get_evidence(ref).case_id
            elif kind == "engine_request":
                case = self.repo.get_engine_request(ref)["case_id"]
            elif kind == "finding":
                case = self.repo.get_finding(ref).case_id
            else:
                case = self.repo.get_hunt_row(ref)["case_id"] if hasattr(self.repo, "get_hunt_row") else None
        except NotFoundError:
            case = None
        if case != inc["case_id"]:
            raise ValidationError("linked record not found in this incident's case")

    # ---- timeline and report ------------------------------------------------------------------------------------------------------
    @requires(Permission.INCIDENT_READ, "incident", "incident_id")
    def incident_timeline(self, principal: Principal, incident_id: str) -> list:
        return self._timeline(incident_id)

    def _timeline(self, incident_id: str) -> list:
        row = self.repo.get_incident_row(incident_id)
        evs = self.repo.incident_events(incident_id)
        st = I.incident_state(row, evs)
        trows = self.repo.incident_task_rows(incident_id)
        tevs = {t["id"]: self.repo.incident_task_events(t["id"]) for t in trows}
        return I.timeline(st, evs, [I.task_state(t, tevs[t["id"]]) for t in trows], tevs)

    @requires(Permission.INCIDENT_READ, "incident", "incident_id")
    def incident_report(self, principal: Principal, incident_id: str) -> dict:
        st = self._incident_view(incident_id)
        linked: dict = {"evidence": [], "findings": []}
        seen = set()
        for t in st["tasks"]:
            for lk in t["links"]:
                if (lk["kind"], lk["id"]) in seen:
                    continue
                seen.add((lk["kind"], lk["id"]))
                if lk["kind"] == "evidence":
                    ev = self.repo.get_evidence(lk["id"])
                    linked["evidence"].append({"id": ev.id, "filename": ev.original_filename, "sha256": ev.sha256, "state": ev.state})
                elif lk["kind"] == "finding":
                    f = self.repo.get_finding(lk["id"])
                    linked["findings"].append({"id": f.id, "title": f.title, "severity": "", "classification": f.classification,
                                               "source": "analyst finding"})
                elif lk["kind"] == "engine_request":
                    linked["findings"].extend(self._engine_findings_brief(lk["id"]))
        return I.build_report(st, st["tasks"], self._timeline(incident_id), linked)

    def _engine_findings_brief(self, request_id: str) -> list:
        req = self.repo.get_engine_request(request_id)
        res = req.get("result") or {}
        out = []
        for f in (res.get("findings") or [])[:200]:
            out.append({"id": f.get("item_id"), "title": f.get("title"), "severity": f.get("severity"), "request_id": request_id,
                        "source": "engine investigation"})
        return out
