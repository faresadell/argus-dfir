"""Threat hunting (mixed into EvidenceService). docs/THREAT_HUNTING.md.

Rules (each one is tested):
- A hunt belongs to one case and runs only over that case's RECORDED data (graph artifacts and completed engine results). Nothing is
  collected, executed or fetched online by a hunt.
- A hunt's definition is fixed at creation: a library hunt is copied with its version and the SHA-256 of its file, so a later library change
  never alters what an old run meant. A query or IOC hunt is validated before it is stored.
- Every run is stored with its full result and coverage. A run over a case without the data the hunt needs is `no_data`, never "no matches".
- An IOC set is stored with the SHA-256 of the imported text, and every entry that could not be used is listed with its reason.
- A conclusion (confirmed, refuted, inconclusive) needs at least one run and a written rationale. Escalation opens an incident (category
  `hunt`) in the same case and records the link.
- Everything is append-only and audited."""
from __future__ import annotations

import hashlib
import uuid
from typing import Any, Optional

from . import hunting as H
from . import incidents as I
from .auth import Permission, Principal
from .authz_gate import requires
from .errors import ValidationError

ENGINE_REQUESTS_SCANNED = 200


def _attack(v: Any) -> list:
    if v is None:
        return []
    if not isinstance(v, list) or len(v) > 50 or not all(isinstance(t, str) and H._ATTACK.match(t) for t in v):
        raise ValidationError("attack must list up to 50 ATT&CK technique ids like T1059.001")
    return sorted(set(v))


def hunt_state(row: dict, events: list) -> dict:
    st = {**row, "state": "open", "conclusion": None, "conclusion_note": None, "concluded_by": None, "concluded_at": None,
          "incident_id": None, "notes": []}
    for e in events:
        p = e["payload"]
        if e["kind"] == "note":
            st["notes"].append({"text": p.get("text", ""), "actor": e["actor"], "at": e["at"]})
        elif e["kind"] == "concluded":
            st.update(state="concluded", conclusion=p.get("conclusion"), conclusion_note=p.get("text"), concluded_by=e["actor"], concluded_at=e["at"])
        elif e["kind"] == "reopened":
            st.update(state="open", conclusion=None, conclusion_note=None, concluded_by=None, concluded_at=None)
            st["notes"].append({"text": "Reopened: " + p.get("text", ""), "actor": e["actor"], "at": e["at"]})
        elif e["kind"] == "escalated":
            st["incident_id"] = p.get("incident_id")
    return st


class HuntServiceMixin:
    repo: Any
    clock: Any
    _anchor: Any

    _hunt_library_cache: Optional[dict] = None

    def hunt_library_entries(self) -> dict:
        if self._hunt_library_cache is None:
            self._hunt_library_cache = H.load_library(getattr(self, "hunt_dir", None))
        return self._hunt_library_cache

    # ---- library ------------------------------------------------------------------------------------------------------------------
    @requires(Permission.HUNT_READ)
    def hunt_library(self, principal: Principal) -> list:
        out = []
        for e in self.hunt_library_entries().values():
            h = e["hunt"]
            out.append({"id": h["id"], "version": str(h["version"]), "title": h["title"], "hypothesis": h["hypothesis"], "attack": h["attack"],
                        "requires": h["requires"], "query": h["query"], "false_positives": h["false_positives"],
                        "next_steps": h.get("next_steps", ""), "references": h.get("references", []), "sha256": e["sha256"]})
        return out

    # ---- IOC sets -----------------------------------------------------------------------------------------------------------------
    @requires(Permission.HUNT_WRITE, "case", "case_id")
    def import_ioc_set(self, principal: Principal, case_id: str, name: str, fmt: str, content: str) -> dict:
        parsed = H.parse_iocs(fmt, content)
        row = {"id": str(uuid.uuid4()), "case_id": case_id, "name": I.text(name, "name", max_len=200), "format": fmt,
               "source_sha256": hashlib.sha256(content.encode("utf-8")).hexdigest(), "iocs": parsed["iocs"],
               "unsupported": parsed["unsupported"][:1000], "created_by": principal.actor_id, "created_at": self.clock()}
        self._anchor(self.repo.create_ioc_set(row))
        return self.repo.get_ioc_set_row(row["id"])

    @requires(Permission.HUNT_READ, "case", "case_id")
    def list_ioc_sets(self, principal: Principal, case_id: str) -> list:
        return [{**{k: v for k, v in s.items() if k not in ("iocs", "unsupported")}, "ioc_count": len(s["iocs"]),
                 "unsupported_count": len(s["unsupported"])} for s in self.repo.ioc_sets_of_case(case_id)]

    @requires(Permission.HUNT_READ, "ioc_set", "set_id")
    def get_ioc_set(self, principal: Principal, set_id: str) -> dict:
        return self.repo.get_ioc_set_row(set_id)

    # ---- hunts --------------------------------------------------------------------------------------------------------------------
    def _hunt_view(self, hunt_id: str) -> dict:
        row = self.repo.get_hunt_row(hunt_id)
        st = hunt_state(row, self.repo.hunt_events(hunt_id))
        runs = self.repo.hunt_runs_of(hunt_id)
        st["run_count"] = len(runs)
        st["last_run"] = runs[0] if runs else None
        return st

    @requires(Permission.HUNT_WRITE, "case", "case_id")
    def create_hunt(self, principal: Principal, case_id: str, title: str, kind: str, hypothesis: str = "", *, library_id: Optional[str] = None,
                    query: Optional[dict] = None, ioc_set_id: Optional[str] = None, attack: Optional[list] = None) -> dict:
        kind = I.choice(kind, ("library", "query", "ioc"), "kind")
        given = {"library": library_id is not None, "query": query is not None, "ioc": ioc_set_id is not None}
        if [k for k, v in given.items() if v] != [kind]:
            raise ValidationError(f"a {kind} hunt takes exactly its own source ({'library_id' if kind == 'library' else kind + ('_set_id' if kind == 'ioc' else '')})")
        if kind == "library":
            e = self.hunt_library_entries().get(library_id)
            if e is None:
                raise ValidationError("unknown library hunt")
            h = e["hunt"]
            definition = {"kind": "library", "library_id": h["id"], "version": str(h["version"]), "sha256": e["sha256"], "query": h["query"],
                          "requires": h["requires"], "false_positives": h["false_positives"], "next_steps": h.get("next_steps", "")}
            tech = list(h["attack"])
            hypothesis = hypothesis or h["hypothesis"]
            title = title or h["title"]
        elif kind == "query":
            q = H.validate_query(query)
            definition = {"kind": "query", "query": q, "requires": [{"source": q["source"], "type": q["type"]}]}
            tech = _attack(attack)
        else:
            s = self.repo.get_ioc_set_row(ioc_set_id)
            if s["case_id"] != case_id:
                raise ValidationError("the IOC set belongs to another case")
            definition = {"kind": "ioc", "ioc_set_id": s["id"], "source_sha256": s["source_sha256"], "ioc_count": len(s["iocs"])}
            tech = _attack(attack)
        row = {"id": str(uuid.uuid4()), "case_id": case_id, "title": I.text(title, "title", max_len=200), "kind": kind,
               "hypothesis": I.text(hypothesis, "hypothesis", required=False), "definition": definition, "attack": tech,
               "created_by": principal.actor_id, "created_at": self.clock()}
        self._anchor(self.repo.create_hunt(row))
        return self._hunt_view(row["id"])

    @requires(Permission.HUNT_READ, "case", "case_id")
    def list_case_hunts(self, principal: Principal, case_id: str) -> list:
        return [self._hunt_view(r["id"]) for r in self.repo.hunts_of_cases([case_id])]

    @requires(Permission.HUNT_READ)
    def list_my_hunts(self, principal: Principal) -> list:
        cases = [c.id for c in self.repo.cases_for(principal.actor_id)]
        return [self._hunt_view(r["id"]) for r in self.repo.hunts_of_cases(cases)]

    @requires(Permission.HUNT_READ, "hunt", "hunt_id")
    def get_hunt(self, principal: Principal, hunt_id: str) -> dict:
        return self._hunt_view(hunt_id)

    # ---- runs ---------------------------------------------------------------------------------------------------------------------
    def _case_records(self, case_id: str) -> tuple:
        reqs = [r for r in self.repo.list_engine_requests(case_id, ENGINE_REQUESTS_SCANNED) if isinstance(r.get("result"), dict)]
        return H.records_from(self.repo.artifacts_for_case(case_id), reqs)

    @requires(Permission.HUNT_RUN, "hunt", "hunt_id")
    def run_hunt(self, principal: Principal, hunt_id: str) -> dict:
        h = self._hunt_view(hunt_id)
        if h["state"] == "concluded":
            raise ValidationError("the hunt is concluded; reopen it to run it again")
        iocs = None
        if h["kind"] == "ioc":
            iocs = self.repo.get_ioc_set_row(h["definition"]["ioc_set_id"])["iocs"]
        records, used = self._case_records(h["case_id"])
        res = H.execute(h["definition"], records, iocs)
        res["engine_requests"] = used
        res["artifacts_examined"] = sum(1 for r in records if r["source"] == "artifact")
        row = {"id": str(uuid.uuid4()), "hunt_id": hunt_id, "case_id": h["case_id"], "status": res["status"], "match_count": res["match_count"],
               "examined": res["examined"], "result": res, "actor": principal.actor_id, "at": self.clock()}
        self._anchor(self.repo.record_hunt_run(row))
        return self.repo.get_hunt_run_row(row["id"])

    @requires(Permission.HUNT_READ, "hunt", "hunt_id")
    def list_hunt_runs(self, principal: Principal, hunt_id: str) -> list:
        return self.repo.hunt_runs_of(hunt_id)

    @requires(Permission.HUNT_READ, "hunt_run", "run_id")
    def get_hunt_run(self, principal: Principal, run_id: str) -> dict:
        return self.repo.get_hunt_run_row(run_id)

    # ---- notes, conclusion, escalation --------------------------------------------------------------------------------------------
    @requires(Permission.HUNT_WRITE, "hunt", "hunt_id")
    def add_hunt_note(self, principal: Principal, hunt_id: str, text: str) -> dict:
        h = self._hunt_view(hunt_id)
        self._anchor(self.repo.append_hunt_event(hunt_id, "note", {"text": I.text(text, "text")}, principal.actor_id, self.clock(), h["case_id"]))
        return self._hunt_view(hunt_id)

    @requires(Permission.HUNT_WRITE, "hunt", "hunt_id")
    def conclude_hunt(self, principal: Principal, hunt_id: str, conclusion: str, note: str) -> dict:
        h = self._hunt_view(hunt_id)
        if h["state"] == "concluded":
            raise ValidationError("the hunt is already concluded")
        if not h["run_count"]:
            raise ValidationError("run the hunt before concluding it: a conclusion needs a recorded run")
        payload = {"conclusion": I.choice(conclusion, H.CONCLUSIONS, "conclusion"), "text": I.text(note, "rationale"),
                   "last_run_id": h["last_run"]["id"], "last_run_status": h["last_run"]["status"]}
        self._anchor(self.repo.append_hunt_event(hunt_id, "concluded", payload, principal.actor_id, self.clock(), h["case_id"]))
        return self._hunt_view(hunt_id)

    @requires(Permission.HUNT_WRITE, "hunt", "hunt_id")
    def reopen_hunt(self, principal: Principal, hunt_id: str, note: str) -> dict:
        h = self._hunt_view(hunt_id)
        if h["state"] != "concluded":
            raise ValidationError("only a concluded hunt can be reopened")
        self._anchor(self.repo.append_hunt_event(hunt_id, "reopened", {"text": I.text(note, "reason")}, principal.actor_id, self.clock(), h["case_id"]))
        return self._hunt_view(hunt_id)

    @requires(Permission.HUNT_WRITE, "hunt", "hunt_id")
    def escalate_hunt(self, principal: Principal, hunt_id: str, severity: str, priority: str, summary: str = "") -> dict:
        """Open an incident from a hunt. Needs incident write permission too (checked by create_incident)."""
        h = self._hunt_view(hunt_id)
        if h["incident_id"]:
            raise ValidationError("the hunt was already escalated")
        last = h["last_run"]
        text = summary or (f"Escalated from hunt '{h['title']}'." + (f" Last run: {last['status']}, {last['match_count']} match(es)." if last else ""))
        inc = self.create_incident(principal, h["case_id"], f"Hunt: {h['title']}"[:200], "hunt", severity, priority, summary=text)
        self._anchor(self.repo.append_hunt_event(hunt_id, "escalated", {"incident_id": inc["id"], "last_run_id": last["id"] if last else None},
                                                 principal.actor_id, self.clock(), h["case_id"]))
        return self._hunt_view(hunt_id)

    # ---- ATT&CK coverage ----------------------------------------------------------------------------------------------------------
    @requires(Permission.HUNT_READ, "case", "case_id")
    def attack_coverage(self, principal: Principal, case_id: str) -> dict:
        hunts = {r["id"]: r for r in self.repo.hunts_of_cases([case_id])}
        runs = [{"hunt_id": r["hunt_id"], "title": hunts[r["hunt_id"]]["title"], "attack": hunts[r["hunt_id"]]["attack"], "status": r["status"]}
                for r in self.repo.latest_hunt_runs_of_case(case_id) if r["hunt_id"] in hunts]
        findings = []
        for req in self.repo.list_engine_requests(case_id, ENGINE_REQUESTS_SCANNED):
            res = req.get("result")
            if isinstance(res, dict):
                findings.extend(f for f in res.get("findings") or [] if isinstance(f, dict))
        seen, uniq = set(), []
        for f in findings:
            if f.get("item_id") not in seen:
                seen.add(f.get("item_id"))
                uniq.append(f)
        return {"techniques": H.attack_coverage(runs, uniq), "hunts_run": len(runs),
                "note": ("Built only from hunts that ran in this case and engine findings that carry ATT&CK ids (Sigma, capa). A technique "
                         "that is absent was neither hunted nor detected; that is not evidence that it did not happen.")}
