"""Legal hold, retention and disposal (mixed into EvidenceService). docs/RETENTION.md.

Rules (each one is tested):
- A legal hold is an append-only place/release event with a reason. A held case can never be disposed of.
- Disposal is possible only when a retention period is configured (ARGUS_RETENTION_DAYS), the case has been `closed` for at least that long,
  it is not on hold, it has no open incident, and it has not been disposed of already.
- Disposal is two-person: one admin requests, a DIFFERENT admin approves (a rejection needs a reason), then an admin executes. Every condition
  is checked again at approval and at execution, so a hold placed in between stops it.
- Execution records every item (id, SHA-256, size) and the `executed` event in ONE transaction, and only then removes the bytes. Bytes are
  never gone without a record. A failed removal is reported, and executing again removes what is left.
- Disposed evidence is refused everywhere bytes are read (verification, analysis, classification, parsing, worker jobs) with 410.
- The case, the evidence records, their hashes, findings and the audit chain stay. What is removed is the evidence content in the object store."""
from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timedelta
from typing import Any, Optional

from . import incidents as I
from .auth import Permission, Principal
from .authz_gate import requires
from .errors import EvidenceDisposedError, ValidationError

CERT_FORMAT = "argus-disposal-certificate/1"
_TEXT_MAX = 2000


def _text(v: Any, what: str, *, required: bool, limit: int = _TEXT_MAX) -> str:
    if v is None:
        v = ""
    if not isinstance(v, str) or len(v) > limit or any(ord(c) < 32 and c not in "\n\t" for c in v):
        raise ValidationError(f"{what} must be printable text (max {limit} chars)")
    if required and not v.strip():
        raise ValidationError(f"{what} is required")
    return v.strip()


def _ts(iso: str) -> datetime:
    return datetime.fromisoformat(iso.replace("Z", "+00:00"))


def disposal_state(events: list) -> dict:
    st = {"state": "pending", "approved_by": None, "approved_at": None, "rejected_by": None, "rejection_reason": None,
          "executed_by": None, "executed_at": None, "bytes_remaining": []}
    for e in events:
        if e["kind"] == "approved":
            st.update(state="approved", approved_by=e["actor"], approved_at=e["at"])
        elif e["kind"] == "rejected":
            st.update(state="rejected", rejected_by=e["actor"], rejection_reason=e["note"])
        elif e["kind"] == "executed":
            st.update(state="executed", executed_by=e["actor"], executed_at=e["at"], bytes_remaining=list(e["detail"].get("bytes_remaining", [])))
        elif e["kind"] == "bytes_removed":
            st["bytes_remaining"] = list(e["detail"].get("bytes_remaining", []))
    return st


def certificate(req: dict, st: dict, items: list) -> dict:
    """The disposal certificate, built only from recorded rows. Deterministic: the same records give the same bytes and hash."""
    body = {
        "format": CERT_FORMAT,
        "request": {"id": req["id"], "case_id": req["case_id"], "reason": req["reason"], "basis": req["basis"],
                    "requested_by": req["requested_by"], "requested_at": req["requested_at"]},
        "approved_by": st["approved_by"], "approved_at": st["approved_at"],
        "executed_by": st["executed_by"], "executed_at": st["executed_at"],
        "items": [{"evidence_id": i["evidence_id"], "sha256": i["sha256"], "size_bytes": i["size_bytes"]} for i in items],
        "bytes_remaining": st["bytes_remaining"],
        "statement": ("The listed evidence content was deleted from the ARGUS object store after two-person approval. The case record, the "
                      "evidence records with their hashes, analysis results, findings and the audit chain are retained. Deletion is a "
                      "filesystem operation; sanitisation of the physical storage medium and of backups is the operator's responsibility."),
    }
    raw = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    return {**body, "sha256": hashlib.sha256(raw).hexdigest()}


class RetentionServiceMixin:
    repo: Any
    store: Any
    clock: Any
    _anchor: Any
    retention_days: Optional[int] = None

    # ---- eligibility -----------------------------------------------------------------------------------------------
    def _open_incidents(self, case_id: str) -> int:
        n = 0
        for row in self.repo.incidents_of_cases([case_id]):
            if I.incident_state(row, self.repo.incident_events(row["id"]))["status"] != "closed":
                n += 1
        return n

    def _retention_view(self, case_id: str, held: set, disposed: set) -> dict:
        st = self.repo.case_state(case_id)
        closed_at = None
        if st["status"] == "closed":
            for e in self.repo.case_events(case_id):
                if e["status"] is not None:
                    closed_at = e["at"] if e["status"] == "closed" else None
        ev = self.repo.list_evidence(case_id)
        open_inc = self._open_incidents(case_id)
        reasons = []
        eligible_at = None
        if self.retention_days is None:
            reasons.append("no retention period is configured (ARGUS_RETENTION_DAYS)")
        if case_id in disposed:
            reasons.append("already disposed of")
        if case_id in held:
            reasons.append("on legal hold")
        if st["status"] != "closed" or closed_at is None:
            reasons.append("case is not closed")
        elif self.retention_days is not None:
            eligible_at = (_ts(closed_at) + timedelta(days=self.retention_days)).isoformat(timespec="microseconds")
            if _ts(self.clock()) < _ts(eligible_at):
                reasons.append("retention period has not elapsed")
        if open_inc:
            reasons.append(f"{open_inc} open incident(s)")
        return {"case_id": case_id, "status": st["status"], "created_at": st["created_at"], "closed_at": closed_at, "eligible_at": eligible_at,
                "evidence_items": len(ev), "evidence_bytes": sum(e.size_bytes for e in ev), "legal_hold": case_id in held,
                "disposed": case_id in disposed, "open_incidents": open_inc, "eligible": not reasons, "blocking_reasons": reasons}

    def _require_eligible(self, case_id: str) -> dict:
        v = self._retention_view(case_id, self.repo.held_case_ids(), self.repo.disposed_case_ids())
        if not v["eligible"]:
            raise ValidationError("case cannot be disposed of: " + "; ".join(v["blocking_reasons"]))
        return v

    def _refuse_if_disposed(self, actor: str, evidence_id: str) -> None:
        d = self.repo.evidence_disposal(evidence_id)
        if d is not None:
            self._anchor(self.repo.append_audit(self.clock(), actor, "evidence_access_refused", "evidence", evidence_id,
                                                {"reason": "disposed", "request_id": d["request_id"]}))
            raise EvidenceDisposedError(f"evidence {evidence_id} was disposed of under the retention policy on {d['disposed_at']} "
                                        f"(request {d['request_id']}); its record and hashes remain")

    # ---- overview ---------------------------------------------------------------------------------------------------
    @requires(Permission.RETENTION_MANAGE)
    def retention_overview(self, principal: Principal) -> dict:
        """Retention status of every case, metadata only (no names, descriptions or evidence content): admins hold this duty without case access."""
        held, disposed = self.repo.held_case_ids(), self.repo.disposed_case_ids()
        return {"retention_days": self.retention_days, "disposal_enabled": self.retention_days is not None,
                "cases": [self._retention_view(c, held, disposed) for c in self.repo.all_case_ids()]}

    # ---- legal hold -------------------------------------------------------------------------------------------------
    @requires(Permission.LEGAL_HOLD_READ, "case", "case_id")
    def legal_hold(self, principal: Principal, case_id: str) -> dict:
        evs = self.repo.legal_hold_events(case_id)
        return {"case_id": case_id, "on_hold": bool(evs) and evs[-1]["action"] == "place", "events": evs}

    @requires(Permission.LEGAL_HOLD_MANAGE, "case", "case_id")
    def set_legal_hold(self, principal: Principal, case_id: str, action: str, reason: str, matter_ref: str = "") -> dict:
        if action not in ("place", "release"):
            raise ValidationError("action must be place or release")
        reason = _text(reason, "reason", required=True)
        matter_ref = _text(matter_ref, "matter_ref", required=False, limit=200)
        self._anchor(self.repo.append_legal_hold(case_id, action, reason, matter_ref, principal.actor_id, self.clock()))
        return self.legal_hold(principal, case_id)

    # ---- disposal ---------------------------------------------------------------------------------------------------
    def _disposal_view(self, req: dict) -> dict:
        st = disposal_state(self.repo.disposal_events(req["id"]))
        out = {**req, **st, "events": self.repo.disposal_events(req["id"])}
        if st["state"] == "executed":
            out["certificate"] = certificate(req, st, self.repo.evidence_disposals_of(req["id"]))
        return out

    @requires(Permission.RETENTION_MANAGE, "case", "case_id")
    def request_disposal(self, principal: Principal, case_id: str, reason: str) -> dict:
        reason = _text(reason, "reason", required=True)
        for r in self.repo.disposal_requests(case_id):
            if disposal_state(self.repo.disposal_events(r["id"]))["state"] in ("pending", "approved"):
                raise ValidationError(f"a disposal request for this case is already open ({r['id']})")
        v = self._require_eligible(case_id)
        row = {"id": str(uuid.uuid4()), "case_id": case_id, "reason": reason, "requested_by": principal.actor_id, "requested_at": self.clock(),
               "basis": {"retention_days": self.retention_days, "closed_at": v["closed_at"], "eligible_at": v["eligible_at"],
                         "evidence_items": v["evidence_items"], "evidence_bytes": v["evidence_bytes"]}}
        self._anchor(self.repo.create_disposal_request(row))
        return self._disposal_view(self.repo.get_disposal_request(row["id"]))

    @requires(Permission.RETENTION_MANAGE)
    def list_disposals(self, principal: Principal) -> list:
        return [self._disposal_view(r) for r in self.repo.disposal_requests()]

    @requires(Permission.RETENTION_MANAGE)
    def get_disposal(self, principal: Principal, request_id: str) -> dict:
        return self._disposal_view(self.repo.get_disposal_request(request_id))

    @requires(Permission.RETENTION_MANAGE)
    def decide_disposal(self, principal: Principal, request_id: str, decision: str, note: str = "") -> dict:
        req = self.repo.get_disposal_request(request_id)
        st = disposal_state(self.repo.disposal_events(request_id))
        note = _text(note, "note", required=False)
        if decision not in ("approve", "reject"):
            raise ValidationError("decision must be approve or reject")
        if st["state"] != "pending":
            raise ValidationError(f"request is {st['state']}, not pending")
        if principal.actor_id == req["requested_by"]:
            raise ValidationError("two-person rule: the requester cannot decide their own disposal request")
        if decision == "reject":
            if not note:
                raise ValidationError("a rejection needs a reason (note)")
            self._anchor(self.repo.append_disposal_event(request_id, "rejected", note, {}, principal.actor_id, self.clock(), req["case_id"]))
        else:
            self._require_eligible(req["case_id"])
            self._anchor(self.repo.append_disposal_event(request_id, "approved", note, {}, principal.actor_id, self.clock(), req["case_id"]))
        return self.get_disposal(principal, request_id)

    @requires(Permission.RETENTION_MANAGE)
    def execute_disposal(self, principal: Principal, request_id: str) -> dict:
        req = self.repo.get_disposal_request(request_id)
        st = disposal_state(self.repo.disposal_events(request_id))
        case_id = req["case_id"]
        if st["state"] == "executed":
            if not st["bytes_remaining"]:
                raise ValidationError("request is already executed and no bytes remain")
            remaining = self._remove_bytes(st["bytes_remaining"])
            self._anchor(self.repo.append_disposal_event(request_id, "bytes_removed", "", {"bytes_remaining": remaining},
                                                         principal.actor_id, self.clock(), case_id))
            return self.get_disposal(principal, request_id)
        if st["state"] != "approved":
            raise ValidationError(f"request is {st['state']}; only an approved request can be executed")
        self._require_eligible(case_id)
        items = [{"evidence_id": e.id, "sha256": e.sha256, "size_bytes": e.size_bytes} for e in self.repo.list_evidence(case_id)]
        ids = [i["evidence_id"] for i in items]
        detail = {"items": len(items), "bytes": sum(i["size_bytes"] for i in items), "bytes_remaining": ids}
        self._anchor(self.repo.record_disposal(request_id, case_id, items, detail, principal.actor_id, self.clock()))
        remaining = self._remove_bytes(ids)
        self._anchor(self.repo.append_disposal_event(request_id, "bytes_removed", "", {"bytes_remaining": remaining},
                                                     principal.actor_id, self.clock(), case_id))
        return self.get_disposal(principal, request_id)

    def _remove_bytes(self, evidence_ids: list) -> list:
        remaining = []
        for eid in evidence_ids:
            try:
                self.store.dispose_object(eid)
            except (OSError, ValidationError):
                remaining.append(eid)
        return remaining
