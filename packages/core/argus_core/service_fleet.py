"""Endpoint enrollment and governed collection (mixed into EvidenceService). docs/ENDPOINTS.md.

Rules (each one is tested):
- Enrollment needs a single-use, expiring token created by an administrator. The endpoint receives a credential once, and the server keeps
  only its SHA-256. A revoked endpoint can no longer authenticate, and its pending jobs are never delivered.
- An examiner requests a collection into a case they belong to, naming one reviewed profile whose platform matches the endpoint. Nothing
  else can be requested: there is no command, script or free path.
- Profiles marked `requires_approval` (personal data) need a different examiner to approve, and a rejection needs a reason.
- A job is signed. It names the profile and the SHA-256 of its definition and expires after 24 hours.
- Every uploaded file must be an expected path of that profile and within its limits. It goes through the normal ingest path with the
  agent-declared SHA-256 checked against the server's own hash, and custody records the endpoint, the profile and the source path. The
  requester's permission and case membership are checked again at upload time.
- On completion the agent's manifest is compared with what the server received. A mismatch fails the job rather than looking complete."""
from __future__ import annotations

import os
import threading
import uuid
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Optional

from . import fleet as F
from . import incidents as I
from . import licensing
from .auth import Permission, Principal
from .authz_gate import requires
from .errors import AuthenticationError, AuthorizationError, ValidationError

ONLINE_WINDOW_MIN = 15
_UPLOAD_LOCK = threading.Lock()
_MANIFEST_MAX = 20000


def _ts(iso: str) -> datetime:
    return datetime.fromisoformat(iso.replace("Z", "+00:00"))


def _short(v: Any, what: str, n: int = 128) -> str:
    if not isinstance(v, str) or not v.strip() or len(v) > n or any(ord(c) < 32 for c in v):
        raise ValidationError(f"{what} must be printable text (1..{n} characters)")
    return v.strip()


class FleetServiceMixin:
    repo: Any
    store: Any
    clock: Any
    _anchor: Any

    _catalog_cache: Optional[dict] = None
    _signer: Optional[F.JobSigner] = None

    # ---- shared ---------------------------------------------------------------------------------------------------------------------
    def collection_catalog(self) -> dict:
        if self._catalog_cache is None:
            self._catalog_cache = F.load_catalog(getattr(self, "collector_dir", None))
        return self._catalog_cache

    def job_signer(self) -> F.JobSigner:
        if self._signer is None:
            path = getattr(self, "endpoint_key_path", None) or Path(self.store.root).parent / "keys" / "endpoint-jobs.ed25519"
            self._signer = F.JobSigner(Path(path))
        return self._signer

    def _endpoint_view(self, d: dict) -> dict:
        d = {k: v for k, v in d.items() if k != "credential_sha256"}
        if d.get("revoked_at"):
            d["status"] = "revoked"
        elif d.get("last_seen") and _ts(self.clock()) - _ts(d["last_seen"]) <= timedelta(minutes=ONLINE_WINDOW_MIN):
            d["status"] = "online"
        else:
            d["status"] = "offline"
        return d

    def _job_view(self, row: dict) -> dict:
        st = F.job_state(row, self.repo.collection_events(row["id"]), self.clock())
        out = {k: v for k, v in row.items() if k not in ("signed",)}
        out.update(st)
        try:
            ep = self.repo.get_endpoint_row(row["endpoint_id"])
            out["endpoint_hostname"] = ep["hostname"]
        except Exception:  # noqa: BLE001
            out["endpoint_hostname"] = None
        return out

    # ---- catalogue ------------------------------------------------------------------------------------------------------------------
    @requires(Permission.ENDPOINT_READ)
    def collection_profiles(self, principal: Principal) -> list:
        out = []
        for e in self.collection_catalog().values():
            p = e["profile"]
            out.append({"id": p["id"], "version": str(p["version"]), "title": p["title"], "platform": p["platform"], "description": p["description"],
                        "requires_approval": p["requires_approval"], "privacy_note": p.get("privacy_note", ""), "limitations": p.get("limitations", ""),
                        "max_files": p["max_files"], "max_file_bytes": p["max_file_bytes"], "max_total_bytes": p["max_total_bytes"],
                        "items": p["items"], "snapshots": p.get("snapshots", []), "sha256": e["sha256"]})
        return out

    # ---- enrollment tokens (admin) --------------------------------------------------------------------------------------------------
    @requires(Permission.ENDPOINT_MANAGE)
    def create_enrollment_token(self, principal: Principal, label: str, ttl_hours: int = 24) -> dict:
        if isinstance(ttl_hours, bool) or not isinstance(ttl_hours, int) or not 1 <= ttl_hours <= 168:
            raise ValidationError("ttl_hours must be 1..168")
        token = F.new_secret(F.ENROLL_PREFIX)
        now = self.clock()
        row = {"id": str(uuid.uuid4()), "token_sha256": F.secret_hash(token), "label": I.text(label, "label", max_len=200), "created_by": principal.actor_id,
               "created_at": now, "expires_at": (_ts(now) + timedelta(hours=ttl_hours)).isoformat(timespec="microseconds")}
        self._anchor(self.repo.create_enrollment_token(row))
        return {"id": row["id"], "label": row["label"], "created_by": row["created_by"], "created_at": row["created_at"], "expires_at": row["expires_at"],
                "token": token, "job_public_key": self.job_signer().public_key_b64()}

    @requires(Permission.ENDPOINT_MANAGE)
    def list_enrollment_tokens(self, principal: Principal) -> list:
        now = self.clock()
        out = []
        for t in self.repo.enrollment_tokens():
            t["state"] = "used" if t["used_by_endpoint"] else "revoked" if t["revoked_at"] else "expired" if now >= t["expires_at"] else "active"
            out.append(t)
        return out

    @requires(Permission.ENDPOINT_MANAGE)
    def revoke_enrollment_token(self, principal: Principal, token_id: str) -> dict:
        self._anchor(self.repo.revoke_enrollment_token(token_id, principal.actor_id, self.clock()))
        return next(t for t in self.list_enrollment_tokens(principal) if t["id"] == token_id)

    # ---- endpoints ------------------------------------------------------------------------------------------------------------------
    @requires(Permission.ENDPOINT_READ)
    def list_endpoints(self, principal: Principal) -> list:
        return [self._endpoint_view(d) for d in self.repo.list_endpoints()]

    @requires(Permission.ENDPOINT_READ)
    def get_endpoint(self, principal: Principal, endpoint_id: str) -> dict:
        return self._endpoint_view(self.repo.get_endpoint_row(endpoint_id))

    @requires(Permission.ENDPOINT_MANAGE)
    def revoke_endpoint(self, principal: Principal, endpoint_id: str, reason: str) -> dict:
        self._anchor(self.repo.revoke_endpoint(endpoint_id, I.text(reason, "reason", max_len=2000), principal.actor_id, self.clock()))
        return self._endpoint_view(self.repo.get_endpoint_row(endpoint_id))

    # ---- collections (examiners) ----------------------------------------------------------------------------------------------------
    @requires(Permission.ENDPOINT_COLLECT, "case", "case_id")
    def request_collection(self, principal: Principal, case_id: str, endpoint_id: str, profile_id: str, reason: str) -> dict:
        ep = self.repo.get_endpoint_row(endpoint_id)
        if ep["revoked_at"]:
            raise ValidationError("the endpoint is revoked")
        entry = self.collection_catalog().get(profile_id)
        if entry is None:
            raise ValidationError("unknown collection profile")
        if entry["profile"]["platform"] != ep["os"]:
            raise ValidationError(f"profile {profile_id} is for {entry['profile']['platform']}; the endpoint runs {ep['os']}")
        if case_id in self.repo.disposed_case_ids():
            raise ValidationError("the evidence of this case was disposed of; no new evidence is accepted")
        job_id, now = str(uuid.uuid4()), self.clock()
        expires = (_ts(now) + timedelta(hours=F.JOB_TTL_HOURS)).isoformat(timespec="microseconds")
        body = F.job_body(job_id, endpoint_id, entry, now, expires)
        row = {"id": job_id, "case_id": case_id, "endpoint_id": endpoint_id, "profile_id": profile_id, "profile_version": body["profile_version"],
               "profile_sha256": entry["sha256"], "reason": I.text(reason, "reason", max_len=2000), "requires_approval": entry["profile"]["requires_approval"],
               "requested_by": principal.actor_id, "requested_at": now, "expires_at": expires, "signed": body, "signature": self.job_signer().sign(body)}
        self._anchor(self.repo.create_collection_job(row))
        return self._job_view(self.repo.get_collection_job_row(job_id))

    @requires(Permission.COLLECTION_READ, "case", "case_id")
    def list_case_collections(self, principal: Principal, case_id: str) -> list:
        return [self._job_view(r) for r in self.repo.collection_jobs_of_cases([case_id])]

    @requires(Permission.COLLECTION_READ)
    def list_my_collections(self, principal: Principal) -> list:
        return [self._job_view(r) for r in self.repo.collection_jobs_of_cases([c.id for c in self.repo.cases_for(principal.actor_id)])]

    @requires(Permission.COLLECTION_READ, "collection", "job_id")
    def get_collection(self, principal: Principal, job_id: str) -> dict:
        v = self._job_view(self.repo.get_collection_job_row(job_id))
        v["events"] = self.repo.collection_events(job_id)
        return v

    @requires(Permission.ENDPOINT_COLLECT, "collection", "job_id")
    def decide_collection(self, principal: Principal, job_id: str, decision: str, note: str = "") -> dict:
        row = self.repo.get_collection_job_row(job_id)
        st = self._job_view(row)
        if st["state"] != "pending_approval":
            raise ValidationError(f"the collection is {st['state']}, not awaiting approval")
        if row["requested_by"] == principal.actor_id:
            raise ValidationError("two-person rule: the requester cannot decide their own collection")
        decision = I.choice(decision, ("approve", "reject"), "decision")
        note = I.text(note, "note", required=decision == "reject", max_len=2000)
        kind = "approved" if decision == "approve" else "rejected"
        self._anchor(self.repo.append_collection_event(job_id, kind, {"note": note}, principal.actor_id, self.clock(), row["case_id"]))
        return self.get_collection(principal, job_id)

    @requires(Permission.ENDPOINT_COLLECT, "collection", "job_id")
    def cancel_collection(self, principal: Principal, job_id: str, note: str) -> dict:
        row = self.repo.get_collection_job_row(job_id)
        st = self._job_view(row)
        if st["state"] not in ("pending_approval", "ready", "delivered"):
            raise ValidationError(f"the collection is {st['state']} and cannot be cancelled")
        self._anchor(self.repo.append_collection_event(job_id, "cancelled", {"note": I.text(note, "note", max_len=2000)}, principal.actor_id,
                                                       self.clock(), row["case_id"]))
        return self.get_collection(principal, job_id)

    # ---- endpoint side (authenticated by the endpoint credential, not a user session) ----------------------------------------------
    def enroll_endpoint(self, token: str, hostname: str, os_name: str, arch: str, agent_version: str) -> dict:
        licensing.check(self.license_state(), "endpoint.manage")
        if not F.looks_like(F.ENROLL_PREFIX, token):
            raise AuthenticationError("invalid enrollment token")
        t = self.repo.enrollment_token_by_hash(F.secret_hash(token))
        now = self.clock()
        if t is None or t["revoked"] or t["used"] or now >= t["expires_at"]:
            if t is not None:
                self._anchor(self.repo.append_audit(now, "anonymous", "endpoint.enrollment_refused", "enrollment_token", t["id"],
                                                    {"reason": "revoked" if t["revoked"] else "used" if t["used"] else "expired"}))
            raise AuthenticationError("invalid enrollment token")
        if os_name not in F.PLATFORMS:
            raise ValidationError(f"os must be one of {F.PLATFORMS}")
        cred = F.new_secret(F.CRED_PREFIX)
        row = {"id": str(uuid.uuid4()), "enrollment_token_id": t["id"], "credential_sha256": F.secret_hash(cred), "hostname": _short(hostname, "hostname", 255),
               "os": os_name, "arch": _short(arch, "arch", 32), "agent_version": _short(agent_version, "agent_version", 64), "enrolled_at": now}
        self._anchor(self.repo.enroll_endpoint(row))
        return {"endpoint_id": row["id"], "credential": cred, "job_public_key": self.job_signer().public_key_b64()}

    def authenticate_endpoint(self, credential: str) -> dict:
        if not F.looks_like(F.CRED_PREFIX, credential):
            raise AuthenticationError("invalid endpoint credential")
        ep = self.repo.endpoint_by_credential(F.secret_hash(credential))
        if ep is None or ep["revoked_at"]:
            raise AuthenticationError("invalid endpoint credential")
        return ep

    def endpoint_heartbeat(self, ep: dict, agent_version: str, info: Optional[dict] = None) -> dict:
        info = {k: v for k, v in (info or {}).items() if isinstance(k, str) and len(k) <= 40 and isinstance(v, (str, int, float, bool))
                and (not isinstance(v, str) or len(v) <= 200)}
        if len(info) > 20:
            raise ValidationError("at most 20 info fields")
        self.repo.record_heartbeat(ep["id"], self.clock(), _short(agent_version, "agent_version", 64), info)
        return {"endpoint_id": ep["id"], "server_time": self.clock()}

    def endpoint_jobs(self, ep: dict) -> list:
        out = []
        for row in self.repo.collection_jobs_of_endpoint(ep["id"]):
            st = self._job_view(row)
            if st["state"] not in ("ready", "delivered"):
                continue
            if st["state"] == "ready":
                self._anchor(self.repo.append_collection_event(row["id"], "delivered", {}, f"endpoint:{ep['id']}", self.clock(), row["case_id"]))
            out.append({"job": row["signed"], "signature": row["signature"],
                        "uploaded": [{"path": a["path"], "sha256": a["sha256"]} for a in st["artifacts"]]})
        return out

    def _endpoint_job(self, ep: dict, job_id: str) -> tuple:
        try:
            row = self.repo.get_collection_job_row(job_id)
        except Exception:  # noqa: BLE001
            raise AuthorizationError("access denied") from None
        if row["endpoint_id"] != ep["id"]:
            raise AuthorizationError("access denied")
        st = self._job_view(row)
        if st["state"] != "delivered":
            raise ValidationError(f"the collection is {st['state']}; it does not accept uploads or completion")
        return row, st

    def endpoint_upload(self, ep: dict, job_id: str, path: str, declared_sha256: Optional[str], upload_path: str, mtime: Optional[str] = None) -> dict:
        if not isinstance(declared_sha256, str) or len(declared_sha256) != 64:
            raise ValidationError("declared_sha256 is required")
        if mtime is not None and (not isinstance(mtime, str) or len(mtime) > 40):
            raise ValidationError("mtime must be an ISO time")
        with _UPLOAD_LOCK:
            row, st = self._endpoint_job(ep, job_id)
            entry = self.collection_catalog().get(row["profile_id"])
            if entry is None or entry["sha256"] != row["profile_sha256"]:
                raise ValidationError("the profile changed on the server since the job was issued; request a new collection")
            prof = entry["profile"]
            if not F.path_allowed(prof, path):
                self._anchor(self.repo.append_audit(self.clock(), f"endpoint:{ep['id']}", "endpoint.upload_refused", "collection", job_id,
                                                    {"reason": "path_not_in_profile", "path": str(path)[:300]}))
                raise ValidationError("the path is not part of this collection profile")
            if any(a["path"] == path for a in st["artifacts"]):
                raise ValidationError("this path was already uploaded for this collection")
            size = os.path.getsize(upload_path)
            if size > prof["max_file_bytes"]:
                raise ValidationError("the file exceeds the profile's max_file_bytes")
            if len(st["artifacts"]) + 1 > prof["max_files"] or sum(a["size_bytes"] for a in st["artifacts"]) + size > prof["max_total_bytes"]:
                raise ValidationError("the profile's file count or total size limit is reached")
            licensing.check(self.license_state(), "evidence.ingest")
            self._actor_may(row["requested_by"], Permission.EVIDENCE_INGEST, row["case_id"])        # the requester, re-checked now
            acq = {"method": "endpoint_collection", "endpoint_id": ep["id"], "hostname": ep["hostname"], "endpoint_os": ep["os"], "collection_id": job_id,
                   "profile_id": prof["id"], "profile_version": str(prof["version"]), "profile_sha256": entry["sha256"], "source_path": path,
                   "source_mtime": mtime, "requested_by": row["requested_by"]}
            rec = self._ingest_as(f"endpoint:{ep['id']}", row["case_id"], upload_path, original_filename=(path[len(F.SNAPSHOT_PREFIX):] if path.startswith(F.SNAPSHOT_PREFIX) else path.rsplit("/", 1)[-1]) or "collected",
                                  source_description=f"Collected from {ep['hostname']} ({ep['id']}) path {path} by profile {prof['id']} "
                                                     f"v{prof['version']}, collection {job_id}",
                                  acquisition=acq, declared_sha256=declared_sha256.lower(), declared_size=size)
            self._anchor(self.repo.append_collection_event(job_id, "artifact", {"path": path, "evidence_id": rec.id, "sha256": rec.sha256,
                                                                                 "size_bytes": rec.size_bytes},
                                                           f"endpoint:{ep['id']}", self.clock(), row["case_id"]))
            return {"evidence_id": rec.id, "sha256": rec.sha256, "size_bytes": rec.size_bytes}

    def endpoint_complete(self, ep: dict, job_id: str, manifest: dict) -> dict:
        with _UPLOAD_LOCK:                       # serialised with uploads: a job cannot complete while a file is being recorded
            return self._endpoint_complete(ep, job_id, manifest)

    def _endpoint_complete(self, ep: dict, job_id: str, manifest: dict) -> dict:
        row, st = self._endpoint_job(ep, job_id)
        if not isinstance(manifest, dict) or set(manifest) - {"collected", "skipped", "errors"}:
            raise ValidationError("manifest has collected, skipped and errors")
        lists = {k: manifest.get(k) or [] for k in ("collected", "skipped", "errors")}
        if any(not isinstance(v, list) for v in lists.values()) or sum(len(v) for v in lists.values()) > _MANIFEST_MAX:
            raise ValidationError("manifest lists are too long or malformed")
        for item in lists["collected"]:
            if not isinstance(item, dict) or not isinstance(item.get("path"), str) or not isinstance(item.get("sha256"), str):
                raise ValidationError("each collected entry has path and sha256")
        for k in ("skipped", "errors"):
            for item in lists[k]:
                if not isinstance(item, dict) or not isinstance(item.get("path", item.get("glob", "")), str) or not isinstance(item.get("reason", ""), str):
                    raise ValidationError(f"each {k} entry has path (or glob) and reason")
        clean = {k: [{kk: str(vv)[:600] for kk, vv in i.items() if kk in ("path", "glob", "sha256", "reason")} for i in v] for k, v in lists.items()}
        claimed = {(i["path"], i["sha256"].lower()) for i in clean["collected"]}
        received = {(a["path"], a["sha256"]) for a in st["artifacts"]}
        actor, now = f"endpoint:{ep['id']}", self.clock()
        if claimed != received:
            detail = {"reason": "manifest_mismatch", "missing_on_server": sorted(p for p, _ in claimed - received)[:200],
                      "not_in_manifest": sorted(p for p, _ in received - claimed)[:200], "manifest": clean}
            self._anchor(self.repo.append_collection_event(job_id, "failed", detail, actor, now, row["case_id"]))
        else:
            self._anchor(self.repo.append_collection_event(job_id, "completed", {"files": len(received), "skipped": len(clean["skipped"]),
                                                                                  "errors": len(clean["errors"]), "manifest": clean},
                                                           actor, now, row["case_id"]))
        return {k: v for k, v in self._job_view(self.repo.get_collection_job_row(job_id)).items() if k in ("id", "state", "failure", "artifacts")}
