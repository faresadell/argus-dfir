"""Evidence ingestion and integrity service (no web framework dependency)."""
from __future__ import annotations

import functools
import dataclasses
import hashlib
import io
import inspect
import logging
import os
import re
import shutil
import tempfile
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional

from . import licensing
from .authz_gate import requires  # noqa: F401  (re-exported: service.requires)
from .service_incident import IncidentServiceMixin
from .service_retention import RetentionServiceMixin
from .service_hunt import HuntServiceMixin
from .service_fleet import FleetServiceMixin
from .service_identity import IdentityServiceMixin
from .service_support import SupportServiceMixin
from .service_export import ExportServiceMixin
from .anchors import AnchorLog, analyze as analyze_anchors
from .auth import NON_SEAT_ROLES, Authenticator, Permission, Principal, ROLE_PERMISSIONS, Role
from .config import Config
from .analysis import AdapterRegistry, default_registry, identify, run_isolated
from .analysis.filetype import KIND_EXT
from .errors import (AuthenticationError, AuthorizationError, EvidenceIntegrityError, NotFoundError,
                     QuotaExceededError, ToolUnavailableError, ValidationError)
from .hashchain import verify_chain
from .models import (AnalysisJob, JobView, AnalysisRun, Case, ChainReport, CustodyEvent, EvidenceRecord, Finding, FindingReview,
                     IntegrityResult, Observation, ReportRecord, finding_status)
from . import reporting
from .graph.view import graph_provenance, relationship_view
from .repository import SqliteRepository
from .repository_api import Appended, EvidenceRepository
from .store import EvidenceStore
from .streamhash import CHUNK, hash_file
from argus_core import compat

DEFAULT_MAX_BYTES = 64 * 1024**3  # fail-closed ceiling; override explicitly per deployment
CONTEXTS = ("pre_job", "post_job", "periodic", "manual")
_CTRL = re.compile(r"[\x00-\x1f\x7f]")


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")




log = logging.getLogger("argus.service")


def sanitize_filename(name: str) -> str:
    base = _CTRL.sub("", name.replace("\\", "/").split("/")[-1]).strip()
    if base in ("", ".", ".."):
        return "unnamed"
    return base[:255]


_DERIVED_LOCK = threading.Lock()


class EvidenceService(IncidentServiceMixin, RetentionServiceMixin, HuntServiceMixin, FleetServiceMixin, IdentityServiceMixin,
                      SupportServiceMixin, ExportServiceMixin):
    def __init__(self, repo: EvidenceRepository, store: EvidenceStore, anchors: AnchorLog,
                 authenticator: Authenticator, *, clock: Callable[[], str] = utc_now, chunk_size: int = CHUNK,
                 max_bytes: int = DEFAULT_MAX_BYTES, registry: Optional[AdapterRegistry] = None,
                 work_dir: Optional[str] = None, inprocess_analysis: bool = True, max_queued_jobs: int = 50,
                 job_max_attempts: int = 3, worker_report_ttl_s: int = 180,
                 max_pending_graph: int = 20, engine_agents=None, engine_tools=None, max_pending_engine: int = 50,
                 engine_adapter_mode: Optional[str] = None, license_keys: Optional[dict] = None,
                 license_required: bool = False, retention_days: Optional[int] = None) -> None:
        if not isinstance(authenticator, Authenticator):
            raise AuthenticationError("an Authenticator is required (there is no anonymous mode)")
        self.repo, self.store, self.anchors, self.authenticator = repo, store, anchors, authenticator
        self.clock, self.chunk_size, self.max_bytes = clock, chunk_size, max_bytes
        self.registry = registry or default_registry()
        self.work_dir = work_dir
        self.inprocess_analysis, self.max_queued_jobs = inprocess_analysis, max_queued_jobs
        self.job_max_attempts, self.worker_report_ttl_s = job_max_attempts, worker_report_ttl_s
        self.max_pending_graph = max_pending_graph
        self.max_pending_engine = max_pending_engine
        # Licensing (licensing.py): verifying keys and whether a licence is mandatory (production). Enforced in _authorize.
        self.license_keys = dict(license_keys or {})
        self.license_required = bool(license_required)
        if retention_days is not None and (isinstance(retention_days, bool) or not isinstance(retention_days, int) or not 1 <= retention_days <= 36500):
            raise ValidationError("retention_days must be 1..36500 or None")
        self.retention_days = retention_days      # None: disposal is disabled (service_retention.py)
        if engine_adapter_mode not in (None, "worker", "inprocess", "disabled"):
            raise ValidationError("engine_adapter_mode must be worker, inprocess or disabled")
        # How engine analysis tools execute: through the durable worker queue (API deployments), in this process (CLI/dev) or not at all (policy).
        self.engine_adapter_mode = engine_adapter_mode or ("inprocess" if inprocess_analysis else "worker")
        self._engine_regs = (engine_agents, engine_tools) if engine_agents is not None and engine_tools is not None else None
        self._anchor_unjournaled: list = []          # anchor tuples that failed AND could not even be journaled (lost on process exit; detection remains)
        self._anchor_last_error: Optional[str] = None
        if hasattr(authenticator, "set_anchor"):
            authenticator.set_anchor(self._anchor)  # login/logout/user events land in the external anchor log too

    @classmethod
    def open(cls, data_dir: str | os.PathLike, authenticator: Authenticator, **kw) -> "EvidenceService":
        d = Path(data_dir)
        d.mkdir(parents=True, exist_ok=True, mode=0o700)
        repo = SqliteRepository(d / "argus-dev.sqlite3")
        return cls(repo, EvidenceStore(d / "store"), AnchorLog(d / "anchors"), _resolve(authenticator, repo), **kw)

    @classmethod
    def from_config(cls, cfg: Config, authenticator: Authenticator, **kw) -> "EvidenceService":
        d = cfg.data_dir
        d.mkdir(parents=True, exist_ok=True, mode=0o700)
        if cfg.backend == "sqlite":
            repo: EvidenceRepository = SqliteRepository(d / "argus-dev.sqlite3")
        else:
            from .repository_pg import PostgresRepository  # lazy: needs psycopg
            repo = PostgresRepository(cfg.database_url)
        kw.setdefault("max_bytes", cfg.max_upload_bytes)
        kw.setdefault("license_keys", licensing.trusted_keys(cfg.license_keys_file))
        kw.setdefault("license_required", cfg.env != "development")
        kw.setdefault("retention_days", cfg.retention_days)
        svc = cls(repo, EvidenceStore(d / "store"), AnchorLog(d / "anchors"), _resolve(authenticator, repo), **kw)
        if cfg.export_key_file:
            from .export import ExportSigner
            svc.export_signer = ExportSigner.from_file(cfg.export_key_file)   # ConfigError (fail closed) if unreadable or too open
        return svc

    _SCOPED = ("case", "evidence", "run", "finding", "report", "job", "graph_request", "artifact", "entity", "relationship",
               "engine_request", "engine_task", "incident", "incident_task", "hunt", "ioc_set", "hunt_run", "collection")

    def _case_of(self, kind: str, target: str) -> str:
        r = self.repo
        if kind == "case":
            return r.get_case(target).id
        if kind == "evidence":
            return r.get_evidence(target).case_id
        if kind == "run":
            return r.get_run(target).case_id
        if kind == "finding":
            return r.get_finding(target).case_id
        if kind == "report":
            return r.get_report(target).case_id
        if kind == "job":
            return r.get_job(target).job.case_id
        if kind == "graph_request":
            return r.get_graph_request(target).case_id
        if kind == "engine_request":
            return r.get_engine_request(target)["case_id"]
        if kind == "engine_task":
            return r.get_engine_task(target)["case_id"]
        if kind == "artifact":
            return r.get_artifact(target).case_id
        if kind == "entity":
            return r.get_entity(target).case_id
        if kind == "relationship":
            return r.get_relationship(target).case_id
        if kind == "incident":
            return r.get_incident_row(target)["case_id"]
        if kind == "incident_task":
            return r.get_incident_row(r.get_incident_task_row(target)["incident_id"])["case_id"]
        if kind == "hunt":
            return r.get_hunt_row(target)["case_id"]
        if kind == "ioc_set":
            return r.get_ioc_set_row(target)["case_id"]
        if kind == "hunt_run":
            return r.get_hunt_run_row(target)["case_id"]
        if kind == "collection":
            return r.get_collection_job_row(target)["case_id"]
        raise ValidationError(f"unknown target kind {kind!r}")

    def _deny(self, principal, permission: Permission, target_kind, target, reason: str) -> None:
        self._anchor(self.repo.append_audit(
            self.clock(), principal.actor_id, "authz_denied", target_kind or "service",
            (_CTRL.sub("?", str(target))[:128] if target else "-"),
            {"permission": permission.value, "reason": reason, "roles": sorted(r.value for r in principal.roles)}))
        raise AuthorizationError(f"permission denied: {permission.value}" if reason == "role"
                                 else "access denied")

    def _authorize(self, principal, permission: Permission, target_kind: Optional[str] = None,
                   target: Optional[str] = None) -> None:
        """Authentication, then role permission, then (for case-scoped objects) case membership. An unknown id
        and a case the caller is not a member of are indistinguishable ('access denied') so ids cannot be probed.
        Admins keep integrity/access-administration oversight on every case (auth.ADMIN_OVERSIGHT) but need
        membership for everything else."""
        if not isinstance(principal, Principal):
            raise AuthenticationError("an authenticated principal is required")
        if not self.authenticator.is_current(principal):
            raise AuthenticationError("principal is not current (revoked, disabled or not issued by this authenticator)")
        if not principal.can(permission):
            self._deny(principal, permission, target_kind, target, "role")
        if target_kind in self._SCOPED and target is not None and not principal.has_oversight(permission):
            try:
                case_id = self._case_of(target_kind, target)
            except NotFoundError:
                self._deny(principal, permission, target_kind, target, "unknown_or_no_access")
            if not self.repo.has_case_access(case_id, principal.actor_id):
                self._deny(principal, permission, target_kind, target, "unknown_or_no_access")
        self._license_gate(principal, permission, target_kind, target)

    # ---- licensing (licensing.py; docs/LICENSING.md) ---------------------------------------------------------------
    def license_state(self) -> dict:
        """Current licence state from the newest installed document. A stored document that no longer verifies (key removed, tampered row)
        yields state `invalid`, which is read-only: it never falls back to development mode."""
        row = self.repo.latest_license()
        lic, err = None, None
        if row is not None:
            try:
                lic = licensing.verify(row["document"], self.license_keys)
            except ValidationError as e:
                err = f"installed licence does not verify: {e}"
        st = licensing.evaluate(lic, now=self.clock(), newest_audit_at=self.repo.newest_audit_at(), production=self.license_required,
                                error=err)
        if row is not None:
            st["installed_at"], st["installed_by"], st["document_sha256"] = row["installed_at"], row["installed_by"], row["document_sha256"]
        return st

    def _license_gate(self, principal, permission: Permission, target_kind, target) -> None:
        if permission.value not in licensing.WRITE_PERMISSIONS:
            return
        st = self.license_state()
        try:
            licensing.check(st, permission.value)
        except licensing.LicenseError as e:
            self._anchor(self.repo.append_audit(self.clock(), principal.actor_id, "license_denied", target_kind or "-", target or "-",
                                                {"permission": permission.value, "state": st["state"], "code": e.code}))
            raise

    def _seats_in_use(self) -> int:
        return sum(1 for u in self.repo.list_users() if not u.disabled and any(r not in NON_SEAT_ROLES for r in u.roles))

    def _check_seat(self, extra: int = 1) -> None:
        st = self.license_state()
        lic = st.get("license")
        if st["state"] == "development" or not lic or lic.get("seats") is None:
            return
        if self._seats_in_use() + extra > lic["seats"]:
            raise licensing.LicenseError(f"seat limit reached ({lic['seats']} examiner seat(s) licensed); existing accounts are unaffected",
                                         code="license_seats")

    @requires(Permission.SELF_SERVICE)
    def license_status(self, principal: Principal) -> dict:
        st = self.license_state()
        lic = st.get("license") or {}
        st["usage"] = {"seats_used": self._seats_in_use(), "seats_licensed": lic.get("seats"), "cases": self.repo.count_cases(),
                       "max_cases": lic.get("max_cases")}
        return st

    @requires(Permission.LICENSE_MANAGE)
    def install_license(self, principal: Principal, document: str) -> dict:
        """Verify and record a licence. An expired or not-yet-valid licence is refused here (installing it could only reduce access);
        a valid one becomes current at once."""
        if not isinstance(document, str):
            raise ValidationError("licence document must be text")
        lic = licensing.verify(document, self.license_keys)
        st = licensing.evaluate(lic, now=self.clock(), newest_audit_at=self.repo.newest_audit_at(), production=True)
        if st["state"] != "active":
            raise ValidationError(f"licence not installed: {st['reason']}")
        self._anchor(self.repo.record_license_install(license_id=lic.license_id, document=document, actor=principal.actor_id, at=self.clock(),
                                                      details={"plan": lic.plan, "customer": lic.customer, "not_after": lic.not_after.isoformat(),
                                                               "key_id": lic.key_id}))
        return self.license_status(principal)

    def _anchor(self, appended: Appended) -> None:
        """Write the external anchor lines for entries that are ALREADY committed. Phase 18: an OSError here (full disk, permissions, anchor medium
        gone) can no longer turn a committed operation into a reported failure (which invited unsafe retries and, for ingest, deleted evidence).
        The failed tuples are journaled for an explicit, verified replay (`storecheck --repair --retry-anchors`); the chain entries stay in the
        database, so an un-anchored entry is always detectable by comparing the chain with the anchor log (docs/spec/PHASE18_REVIEW.md, I2/I3)."""
        failed: list = []
        err: Optional[BaseException] = None
        for chain, seq, h in appended:
            try:
                self.anchors.append(chain, seq, h)
            except OSError as e:
                failed.append((chain, seq, h))
                err = e
        if not failed:
            return
        self._anchor_last_error = f"{type(err).__name__}: {err}"[:200]
        log.error("anchor write failed after commit (%d entr%s not anchored): %s", len(failed), "y" if len(failed) == 1 else "ies", self._anchor_last_error)
        try:
            self.anchors.journal_add(failed, self.clock())
        except OSError as e2:
            self._anchor_unjournaled.extend(failed)
            log.critical("anchor journal write failed as well (%s): the un-anchored entries remain detectable from the database chain only", type(e2).__name__)

    def anchor_status(self) -> dict:
        """Honest anchor state of THIS process/node: pending journal lines, lost-from-journal tuples, last error. `fully_anchored` is only a statement
        about these lists; whether every chain entry has an anchor is decided by comparing chains with the anchor log (storecheck)."""
        pend = self.anchors.journal_read()
        return {"pending_journal": len(pend), "pending_unjournaled": len(self._anchor_unjournaled), "last_error": self._anchor_last_error,
                "fully_anchored": not pend and not self._anchor_unjournaled}

    # ---- cases -------------------------------------------------------------
    @requires(Permission.CASE_CREATE, "case")
    def create_case(self, principal: Principal, name: str, description: str = "") -> Case:
        actor = principal.actor_id
        if not isinstance(name, str) or not name.strip():
            raise ValidationError("case name required")
        lic = self.license_state().get("license")
        if lic and lic.get("max_cases") is not None and self.repo.count_cases() >= lic["max_cases"]:
            raise licensing.LicenseError(f"case limit reached ({lic['max_cases']} cases licensed)", code="license_cases")
        case = Case(str(uuid.uuid4()), name.strip(), description, actor, self.clock())
        self._anchor(self.repo.create_case(case))
        return case

    # ---- ingest --------------------------------------------------------------
    @requires(Permission.EVIDENCE_INGEST, "case", "case_id")
    def ingest(self, principal: Principal, case_id: str, source, *, original_filename: Optional[str] = None,
               source_description: str = "", acquisition: Optional[dict] = None,
               declared_sha256: Optional[str] = None, declared_size: Optional[int] = None,
               max_bytes: Optional[int] = None) -> EvidenceRecord:
        return self._ingest_as(principal.actor_id, case_id, source, original_filename=original_filename, source_description=source_description,
                               acquisition=acquisition, declared_sha256=declared_sha256, declared_size=declared_size, max_bytes=max_bytes)

    def _ingest_derived_as(self, actor: str, case_id: str, data: bytes, *, filename: str, parent: EvidenceRecord, provenance: dict) -> tuple:
        """Preserve bytes DERIVED from an existing evidence item (e.g. recovered deleted-file content) as a NEW evidence item of the same case, through the
        normal ingest path (streamed hash, immutable object, read-back check, custody + audit). The actor is re-checked NOW for evidence.ingest and case
        membership; the parent must be in the same case. Idempotent: the same derived content from the same parent/provenance key returns the existing item.
        -> (EvidenceRecord, reused: bool)."""
        self._actor_may(actor[len("engine:"):] if actor.startswith("engine:") else actor, Permission.EVIDENCE_INGEST, case_id)       # the user the engine acts for, re-read now
        if parent.case_id != case_id:
            raise AuthorizationError("parent evidence is not in this case")
        if not data:
            raise ValidationError("nothing to preserve")
        digest = hashlib.sha256(data).hexdigest()
        key = provenance.get("derivation_key")
        with _DERIVED_LOCK:                               # check-then-ingest must be atomic within this process (two tasks can recover the same file at once)
            return self._ingest_derived_locked(actor, case_id, data, digest, key, filename, parent, provenance)

    def _ingest_derived_locked(self, actor, case_id, data, digest, key, filename, parent, provenance) -> tuple:
        for rec in self.repo.list_evidence(case_id):
            a = rec.acquisition or {}
            if rec.sha256 == digest and a.get("derived_from") == parent.id and a.get("derivation_key") == key:
                return rec, True
        acq = {"derived": True, "derived_from": parent.id, "parent_sha256": parent.sha256, **provenance}
        rec = self._ingest_as(actor, case_id, io.BytesIO(data), original_filename=filename, source_description=f"Derived from evidence {parent.id}: {provenance.get('method', 'derivation')}",
                              acquisition=acq, declared_sha256=digest, declared_size=len(data), max_bytes=len(data))
        self._anchor(self.repo.append_audit(self.clock(), actor, "derived_evidence_ingested", "evidence", rec.id,
                                            {"parent": parent.id, "sha256": digest, "size": len(data), "method": provenance.get("method"), "derivation_key": key}))
        return rec, False

    def _ingest_as(self, actor: str, case_id: str, source, *, original_filename: Optional[str] = None,
                   source_description: str = "", acquisition: Optional[dict] = None,
                   declared_sha256: Optional[str] = None, declared_size: Optional[int] = None,
                   max_bytes: Optional[int] = None) -> EvidenceRecord:
        self.repo.get_case(case_id)  # NotFoundError if unknown
        if case_id in self.repo.disposed_case_ids():
            raise ValidationError("the evidence of this case was disposed of under the retention policy; no new evidence is accepted")
        if original_filename is None:
            original_filename = os.path.basename(os.fspath(source)) if not hasattr(source, "read") else "unnamed"
        filename = sanitize_filename(original_filename)
        limit = self.max_bytes if max_bytes is None else max_bytes

        def reject(reason: str, **extra) -> None:
            self._anchor(self.repo.append_audit(self.clock(), actor, "ingest_rejected", "case", case_id,
                                                {"reason": reason, "filename": filename, **extra}))

        evidence_id = str(uuid.uuid4())          # allocated first: the in-flight ownership record names it (Phase 18)
        try:
            staged = self.store.stage(source, max_bytes=limit, chunk_size=self.chunk_size, evidence_id=evidence_id)
        except (QuotaExceededError, ValidationError) as e:
            reject(type(e).__name__)
            raise

        d = staged.digests
        problem = None
        if declared_sha256 is not None and declared_sha256.lower() != d.sha256:
            problem = "declared_sha256_mismatch"
        elif declared_size is not None and declared_size != d.size:
            problem = "declared_size_mismatch"
        if problem:
            self.store.discard(staged)
            reject(problem, computed_sha256=d.sha256, computed_size=d.size)
            raise EvidenceIntegrityError(f"{problem}: computed sha256={d.sha256} size={d.size}")

        try:
            relpath = self.store.commit(staged, evidence_id)
        except BaseException:
            self.store.remove_uncommitted(evidence_id)       # nothing was registered yet: whatever this call created is its own
            self.store.discard(staged)
            raise
        appended: Appended = []
        try:
            # Read back what is now on disk to catch storage-layer corruption before registering.
            back = hash_file(str(self.store.path_for(relpath)), self.chunk_size)
            if back.sha256 != d.sha256 or back.size != d.size:
                raise EvidenceIntegrityError("stored bytes differ from streamed bytes (storage fault)")
            rec = EvidenceRecord(evidence_id, case_id, filename, relpath, d.size, d.sha256, d.sha1, d.md5,
                                 source_description, dict(acquisition or {}), actor, self.clock(), "available")
            appended = self.repo.register_evidence(rec)
        except BaseException:
            # The registration may or may not have committed (a connection can drop after COMMIT). The database decides, never the exception.
            row = self._abandon_ingest(evidence_id, staged)
            if row is None:
                raise
            log.error("evidence %s: registration reported a failure but IS committed; returning the stored record", evidence_id)
            return row
        # ---- HARD BOUNDARY (Phase 18, I1): the registration is committed. Nothing below may delete or move the object. ----
        try:
            self.store.release(staged)
        except OSError:
            log.warning("could not remove the ingest ownership record for %s; storecheck --repair removes it", evidence_id)
        self._anchor(appended)
        return rec

    def _abandon_ingest(self, evidence_id: str, staged):
        """Clean up after a failure around the commit/registration. Returns the stored EvidenceRecord when the database HAS the row (then nothing is
        deleted), else None. The object is removed only when the database positively says there is no row; if that cannot be determined it is KEPT
        (fail closed) together with its ownership record, and the reconciler classifies it later."""
        try:
            row = self.repo.get_evidence(evidence_id)
        except NotFoundError:
            row = None
        except Exception:  # noqa: BLE001 - reference status unknown
            log.error("evidence %s: reference status unknown after a failure; the stored object is KEPT for the reconciler", evidence_id)
            return None
        if row is not None:
            try:
                self.store.release(staged)
            except OSError:
                pass
            return row
        self.store.remove_uncommitted(evidence_id)            # confirmed: no row references it
        try:
            self.store.release(staged)
        except OSError:
            pass
        return None

    # ---- integrity -------------------------------------------------------------
    @requires(Permission.EVIDENCE_VERIFY, "evidence", "evidence_id")
    def verify(self, principal: Principal, evidence_id: str, context: str = "manual") -> IntegrityResult:
        return self.verify_as(principal.actor_id, evidence_id, context)

    def verify_as(self, actor: str, evidence_id: str, context: str = "manual") -> IntegrityResult:
        """The verification itself, for an already-authorized `actor` string. Public service methods reach it through
        `verify` (which authorizes a Principal); the analysis worker, which holds no user credentials, calls it with
        its own `worker:<id>` actor after re-checking the requesting user's access."""
        if context not in CONTEXTS:
            raise ValidationError(f"context must be one of {CONTEXTS}")
        rec = self.repo.get_evidence(evidence_id)
        self._refuse_if_disposed(actor, evidence_id)       # disposed bytes are gone by design: not an integrity failure, never a quarantine
        computed, detail = None, ""
        try:
            path = self.store.path_for(rec.storage_relpath)
            if not path.is_file():
                result, detail = "missing", "stored evidence file not found"
            else:
                digests = hash_file(str(path), self.chunk_size)
                computed = digests.sha256
                if digests.sha256 == rec.sha256 and digests.size == rec.size_bytes:
                    result = "match"
                else:
                    result = "mismatch"
                    detail = ("SHA-256 differs from the recorded hash; size unchanged" if digests.size == rec.size_bytes
                              else f"size {digests.size} vs recorded {rec.size_bytes}")
        except (OSError, ValidationError) as e:
            result, detail = "error", f"{type(e).__name__}: {e}"
        quarantine = result in ("mismatch", "missing")
        at = self.clock()
        self._anchor(self.repo.record_verification(
            evidence_id=evidence_id, expected=rec.sha256, computed=computed, result=result, context=context,
            actor=actor, at=at, detail=detail, quarantine=quarantine))
        state = self.repo.get_evidence(evidence_id).state
        return IntegrityResult(evidence_id, result, rec.sha256, computed, context, at, state, detail)

    def _classify_as(self, actor: str, evidence_id: str) -> dict:
        """Reads at most `HEAD_BYTES` of a stored item to name its type from its signature (read-only, no copy, no tool). The requester is re-checked
        NOW (`evidence.open_for_analysis` + case membership); a quarantined item is refused; the classification is audited."""
        from .engine.classify import HEAD_BYTES, classify_head
        rec = self.repo.get_evidence(evidence_id)
        if actor.startswith("engine:"):
            actor_user = actor[len("engine:"):]
        else:
            actor_user = actor
        self._actor_may(actor_user, Permission.EVIDENCE_OPEN, rec.case_id)
        self._refuse_if_disposed(actor, evidence_id)
        if rec.state != "available":
            raise EvidenceIntegrityError(f"evidence is {rec.state}; it is not read")
        path = self.store.path_for(rec.storage_relpath)
        try:
            fd = compat.os_open(path, os.O_RDONLY, nofollow=True)
            try:
                head = os.read(fd, HEAD_BYTES)
            finally:
                os.close(fd)
        except OSError as e:
            raise EvidenceIntegrityError(f"stored evidence cannot be read ({e.strerror})") from e
        res = classify_head(head, rec.size_bytes)
        self._anchor(self.repo.append_audit(self.clock(), actor, "evidence_classified", "evidence", evidence_id,
                                            {"evidence_type": res["evidence_type"], "signature": res["signature"], "bytes_read": len(head)}))
        return {**res, "evidence_id": rec.id, "evidence_sha256": rec.sha256, "size_bytes": rec.size_bytes, "bytes_read": len(head)}

    def _read_for_parse_as(self, actor: str, evidence_id: str, purpose: str, max_bytes: int) -> dict:
        """Bounded read of the stored evidence for an in-process parser. Same gate as every analysis: requester re-checked now, fresh integrity
        verification must match (audited), read-only O_NOFOLLOW open, at most `max_bytes` read. The original is never written or copied."""
        if not isinstance(max_bytes, int) or not 1 <= max_bytes <= 64 * 1024 * 1024:
            raise ValidationError("bad read limit")
        rec = self.repo.get_evidence(evidence_id)
        self._actor_may(actor[len("engine:"):] if actor.startswith("engine:") else actor, Permission.EVIDENCE_OPEN, rec.case_id)
        path = self._open_for_analysis_as(actor, evidence_id, purpose)
        try:
            fd = compat.os_open(path, os.O_RDONLY, nofollow=True)
            try:
                data = os.read(fd, max_bytes + 1)
                while len(data) <= max_bytes:
                    more = os.read(fd, max_bytes + 1 - len(data))
                    if not more:
                        break
                    data += more
            finally:
                os.close(fd)
        except OSError as e:
            raise EvidenceIntegrityError(f"stored evidence cannot be read ({e.strerror})") from e
        return {"data": data[:max_bytes], "truncated": len(data) > max_bytes, "evidence_id": rec.id, "evidence_sha256": rec.sha256, "size_bytes": rec.size_bytes}

    @requires(Permission.EVIDENCE_OPEN, "evidence", "evidence_id")
    def open_for_analysis(self, principal: Principal, evidence_id: str, purpose: str) -> Path:
        """Fail-closed gate: returns the read-only evidence path only after a fresh passing verification."""
        return self._open_for_analysis_as(principal.actor_id, evidence_id, purpose)

    def _open_for_analysis_as(self, actor: str, evidence_id: str, purpose: str) -> Path:
        """The gate itself, for an already-authorized `actor` (a user's permission was checked by `open_for_analysis`; the Phase 23 engine
        re-checks the requester's access before every attempt and then calls this with its own `engine:<id>` actor)."""
        res = self.verify_as(actor, evidence_id, "pre_job")
        if res.result != "match" or res.state_after != "available":
            self._anchor(self.repo.append_audit(self.clock(), actor, "analysis_access_denied", "evidence",
                                                evidence_id, {"purpose": purpose, "result": res.result,
                                                              "state": res.state_after}))
            raise EvidenceIntegrityError(f"evidence {evidence_id} failed pre-analysis verification: "
                                         f"{res.result}, state={res.state_after}")
        self._anchor(self.repo.append_audit(self.clock(), actor, "analysis_access_granted", "evidence",
                                            evidence_id, {"purpose": purpose}))
        return self.store.path_for(self.repo.get_evidence(evidence_id).storage_relpath)

    # ---- custody / chains --------------------------------------------------------
    @requires(Permission.CUSTODY_READ, "evidence", "evidence_id")
    def custody_log(self, principal: Principal, evidence_id: str) -> list[CustodyEvent]:
        self.repo.get_evidence(evidence_id)
        return self.repo.custody_events(evidence_id)

    def _report(self, chain: str, entries) -> ChainReport:
        r = verify_chain(entries)
        notes: list[str] = []
        try:
            anchors = self.anchors.read(chain)
        except ValueError as e:
            return ChainReport(chain, False, r.checked, 0, None, f"anchor log corrupt: {e}")
        if not r.ok:
            return ChainReport(chain, False, r.checked, len(anchors), r.broken_at_seq, r.reason)
        if entries and not anchors:
            return ChainReport(chain, False, r.checked, 0, None,
                               "no external anchors for a non-empty chain (anchor log missing or wiped)")
        by_seq = {e.seq: e.entry_hash for e in entries}
        for seq, h in anchors:
            if seq not in by_seq:
                return ChainReport(chain, False, r.checked, len(anchors), seq,
                                   "anchored entry missing from chain (truncation or deletion)")
            if by_seq[seq] != h:
                return ChainReport(chain, False, r.checked, len(anchors), seq, "anchored hash differs from chain")
        a = analyze_anchors({e.seq: e.entry_hash for e in entries}, anchors)
        if a["interior_gaps"]:
            g = a["interior_gaps"]
            notes.append(f"{len(g)} entr{'y' if len(g) == 1 else 'ies'} older than the newest anchor have NO anchor line (seq {g[:10]}{'...' if len(g) > 10 else ''}): not fully anchored")
        if entries and (not anchors or anchors[-1][0] < entries[-1].seq):
            notes.append("tail entries newer than the last anchor (e.g. crash between commit and anchor write)")
        return ChainReport(chain, True, r.checked, len(anchors), notes=notes)

    @requires(Permission.CUSTODY_VERIFY, "evidence", "evidence_id")
    def verify_custody_chain(self, principal: Principal, evidence_id: str) -> ChainReport:
        self.repo.get_evidence(evidence_id)
        return self._report(f"custody-{evidence_id}", self.repo.custody_chain(evidence_id))

    @requires(Permission.AUDIT_VERIFY, "audit")
    def verify_audit_chain(self, principal: Principal) -> ChainReport:
        return self._report("audit", self.repo.audit_chain())

    # ---- case membership and reads ---------------------------------------------------------------------------
    @requires(Permission.CASE_READ)
    def list_cases(self, principal: Principal) -> list[Case]:
        return self.repo.cases_for(principal.actor_id)

    @requires(Permission.CASE_READ, "case", "case_id")
    def get_case(self, principal: Principal, case_id: str) -> Case:
        return self.repo.get_case(case_id)

    # ---- case lifecycle (migration 0011) -----------------------------------------------------------------------
    @requires(Permission.CASE_READ)
    def list_case_states(self, principal: Principal) -> list[dict]:
        """The caller's cases with their CURRENT status/name/description (latest append-only case event applied)."""
        return [self.repo.case_state(c.id) for c in self.repo.cases_for(principal.actor_id)]

    @requires(Permission.CASE_READ, "case", "case_id")
    def get_case_state(self, principal: Principal, case_id: str) -> dict:
        st = self.repo.case_state(case_id)
        st["history"] = self.repo.case_events(case_id)
        return st

    @requires(Permission.CASE_UPDATE, "case", "case_id")
    def update_case(self, principal: Principal, case_id: str, *, status: Optional[str] = None, name: Optional[str] = None,
                    description: Optional[str] = None, note: str = "") -> dict:
        """Append a status and/or detail change. Nothing is overwritten: the original case row and every earlier change remain in the history
        and in the audit chain. A value equal to the current one is not recorded as a change."""
        cur = self.repo.case_state(case_id)
        if name is not None and name.strip() == cur["name"]:
            name = None
        if description is not None and description == cur["description"]:
            description = None
        if status is not None and status == cur["status"]:
            status = None
        if status is None and name is None and description is None:
            raise ValidationError("no change: the submitted values equal the current ones")
        if not isinstance(note, str) or len(note) > 2000 or _CTRL.search(note.replace("\n", " ")):
            raise ValidationError("note must be printable text (max 2000 chars)")
        self._anchor(self.repo.record_case_event(case_id=case_id, actor=principal.actor_id, at=self.clock(), status=status, name=name,
                                                 description=description, note=note))
        return self.get_case_state(principal, case_id)

    @requires(Permission.CASE_READ, "case", "case_id")
    def case_activity(self, principal: Principal, case_id: str, limit: int = 100, before_seq: Optional[int] = None,
                      hide_engine_steps: bool = False) -> list[dict]:
        """Audit-chain entries concerning this case (members only). Read-only; the chain itself is verified by an admin (audit.verify).
        hide_engine_steps filters per-task/per-tool engine entries in the query (paging stays correct)."""
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 500:
            raise ValidationError("limit must be 1..500")
        return self.repo.case_audit_events(case_id, limit=limit, before_seq=before_seq, hide_engine_steps=bool(hide_engine_steps))

    @requires(Permission.AUDIT_READ, "audit")
    def list_audit_events(self, principal: Principal, limit: int = 100, before_seq: Optional[int] = None, action: Optional[str] = None,
                          object_type: Optional[str] = None, actor_filter: Optional[str] = None) -> list[dict]:
        """Browse the global audit chain (admins). Bounded, newest first, keyset paging on seq."""
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 500:
            raise ValidationError("limit must be 1..500")
        for v, what in ((action, "action"), (object_type, "object_type"), (actor_filter, "actor")):
            if v is not None and (len(v) > 128 or _CTRL.search(v)):
                raise ValidationError(f"{what} filter is not valid")
        return self.repo.audit_events(limit=limit, before_seq=before_seq, action=action or None, object_type=object_type or None,
                                      actor=actor_filter or None)

    @requires(Permission.CASE_READ)
    def dashboard(self, principal: Principal) -> dict:
        """Operational summary over the caller's OWN cases, computed from recorded rows only. Findings are counted from the latest completed
        investigation of each case (re-runs are not double-counted)."""
        cases = [self.repo.case_state(c.id) for c in self.repo.cases_for(principal.actor_id)]
        by_status: dict = {s: 0 for s in ("open", "in_progress", "on_hold", "closed")}
        ev_total = ev_bytes = ev_quarantined = 0
        req_states: dict = {}
        sev: dict = {s: 0 for s in ("critical", "high", "medium", "low", "info")}
        recent: list = []
        unreviewed = 0
        for c in cases:
            by_status[c["status"]] = by_status.get(c["status"], 0) + 1
            for e in self.repo.list_evidence(c["id"]):
                ev_total += 1
                ev_bytes += e.size_bytes
                ev_quarantined += e.state == "quarantined"
            reqs = self.repo.list_engine_requests(c["id"], 50)
            latest_done = None
            for r in reqs:
                req_states[r["status"]] = req_states.get(r["status"], 0) + 1
                recent.append({"id": r["id"], "case_id": c["id"], "case_name": c["name"], "status": r["status"],
                               "requested_at": r["requested_at"], "finished_at": r["finished_at"],
                               "findings": len((r.get("result") or {}).get("findings") or [])})
                if latest_done is None and r["status"] == "completed" and r.get("result"):
                    latest_done = r
            if latest_done:
                reviews = self._engine_finding_history(latest_done["id"])
                for f in latest_done["result"].get("findings") or []:
                    s = f.get("severity", "info")
                    sev[s] = sev.get(s, 0) + 1
                    if not reviews.get(f.get("item_id")):
                        unreviewed += 1
        recent.sort(key=lambda r: r["requested_at"], reverse=True)
        return {"cases": {"total": len(cases), "by_status": by_status},
                "evidence": {"total": ev_total, "bytes": ev_bytes, "quarantined": ev_quarantined},
                "investigations": {"total": sum(req_states.values()), "by_status": req_states, "recent": recent[:10]},
                "findings": {"by_severity": sev, "total": sum(sev.values()), "unreviewed": unreviewed,
                             "basis": "latest completed investigation of each case"}}

    @requires(Permission.CASE_READ, "evidence", "evidence_id")
    def get_evidence(self, principal: Principal, evidence_id: str) -> EvidenceRecord:
        return self.repo.get_evidence(evidence_id)

    def check_access(self, principal, permission: Permission, target_kind: Optional[str] = None,
                     target: Optional[str] = None) -> None:
        """Runs exactly the checks a service call would (authentication, role, case membership; denials are audited)
        without doing the work. Lets a transport layer refuse BEFORE it queues or streams anything."""
        self._authorize(principal, permission, target_kind, target)

    @requires(Permission.CASE_READ, "case", "case_id")
    def list_evidence(self, principal: Principal, case_id: str) -> list[EvidenceRecord]:
        return self.repo.list_evidence(case_id)

    def _change_access(self, principal: Principal, case_id: str, subject_id: str, action: str) -> None:
        subject = f"user:{_ident_subject(subject_id)}"
        case = self.repo.get_case(case_id)
        if not principal.has_oversight(Permission.CASE_ACCESS_MANAGE) and case.created_by != principal.actor_id:
            self._deny(principal, Permission.CASE_ACCESS_MANAGE, "case", case_id, "not_case_owner")
        if action == "revoke" and subject == case.created_by:
            raise ValidationError("the case creator's access cannot be revoked")
        if action == "grant":
            try:
                target_user = self.repo.get_user(_ident_subject(subject_id))
            except NotFoundError:   # ids outside the account store (development identities) carry no stored role
                target_user = None
            if target_user is not None and "service" in target_user.roles:
                raise ValidationError("a service account cannot be given case access")
        self._anchor(self.repo.record_case_access(case_id=case_id, subject=subject, action=action,
                                                  by_actor=principal.actor_id, at=self.clock()))

    @requires(Permission.CASE_ACCESS_MANAGE, "case", "case_id")
    def grant_case_access(self, principal: Principal, case_id: str, subject_id: str) -> None:
        """Only the case creator or an admin may change membership. The subject is not checked against the
        identity provider (no user directory exists yet): grant only to ids you know."""
        self._change_access(principal, case_id, subject_id, "grant")

    @requires(Permission.CASE_ACCESS_MANAGE, "case", "case_id")
    def revoke_case_access(self, principal: Principal, case_id: str, subject_id: str) -> None:
        self._change_access(principal, case_id, subject_id, "revoke")

    @requires(Permission.CASE_ACCESS_MANAGE, "case", "case_id")
    def case_members(self, principal: Principal, case_id: str) -> list[str]:
        return self.repo.case_members(case_id)

    # ---- analysis ---------------------------------------------------------------------------------------------
    def _fresh_worker_reports(self) -> list[dict]:
        now = datetime.fromisoformat(self.clock())
        out = []
        for w in self.repo.latest_worker_statuses():
            try:
                age = (now - datetime.fromisoformat(w["at"])).total_seconds()
            except ValueError:
                continue
            if age <= self.worker_report_ttl_s:
                out.append(w)
        return out

    def tool_status(self) -> list[dict]:
        """Catalog of tools with availability AS REPORTED BY WORKERS. The API process never executes or probes a tool:
        with no fresh worker report the state is "unknown" (not "available")."""
        if self.inprocess_analysis:   # CLI / development deployments execute tools in this process, so probing is honest
            return self.registry.status()
        reports = self._fresh_worker_reports()
        rows = []
        for cat in self.registry.catalog():
            if not cat["integrated"]:
                rows.append(cat)
                continue
            seen = [(w, w["status"].get("tools", {}).get(cat["tool"])) for w in reports]
            seen = [(w, t) for w, t in seen if t]
            good = [(w, t) for w, t in seen if t.get("available")]
            row = dict(cat)
            if good:
                w, t = good[0]
                row.update(available=True, state="available", version=t.get("version", ""),
                           backend=w["status"].get("backend"), sandboxed=bool(w["status"].get("is_sandbox")),
                           workers_reporting=len(good))
            elif seen:
                row.update(available=False, state="unavailable", reason=str(seen[0][1].get("reason", "unavailable"))[:300],
                           workers_reporting=0)
            else:
                row.update(available=False, state="unknown", reason="no worker has reported on this tool recently",
                           workers_reporting=0)
            rows.append(row)
        return rows

    # ---- analysis jobs (durable queue; execution happens in the worker, never in this process) ----------------------
    @requires(Permission.ANALYSIS_RUN, "evidence", "evidence_id")
    def submit_analysis(self, principal: Principal, evidence_id: str, tool: str = "exiftool",
                        partition_artifact_id: Optional[str] = None) -> JobView:
        return self._submit_analysis_as(principal.actor_id, evidence_id, tool, partition_artifact_id)[0]

    def _submit_analysis_as(self, actor: str, evidence_id: str, tool: str = "exiftool",
                            partition_artifact_id: Optional[str] = None) -> tuple:
        """`submit_analysis` for an already-authorized actor; returns (JobView, created). `created` is False when an identical ACTIVE job
        (same evidence, tool, partition) already existed and was returned instead - the queue's own duplicate protection."""
        rec = self.repo.get_evidence(evidence_id)
        try:
            adapter = self.registry.get(tool)            # unknown / planned-only tools are refused here, not later
        except ValidationError:
            self._reject_analysis(actor, evidence_id, str(tool)[:64], "tool_not_integrated")
            raise
        if rec.state != "available":
            self._reject_analysis(actor, evidence_id, tool, "evidence_not_available", state=rec.state)
            raise EvidenceIntegrityError(f"evidence {evidence_id} is {rec.state} and cannot be analyzed")
        row = [r for r in self.tool_status() if r["tool"] == tool][0]
        if row.get("state") == "unavailable":
            self._reject_analysis(actor, evidence_id, tool, "tool_unavailable")
            raise ToolUnavailableError(f"{tool} is reported unavailable by every worker: {row.get('reason', '')}")
        if adapter.partition_input:
            self._check_partition_request(actor, rec, tool, partition_artifact_id)
        elif partition_artifact_id is not None:
            self._reject_analysis(actor, evidence_id, tool, "partition_not_applicable")
            raise ValidationError(f"tool {tool!r} does not take a partition")
        job = AnalysisJob(str(uuid.uuid4()), rec.case_id, evidence_id, tool, adapter.profile, actor, self.clock(),
                          self.job_max_attempts, partition_artifact_id if adapter.partition_input else None)
        view, created, appended = self.repo.submit_job(job, max_queued=self.max_queued_jobs)
        self._anchor(appended)
        return view, created

    def _cancel_job_as(self, actor: str, job_id: str) -> JobView:
        view, appended = self.repo.request_cancel(job_id, actor, self.clock())
        self._anchor(appended)
        return view

    def _check_partition_request(self, actor: str, rec, tool: str, artifact_id) -> None:
        """A partition job must name a CURRENT `disk_partition` artifact of this very evidence item. A missing artifact, one of another case or of
        another evidence item all give the same refusal (no oracle across cases). Whether the partition is really usable is decided again by the
        worker against the actual bytes (analysis/partition.py); this only keeps obviously bad requests out of the queue."""
        from .analysis import partition as P
        from .graph.freshness import Freshness

        def refuse(reason: str, msg: str):
            self._reject_analysis(actor, rec.id, tool, reason)
            raise ValidationError(msg)
        if not isinstance(artifact_id, str) or not artifact_id or len(artifact_id) > 128:
            refuse("partition_artifact_required", f"tool {tool!r} requires a partition_artifact_id")
        try:
            art = self.repo.get_artifact(artifact_id)
        except NotFoundError:
            art = None
        if art is None or art.case_id != rec.case_id or art.evidence_id != rec.id or art.type != "disk_partition":
            refuse("partition_artifact_not_found", "partition artifact not found in this evidence item")
        try:
            P.validate_attrs(art.attrs)
        except P.PartitionRejected as e:
            refuse(f"partition_{e.code}", f"the partition cannot be analysed: {e.code}")
        status = Freshness(self.repo, rec.case_id).artifact(art)["status"]
        if status not in ("current", "stale"):       # `stale` only means the graph run is older than newer data; `superseded` / unavailable are refused
            refuse("partition_artifact_not_usable", f"the partition artifact is {status}; recompute the graph and select the current one")

    @requires(Permission.ANALYSIS_READ, "job", "job_id")
    def get_job(self, principal: Principal, job_id: str) -> JobView:
        return self.repo.get_job(job_id)

    @requires(Permission.ANALYSIS_READ, "job", "job_id")
    def get_job_events(self, principal: Principal, job_id: str) -> list[dict]:
        return self.repo.job_events(job_id)

    @requires(Permission.ANALYSIS_READ, "evidence", "evidence_id")
    def list_jobs(self, principal: Principal, evidence_id: str) -> list[JobView]:
        return self.repo.jobs_for_evidence(evidence_id)

    @requires(Permission.ANALYSIS_RUN, "job", "job_id")
    def cancel_job(self, principal: Principal, job_id: str) -> JobView:
        view, appended = self.repo.request_cancel(job_id, principal.actor_id, self.clock())
        self._anchor(appended)
        return view

    def _reject_analysis(self, actor: str, evidence_id: str, tool: str, reason: str, **extra) -> None:
        self._anchor(self.repo.append_audit(self.clock(), actor, "analysis_rejected", "evidence", evidence_id,
                                            {"tool": tool, "reason": reason, **extra}))

    @requires(Permission.ANALYSIS_RUN, "evidence", "evidence_id")
    def run_analysis(self, principal: Principal, evidence_id: str, tool: str = "exiftool") -> AnalysisRun:
        """Verify -> identify -> run the tool on a private COPY -> verify again -> record. The original evidence is
        never handed to the tool. Results of a run whose post-check fails are discarded and the item is quarantined
        by `verify`."""
        return self._run_analysis_as(principal.actor_id, evidence_id, tool)

    def _run_analysis_as(self, actor: str, evidence_id: str, tool: str = "exiftool") -> AnalysisRun:
        """`run_analysis` for an already-authorized `actor` string (see `_open_for_analysis_as`). Identical checks, copy, isolation and recording."""
        if not self.inprocess_analysis:
            raise ToolUnavailableError("in-process analysis is disabled in this deployment; submit a job "
                                       "(submit_analysis) and run an analysis worker")
        rec = self.repo.get_evidence(evidence_id)
        try:
            adapter = self.registry.get(tool)
        except ValidationError as e:
            self._reject_analysis(actor, evidence_id, str(tool)[:64], "tool_not_integrated")
            raise
        if adapter.partition_input:
            self._reject_analysis(actor, evidence_id, tool, "partition_job_requires_worker")
            raise ValidationError(f"tool {tool!r} runs only as a worker job on a selected partition (submit_analysis)")
        try:
            info = adapter.probe()
        except ToolUnavailableError as e:
            self._reject_analysis(actor, evidence_id, tool, "tool_unavailable", detail=str(e)[:200])
            raise
        path = self._open_for_analysis_as(actor, evidence_id, f"analysis:{tool}")  # pre-job verification, fail-closed
        ft = identify(path, rec.original_filename)
        if not adapter.accepts(ft):
            self._reject_analysis(actor, evidence_id, tool, "unsupported_file_type", detected=ft.kind)
            raise ValidationError(f"{tool} does not accept files of detected type {ft.kind!r} "
                                  f"(supported: {sorted(adapter.supported_kinds)})")
        started = self.clock()
        before = rec.sha256
        with tempfile.TemporaryDirectory(prefix="argus-run-", dir=self.work_dir) as work:
            os.chmod(work, 0o700)
            inp = os.path.join(work, "input" + KIND_EXT[ft.kind])
            copy_hash = hashlib.sha256()
            with open(path, "rb") as src, open(inp, "xb") as dst:
                while True:  # hash the exact bytes the tool will see: closes the gap between verify and copy
                    block = src.read(self.chunk_size)
                    if not block:
                        break
                    copy_hash.update(block)
                    dst.write(block)
            os.chmod(inp, 0o444)
            if copy_hash.hexdigest() != before:
                self.verify_as(actor, evidence_id, "post_job")  # records the failure and quarantines
                self._reject_analysis(actor, evidence_id, tool, "evidence_changed_before_copy")
                raise EvidenceIntegrityError(f"evidence {evidence_id} changed between verification and analysis")
            argv = adapter.build_argv(info, inp)
            result = run_isolated(argv, cwd=work, limits=adapter.limits)
            early = None                      # parsed while the private copy still exists (adapters may read the input, see parse_with_input)
            if not (result.timed_out or result.output_limit or result.signal is not None):
                early = adapter.parse_with_input(result, inp)
            shown_argv = [a.replace(work, "<private-copy-dir>") for a in result.argv
                          if not a.endswith("unshare") and a not in ("--net", "--")]
        post = self.verify_as(actor, evidence_id, "post_job")
        finished = self.clock()
        parsed = None
        if post.result != "match":
            status, error = "invalid_integrity", "evidence failed post-run verification; results discarded"
        elif result.timed_out:
            status, error = "timeout", f"killed after {adapter.limits.timeout_s}s"
        elif result.output_limit:
            status, error = "output_limit", "tool output exceeded the size limit"
        elif result.signal is not None:
            status, error = "killed", f"terminated by signal {result.signal}"
        else:
            parsed = early
            status, error = ("failed", parsed.error) if parsed.failed else ("completed", "")
        run_id = str(uuid.uuid4())
        obs = [Observation(str(uuid.uuid4()), run_id, rec.case_id, evidence_id, o.kind, o.key, o.value_json, finished)
               for o in (parsed.observations if parsed else [])]
        err_text = _CTRL.sub("?", result.stderr[:2000].decode("utf-8", "replace"))
        run = AnalysisRun(run_id, rec.case_id, evidence_id, tool, info.version, info.path, adapter.adapter_version,
                          status, actor, started, finished, before, post.computed_sha256 or "0" * 64, shown_argv,
                          result.exit_code, ft.as_dict(),
                          {**adapter.limits.as_dict(), "network_isolated": result.network_isolated},
                          err_text, error[:1000], hashlib.sha256(result.stdout).hexdigest(), len(obs),
                          bool(parsed and parsed.truncated))
        self._anchor(self.repo.record_analysis(run, obs))
        if status == "invalid_integrity":
            raise EvidenceIntegrityError(f"evidence {evidence_id} changed during analysis; run {run_id} recorded "
                                         "as invalid_integrity and the item is quarantined")
        return run

    @requires(Permission.ANALYSIS_READ, "evidence", "evidence_id")
    def list_runs(self, principal: Principal, evidence_id: str) -> list[AnalysisRun]:
        return self.repo.runs_for_evidence(evidence_id)

    @requires(Permission.ANALYSIS_READ, "run", "run_id")
    def get_observations(self, principal: Principal, run_id: str) -> list[Observation]:
        return self.repo.observations_for_run(run_id)

    # ---- findings -------------------------------------------------------------------------------------------------
    @requires(Permission.FINDING_CREATE, "case", "case_id")
    def create_finding(self, principal: Principal, case_id: str, title: str, description: str, classification: str,
                       observation_ids: Optional[list] = None) -> Finding:
        """`classification` is the author's claim: 'observation' (must cite tool observations) or 'hypothesis'.
        Nothing is verified until a different reviewer confirms it."""
        if classification not in ("observation", "hypothesis"):
            raise ValidationError("classification must be 'observation' or 'hypothesis'")
        if not isinstance(title, str) or not title.strip() or len(title) > 200:
            raise ValidationError("title required (max 200 chars)")
        if not isinstance(description, str) or len(description) > 20000:
            raise ValidationError("description must be text (max 20000 chars)")
        ids = tuple(sorted(set(observation_ids or ())))
        if classification == "observation" and not ids:
            raise ValidationError("a finding classified as 'observation' must cite at least one tool observation")
        f = Finding(str(uuid.uuid4()), case_id, title.strip(), description, classification, principal.actor_id,
                    self.clock(), ids)
        self._anchor(self.repo.create_finding(f))  # ValidationError if an observation is not in this case
        return f

    @requires(Permission.FINDING_REVIEW, "finding", "finding_id")
    def review_finding(self, principal: Principal, finding_id: str, decision: str, comment: str = "") -> str:
        if decision not in ("confirmed", "rejected"):
            raise ValidationError("decision must be 'confirmed' or 'rejected'")
        f = self.repo.get_finding(finding_id)
        if f.author == principal.actor_id:
            self._deny(principal, Permission.FINDING_REVIEW, "finding", finding_id, "author_cannot_review_own_finding")
        self._anchor(self.repo.review_finding(FindingReview("", finding_id, principal.actor_id, decision,
                                                            str(comment)[:2000], self.clock())))
        return finding_status(f, self.repo.reviews_for_finding(finding_id))

    @requires(Permission.FINDING_READ, "case", "case_id")
    def list_findings(self, principal: Principal, case_id: str) -> list[dict]:
        out = []
        for f in self.repo.findings_for_case(case_id):
            rv = self.repo.reviews_for_finding(f.id)
            out.append({"finding": f, "status": finding_status(f, rv), "reviews": rv})
        return out

    # ---- reports ----------------------------------------------------------------------------------------------------
    @requires(Permission.REPORT_GENERATE, "case", "case_id")
    def generate_report(self, principal: Principal, case_id: str) -> ReportRecord:
        at = self.clock()
        content = reporting.build_content(self, case_id, principal.actor_id, at)
        text = reporting.canonical_json(content)
        rp = ReportRecord(str(uuid.uuid4()), case_id, principal.actor_id, at, text, reporting.sha256_text(text))
        self._anchor(self.repo.record_report(rp))
        return rp

    @requires(Permission.REPORT_READ, "report", "report_id")
    def get_report(self, principal: Principal, report_id: str) -> ReportRecord:
        rp = self.repo.get_report(report_id)
        if reporting.sha256_text(rp.content_json) != rp.content_sha256:
            raise EvidenceIntegrityError(f"stored report {report_id} no longer matches its recorded sha256")
        return rp

    @requires(Permission.REPORT_READ, "case", "case_id")
    def list_reports(self, principal: Principal, case_id: str) -> list[ReportRecord]:
        return self.repo.reports_for_case(case_id)

    @requires(Permission.REPORT_READ, "report", "report_id")
    def render_report_pdf(self, principal: Principal, report_id: str) -> bytes:
        rp = self.repo.get_report(report_id)
        if reporting.sha256_text(rp.content_json) != rp.content_sha256:
            raise EvidenceIntegrityError(f"stored report {report_id} no longer matches its recorded sha256")
        import json as _json
        return reporting.render_pdf(_json.loads(rp.content_json), rp.content_sha256)



    # ---- agent & tool engine (Phase 23) ------------------------------------------------------------------------------------
    # The API process only validates, plans and RECORDS a request (and a cancel flag). Execution is done by `engine.runtime.EngineRunner`, started
    # by the CLI (`argus engine-run`) or an operator-run process, with this service's `engine_services()` as its access checker.
    def engine_registries(self) -> tuple:
        if self._engine_regs is None:
            from .engine.builtin import default_engine
            self._engine_regs = default_engine(self)
        return self._engine_regs

    def _engine_requester_permissions(self, principal: Principal) -> frozenset:
        """The permission strings a requester may DELEGATE to a task: exactly the role permissions it holds (an auth `Permission` value)."""
        return frozenset(p.value for p in Permission if principal.can(p))

    def _actor_may(self, actor: str, permission: Permission, case_id: str) -> None:
        """Raises unless `actor` (a `user:<subject>` id, re-read NOW from the user records) exists, is enabled, holds `permission` through a
        role and is a member of the case. Used where the engine acts for a user it holds no session for."""
        if not actor.startswith("user:"):
            raise AuthorizationError("requester is not a user")
        subject = actor[len("user:"):]
        try:
            state = self.repo.user_authz_state(subject)
        except NotFoundError:
            hook = getattr(self.authenticator, "authz_state", None)
            state = hook(subject) if callable(hook) else None
        if state is None:
            raise AuthorizationError("requester not found")
        roles, disabled = state
        if disabled:
            raise AuthorizationError("requester disabled")
        perms: set = set()
        for r in roles:
            try:
                perms |= ROLE_PERMISSIONS.get(Role(r), frozenset())
            except ValueError:
                continue
        if permission not in perms:
            raise AuthorizationError(f"requester lacks {permission.value}")
        if not self.repo.has_case_access(case_id, actor):
            raise AuthorizationError("case access revoked")

    def engine_tool_state(self, tool: str) -> tuple:
        """(status, detail) of an analysis tool as the ENGINE can use it: available | disabled_by_policy | worker_unavailable | missing_dependency |
        unavailable. Never optimistic: in worker mode 'available' needs a fresh report from a worker that has the tool."""
        mode = self.engine_adapter_mode
        if mode == "disabled":
            return ("disabled_by_policy", "engine adapter execution is disabled by deployment policy")
        adapter = self.registry.get(tool)
        if mode == "inprocess":
            try:
                info = adapter.probe()
            except ToolUnavailableError as e:
                return ("missing_dependency", str(e)[:200])
            return ("available", f"{tool} {info.version} (in-process)") if not adapter.partition_input else \
                ("unavailable", "partition adapters run only as worker jobs")
        row = [r for r in self.tool_status() if r["tool"] == tool][0]
        if row.get("state") == "available":
            return ("available", f"{tool} {row.get('version', '')} via worker ({row.get('workers_reporting', 0)} reporting)")
        if row.get("state") == "unavailable":
            return ("missing_dependency", str(row.get("reason", "unavailable"))[:200])
        return ("worker_unavailable", "no worker has reported on this tool recently")

    def engine_graph_state(self) -> tuple:
        """(status, detail) of graph computation for the ENGINE. It only ever runs in a worker: needs a fresh worker report (never optimistic)."""
        if self.inprocess_analysis:
            return ("unavailable", "graph computation runs only in the worker, not in this in-process deployment")
        n = len(self._fresh_worker_reports())
        if n:
            return ("available", f"{n} worker(s) reporting")
        return ("worker_unavailable", "no worker has reported recently")

    def engine_services(self):
        """Access checker for the runner: re-verifies the requester NOW (user still exists/enabled, still holds engine.submit, still a member
        of the case, evidence still in the case) before every task attempt - the same rule the analysis worker applies to its requesters."""
        from .engine.runtime import EngineServices
        svc = self

        class _Services(EngineServices):
            def verify_requester(self, requested_by: str, case_id: str, evidence_ids: frozenset) -> None:
                svc._actor_may(requested_by, Permission.ENGINE_SUBMIT, case_id)
                for e in evidence_ids:
                    if svc.repo.get_evidence(e).case_id != case_id:
                        raise AuthorizationError("evidence is not in the case")
        return _Services()

    @requires(Permission.ENGINE_READ)
    def engine_list_agents(self, principal: Principal, capability: Optional[str] = None) -> list:
        agents, _ = self.engine_registries()
        return [a.spec.describe(agents.status(a)["status"]) for a in agents.discover(capability)]

    @requires(Permission.ENGINE_READ)
    def engine_list_tools(self, principal: Principal, capability: Optional[str] = None) -> list:
        _, tools = self.engine_registries()
        return [tools.describe(s) for s in tools.discover(capability)]

    @requires(Permission.ENGINE_READ)
    def engine_tool_status(self, principal: Principal, tool_id: str) -> dict:
        _, tools = self.engine_registries()
        spec = tools.get(tool_id)
        if spec is None:
            raise NotFoundError("tool not found")
        return {"id": tool_id, "version": spec.version, **tools.status(tool_id)}

    @requires(Permission.ENGINE_SUBMIT, "case", "case_id")
    def submit_investigation(self, principal: Principal, case_id: str, evidence_ids: list, preserve_recovered: bool = False) -> dict:
        """One call, one request: plans an evidence-aware task graph for the given evidence of THIS case (see engine/investigate.py) and submits it through
        the normal path (same validation, scope, grants and authorization as any request). Returns the recorded request plus the `plan`
        (what was planned and what could not be, with reasons)."""
        from .engine.investigate import plan_investigation
        agents, tools = self.engine_registries()
        request, plan = plan_investigation(evidence_ids, agents=agents, tools=tools, preserve_recovered=preserve_recovered)
        rec = self.submit_engine_request(principal, case_id, request)
        self._anchor(self.repo.append_audit(self.clock(), principal.actor_id, "engine_investigation_planned", "engine_request", rec["id"],
                                            {"evidence": len(evidence_ids), "tasks": plan["task_count"], "preserve_recovered": bool(preserve_recovered), "unplanned": [u["capability"] for u in plan["unplanned"]]}))
        return {**rec, "plan": plan}

    @requires(Permission.ENGINE_READ)
    def director_goals(self, principal: Principal) -> list:
        from .engine.director import goals
        return goals()

    @requires(Permission.ENGINE_SUBMIT, "case", "case_id")
    def submit_director(self, principal: Principal, case_id: str, evidence_ids: list, goal: Optional[str] = None, objective: Optional[str] = None,
                        budget: Optional[dict] = None, preserve_recovered: bool = False, team_review: bool = False) -> dict:
        """The rule-based Director (engine/director.py): a goal (or a sentence mapped to one by keyword rules, no model) becomes a budgeted task graph for the
        evidence of THIS case and goes through the normal submission path (same validation, scope, grants and authorization). The audit entry records the goal,
        the task count and the budget; the examiner's sentence is not stored in it, only its length."""
        from .engine.director import direct
        agents, tools = self.engine_registries()
        request, plan = direct(evidence_ids, agents=agents, tools=tools, goal=goal, objective=objective, budget=budget, preserve_recovered=preserve_recovered, team_review=team_review)
        rec = self.submit_engine_request(principal, case_id, request)
        d = plan["director"]
        self._anchor(self.repo.append_audit(self.clock(), principal.actor_id, "engine_director_planned", "engine_request", rec["id"],
                                            {"goal": d["goal"], "team_review": team_review, "selected_by": "examiner" if goal else "keyword_rule", "objective_chars": len(objective or ""),
                                             "evidence": len(evidence_ids), "tasks": plan["task_count"], "budget": d["budget"],
                                             "left_out": [x["capability"] for x in d["left_out"]], "unplanned": [u["capability"] for u in plan["unplanned"]]}))
        return {**rec, "plan": plan}

    @requires(Permission.ENGINE_READ, "engine_request", "request_id")
    def director_progress(self, principal: Principal, request_id: str) -> dict:
        from .engine.director import progress
        return progress(self._engine_request_view(request_id))

    def _validated_engine_plan(self, principal, case_id, request, registries=None):
        from .engine.orchestrator import plan
        agents, tools = registries or self.engine_registries()
        try:
            params, tasks = plan(request, case_id=case_id, requester_permissions=self._engine_requester_permissions(principal), agents=agents, tools=tools)
        except ValidationError:
            self._anchor(self.repo.append_audit(self.clock(), principal.actor_id, "engine_request_rejected", "case", case_id, {"reason": "invalid"}))
            raise
        for e in params["scope"]["evidence_ids"]:      # evidence must exist IN THIS CASE; a foreign id looks like a missing one
            try:
                ok = self.repo.get_evidence(e).case_id == case_id
            except NotFoundError:
                ok = False
            if not ok:
                self._anchor(self.repo.append_audit(self.clock(), principal.actor_id, "engine_request_rejected", "case", case_id,
                                                    {"reason": "evidence_not_in_case"}))
                raise ValidationError("evidence not found in this case")
        return params, tasks

    @requires(Permission.ENGINE_SUBMIT, "case", "case_id")
    def preview_director(self, principal: Principal, case_id: str, evidence_ids: list, goal=None, objective=None,
                         budget=None, preserve_recovered=False, team_review=False) -> dict:
        """Validate the candidate graph without creating a request or reserving a runner."""
        from .engine.director import direct
        agents, tools = self.engine_registries()
        request, plan = direct(evidence_ids, agents=agents, tools=tools, goal=goal, objective=objective,
                               budget=budget, preserve_recovered=preserve_recovered, team_review=team_review)
        _, tasks = self._validated_engine_plan(principal, case_id, request, (agents, tools))
        director = plan["director"]
        rows = [{"node": t["node"], "capability": t["capability"], "depends_on": t["spec"]["depends_on"],
                 "agents": [a.spec.id for a in agents.discover(t["capability"])],
                 "timeout_s": t["timeout_s"], "attempts": t["max_attempts"]} for t in tasks]
        return {"goal": director["goal"], "title": director["goal_title"], "rule": director["selection"]["rule"],
                "seconds": sum(t["timeout_s"] * t["attempts"] for t in rows), "tasks": rows,
                "unavailable": [u["capability"] for u in plan["unplanned"]]}

    @requires(Permission.ENGINE_SUBMIT, "case", "case_id")
    def submit_engine_request(self, principal: Principal, case_id: str, request: dict) -> dict:
        params, tasks = self._validated_engine_plan(principal, case_id, request)
        rid = str(uuid.uuid4())
        self._anchor(self.repo.create_engine_request(request_id=rid, case_id=case_id, requested_by=principal.actor_id, at=self.clock(),
                                                     params=params, tasks=tasks, max_pending=self.max_pending_engine))
        return self._engine_request_view(rid)

    def _engine_request_view(self, request_id: str) -> dict:
        req = self.repo.get_engine_request(request_id)
        req.pop("lease_owner", None)
        req.pop("lease_expires_at", None)
        tasks = self.repo.list_engine_tasks(request_id)
        req["tasks"] = [{"id": t["id"], "node": t["node"], "capability": t["capability"], "state": t["state"], "agent_id": t["agent_id"],
                         "attempt": t["attempt"], "max_attempts": t["max_attempts"], "timeout_s": t["timeout_s"], "error_code": t["error_code"],
                         "error_message": t["error_message"], "depends_on": t["spec"]["depends_on"], "started_at": t["started_at"],
                         "finished_at": t["finished_at"]} for t in tasks]
        return req

    @requires(Permission.ENGINE_READ, "engine_request", "request_id")
    def get_engine_request(self, principal: Principal, request_id: str) -> dict:
        return self._engine_request_view(request_id)

    @requires(Permission.AI_MANAGE)
    def ai_settings(self, principal: Principal) -> dict:
        from . import ai_config
        box = getattr(self.authenticator, "mfa_box", None)
        return ai_config.load(self.store.root.parent, box).public(box)

    @requires(Permission.AI_MANAGE)
    def configure_ai(self, principal: Principal, provider: str, model: str = "", api_key: str = "") -> dict:
        from . import ai_config
        box = getattr(self.authenticator, "mfa_box", None)
        config = ai_config.Config(provider, model, api_key).validate()
        self._anchor(self.repo.append_audit(self.clock(), principal.actor_id, "ai_settings_requested", "service", "assistant",
                                            {"provider": provider}))
        ai_config.save(self.store.root.parent, box, config)
        self._anchor(self.repo.append_audit(self.clock(), principal.actor_id, "ai_settings_changed", "service", "assistant",
                                            {"provider": provider, "model": model}))
        return config.public(box)

    @requires(Permission.ENGINE_READ, "case", "case_id")
    def case_assistant(self, principal: Principal, case_id: str, *, view: str = "all", query: str = "", consent_model: str = "",
                       consent_provider: str = "local", request_id: str = "", ai_team: bool = False, adapter=None) -> dict:
        from .engine import assistant as A
        if view not in A.VIEWS or not isinstance(query, str) or len(query) > 160 or not isinstance(consent_model, str):
            raise ValidationError("invalid assistant search")
        if ai_team and not consent_model:
            raise ValidationError("team review requires explicit provider and model consent")
        owner = self.repo.get_case(case_id).created_by == principal.actor_id
        from . import ai_config
        config = ai_config.Config()
        if owner and adapter:
            try:
                config = ai_config.load(self.store.root.parent, getattr(self.authenticator, "mfa_box", None))
            except ValidationError:
                if consent_model:
                    raise
        model = config.model
        if consent_model:
            if not owner:
                self._deny(principal, Permission.ENGINE_READ, "case", case_id, "not_case_owner")
            if model != consent_model or config.provider != consent_provider:
                raise ValidationError("provider or model disabled or changed, refresh the search")
        if view == "hunts":
            if request_id:
                raise ValidationError("hunts are case-wide")
            out = A.hunt_search(self.list_case_hunts(principal, case_id), query)
        else:
            if request_id:
                req = self.repo.get_engine_request(request_id)
                if req["case_id"] != case_id:
                    raise NotFoundError("engine request not found")
                requests = [req]
            else:
                requests = self.repo.list_engine_requests(case_id, A.WINDOW + 1)
            out = A.retrieve(requests, view, query, self.repo.list_engine_tasks)
        out.update(local_model=model if config.provider == "local" else "", model=model, provider=config.provider,
                   suggestion=None, model_status="off", ai_reviews=[])
        metrics = {}
        if consent_model and out["hits"]:
            import json
            agents = {a["id"] for a in self.engine_list_agents(principal)}
            batch = uuid.uuid4().hex
            def audit(action, details):
                self._anchor(self.repo.append_audit(self.clock(), principal.actor_id, action, "case", case_id, details))

            def invoke(role, messages, hits, eligible=None):
                # Recheck access and configuration between model calls. Never follow a changed destination.
                self.check_access(principal, Permission.ENGINE_READ, "case", case_id)
                if view == "hunts":
                    self.check_access(principal, Permission.HUNT_READ, "case", case_id)
                current = ai_config.load(self.store.root.parent, getattr(self.authenticator, "mfa_box", None))
                if current != config:
                    raise ValidationError("provider changed during review")
                digest = hashlib.sha256(json.dumps(messages, sort_keys=True).encode()).hexdigest()
                info = {"batch": batch, "role": role, "prompt_sha256": digest, "provider": config.provider, "model": model}
                audit("assistant_model_consent", {**info, "records": len(hits), "max_calls": 3 if ai_team else 1})
                client = adapter(config)
                result = (A.dispatch(messages, client, eligible) if eligible is not None else
                          A.suggest(hits, client, agents, messages=messages))
                info["usage"] = getattr(client, "usage", {})
                if eligible is not None:
                    audit("assistant_dispatch", {**info, "roles": result})
                elif result:
                    audit("assistant_hypothesis", {**info, **result})
                else:
                    audit("assistant_model_unavailable", info)
                return result, info

            hits = out["hits"]
            if ai_team:
                eligible = A.assignments(hits)
                roles, metrics = invoke("executive", A.dispatch_prompt(eligible, agents), hits, eligible)
                for role in roles:
                    subset = eligible[role]
                    draft, _ = invoke(role, A.specialist_prompt(role, subset, agents), subset)
                    out["ai_reviews"].append({"role": role, "name": A.SPECIALISTS[role][0], "suggestion": draft})
                ok = any(r["suggestion"] for r in out["ai_reviews"])
            else:
                out["suggestion"], metrics = invoke("advisor", A.prompt(hits, agents), hits)
                ok = bool(out["suggestion"])
            out["model_status"] = "suggested" if ok else "unavailable"
        self._anchor(self.repo.append_audit(self.clock(), principal.actor_id, "case_assistant_read", "case", case_id,
                                            {**metrics, "view": view, "matches": out["matches"], "model_status": out["model_status"]}))
        return out

    @requires(Permission.ENGINE_READ, "case", "case_id")
    def list_engine_requests(self, principal: Principal, case_id: str, limit: int = 50) -> list:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 200:
            raise ValidationError("limit must be 1..200")
        return [{k: v for k, v in r.items() if k not in ("params", "result", "lease_owner", "lease_expires_at")}
                for r in self.repo.list_engine_requests(case_id, limit)]

    @requires(Permission.ENGINE_READ, "engine_task", "task_id")
    def get_engine_task(self, principal: Principal, task_id: str) -> dict:
        t = self.repo.get_engine_task(task_id)
        t["events"] = self.repo.engine_task_events(task_id)
        t["event_chain_valid"] = self.repo.verify_engine_task_chain(task_id)
        return t

    REVIEW_DECISIONS = ("confirmed", "false_positive", "needs_more_analysis")

    def _engine_finding_history(self, request_id: str) -> dict:
        """item_id -> [review events, oldest first], read from the hash-chained audit log (append-only; nothing is edited or deleted, a later decision supersedes
        an earlier one but the earlier one stays visible)."""
        out: dict = {}
        for e in self.repo.object_audit_events("engine_request", request_id, "engine_finding_reviewed"):
            d = e["details"] or {}
            out.setdefault(d.get("item_id"), []).append({"at": e["at"], "reviewer": e["actor"], "decision": d.get("decision"), "comment": d.get("comment", ""), "audit_seq": e["seq"]})
        return out

    @requires(Permission.FINDING_REVIEW, "engine_request", "request_id")
    def review_engine_finding(self, principal: Principal, request_id: str, item_id: str, decision: str, comment: str = "") -> dict:
        """Analyst review of ONE finding of a finished engine request: confirmed | false_positive | needs_more_analysis. Recorded in the audit chain with the
        finding's content id; the report then shows the latest status and the full history. The finding itself is never altered."""
        if decision not in self.REVIEW_DECISIONS:
            raise ValidationError("decision must be one of: " + ", ".join(self.REVIEW_DECISIONS))
        if not isinstance(comment, str) or len(comment) > 1000:
            raise ValidationError("comment must be text of at most 1000 characters")
        req = self.repo.get_engine_request(request_id)
        found = [f for f in (req.get("result") or {}).get("findings", []) if f["item_id"] == item_id]
        if not found:
            raise NotFoundError("no such finding in this request")
        self._anchor(self.repo.append_audit(self.clock(), principal.actor_id, "engine_finding_reviewed", "engine_request", request_id,
                                            {"item_id": item_id, "decision": decision, "comment": comment}))
        return {"item_id": item_id, "history": self._engine_finding_history(request_id)[item_id]}

    @requires(Permission.ENGINE_READ, "engine_request", "request_id")
    def engine_finding_reviews(self, principal: Principal, request_id: str) -> dict:
        self.repo.get_engine_request(request_id)
        return self._engine_finding_history(request_id)

    @requires(Permission.ENGINE_READ, "engine_request", "request_id")
    def engine_report(self, principal: Principal, request_id: str, fmt: str = "json") -> Any:  # json: dict; html/pdf: (content, report sha256)
        """Investigation report of a FINISHED request (see engine/report.py): built only from recorded data. fmt: json (dict), html (str), pdf (bytes) or timesketch (JSONL str of the placed timeline).
        `generated_at` is the request's own finish time, so the same finished request always yields the same report (and hash)."""
        from .engine import report as R
        if fmt not in ("json", "html", "pdf", "timesketch"):
            raise ValidationError("format must be json, html, pdf or timesketch")
        req = self.repo.get_engine_request(request_id)
        if req["status"] not in ("completed", "partial", "failed") or not req.get("result"):
            raise ValidationError("the request has not finished: there is no result to report yet")
        want = set((req["params"].get("scope") or {}).get("evidence_ids") or [])
        ev = [{**dataclasses.asdict(e)} for e in self.repo.list_evidence(req["case_id"]) if e.id in want]
        case = dataclasses.asdict(self.repo.get_case(req["case_id"]))
        agents, tools = self.engine_registries()
        rep = R.build_report(case=case, evidence=ev, request=req, tasks=self.repo.list_engine_tasks(request_id), consolidated=req["result"],
                             tools=[tools.describe(t) for t in tools.all()], generated_at=req.get("finished_at") or self.clock(),
                             reviews=self._engine_finding_history(request_id), ai_agents=tuple(a.spec.id for a in agents.all() if a.spec.ai_assisted))
        if rep["verification"]["verdict"] != "passed":      # the Verifier gate (engine/verifier.py): a report with an unsupported finding is not served
            self._anchor(self.repo.append_audit(self.clock(), principal.actor_id, "engine_report_blocked", "engine_request", request_id,
                                                {"problems": rep["verification"]["problem_count"], "checks": sorted({p["check"] for p in rep["verification"]["problems"]})}))
            first = rep["verification"]["problems"][0]
            raise ValidationError(f"report blocked by the verifier: {rep['verification']['problem_count']} problem(s), first: {first['check']}: {first['message']} "
                                  "(GET /v1/engine/requests/{id}/verification lists them)")
        self._anchor(self.repo.append_audit(self.clock(), principal.actor_id, "engine_report_rendered", "engine_request", request_id, {"format": fmt, "sha256": rep["sha256"]}))
        if fmt == "json":
            return rep
        return {"html": R.render_html, "pdf": R.render_pdf, "timesketch": R.render_timesketch}[fmt](rep), rep["sha256"]

    @requires(Permission.ENGINE_READ, "engine_request", "request_id")
    def engine_verify(self, principal: Principal, request_id: str) -> dict:
        """The Verifier's record for a finished request (engine/verifier.py): every problem and warning, whether or not it blocks the report."""
        from .engine import report as R
        req = self.repo.get_engine_request(request_id)
        if req["status"] not in ("completed", "partial", "failed") or not req.get("result"):
            raise ValidationError("the request has not finished: there is nothing to verify yet")
        want = set((req["params"].get("scope") or {}).get("evidence_ids") or [])
        ev = [{**dataclasses.asdict(e)} for e in self.repo.list_evidence(req["case_id"]) if e.id in want]
        case = dataclasses.asdict(self.repo.get_case(req["case_id"]))
        agents, tools = self.engine_registries()
        rep = R.build_report(case=case, evidence=ev, request=req, tasks=self.repo.list_engine_tasks(request_id), consolidated=req["result"],
                             tools=[tools.describe(t) for t in tools.all()], generated_at=req.get("finished_at") or self.clock(),
                             reviews=self._engine_finding_history(request_id), ai_agents=tuple(a.spec.id for a in agents.all() if a.spec.ai_assisted))
        return rep["verification"]

    @requires(Permission.ENGINE_READ, "engine_request", "request_id")
    def engine_advise(self, principal: Principal, request_id: str) -> dict:
        """The Advisor (engine/advisor.py): hunts, playbooks, endpoint collection profiles and an offline IOC list PROPOSED from a finished request's recorded
        result. It creates and runs nothing; each proposal names the authorised endpoint that would act on it."""
        from .engine import advisor as A
        req = self.repo.get_engine_request(request_id)
        if req["status"] not in ("completed", "partial", "failed") or not req.get("result"):
            raise ValidationError("the request has not finished: there is nothing to advise on yet")
        out = A.advise(request_id, req["result"], hunt_library=self.hunt_library_entries(), playbooks=self.playbooks(),
                       collection_catalog=self.collection_catalog())
        self._anchor(self.repo.append_audit(self.clock(), principal.actor_id, "engine_advice_read", "engine_request", request_id,
                                            {"hunts": len(out["hunts"]), "playbooks": len(out["playbooks"]), "collections": len(out["collections"]),
                                             "iocs": out["iocs"]["count"]}))
        return out

    @requires(Permission.ENGINE_SUBMIT)
    def engine_run_pending(self, principal: Principal, max_requests: int = 1) -> list:
        """Runs up to `max_requests` queued requests in THIS process, then returns (bounded: never a daemon). Every request was authorised at
        submission and is re-verified per attempt against its requester, so the caller of this method gains no access it did not already have."""
        if isinstance(max_requests, bool) or not isinstance(max_requests, int) or not 1 <= max_requests <= 100:
            raise ValidationError("max_requests must be 1..100")
        from .engine.runtime import EngineRunner
        agents, tools = self.engine_registries()
        runner = EngineRunner(self.repo, agents, tools, self.engine_services(), owner=f"cli:{principal.actor_id}"[:100], clock=self.clock)
        done = []
        for _ in range(max_requests):
            rid = runner.run_next()
            if rid is None:
                break
            done.append(self._engine_request_view(rid))
        return done

    @requires(Permission.ENGINE_SUBMIT)
    def engine_serve(self, principal: Principal, stop, *, max_requests: int = 2, idle_poll_s: float = 1.0, drain_s: float = 30.0,
                     on_tick=None, guard=None, guard_interval_s: float = 30.0, lease_s: float = 60.0) -> dict:
        """The persistent runner: serves queued requests until `stop` (a threading.Event) is set, then drains/releases gracefully. Same trust model as
        `engine_run_pending`: every request was authorised at submission and is re-verified per attempt against its requester."""
        from .engine.runtime import EngineRunner
        agents, tools = self.engine_registries()
        runner = EngineRunner(self.repo, agents, tools, self.engine_services(), owner=f"serve:{principal.actor_id}"[:100], clock=self.clock,
                              lease_s=lease_s)
        return runner.serve(stop, max_requests=max_requests, idle_poll_s=idle_poll_s, drain_s=drain_s, on_tick=on_tick, guard=guard,
                            guard_interval_s=guard_interval_s)

    @requires(Permission.ENGINE_SUBMIT, "engine_request", "request_id")
    def cancel_engine_request(self, principal: Principal, request_id: str) -> dict:
        self.repo.request_engine_cancel(request_id, at=self.clock(), actor=principal.actor_id)
        return self._engine_request_view(request_id)

    # ---- evidence graph (Phase 8) -----------------------------------------------------------------------------------------
    # The API process only records a REQUEST; the correlation itself runs in the worker (argus_worker.graph). Every read below is
    # authorized per case: an artifact/entity/relationship id of another case is indistinguishable from a missing one.
    @requires(Permission.GRAPH_REQUEST, "case", "case_id")
    def request_graph(self, principal: Principal, case_id: str, params: Optional[dict] = None) -> dict:
        return self._request_graph_as(principal.actor_id, case_id, params)

    def _request_graph_as(self, actor: str, case_id: str, params: Optional[dict] = None) -> dict:
        """Records the graph request for `actor` (the engine passes its requesting user). The worker re-verifies that actor (GRAPH_REQUEST + case
        access) when it executes; the caller has already checked it here (`_actor_may`)."""
        from .graph.model import GraphRequest
        from .graph.rules import DEFAULT_PARAMS
        params = dict(params or {})
        if set(params) - set(DEFAULT_PARAMS):
            raise ValidationError(f"unknown graph parameters: {sorted(set(params) - set(DEFAULT_PARAMS))}")
        w = params.get("peer_window_seconds", DEFAULT_PARAMS["peer_window_seconds"])
        if isinstance(w, bool) or not isinstance(w, (int, float)) or not 0 <= w <= 3600:
            raise ValidationError("peer_window_seconds must be a number 0..3600")
        full = {**DEFAULT_PARAMS, **params}
        req = GraphRequest(str(uuid.uuid4()), case_id, actor, self.clock(), full)
        appended, rid = self.repo.request_graph(req, max_pending=self.max_pending_graph)   # dedupe is atomic, inside the repository
        self._anchor(appended)
        return self.repo.graph_request_state(rid)

    @requires(Permission.GRAPH_READ, "graph_request", "request_id")
    def graph_request_status(self, principal: Principal, request_id: str) -> dict:
        return self.repo.graph_request_state(request_id)

    @requires(Permission.GRAPH_READ, "case", "case_id")
    def graph_freshness(self, principal: Principal, case_id: str):
        """Read-side judgement of which stored graph rows are current / stale / superseded / source_unavailable (graph/freshness.py)."""
        from .graph.freshness import Freshness
        return Freshness(self.repo, case_id)

    @requires(Permission.GRAPH_READ, "case", "case_id")
    def list_graph_runs(self, principal: Principal, case_id: str) -> list:
        return self.repo.graph_runs_for_case(case_id)

    @requires(Permission.GRAPH_READ, "case", "case_id")
    def list_artifacts(self, principal: Principal, case_id: str, type: Optional[str] = None, evidence_id: Optional[str] = None) -> list:
        return self.repo.artifacts_for_case(case_id, type=type, evidence_id=evidence_id)

    @requires(Permission.GRAPH_READ, "artifact", "artifact_id")
    def get_artifact(self, principal: Principal, artifact_id: str):
        return self.repo.get_artifact(artifact_id)

    @requires(Permission.GRAPH_READ, "artifact", "artifact_id")
    def artifact_provenance(self, principal: Principal, artifact_id: str) -> dict:
        """Everything needed to trace an artifact back to what was recorded: evidence, run, job/worker, source observations (verbatim)."""
        return graph_provenance(self.repo, self.repo.get_artifact(artifact_id))

    @requires(Permission.GRAPH_READ, "case", "case_id")
    def list_entities(self, principal: Principal, case_id: str, type: Optional[str] = None) -> list:
        return self.repo.entities_for_case(case_id, type=type)

    @requires(Permission.GRAPH_READ, "entity", "entity_id")
    def get_entity(self, principal: Principal, entity_id: str) -> dict:
        e = self.repo.get_entity(entity_id)
        return {"entity": e, "memberships": self.repo.memberships_for_case(e.case_id, entity_id=entity_id),
                "relationships": self.repo.relationships_for_case(e.case_id, entity_id=entity_id)}

    @requires(Permission.GRAPH_READ, "case", "case_id")
    def get_memberships(self, principal: Principal, case_id: str) -> list:
        return self.repo.memberships_for_case(case_id)

    @requires(Permission.GRAPH_READ, "case", "case_id")
    def list_relationships(self, principal: Principal, case_id: str, rel_type: Optional[str] = None) -> list:
        return self.repo.relationships_for_case(case_id, rel_type=rel_type)

    @requires(Permission.GRAPH_READ, "relationship", "relationship_id")
    def get_relationship(self, principal: Principal, relationship_id: str) -> dict:
        return relationship_view(self.repo, self.repo.get_relationship(relationship_id))

    @requires(Permission.GRAPH_READ, "case", "case_id")
    def graph_timeline(self, principal: Principal, case_id: str, evidence_id: Optional[str] = None, start: Optional[str] = None,
                       end: Optional[str] = None, include_history: bool = False, limit: int = 200, offset: int = 0,
                       undated_limit: int = 200, undated_offset: int = 0, cursor: Optional[str] = None,
                       undated_cursor: Optional[str] = None) -> dict:
        """Timeline over artifacts (rule `timeline` v2, see graph/timeline.py), one bounded page per section.

        Filtering, ordering and bounding are done by the database (Phase 15): memory is bounded by the page, not by the case. Unless
        `include_history`, artifacts whose freshness is `superseded` or `source_unavailable` are left out (counted in `history_omitted`); the
        SQL predicate is Freshness.visible_sql() and every returned entry is checked again with Freshness.artifact_head. Entries carry their
        `freshness`, and (for the returned page only) the analysis job of their run.

        Paging: `cursor`/`undated_cursor` (keyset position, preferred) or `offset`/`undated_offset` (row count, O(offset) and it shifts when
        rows appear or disappear). Neither is a snapshot: each request reads the current state, a row inserted after the position shows up
        on a later page, a row that became hidden stops being listed, and no row that stays visible is repeated by a cursor."""
        from .graph import cursor as cur
        from .graph.freshness import VISIBLE_BY_DEFAULT, Freshness
        from .graph.timeline import canon_utc, check_paging, entry_for
        check_paging(limit, offset)
        check_paging(undated_limit, undated_offset, "undated_")
        start_c = canon_utc(start) if start else None
        end_c = canon_utc(end) if end else None
        if start_c and end_c and start_c > end_c:
            raise ValidationError("start must not be after end")
        pos = {}
        for section, token, off in (("entries", cursor, offset), ("unanchored", undated_cursor, undated_offset)):
            if token is None:
                pos[section] = None
                continue
            if off:
                raise ValidationError("use either a cursor or an offset, not both")
            pos[section] = cur.decode(token, case_id=case_id, section=section,
                                      digest=cur.query_digest(section, evidence_id, start_c, end_c, include_history))
        fr = Freshness(self.repo, case_id)
        visible = None if include_history else fr.visible_sql()
        kw = dict(evidence_id=evidence_id, visible=visible)
        out: dict = {}
        for section, lim, off in (("entries", limit, offset), ("unanchored", undated_limit, undated_offset)):
            rows = self.repo.timeline_page(case_id, section, start=start_c, end=end_c, after=pos[section], limit=lim + 1, offset=off, **kw)
            more = len(rows) > lim
            out[section] = (rows[:lim], more)
        counts = {s: self.repo.timeline_count(case_id, s, start=start_c, end=end_c, **kw) for s in ("entries", "unanchored")}
        ties = self.repo.timeline_instant_counts(case_id, sorted({a.time["utc"] for a in out["entries"][0]}), **kw)
        jobs: dict = {}
        sections: dict = {}
        for section, (arts, more) in out.items():
            items = []
            for a in arts:
                st = fr.artifact(a)["status"]
                if visible is not None and st not in VISIBLE_BY_DEFAULT:
                    raise RuntimeError("timeline SQL visibility predicate disagrees with the freshness rules")   # a bug, never silently shown
                e = entry_for(a)
                if section == "entries":
                    e = {**e, "utc": a.time["utc"], "same_instant_count": ties[a.time["utc"]]}
                e["freshness"] = st
                if a.run_id is not None and a.run_id not in jobs:
                    p = self.repo.get_provenance(a.run_id)
                    jobs[a.run_id] = None if p is None else p.job_id
                e["job_id"] = jobs.get(a.run_id)
                items.append(e)
            last = arts[-1] if arts else None
            nxt = None
            if more and last is not None:
                digest = cur.query_digest(section, evidence_id, start_c, end_c, include_history)
                if section == "entries":
                    position = (last.time["utc"], last.id)
                else:
                    position = (last.evidence_id, items[-1]["interpretation"], last.id)
                nxt = cur.encode(case_id, section, digest, position)
            sections[section] = (items, more, nxt)
        omitted = 0 if visible is None else self.repo.count_hidden_artifacts(case_id, visible, evidence_id=evidence_id)
        paging = {}
        for section, lim, off in (("entries", limit, offset), ("unanchored", undated_limit, undated_offset)):
            items, more, nxt = sections[section]
            paging[section] = {"limit": lim, "offset": off, "next_offset": off + lim if (more and pos[section] is None) else None,
                               "next_cursor": nxt}
        from .graph.timeline import GENERAL_LIMITATIONS, SORTING, TIMELINE_RULE
        return {"rule": TIMELINE_RULE, "sorting": SORTING, "limitations": list(GENERAL_LIMITATIONS),
                "entries": sections["entries"][0], "unanchored": sections["unanchored"][0],
                "totals": {"anchored": counts["entries"], "unanchored": counts["unanchored"]}, "paging": paging,
                "freshness": fr.latest_status, "history_omitted": omitted}

    # ---- accounts (needs the password/session authenticator) ---------------------------------------------------------
    def _accounts(self):
        a = self.authenticator
        if not hasattr(a, "create_user"):
            raise ValidationError("this authenticator has no account management (development identities are file-based)")
        return a

    @staticmethod
    def _public_user(u, mfa: str = "none") -> dict:  # the credential verifier never leaves the repository
        return {"subject_id": u.subject_id, "username": u.username, "roles": list(u.roles),
                "disabled": u.disabled, "created_at": u.created_at, "mfa": mfa}

    @requires(Permission.USER_MANAGE, "user")
    def create_user(self, principal: Principal, username: str, password: str, role: str) -> dict:
        if role not in NON_SEAT_ROLES:
            self._check_seat()
        return self._public_user(self._accounts().create_user(principal.actor_id, username, password, [role]))

    @requires(Permission.USER_MANAGE, "user")
    def list_users(self, principal: Principal) -> list[dict]:
        self._accounts()
        mfa = self.repo.mfa_statuses()
        return [self._public_user(u, mfa.get(u.subject_id, "none")) for u in self.repo.list_users()]

    def _not_self(self, principal: Principal, subject_id: str, why: str) -> None:
        if subject_id == principal.subject_id:
            self._deny(principal, Permission.USER_MANAGE, "user", subject_id, why)

    @requires(Permission.USER_MANAGE, "user", "subject_id")
    def set_user_role(self, principal: Principal, subject_id: str, role: str) -> None:
        self._not_self(principal, subject_id, "cannot_change_own_role")
        u = self.repo.get_user(subject_id)
        if role not in NON_SEAT_ROLES and not u.disabled and all(r in NON_SEAT_ROLES for r in u.roles):
            self._check_seat()
        self._accounts().set_roles(principal.actor_id, subject_id, [role])

    @requires(Permission.USER_MANAGE, "user", "subject_id")
    def set_user_disabled(self, principal: Principal, subject_id: str, disabled: bool) -> None:
        self._not_self(principal, subject_id, "cannot_disable_self")
        if not disabled:
            u = self.repo.get_user(subject_id)
            if u.disabled and any(r not in NON_SEAT_ROLES for r in u.roles):
                self._check_seat()
        self._accounts().set_disabled(principal.actor_id, subject_id, bool(disabled))

    @requires(Permission.USER_MANAGE, "user", "subject_id")
    def revoke_user_sessions(self, principal: Principal, subject_id: str) -> None:
        self._accounts().revoke_user_sessions(principal.actor_id, subject_id)

    @requires(Permission.USER_MANAGE, "user", "subject_id")
    def reset_user_password(self, principal: Principal, subject_id: str, new_password: str) -> None:
        self._not_self(principal, subject_id, "use_change_password_for_own_account")
        self._accounts().reset_password(principal.actor_id, subject_id, new_password)

    @requires(Permission.SELF_SERVICE, "user")
    def change_password(self, principal: Principal, old_password: str, new_password: str) -> None:
        """Verifies the old password (counted against the lockout), sets the new one and invalidates every session
        of this user, including the current one: log in again."""
        self._accounts().change_own_password(principal, old_password, new_password)

    @requires(Permission.SELF_SERVICE, "user")
    def logout(self, principal: Principal) -> None:
        self._accounts().logout(principal)

    @requires(Permission.SELF_SERVICE, "user")
    def whoami(self, principal: Principal) -> dict:
        return {"subject_id": principal.subject_id, "username": principal.username,
                "roles": sorted(r.value for r in principal.roles)}


def _resolve(authenticator, repo):
    """`authenticator` may be an Authenticator or a factory(repo) -> Authenticator (the session authenticator needs the
    repository the service uses)."""
    if callable(authenticator) and not isinstance(authenticator, Authenticator):
        return authenticator(repo)
    return authenticator


def _ident_subject(value) -> str:
    from .auth import _ident
    return _ident(value, "subject_id")
