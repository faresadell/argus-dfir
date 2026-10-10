"""Evidence ingestion and integrity service (no web framework dependency)."""
from __future__ import annotations

import functools
import inspect
import os
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional

from .anchors import AnchorLog
from .auth import Authenticator, Permission, Principal
from .config import Config
from .errors import (AuthenticationError, AuthorizationError, EvidenceIntegrityError, NotFoundError,
                     QuotaExceededError, ValidationError)
from .hashchain import verify_chain
from .models import Case, ChainReport, CustodyEvent, EvidenceRecord, IntegrityResult
from .repository import SqliteRepository
from .repository_api import Appended, EvidenceRepository
from .store import EvidenceStore
from .streamhash import CHUNK, hash_file

DEFAULT_MAX_BYTES = 64 * 1024**3  # fail-closed ceiling; override explicitly per deployment
CONTEXTS = ("pre_job", "post_job", "periodic", "manual")
_CTRL = re.compile(r"[\x00-\x1f\x7f]")


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def requires(permission: Permission, target_kind: Optional[str] = None, target_arg: Optional[str] = None):
    """Deny-by-default gate. The wrapped method's first argument after self MUST be the Principal.
    Authentication state and permission are checked before the body runs; denials by an authenticated
    principal are written to the audit chain."""
    def deco(fn):
        sig = inspect.signature(fn)

        @functools.wraps(fn)
        def wrapper(self, principal, *args, **kwargs):
            bound = sig.bind(self, principal, *args, **kwargs)
            target = bound.arguments.get(target_arg) if target_arg else None
            self._authorize(principal, permission, target_kind, target)
            return fn(self, principal, *args, **kwargs)
        wrapper.__required_permission__ = permission
        return wrapper
    return deco


def sanitize_filename(name: str) -> str:
    base = _CTRL.sub("", name.replace("\\", "/").split("/")[-1]).strip()
    if base in ("", ".", ".."):
        return "unnamed"
    return base[:255]


class EvidenceService:
    def __init__(self, repo: EvidenceRepository, store: EvidenceStore, anchors: AnchorLog,
                 authenticator: Authenticator, *, clock: Callable[[], str] = utc_now, chunk_size: int = CHUNK,
                 max_bytes: int = DEFAULT_MAX_BYTES) -> None:
        if not isinstance(authenticator, Authenticator):
            raise AuthenticationError("an Authenticator is required (there is no anonymous mode)")
        self.repo, self.store, self.anchors, self.authenticator = repo, store, anchors, authenticator
        self.clock, self.chunk_size, self.max_bytes = clock, chunk_size, max_bytes

    @classmethod
    def open(cls, data_dir: str | os.PathLike, authenticator: Authenticator, **kw) -> "EvidenceService":
        d = Path(data_dir)
        d.mkdir(parents=True, exist_ok=True, mode=0o700)
        return cls(SqliteRepository(d / "argus-dev.sqlite3"), EvidenceStore(d / "store"),
                   AnchorLog(d / "anchors"), authenticator, **kw)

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
        return cls(repo, EvidenceStore(d / "store"), AnchorLog(d / "anchors"), authenticator, **kw)

    def _authorize(self, principal, permission: Permission, target_kind: Optional[str] = None,
                   target: Optional[str] = None) -> None:
        if not isinstance(principal, Principal):
            raise AuthenticationError("an authenticated principal is required")
        if not self.authenticator.is_current(principal):
            raise AuthenticationError("principal is not current (revoked, disabled or not issued by this authenticator)")
        if not principal.can(permission):
            self._anchor(self.repo.append_audit(
                self.clock(), principal.actor_id, "authz_denied", target_kind or "service", (_CTRL.sub("?", str(target))[:128] if target else "-"),
                {"permission": permission.value, "roles": sorted(r.value for r in principal.roles)}))
            raise AuthorizationError(f"permission denied: {permission.value}")

    def _anchor(self, appended: Appended) -> None:
        for chain, seq, h in appended:
            self.anchors.append(chain, seq, h)

    # ---- cases -------------------------------------------------------------
    @requires(Permission.CASE_CREATE, "case")
    def create_case(self, principal: Principal, name: str, description: str = "") -> Case:
        actor = principal.actor_id
        if not isinstance(name, str) or not name.strip():
            raise ValidationError("case name required")
        case = Case(str(uuid.uuid4()), name.strip(), description, actor, self.clock())
        self._anchor(self.repo.create_case(case))
        return case

    # ---- ingest --------------------------------------------------------------
    @requires(Permission.EVIDENCE_INGEST, "case", "case_id")
    def ingest(self, principal: Principal, case_id: str, source, *, original_filename: Optional[str] = None,
               source_description: str = "", acquisition: Optional[dict] = None,
               declared_sha256: Optional[str] = None, declared_size: Optional[int] = None,
               max_bytes: Optional[int] = None) -> EvidenceRecord:
        actor = principal.actor_id
        self.repo.get_case(case_id)  # NotFoundError if unknown
        if original_filename is None:
            original_filename = os.path.basename(os.fspath(source)) if not hasattr(source, "read") else "unnamed"
        filename = sanitize_filename(original_filename)
        limit = self.max_bytes if max_bytes is None else max_bytes

        def reject(reason: str, **extra) -> None:
            self._anchor(self.repo.append_audit(self.clock(), actor, "ingest_rejected", "case", case_id,
                                                {"reason": reason, "filename": filename, **extra}))

        try:
            staged = self.store.stage(source, max_bytes=limit, chunk_size=self.chunk_size)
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

        evidence_id = str(uuid.uuid4())
        relpath = self.store.commit(staged, evidence_id)
        try:
            # Read back what is now on disk to catch storage-layer corruption before registering.
            back = hash_file(str(self.store.path_for(relpath)), self.chunk_size)
            if back.sha256 != d.sha256 or back.size != d.size:
                raise EvidenceIntegrityError("stored bytes differ from streamed bytes (storage fault)")
            rec = EvidenceRecord(evidence_id, case_id, filename, relpath, d.size, d.sha256, d.sha1, d.md5,
                                 source_description, dict(acquisition or {}), actor, self.clock(), "available")
            self._anchor(self.repo.register_evidence(rec))
        except BaseException:
            self.store.remove_uncommitted(evidence_id)
            raise
        return rec

    # ---- integrity -------------------------------------------------------------
    @requires(Permission.EVIDENCE_VERIFY, "evidence", "evidence_id")
    def verify(self, principal: Principal, evidence_id: str, context: str = "manual") -> IntegrityResult:
        actor = principal.actor_id
        if context not in CONTEXTS:
            raise ValidationError(f"context must be one of {CONTEXTS}")
        rec = self.repo.get_evidence(evidence_id)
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
                    detail = f"size {digests.size} vs recorded {rec.size_bytes}"
        except (OSError, ValidationError) as e:
            result, detail = "error", f"{type(e).__name__}: {e}"
        quarantine = result in ("mismatch", "missing")
        at = self.clock()
        self._anchor(self.repo.record_verification(
            evidence_id=evidence_id, expected=rec.sha256, computed=computed, result=result, context=context,
            actor=actor, at=at, detail=detail, quarantine=quarantine))
        state = self.repo.get_evidence(evidence_id).state
        return IntegrityResult(evidence_id, result, rec.sha256, computed, context, at, state, detail)

    @requires(Permission.EVIDENCE_OPEN, "evidence", "evidence_id")
    def open_for_analysis(self, principal: Principal, evidence_id: str, purpose: str) -> Path:
        """Fail-closed gate: returns the read-only evidence path only after a fresh passing verification."""
        actor = principal.actor_id
        res = self.verify(principal, evidence_id, "pre_job")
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
