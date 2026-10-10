"""Evidence ingestion and integrity service (no web framework dependency)."""
from __future__ import annotations

import os
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional

from .anchors import AnchorLog
from .config import Config
from .errors import (EvidenceIntegrityError, NotFoundError, QuotaExceededError, ValidationError)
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


def _actor(actor: Any) -> str:
    if not isinstance(actor, str) or not actor.strip() or len(actor) > 256 or _CTRL.search(actor):
        raise ValidationError("actor must be a non-empty printable string (max 256 chars)")
    return actor.strip()


def sanitize_filename(name: str) -> str:
    base = _CTRL.sub("", name.replace("\\", "/").split("/")[-1]).strip()
    if base in ("", ".", ".."):
        return "unnamed"
    return base[:255]


class EvidenceService:
    def __init__(self, repo: EvidenceRepository, store: EvidenceStore, anchors: AnchorLog, *,
                 clock: Callable[[], str] = utc_now, chunk_size: int = CHUNK,
                 max_bytes: int = DEFAULT_MAX_BYTES) -> None:
        self.repo, self.store, self.anchors = repo, store, anchors
        self.clock, self.chunk_size, self.max_bytes = clock, chunk_size, max_bytes

    @classmethod
    def open(cls, data_dir: str | os.PathLike, **kw) -> "EvidenceService":
        d = Path(data_dir)
        d.mkdir(parents=True, exist_ok=True, mode=0o700)
        return cls(SqliteRepository(d / "argus-dev.sqlite3"), EvidenceStore(d / "store"),
                   AnchorLog(d / "anchors"), **kw)

    @classmethod
    def from_config(cls, cfg: Config, **kw) -> "EvidenceService":
        d = cfg.data_dir
        d.mkdir(parents=True, exist_ok=True, mode=0o700)
        if cfg.backend == "sqlite":
            repo: EvidenceRepository = SqliteRepository(d / "argus-dev.sqlite3")
        else:
            from .repository_pg import PostgresRepository  # lazy: needs psycopg
            repo = PostgresRepository(cfg.database_url)
        kw.setdefault("max_bytes", cfg.max_upload_bytes)
        return cls(repo, EvidenceStore(d / "store"), AnchorLog(d / "anchors"), **kw)

    def _anchor(self, appended: Appended) -> None:
        for chain, seq, h in appended:
            self.anchors.append(chain, seq, h)

    # ---- cases -------------------------------------------------------------
    def create_case(self, name: str, actor: str, description: str = "") -> Case:
        actor = _actor(actor)
        if not isinstance(name, str) or not name.strip():
            raise ValidationError("case name required")
        case = Case(str(uuid.uuid4()), name.strip(), description, actor, self.clock())
        self._anchor(self.repo.create_case(case))
        return case

    # ---- ingest --------------------------------------------------------------
    def ingest(self, case_id: str, source, actor: str, *, original_filename: Optional[str] = None,
               source_description: str = "", acquisition: Optional[dict] = None,
               declared_sha256: Optional[str] = None, declared_size: Optional[int] = None,
               max_bytes: Optional[int] = None) -> EvidenceRecord:
        actor = _actor(actor)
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
    def verify(self, evidence_id: str, actor: str, context: str = "manual") -> IntegrityResult:
        actor = _actor(actor)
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

    def open_for_analysis(self, evidence_id: str, actor: str, purpose: str) -> Path:
        """Fail-closed gate: returns the read-only evidence path only after a fresh passing verification."""
        actor = _actor(actor)
        res = self.verify(evidence_id, actor, "pre_job")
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
    def custody_log(self, evidence_id: str) -> list[CustodyEvent]:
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

    def verify_custody_chain(self, evidence_id: str) -> ChainReport:
        self.repo.get_evidence(evidence_id)
        return self._report(f"custody-{evidence_id}", self.repo.custody_chain(evidence_id))

    def verify_audit_chain(self) -> ChainReport:
        return self._report("audit", self.repo.audit_chain())
