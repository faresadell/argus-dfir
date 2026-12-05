"""Filesystem evidence store.

- Source is streamed in chunks; the whole file is never held in memory.
- Bytes are staged in `incoming/`, fsynced, then atomically renamed to
  `evidence/<evidence_id>/original` and made read-only (file 0444, directory 0555).
- Storage paths use the evidence id only; user-supplied filenames never reach the filesystem path.
- Sources must be regular files; symlinks, directories, devices and FIFOs are rejected.

Limitation: file modes do not stop a root user or the owner from changing permissions.
Tamper detection therefore relies on hash re-verification, not on permissions alone.
"""
from __future__ import annotations

import json
import os
import shutil
import stat
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Callable, Optional

from .errors import QuotaExceededError, ValidationError
from .sandbox import owner
from .streamhash import CHUNK, Digests, StreamHasher

QUARANTINE = "quarantine"
MANIFEST = "QUARANTINE.json"


def write_owner_record(path: Path, extra: Optional[dict] = None) -> None:
    """Atomically write an ownership record for the calling process next to `path` (the API's upload spool files use this; see storecheck)."""
    owner.write_to(Path(path), extra)


@dataclass(frozen=True)
class Staged:
    part_path: Path
    digests: Digests
    intent_path: Optional[Path] = None      # Phase 18: ownership record of the in-flight ingest (host, boot, pid namespace, pid, start, evidence id)
    evidence_id: Optional[str] = None


class EvidenceStore:
    def __init__(self, root: str | os.PathLike) -> None:
        self.root = Path(root)
        self.incoming = self.root / "incoming"
        self.objects = self.root / "evidence"
        self.quarantine_dir = self.root / QUARANTINE
        for d in (self.incoming, self.objects):
            d.mkdir(parents=True, exist_ok=True, mode=0o700)

    # ---- source handling -------------------------------------------------
    @staticmethod
    def _open_source(source) -> tuple[BinaryIO, bool]:
        if hasattr(source, "read"):
            return source, False
        # O_NONBLOCK: opening a FIFO for reading would otherwise block forever before we can reject it.
        flags = (os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
                 | getattr(os, "O_NONBLOCK", 0))
        try:
            fd = os.open(os.fspath(source), flags)
        except OSError as e:
            raise ValidationError(f"cannot open evidence source (missing, unreadable or symlink): {e.strerror}") from e
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise ValidationError("evidence source must be a regular file")
        except BaseException:
            os.close(fd)
            raise
        return os.fdopen(fd, "rb"), True

    # ---- staging ----------------------------------------------------------
    def stage(self, source, *, max_bytes: int, chunk_size: int = CHUNK, evidence_id: Optional[str] = None) -> Staged:
        if max_bytes < 0 or chunk_size <= 0:
            raise ValidationError("invalid limits")
        if evidence_id is not None:
            uuid.UUID(evidence_id)
        src, owned = self._open_source(source)
        token = uuid.uuid4().hex
        part, intent = self.incoming / f"{token}.part", self.incoming / f"{token}.intent"
        try:
            # The ownership record exists BEFORE the first staged byte: a process killed at any later point leaves a part/object that names
            # its (dead) owner, so a reconciler can tell it from a live ingest (Phase 18).
            owner.write_to(intent, {"evidence_id": evidence_id, "token": token})
            fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except BaseException:
            intent.unlink(missing_ok=True)
            if owned:
                src.close()
            raise
        hasher = StreamHasher()
        try:
            with os.fdopen(fd, "wb") as out:
                while True:
                    block = src.read(chunk_size)
                    if not block:
                        break
                    if hasher.size + len(block) > max_bytes:
                        raise QuotaExceededError(f"input exceeds maximum of {max_bytes} bytes")
                    hasher.update(block)
                    out.write(block)
                out.flush()
                os.fsync(out.fileno())
        except BaseException:
            part.unlink(missing_ok=True)
            intent.unlink(missing_ok=True)
            raise
        finally:
            if owned:
                src.close()
        return Staged(part, hasher.digests(), intent, evidence_id)

    def discard(self, staged: Staged) -> None:
        staged.part_path.unlink(missing_ok=True)
        self.release(staged)

    def release(self, staged: Staged) -> None:
        """The ingest is over (registered, or confirmed not registered): its ownership record has nothing left to describe."""
        if staged.intent_path is not None:
            staged.intent_path.unlink(missing_ok=True)

    # ---- commit / locate ---------------------------------------------------
    def commit(self, staged: Staged, evidence_id: str) -> str:
        """Move staged bytes into place read-only. Returns the relative storage path."""
        uuid.UUID(evidence_id)  # validates format; prevents path injection
        if staged.evidence_id is not None and staged.evidence_id != evidence_id:
            raise ValidationError("staged bytes belong to another evidence id")
        d = self.objects / evidence_id
        d.mkdir(mode=0o700)  # fails if it already exists
        target = d / "original"
        os.rename(staged.part_path, target)
        os.chmod(target, 0o444)
        os.chmod(d, 0o555)
        self._fsync_dir(self.objects)
        return f"evidence/{evidence_id}/original"

    def path_for(self, relpath: str) -> Path:
        root = self.root.resolve()
        p = (root / relpath).resolve()
        if root not in p.parents:
            raise ValidationError("storage path escapes the store root")
        return p

    def remove_uncommitted(self, evidence_id: str) -> None:
        """Remove a stored object whose DB registration failed. Not a deletion feature."""
        d = self.objects / evidence_id
        if d.exists():
            os.chmod(d, 0o700)
            shutil.rmtree(d, ignore_errors=True)

    def dispose_object(self, evidence_id: str) -> bool:
        """Remove a DISPOSED item's bytes (the caller has already recorded the disposal with the item's hash). Returns False when nothing was there
        (an earlier attempt finished). This is a filesystem deletion: it does not sanitise the physical medium (docs/RETENTION.md)."""
        uuid.UUID(evidence_id)
        d = self.objects / evidence_id
        if d.is_symlink():
            raise ValidationError("evidence object directory is a symlink")
        if not d.exists():
            return False
        os.chmod(d, 0o700)
        shutil.rmtree(d)
        self._fsync_dir(self.objects)
        return True

    @staticmethod
    def _fsync_dir(path: Path) -> None:
        fd = os.open(path, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    # ---- quarantine of confirmed orphan objects (Phase 18; the caller has ALREADY proved there is no database reference) ----------------------
    def quarantine_object(self, evidence_id: str, manifest: dict, *, now: Optional[float] = None) -> Path:
        """Move `evidence/<id>/` into `quarantine/<id>.<ts>/` (one atomic rename) and record why. Nothing is deleted. Refuses anything that is not a
        plain directory directly under the object root."""
        uuid.UUID(evidence_id)
        src = self.objects / evidence_id
        if src.is_symlink() or not src.is_dir():
            raise ValidationError("not an evidence object directory")
        self.quarantine_dir.mkdir(mode=0o700, exist_ok=True)
        stamp = int(time.time() if now is None else now)
        dst = self.quarantine_dir / f"{evidence_id}.{stamp}"
        n = 0
        while dst.exists():
            n += 1
            dst = self.quarantine_dir / f"{evidence_id}.{stamp}.{n}"
        os.chmod(src, 0o700)                    # a directory is moved across parents only if it is writable (the object dir is 0555)
        # the manifest is written BEFORE the move: after a crash the object is either still an (idempotently re-quarantinable) orphan, or already
        # quarantined WITH its manifest; there is no state in which a quarantined object lacks the record of why
        (src / MANIFEST).write_text(json.dumps({**manifest, "evidence_id": evidence_id, "moved_at": stamp}, sort_keys=True))
        os.rename(src, dst)
        os.chmod(dst, 0o555)
        self._fsync_dir(self.objects)
        self._fsync_dir(self.quarantine_dir)
        return dst

    def purge_quarantine(self, retention_s: float, is_referenced: Callable[[str], Optional[bool]], *, now: Optional[float] = None) -> tuple[list, list]:
        """Delete quarantined orphan objects older than the retention. Age comes ONLY from the manifest. Before each deletion `is_referenced(id)` is
        asked again: True (a database row exists now, e.g. after a restore) or None (cannot be determined) keeps the entry. Returns (purged, kept_with_reason)."""
        now = time.time() if now is None else now
        purged, kept = [], []
        if not self.quarantine_dir.is_dir() or self.quarantine_dir.is_symlink():
            return purged, kept
        for e in sorted(self.quarantine_dir.iterdir()):
            try:
                if e.is_symlink() or not e.is_dir():
                    kept.append((e.name, "not a quarantine directory"))
                    continue
                man = json.loads((e / MANIFEST).read_text())
                moved = float(man["moved_at"])
                eid = str(man["evidence_id"])
                uuid.UUID(eid)
                if man.get("reason") != "orphan_dead_owner":
                    kept.append((e.name, "not a confirmed orphan"))
                    continue
            except (OSError, ValueError, KeyError, TypeError):
                kept.append((e.name, "no valid manifest"))
                continue
            if now - moved < retention_s:
                continue
            ref = is_referenced(eid)
            if ref is not False:
                kept.append((e.name, "referenced by the database" if ref else "reference status unknown"))
                continue
            os.chmod(e, 0o700)
            shutil.rmtree(e)
            purged.append(e.name)
        return purged, kept
