"""Store for UNTRUSTED raw tool output (stdout/stderr bytes exactly as the tool produced them, size-capped).

Kept apart from the evidence store and from the database: observations are derived from this data, never the other
way round, and nothing in it is ever executed, rendered or interpreted by ARGUS. Files are 0600, written atomically
(temp file + fsync + rename) BEFORE the database transaction that references them; a crash in between leaves an
orphan file that no row points to. `sweep_orphans` removes such orphans (and stray temp files) once they are older than a minimum
age, so a write that is still waiting for its database commit is never removed. Referenced outputs are NEVER swept: no retention
or expiry policy for recorded raw output exists (deleting it would break hash verification of recorded results)."""
from __future__ import annotations

import hashlib
import json
import logging
import os
import shutil
import time
from pathlib import Path
from typing import Callable, Optional

from argus_core.sandbox import owner
from argus_core.errors import QuotaExceededError, ValidationError
from argus_core.models import RawOutput


log = logging.getLogger("argus.worker.rawstore")


class RawStore:
    def __init__(self, root: Path, max_total_bytes: Optional[int] = None) -> None:
        self.max_total_bytes = max_total_bytes   # None = no quota
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.root, 0o700)

    def write(self, run_id: str, stream: str, data: bytes, truncated: bool) -> RawOutput:
        if stream not in ("stdout", "stderr", "stdout_crosscheck") or not run_id or "/" in run_id or ".." in run_id:
            raise ValidationError("bad raw output name")
        if self.max_total_bytes is not None and self.usage_bytes() + len(data) > self.max_total_bytes:
            raise QuotaExceededError("raw output store quota exceeded")
        d = self.root / run_id
        d.mkdir(mode=0o700, exist_ok=True)
        if not (d / owner.OWNER_FILE).exists():
            owner.write(d, {"run_id": run_id})          # Phase 17: lets the node reconciler tell an abandoned attempt from a live one
        rel = f"{run_id}/{stream}.bin"
        tmp = d / f".{stream}.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
        os.replace(tmp, d / f"{stream}.bin")
        return RawOutput(run_id, stream, rel, len(data), hashlib.sha256(data).hexdigest(), truncated)

    def read(self, raw: RawOutput) -> bytes:
        p = (self.root / raw.relpath).resolve()
        if self.root.resolve() not in p.parents:
            raise ValidationError("raw output path escapes the store")
        data = p.read_bytes()
        if hashlib.sha256(data).hexdigest() != raw.sha256:
            raise ValidationError("raw output does not match its recorded hash")
        return data

    def discard_run(self, run_id: str) -> None:
        """Remove everything written for one run (used when the database transaction that would reference it did not commit)."""
        if run_id and "/" not in run_id and ".." not in run_id:
            shutil.rmtree(self.root / run_id, ignore_errors=True)

    def usage_bytes(self) -> int:
        total = 0
        for dirpath, _dirs, files in os.walk(self.root):
            for f in files:
                if f in (owner.OWNER_FILE, f".{owner.OWNER_FILE}.tmp"):
                    continue          # ownership bookkeeping is not tool output and does not count against the quota
                try:
                    total += os.lstat(os.path.join(dirpath, f)).st_size
                except OSError:
                    pass
        return total

    def sweep_orphans(self, is_referenced: Callable[[str], bool], *, min_age_s: float, now: Optional[float] = None) -> dict:
        """Delete run directories that no database row references and that are older than `min_age_s`, and stray temp files of
        referenced runs. Never follows symlinks, never touches anything outside the store. Returns what was done."""
        now = time.time() if now is None else now
        removed, kept, errors = [], 0, 0
        for entry in sorted(self.root.iterdir()):
            try:
                st = entry.lstat()
                if entry.name.startswith("."):
                    kept += 1   # hidden entries (the quarantine) are never touched by the age-gated sweep
                    continue
                if not entry.is_dir() or entry.is_symlink():
                    kept += 1   # not ours: never delete unexpected entries
                    continue
                if now - st.st_mtime < min_age_s:
                    kept += 1
                    continue
                if is_referenced(entry.name):
                    for tmp in entry.glob(".*.tmp"):
                        if now - tmp.lstat().st_mtime >= min_age_s:
                            tmp.unlink(missing_ok=True)
                    kept += 1
                    continue
                shutil.rmtree(entry)
                removed.append(entry.name)
            except OSError:
                errors += 1
                log.exception("raw sweep: could not process %s", entry.name)
        return {"removed": removed, "kept": kept, "errors": errors}


    # ---- Phase 17: quarantine of raw output left by a dead attempt ---------------------------------------------------------------------
    QUARANTINE = ".quarantine"

    def quarantine(self, run_id: str, manifest: dict, *, now: Optional[float] = None) -> Path:
        """Move the directory of an abandoned attempt (dead owner, no database row) into the retained quarantine instead of deleting it: it may be the
        only trace of what a killed tool printed. The move is one atomic rename; the manifest records why and when. Returns the new path."""
        if not run_id or "/" in run_id or ".." in run_id or run_id.startswith("."):
            raise ValidationError("bad raw output name")
        src = self.root / run_id
        if src.is_symlink() or not src.is_dir():
            raise ValidationError("not a raw output directory")
        qdir = self.root / self.QUARANTINE
        qdir.mkdir(mode=0o700, exist_ok=True)
        stamp = int((time.time() if now is None else now))
        dst = qdir / f"{run_id}.{stamp}"
        n = 0
        while dst.exists():
            n += 1
            dst = qdir / f"{run_id}.{stamp}.{n}"
        os.rename(src, dst)
        (dst / "QUARANTINE.json").write_text(json.dumps({**manifest, "run_id": run_id, "moved_at": stamp}, sort_keys=True))
        return dst

    def purge_quarantine(self, *, retention_s: float, now: Optional[float] = None) -> list:
        """Delete quarantined directories older than the retention. Age comes from the manifest (`moved_at`), falling back to the directory mtime;
        anything unexpected in the quarantine is left alone."""
        now = time.time() if now is None else now
        qdir = self.root / self.QUARANTINE
        removed = []
        if not qdir.is_dir() or qdir.is_symlink():
            return removed
        for e in sorted(qdir.iterdir()):
            try:
                if e.is_symlink() or not e.is_dir():
                    continue
                try:
                    moved = float(json.loads((e / "QUARANTINE.json").read_text())["moved_at"])
                except (OSError, ValueError, KeyError, TypeError):
                    moved = e.lstat().st_mtime
                if now - moved >= retention_s:
                    shutil.rmtree(e)
                    removed.append(e.name)
            except OSError:
                log.exception("quarantine purge: could not process %s", e.name)
        return removed
