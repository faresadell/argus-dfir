"""Store for UNTRUSTED raw tool output (stdout/stderr bytes exactly as the tool produced them, size-capped).

Kept apart from the evidence store and from the database: observations are derived from this data, never the other
way round, and nothing in it is ever executed, rendered or interpreted by ARGUS. Files are 0600, written atomically
(temp file + fsync + rename) BEFORE the database transaction that references them; a crash in between leaves an
orphan file that no row points to (harmless; orphan sweeping is not implemented)."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path

from argus_core.errors import ValidationError
from argus_core.models import RawOutput


class RawStore:
    def __init__(self, root: Path) -> None:
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.root, 0o700)

    def write(self, run_id: str, stream: str, data: bytes, truncated: bool) -> RawOutput:
        if stream not in ("stdout", "stderr") or not run_id or "/" in run_id or ".." in run_id:
            raise ValidationError("bad raw output name")
        d = self.root / run_id
        d.mkdir(mode=0o700, exist_ok=True)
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
