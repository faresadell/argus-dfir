"""External anchor log for hash chains.

A hash chain alone cannot reveal that its last entries were deleted. After every committed
append we record (seq, entry_hash) in a separate append-only file. Verification fails if an
anchored entry is missing or different. In production this file must live on separate,
write-once or remote media; an attacker who can rewrite both the database and this file
defeats the check (documented limitation).
"""
from __future__ import annotations

import os
import re
from pathlib import Path

from .errors import ValidationError

_NAME = re.compile(r"^[A-Za-z0-9._-]{1,128}$")


class AnchorLog:
    def __init__(self, directory: str | os.PathLike) -> None:
        self.dir = Path(directory)
        self.dir.mkdir(parents=True, exist_ok=True, mode=0o700)

    def _path(self, chain: str) -> Path:
        if not _NAME.match(chain):
            raise ValidationError(f"invalid chain name: {chain!r}")
        return self.dir / f"{chain}.anchor"

    def append(self, chain: str, seq: int, entry_hash: str) -> None:
        fd = os.open(self._path(chain), os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            os.write(fd, f"{seq} {entry_hash}\n".encode("ascii"))
            os.fsync(fd)
        finally:
            os.close(fd)

    def read(self, chain: str) -> list[tuple[int, str]]:
        p = self._path(chain)
        if not p.exists():
            return []
        out: list[tuple[int, str]] = []
        for lineno, line in enumerate(p.read_text(encoding="ascii").splitlines(), 1):
            parts = line.split(" ")
            if len(parts) != 2 or not parts[0].isdigit() or not re.fullmatch(r"[0-9a-f]{64}", parts[1]):
                raise ValueError(f"{p.name}:{lineno}: malformed anchor line")
            out.append((int(parts[0]), parts[1]))
        return out
