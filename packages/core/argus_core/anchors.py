"""External anchor log for hash chains.

A hash chain alone cannot reveal that its last entries were deleted. After every committed
append we record (seq, entry_hash) in a separate append-only file. Verification fails if an
anchored entry is missing or different. In production this file must live on separate,
write-once or remote media; an attacker who can rewrite both the database and this file
defeats the check (documented limitation).
"""
from __future__ import annotations

import fcntl
import json
import os
import re
from pathlib import Path
from typing import Optional

from .errors import ValidationError

JOURNAL = "anchor-pending.jsonl"

_NAME = re.compile(r"^[A-Za-z0-9._-]{1,128}$")


class AnchorLog:
    def __init__(self, directory: str | os.PathLike, journal_dir: Optional[str | os.PathLike] = None) -> None:
        self.dir = Path(directory)
        self.dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        # Phase 18: where anchor writes that FAILED after their database commit are remembered (a replay hint, never the source of truth: see
        # docs/spec/PHASE18_REVIEW.md I3). Default: beside the anchor directory, so it survives an anchor-directory outage on another medium.
        self.journal_path = Path(journal_dir) / JOURNAL if journal_dir else self.dir.parent / JOURNAL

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

    # ---- pending journal (Phase 18) ------------------------------------------------------------------------------------------
    def _jlock(self):
        fd = os.open(self.journal_path.with_name(JOURNAL + ".lock"), os.O_WRONLY | os.O_CREAT, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        return fd

    def journal_add(self, tuples, at: str) -> None:
        """Remember (chain, seq, hash) tuples whose anchor write failed. fsynced; raises OSError when even this is impossible."""
        fd = self._jlock()
        try:
            jfd = os.open(self.journal_path, os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
            try:
                if os.fstat(jfd).st_size and os.pread(jfd, 1, os.fstat(jfd).st_size - 1) != b"\n":
                    os.write(jfd, b"\n")          # a torn last line (crash mid-append) must not swallow the next entry
                for chain, seq, h in tuples:
                    os.write(jfd, (json.dumps({"chain": chain, "seq": seq, "hash": h, "at": at}, sort_keys=True) + "\n").encode())
                os.fsync(jfd)
            finally:
                os.close(jfd)
        finally:
            os.close(fd)

    def journal_read(self) -> list:
        """Valid journal lines in order; a torn or malformed line is skipped, never fatal."""
        try:
            lines = self.journal_path.read_text().splitlines()
        except OSError:
            return []
        out = []
        for ln in lines:
            try:
                d = json.loads(ln)
            except ValueError:
                continue
            if (isinstance(d, dict) and isinstance(d.get("chain"), str) and isinstance(d.get("seq"), int) and not isinstance(d.get("seq"), bool)
                    and isinstance(d.get("hash"), str) and re.fullmatch(r"[0-9a-f]{64}", d["hash"])):
                out.append(d)
        return out

    def journal_remove(self, done: list) -> None:
        """Atomically drop acknowledged lines (matched by chain, seq, hash); lines added meanwhile are preserved (the same lock guards appends)."""
        gone = {(d["chain"], d["seq"], d["hash"]) for d in done}
        fd = self._jlock()
        try:
            keep = [d for d in self.journal_read() if (d["chain"], d["seq"], d["hash"]) not in gone]
            tmp = self.journal_path.with_name(JOURNAL + ".tmp")
            tmp.write_text("".join(json.dumps(d, sort_keys=True) + "\n" for d in keep))
            os.replace(tmp, self.journal_path)
        finally:
            os.close(fd)


def analyze(chain_hashes: dict, anchors: list) -> dict:
    """Pure comparison of one chain (seq -> entry_hash from the database) with its anchor lines (seq, hash). Detects; never repairs.
    interior_gaps: entries OLDER than the newest anchor that have no anchor line (an anchor write was lost in the middle)
    tail_lag:      entries NEWER than the newest anchor (normal right after a crash, but not 'fully anchored')
    conflicts:     the anchor line and the chain disagree about the hash of the same seq (tamper, or a restored mismatch)
    anchored_missing: anchored seqs that the chain does not have (truncation, or a database older than the anchors)
    duplicate_conflicts: the same seq anchored twice with different hashes; duplicates: identical repeats; out_of_order: seq decreases in the file"""
    seen: dict = {}
    out_of_order = duplicates = 0
    dup_conflicts: list = []
    prev = 0
    for seq, h in anchors:
        if seq < prev:
            out_of_order += 1
        prev = max(prev, seq)
        if seq in seen:
            if seen[seq] == h:
                duplicates += 1
            else:
                dup_conflicts.append(seq)
        else:
            seen[seq] = h
    last = max(seen) if seen else 0
    return {"interior_gaps": sorted(s for s in chain_hashes if s < last and s not in seen),
            "tail_lag": sorted(s for s in chain_hashes if s > last),
            "conflicts": sorted(s for s, h in seen.items() if s in chain_hashes and chain_hashes[s] != h),
            "anchored_missing": sorted(s for s in seen if s not in chain_hashes),
            "duplicate_conflicts": sorted(set(dup_conflicts)), "duplicates": duplicates, "out_of_order": out_of_order,
            "anchored": len(seen), "last_anchored": last}
